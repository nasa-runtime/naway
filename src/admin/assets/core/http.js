let authorization = "";
let generation = 0;
const active = new Set();

/**
 * 业务作用：切换或撤销页面内存凭据，同时撤去所有旧请求的显示权威。
 * 参数说明：
 * - `value`：已在本页构造的Authorization值，退出时为空。
 * 返回：旧请求被取消，凭据不写入浏览器持久存储。
 */
export function authenticate(value) {
  generation += 1;
  for (const controller of active) {
    controller.abort();
  }
  active.clear();
  authorization = value;
}

/**
 * 业务作用：限制管理凭据仅在HTTPS或本机回环连接上传递。
 * 参数说明: 无。
 * 返回：当前页面是否具备安全的管理传输条件。
 */
export function secureOrigin() {
  return (
    location.protocol === "https:" ||
    ["127.0.0.1", "localhost", "[::1]"].includes(location.hostname)
  );
}

/**
 * 业务作用：统一执行同源、有期限和响应容量上限的管理请求。
 * 参数说明：
 * - `path`：由页面功能确定的管理API路径。
 * - `options`：动作参数和当前视图取消信号。
 * 返回：已解析JSON与状态/响应头；认证变化、超限、超时或拒绝时不发布旧数据。
 */
export async function request(path, options = {}) {
  const { responseType = "json", ...fetchOptions } = options;
  if (!["json", "text"].includes(responseType)) {
    throw new Error("未知管理响应格式。");
  }
  const target = new URL(path, location.origin);
  if (
    target.origin !== location.origin ||
    !/^\/(api|admin)\//.test(target.pathname) ||
    !secureOrigin()
  ) {
    throw new Error("管理接口需要同源 HTTPS，本机回环地址可使用 HTTP。");
  }
  const epoch = generation;
  const method = (options.method ?? "GET").toUpperCase();
  const proposalAction =
    method === "POST" &&
    /^\/api\/operations\/proposals\/[0-9a-f]{32}\/(?:preview|review|execute|plugin-recovery)$/.test(
      target.pathname,
    );
  const pluginReview =
    method === "GET" &&
    /^\/api\/operations\/proposals\/[0-9a-f]{32}\/plugin-(?:review|recovery)$/.test(
      target.pathname,
    );
  const modulePath = /^\/api\/config\/modules\/[A-Za-z0-9_.-]+\.ya?ml(?:\/(?:format|dry-run))?$/;
  const writesModule = method === "PUT" && modulePath.test(target.pathname);
  const restoresModules = method === "POST" && target.pathname === "/admin/config/rollback";
  const readsModuleText = modulePath.test(target.pathname) &&
    (method === "GET" || (method === "POST" && target.pathname.endsWith("/format")));
  const impact =
    /^\/api\/certificate-proposals\/[0-9a-f]{32}\/impact(?:\/review|\/resolve)?$/.test(
      target.pathname,
    );
  const execution =
    /^\/api\/certificate-proposals\/[0-9a-f]{32}\/execution$/.test(
      target.pathname,
    );
  const materialWrite =
    method === "POST" &&
    (target.pathname === "/api/certificate-proposals" ||
      target.pathname === "/api/certificate-conditions" ||
      /^\/api\/certificate-proposals\/[0-9a-f]{32}\/(?:preview|review|impact(?:\/review)?|execution)$/.test(
        target.pathname,
      ));
  const clusterRuntime =
    /^\/api\/cluster\/runtime-actions(?:\/(?:conditions|records|resolve|[0-9a-f]{32}(?:\/(?:cancel|recheck))?))?$/.test(
      target.pathname,
    );
  const nodeConsole =
    /^\/api\/cluster\/node-console\/(?:sources|diagnostics)(?:\/(?:request|resolve))?$/.test(
      target.pathname,
    );
  const nodeConsoleResult =
    nodeConsole &&
    ((method === "POST" && target.pathname.endsWith("/request")) ||
      (method === "GET" && target.pathname.endsWith("/resolve")));
  if (
    nodeConsoleResult &&
    method === "POST" &&
    (typeof options.body !== "string" ||
      new TextEncoder().encode(options.body).length > 8 * 1024 * 1024 + 16384)
  ) {
    throw new Error("完整节点请求超过入口容量。");
  }
  const controller = new AbortController();
  /**
   * 业务作用：把视图退出或绝对期限传递到网络读取，禁止无限等待。
   * 参数说明: 无。
   * 返回：当前请求被取消，已有响应片段不再发布。
   */
  const cancel = () => {
    controller.abort();
  };
  if (options.signal?.aborted) {
    throw new DOMException("已取消", "AbortError");
  }
  options.signal?.addEventListener("abort", cancel, { once: true });
  active.add(controller);
  // 集群独立条件、持久受理和材料预检有各自有限窗口，避免已提交请求在后置读取前被普通短期限截断。
  const timer = setTimeout(
    cancel,
    writesModule || restoresModules
      ? 50000
      : nodeConsoleResult ||
          (method === "POST" &&
            /^\/api\/(?:workspaces\/[A-Za-z0-9_.-]+\/)?plugins\//.test(
              target.pathname,
            )) ||
          materialWrite ||
          proposalAction ||
          pluginReview ||
          (method === "GET" && (impact || execution)) ||
          (clusterRuntime && method === "POST")
        ? 26000
        : clusterRuntime && method === "GET"
          ? 8000
          : 5000,
  );
  const headers = new Headers(options.headers);
  if (authorization) {
    headers.set("Authorization", authorization);
  }
  try {
    const response = await fetch(target, {
      ...fetchOptions,

      headers,

      signal: controller.signal,

      credentials: "omit",

      redirect: "error",

      cache: "no-store",

      referrerPolicy: "no-referrer",
    });
    if (generation !== epoch || controller.signal.aborted) {
      controller.abort();
      throw new DOMException("会话或页面已切换", "AbortError");
    }
    if (response.status === 401) {
      authenticate("");
      window.dispatchEvent(new Event("naway:unauthorized"));
      throw new Error("认证已失效，请重新登录。");
    }
    const reader = response.body?.getReader();
    if (!reader) {
      throw new Error("管理接口未返回响应体。");
    }
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const chunks = [];
    let length = 0;
    // 来源正文原生预算为4MiB，导出外壳另留有界余量；路径与方法共同决定该额度。
    // 配置原文与格式化预览允许16MiB输入，JSON转义另有有界外壳预算；不扩大普通管理响应。
    const capacity =
      readsModuleText || (method === "GET" &&
        [
          "/api/config/current",
          "/api/sentinel",
          "/api/interface-guard",
        ].includes(target.pathname)) ||
      (method === "POST" &&
        [
          "/api/config/format",
          "/api/sentinel/format",
          "/api/interface-guard/format",
        ].includes(target.pathname))
        ? 6 * 16 * 1024 * 1024 + 16384
        : nodeConsoleResult
          ? 4 * 1024 * 1024 + 16384
          : (method === "GET" &&
                /^\/api\/providers\/[A-Za-z0-9_-]{1,64}\/export$/.test(
                  target.pathname,
                )) ||
              (method === "POST" &&
                /^\/api\/providers\/[A-Za-z0-9_-]{1,64}\/(dry-run|diff)$/.test(
                  target.pathname,
                ))
            ? 4 * 1024 * 1024 + 16384
            : method === "GET" && execution
              ? 4 * 1024 * 1024 + 128 * 128 * 1024 + 65536
              : impact && ["GET", "POST"].includes(method)
                ? 4 * 1024 * 1024 + 16384
                : (method === "POST" &&
                      target.pathname === "/api/certificate-conditions") ||
                    (method === "GET" &&
                      (target.pathname === "/api/certificate-proposals" ||
                        /^\/api\/certificate-proposals\/targets(?:\/[A-Za-z0-9_.-]{1,128})?$/.test(
                          target.pathname,
                        ))) ||
                    (method === "POST" &&
                      /^\/api\/certificate-proposals\/[0-9a-f]{32}\/preview$/.test(
                        target.pathname,
                      )) ||
                    target.pathname === "/api/cluster/catalog" ||
                    (method === "GET" &&
                      /^\/api\/(?:workspaces\/[A-Za-z0-9_.-]+\/)?plugins(?:\/nodes\/[A-Za-z0-9_.-]+)?\/traces$/.test(
                        target.pathname,
                      )) ||
                    /^\/api\/(?:workspaces\/[A-Za-z0-9_.-]+\/)?plugins$/.test(target.pathname) ||
                    target.pathname === "/api/cluster/consumers" ||
                    target.pathname === "/api/cluster/certificates" ||
                    /^\/api\/workspaces\/[^/]+\/cluster\/certificates$/.test(
                      target.pathname,
                    ) ||
                    /^\/api\/workspaces\/[^/]+\/cluster\/consumers$/.test(
                      target.pathname,
                    ) ||
                    target.pathname === "/api/operations/proposals" ||
                    pluginReview ||
                    /^\/api\/operations\/proposals\/[0-9a-f]{32}\/preview$/.test(
                      target.pathname,
                    ) ||
                    target.pathname === "/api/operations/proposals/draft" ||
                    (method === "GET" &&
                      clusterRuntime &&
                      target.pathname.endsWith("/records"))
                  ? 4 * 1024 * 1024
                  : 1024 * 1024;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          break;
        }
        length += value.byteLength;
        if (length > capacity) {
          throw new Error(`管理响应超过 ${capacity / 1024 / 1024} MiB 上限。`);
        }
        chunks.push(decoder.decode(value, { stream: true }));
      }
      chunks.push(decoder.decode());
    } finally {
      await reader.cancel().catch(() => {});
    }
    if (generation !== epoch || controller.signal.aborted) {
      throw new DOMException("会话或页面已切换", "AbortError");
    }
    if (!response.ok) {
      let code = "";
      let operationMayHaveCompleted;
      let resolveOriginalKey;
      let notDispatched;
      let blocked;
      let recoveryReason;
      try {
        const payload = JSON.parse(chunks.join(""));
        const declared = payload.error;
        if (
          proposalAction &&
          target.pathname.endsWith("/plugin-recovery") &&
          response.status === 409 &&
          declared === "plugin_recovery_blocked"
        ) {
          // 失败提示只翻译处置协议固定原因，不能把节点内容混入管理界面。
          const reasons = {
            operation_changed: "原操作或目标已变化",
            workflow_changed: "原工作流在取证期间发生了变化",
            target_unknown: "仍有原节点的证据未知",
            target_changed: "原节点证据已变化",
            blocking_unproven: "持久封闭证据不足",
            baseline_unproven: "旧版本的文件、授权或当前执行计划无法核实",
            effect_mismatch: "节点收据与原工作流结果不同",
            review_changed: "复核内容已变化",
          };
          if (Object.hasOwn(reasons, payload.reason)) {
            recoveryReason = reasons[payload.reason];
          }
        }
        // 只接收放行接口的固定错误字段，禁止将任意节点输出作为页面操作提示。
        if (
          proposalAction &&
          target.pathname.endsWith("/execute") &&
          response.status === 409 &&
          declared === "rollout_blocked" &&
          /^[a-z_]{1,64}$/.test(payload.reason)
        ) {
          code = declared;
          blocked = {
            reason: payload.reason,
            index: Number.isSafeInteger(payload.target_index)
              ? payload.target_index
              : null,
            observed: Number.isSafeInteger(payload.observed)
              ? payload.observed
              : null,
            limit: Number.isSafeInteger(payload.limit) ? payload.limit : null,
          };
        }
        // 原键核实失败不撤销原次执行；此字段只描述当前入口尝试，不能推广到其它接口。
        if (
          nodeConsoleResult &&
          payload.schema_version === 1 &&
          payload.execution_scope === "cluster" &&
          [
            "node_console_invalid",
            "node_console_denied",
            "node_console_unavailable",
            "node_console_capacity",
            "node_console_expired",
            "node_console_outcome_unknown",
            "node_console_authority_changed",
          ].includes(payload.code) &&
          typeof payload.resolve_original_key === "boolean" &&
          typeof payload.not_dispatched === "boolean"
        ) {
          code = payload.code;
          resolveOriginalKey = payload.resolve_original_key;
          notDispatched = payload.not_dispatched;
        }
        if (
          [
            "invalid_proposal",
            "proposal_conflict",
            "proposal_capacity",
            "invalid_certificate_proposal",
            "certificate_proposal_conflict",
            "certificate_proposal_capacity",
            "material_authority_unavailable",
            "invalid_material_conditions_request",
            "material_conditions_capacity",
            "material_conditions_unavailable",
            "material_conditions_request_denied",
            "material_conditions_denied",
            "material_conditions_authority_changed",
            "material_conditions_response_capacity",
            "admission_epoch_expired",
            "authority_unavailable",
            "outcome_unknown",
            "not_found",
            "forbidden",
            "invalid_runtime_action",
            "runtime_action_capacity",
            "runtime_action_condition_required",
            "runtime_action_condition_changed",
            "runtime_action_audit_unavailable",
            "runtime_action_outcome_unknown",
            "runtime_action_rejected",
            "runtime_action_unavailable",
            "runtime_action_expired",
          ].includes(declared)
        ) {
          code = declared;
        }
        // 只有固定运行态动作入口交付这一副作用语义，其它端点的同名字段不能改变动作判断。
        if (
          target.pathname === "/api/runtime-actions" &&
          method === "POST" &&
          [
            "invalid_runtime_action",
            "runtime_action_capacity",
            "runtime_action_condition_required",
            "runtime_action_condition_changed",
            "runtime_action_audit_unavailable",
            "runtime_action_outcome_unknown",
            "runtime_action_rejected",
            "runtime_action_unavailable",
            "forbidden",
            "not_found",
          ].includes(code) &&
          typeof payload.operation_may_have_completed === "boolean"
        ) {
          operationMayHaveCompleted = payload.operation_may_have_completed;
        }
        // 只有当前集群动作的封闭合同能声明提交前拒绝，代理HTML或其它入口的同名字段不构成未提交证明。
        if (
          method === "POST" &&
          (target.pathname === "/api/cluster/runtime-actions" ||
            /^\/api\/cluster\/runtime-actions\/[0-9a-f]{32}\/(?:cancel|recheck)$/.test(
              target.pathname,
            )) &&
          payload.execution_scope === "cluster" &&
          [
            "invalid_runtime_action",
            "runtime_action_condition_changed",
            "runtime_action_capacity",
            "not_found",
            "forbidden",
            "runtime_action_expired",
            "runtime_action_unavailable",
            "runtime_action_outcome_unknown",
          ].includes(code) &&
          typeof payload.resolve_original_key === "boolean"
        ) {
          resolveOriginalKey = payload.resolve_original_key;
        }
      } catch {
        // 错误正文不可信；只交付固定错误身份，不把代理HTML或秘密带入页面。
      }
      const failure = new Error(
        response.status === 403
          ? "当前主体没有此项权限。"
          : code === "outcome_unknown"
            ? "提交结果尚不确定，请保持原身份回读。"
            : code === "admission_epoch_expired"
              ? "原请求受理窗口已结束，不能自动换代重新提交。"
              : `管理请求未完成（HTTP ${response.status}）。`,
      );
      failure.status = response.status;
      if (recoveryReason) {
        failure.message = recoveryReason + "，请重新读取原提案并核对证据。";
      }
      failure.code = code;
      failure.blocked = blocked;
      failure.operationMayHaveCompleted = operationMayHaveCompleted;
      failure.resolveOriginalKey = resolveOriginalKey;
      failure.notDispatched = notDispatched;
      throw failure;
    }
    const text = chunks.join("");
    const data = responseType === "text" ? text : JSON.parse(text);
    return {
      data,

      status: response.status,

      headers: response.headers,
    };
  } finally {
    clearTimeout(timer);
    active.delete(controller);
    options.signal?.removeEventListener("abort", cancel);
  }
}

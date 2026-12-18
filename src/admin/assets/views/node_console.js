import { request } from "../core/http.js";
import { element } from "../core/dom.js";
import { mount as providers } from "./providers.js";
import { mount as diagnostics } from "./diagnostics.js";
import {
  directory,
  submission,
  targetDigest,
  newKey,
  originalKey,
  centerObservationLines,
} from "./node_console_model.js";

const states = {
  available: "可显式请求",
  unknown: "未知",
  absent: "缺席",
  expired: "证明过期",
  conflict: "身份冲突",
  unsupported: "制品不支持",
  disabled: "节点未同意",
  unconfigured: "原生能力未配置",
  not_negotiated: "尚未协商",
  not_ready: "未就绪",
  untrusted: "缺少受信证明",
  unauthorized: "缺少当前范围证明",
};

/**
 * 业务作用：在完整授权节点目录上复用原生表单，未知动作只核实原键，不能自动再次执行。
 * 参数说明：
 * - root：管理壳的当前页面容器。
 * - session：当前会话权限和本机、集群入口能力。
 * - family：固定来源或诊断领域。
 * 返回：退出清除全部内容和请求；隐藏只保留不含正文的原键及目标摘要。
 */
export function mount(root, session, family) {
  if (!["sources", "diagnostics"].includes(family)) {
    throw new Error("控制台领域不合法。");
  }
  const source = family === "sources";
  const nativeMount = source ? providers : diagnostics;
  const toolbar = element("div", "", "monitor-toolbar");
  const scope = element("select");
  scope.setAttribute("aria-label", "节点控制台范围");
  const cluster = session.node_console?.[family] === true;
  if (
    cluster &&
    session.permissions?.cluster?.includes("read") &&
    (source
      ? session.permissions?.config?.includes("read")
      : session.permissions?.diagnostics?.some((value) =>
          ["read", "write"].includes(value),
        ))
  ) {
    const option = element("option", "集群 · 全部已授权节点");
    option.value = "platform";
    scope.append(option);
  }
  if (cluster && source) {
    for (const workspace of session.workspaces ?? []) {
      const option = element("option", "工作区 · " + workspace.id);
      option.value = "workspace." + workspace.id;
      scope.append(option);
    }
  }
  const local = element("option", "仅接入进程 · 本机原生入口");
  local.value = "local";
  scope.append(local);
  const refresh = element("button", "重新读取节点并清空表单");
  refresh.type = "button";
  const nodes = element("select");
  nodes.setAttribute("aria-label", "原节点条件");
  const open = element("button", "打开所选节点表单");
  open.type = "button";
  toolbar.append(scope, refresh, nodes, open);
  const status = element("p", "尚未读取节点目录。", "status-pill");
  status.setAttribute("role", "status");
  const roster = element("section", "", "panel");
  roster.setAttribute("aria-label", "完整授权节点分母");
  const recovery = element("section", "", "panel");
  const key = element("input");
  key.setAttribute("aria-label", "原请求键（可粘贴）");
  key.autocomplete = "off";
  key.spellcheck = false;
  key.maxLength = 160;
  const resolve = element("button", "只核实此原键（不重新执行）");
  const abandon = element("button", "清除原键并承担未知结果");
  resolve.type = abandon.type = "button";
  recovery.append(
    element(
      "p",
      "原键仅用于同一范围、启动身份与配置条件。核实失败不表示原动作未执行；下载可能已计次。可以复制原键到另一个仍有权限的 Admin，再选择相同原节点核实。",
      "subtle",
    ),
    key,
    resolve,
    abandon,
  );
  const original = element("section", "", "panel");
  const originalText = element("textarea");
  originalText.setAttribute("aria-label", "原键核实结果（非当前事实）");
  originalText.readOnly = true;
  originalText.rows = 12;
  original.append(element("h2", "原请求结果 · 仅代表原次执行"), originalText);
  original.hidden = true;
  const detail = element("section");
  root.replaceChildren(toolbar, status, roster, recovery, original, detail);
  let alive = true;
  let proof = null;
  let pending = null;
  let child = null;
  let detailEpoch = 0;
  let busy = false;
  let controller = null;
  let directoryController = null;
  let timer = null;
  let expiry = null;
  const expandedCenters = new Set();
  const endpoint = "/api/cluster/node-console/" + family;

  /**
   * 业务作用：把详情展开偏好限定到原范围、节点、启动和配置，换代不能恢复旧展示上下文。
   * 参数说明：
   * - scopeName：本轮已经授权的目录范围。
   * - target：具有当前证明的完整节点条件。
   * 返回：仅当前页面内存使用的有限偏好键，不作为动作或连接证明。
   */
  function centerKey(scopeName, target) {
    return JSON.stringify([
      scopeName,
      target.node_id,
      target.boot_id,
      target.config_version,
    ]);
  }

  /**
   * 业务作用：刷新中心事实时保持相同原条件的阅读位置，不保存旧查询内容或扩大节点权限。
   * 参数说明：
   * - row：本轮授权目录中的当前节点行。
   * - scopeName：本轮平台范围。
   * 返回：只显示本轮中心观测的详情；脱离当前目录的迟到toggle不改变后来偏好。
   */
  function centerPanel(row, scopeName) {
    const identity = centerKey(scopeName, row.target);
    const panel = element("details", "", "node-console-center");
    panel.open = expandedCenters.has(identity);
    panel.addEventListener("toggle", () => {
      if (!alive || !Array.from(roster.children).includes(panel)) {
        return;
      }
      if (panel.open) {
        expandedCenters.add(identity);
      } else {
        expandedCenters.delete(identity);
      }
    });
    panel.append(
      element("summary", "中心查询观测 · 最近结果与读取时年龄"),
      element(
        "p",
        "成功只证明一次完整读取，不代表候选已安装或连接持续正常。声明摘要只比较中心与文档声明，不是认证证明。",
        "subtle",
      ),
    );
    for (const line of centerObservationLines(row.center_observations)) {
      panel.append(element("p", line, "subtle"));
    }
    return panel;
  }

  /**
   * 业务作用：只从仍有效的完整目录选择原条件，不能以旧启动或旧范围恢复动作资格。
   * 参数说明: 无。
   * 返回：当前完整节点行；缺证明、已过期或本机模式返回空。
   */
  function selected() {
    if (
      !proof ||
      scope.value === "local" ||
      proof.scope !== scope.value ||
      performance.now() >= proof.deadline
    ) {
      return null;
    }
    return (
      proof.value.nodes.find(
        (row) => row.node_id === nodes.value && row.can_request,
      ) ?? null
    );
  }

  /**
   * 业务作用：清除原文、样本和旧表单回调，取消等待不代表撤销节点已执行的动作。
   * 参数说明: 无。
   * 返回：只保留原键和摘要供显式核实，不保留候选或诊断正文。
   */
  function clearDetail() {
    detailEpoch += 1;
    child?.();
    child = null;
    controller?.abort();
    controller = null;
    detail.replaceChildren();
    originalText.value = "";
    original.hidden = true;
  }

  /**
   * 业务作用：按当前证明与单次请求状态开放按钮，原结果未知时关闭新动作。
   * 参数说明: 无。
   * 返回：目录可读不等于节点可执行，核实始终由原条件摘要另行验证。
   */
  function controls() {
    const isLocal = scope.value === "local";
    nodes.hidden = open.hidden = isLocal;
    roster.hidden = recovery.hidden = isLocal;
    refresh.textContent = isLocal
      ? "重新打开本机表单"
      : "重新读取节点并清空表单";
    refresh.disabled =
      document.hidden || !!directoryController || (isLocal && child !== null);
    open.disabled = busy || !!pending || !!key.value || !selected();
    resolve.disabled = isLocal || busy || !selected() || !key.value;
    abandon.disabled = busy || (!key.value && !pending);
    key.disabled = busy;
  }

  /**
   * 业务作用：当前完整目录失效立即撤去全部节点元数据与表单，不保留健康子集。
   * 参数说明：
   * - message：固定错误或撤权说明。
   * 返回：停止自动目录读取，恢复必须明确刷新。
   */
  function invalidate(message) {
    clearDetail();
    expandedCenters.clear();
    proof = null;
    clearTimeout(timer);
    clearTimeout(expiry);
    nodes.replaceChildren();
    roster.replaceChildren();
    status.textContent = message;
    controls();
  }

  /**
   * 业务作用：短期证明到期时撤去节点事实，后台定时器延迟不能延长请求资格。
   * 参数说明: 无。
   * 返回：仅尚未到期时继续当前读面，不触发任何节点用途请求。
   */
  function expire() {
    if (proof && performance.now() >= proof.deadline) {
      invalidate("节点证明已过期，旧事实和表单已清空；请明确刷新。");
    }
  }

  /**
   * 业务作用：刷新只读取授权目录，稳定目标不重建表单或自动重复节点用途。
   * 参数说明：
   * - manual：明确刷新会清除原表单；自动刷新只延续相同原条件的短证明。
   * 返回：完整分母与能力；失败、换代、隐藏或撤权即清空旧读面。
   */
  async function readDirectory(manual = false) {
    if (
      !alive ||
      document.hidden ||
      scope.value === "local" ||
      directoryController
    ) {
      return;
    }
    if (manual) {
      clearDetail();
      expandedCenters.clear();
      proof = null;
      roster.replaceChildren();
      nodes.replaceChildren();
    }
    clearTimeout(timer);
    const currentScope = scope.value;
    const active = new AbortController();
    const started = performance.now();
    directoryController = active;
    controls();
    try {
      const response = await request(
        endpoint + "?scope=" + encodeURIComponent(currentScope),
        { signal: active.signal },
      );
      if (
        !alive ||
        document.hidden ||
        active.signal.aborted ||
        currentScope !== scope.value
      ) {
        return;
      }
      const value = directory(response.data, family, currentScope);
      const received = performance.now();
      const lifetime = Math.min(
        value.valid_for_ms,
        ...value.nodes
          .filter((row) => row.can_request)
          .map((row) => row.valid_for_ms),
      );
      if (received >= started + lifetime) {
        throw new Error("目录返回时证明已过期。");
      }
      const previous = selected();
      const name = nodes.value;
      const next = value.nodes.find(
        (row) => row.node_id === name && row.can_request,
      );
      if (
        proof &&
        (received >= proof.deadline ||
          (previous &&
            (!next ||
              JSON.stringify(previous.target) !== JSON.stringify(next.target))))
      ) {
        clearDetail();
      }
      proof = {
        value,
        scope: currentScope,
        received,
        deadline: started + lifetime,
      };
      const currentCenterKeys = new Set(
        value.nodes
          .filter((row) => currentScope === "platform" && row.target)
          .map((row) => centerKey(currentScope, row.target)),
      );
      for (const identity of expandedCenters) {
        if (!currentCenterKeys.has(identity)) {
          expandedCenters.delete(identity);
        }
      }
      const placeholder = element("option", "请选择完整原节点条件");
      placeholder.value = "";
      nodes.replaceChildren(placeholder);
      roster.replaceChildren(
        element(
          "h2",
          "授权节点 " +
            value.target_count +
            " · 可请求 " +
            value.available_count,
        ),
      );
      for (const row of value.nodes) {
        const note = states[row.availability] ?? "未知证明状态";
        const option = element("option", row.node_id + " · " + note);
        option.value = row.node_id;
        option.disabled = !row.can_request;
        nodes.append(option);
        roster.append(
          element(
            "p",
            row.node_id +
              " · " +
              note +
              (row.target
                ? " · " +
                  (row.role ?? "未知角色") +
                  " · 配置 " +
                  row.target.config_version +
                  (currentScope === "platform"
                    ? " · 指纹 " + (row.config_fingerprint ?? "未知")
                    : "") +
                  " · 启动 " +
                  row.target.boot_id
                : " · 启动、角色和配置未知"),
            "subtle",
          ),
        );
        if (currentScope === "platform" && row.target) {
          roster.append(
            element(
              "p",
              "注册中心开关：" +
                (row.discovery_enabled === null
                  ? "未知"
                  : row.discovery_enabled
                    ? "开"
                    : "关") +
                "；配置中心开关：" +
                (row.configuration_enabled === null
                  ? "未知"
                  : row.configuration_enabled
                    ? "开"
                    : "关") +
                "。开关不代表已连接。",
              "subtle",
            ),
          );
          roster.append(centerPanel(row, currentScope));
        }
      }
      nodes.value = next ? name : "";
      // 节点证明与原请求决定相互独立；刷新目录不能覆盖未知提示或把原结果标成当前事实。
      if (!pending && !busy && !key.value && !originalText.value) {
        status.textContent = value.limited_to_local
          ? "当前目录仅证明接入节点，不能代表完整集群。"
          : !value.directory_available
            ? "集群目录发布不可用；仅显示明确授权分母和独立节点证明。"
            : "完整授权分母已读取；节点动作仍分别检查当前主体和原生权限。";
      }
      clearTimeout(expiry);
      expiry = setTimeout(
        expire,
        Math.max(1, proof.deadline - performance.now()),
      );
      timer = setTimeout(
        () => {
          void readDirectory();
        },
        Math.max(100, Math.min(2000, lifetime / 2)),
      );
    } catch (error) {
      if (alive && currentScope === scope.value && !active.signal.aborted) {
        invalidate(error.message);
      }
    } finally {
      if (directoryController === active) {
        directoryController = null;
      }
      controls();
    }
  }

  /**
   * 业务作用：把一次原生表单动作绑定当前完整条件和唯一原键，网络失败后不重复提交。
   * 参数说明：
   * - path：原生表单封闭业务路径。
   * - options：原文、原摘要、响应格式和取消信号。
   * - epoch：表单打开时的显示代。
   * 返回：完整原生结果；不确定时清除表单并仅保留原键和目标摘要。
   */
  async function dispatch(path, options, epoch) {
    const row = selected();
    if (
      !alive ||
      document.hidden ||
      busy ||
      pending ||
      key.value ||
      epoch !== detailEpoch ||
      !row
    ) {
      throw new Error("当前节点条件不可用，请重新读取。");
    }
    const currentScope = scope.value;
    const target = row.target;
    const action = submission(family, path, options);
    const envelope = JSON.stringify({ scope: currentScope, target, ...action });
    if (new TextEncoder().encode(envelope).length > 8 * 1024 * 1024 + 16384) {
      throw new Error("完整节点请求超过入口容量，尚未发送。");
    }
    const hash = await targetDigest(currentScope, target);
    if (
      !alive ||
      document.hidden ||
      epoch !== detailEpoch ||
      !selected() ||
      JSON.stringify(selected().target) !== JSON.stringify(target)
    ) {
      throw new Error("原节点条件已改变。");
    }
    const issuedKey = newKey(
      proof.value.server_time_ms,
      performance.now() - proof.received,
      hash,
    );
    pending = { key: issuedKey, targetHash: hash };
    key.value = issuedKey;
    busy = true;
    controls();
    try {
      const response = await request(endpoint + "/request", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": issuedKey,
        },
        body: envelope,
        signal: options.signal,
        responseType: options.responseType,
      });
      if (
        !alive ||
        document.hidden ||
        epoch !== detailEpoch ||
        !selected() ||
        JSON.stringify(selected().target) !== JSON.stringify(target)
      ) {
        throw new Error("原结果未取得当前显示资格，请核实原键。");
      }
      pending = null;
      key.value = "";
      return response;
    } catch (error) {
      // 当前尝试的拒绝不能证明原动作未执行，网络层可能已重送同键；只由原收据或明确放弃解除原键。
      if (alive && epoch === detailEpoch) {
        clearDetail();
        status.textContent = pending
          ? "原结果未知，可能已经执行；只可明确核实原键，不会自动重发。"
          : error.message;
      }
      throw error;
    } finally {
      busy = false;
      controls();
    }
  }

  /**
   * 业务作用：明确打开所选原节点的复用表单；集群模式不自动发起节点读取或动作。
   * 参数说明: 无。
   * 返回：等待用户显式读取的原生表单，不生成通用远端代理入口。
   */
  function openNode() {
    if (!selected() || busy || pending || key.value || document.hidden) {
      return;
    }
    clearDetail();
    const epoch = detailEpoch;
    const row = selected();
    child = nativeMount(
      detail,
      { ...session, diagnostics: { ...session.diagnostics, enabled: true } },
      {
        manualOnly: true,
        nodeLabel:
          row.node_id +
          " · 启动 " +
          row.target.boot_id +
          " · 配置 " +
          row.target.config_version,
        request: (path, options = {}) => dispatch(path, options, epoch),
      },
    );
    controls();
  }

  /**
   * 业务作用：显式核实原键只查询原收据，完整原结果不被标记为当前事实或重新执行。
   * 参数说明: 无。
   * 返回：仅在当前相同目标摘要下显示原结果文本；失败继续保留原键。
   */
  async function resolveOriginal() {
    if (busy || !selected() || document.hidden) {
      return;
    }
    let saved;
    try {
      saved = originalKey(key.value);
      if (
        saved.targetHash !==
        (await targetDigest(scope.value, selected().target))
      ) {
        throw new Error("原键与所选范围、启动或配置不一致，不能转投新节点。");
      }
    } catch (error) {
      status.textContent = error.message;
      return;
    }
    if (!alive || document.hidden || !selected()) {
      return;
    }
    clearDetail();
    pending = saved;
    const target = selected().target;
    const currentScope = scope.value;
    const epoch = detailEpoch;
    const active = new AbortController();
    controller = active;
    busy = true;
    controls();
    const query = new URLSearchParams({ scope: currentScope, ...target });
    try {
      const response = await request(endpoint + "/resolve?" + query, {
        headers: { "Idempotency-Key": saved.key },
        signal: active.signal,
        responseType: "text",
      });
      if (
        !alive ||
        document.hidden ||
        active.signal.aborted ||
        epoch !== detailEpoch ||
        !selected() ||
        saved.targetHash !==
          (await targetDigest(scope.value, selected().target))
      ) {
        return;
      }
      originalText.value = response.data;
      original.hidden = false;
      pending = null;
      key.value = "";
      status.textContent =
        "已交付原次执行结果；它不提供当前动作资格，也不恢复旧表单。";
    } catch {
      if (alive && epoch === detailEpoch) {
        status.textContent =
          "原结果仍未核实；原动作可能已执行，继续保留原键，不会重新提交。";
      }
    } finally {
      if (controller === active) {
        controller = null;
      }
      busy = false;
      controls();
    }
  }

  /**
   * 业务作用：切换范围撤下所有旧事实，本机入口必须由操作者明确选择。
   * 参数说明: 无。
   * 返回：集群仅读取目录；本机沿原生授权和原生命周期工作。
   */
  function changeScope() {
    if (!alive || document.hidden) {
      return;
    }
    expandedCenters.clear();
    directoryController?.abort();
    directoryController = null;
    clearTimeout(timer);
    clearTimeout(expiry);
    proof = null;
    clearDetail();
    roster.replaceChildren();
    nodes.replaceChildren();
    if (scope.value === "local") {
      child = nativeMount(detail, session);
      status.textContent = "仅操作接入进程，不能据此推断其它节点。";
    } else {
      void readDirectory(true);
    }
    controls();
  }

  /**
   * 业务作用：隐藏立即清空节点元数据、候选和样本，恢复可见不自动恢复读取。
   * 参数说明: 无。
   * 返回：只保留有限原键和目标摘要，后台会话仍按原生 TTL 结束。
   */
  function visibility() {
    if (document.hidden) {
      directoryController?.abort();
      directoryController = null;
      invalidate("页面已隐藏，节点事实与正文已清空；请明确重新读取。");
    } else {
      controls();
    }
  }
  scope.addEventListener("change", changeScope);
  nodes.addEventListener("change", () => {
    clearDetail();
    controls();
  });
  refresh.addEventListener("click", () => {
    if (scope.value === "local") {
      if (child === null) {
        changeScope();
      }
    } else {
      void readDirectory(true);
    }
  });
  open.addEventListener("click", openNode);
  resolve.addEventListener("click", () => {
    void resolveOriginal();
  });
  key.addEventListener("input", controls);
  abandon.addEventListener("click", () => {
    pending = null;
    key.value = "";
    clearDetail();
    status.textContent =
      "已清除原键；原动作仍可能已完成，新动作需要重新明确选择。";
    controls();
  });
  document.addEventListener("visibilitychange", visibility);
  changeScope();

  /**
   * 业务作用：退出会话或页面时解除全部读取和显示权威，不持久保存凭据、正文或原键。
   * 参数说明: 无。
   * 返回：取消请求、清定时器与全部内容，迟到结果不再发布。
   */
  return function dispose() {
    alive = false;
    expandedCenters.clear();
    directoryController?.abort();
    directoryController = null;
    clearDetail();
    clearTimeout(timer);
    clearTimeout(expiry);
    proof = pending = null;
    key.value = "";
    document.removeEventListener("visibilitychange", visibility);
    root.replaceChildren();
  };
}

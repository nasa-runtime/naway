import { element, number } from "../core/dom.js";
import { request } from "../core/http.js";

const sources = {
  gateway: "网关响应",
  http_cache: "HTTP 缓存",
  upstream: "上游响应",
  unknown: "来源未知",
};

const results = {
  not_bound: "未绑定",
  disabled: "已停用",
  cancelled: "已取消",
  rejected_before_chain: "插件链前结束",
  completed: "已完成响应头裁决",
  cache_hit: "缓存命中",
  condition_not_matched: "条件未命中",
  continued: "已继续",
  revoked: "授权已撤销",
  timeout: "超时",
  capacity: "容量不足",
  unavailable: "依赖不可用",
  projection_failed: "投影失败",
  invalid: "认证未通过",
  invalid_reply: "结果不符合合同",
  allowed: "允许",
  denied: "拒绝",
  required_claim_denied: "身份属性不满足要求",
  credential_unavailable: "凭据不可用",
  admitted: "额度已受理",
  exhausted: "额度耗尽",
  signed: "已签名",
  responded: "已收到响应",
  not_sent: "未发送",
  uncertain: "提交后结果未知",
  not_reached: "未执行到此处",
  interrupted: "已中断",
  callback_failed: "入口执行失败",
  worker_exit: "进程退出",
  worker_channel: "进程通信失败",
  worker_start: "进程启动失败",
  restart_backoff: "正在等待重启",
  remote_transport: "远端通信失败",
  processor_failure: "处理器失败",
  unknown: "证据不完整",
};

const failures = {
  sampling: "等待首次报告",
  stale: "报告已过期",
  reporter_disabled: "未启用上报",
  identity_conflict: "启动身份冲突",
  node_denied: "节点未授权或审计不可用",
  trace_unsupported: "节点不支持轨迹查询",
  observation_changed: "节点状态已变化",
  view_expired: "观察已过期",
  query_busy: "节点正在读取其它证据",
  query_timeout: "节点未及时应答",
};

/**
 * 业务作用：分开展示步骤结论和真实投递顺序，缺少提交事实时不推断已发送。
 * 参数说明:
 * - `body`：当前请求的独立明细。
 * - `row`：同一启动身份下的单条轨迹。
 * - `phases`：宿主已识别的阶段名称。
 * 返回：填入计划、各步骤和逐次投递结果，省略不存在的阶段。
 */
function detail(body, row, phases) {
  const attempts =
    row.attempts == null
      ? "未观测到转发次数"
      : "转发尝试 " + row.attempts + " 次";
  body.append(
    element(
      "p",
      "配置代 " +
        row.generation +
        " · " +
        (sources[row.source] ?? "来源未知") +
        " · " +
        attempts +
        " · 预留 " +
        row.reservations +
        " 次",
    ),
    element("code", row.plan_sha256 ?? "没有绑定计划"),
  );
  if (row.truncated) {
    body.append(element("strong", "事件已截断。缺失部分无法判断是否执行。"));
  }
  const steps = element("ol", "", "plugin-steps");
  for (const step of [...row.steps, ...(row.disabled ?? [])]) {
    const item = element("li");
    item.append(
      element(
        "strong",
        (phases[step.phase] ?? step.phase) + " · " + step.binding,
      ),
      element("p", results[step.result] ?? "结果未知"),
    );
    if (step.installation) {
      item.append(
        element("p", step.installation + " / " + step.entry, "subtle"),
        element("code", step.artifact),
      );
    }
    steps.append(item);
  }
  if (steps.childElementCount) {
    body.append(element("h4", "绑定结论"), steps);
  }
  if (!row.events.length) {
    return;
  }
  const timeline = element("ol", "", "plugin-steps");
  for (const event of row.events) {
    const item = element("li");
    const label =
      { lease: "执行租约", quota: "额度判定", attempt: "上游投递" }[
        event.kind
      ] ??
      row.steps[event.position]?.binding ??
      "调用";
    const sent =
      event.kind === "attempt"
        ? event.dispatched
          ? "已提交"
          : "未提交"
        : event.kind === "binding"
          ? event.dispatched
            ? "已调用"
            : "未调用"
          : "";
    item.append(
      element(
        "strong",
        [event.attempt ? "尝试 " + event.attempt : "", label, event.target_ref]
          .filter(Boolean)
          .join(" · "),
      ),
      element(
        "p",
        [sent, results[event.result] ?? "结果未知"].filter(Boolean).join(" · "),
      ),
      element(
        "p",
        "开始于 +" +
          number(event.started_us, 0) +
          " μs · 耗时 " +
          number(event.elapsed_us, 0) +
          " μs",
        "subtle",
      ),
    );
    timeline.append(item);
  }
  body.append(element("h4", "事件与尝试"), timeline);
}

/**
 * 业务作用：把每次主动诊断限定在一个页面和一个授权域，取证超期后撤下全部原始轨迹。
 * 参数说明:
 * - `root`：本页独立的轨迹容器。
 * - `options`：已认证的 API 根路径、项目身份、启动编号、选定计划及视图控件。
 * 返回：离开页面时取消读取、关闭时钟并清空所有诊断数据的函数。
 */
export function traceLookup(root, options) {
  const { base, project, boot, nodeInventory, plan, button, field, phases } =
    options;
  const panel = element("section", "", "panel plugin-editor");
  const form = element("form", "", "plugin-form");
  const summary = element("p", "", "subtle");
  summary.setAttribute("role", "status");
  const output = element("section", "", "plugin-editor");
  const id = field(form, "内部请求号", element("input"));
  id.placeholder = "16 位小写十六进制";
  id.maxLength = 16;
  const digest = field(form, "计划摘要", element("input"));
  digest.maxLength = 71;
  digest.value = plan;
  digest.placeholder = "可从路由执行链复制";
  const node = nodeInventory
    ? field(form, "指定管理节点", element("input"))
    : null;
  if (node) {
    node.placeholder = "留空可按请求号查找候选";
    node.maxLength = 128;
  }
  const submit = element("button", "查询轨迹");
  submit.type = "submit";
  form.autocomplete = "off";
  const reset = button("清空", () => {
    form.reset();
    clear();
  });
  const controls = element("div", "", "monitor-toolbar");
  controls.append(submit, reset);
  form.append(controls);
  panel.append(
    element("h3", "定位请求"),
    element(
      "p",
      (project ? "工作区 " + project.id : "平台全部工作区") +
        " · 留空可查本机最近 16 条。查询会写入审计，最多回看 5 分钟。",
      "subtle",
    ),
    form,
    summary,
  );
  root.append(panel, output);
  let active = null;
  let timer = 0;
  let closed = false;

  /**
   * 业务作用：在条件改变或页面失效时收回旧数据的显示资格。
   * 参数说明: 无。
   * 返回：销毁旧结果并使迟到的响应失效。
   */
  function clear() {
    clearTimeout(timer);
    active?.abort();
    active = null;
    output.replaceChildren();
    summary.textContent = "";
    submit.disabled = false;
  }

  /**
   * 业务作用：按节点和启动身份分别展示匹配项，候选必须重新向原节点申请明细。
   * 参数说明:
   * - `page`：已授权节点的单独观察。
   * - `brief`：只含候选信息时不展开事件。
   * 返回：渲染单节点状态和所有匹配行，不跨启动合并。
   */
  function show(page, brief) {
    const group = element("section", "", "plugin-editor");
    const title = page.cluster_id + " / " + page.node_id;
    if (page.status === "unknown") {
      group.append(
        element(
          "p",
          title + " · " + (failures[page.reason] ?? "无法确认节点状态"),
          "subtle",
        ),
      );
      output.append(group);
      return;
    }
    group.append(
      element("h3", title + " · " + (brief ? "候选请求" : "请求明细")),
      element(
        "p",
        "启动 " + page.boot_id + " · 配置代 " + page.generation,
        "subtle",
      ),
    );
    if (!page.records.length) {
      group.append(
        element("p", "没有可见记录。可能已过期或未采集。", "subtle"),
      );
    }
    for (const row of page.records) {
      const name =
        row.proxy +
        " / " +
        row.route +
        " · " +
        (row.status ?? "未完成") +
        " · " +
        (results[row.result] ?? "未知");
      const scope = row.owner?.workspace ?? "平台";
      const info = element(
        "p",
        scope +
          " · " +
          new Date(row.observed_at_ms).toLocaleString("zh-CN") +
          " · " +
          number(row.duration_us, 0) +
          " μs",
        "subtle",
      );
      if (brief) {
        const card = element("div", "", "panel plugin-detail");
        card.append(
          element("strong", name),
          info,
          element("code", row.request_id),
          button("查看 " + page.node_id + " 的明细", () =>
            lookup({ page, row }),
          ),
        );
        group.append(card);
        continue;
      }
      const box = element("details", "", "panel");
      const body = element("div", "", "plugin-detail");
      body.append(info, element("code", "请求号 " + row.request_id));
      detail(body, row, phases);
      box.append(element("summary", name + " · " + row.request_id), body);
      box.open = page.records.length === 1;
      group.append(box);
    }
    if (page.more) {
      group.append(
        element(
          "p",
          "还有匹配项，请按内部请求号或计划摘要缩小范围。",
          "subtle",
        ),
      );
    }
    output.append(group);
  }

  /**
   * 业务作用：只在操作者主动选择后读取有期限的轨迹，精确明细绑定原始节点和启动编号。
   * 参数说明:
   * - `selected`：从候选中选出的原请求，省略时取当前表单的筛选条件。
   * 返回：成功时短时展示有权查看的观察，查询失败、失权或超时均不保留旧结果。
   */
  async function lookup(selected = null) {
    clear();
    const filter = new URLSearchParams();
    const requestId = selected?.row.request_id ?? id.value.trim();
    const planDigest = digest.value.trim();
    const target = selected ? "" : node?.value.trim();
    if (
      (requestId && !/^[a-f0-9]{16}$/.test(requestId)) ||
      (planDigest && !/^(?:sha256:)?[a-f0-9]{64}$/.test(planDigest)) ||
      (target && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target))
    ) {
      summary.textContent = "请核对请求号、计划摘要和节点标识的格式。";
      return;
    }
    if (requestId) {
      filter.set("request_id", requestId);
    }
    if (planDigest) {
      filter.set("plan_sha256", planDigest);
    }
    if (selected) {
      for (const key of ["cluster_id", "node_id", "boot_id"]) {
        filter.set(key, selected.page[key]);
      }
    }
    const path =
      base + (target ? "/nodes/" + encodeURIComponent(target) : "") + "/traces";
    const control = new AbortController();
    active = control;
    submit.disabled = true;
    summary.textContent = "正在核对轨迹权限和节点状态…";
    const start = performance.now();
    try {
      const { data } = await request(path + (filter.size ? "?" + filter : ""), {
        signal: control.signal,
      });
      if (closed || active !== control || document.hidden) {
        return;
      }
      // 本机重启或精确坐标变化时撤回原操作，不能在相同的页面下展示另一节点的记录。
      if (
        (data.scope === "local" && data.boot_id !== boot) ||
        (target && data.node_id !== target) ||
        (selected &&
          ["cluster_id", "node_id", "boot_id"].some(
            (key) => selected.page[key] !== data[key],
          ))
      ) {
        summary.textContent = "节点启动身份已变化，请刷新后重新查询。";
        return;
      }
      const pages = [data, ...(data.nodes ?? [])];
      let remaining = 300000;
      let count = 0;
      for (const page of pages) {
        if (page.status === "unknown") {
          continue;
        }
        // 采用服务器返回的剩余期限并扣除整段请求时间，浏览器本地时钟不能延长观察有效期。
        const server = Number(page.as_of_ms);
        if (page.scope === "management") {
          remaining = Math.min(remaining, page.expires_at_ms - server);
        }
        for (const row of page.records) {
          if (
            project &&
            (row.owner?.workspace !== project.id ||
              row.owner?.tenant !== project.tenant ||
              row.owner?.environment !== project.environment)
          ) {
            throw new Error("项目范围已变化");
          }
          remaining = Math.min(remaining, row.expires_at_ms - server);
          count += 1;
        }
      }
      const expire = () => {
        clear();
        summary.textContent = "本次观察已到期，请重新查询。";
      };
      const wait = remaining - (performance.now() - start);
      if (!Number.isFinite(wait) || wait <= 0) {
        expire();
        return;
      }
      timer = setTimeout(expire, wait);
      summary.textContent =
        "匹配 " +
        count +
        " 条 · " +
        pages.length +
        " 个节点。各节点分别列出，缺少记录时结果未知。";
      show(data, false);
      for (const page of data.nodes ?? []) {
        show(page, true);
      }
    } catch (error) {
      if (active === control && !closed) {
        clear();
        summary.textContent =
          {
            400: "查询条件无效，请检查填写的标识。",
            403: "没有本次诊断权限，或节点无法完成审计。",
            404: "未找到指定启动身份或节点不在当前范围。",
            409: "配置已变化，请刷新后重新查询。",
            429: "查询名额已满，请稍后再试。",
          }[error.status] ?? "未取得有效轨迹，请核对节点和审计状态。";
      }
    } finally {
      if (active === control) {
        active = null;
        submit.disabled = false;
      }
    }
  }
  form.addEventListener("input", clear);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    lookup();
  });
  if (plan) {
    lookup();
  }
  return () => {
    closed = true;
    clear();
    form.reset();
    root.replaceChildren();
  };
}

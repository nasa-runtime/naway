import { element } from "../core/dom.js";
import { request } from "../core/http.js";

const delivery = {
  external_pending: "外部审计待确认",
  external_confirmed: "外部审计已确认",
  local_pending: "本机审计待归档",
  local_confirmed: "本机审计已归档",
};

/**
 * 业务作用：展示撤权目标的完整边界，授权 ID 始终与工作区同时出现。
 * 参数说明:
 * - `target`：从授权清单或原操作收据取得的固定目标。
 * 返回：可直接作为可见文本的范围说明。
 */
function label(target) {
  switch (target.kind) {
    case "grant":
      return "授权 · " + target.workspace + " / " + target.grant;
    case "workspace":
      return "整个工作区 · " + target.workspace;
    case "artifact":
      return "全部工作区的制品 · " + target.artifact;
    case "publisher":
      return "整个发布域 · " + target.namespace;
    case "service":
      return "所有可访问服务的授权 · " + target.service;
    default:
      return "未知目标";
  }
}

/**
 * 业务作用：固定操作按钮为非表单提交，避免输入原因时按回车直接产生阻断。
 * 参数说明:
 * - `name`：展示给操作者的明确动作。
 * - `invoke`：本次允许的操作。
 * 返回：绑定单个动作的按钮。
 */
function action(name, invoke) {
  const node = element("button", name);
  node.type = "button";
  node.addEventListener("click", invoke);
  return node;
}

/**
 * 业务作用：提供独立于配置预检的本机及集群撤权入口，始终从原权威回读执行证据。
 * 参数说明:
 * - `header`：管理台的插件页头。
 * - `changed`：撤权被受理后作废原预检并刷新当前目录。
 * - `retire`：失去身份后清除本页私有信息。
 * - `base`：当前管理范围使用的固定插件接口。
 * 返回：在目录更新时核对权限，退出后取消网络等待并清除未发送内容。
 */
export function emergency(header, changed, retire, base) {
  const local = base + "/revocations";
  const cluster = local + "/cluster";
  let path = local;
  const panel = element("section", "", "plugin-emergency");
  const editor = element("div", "", "plugin-form");
  const output = element("div");
  const status = element("p", "", "subtle");
  status.setAttribute("role", "status");
  const target = element("select");
  target.setAttribute("aria-label", "紧急撤权目标");
  const reason = element("input");
  reason.setAttribute("aria-label", "撤权原因");
  reason.placeholder = "填写原因，记录只保留摘要";
  reason.maxLength = 160;
  const verify = element("input");
  verify.type = "checkbox";
  const mode = element("select");
  mode.setAttribute("aria-label", "撤权执行范围");
  for (const [value, text] of [
    ["local", "当前节点"],
    ["cluster", "集群目标节点"],
  ]) {
    const option = element("option", text);
    option.value = value;
    mode.append(option);
  }
  const title = element("strong");
  const hint = element("p", "", "subtle");
  const agreement = element("label");
  const confirm = element("span");
  agreement.append(verify, confirm);
  const id = element("input");
  id.setAttribute("aria-label", "撤权操作号");
  id.placeholder = "sha256:…";
  const history = element("div", "", "plugin-form");
  const chosen = element("code");
  const controls = element("div", "", "monitor-toolbar");
  const open = action("紧急撤权与回执", () => {
    panel.hidden = !panel.hidden;
    if (!panel.hidden) {
      query();
    }
  });
  let active = null;
  let frozen = null;
  let boot = null;
  let shared = false;
  let timer;
  let attempts = 0;
  const commit = action("确认紧急撤权", () => submit());
  const refresh = action("查询撤权进度", () => inspect(id.value.trim()));
  const recent = action("最近撤权操作", () => query());
  target.addEventListener("change", () => {
    verify.checked = false;
    chosen.textContent = target.value ? label(JSON.parse(target.value)) : "";
  });
  mode.addEventListener("change", () => {
    // 已发出的意图只能复查或以原身份重试，不允许在结果不明时改变发行范围。
    if (frozen || active || !shared) {
      mode.value = path === cluster ? "cluster" : "local";
      return;
    }
    scope(mode.value === "cluster");
    query();
  });
  editor.append(title, mode, hint, target, chosen, reason, agreement, commit);
  controls.append(id, refresh, recent);
  panel.append(editor, controls, status, output, history);
  open.hidden = true;
  panel.hidden = true;
  header.append(open, panel);

  /**
   * 业务作用：切换发行范围时清除先前的操作号、确认和目标，防止沿用本机确认发出集群操作。
   * 参数说明:
   * - `remote`：是否选择当前项目或平台获准的集群权威。
   * 返回：绑定唯一接口，清空旧回执并要求重新核对。
   */
  function scope(remote) {
    clearTimeout(timer);
    path = remote ? cluster : local;
    mode.value = remote ? "cluster" : "local";
    title.textContent = remote ? "集群紧急撤权" : "本机紧急撤权";
    hint.textContent = remote
      ? "按授权归属冻结目标节点。已发出的请求无法撤回，离线节点须逐台确认，未确认时请先隔离流量。"
      : "只影响当前节点。已发出的业务请求无法撤回。恢复须重新审阅并使用新的许可身份。";
    confirm.textContent = remote
      ? "我已核对目标，确认向集群提交不可撤销的阻断"
      : "我已核对目标，确认本机立即阻断且不能撤销";
    verify.checked = false;
    target.value = "";
    chosen.textContent = "";
    id.value = "";
    reason.value = "";
    history.replaceChildren();
    output.replaceChildren();
  }

  /**
   * 业务作用：展示原目标而非当前在线子集，领取许可、实际阻断和资源退出分别提供时间证据。
   * 参数说明:
   * - `item`：权威返回的同一操作与完整确认分母。
   * - `offset`：当前展示的首个节点位置。
   * 返回：按原节点顺序分页，缺失时间明确显示未知。
   */
  function progress(item, offset = 0) {
    const date = (value) =>
      value == null ? "未知" : new Date(value).toLocaleString();
    const total = item.target_count;
    const finished =
      item.fleet_coverage === "confirmed" && item.confirmed === total;
    const end = Math.min(offset + 12, total);
    output.replaceChildren(
      element("strong", label(item.target)),
      element(
        "p",
        `${finished ? "全部目标已确认" : "撤权待确认"} · 持久确认 ${item.confirmed} / ${total} · 已回收 ${item.reclaimed} / ${total}`,
      ),
      element(
        "p",
        `权威已提交 ${date(item.committed_at_ms)} · 域内顺序 ${item.sequence} · ${delivery[item.audit] ?? "审计状态未知"}`,
      ),
      element("code", item.operation_id),
    );
    const list = element("ol");
    list.start = offset + 1;
    for (const row of item.targets.slice(offset, end)) {
      const entry = element("li");
      const lease = row.last_lease_until_ms;
      const condition =
        row.confirmed_at_ms != null
          ? row.reclaimed_at_ms != null
            ? "已回收"
            : "已阻断，等待资源退出"
          : lease == null
            ? "无许可记录，阻断待确认"
            : lease <= item.observed_ms
              ? "上次许可已到期，阻断待确认"
              : "等待节点确认";
      const detail = element("details");
      detail.append(
        element("summary", row.node_id + " · " + condition),
        element(
          "p",
          "发现 " +
            date(row.detected_at_ms) +
            " · 阻断 " +
            date(row.blocked_at_ms),
        ),
        element(
          "p",
          "持久确认 " +
            date(row.confirmed_at_ms) +
            " · 回收 " +
            date(row.reclaimed_at_ms),
        ),
        element(
          "p",
          "最近联络 " +
            date(row.last_contact_ms) +
            " · 上次许可最迟截止 " +
            date(lease),
        ),
      );
      entry.append(detail);
      list.append(entry);
    }
    output.append(list);
    if (offset > 0) {
      output.append(action("上一组节点", () => progress(item, offset - 12)));
    }
    if (end < total) {
      output.append(action("下一组节点", () => progress(item, end)));
    }
  }

  /**
   * 业务作用：展示阻断与回收的独立证据，未收到的外送确认不能计为已完成。
   * 参数说明:
   * - `item`：后端的原始操作观察。
   * 返回：以同一操作号替换进度，不推断其它节点状态。
   */
  function show(item) {
    clearTimeout(timer);
    if (
      !item?.operation_id ||
      !item.target ||
      (path === cluster) !== (item.scope === "cluster")
    ) {
      throw new Error("撤权范围或回执标识不一致。");
    }
    id.value = item.operation_id;
    if (path === cluster) {
      if (
        !item.durable ||
        !Array.isArray(item.targets) ||
        !item.target_count ||
        item.targets.length !== item.target_count
      ) {
        throw new Error("集群回执缺少原目标证据。");
      }
      progress(item);
      // 只自动回读原操作，不重新发送写请求。展开明细、离开或切换范围后停止刷新。
      if (
        (item.confirmed < item.target_count ||
          item.reclaimed < item.target_count ||
          item.audit?.endsWith("_pending")) &&
        attempts < 12
      ) {
        attempts += 1;
        timer = setTimeout(() => {
          if (
            !active &&
            !frozen &&
            !panel.hidden &&
            id.value === item.operation_id &&
            path === cluster &&
            !output.querySelector("details[open]")
          ) {
            inspect(item.operation_id);
          }
        }, 1500);
      }
      return;
    }
    output.replaceChildren(
      element("strong", label(item.target)),
      element(
        "p",
        item.sequence == null
          ? "工作区操作 · " + item.operation_id
          : `本机水位 ${item.watermark} · 原操作顺序 ${item.sequence}`,
      ),
      element(
        "p",
        [
          item.blocked ? "已阻止新操作" : "阻断待确认",
          item.durable ? "已持久化" : "持久化待确认",
          item.resources_reclaimed
            ? "资源已回收"
            : `正在回收 · ${item.held} 个在途租约`,
          delivery[item.audit] ?? "审计状态未知",
        ].join(" · "),
      ),
      element("code", item.operation_id),
    );
  }

  /**
   * 业务作用：独占本页应急操作的网络等待，隐藏或身份失效后不使用迟到响应。
   * 参数说明:
   * - `invoke`：按固定路径查询或提交的回调。
   * - `submitting`：只有原写入的确定拒绝才能释放待核对意图。
   * 返回：更新本页状态，回执不明时只允许按原始身份重试。
   */
  async function run(invoke, submitting = false) {
    if (active || document.hidden || !boot) {
      return;
    }
    const controller = new AbortController();
    active = controller;
    panel.inert = true;
    status.textContent =
      path === cluster ? "正在核对集群记录…" : "正在核对本机记录…";
    try {
      await invoke(async (url, options = {}) => {
        const { data } = await request(url, {
          ...options,
          signal: controller.signal,
        });
        if (active !== controller || document.hidden) {
          throw new DOMException("页面已离开", "AbortError");
        }
        return data;
      });
    } catch (error) {
      if (active === controller) {
        if (error.status === 401 || error.status === 403) {
          retire();
          return;
        }
        if (submitting && [400, 404, 409, 413, 415].includes(error.status)) {
          frozen = null;
        }
        status.textContent = frozen
          ? "受理结果待核对，请查询最近操作或重试原操作。"
          : error.message;
      }
    } finally {
      if (active === controller) {
        active = null;
        panel.inert = false;
        for (const node of [mode, target, reason, verify]) {
          node.disabled = Boolean(frozen);
        }
        commit.textContent = frozen ? "重试原撤权操作" : "确认紧急撤权";
      }
    }
  }

  /**
   * 业务作用：以原操作号回读选定权威，不能使用查询动作重新发起撤权。
   * 参数说明:
   * - `value`：由本域权威产生的完整操作号。
   * 返回：只展示原操作的真实确认与回收进度。
   */
  function inspect(value) {
    if (!/^sha256:[0-9a-f]{64}$/.test(value)) {
      status.textContent = "请填写完整撤权操作号。";
      return;
    }
    run(async (get) => {
      const data = await get(path + "/" + value);
      show(data);
      status.textContent =
        path === cluster ? "已核对集群回执。" : "已取得原操作的本机进度。";
    });
  }

  /**
   * 业务作用：只从权威读取最近的应急记录，页面退出后也能找回原操作。
   * 参数说明: 无。
   * 返回：按后端顺序显示可查询的有限操作列表。
   */
  function query() {
    clearTimeout(timer);
    run(async (get) => {
      const data = await get(path);
      history.replaceChildren();
      for (const row of data.records) {
        if (path === cluster) {
          history.append(
            action("查看集群记录 · " + row.slice(7, 23), () => {
              attempts = 0;
              inspect(row);
            }),
          );
          continue;
        }
        history.append(
          action(
            (row.sequence == null
              ? "查看 · "
              : "查看 #" + row.sequence + " · ") + label(row.target),
            () => inspect(row.operation_id),
          ),
        );
      }
      status.textContent =
        path === cluster
          ? data.records.length
            ? "已列出最近的集群操作。"
            : "暂无集群撤权操作。"
          : data.records.length
            ? "已列出最近的本机操作。"
            : "暂无本机撤权操作。";
    });
  }

  /**
   * 业务作用：冻结发行路径、目标、原因及请求标识，回执不明时只能以原身份重试。
   * 参数说明: 无。
   * 返回：确认后清除本次输入、展示原操作号并使旧预检失效。
   */
  function submit() {
    if (!frozen && (!target.value || !reason.value.trim() || !verify.checked)) {
      status.textContent = "请选择目标，填写原因并确认不可撤销的范围。";
      return;
    }
    clearTimeout(timer);
    attempts = 0;
    run(async (get) => {
      frozen ??= {
        path,
        key: crypto.randomUUID(),
        body: JSON.stringify({
          target: JSON.parse(target.value),
          reason: reason.value.trim(),
        }),
      };
      const data = await get(frozen.path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": frozen.key,
        },
        body: frozen.body,
      });
      if (
        path !== frozen.path ||
        !data.operation_id ||
        (path === cluster ? !data.durable : !data.blocked)
      ) {
        throw new Error("撤权收据不完整。");
      }
      // 先核对完整回执才释放幂等键，解析失败与网络中断都保留原意图。
      show(data);
      frozen = null;
      verify.checked = false;
      reason.value = "";
      target.value = "";
      chosen.textContent = "";
      status.textContent =
        path === cluster
          ? "集群记录已提交，按原目标核对阻断和回收。"
          : "已取得本机阻断收据，可继续查询资源回收。";
      changed();
    }, true);
  }

  /**
   * 业务作用：撤下私有内容与提交身份，不将授权目标、请求键或原因保存到浏览器存储。
   * 参数说明: 无。
   * 返回：关闭表单并放弃原有网络观察。
   */
  function clear() {
    clearTimeout(timer);
    active?.abort();
    active = null;
    panel.inert = false;
    boot = null;
    shared = false;
    mode.hidden = true;
    scope(false);
    frozen = null;
    open.hidden = true;
    panel.hidden = true;
    output.replaceChildren();
    history.replaceChildren();
    target.replaceChildren();
    reason.value = "";
    id.value = "";
    chosen.textContent = "";
    status.textContent = "";
    verify.checked = false;
    for (const node of [mode, target, reason, verify]) {
      node.disabled = false;
    }
    commit.textContent = "确认紧急撤权";
  }

  /**
   * 业务作用：按服务器实际授权创建可见范围，默认不预选任何阻断目标。
   * 参数说明:
   * - `report`：本机同代的插件目录。
   * 返回：重建可选项，节点或权限变更时不沿用上次选择。
   */
  function update(report) {
    if (
      boot !== report.boot_id ||
      (shared && !report.capabilities.cluster_emergency) ||
      !report.grants ||
      !report.capabilities.emergency_kill
    ) {
      clear();
    }
    if (!report.grants || !report.capabilities.emergency_kill) {
      return;
    }
    boot = report.boot_id;
    shared = Boolean(report.capabilities.cluster_emergency);
    mode.hidden = !shared;
    open.hidden = false;
    if (frozen || active) {
      return;
    }
    const items = new Set();
    for (const grant of report.grants) {
      if (!grant.revoked) {
        items.add(
          JSON.stringify({
            kind: "grant",
            workspace: grant.workspace,
            grant: grant.id,
          }),
        );
        items.add(
          JSON.stringify({ kind: "workspace", workspace: grant.workspace }),
        );
        for (const service of report.owner ? [] : grant.services) {
          items.add(JSON.stringify({ kind: "service", service }));
        }
      }
    }
    for (const artifact of report.owner ? [] : (report.artifacts ?? [])) {
      items.add(
        JSON.stringify({ kind: "artifact", artifact: artifact.artifact }),
      );
      items.add(
        JSON.stringify({ kind: "publisher", namespace: artifact.namespace }),
      );
    }
    const placeholder = element("option", "选择准确的撤权范围");
    placeholder.value = "";
    target.replaceChildren(placeholder);
    for (const value of items) {
      const option = element("option", label(JSON.parse(value)));
      option.value = value;
      target.append(option);
    }
    chosen.textContent = "";
    verify.checked = false;
  }
  return { update, clear };
}

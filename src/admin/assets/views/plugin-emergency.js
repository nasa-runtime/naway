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
 * 业务作用：提供与配置草稿和预检队列分开的本机撤权入口及原操作查询。
 * 参数说明:
 * - `header`：管理台的插件页头。
 * - `changed`：本机已阻断后作废原预检并刷新当前目录。
 * - `retire`：失去身份后清除本页私有信息。
 * - `base`：当前管理范围使用的固定插件接口。
 * 返回：在目录更新时核对权限，退出后取消网络等待并清除未发送内容。
 */
export function emergency(header, changed, retire, base) {
  const path = base + "/revocations";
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
  const agreement = element(
    "label",
    "我已核对目标，确认本机立即阻断且不能撤销",
  );
  agreement.prepend(verify);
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
  const commit = action("确认紧急撤权", () => submit());
  const refresh = action("查询撤权进度", () => inspect(id.value.trim()));
  const recent = action("最近撤权操作", () => query());
  target.addEventListener("change", () => {
    verify.checked = false;
    chosen.textContent = target.value ? label(JSON.parse(target.value)) : "";
  });
  editor.append(
    element("strong", "本机紧急撤权"),
    element(
      "p",
      "只影响当前节点。已发出的业务请求无法撤回。恢复须重新审阅并使用新的许可身份。",
      "subtle",
    ),
    target,
    chosen,
    reason,
    agreement,
    commit,
  );
  controls.append(id, refresh, recent);
  panel.append(editor, controls, status, output, history);
  open.hidden = true;
  panel.hidden = true;
  header.append(open, panel);

  /**
   * 业务作用：展示阻断与回收的独立证据，未收到的外送确认不能计为已完成。
   * 参数说明:
   * - `item`：后端的原始操作观察。
   * 返回：以同一操作号替换进度，不推断其它节点状态。
   */
  function show(item) {
    id.value = item.operation_id;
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
   * 返回：更新本页状态，回执不明时只允许按原始身份重试。
   */
  async function run(invoke) {
    if (active || document.hidden || !boot) {
      return;
    }
    const controller = new AbortController();
    active = controller;
    panel.inert = true;
    status.textContent = "正在核对本机记录…";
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
        if ([400, 404, 409, 413, 415].includes(error.status)) {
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
        for (const node of [target, reason, verify]) {
          node.disabled = Boolean(frozen);
        }
        commit.textContent = frozen ? "重试原撤权操作" : "确认紧急撤权";
      }
    }
  }

  /**
   * 业务作用：以原操作号回读本机权威，不能使用查询动作重新发起撤权。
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
      status.textContent = "已取得原操作的本机进度。";
    });
  }

  /**
   * 业务作用：只从权威读取最近的应急记录，页面退出后也能找回原操作。
   * 参数说明: 无。
   * 返回：按后端顺序显示可查询的有限操作列表。
   */
  function query() {
    run(async (get) => {
      const data = await get(path);
      history.replaceChildren();
      for (const row of data.records) {
        history.append(
          action(
            (row.sequence == null
              ? "查看 · "
              : "查看 #" + row.sequence + " · ") + label(row.target),
            () => inspect(row.operation_id),
          ),
        );
      }
      status.textContent = data.records.length
        ? "已列出最近的本机操作。"
        : "暂无本机撤权操作。";
    });
  }

  /**
   * 业务作用：冻结目标、原因及一次性请求标识，服务端已受理时只允许回读。
   * 参数说明: 无。
   * 返回：确认后清除本次输入、展示原操作号并使旧预检失效。
   */
  function submit() {
    if (!frozen && (!target.value || !reason.value.trim() || !verify.checked)) {
      status.textContent = "请选择目标，填写原因并确认不可撤销的范围。";
      return;
    }
    run(async (get) => {
      frozen ??= {
        key: crypto.randomUUID(),
        body: JSON.stringify({
          target: JSON.parse(target.value),
          reason: reason.value.trim(),
        }),
      };
      const data = await get(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": frozen.key,
        },
        body: frozen.body,
      });
      if (!data.operation_id || !data.blocked) {
        throw new Error("撤权收据不完整。");
      }
      frozen = null;
      verify.checked = false;
      reason.value = "";
      target.value = "";
      chosen.textContent = "";
      show(data);
      status.textContent = "已取得本机阻断收据，可继续查询资源回收。";
      changed();
    });
  }

  /**
   * 业务作用：撤下私有内容与提交身份，不将授权目标、请求键或原因保存到浏览器存储。
   * 参数说明: 无。
   * 返回：关闭表单并放弃原有网络观察。
   */
  function clear() {
    active?.abort();
    active = null;
    panel.inert = false;
    boot = null;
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
    for (const node of [target, reason, verify]) {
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
      !report.grants ||
      !report.capabilities.emergency_kill
    ) {
      clear();
    }
    if (!report.grants || !report.capabilities.emergency_kill) {
      return;
    }
    boot = report.boot_id;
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

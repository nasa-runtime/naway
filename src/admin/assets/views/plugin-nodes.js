import { element, number } from "../core/dom.js";
import { request } from "../core/http.js";

const reasons = {
  sampling: "等待首次报告",
  stale: "报告已过期",
  unsupported: "节点没有插件上报能力",
  reporter_disabled: "节点未启用插件上报",
  receiver_disabled: "接收端未启用插件观察",
  receiver_unavailable: "接收端暂不可用",
  admin_only: "纯管理节点",
  query_unsupported: "节点不支持明细查询",
  scope_unconfirmed: "工作区权限范围待确认",
  identity_conflict: "同名节点启动身份冲突",
  evidence_unavailable: "尚未取得稳定证据",
  observation_changed: "取证期间节点状态发生变化",
  unknown_node: "管理端未登记该成员",
  query_timeout: "未在期限内收到节点明细",
};

const states = {
  unbound: "未挂载",
  disabled: "全部停用",
  enabled: "已准备",
  revoked: "已撤权",
  unavailable: "依赖不可用",
  mixed: "部分可用",
};

/**
 * 业务作用：逐条显示版本、计划和真实引用，避免把安装数或节点就绪当作逐路由的生效结果。
 * 参数说明:
 * - `row`：单个已核验的安装或排空槽位。
 * - `retired`：是否为仍持有租约的旧代。
 * 返回：只含本工作区事实的只读记录。
 */
function installation(row, retired) {
  const panel = element("details", "", "panel");
  const state = retired ? "旧代排空" : (states[row.state] ?? "未知");
  const heading =
    (row.id ?? row.installation) + " · " + row.plugin + " · " + state;
  const body = element("div", "", "plugin-detail");
  panel.append(element("summary", heading), body);
  body.append(element("p", "制品"), element("code", row.artifact));
  if (!retired) {
    body.append(
      element("p", row.runtime + " · 安装锁"),
      element("code", row.lock_digest),
      element("p", row.accepting ? "有已准备的入口" : "当前未确认接流"),
    );
  }
  const links = element("ol", "", "plugin-steps");
  for (const link of row.routes) {
    const item = element("li");
    item.append(
      element(
        "strong",
        link.proxy + " / " + link.route + " · " + (link.binding ?? row.binding),
      ),
    );
    if (!retired) {
      const status = !link.enabled
        ? "已停用"
        : link.revoked
          ? "已撤权"
          : link.prepared
            ? "已准备"
            : "依赖不可用";
      item.append(
        element(
          "p",
          link.phase +
            " / " +
            link.entry +
            " · " +
            status +
            (link.required ? " · 必需" : ""),
        ),
        element(
          "p",
          "本代调用 " +
            number(link.calls, 0) +
            " · 跳过 " +
            number(link.skipped, 0) +
            " · 拒绝 " +
            number(link.denied, 0) +
            " · 故障 " +
            number(link.errors, 0),
        ),
      );
    }
    item.append(
      element("p", "采样时持有 " + number(link.reservations, 0) + " 个请求"),
      element("code", link.plan_digest),
    );
    links.append(item);
  }
  body.append(links);
  return panel;
}

/**
 * 业务作用：把平台的节点摘要与项目可查询范围分开展示，只有显式点击才向远端申请明细。
 * 参数说明:
 * - `parent`：插件中心当前视图。
 * - `options`：固定管理路径、可见工作区、节点筛选和宿主按钮构造器。
 * 返回：取消当前查询、撤销过期计时并清理已读取证据的退出函数。
 */
export function nodeInventory(
  parent,
  { base, workspace, project, needle, button },
) {
  const panel = element("section", "", "panel plugin-editor");
  const tools = element("div", "", "monitor-toolbar");
  const summary = element("p", "", "subtle");
  summary.setAttribute("role", "status");
  const rows = element("div");
  const detail = element("section", "", "plugin-detail");
  const selector = element("input");
  selector.setAttribute("aria-label", "节点查询工作区");
  selector.value = workspace;
  selector.maxLength = 128;
  if (!project) {
    const label = element("label", "节点查询工作区");
    label.append(selector);
    tools.append(label);
  }
  tools.append(button("刷新节点摘要", refresh));
  panel.append(element("h2", "节点实装"), tools, summary, detail, rows);
  parent.append(panel);
  let active;
  let closed = false;
  let expiry;
  let expires = 0;
  let directory;

  /**
   * 业务作用：撤销原查询的显示资格，切换作用域和离开页面时清掉仍在传输的内容。
   * 参数说明: 无。
   * 返回：取消网络等待和既有的过期任务，页面中不再保留旧明细。
   */
  function clear() {
    active?.abort();
    active = null;
    clearTimeout(expiry);
    detail.replaceChildren();
    directory = null;
    expires = 0;
  }

  /**
   * 业务作用：只向仍处于同一次浏览操作的页面交付远端投影。
   * 参数说明:
   * - `url`：已编码作用域的只读地址。
   * 返回：当前响应及其本地请求起点。失权、超量或取消不会沿用之前的版本。
   */
  async function read(url) {
    active?.abort();
    const control = new AbortController();
    active = control;
    const start = performance.now();
    try {
      const { data } = await request(url, { signal: control.signal });
      if (
        !closed &&
        active === control &&
        !document.hidden &&
        data.scope === "management"
      ) {
        return { data, start };
      }
    } catch (error) {
      if (active !== control || closed) {
        return;
      }
      const failures = {
        403: "没有本次节点或项目的读取权限。",
        409: "清单已变更或过期，请重新读取。",
        413: "明细超出节点清单预算，未返回部分结果。",
        429: "该节点正处理其它读取，请稍后再试。",
      };
      clear();
      rows.replaceChildren();
      summary.textContent =
        failures[error.status] ?? "未取得节点证据，请刷新后重试。";
    }
  }

  /**
   * 业务作用：按控制端声明的剩余时间保守扣除本次网络耗时，翻页不能延长旧观察。
   * 参数说明:
   * - `remaining`：服务端本次响应中最短的剩余有效期。
   * - `start`：浏览器发起请求的单调时刻。
   * 返回：仍可展示时设定撤下时刻，已超时则立即清空当前事实。
   */
  function arm(remaining, start) {
    clearTimeout(expiry);
    const end = start + remaining;
    expires = expires ? Math.min(expires, end) : end;
    const wait = expires - performance.now();
    const expire = () => {
      clear();
      rows.replaceChildren();
      summary.textContent = "本次观察已过期，请刷新节点摘要。";
    };
    if (!Number.isFinite(wait) || wait <= 0) {
      expire();
      return false;
    }
    expiry = setTimeout(expire, wait);
    return true;
  }

  /**
   * 业务作用：首次读取时固定工作区和节点，续页只接受同一启动实例的同次采样。
   * 参数说明:
   * - `node`：从当前授权成员列表选中的节点 ID。
   * - `cursor`：服务端为同一工作区与视图签发的可选续页标记。
   * 返回：展示新的完整页面或明确的未知原因，不把集合缺页当成安装已不存在。
   */
  async function page(node, cursor) {
    const scope = selector.value.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(scope)) {
      summary.textContent = "请输入有效的工作区。";
      return;
    }
    if (!cursor) {
      clear();
      rows.replaceChildren();
    }
    const params = new URLSearchParams({ limit: "16" });
    if (!project) {
      params.set("workspace", scope);
    }
    if (cursor) {
      params.set("cursor", cursor);
    }
    summary.textContent = "正在读取 " + node + " 的 " + scope + " 安装清单。";
    detail.replaceChildren();
    const result = await read(
      base + "/nodes/" + encodeURIComponent(node) + "/installations?" + params,
    );
    if (!result) {
      return;
    }
    const { data, start } = result;
    if (
      data.status !== "observed" ||
      data.node !== node ||
      data.workspace !== scope
    ) {
      clear();
      summary.textContent = reasons[data.reason] ?? "本次节点观察无法确认。";
      return;
    }
    const identity = [
      data.boot_id,
      data.generation,
      data.sequence,
      data.view_digest,
      data.observed_at_ms,
    ].join("/");
    if (cursor && identity !== directory) {
      clear();
      summary.textContent = "清单读取条件已变化，请重新选择节点。";
      return;
    }
    if (!arm(data.expires_at_ms - data.as_of_ms, start)) {
      return;
    }
    directory = identity;
    const count = data.installations.length + data.draining.length;
    summary.textContent =
      node +
      " · " +
      scope +
      " · 配置代 " +
      data.generation +
      " · 观察序号 " +
      data.sequence;
    detail.append(
      element(
        "h3",
        data.total
          ? "显示 " +
              (data.offset + 1) +
              "–" +
              (data.offset + count) +
              " / " +
              data.total +
              " 条安装与排空记录"
          : "该工作区没有安装或排空记录",
      ),
      element(
        "p",
        "采样 " +
          new Date(data.observed_at_ms).toLocaleTimeString() +
          " · " +
          new Date(data.expires_at_ms).toLocaleTimeString() +
          " 到期 · " +
          (data.ready ? "节点就绪" : "节点未就绪"),
        "subtle",
      ),
    );
    if (!data.complete && data.next_cursor) {
      detail.append(button("下一页", () => page(node, data.next_cursor)));
    }
    for (const row of data.installations) {
      detail.append(installation(row, false));
    }
    for (const row of data.draining) {
      detail.append(installation(row, true));
    }
  }

  /**
   * 业务作用：按接收端给出的完整成员分母列出未知和可查节点，工作区视图不推断全机数量。
   * 参数说明: 无。
   * 返回：建立短期节点列表。过期后需重新取得摘要，旧版本和查询按钮一起撤下。
   */
  async function refresh() {
    clear();
    rows.replaceChildren();
    summary.textContent = "正在读取节点摘要。";
    const result = await read(base + "/nodes");
    if (!result) {
      return;
    }
    const { data, start } = result;
    const visible = data.nodes.filter((item) =>
      item.node.toLowerCase().includes(needle),
    );
    const known = visible.filter((item) =>
      ["observed", "queryable"].includes(item.status),
    );
    const remaining = Math.min(
      data.freshness_ms,
      ...known.map((item) => item.expires_at_ms - data.as_of_ms),
    );
    if (!arm(remaining, start)) {
      return;
    }
    summary.textContent =
      "已确认 " +
      known.length +
      " / " +
      visible.length +
      (project ? " 台节点可申请查询。" : " 台节点有新鲜摘要。");
    for (const item of visible) {
      const row = element("article", "", "plugin-detail");
      row.append(element("h3", item.node));
      if (item.status === "unknown") {
        row.append(
          element("p", reasons[item.reason] ?? "尚无新鲜观察", "subtle"),
        );
      } else if (item.evidence) {
        const e = item.evidence;
        row.append(
          element(
            "p",
            "配置代 " +
              item.generation +
              " · 安装 " +
              e.installations +
              " · 不可用绑定 " +
              e.unavailable_bindings +
              " · 排空绑定 " +
              e.draining_bindings +
              " · 撤权水位 " +
              e.revocation_watermark,
          ),
          element(
            "p",
            (item.ready ? "节点就绪" : "节点未就绪") +
              " · 启动 " +
              item.boot_id,
            "subtle",
          ),
          element("code", e.plan_digest),
        );
      }
      if (
        item.status === "queryable" ||
        item.evidence?.capabilities.inventory_query
      ) {
        row.append(
          button("查看 " + item.node + " 实装", () => page(item.node)),
        );
      }
      rows.append(row);
    }
  }
  selector.addEventListener("input", () => {
    clear();
    rows.replaceChildren();
    summary.textContent = "工作区已变化，请刷新节点摘要。";
  });
  refresh();
  return () => {
    closed = true;
    clear();
    rows.replaceChildren();
  };
}

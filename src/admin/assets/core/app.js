import { authenticate, request, secureOrigin } from "./http.js";
import { element } from "./dom.js";
import { mount as approvals } from "../views/approvals.js";
import { mount as plugins } from "../views/plugins.js";
import { mount as monitor } from "../views/monitor.js";
import { mount as nodes } from "../views/nodes.js";
import { mount as catalog } from "../views/catalog.js";
import { mount as operations } from "../views/operations.js";
import {
  mount as configuration,
  configurationPages,
} from "../views/configuration.js";
import { mount as routeTraffic } from "../views/routes.js";
import { mount as ingressProtection } from "../views/ingress.js";
import { mount as nodeConsole } from "../views/node_console.js";
import { mount as runtimeActions } from "../views/runtime_actions.js";
import { mount as streamTraffic } from "../views/streams.js";
import { mount as services } from "../views/services.js";
import { mount as consumers } from "../views/consumers.js";
import { mount as certificates } from "../views/certificates.js";
import { mount as materials } from "../views/materials.js";

const root = document.getElementById("view");
const loginForm = document.getElementById("login");
const notice = document.getElementById("notice");
let session = null;
let dispose = null;
let epoch = 0;

/**
 * 业务作用：读取后端返回的实际动作位，不能通过角色名推测权限。
 * 参数说明：
 * - `resource`：页面对应的固定资源域。
 * - `action`：当前操作的风险动作。
 * 返回：后端明确授权时为true。
 */
function allowed(resource, action = "read") {
  return session?.permissions?.[resource]?.includes(action) === true;
}

/**
 * 业务作用：筛选有独立插件权限的项目，平台提案与工作区委派不混用。
 * 参数说明:
 * - `view`：插件中心或复核队列。
 * 返回：仅包含当前主体在本页可用的项目，平台资格单独检查。
 */
function pluginProjects(view) {
  return (session?.workspaces ?? []).filter((project) => {
    const permissions = project.plugin_permissions ?? {};
    if (view === "plugins") {
      return permissions.plugins?.includes("read");
    }
    return permissions["plugin-reviews"]?.includes("read") || permissions.plugins?.includes("write");
  });
}

/**
 * 业务作用：将插件中心或审批队列切换到单一授权域，切换前销毁旧视图和未提交表单。
 * 参数说明:
 * - `view`：当前插件页面。
 * - `focus`：首次定位或跨页返回时保留的项目选择。
 * 返回：平台主体或只携带选定工作区权限的会话视图，不修改认证状态。
 */
function pluginSession(view, focus) {
  const platform = view === "plugins" ? allowed("plugins") : allowed("plugin-reviews") ||
    ["config", "sentinel", "consumers", "certs", "plugins"].some(resource => allowed(resource, "write"));
  const projects = pluginProjects(view);
  if (!projects.length) {
    return session;
  }
  const toolbar = element("div","","monitor-toolbar");
  const label = element("label","管理范围 ");
  const select = element("select");
  select.setAttribute("aria-label","管理范围");
  if (platform) {
    const option = element("option","平台授权");
    option.value = "";
    select.append(option);
  }
  for (const project of projects) {
    const option = element("option",[project.tenant,project.environment,project.id].join(" / "));
    option.value = project.id;
    select.append(option);
  }
  if (projects.some(item=>item.id===focus.project)) {
    select.value = focus.project;
  }
  select.addEventListener("change", () => {
    navigate(view,"",{project:select.value});
  });
  label.append(select);
  toolbar.append(label);
  root.append(toolbar);
  const selected=projects.find(item=>item.id===select.value);
  if (!selected) {
    return session;
  }
  return {
    ...session,
    pluginWorkspace:selected,
    permissions:selected.plugin_permissions,
  };
}

/**
 * 业务作用：根据部署的材料存储能力和当前主体权限开放证书材料入口。
 * 参数说明: 无。
 * 返回：存储已启用且主体有平台读取权限或工作区范围时为真。
 */
function materialsAvailable() {
  return (
    session?.operations?.materials_enabled === true &&
    (["certificate-proposals", "certs", "cluster"].every((resource) =>
      allowed(resource),
    ) || Boolean(session.workspaces?.length))
  );
}

/**
 * 业务作用：撤销旧视图、展开所属一级菜单，并按当前能力挂载选择的页面。
 * 参数说明：
 * - `name`：导航中的固定页面标识。
 * - `service`：从当前集群目录选中的逻辑服务，其他页面忽略。
 * - `focus`：路由或本机实例跳转时传递的显示范围，不携带授权。
 * 返回：页面只在授权后读取业务数据。
 */
function navigate(name, service = "", focus = {}) {
  dispose?.();
  dispose = null;
  root.replaceChildren();
  for (const group of document.querySelectorAll(".nav-group")) {
    group.removeAttribute("data-current");
  }
  for (const button of document.querySelectorAll("[data-view]")) {
    button.setAttribute(
      "aria-current",
      button.dataset.view === name ? "page" : "false",
    );
    if (button.dataset.view === name) {
      const group = button.closest(".nav-group");
      if (group) {
        group.open = true;
        group.dataset.current = "true";
      }
    }
  }
  if (
    Object.hasOwn(configurationPages, name) &&
    allowed(configurationPages[name].resource)
  ) {
    const page = configurationPages[name];
    document.getElementById("title").textContent = page.title;
    document.getElementById("subtitle").textContent =
      "原文编辑 · Nacos统一发布 · 节点订阅与收敛";
    dispose = configuration(root, session, name);
  } else if (
    (name === "sentinel-proposals" || name === "proxy-proposals") &&
    session.operations?.enabled &&
    (allowed(name === "sentinel-proposals" ? "sentinel" : "config") ||
      session.workspaces?.length)
  ) {
    document.getElementById("title").textContent =
      name === "sentinel-proposals" ? "Sentinel变更提案" : "代理变更提案";
    document.getElementById("subtitle").textContent =
      "完整原目标 · 双人审阅与共享执行";
    dispose = operations(
      root,
      session,
      name === "sentinel-proposals" ? "sentinel" : "gateway",
    );
  } else if (name === "plugins" && (allowed("plugins") || pluginProjects(name).length)) {
    document.getElementById("title").textContent = "插件中心";
    document.getElementById("subtitle").textContent =
      "本机签名制品、安装实例、路由执行顺序与独立复核";
    const chosen = pluginSession(name, focus);
    dispose = plugins(
      root,
      chosen,
      () => navigate("approvals", "", { project: chosen.pluginWorkspace?.id }),
      {
        ...focus,
        openProposal: (proposal, project) =>
          navigate("operations", "", {
            proposal,
            project,
          }),
      },
    );
  } else if (
    name === "approvals" &&
    (pluginProjects(name).length || allowed("plugin-reviews") ||
      ["config", "sentinel", "consumers", "certs", "plugins"].some((resource) =>
        allowed(resource, "write"),
      ))
  ) {
    document.getElementById("title").textContent = "配置审批队列";
    document.getElementById("subtitle").textContent =
      "固定候选摘要 · 独立复核 · 发布结果与集群收敛分开观察";
    dispose = approvals(root, pluginSession(name,focus));
  } else if (
    name === "operations" &&
    session.operations?.enabled &&
    (["config", "sentinel", "interface-guard"].some((resource) =>
      allowed(resource),
    ) ||
      session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "变更提案";
    document.getElementById("subtitle").textContent =
      "共享集群候选 · 双人审阅与集群执行";
    dispose = operations(root, session, "", focus);
  } else if (name === "materials" && materialsAvailable()) {
    document.getElementById("title").textContent = "证书材料";
    document.getElementById("subtitle").textContent =
      "完整原目标 · 双人审批、共享影响与实际交付";
    dispose = materials(root, session);
  } else if (
    name === "traffic" &&
    ((allowed("cluster") && allowed("routes")) || session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "路由实时流量";
    document.getElementById("subtitle").textContent =
      "集群与工作区 · 当前区间、完整覆盖与流结束事实";
    dispose = routeTraffic(root, session);
  } else if (
    name === "providers" &&
    (session.providers?.enabled || session.node_console?.sources) &&
    (allowed("config") || session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "配置来源";
    document.getElementById("subtitle").textContent =
      "集群或工作区 · 明确原节点、对象解释与不发布的候选校验";
    dispose = nodeConsole(root, session, "sources");
  } else if (
    name === "diagnostics" &&
    (session.diagnostics?.enabled || session.node_console?.diagnostics) &&
    (allowed("diagnostics") || allowed("diagnostics", "write"))
  ) {
    document.getElementById("title").textContent = "限时诊断";
    document.getElementById("subtitle").textContent =
      "明确原节点 · 双人复核、有限脱敏样本与原键核实";
    dispose = nodeConsole(root, session, "diagnostics");
  } else if (
    name === "runtime-actions" &&
    (allowed("acl", "emergency-kill") ||
      allowed("interface-guard", "emergency-kill") ||
      allowed("connections", "emergency-kill") ||
      allowed("cache", "write") ||
      (allowed("cluster") &&
        ["acl", "interface-guard", "connections", "cache"].some((resource) =>
          allowed(resource),
        )) ||
      (allowed("cache") && session.workspaces?.length))
  ) {
    document.getElementById("title").textContent = "运行态治理";
    document.getElementById("subtitle").textContent =
      "明确选择接入进程、集群或工作区 · 原条件、完整分母与持久事实";
    dispose = runtimeActions(root, session);
  } else if (
    name === "ingress" &&
    ((allowed("cluster") && allowed("interface-guard")) ||
      session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "HTTP入口防护";
    document.getElementById("subtitle").textContent =
      "集群与工作区 · 实际接入入口的静态与动态守卫拒绝";
    dispose = ingressProtection(root, session);
  } else if (
    name === "streams" &&
    ((allowed("cluster") && allowed("config")) || session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "监听器实时流量";
    document.getElementById("subtitle").textContent =
      "集群与工作区 · TCP / UDP 当前会话与本地交付事实";
    dispose = streamTraffic(root, session);
  } else if (
    name === "services" &&
    ((allowed("cluster") && allowed("upstreams")) || session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "服务实时状态";
    document.getElementById("subtitle").textContent =
      "集群与工作区 · 当前实例事实与完整节点覆盖";
    dispose = services(root, session, service);
  } else if (
    name === "consumers" &&
    ((allowed("cluster") && allowed("consumers")) || session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "集群消费者";
    document.getElementById("subtitle").textContent =
      "原生 API-Key 绑定 · 逐节点启用状态与完整覆盖";
    dispose = consumers(root, session);
  } else if (
    name === "certificates" &&
    ((allowed("cluster") && allowed("certs")) || session.workspaces?.length)
  ) {
    document.getElementById("title").textContent = "集群活动证书";
    document.getElementById("subtitle").textContent =
      "实际监听身份 · 当前有效期、授权门与逐节点差异";
    dispose = certificates(root, session);
  } else if (name === "nodes" && allowed("cluster")) {
    document.getElementById("title").textContent = "集群节点";
    document.getElementById("subtitle").textContent =
      "当前成员、部署角色、配置与就绪状态";
    dispose = nodes(
      root,
      session.plugin_boot_id,
      (boot) => navigate("plugins", "", { boot, installations: true }),
    );
  } else if (
    name === "catalog" &&
    allowed("cluster") &&
    ["routes", "config", "upstreams"].some((resource) => allowed(resource))
  ) {
    document.getElementById("title").textContent = "路由与入口";
    document.getElementById("subtitle").textContent =
      "集群对象分布 · 每个节点的实际配置目录";
    dispose = catalog(
      root,
      session.permissions,
      (id) => navigate("services", id),
      (target) => navigate("plugins", "", target),
    );
  } else if (name === "monitor" && allowed("cluster")) {
    document.getElementById("title").textContent = "实时监控";
    document.getElementById("subtitle").textContent =
      "当前运行状态 · 无监控历史";
    dispose = monitor(root);
  } else {
    document.getElementById("title").textContent = "当前管理能力";
    document.getElementById("subtitle").textContent =
      "权限由服务器判定，页面仅展示已授予的操作";
    const panel = element("section", "", "panel");
    panel.append(element("h2", session?.principal ?? "未登录"));
    for (const [resource, actions] of Object.entries(
      session?.permissions ?? {},
    )) {
      const line = element("div", "", "state-row");
      line.append(
        element("span", resource),
        element("strong", actions.length ? actions.join(" / ") : "无权限"),
      );
      panel.append(line);
    }
    if (!allowed("cluster")) {
      panel.prepend(
        element(
          "p",
          "当前主体没有平台监控读取权限。获准的工作区可在路由实时流量页面独立查看；其它进程级指标仍需要平台权限。",
          "subtle",
        ),
      );
    }
    root.append(panel);
  }
}

/**
 * 业务作用：清除内存凭据和全部授权内容，旧响应不再具有回填权限。
 * 参数说明: 无。
 * 返回：恢复登录状态，不写入任何浏览器存储。
 */
function logout() {
  epoch += 1;
  authenticate("");
  dispose?.();
  dispose = null;
  session = null;
  document.getElementById("navigation").inert = true;
  for (const button of document.querySelectorAll("[data-view]")) {
    button.disabled = false;
    button.hidden = false;
  }
  for (const group of document.querySelectorAll(".nav-group")) {
    group.hidden = false;
    group.removeAttribute("data-current");
  }
  root.replaceChildren();
  loginForm.reset();
  loginForm.hidden = false;
  document.getElementById("workspace").hidden = true;
  document.getElementById("principal").textContent = "未登录";
  document.getElementById("signout").hidden = true;
  document.getElementById("title").textContent = "Naway 管理台";
  document.getElementById("subtitle").textContent =
    "连接管理面，查看当前运行状态";
}

/**
 * 业务作用：在页面内存中建立Bearer或Basic会话，再读取真实权限合同。
 * 参数说明：
 * - `event`：登录表单提交事件。
 * 返回：认证成功后打开允许的页面，失败时保持登录表单且清除凭据。
 */
async function login(event) {
  event.preventDefault();
  if (!secureOrigin()) {
    notice.textContent = "远程管理需要 HTTPS；仅本机回环地址允许 HTTP。";
    return;
  }
  const mode = document.getElementById("auth-mode").value;
  const token = document.getElementById("token").value.trim();
  const user = document.getElementById("user").value;
  const password = document.getElementById("password").value;
  let credential = "";
  if (mode === "bearer" && token) {
    credential = `Bearer ${token}`;
  } else if (mode === "basic") {
    const bytes = new TextEncoder().encode(`${user}:${password}`);
    credential = `Basic ${btoa(Array.from(bytes, (value) => String.fromCharCode(value)).join(""))}`;
  }
  logout();
  const attempt = epoch;
  authenticate(credential);
  notice.textContent = "正在验证管理权限…";
  try {
    const { data } = await request("/api/session");
    if (attempt !== epoch) {
      return;
    }
    session = data;
    loginForm.hidden = true;
    document.getElementById("workspace").hidden = false;
    document.getElementById("principal").textContent =
      `${data.principal} · ${data.mode}`;
    document.getElementById("signout").hidden = false;
    document.getElementById("monitor-nav").disabled = !allowed("cluster");
    document.getElementById("traffic-nav").disabled = !(
      (allowed("cluster") && allowed("routes")) ||
      session.workspaces?.length
    );
    document.getElementById("streams-nav").disabled = !(
      (allowed("cluster") && allowed("config")) ||
      session.workspaces?.length
    );
    document.getElementById("ingress-nav").disabled = !(
      (allowed("cluster") && allowed("interface-guard")) ||
      session.workspaces?.length
    );
    document.getElementById("nodes-nav").disabled = !allowed("cluster");
    document.getElementById("configuration-nav").disabled = !allowed("config");
    document.getElementById("sentinel-nav").disabled = !allowed("sentinel");
    document.getElementById("proxy-configuration-nav").disabled =
      !allowed("config");
    for (const button of document.querySelectorAll("[data-view]")) {
      if (button.dataset.view === "plugins") {
        button.disabled = !allowed("plugins") && !pluginProjects("plugins").length;
      }
      if (Object.hasOwn(configurationPages, button.dataset.view)) {
        button.disabled = !allowed(
          configurationPages[button.dataset.view].resource,
        );
      }
      if (
        ["sentinel-proposals", "proxy-proposals"].includes(button.dataset.view)
      ) {
        button.disabled =
          !session.operations?.enabled ||
          !(
            allowed(
              button.dataset.view === "sentinel-proposals"
                ? "sentinel"
                : "config",
            ) || session.workspaces?.length
          );
      }
      if (button.dataset.view === "approvals") {
        button.disabled =
          !pluginProjects("approvals").length && !allowed("plugin-reviews") &&
          !["config", "sentinel", "consumers", "certs", "plugins"].some(
            (resource) => allowed(resource, "write"),
          );
      }
    }
    document.getElementById("runtime-actions-nav").disabled = !(
      allowed("acl", "emergency-kill") ||
      allowed("interface-guard", "emergency-kill") ||
      allowed("connections", "emergency-kill") ||
      allowed("cache", "write") ||
      (allowed("cluster") &&
        ["acl", "interface-guard", "connections", "cache"].some((resource) =>
          allowed(resource),
        )) ||
      (allowed("cache") && session.workspaces?.length)
    );
    document.getElementById("diagnostics-nav").disabled = !(
      (session.diagnostics?.enabled || session.node_console?.diagnostics) &&
      (allowed("diagnostics") || allowed("diagnostics", "write"))
    );
    document.getElementById("providers-nav").disabled = !(
      (session.providers?.enabled || session.node_console?.sources) &&
      (allowed("config") || session.workspaces?.length)
    );
    document.getElementById("services-nav").disabled = !(
      (allowed("cluster") && allowed("upstreams")) ||
      session.workspaces?.length
    );
    document.getElementById("consumers-nav").disabled = !(
      (allowed("cluster") && allowed("consumers")) ||
      session.workspaces?.length
    );
    document.getElementById("certificates-nav").disabled = !(
      (allowed("cluster") && allowed("certs")) ||
      session.workspaces?.length
    );
    document.getElementById("materials-nav").disabled = !materialsAvailable();
    document.getElementById("catalog-nav").disabled =
      !allowed("cluster") ||
      !["routes", "config", "upstreams"].some((resource) => allowed(resource));
    document.getElementById("operations-nav").disabled = !(
      session.operations?.enabled &&
      (["config", "sentinel", "interface-guard"].some((resource) =>
        allowed(resource),
      ) ||
        session.workspaces?.length)
    );
    // 服务器权限决定实际入口，整个一级分组无可用页面时一并撤下，避免导向无资格的空页。
    for (const button of document.querySelectorAll("[data-view]")) {
      button.hidden = button.disabled;
    }
    for (const group of document.querySelectorAll(".nav-group")) {
      group.hidden = ![...group.querySelectorAll("[data-view]")].some(
        (button) => !button.disabled,
      );
    }
    document.getElementById("navigation").inert = false;
    notice.textContent = "";
    const knownRoutes = {
      "/cluster": "nodes",
      "/catalog": "catalog",
      "/runtime-actions": "runtime-actions",
      "/certificate-proposals": "materials",
      "/operations": "operations",
      "/monitor": "monitor",
    };
    const requested =
      knownRoutes[location.pathname] ?? location.pathname.slice(1);
    const destination = [...document.querySelectorAll("[data-view]")].find(
      (button) => button.dataset.view === requested && !button.disabled,
    );
    navigate(
      destination ? requested : allowed("cluster") ? "monitor" : "system",
    );
  } catch (error) {
    if (attempt === epoch && error.name !== "AbortError") {
      logout();
      notice.textContent = error.message;
    }
  }
}

/**
 * 业务作用：按认证方式切换输入栏，隐藏栏中的凭据及时清空。
 * 参数说明: 无。
 * 返回：只保留当前选择的输入方式，不改变已登录主体。
 */
function authModeChanged() {
  const basic = document.getElementById("auth-mode").value === "basic";
  document.getElementById("bearer-fields").hidden = basic;
  document.getElementById("basic-fields").hidden = !basic;
  for (const id of ["token", "user", "password"]) {
    document.getElementById(id).value = "";
  }
}

/**
 * 业务作用：将固定导航事件路由到当前授权页面。
 * 参数说明：
 * - `event`：导航按钮点击。
 * 返回：切换视图并取消旧页请求。
 */
function navigation(event) {
  const button = event.target.closest("button[data-view]");
  if (button && session && !button.disabled) {
    navigate(button.dataset.view);
  }
}

/**
 * 业务作用：认证失效后清除已显示的敏感管理信息。
 * 参数说明: 无。
 * 返回：退出当前主体并给出重新认证提示。
 */
function unauthorized() {
  logout();
  notice.textContent = "认证已失效，请重新登录。";
}

loginForm.addEventListener("submit", login);
document
  .getElementById("auth-mode")
  .addEventListener("change", authModeChanged);
document.getElementById("signout").addEventListener("click", logout);
document.getElementById("navigation").addEventListener("click", navigation);
window.addEventListener("naway:unauthorized", unauthorized);
window.addEventListener("pagehide", logout);

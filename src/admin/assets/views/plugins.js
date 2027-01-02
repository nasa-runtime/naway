import { element, card, number } from "../core/dom.js";
import { request } from "../core/http.js";
import { library, grantEditor } from "./plugin-library.js";
import { emergency } from "./plugin-emergency.js";
import { nodeInventory } from "./plugin-nodes.js";
import { traceLookup } from "./plugin-traces.js";
import { simulations } from "./plugin-simulations.js";
import { releaseEditor } from "./plugin-release.js";

const phases = {
  request_headers: "请求头",
  route_matched: "路由匹配后",
  prepare: "候选准备",
  activate: "发布后通知",
  drain: "旧代排空",
  dispose: "旧代结束",
  request_body: "完整请求正文",
  response_body: "完整响应正文",
  request_body_stream: "流式请求正文",
  request_trailers: "请求尾部",
  cache_lookup: "查询公共缓存前",
  handle: "本地业务响应",
  select_upstream: "选择业务节点",
  cache_store: "写入公共缓存前",
  response_trailers: "响应尾部",
  response_body_stream: "流式响应正文",
  tls_client_hello: "TLS 握手选择",
  tls_established: "TLS 握手确认",
  discover: "目录声明",
  validate_config: "候选校验",
  ingress: "请求入口",
  before_route: "公开路由分组",
  select_route: "子路由选择",
  connection_open: "连接准入",
  stream_preread: "TCP 预读",
  stream_route: "TCP 选路",
  stream_close: "TCP 结束",
  connection_close: "连接释放",
  udp_session_open: "UDP 会话准入",
  udp_datagram: "UDP 数据报",
  udp_session_close: "UDP 会话结束",
  edge_subscribe: "Edge 订阅",
  edge_publish: "Edge 群发",
  edge_push: "Edge 单推",
  sse_event: "SSE 业务事件",
  stream_end: "SSE 事件流结束",
  ws_upgrade: "WebSocket 握手",
  ws_message_in: "上行 WebSocket 消息",
  ws_message_out: "下行 WebSocket 消息",
  ws_close: "WebSocket 会话结束",
  grpc_start: "开始 RPC",
  grpc_message_in: "上行 RPC 消息",
  grpc_message_out: "下行 RPC 消息",
  grpc_end: "RPC 终态",
  before_attempt: "每次回源前",
  attempt_result: "单次回源结果",
  on_error: "网关错误映射",
  complete: "请求终态",
  response_headers: "响应头",
  authenticate: "身份认证",
  authorize: "访问授权",
  admit: "准入",
  sign_attempt: "发送签名",
  rate_limit: "速率限制",
  queue_schedule: "排队调度",
  concurrency_acquire: "并发许可",
  circuit_acquire: "熔断准入",
  circuit_record: "最终尝试结算",
  fallback_select: "选择降级方案",
  operation_claim: "取得操作执行权",
  retry_decide: "重试裁决",
  seal_response: "响应封存",
  authorize_subrequest: "子请求授权",
  usage_settle: "用量结算",
  session_revalidate: "会话续权",
  route_pre_auth: "路由认证前准入",
  dependency_admit: "依赖调用准入",
  body_work_admit: "正文处理准入",
  tunnel_stream_admit: "隧道和子流准入",
  fanout_admit: "批量投递准入",
  delivery_grant: "分段交付许可",
  protocol_operation_admit: "协议操作准入",
  pressure_policy: "压力窗口策略",
  challenge_select: "挑战选择",
  cache_miss_admit: "缓存回源准入",
};
const reasons = {
  skip_method: "请求方法不匹配，跳过",
  skip_status: "响应状态不匹配，跳过",
  skip_path: "请求路径不匹配，跳过",
  needs_request_path: "缺少请求路径",
  needs_response_status: "等待实际响应状态",
  needs_execution: "条件满足，结果取决于实际调用",
  deny_revoked: "授权已撤销，拒绝",
  deny_required_method: "必需步骤无法覆盖该方法，拒绝",
  unreachable: "前序步骤拒绝，无法到达",
};

/**
 * 业务作用：构造只能由明确点击触发的操作按钮，避免表单回车直接登记提案。
 * 参数说明:
 * - `label`：按钮动作名称。
 * - `invoke`：视图当前允许的动作。
 * 返回：不会触发表单默认提交的按钮。
 */
function button(label, invoke) {
  const node = element("button", label);
  node.type = "button";
  node.addEventListener("click", invoke);
  return node;
}

/**
 * 业务作用：为插件字段绑定可读名称，字段和标签都不能解释为 HTML。
 * 参数说明:
 * - `parent`：字段所属的表单区域。
 * - `name`：业务字段名或固定页内标签。
 * - `node`：由宿主创建的控件。
 * 返回：挂载后的控件，供明确的操作收集值。
 */
function field(parent, name, node) {
  const label = element("label", name);
  node.setAttribute("aria-label", name);
  label.append(node);
  parent.append(label);
  return node;
}

/**
 * 业务作用：使用后端给出的有限选项，不允许页面自行拼接不受支持的枚举或目标。
 * 参数说明:
 * - `rows`：由值和可见名称构成的数组。
 * 返回：具有确定初始选项的下拉框。
 */
function choose(rows) {
  const select = element("select");
  for (const [value, title] of rows) {
    const item = element("option", title);
    item.value = value;
    select.append(item);
  }
  return select;
}

/**
 * 创建和分叉使用相同的选择条件。分叉默认原样继承，避免覆盖复合状态表达式。
 */
function headerCondition(parent, phase, previous) {
  const request = phase === "request_headers";
  if (!request && phase !== "response_headers") return () => ({});
  const fork = previous !== undefined;
  const all = request ? "全部路径" : "全部响应";
  const mode = field(
    parent,
    request ? "请求条件" : "响应条件",
    choose([
      ...(fork ? [["keep", "保留原条件"]] : []),
      ...(!fork || previous ? [["all", all]] : []),
      ...(request
        ? [["eq", "精确路径"], ["segment_prefix", "路径段前缀"]]
        : [["eq", "仅指定状态码"], ["range", "状态码范围（含两端）"]]),
    ]),
  );
  const start = field(parent, request ? "路径字面量" : "响应状态码或下限", element("input"));
  const end = request ? null : field(parent, "响应状态码上限", element("input"));
  if (request) {
    start.placeholder = "/public";
  } else {
    for (const input of [start, end]) {
      input.type = "number";
      input.min = "100";
      input.max = "599";
      input.step = "1";
    }
    start.value = "200";
    end.value = "299";
  }
  const update = () => {
    start.disabled = ["keep", "all"].includes(mode.value);
    if (end) end.disabled = mode.value !== "range";
  };
  update();
  mode.addEventListener("change", update);
  return () => {
    if (mode.value === "keep") return {};
    if (mode.value === "all") return fork && previous ? { clear_when: true } : {};
    if (request) {
      const path = start.value;
      if (!/^\/[A-Za-z0-9/_.~-]*$/.test(path) || path.includes("//")
          || path.split("/").some((segment) => segment === "." || segment === "..")
          || (mode.value === "segment_prefix" && path !== "/" && path.endsWith("/"))) {
        throw new Error("请输入规范的绝对路径。路径段前缀除根路径外不能以 / 结尾。");
      }
      return { when: { [mode.value]: ["request.path", path] } };
    }
    const numbers = (mode.value === "range" ? [start, end] : [start])
      .map((input) => Number(input.value));
    if (numbers.some((n) => !Number.isInteger(n) || n < 100 || n > 599)
        || (numbers.length === 2 && numbers[0] > numbers[1])) {
      throw new Error("状态码必须是 100 到 599 之间的整数，下限不能大于上限。");
    }
    return { when: { [mode.value]: ["response.status", ...numbers] } };
  };
}

/**
 * 业务作用：将已验证的封闭参数约束递归映射为平台自己的控件，不加载发布方脚本。
 * 参数说明:
 * - `parent`：当前参数所属表单。
 * - `schema`：已签名且由宿主验证的参数类型。
 * - `paths`：绑定覆盖允许的字段路径，安装级填写时不限制。
 * - `path`：当前对象的 JSON Pointer 前缀。
 * 返回：仅收集明确选中覆盖的字段，原配置敏感值不进入浏览器。
 */
function parameters(parent, schema, paths = null, path = "") {
  const readers = [];
  for (const [name, definition] of Object.entries(schema?.properties ?? {})) {
    const pointer =
      path + "/" + name.replaceAll("~", "~0").replaceAll("/", "~1");
    if (
      paths &&
      !paths.some(
        (item) =>
          item === pointer ||
          item.startsWith(pointer + "/") ||
          pointer.startsWith(item + "/"),
      )
    ) {
      continue;
    }
    if (definition.type === "object") {
      const collect = parameters(parent, definition, paths, pointer);
      readers.push([
        name,
        () => {
          const nested = collect();
          return Object.keys(nested).length ? nested : undefined;
        },
      ]);
      continue;
    }
    const wrapper = element("div", "", "plugin-parameter");
    const mark = element("input");
    mark.type = "checkbox";
    field(wrapper, "设置 " + pointer, mark);
    const choices =
      definition.enum ??
      (definition.type === "boolean"
        ? [true, false]
        : definition.type === "null"
          ? [null]
          : null);
    const control = choices
      ? choose(
          choices.map((value, index) => [String(index), JSON.stringify(value)]),
        )
      : element(definition.type === "array" ? "textarea" : "input");
    if (definition.type === "integer" || definition.type === "number") {
      control.type = "number";
      control.step = definition.type === "integer" ? "1" : "any";
      if (definition.minimum !== undefined) {
        control.min = String(definition.minimum);
      }
      if (definition.maximum !== undefined) {
        control.max = String(definition.maximum);
      }
    }
    if (definition.type === "string" && definition.maxLength !== undefined) {
      control.maxLength = definition.maxLength;
    }
    control.disabled = true;
    mark.addEventListener("change", () => {
      control.disabled = !mark.checked;
    });
    field(
      wrapper,
      definition.type === "array"
        ? pointer + " · JSON 数组"
        : pointer + " · " + definition.type,
      control,
    );
    parent.append(wrapper);
    readers.push([
      name,
      () => {
        if (!mark.checked) {
          return undefined;
        }
        if (choices) {
          return choices[Number(control.value)];
        }
        if (definition.type === "string") {
          return control.value;
        }
        const value = JSON.parse(control.value);
        if (definition.type === "integer" && !Number.isSafeInteger(value)) {
          throw new Error("请输入可精确表示的整数。");
        }
        return value;
      },
    ]);
  }
  return () => {
    const config = Object.create(null);
    for (const [name, reader] of readers) {
      const value = reader();
      if (value !== undefined) {
        config[name] = value;
      }
    }
    return config;
  };
}

/**
 * 业务作用：解释编译后的依赖和实际投影，只展示服务端允许交付的参数值。
 * 参数说明:
 * - `step`：与当前计划摘要一致的静态步骤。
 * 返回：包含执行顺序、运行条件和可展开参数来源的列表项。
 */
function explainStep(step) {
  const row = element("li");
  const layers = {
    package: "包默认值",
    installation: "实例值",
    binding: "绑定覆盖",
    effective: "入口投影",
  };
  row.append(
    element("strong", step.binding + " · " + (reasons[step.result] ?? "未知")),
    element(
      "p",
      `${phases[step.phase] ?? step.phase} · ${step.namespace}/${step.plugin} · ${step.entry} · 顺序值 ${step.order}`,
      "subtle",
    ),
  );
  if (step.grant) {
    row.append(element("p", `授权 ${step.grant} · ${step.timeout_ms} ms · ${step.when ? JSON.stringify(step.when) : "无条件"} · 写入头 ${step.write_headers?.join("、") || "无"}`, "subtle"));
  }
  for (const edge of step.inputs) {
    row.append(
      element(
        "p",
        `${edge.input} 依赖第 ${edge.position + 1} 步 ${edge.binding} 的 ${edge.output}，实际值待执行`,
      ),
    );
  }
  for (const item of step.parameters.fields) {
    const field = element("details");
    field.append(
      element(
        "summary",
        `${item.path} · 来源 ${layers[item.source] ?? "未知"}`,
      ),
    );
    if (item.visible) {
      for (const [name, label] of Object.entries(layers)) {
        const value = item.values[name];
        field.append(
          element("p", label, "subtle"),
          element(
            "code",
            value === undefined ? "未设置" : JSON.stringify(value),
          ),
        );
      }
    } else {
      field.append(
        element(
          "p",
          item.sources.map((source) => layers[source]).join(" → ") +
            " · 值未展示",
        ),
      );
    }
    row.append(field);
  }
  if (step.parameters.truncated) {
    row.append(element("p", "参数过多，仅列出前 256 项。", "subtle"));
  }
  return row;
}

/**
 * 业务作用：在明确的工作区内编辑插件动作，分开处理本机复核和共享集群提案。
 * 参数说明:
 * - `root`：当前控制台视图容器。
 * - `session`：认证主体和后端实际权限。
 * - `openReviews`：进入独立复核队列的导航动作。
 * - `focus`：可选的节点、路由定位信息与已保存提案的导航动作。
 * 返回：离开页面时取消读取、清除参数和过期草稿的清理函数。
 */
export function mount(root, session, openReviews, focus = {}) {
  const project = session.pluginWorkspace;
  const base = project
    ? "/api/workspaces/" + encodeURIComponent(project.id) + "/plugins"
    : "/api/plugins";
  const header = element("section", "", "panel");
  const toolbar = element("div", "", "monitor-toolbar");
  const refresh = button("刷新本机状态", load);
  const scope = element("select");
  scope.setAttribute("aria-label", "工作区");
  const query = element("input");
  query.type = "search";
  query.placeholder = "查找插件、绑定或路由";
  query.maxLength = 128;
  query.value = focus.route ?? "";
  query.setAttribute("aria-label", "查找插件、绑定或路由");
  const status = element("p", "正在读取本机执行计划。", "subtle");
  status.setAttribute("role", "status");
  const info = element("div", "", "metric-grid");
  const tabs = element("div", "", "monitor-toolbar");
  const packages = element("section", "", "panel plugin-editor");
  packages.hidden = true;
  const list = element("div", "", "plugin-list");
  const work = element("section", "", "panel plugin-editor");
  const preview = element("div", "", "plugin-preview");
  const controls = element("div", "", "monitor-toolbar");
  const form = element("div", "", "plugin-form");
  const queue = element("ol");
  const preflight = button("完整预检", () => inspect(false));
  const propose = button("提交独立复核", () => inspect(true));
  const clear = button("清空草稿", clearDraft);
  const receipt = element("div");
  const heading = element("h2", "变更草稿");
  const note = element(
    "p",
    "预检只核对声明、依赖与容量，不启动插件或写入配置。审批后主文档按两空格重新编码，原注释不保留。",
    "subtle",
  );
  controls.append(preflight, propose, clear);
  work.append(heading, note, form, queue, controls, preview);
  work.hidden = true;
  toolbar.append(refresh, scope, query);
  if (
    session.permissions?.["plugin-reviews"]?.includes("read") ||
    session.permissions?.plugins?.includes("write")
  ) {
    toolbar.append(button("查看审批队列", openReviews));
  }
  header.append(toolbar, status, receipt);
  const trial = element("section", "", "panel plugin-editor");
  trial.hidden = true;
  root.append(header, info, work, trial, tabs, packages, list);
  let active = null;
  let alive = true;
  let epoch = 0;
  let report = null;
  let closeNodes = null;
  let tracePlan = "";
  let selectedRoute = focus;
  let discardTrial = null;
  let context = null;
  let stack = [];
  let approvedPreview = null;
  let unresolved = false;
  let tab = focus.installations ? "installations" : "routes";
  const release = releaseEditor({
    session,
    base,
    button,
    run,
    open: focus.openProposal,
    workspace: () => scope.value,
    actions: () => stack.map((item) => item.action),
    status,
  });
  work.append(release.root);
  const urgent = emergency(
    header,
    () => {
      // 紧急阻断不能排在普通预检之后，切换页面代以作废旧候选和迟到的读取响应。
      epoch += 1;
      active?.abort();
      active = null;
      load();
    },
    retire,
    base,
  );

  /**
   * 业务作用：按当前授权和集群能力开放草稿编辑，独立复核由共享提案负责，不依赖本机审批队列。
   * 参数说明: 无。
   * 返回：有节点清单和插件编写资格时允许选择目标，冻结前仍须向服务端核实领域权限。
   */
  function canPublish() {
    return !!(
      report?.unified &&
      report.capabilities.node_inventory &&
      report.capabilities.explain &&
      session.permissions.plugins?.includes("write") &&
      session.operations?.plugin_proposals &&
      focus.openProposal
    );
  }

  /**
   * 业务作用：按实际可用的交付渠道决定是否允许编辑本机目录中的插件动作。
   * 参数说明: 无。
   * 返回：任一渠道可用且原提交已核实时允许编辑，单机提交仍需单独检验本机能力。
   */
  function canDraft() {
    return (
      !unresolved && (report?.capabilities.reviewed_writes || canPublish())
    );
  }

  /**
   * 业务作用：按页面代和预检结果控制操作资格，迟到响应不能重新开放旧提案。
   * 参数说明: 无。
   * 返回：在途请求、失效上下文或未确认提交期间关闭对应动作。
   */
  function lock() {
    const pending = Boolean(active) || !alive || document.hidden;
    const sealed = release.pending() || release.submitted();
    release.lock(pending, !unresolved && !!stack.length && canPublish());
    // 避免集群入口在未启用单机双人审批时请求本机写通道。
    preflight.hidden = propose.hidden = !report?.capabilities.reviewed_writes;
    refresh.disabled = pending || release.pending();
    scope.disabled =
      pending || !report || Boolean(project) || release.pending();
    query.disabled = pending || !report;
    tabs.inert = pending;
    packages.inert = pending;
    list.inert = pending || sealed;
    form.inert = pending || sealed;
    queue.inert = pending || sealed;
    preflight.disabled = pending || unresolved || sealed || !stack.length;
    propose.disabled =
      pending || unresolved || sealed || !approvedPreview?.can_submit;
    clear.disabled = pending || unresolved || release.pending();
  }

  /**
   * 业务作用：撤销草稿的提交权并清空所有表单值，不保留原文或会话外数据。
   * 参数说明: 无。
   * 返回：当前预检和作用域作废，已经登记的提案保持不变。
   */
  function clearDraft() {
    closeTrial();
    release.reset();
    stack = [];
    approvedPreview = null;
    context = null;
    queue.replaceChildren();
    preview.replaceChildren();
    form.replaceChildren();
    work.hidden = true;
    lock();
  }

  /**
   * 业务作用：退出或隐藏页面时终止旧请求并撤下所有私有数据。
   * 参数说明: 无。
   * 返回：已发送的操作仅由服务端收据确认，页面不自动重发。
   */
  function retire() {
    epoch += 1;
    tracePlan = "";
    active?.abort();
    active = null;
    report = null;
    closeNodes?.();
    closeNodes = null;
    urgent.clear();
    query.value = "";
    scope.replaceChildren();
    info.replaceChildren();
    list.replaceChildren();
    packages.replaceChildren();
    packages.hidden = true;
    tabs.replaceChildren();
    receipt.replaceChildren();
    clearDraft();
    status.textContent = "当前视图已清空。请重新读取本机状态。";
  }

  /**
   * 业务作用：串行化本页所有管理调用，换代或权限丢失立即清除上一份投影。
   * 参数说明:
   * - `action`：使用取消信号及受代次保护的请求函数执行的操作。
   * 返回：只允许当前可见页面渲染同代结果，失败时保留必要的人工核对提示。
   */
  async function run(action) {
    if (!alive || document.hidden || active) {
      return;
    }
    const generation = epoch;
    const controller = new AbortController();
    active = controller;
    lock();
    try {
      await action(async (path, options = {}) => {
        const { data } = await request(path, {
          ...options,
          signal: controller.signal,
        });
        if (!alive || generation !== epoch || document.hidden) {
          throw new DOMException("已离开页面", "AbortError");
        }
        return data;
      });
    } catch (error) {
      if (alive && generation === epoch) {
        if ([401, 403, 412].includes(error.status)) {
          retire();
        }
        status.textContent = unresolved
          ? "提交结果尚未确认，请先在审批队列核对原记录。"
          : error.message;
      }
    } finally {
      if (generation === epoch && alive) {
        active = null;
        lock();
      }
    }
  }

  /**
   * 业务作用：以当前本机权限加载目录和实时计数，跨节点跳转时核对进程启动身份。
   * 参数说明: 无。
   * 返回：重建作用域和只读视图，既有草稿失去提交资格。
   */
  function load() {
    const previous = scope.value || focus.workspace;
    if (closeNodes) {
      closeNodes();
      closeNodes = null;
      list.replaceChildren();
    }
    clearDraft();
    return run(async (fetchData) => {
      const data = await fetchData(base);
      if (
        data.scope !== "local" ||
        (project &&
          (data.owner?.workspace !== project.id ||
            data.owner.tenant !== project.tenant ||
            data.owner.environment !== project.environment)) ||
        (focus.boot && data.boot_id !== focus.boot)
      ) {
        retire();
        status.textContent = "该节点与本机启动身份不同，未展示其他节点的实例。";
        return;
      }
      report = data;
      urgent.update(data);
      const workspaces = new Set([project?.id ?? "platform"]);
      for (const field of ["installations", "bindings", "grants", "routes"]) {
        for (const item of report[field] ?? []) {
          workspaces.add(item.workspace);
        }
      }
      scope.replaceChildren();
      for (const name of [...workspaces].sort()) {
        const item = element("option", name);
        item.value = name;
        scope.append(item);
      }
      if (workspaces.has(previous)) {
        scope.value = previous;
      }
      if (!data.unified) {
        status.textContent =
          "当前配置尚未使用 schema_version 5，统一插件不可编辑。";
      } else {
        const nativeStatus = data.capabilities.native
          ? "支持原生预检"
          : data.capabilities.native_compiled
            ? "本机原生平台不匹配"
            : "原生执行器未编译";
        const channels = [];
        if (data.capabilities.reviewed_writes) {
          channels.push("单机双人复核");
        }
        if (canPublish()) {
          channels.push("集群提案");
        }
        const wasm = Object.keys(data.capabilities.wasm_protocols ?? {}).length > 0;
        const https = Boolean(data.capabilities.http_protocols?.["naway.processor/v1"]);
        status.textContent = [
          `本机配置代 ${data.generation}`,
          `Lua 进程${data.capabilities.lua ? "可用" : "未编译"}`,
          `Wasm 进程${wasm ? "已编译" : "未编译"}`,
          `gRPC 处理器${data.capabilities.grpc ? "可用" : "未编译"}`,
          `HTTPS 裁决${https ? "已编译" : "未编译"}`,
          nativeStatus,
          channels.join(" · ") || "当前仅查看",
        ].join(" · ");
      }
      if (data.revocation_watermark) {
        status.textContent += " · 本机撤权水位 " + data.revocation_watermark;
      }
      if (data.revocation_sync) {
        const sync = data.revocation_sync;
        status.textContent +=
          " · 集群撤权位置 " +
          sync.position +
          " · " +
          (sync.status === "leased"
            ? "许可截止 " + new Date(sync.lease_until_ms).toLocaleTimeString()
            : sync.status === "catching_up"
              ? "正在追赶至 " + sync.snapshot_end
              : sync.status === "recovering"
                ? "同步完成，等待执行器和原发布确认"
                : "等待同步，插件暂停接流");
      }
      if (data.publication_blocked) {
        status.textContent += " · 原发布计划与当前许可不一致，仅允许管理恢复";
      }
      if (unresolved) {
        status.textContent += " · 上次提案回执待核实，请查看审批队列。";
      }
      render();
    });
  }

  /**
   * 业务作用：显示待修改对象的顺序，改变任何意图立即撤销原预检。
   * 参数说明: 无。
   * 返回：本地待办清单只显示动作和业务标识。
   */
  function draftList() {
    closeTrial();
    // 每次编辑都使原集群引用失效，不能把新动作和旧基线的摘要组合后提交。
    release.reset();
    work.hidden = false;
    approvedPreview = null;
    context = null;
    preview.replaceChildren();
    queue.replaceChildren();
    stack.forEach(({ label }, index) => {
      const row = element("li", label + " ");
      row.append(
        button("移除", () => {
          stack.splice(index, 1);
          draftList();
        }),
      );
      queue.append(row);
    });
    lock();
  }

  /**
   * 业务作用：把明确选定的用户意图加入本地草稿，分开编辑、预检和提交。
   * 参数说明:
   * - `label`：动作和目标对象的显示名称。
   * - `make`：只读取平台表单选中的字段。
   * 返回：加入成功后清空编辑框，格式错误时保留待改输入。
   */
  function enqueue(label, make) {
    if (active || !canDraft() || release.pending() || release.submitted()) {
      return;
    }
    try {
      if (stack.length >= 64) {
        throw new Error("一次最多提交 64 项操作。");
      }
      stack.push({ label, action: make() });
      form.replaceChildren();
      draftList();
      work.scrollIntoView?.({ block: "nearest" });
    } catch (error) {
      status.textContent = error.message;
    }
  }

  /**
   * 业务作用：由服务器重放同一组意图和原文基线，确认后只创建待复核记录。
   * 参数说明:
   * - `commit`：仅显式提交按钮可传入真。
   * 返回：预检显示实际变化，受理显示唯一提案 ID，未知结果不自动重发。
   */
  function inspect(commit) {
    if (
      !stack.length ||
      unresolved ||
      !report?.capabilities.reviewed_writes ||
      release.pending() ||
      release.submitted() ||
      (commit && !approvedPreview?.can_submit)
    ) {
      return;
    }
    return run(async (fetchData) => {
      if (!commit) {
        closeTrial();
        approvedPreview = null;
        preview.replaceChildren();
        context = await fetchData(base + "/drafts/context");
      }
      if (
        context.generation !== report.generation ||
        context.etag !== report.etag ||
        Date.now() >= context.expires_at_ms
      ) {
        clearDraft();
        throw new Error("当前配置代或预检上下文已过期，请刷新后重新选择。");
      }
      const body = {
        context_id: context.context_id,
        workspace: scope.value,
        actions: stack.map((item) => item.action),
      };
      const headers = {
        "Content-Type": "application/json",
        "If-Match": context.etag,
      };
      if (commit) {
        headers["Idempotency-Key"] = crypto.randomUUID();
        body.preview_digest = approvedPreview.preview_digest;
        unresolved = true;
      }
      const data = await fetchData(base + (commit ? "/drafts" : "/preflight"), {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      });
      if (commit) {
        if (
          data.status !== "awaiting_approval" ||
          !data.change_id ||
          data.applied !== false
        ) {
          throw new Error("提案回执不完整。");
        }
        unresolved = false;
        clearDraft();
        receipt.replaceChildren(
          element(
            "p",
            `提案 ${data.change_id} 等待独立复核，当前配置尚未改变。`,
          ),
          element("code", data.candidate_etag),
        );
        return;
      }
      if (
        data.scope !== "local" ||
        data.applied !== false ||
        !data.preview_digest ||
        data.generation !== context.generation
      ) {
        throw new Error("预检与原配置代不一致。");
      }
      approvedPreview = data;
      const entries = element("ul");
      for (const item of data.changes) {
        const path = [item.workspace, item.proxy, item.id]
          .filter(Boolean)
          .join("/");
        const version = [item.previous_plugin, item.next_plugin]
          .filter(Boolean)
          .join(" → ");
        entries.append(
          element("li", `${item.change} · ${item.kind} · ${path} ${version}`),
        );
      }
      preview.replaceChildren(
        element("h3", "本机预检通过"),
        element(
          "p",
          "静态检查已完成。执行器启动与远端握手将在独立复核通过后验证。",
        ),
        entries,
        element(
          "p",
          data.can_submit
            ? "请核对差异后提交。需另一名授权人员复核。"
            : "当前身份不具备全部变更权限。",
          "subtle",
        ),
      );
      if (data.binding_ids?.length) {
        preview.append(
          element("p", "新绑定 ID · " + data.binding_ids.join("、")),
        );
      }
      for (const plan of data.trial_plans ?? []) {
        const item = rows("routes").find(
          (route) => route.proxy === plan.proxy && route.route === plan.route,
        ) ?? {
          proxy: plan.proxy,
          route: plan.route,
          workspace: scope.value,
          plan_digest: plan.baseline,
          steps: [],
        };
        preview.append(
          button(`对比草稿 · ${item.proxy} / ${item.route}`, () =>
            openTrial(item),
          ),
        );
      }
    });
  }

  /**
   * 业务作用：按工作区关联目录对象，避免同名实例、绑定或授权互相覆盖。
   * 参数说明:
   * - `section`：后端返回的声明分类。
   * 返回：当前归属下的可见记录，未授权目录保持空列表。
   */
  function rows(section) {
    return (report[section] ?? []).filter(
      (item) => section === "artifacts" || item.workspace === scope.value,
    );
  }

  /**
   * 业务作用：草稿、配置代或工作区离开当前上下文时清除试算结果。
   * 参数说明: 无。
   * 返回：中止读取并移除样本，不将关闭页面当成服务端已取消。
   */
  function closeTrial() {
    discardTrial?.();
    discardTrial = null;
  }

  /**
   * 业务作用：只把与当前基线完全一致的已预检草稿交给试跑面板。
   * 参数说明:
   * - `item`：从实际路由或预检差异选中的计划。
   * 返回：打开当前工作区内的试算入口，无有效候选时仅可运行活动版。
   */
  function openTrial(item) {
    closeTrial();
    const plans = approvedPreview?.trial_plans ?? [];
    const changed = plans.find(
      (row) =>
        row.proxy === item.proxy &&
        row.route === item.route &&
        row.baseline === item.plan_digest,
    );
    const draft =
      changed && context
        ? {
            plans,
            digest: changed.candidate,
            etag: context.etag,
            intent: {
              workspace: item.workspace,
              context_id: context.context_id,
              actions: stack.map(({ action }) => action),
              preview_digest: approvedPreview.preview_digest,
            },
          }
        : null;
    discardTrial = simulations(trial, {
      base,
      item,
      generation: report.generation,
      draft,
      button,
      field,
      explainStep,
      close: closeTrial,
    });
  }

  /**
   * 业务作用：在当前视图上打开单个对象的编辑区，未加入草稿的输入不参与预检。
   * 参数说明:
   * - `title`：当前编辑意图和对象。
   * - `build`：创建受限字段并提供意图收集函数。
   * 返回：可加入本地草稿的表单。
   */
  function edit(title, build) {
    form.replaceChildren(element("h3", title));
    const make = build(form);
    form.append(button("加入草稿", () => enqueue(title, make)));
    work.hidden = false;
    work.scrollIntoView?.({ block: "nearest" });
  }

  /**
   * 业务作用：只展示目标摘要已获得授权的服务引用，不能在界面上临时输入网络地址。
   * 参数说明:
   * - `container`：当前版本的编辑区域。
   * - `version`：已登记的目标制品。
   * 返回：选中的服务控件，本地运行方式不产生远端字段。
   */
  function serviceChoice(container, version) {
    if (!["grpc", "http"].includes(version.runtime.kind)) {
      return undefined;
    }
    const services = new Set(
      rows("grants")
        .filter(
          (grant) => !grant.revoked && grant.artifact === version.artifact,
        )
        .flatMap((grant) => grant.services ?? []),
    );
    return field(
      container,
      "处理器服务",
      choose([
        ["", "请选择已批准的服务"],
        ...[...services].sort().map((name) => [name, name]),
      ]),
    );
  }

  /**
   * 业务作用：原生安装只接受平台固定的隔离档和有限进程数，变更版本重新选择执行额度。
   * 参数说明:
   * - `container`：当前安装或切换版本的表单。
   * - `version`：目标签名制品。
   * 返回：仅原生执行器收集隔离档与规模，授权交集由节点预检确认。
   */
  function nativeChoice(container, version) {
    if (version.runtime.kind !== "native") {
      return undefined;
    }
    container.append(
      element(
        "p",
        "隔离档 native-local-v1 · 每个启用绑定至少独占一个进程。正式启用前需取得原生执行和握手授权。",
        "subtle",
      ),
    );
    const workers = field(
      container,
      "安装进程数",
      choose(
        Array.from({ length: 16 }, (_, index) => [
          String(index + 1),
          String(index + 1),
        ]),
      ),
    );
    return () => ({
      isolation_profile: "native-local-v1",
      workers: Number(workers.value),
    });
  }

  /**
   * 业务作用：以当前节点报告的运行能力限制本地安装以及候选换版入口。
   * 参数说明:
   * - `version`：管理目录中实际选择的签名制品。
   * 返回：本地原生平台或确切 Wasm 协议具备时开放入口，具体授权仍由预检核实。
   */
  function supportsInstallation(version) {
    const runtime = version.runtime;
    if (runtime.kind === "native") {
      return report.capabilities.native;
    }
    if (runtime.kind === "wasm") {
      return Object.hasOwn(
        report.capabilities.wasm_protocols ?? {},
        runtime.protocol,
      );
    }
    return true;
  }

  /**
   * 业务作用：对已登记包选择安装参数和同一版本的授权，不接受文件路径。
   * 参数说明:
   * - `version`：已验签的完整制品锁和字段约束。
   * 返回：只加入安装声明，不产生路由引用或流量。
   */
  function install(version) {
    edit("安装 " + version.plugin, (container) => {
      const id = field(container, "实例 ID", element("input"));
      id.maxLength = 128;
      const service = serviceChoice(container, version);
      const native = nativeChoice(container, version);
      const checks = [];
      for (const grant of rows("grants").filter(
        (item) => item.artifact === version.artifact && !item.revoked,
      )) {
        const checkbox = element("input");
        checkbox.type = "checkbox";
        field(
          container,
          `${grant.id} · ${grant.phase} / ${grant.entry}`,
          checkbox,
        );
        checks.push([grant.id, checkbox]);
      }
      const collect = parameters(container, version.schema);
      return () => ({
        operation: "install",
        id: id.value.trim(),
        artifact: version.artifact,
        service_ref: service?.value,
        native: native?.(),
        grants: checks.filter(([, box]) => box.checked).map(([name]) => name),
        config: collect(),
      });
    });
  }

  /**
   * 业务作用：限定同名插件与发布方的版本切换，每个旧授权都需显式指定目标版本的许可。
   * 参数说明:
   * - `item`：当前版本的安装实例。
   * - `version`：选中的不可变目标版本。
   * - `operation`：用户选择的换版、回滚或拆分安装。
   * - `target`：仅拆分时提供目标路由，普通换版作用于安装的全部引用。
   * 返回：收集完整授权映射，拆分时还需要独立的安装标识。
   */
  function changeVersion(item, version, operation, target = null) {
    edit(
      target
        ? `仅为 ${target.proxy} / ${target.route} 拆分 ${item.id} → ${version.plugin}`
        : `${operation === "rollback" ? "回滚" : "换版"} ${item.id} → ${version.plugin}`,
      (container) => {
        const id = target
          ? field(container, "独立安装 ID", element("input"))
          : null;
        if (target) {
          container.append(
            element(
              "p",
              "保留此路由各步骤的开关和参数，复制依赖它们的消费者。原安装和其他路由不变，独立保护要求仍须通过预检。",
              "subtle",
            ),
          );
        }
        const service = serviceChoice(container, version);
        const native = nativeChoice(container, version);
        const map = [];
        for (const id of item.grants) {
          const old = rows("grants").find((row) => row.id === id);
          const options = rows("grants")
            .filter(
              (grant) =>
                !grant.revoked &&
                grant.artifact === version.artifact &&
                grant.phase === old?.phase &&
                grant.entry === old?.entry,
            )
            .map((grant) => [grant.id, grant.id]);
          const select = field(
            container,
            id + " 的目标授权",
            choose([["", "请选择授权"], ...options]),
          );
          map.push([id, select]);
        }
        return () => {
          const next = id?.value.trim();
          if (
            target &&
            (!next || rows("installations").some((row) => row.id === next))
          ) {
            throw new Error("请填写尚未使用的独立安装 ID。");
          }
          if (map.some(([, choice]) => !choice.value)) {
            throw new Error("请为每个原授权选择对应的目标授权。");
          }
          return {
            operation,
            ...(target ? { target, id: next } : {}),
            installation: item.id,
            artifact: version.artifact,
            service_ref: service?.value,
            native: native?.(),
            grants: Object.fromEntries(
              map.map(([id, choice]) => [id, choice.value]),
            ),
          };
        };
      },
    );
  }

  /**
   * 业务作用：从批准的入口和目标生成绑定，依赖只允许选择已声明的同合同输出。
   * 参数说明:
   * - `item`：当前安装实例。
   * - `grant`：该实例明确选用的授权。
   * - `artifact`：签名制品的入口和参数约束。
   * 返回：可新建独立定义或同时挂到一条批准路由，默认不启用。
   */
  function define(item, grant, artifact) {
    edit(`新增绑定 ${item.id} / ${grant.entry}`, (container) => {
      const id = field(container, "绑定 ID，可留空自动分配", element("input"));
      const target = field(
        container,
        "挂载目标",
        choose([
          ["", "仅创建定义"],
          ...grant.scope.routes.map((name) => [
            name,
            grant.scope.proxy + " / " + name,
          ]),
        ]),
      );
      const enabled = field(container, "挂载后启用", element("input"));
      enabled.type = "checkbox";
      const order = field(container, "同阶段顺序", element("input"));
      order.type = "number";
      order.value = "100";
      const timeout = field(container, "调用期限（毫秒）", element("input"));
      timeout.type = "number";
      timeout.min = "1";
      timeout.max = String(grant.limits.timeout_ms);
      timeout.value = timeout.max;
      const optionalFailure =
        artifact.runtime.kind === "lua" ||
        (artifact.runtime.kind === "wasm" &&
          ["request_headers", "response_headers"].includes(grant.phase)) ||
        ["naway.extensions.v1.HeaderProcessor", "naway.headers/v1"].includes(
          artifact.runtime.protocol,
        );
      const failure = field(
        container,
        "执行故障处置",
        choose([
          ["closed", "拒绝请求"],
          ...(optionalFailure ? [["open", "跳过可选步骤"]] : []),
        ]),
      );
      const hook = artifact.hooks.find(
        (entry) => entry.phase === grant.phase && entry.entry === grant.entry,
      );
      const inputs = [];
      for (const [name, contract] of Object.entries(hook?.inputs ?? {})) {
        const sources = [];
        for (const binding of rows("bindings")) {
          const installed = rows("installations").find(
            (row) => row.id === binding.installation,
          );
          const version = rows("artifacts").find(
            (row) => row.artifact === installed?.artifact,
          );
          const producer = version?.hooks.find(
            (entry) =>
              entry.phase === binding.phase && entry.entry === binding.entry,
          );
          for (const [output, kind] of Object.entries(
            producer?.outputs ?? {},
          )) {
            if (kind === contract && !binding.revoked) {
              sources.push({
                installation: binding.installation,
                binding: binding.id,
                entry: binding.entry,
                output,
              });
            }
          }
        }
        const choice = field(
          container,
          "输入 " + name + " · " + contract,
          choose(
            sources.map((row, index) => [
              String(index),
              row.binding + " / " + row.output,
            ]),
          ),
        );
        inputs.push([name, () => sources[Number(choice.value)]]);
      }
      const condition = headerCondition(container, grant.phase);
      const collect = parameters(
        container,
        artifact.schema,
        grant.overridable_paths,
      );
      return () => {
        const binding = {
          installation: item.id,
          grant: grant.id,
          entry: grant.entry,
          phase: grant.phase,
          order: Number(order.value),
          timeout_ms: Number(timeout.value),
          ...condition(),
          failure_mode: failure.value,
          config: collect(),
          inputs: Object.fromEntries(
            inputs.map(([name, get]) => [name, get()]),
          ),
        };
        if (id.value.trim()) {
          binding.id = id.value.trim();
        }
        if (!target.value) {
          return { operation: "define_binding", binding };
        }
        return {
          operation: "bind",
          binding,
          target: { proxy: grant.scope.proxy, route: target.value },
          enabled: enabled.checked,
        };
      };
    });
  }

  /**
   * 业务作用：仅为当前已显式覆盖的参数提供恢复继承选择，不能把未填写与显式空值混同。
   * 参数说明:
   * - `parent`：当前绑定或分叉表单。
   * - `binding`：包含实际覆盖路径的已批准绑定。
   * 返回：收集本次选择清除的覆盖，未勾选路径保持原值。
   */
  function inheritance(parent, binding) {
    const choices = (binding?.config_paths ?? []).map((path) => {
      const box = element("input");
      box.type = "checkbox";
      field(parent, "恢复继承 " + path, box);
      return [path, box];
    });
    return () => choices.filter(([, box]) => box.checked).map(([path]) => path);
  }

  /**
   * 业务作用：查明一个可复用绑定的实际使用位置，单独改变引用的状态。
   * 参数说明:
   * - `container`：绑定详情或路由执行链的显示区。
   * - `binding`：具有稳定 ID 的定义。
   * - `route`：同一工作区的实际路由。
   * - `reference`：当前引用及其启用状态，未引用时为空。
   * 返回：只为当前主体可提交的路由动作显示草稿入口。
   */
  function referenceControls(container, binding, route, reference) {
    if (!canDraft() || !session.permissions.routes?.includes("write")) {
      return;
    }
    const target = { proxy: route.proxy, route: route.route };
    if (reference) {
      const definition = rows("bindings").find(
        (entry) => entry.id === binding.id,
      );
      const grant = rows("grants").find(
        (entry) => entry.id === definition?.grant,
      );
      const artifact = rows("artifacts").find(
        (entry) => entry.artifact === grant?.artifact,
      );
      const title = `复制 ${binding.id} 到 ${route.proxy} / ${route.route}`;
      container.append(
        button("为此路由复制绑定", () =>
          edit(title, (parent) => {
            parent.append(
              element(
                "p",
                "仅替换当前路由的引用，保留开关和未改动参数。显式指定旧名称的消费者会一起复制并重连，独立保护要求不变。",
                "subtle",
              ),
            );
            const id = field(parent, "新绑定 ID", element("input"));
            const inherit = inheritance(parent, definition);
            const condition = headerCondition(
              parent,
              definition?.phase,
              definition?.when ?? null,
            );
            const collect =
              grant?.overridable_paths?.length && artifact
                ? parameters(parent, artifact.schema, grant.overridable_paths)
                : () => ({});
            return () => {
              if (
                !id.value.trim() ||
                rows("bindings").some((entry) => entry.id === id.value.trim())
              ) {
                throw new Error("请填写当前工作区尚未使用的绑定 ID。");
              }
              return {
                operation: "fork_binding",
                binding_id: binding.id,
                id: id.value.trim(),
                target,
                config: collect(),
                inherit: inherit(),
                ...condition(),
              };
            };
          }),
        ),
      );
      const installation = rows("installations").find(
        (row) => row.id === definition?.installation,
      );
      if (installation && artifact && !definition.revoked) {
        for (const version of rows("artifacts").filter(
          (row) =>
            row.namespace === installation.namespace &&
            row.plugin.split("@")[0] === installation.plugin.split("@")[0] &&
            supportsInstallation(row) &&
            rows("grants").some(
              (item) =>
                item.artifact === row.artifact &&
                !item.revoked &&
                item.scope.proxy === target.proxy &&
                item.scope.routes.includes(target.route),
            ),
        )) {
          container.append(
            button("此路由独立安装 " + version.plugin, () =>
              changeVersion(installation, version, "fork_installation", target),
            ),
          );
        }
      }
    }
    const options = reference
      ? [
          [
            reference.enabled ? "disable" : "enable",
            reference.enabled ? "停用" : "启用",
          ],
          ["unbind", "解除引用"],
        ]
      : [["bind", "挂载并保持关闭"]];
    for (const [operation, label] of options) {
      const name =
        label + " " + binding.id + " · " + target.proxy + "/" + target.route;
      const action = { operation, target, binding_id: binding.id };
      if (operation === "bind") {
        action.enabled = false;
      }
      container.append(button(label, () => enqueue(name, () => action)));
    }
  }

  /**
   * 业务作用：把路由实装次序、开关、保护要求和执行计数分开展示。
   * 参数说明:
   * - `box`：当前路由详情。
   * - `item`：同代计划与运行计数。
   * 返回：可按模拟方法和状态解释条件，不产生插件调用。
   */
  function routeInfo(box, item) {
    box.append(element("code", item.plan_digest));
    if (item.catalog) {
      const { revision, declarations, tombstones, publication } = item.catalog;
      box.append(
        element("p", `目录修订 ${revision} · ${item.catalog.available ? "授权有效" : "授权不可用"}`),
        element("p", `已批准  ${declarations.join("、") || "无"}`),
        element("p", `已撤回  ${tombstones.join("、") || "无"}`),
      );
      if (publication) {
        const { identity, decision, unavailable } = publication;
        box.append(
          element("p", `归属 ${identity.owner_uid} · 代理 ${identity.proxy_uid} · 来源 ${identity.source_uid}`),
        );
        if (decision) {
          box.append(
            element("p", `第 ${decision.sequence} 次决定 · ${decision.recovered ? "启动恢复" : "在线发布"} · ${new Date(decision.confirmed_at_ms).toLocaleString()}`),
            element("code", decision.operation),
          );
        } else {
          box.append(element("p", "尚未确认持久决定"));
        }
        if (unavailable?.length) {
          box.append(element("p", `暂停接流  ${unavailable.join("、")}`));
        }
      }
    }
    if (report.capabilities.simulate && item.plan_digest && !item.catalog) {
      box.append(button("打开隔离试跑", () => openTrial(item)));
    }
    if (report.capabilities.traces && item.plan_digest) {
      box.append(
        button("查询同计划轨迹", () => {
          tracePlan = item.plan_digest;
          tab = "traces";
          render();
        }),
      );
    }
    if (
      canDraft() &&
      report.grants &&
      session.permissions["plugin-grants"]?.includes("write") &&
      item.steps.some((step) => step.can_require)
    ) {
      box.append(
        button("调整必需绑定", () =>
          edit("必需绑定 · " + item.proxy + " / " + item.route, (container) => {
            container.append(
              element(
                "p",
                "勾选后必须保留此绑定。未勾选的认证与裁决在启用期间仍然必须成功。原有认证、授权、额度和签名策略保持不变。",
                "plugin-parameter",
              ),
            );
            const choices = item.steps.map((step) => {
              const choice = field(
                container,
                step.phase + " / " + step.binding,
                element("input"),
              );
              choice.type = "checkbox";
              choice.checked = step.explicit_requirement;
              choice.disabled = !step.can_require;
              if (!step.can_require) {
                choice.parentElement.append(
                  element(
                    "small",
                    "该入口有跳过条件、允许失败继续或未覆盖全部方法。",
                  ),
                );
              }
              return { id: step.binding, choice };
            });
            return () => ({
              operation: "require_bindings",
              target: { proxy: item.proxy, route: item.route },
              required_bindings: choices
                .filter((row) => row.choice.checked)
                .map((row) => row.id),
            });
          }),
        ),
      );
    }
    if (item.attempts) {
      const counts = item.attempts;
      box.append(
        element(
          "p",
          `回源预留 ${counts.reserved} 次 · 已签名 ${counts.signed} 次 · 进入传输等待 ${counts.queued} 次 · 提交发送 ${counts.submitted} 次`,
        ),
        element(
          "p",
          `收到响应头 ${counts.responses} 次 · 确认未发送 ${counts.not_sent} 次 · 交付后结果未知 ${counts.uncertain} 次`,
          "subtle",
        ),
      );
    }
    if (item.principal_traffic) {
      box.append(
        element(
          "p",
          "流量账本按已验证主体隔离，身份缺失或账本不可用时拒绝准入。",
        ),
      );
    }
    if (item.quota) {
      const quota = item.quota;
      box.append(
        element(
          "p",
          `主体额度 ${quota.policy} · ${quota.scope === "cluster" ? "集群共享" : "本机"} · 每 ${quota.window_ms} ms 上限 ${quota.limit} 单位`,
        ),
        element(
          "p",
          `本机本代准入 ${quota.accepted} 次 · 消耗 ${quota.units} 单位 · 超额 ${quota.rejected} 次 · 未确认 ${quota.unavailable} 次`,
          "subtle",
        ),
      );
    }
    if (item.rates?.length) {
      parent.append(element("p", "限流执行顺序 · " + item.rates.map(
        (rate) => `${rate.policy}（${rate.provider === "builtin" ? "内置" : "gRPC"} · ${rate.binding} · 本机域 ${rate.domain}）`,
      ).join(" → ")));
    }
    const steps = element("ol", "", "plugin-steps");
    for (const step of item.steps) {
      const row = element("li");
      const definition = rows("bindings").find(
        (binding) => binding.id === step.binding,
      );
      row.append(
        element(
          "strong",
          `${phases[step.phase] ?? step.phase} · ${step.binding} · ${step.plugin}`,
        ),
        element(
          "p",
          `${step.builtin ? "内置" : step.installation} / ${step.entry} · ${step.methods.join("、")} · ${step.required ? "必需" : "可选"} · ${step.revoked ? "已撤权" : "已启用"}`,
        ),
        element(
          "p",
          `调用 ${step.calls} · 继续 ${step.continued} · 跳过 ${step.skipped} · 拒绝 ${step.denied} · 故障 ${step.errors}`,
          "subtle",
        ),
      );
      if (step.write_headers) {
        row.append(element("p", `授权 ${step.grant} · 顺序值 ${step.order} · ${step.timeout_ms} ms · ${step.when ? JSON.stringify(step.when) : "无条件"} · 写入头 ${step.write_headers.join("、") || "无"}`, "subtle"));
      }
      if (step.diagnostics) {
        const log = step.diagnostics;
        const scope = {
          listener: "监听实例",
          module: "HTTP 模块",
          global: "进程全局",
        }[log.scope];
        const warning = log.warn_enabled
          ? "开启"
          : step.warn_on_err
            ? "已被级别过滤"
            : "关闭";
        const detail = element("details");
        detail.append(
          element(
            "summary",
            `日志 · ${scope} · ${log.levels.join(" / ") || "无启用模板"} · 自动 WARN ${warning}`,
          ),
          element(
            "p",
            `宿主接收 ${log.received} · 无效或超额 ${log.invalid} · 过滤 ${log.filtered} · 抑制 ${log.suppressed} · 交付 ${step.logs} · 自动 WARN ${log.runtime_warnings}`,
          ),
          element(
            "p",
            log.scope === "global"
              ? `全局输出 ${log.global_dispatch} · 无逐条文件回执`
              : `已入队 ${log.queued} · 已写入 ${log.written} · 队列满 ${log.queue_full} · 队列关闭 ${log.queue_closed} · 超长 ${log.oversize} · 撤权丢弃 ${log.revoked} · 写入失败 ${log.write_failed}`,
          ),
        );
        row.append(detail);
      }
      if (step.executor) {
        const current = step.executor;
        const pool = current.pool;
        row.append(
          element(
            "p",
            `授权在途 ${current.in_flight} / ${current.limit}`,
            "subtle",
          ),
        );
        if (pool) {
          row.append(
            element(
              "p",
              `已启动 ${pool.created} 个进程 · 空闲通道 ${pool.idle_channels} · 未分配 ${pool.unallocated} · 连续故障 ${pool.consecutive_failures} · 冷却 ${pool.backoff_ms} ms`,
              "subtle",
            ),
          );
        }
        if (current.remote) {
          const remote = current.remote;
          row.append(
            element(
              "p",
              `服务 ${remote.service_ref} · 部署 ${remote.release} · 输入 ${remote.max_input_bytes} 字节 · 输出 ${remote.max_output_bytes} 字节 · ${remote.diagnostics ? "已协商主动日志" : "仅宿主自动诊断"}`,
              "subtle",
            ),
          );
          if (remote.lookup) {
            const read = remote.lookup;
            row.append(
              element(
                "p",
                `Redis ${current.suspension_limit ? `按需查询 · 挂起 ${current.suspended}/${current.suspension_limit}` : "固定预读"} · ${read.resource} @ ${read.revision} · 资源池累计查询 ${read.queries} · 命令 ${read.commands} · 建连 ${read.connections_opened} · 队满拒绝 ${read.queue_rejected} · 在途 ${read.in_flight} · 空闲 ${read.idle}`,
                "subtle",
              ),
            );
          }
        }
        if (current.native) {
          const run = current.native;
          const confirmed = new Date(run.confirmed_at_ms).toLocaleString();
          row.append(
            element(
              "p",
              `${run.selection.target} · ${run.profile} · ABI ${run.selection.abi} · ${run.release} · ${run.diagnostics ? "已协商主动日志" : "仅宿主自动诊断"}`,
            ),
            element(
              "p",
              `进程 ${run.workers} · 空闲 ${run.available} · 在途 ${run.in_flight} · 排队 ${run.queued} · 重启 ${run.restarts} · 退役 ${run.retired} · 冷却 ${run.backoff_ms} ms`,
              "subtle",
            ),
            element(
              "p",
              `握手确认 ${confirmed} · ${run.selection.runner} · 输入 / 输出 ${run.max_input_bytes} / ${run.max_output_bytes} 字节`,
              "subtle",
            ),
            element(
              "p",
              "运行器摘要 · 工作区单代上限 " +
                run.selection.workspace_limit +
                " 个进程",
              "subtle",
            ),
            element("code", run.selection.runner_digest),
            element("p", "主库摘要", "subtle"),
            element("code", run.selection.digest),
          );
        }
      }
      const faults = Object.entries(step.faults ?? {})
        .filter(([, count]) => count > 0)
        .map(([name, count]) => `${name} × ${count}`);
      if (faults.length) {
        row.append(element("p", faults.join(" · "), "status-pill warning"));
      }
      if (definition) {
        row.append(
          button("查看绑定定义", () => {
            tab = "bindings";
            query.value = step.binding;
            form.replaceChildren();
            render();
          }),
          element(
            "p",
            `期限 ${definition.timeout_ms} ms · ${definition.failure_mode} · ${definition.when ? JSON.stringify(definition.when) : "无条件"}`,
            "subtle",
          ),
        );
      }
      const reference = item.references.find(
        (ref) => ref.binding === step.binding,
      );
      referenceControls(row, { id: step.binding }, item, reference);
      steps.append(row);
    }
    box.append(steps);
    for (const ref of item.references.filter((ref) => !ref.enabled)) {
      const row = element("div", "", "monitor-toolbar");
      row.append(element("span", ref.binding + " · 已关闭", "status-pill"));
      referenceControls(row, { id: ref.binding }, item, ref);
      box.append(row);
    }
    if (report.capabilities.explain) {
      const bar = element("div", "", "monitor-toolbar");
      const method = field(bar, "请求方法", element("input"));
      method.value = "GET";
      const path = field(bar, "公开请求路径，可留空", element("input"));
      path.placeholder = "/example";
      const code = field(bar, "响应状态，可留空", element("input"));
      code.type = "number";
      code.min = "100";
      code.max = "599";
      const output = element("div");
      const describe = (include) =>
        run(async (fetchData) => {
          output.replaceChildren();
          const body = {
            workspace: item.workspace,
            proxy: item.proxy,
            route: item.route,
            method: method.value,
            ...(path.value ? { request_path: path.value } : {}),
            plan_sha256: item.plan_digest,
            include_parameters: include,
          };
          if (code.value) {
            body.status = Number(code.value);
          }
          const data = await fetchData(base + "/explain", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          });
          if (
            data.generation !== report.generation ||
            data.simulation.plan_digest !== item.plan_digest
          ) {
            throw new Error("该路由的实际计划已变更，请刷新。");
          }
          if (data.simulation.send_blockers?.length) {
            output.append(element("p", "发送前许可已失效，禁止回源 · " + data.simulation.send_blockers.join("、"), "status-pill warning"));
          }
          const denial = data.simulation.reason;
          if (denial === "catalog_withdrawn" || denial === "catalog_unavailable") {
            output.append(element("p", denial === "catalog_withdrawn"
              ? "该路由已从目录撤回，执行链停止。"
              : "目录暂不可用，执行链停止。"));
            return;
          }
          const chain = element("ol", "", "plugin-steps");
          chain.append(...data.simulation.steps.map(explainStep));
          output.append(
            element(
              "p",
              "按阶段和依赖执行。就绪步骤先比较顺序值，再按绑定名排序。此处未运行插件。",
              "subtle",
            ),
            chain,
          );
        });
      bar.append(button("解释条件", () => describe(false)));
      if (report.capabilities.parameters) {
        bar.append(button("查看参数来源", () => describe(true)));
      }
      // 条件变化后上一次解释已不适用，避免旧值与新输入同时出现。
      bar.addEventListener("input", () => output.replaceChildren());
      box.append(bar, output);
    }
  }

  /**
   * 业务作用：从已选对象追踪当前、排空和历史引用，工作区内的同名对象各自单独查询。
   * 参数说明:
   * - `parent`：详情区域。
   * - `item`：已经通过目录权限裁剪的目标。
   * - `section`：打开详情时冻结的对象种类。
   * 返回：加入按需加载的影响范围，分页时再次核对启动身份与配置代。
   */
  function impact(parent, item, section) {
    const id = section === "artifacts" ? item.artifact : item.id;
    const suffix = section === "installations" ? "" : "/impact";
    const path = "/api/plugins/" + section + "/" + id + suffix;
    const output = element("div", "", "plugin-impact");
    const show = (label, data) => {
      const block = element("div");
      block.append(element("strong", label));
      if (!data) {
        block.append(element("p", "该代未登记此对象。", "subtle"));
        return block;
      }
      block.append(
        element(
          "p",
          `${data.installations.length} 个实例 · ${data.grants.length} 份授权 · ${data.bindings.length} 个绑定 · ${data.routes.length} 条路由`,
        ),
      );
      for (const route of data.routes) {
        const references = route.references.map(
          (ref) => ref.binding + (ref.enabled ? "（启用）" : "（停用）"),
        );
        block.append(
          element(
            "p",
            `${route.workspace} · ${route.proxy} / ${route.route} · ${references.join("、")}`,
          ),
        );
      }
      return block;
    };
    const page = (cursor) =>
      run(async (fetchData) => {
        const params = new URLSearchParams();
        if (item.workspace) {
          params.set("workspace", item.workspace);
        }
        if (cursor) {
          params.set("cursor", cursor);
        }
        const data = await fetchData(path + (params.size ? "?" + params : ""));
        // 同名对象在重启或换代后可能已经指向不同的制品，不把旧页拼到新目录中。
        if (
          data.boot_id !== report.boot_id ||
          data.generation !== report.generation
        ) {
          output.replaceChildren();
          throw new Error("节点或配置已更新，请刷新本机状态后重试。");
        }
        output.replaceChildren(
          element(
            "p",
            "仅本机观察 · " + new Date(data.observed_at_ms).toLocaleString(),
            "subtle",
          ),
          show("当前引用", data.current),
        );
        if (data.installation) {
          output.append(
            element(
              "p",
              data.installation.accepting
                ? "存在可接流入口"
                : "当前没有可接流入口",
            ),
          );
        }
        output.append(
          element("strong", "排空中的绑定 · " + data.draining.length),
        );
        for (const slot of data.draining) {
          for (const route of slot.routes) {
            output.append(
              element(
                "p",
                `${slot.workspace} · ${slot.binding} · ${route.proxy} / ${route.route} · ${route.reservations} 个在途请求${slot.revoked ? " · 已撤权" : ""}`,
              ),
            );
          }
        }
        output.append(
          element("p", "本页涉及的回滚归档 · " + data.history.length),
        );
        for (const archive of data.history) {
          output.append(
            show("配置代 " + archive.generation, archive.references),
          );
        }
        if (data.unknown_history.length) {
          output.append(
            element("p", "引用未知的归档 · " + data.unknown_history.join("、")),
          );
        }
        if (data.next_cursor) {
          output.append(button("查看更早的归档", () => page(data.next_cursor)));
        }
        output.append(
          element("p", "其它节点尚未核对，不能据此删除制品。", "subtle"),
        );
      });
    parent.append(
      button("查看影响范围", () => page(null)),
      output,
    );
  }

  /**
   * 业务作用：把安装、可复用绑定、授权和签名版本分别展示，并从对应事实建立草稿。
   * 参数说明:
   * - `parent`：单项详情区域。
   * - `item`：当前标签页的已获准记录。
   * 返回：无权限时隐藏操作，不推断未授予的制品或许可详情。
   */
  function detail(parent, item) {
    const canEdit = canDraft();
    const actions = element("div", "", "monitor-toolbar");
    if (tab === "routes") {
      routeInfo(parent, item);
      return;
    }
    if (tab === "artifacts") {
      if (
        canEdit &&
        session.permissions["plugin-grants"]?.includes("write") &&
        report.grants
      ) {
        for (const hook of item.hooks) {
          actions.append(
            button("申请授权 · " + hook.entry, () =>
              grantEditor(
                {
                  field,
                  edit,
                  workspace: scope.value,
                },
                item,
                hook,
              ),
            ),
          );
        }
      }
      parent.append(
        element(
          "p",
          `${item.runtime.kind} · ${item.runtime.protocol} · 已验签`,
        ),
        element("code", item.artifact),
      );
      if (item.runtime.kind === "native") {
        parent.append(
          element(
            "p",
            `原生授权 · ${item.runtime.abi} · ${item.runtime.release} · 需要独立的 native.execute 许可`,
          ),
          element(
            "p",
            "包内平台 · " +
              item.runtime.targets.map((row) => row.target).join("、"),
          ),
        );
      }
      for (const hook of item.hooks) {
        parent.append(
          element(
            "p",
            `${hook.entry} · ${hook.phase} · ${hook.requires.join("、")}`,
          ),
        );
      }
      const schema = element("details");
      schema.append(
        element("summary", "参数约束与允许覆盖的字段"),
        element(
          "pre",
          JSON.stringify(
            { schema: item.schema, overridable_paths: item.overridable_paths },
            null,
            2,
          ),
        ),
      );
      parent.append(schema);
      if (canEdit && supportsInstallation(item)) {
        actions.append(button("安装", () => install(item)));
      }
    } else if (tab === "grants") {
      parent.append(
        element(
          "p",
          `${item.phase} / ${item.entry} · ${item.revoked ? "已撤权" : report.revocation_sync && report.revocation_sync.status !== "leased" ? "等待集群许可" : "授权有效"}`,
        ),
        element(
          "p",
          `${item.scope.proxy} · ${item.scope.routes.join("、")} · ${item.scope.methods.join("、")}`,
        ),
        element(
          "p",
          item.expires_at_ms == null
            ? "未指定授权截止时间"
            : "授权截止 · " + new Date(item.expires_at_ms).toLocaleString(),
        ),
        element("p", "许可能力 · " + item.capabilities.join("、")),
        element(
          "p",
          item.max_offline_seconds == null
            ? "启用集群同步时最大离线 15 秒"
            : "最大离线 " + item.max_offline_seconds + " 秒",
        ),
        element(
          "p",
          `并发 ${item.limits.max_in_flight} · 期限 ${item.limits.timeout_ms} ms · 输入 / 输出 ${item.limits.max_input_bytes} / ${item.limits.max_output_bytes} 字节`,
        ),
        element(
          "p",
          item.log_templates.length
            ? "主动日志模板 · " + item.log_templates.join("、")
            : "仅宿主自动诊断",
        ),
        element(
          "pre",
          JSON.stringify(
            {
              read_headers: item.read_headers,
              write_headers: item.write_headers,
              read_trailers: item.read_trailers,
              write_trailers: item.write_trailers,
              config_read: item.config_read,
              services: item.services,
              native: item.native,
              prepare: item.prepare,
              target_fields: item.target_fields,
              principal: item.principal,
              principal_read: item.principal_read,
              principal_lookup: item.principal_lookup,
              principal_output: item.principal_output,
              admission: item.admission,
              signing_templates: item.signing_templates,
              inputs: item.inputs,
              outputs: item.outputs,
            },
            null,
            2,
          ),
        ),
      );
      if (
        canEdit &&
        !item.revoked &&
        session.permissions["plugin-grants"]?.includes("write")
      ) {
        actions.append(
          button("申请撤权", () =>
            enqueue("撤权 " + item.id, () => ({
              operation: "revoke",
              grant: item.id,
            })),
          ),
        );
      }
    } else if (tab === "bindings") {
      const grant = rows("grants").find((entry) => entry.id === item.grant);
      const artifact = rows("artifacts").find(
        (entry) => entry.artifact === grant?.artifact,
      );
      parent.append(
        element(
          "p",
          item.builtin ? `内置 ${item.builtin.id} · ${item.phase} / ${item.entry}` : `${item.installation} · ${item.phase} / ${item.entry} · ${item.grant}`,
        ),
        element(
          "p",
          `顺序 ${item.order} · 期限 ${item.timeout_ms} ms · ${item.failure_mode} · ${item.warn_on_err ? "故障警告开启" : "故障警告关闭"}`,
        ),
        element(
          "p",
          "参数覆盖字段 · " + (item.config_fields?.join("、") || "无"),
        ),
        element(
          "pre",
          JSON.stringify({ inputs: item.inputs, when: item.when }, null, 2),
        ),
      );
      if (grant) {
        for (const name of grant.scope.routes) {
          const route = { proxy: grant.scope.proxy, route: name };
          const ref = rows("routes")
            .find((row) => row.proxy === route.proxy && row.route === name)
            ?.references.find((ref) => ref.binding === item.id);
          const line = element("div", "", "monitor-toolbar");
          line.append(
            element(
              "span",
              `${route.proxy} / ${name} · ${ref ? (ref.enabled ? "已启用" : "已关闭") : "未引用"}`,
            ),
          );
          referenceControls(line, item, route, ref);
          parent.append(line);
        }
      }
      if (canEdit && !item.builtin) {
        if (grant?.overridable_paths?.length && artifact) {
          actions.append(
            button("修改路由参数", () =>
              edit("修改绑定 " + item.id, (container) => {
                const inherit = inheritance(container, item);
                const collect = parameters(
                  container,
                  artifact.schema,
                  grant.overridable_paths,
                );
                return () => ({
                  operation: "configure_binding",
                  binding_id: item.id,
                  config: collect(),
                  inherit: inherit(),
                });
              }),
            ),
          );
        }
        actions.append(
          button("移除定义", () =>
            enqueue("移除定义 " + item.id, () => ({
              operation: "remove_binding",
              binding_id: item.id,
            })),
          ),
        );
      }
    } else if (tab === "installations") {
      const artifact = rows("artifacts").find(
        (entry) => entry.artifact === item.artifact,
      );
      const bindings = rows("bindings").filter(
        (binding) => binding.installation === item.id,
      );
      const steps = rows("routes").flatMap((route) =>
        route.steps.filter((step) => step.installation === item.id),
      );
      for (const route of rows("routes")) {
        if (
          route.references.some((ref) =>
            bindings.some((entry) => entry.id === ref.binding),
          )
        ) {
          actions.append(
            button(`执行链 · ${route.proxy} / ${route.route}`, () => {
              tab = "routes";
              selectedRoute = route;
              query.value = route.route;
              render();
            }),
          );
        }
      }
      parent.append(
        element(
          "p",
          `${item.namespace} / ${item.plugin} · ${bindings.length} 个绑定定义 · ${steps.length} 个启用步骤 · 调用 ${steps.reduce((sum, step) => sum + step.calls, 0)} 次`,
        ),
        element("code", item.artifact),
        element(
          "p",
          "实例参数字段 · " + (item.config_fields?.join("、") || "无"),
        ),
        element("p", "授权引用 · " + (item.grants.join("、") || "无")),
      );
      if (item.service_ref) {
        parent.append(element("p", "处理器服务 · " + item.service_ref));
      }
      if (item.native && item.selection) {
        parent.append(
          element(
            "p",
            `原生安装 · ${item.native.isolation_profile} · ${item.native.workers} 个进程 · ${item.selection.target}`,
          ),
          element(
            "p",
            "系统依赖 · " + (item.selection.dependencies.join("、") || "无"),
          ),
          element("code", item.selection.digest),
        );
        if (!steps.length) {
          parent.append(element("p", "材料已核对，尚无启用入口。", "subtle"));
        }
      }
      for (const old of rows("draining").filter(
        (entry) => entry.installation === item.id,
      )) {
        parent.append(
          element(
            "p",
            `${old.revoked ? "已撤权，等待回收" : "旧代排空中"} · ${old.binding} · ${old.artifact}`,
            "subtle",
          ),
        );
      }
      if (canEdit && artifact) {
        if (Object.keys(artifact.schema?.properties ?? {}).length) {
          actions.append(
            button("修改参数", () =>
              edit("修改实例 " + item.id, (container) => {
                const collect = parameters(container, artifact.schema);
                return () => ({
                  operation: "configure",
                  installation: item.id,
                  config: collect(),
                });
              }),
            ),
          );
        }
        for (const grant of rows("grants").filter(
          (entry) => item.grants.includes(entry.id) && !entry.revoked,
        )) {
          actions.append(
            button("新增绑定 · " + grant.id, () =>
              define(item, grant, artifact),
            ),
          );
        }
        for (const version of rows("artifacts").filter(
          (row) =>
            row.namespace === item.namespace &&
            supportsInstallation(row) &&
            row.plugin.split("@")[0] === item.plugin.split("@")[0] &&
            row.artifact !== item.artifact,
        )) {
          actions.append(
            button("换版至 " + version.plugin, () =>
              changeVersion(item, version, "upgrade"),
            ),
          );
          if (session.permissions.plugins.includes("rollback")) {
            actions.append(
              button("申请回滚至 " + version.plugin, () =>
                changeVersion(item, version, "rollback"),
              ),
            );
          }
        }
      }
      if (canEdit) {
        actions.append(
          button("卸载", () =>
            enqueue("卸载 " + item.id, () => ({
              operation: "uninstall",
              installation: item.id,
            })),
          ),
        );
      }
    }
    parent.append(actions);
    if (!project && ["installations", "grants", "artifacts"].includes(tab)) {
      impact(parent, item, tab);
    }
  }

  /**
   * 业务作用：分开显示已登记、已安装、引用和命中业务的计数，缺少权限的分母显示未知。
   * 参数说明: 无。
   * 返回：仅保留当前工作区与搜索条件命中的页面条目。
   */
  function render() {
    if (!report) {
      return;
    }
    closeTrial();
    // 项目、筛选或页签改变后，原节点的迟到响应必须失去显示资格。
    closeNodes?.();
    closeNodes = null;
    if (
      (tab === "nodes" && !report.capabilities.node_inventory) ||
      (tab === "traces" && !report.capabilities.traces)
    ) {
      tab = "routes";
    }
    // 平台诊断涵盖全部已获准请求。不能让目录页的工作区筛选被误认成项目授权。
    scope.hidden = query.hidden = info.hidden = tab === "traces";
    query.placeholder =
      tab === "nodes" ? "查找管理节点" : "查找插件、绑定或路由";
    query.setAttribute("aria-label", query.placeholder);
    const steps = rows("routes").flatMap((route) => route.steps);
    info.replaceChildren(
      card("已验签制品", number(report.artifacts?.length, 0), "本机登记版本"),
      card("已安装实例", number(rows("installations").length, 0), scope.value),
      card(
        "已启用步骤",
        number(steps.length, 0),
        rows("routes").length + " 条含引用的路由",
      ),
      card(
        "本代业务调用",
        number(
          steps.reduce((sum, step) => sum + step.calls, 0),
          0,
        ),
        "故障 " + steps.reduce((sum, step) => sum + step.errors, 0) + " 次",
      ),
    );
    tabs.replaceChildren();
    packages.replaceChildren();
    packages.hidden = true;
    for (const [key, title] of [
      ["routes", "路由执行链"],
      ["installations", "已安装"],
      ["bindings", "绑定定义"],
      ["artifacts", "插件库"],
      ["grants", "权限与范围"],
      ...(report.capabilities.node_inventory ? [["nodes", "节点实装"]] : []),
      ...(report.capabilities.traces ? [["traces", "请求轨迹"]] : []),
    ]) {
      const choice = button(title, () => {
        tab = key;
        query.value = "";
        form.replaceChildren();
        render();
      });
      choice.disabled = report[key] === null;
      choice.setAttribute("aria-pressed", String(tab === key));
      tabs.append(choice);
    }
    if (tab === "artifacts" && report.capabilities.sources?.length) {
      tabs.append(
        button("导入与待登记版本", () =>
          library({
            panel: packages,
            report,
            run,
            field,
            button,
            choose,
            enqueue,
            canRegister:
              !unresolved &&
              report.capabilities.reviewed_writes &&
              scope.value === "platform" &&
              session.permissions["plugin-artifacts"]?.includes("write"),
          }),
        ),
      );
    }
    list.replaceChildren();
    const needle = query.value.trim().toLowerCase();
    if (tab === "traces") {
      closeNodes = traceLookup(list, {
        base,
        project,
        boot: report.boot_id,
        nodeInventory: report.capabilities.node_inventory,
        plan: tracePlan,
        button,
        field,
        phases,
      });
      tracePlan = "";
      return;
    }
    if (tab === "nodes") {
      closeNodes = nodeInventory(list, {
        base,
        workspace: scope.value,
        project,
        needle,
        button,
      });
      return;
    }
    if (tab === "routes" && report.capabilities.stages?.length) {
      const stages = element("details");
      stages.append(
        element("summary", "按依赖排序的插件链与本机支持范围"),
        element("p", "只运行显式绑定且本次到达的步骤。阶段内先满足依赖，再按顺序值和名称排序。编译支持仍需按协议和授权预检。", "subtle"),
      );
      const availability = {
        compiled: "已编译",
        not_compiled: "未编译",
        planned: "规划中，不能绑定",
        included: "并入 66 的动作，不单独调用",
      };
      const scopes = { catalog: "目录", listener: "监听器", ingress: "入口", route: "路由", operation: "按操作触发", session: "会话", background: "后台" };
      for (const stage of report.capabilities.stages) {
        stages.append(element("p", `${stage.id} · ${phases[stage.name] ?? stage.name} (${stage.name}) · ${scopes[stage.scope]} · ${availability[stage.availability]}`));
        if (
          stage.name === "authenticate" &&
          report.capabilities.grpc_protocols?.["naway.extensions.v1.Processor"]?.authenticate_features?.includes("redis.lookup.v1")
        ) {
          stages.append(element("p", "可选 Redis 固定预读或按需查询，须单独授权并与每个认证副本协商。", "subtle"));
        }
        if (stage.name === "request_headers" && report.capabilities.principal_export) {
          stages.append(element("p", "受保护的具名服务可授权专用 Lua 入口将主体投影写入单个请求头。", "subtle"));
        }
        if (stage.name === "sign_attempt") {
          stages.append(element("p", "普通回源在此复验许可并交给传输，随后记录本次结果。", "subtle"));
        }
      }
      list.append(stages);
    }
    const matching = rows(tab).filter((item) => {
      const names = [
        item.id,
        item.route,
        item.proxy,
        item.namespace,
        item.plugin,
        item.installation,
        item.artifact,
        item.grant,
        ...(item.steps ?? []).flatMap((step) => [
          step.binding,
          step.plugin,
          step.installation,
        ]),
      ];
      return (
        !needle || names.some((name) => name?.toLowerCase().includes(needle))
      );
    });
    if (!matching.length) {
      list.append(element("p", "当前范围内没有匹配的记录。", "subtle"));
    }
    for (const item of matching) {
      const box = element("details", "", "panel");
      const name =
        tab === "routes"
          ? item.proxy + " / " + item.route
          : tab === "artifacts"
            ? item.namespace + " / " + item.plugin
            : item.id;
      const title = element("summary", name);
      if (tab === "routes") {
        title.append(
          element("small", " · " + item.steps.length + " 步", "subtle"),
        );
      }
      box.append(title);
      const content = element("div", "", "plugin-detail");
      box.append(content);
      let displayed = false;
      const expand = () => {
        if (box.open && !displayed && box.isConnected) {
          displayed = true;
          detail(content, item);
        }
      };
      box.addEventListener("toggle", expand);
      list.append(box);
      if (
        matching.length === 1 ||
        (tab === "bindings" && item.id === query.value) ||
        (tab === "routes" &&
          item.proxy === selectedRoute.proxy &&
          item.route === selectedRoute.route)
      ) {
        box.open = true;
        expand();
      }
    }
  }

  scope.addEventListener("change", () => {
    clearDraft();
    query.value = "";
    render();
  });
  query.addEventListener("input", render);
  const visibility = () => {
    if (document.hidden) {
      retire();
    }
  };
  document.addEventListener("visibilitychange", visibility);
  load();
  return () => {
    alive = false;
    document.removeEventListener("visibilitychange", visibility);
    retire();
  };
}

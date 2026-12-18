import { request } from "../core/http.js";
import { element } from "../core/dom.js";

const clusterKinds = {
  blacklist: ["IP封禁与解封", "acl"],
  interface_disable: ["动态接口禁用", "interface-guard"],
  connections: ["长连接关闭与排空", "connections"],
  cache_invalidate: ["路由缓存失效", "cache"],
};
const clusterOutcomes = {
  available: "可执行",
  unavailable: "未取得独立条件",
  unsupported: "节点不支持",
};

/**
 * 业务作用：拒绝不完整的集群合同，不能把缺失字段、未知阶段或舍入数字显示为成功。
 * 参数说明: 无。
 * 返回：不包含后端正文的固定页面错误。
 */
function clusterInvalid() {
  return new Error("集群条件或原操作记录不完整，请按原身份重新核实。");
}

/**
 * 业务作用：保留宽配置代、时间与计数的精确十进制身份。
 * 参数说明：
 * - value：必须为规范十进制文本的业务整数。
 * - maximum：对应字段的精确上限。
 * 返回：原字符串，非法表示或越界拒绝。
 */
function clusterDecimal(value, maximum = "18446744073709551615") {
  if (
    typeof value !== "string" ||
    !/^(0|[1-9][0-9]{0,19})$/.test(value) ||
    value.length > maximum.length ||
    (value.length === maximum.length && value > maximum)
  ) {
    throw clusterInvalid();
  }
  return value;
}

/**
 * 业务作用：按UTF-8预算验证精确选择器，不把保留字符变成URL或隐式修剪后的另一目标。
 * 参数说明：
 * - value：用户输入或原记录文本。
 * - maximum：该字段允许的字节数。
 * 返回：原文本，空值、控制字符或超限拒绝。
 */
function clusterText(value, maximum = 256) {
  if (
    typeof value !== "string" ||
    !value.length ||
    new TextEncoder().encode(value).length > maximum ||
    /[\p{Cc}]/u.test(value)
  ) {
    throw clusterInvalid();
  }
  return value;
}

/**
 * 业务作用：按类型化字段逐项核对原动作，JSON对象成员顺序不改变业务身份。
 * 参数说明：
 * - original：由当前有限表单生成的原完整动作或其字段。
 * - received：条件响应中对应的字段。
 * - depth：当前结构层数，超过动作合同的有限深度时拒绝。
 * 返回：字段、数组顺序、类型和数值全部相等时为真，对象成员顺序不参与比较。
 */
function clusterSameAction(original, received, depth = 0) {
  if (depth > 8) {
    return false;
  }
  if (original === null || typeof original !== "object") {
    return original === received;
  }
  if (
    received === null ||
    typeof received !== "object" ||
    Array.isArray(original) !== Array.isArray(received)
  ) {
    return false;
  }
  const keys = Object.keys(original);
  return (
    keys.length === Object.keys(received).length &&
    keys.every(
      (key) =>
        Object.hasOwn(received, key) &&
        clusterSameAction(original[key], received[key], depth + 1),
    )
  );
}

/**
 * 业务作用：区分原完整分母中的本机效果、唯一共享写者和独立观察者。
 * 参数说明：
 * - role：服务端冻结的原目标效果角色，可为无下发责任的空值。
 * 返回：可直接显示的业务说明，未知角色拒绝。
 */
function clusterRole(role) {
  if (role === null) {
    return "无下发责任";
  }
  if (role?.by === "local") {
    return "节点本机效果";
  }
  if (role?.by === "shared_writer" && /^[0-9a-f]{64}$/.test(role.group)) {
    return "共享域唯一写者";
  }
  if (role?.by === "shared_observer" && /^[0-9a-f]{64}$/.test(role.group)) {
    return "共享域观察者（原写者 " + clusterText(role.writer, 128) + "）";
  }
  throw clusterInvalid();
}

/**
 * 业务作用：先核对完整且有序的原节点分母，再允许展示覆盖情况。
 * 参数说明：
 * - value：条件或持久记录响应。
 * - scope：当前明确请求的业务范围。
 * - record：是否为具有原操作身份的持久记录。
 * 返回：同一原分母的响应；重复节点、节点缺席或非整数覆盖拒绝。
 */
function clusterRoster(value, scope, record) {
  if (
    value?.execution_scope !== "cluster" ||
    value.scope !== scope ||
    !/^[0-9a-f]{64}$/.test(value.condition_sha256) ||
    !Number.isInteger(value.target_count) ||
    value.target_count < 1 ||
    value.target_count > 128 ||
    !Array.isArray(value.targets) ||
    value.targets.length !== value.target_count ||
    !Number.isInteger(value.available_count) ||
    value.available_count < 0 ||
    value.available_count > value.target_count ||
    !Object.hasOwn(clusterKinds, value.action?.kind)
  ) {
    throw clusterInvalid();
  }
  clusterText(value.cluster_id, 128);
  let previous = "";
  let available = 0;
  for (const [index, target] of value.targets.entries()) {
    const node = clusterText(target.node_id, 128);
    if (target.target_index !== index || node <= previous) {
      throw clusterInvalid();
    }
    previous = node;
    const outcome = record ? target.initial_outcome : target.outcome;
    if (!Object.hasOwn(clusterOutcomes, outcome)) {
      throw clusterInvalid();
    }
    const boot = record ? target.original_boot_id : target.boot_id;
    if (boot !== null) {
      clusterText(boot, 128);
    } else if (outcome !== "unavailable") {
      throw clusterInvalid();
    }
    const role = clusterRole(target.effect_role);
    if ((outcome === "available") !== (role !== "无下发责任")) {
      throw clusterInvalid();
    }
    available += Number(outcome === "available");
  }
  if (available !== value.available_count) {
    throw clusterInvalid();
  }
  return value;
}

/**
 * 业务作用：只接收同一原操作的持续事实，阶段关闭不能替代业务结果，宽代号不能经浮点解释。
 * 参数说明：
 * - value：当前持久记录投影。
 * - scope：请求范围。
 * - original：已展示的原身份与分母，可为空。
 * 返回：全部计数和逐节点事实一致的记录；分母、条件或原节点换代拒绝。
 */
function clusterRecord(value, scope, original = null) {
  clusterRoster(value, scope, true);
  if (
    !/^[0-9a-f]{32}$/.test(value.operation_id) ||
    !["running", "settling", "unknown", "complete"].includes(value.state) ||
    typeof value.cancel_requested !== "boolean" ||
    typeof value.controls?.cancel !== "boolean" ||
    typeof value.controls?.recheck !== "boolean"
  ) {
    throw clusterInvalid();
  }
  for (const key of ["created_at_ms", "deadline_at_ms"]) {
    clusterDecimal(value[key]);
  }
  if (value.expires_at_ms !== null) {
    clusterDecimal(value.expires_at_ms);
  }
  const count = { completed: 0, settled: 0, released: 0, effect_unknown: 0 };
  for (const target of value.targets) {
    for (const key of [
      "settled",
      "released",
      "effect_unknown",
      "no_issued_responsibility",
      "recovery_only",
    ]) {
      if (typeof target[key] !== "boolean") {
        throw clusterInvalid();
      }
    }
    for (const key of [
      "prepare_sent_at_ms",
      "execute_sent_at_ms",
      "cohort_before",
    ]) {
      if (target[key] !== null) {
        clusterDecimal(target[key]);
      }
    }
    if (
      ![null, "completed", "rejected", "no_execute_closed"].includes(
        target.terminal,
      ) ||
      ![
        null,
        "unseen",
        "prepared",
        "entered",
        "completed",
        "rejected",
        "closed",
      ].includes(target.last_stage) ||
      target.no_issued_responsibility !==
        (target.initial_outcome !== "available") ||
      target.effect_unknown !==
        (target.execute_sent_at_ms !== null && target.terminal === null) ||
      (target.terminal === "no_execute_closed" &&
        target.execute_sent_at_ms !== null) ||
      (target.query_attempts !== null &&
        (!Number.isInteger(target.query_attempts) ||
          target.query_attempts < 0 ||
          target.query_attempts > 5))
    ) {
      throw clusterInvalid();
    }
    if (target.observation !== null) {
      const observation = target.observation;
      if (target.terminal !== "completed") {
        throw clusterInvalid();
      }
      if (observation.by === "connections") {
        for (const key of ["matched", "signalled", "remaining"]) {
          clusterDecimal(observation[key]);
        }
      } else if (observation.by === "fact") {
        if (
          typeof observation.authority_written !== "boolean" ||
          typeof observation.local_observed !== "boolean"
        ) {
          throw clusterInvalid();
        }
        clusterDecimal(observation.close_signals);
      } else if (observation.by === "cache") {
        if (
          typeof observation.l1_invalidated !== "boolean" ||
          typeof observation.l2_advanced !== "boolean"
        ) {
          throw clusterInvalid();
        }
        if (observation.generation !== null) {
          clusterDecimal(observation.generation);
        }
      } else {
        throw clusterInvalid();
      }
    }
    count.completed += Number(target.terminal === "completed");
    count.settled += Number(target.settled);
    count.released += Number(target.released);
    count.effect_unknown += Number(target.effect_unknown);
  }
  for (const [key, total] of Object.entries(count)) {
    if (value[key + "_count"] !== total) {
      throw clusterInvalid();
    }
  }
  if (
    !Number.isInteger(value.shared_write_count) ||
    value.shared_write_count < 0 ||
    value.shared_write_count > value.available_count ||
    (value.local_observed_count !== null &&
      (!Number.isInteger(value.local_observed_count) ||
        value.local_observed_count < 0 ||
        value.local_observed_count > value.available_count))
  ) {
    throw clusterInvalid();
  }
  if (
    original &&
    (original.operation_id !== value.operation_id ||
      original.condition_sha256 !== value.condition_sha256 ||
      original.target_count !== value.target_count ||
      original.targets.some(
        (target, index) =>
          target.node_id !== value.targets[index].node_id ||
          target.original_boot_id !== value.targets[index].original_boot_id,
      ))
  ) {
    throw clusterInvalid();
  }
  return value;
}

/**
 * 业务作用：展示各节点实际证据，信号数、共享提交、本机观察和关闭责任分别表达。
 * 参数说明：
 * - target：已经完整验证的原目标事实。
 * 返回：不含原动作正文、连接地址或后端错误的说明。
 */
function clusterEvidence(target) {
  if (target.no_issued_responsibility) {
    return "无下发责任；未证明节点代际已关闭";
  }
  const observation = target.observation;
  let result = target.effect_unknown
    ? "效果未知；只可查询或取消未执行准备"
    : "尚无业务结果";
  if (target.terminal === "no_execute_closed") {
    result = "从未下发执行，原准备责任已关闭";
  } else if (target.terminal === "rejected") {
    result = "节点明确拒绝原动作";
  } else if (observation?.by === "connections") {
    result =
      "原集合 " +
      observation.matched +
      "；首次关闭信号 " +
      observation.signalled +
      "；原集合剩余 " +
      observation.remaining;
  } else if (observation?.by === "fact") {
    result =
      "共享写入 " +
      (observation.authority_written ? "已知" : "未声明") +
      "；本机观察 " +
      (observation.local_observed ? "已确认" : "未确认") +
      "；关闭信号 " +
      observation.close_signals;
  } else if (observation?.by === "cache") {
    result =
      "本机L1失效 " +
      (observation.l1_invalidated ? "已确认" : "未确认") +
      "；共享L2推进 " +
      (observation.l2_advanced ? "已知" : "未声明") +
      "；generation " +
      (observation.generation ?? "未声明");
  }
  return (
    result +
    "；原责任" +
    (target.released ? "已关闭" : "仍保留") +
    (target.cohort_before === null
      ? ""
      : "；原连接截止 " + target.cohort_before)
  );
}

/**
 * 业务作用：管理持久集群运行操作，始终展示完整原分母，未知提交仅允许显式原键读取。
 * 参数说明：
 * - root：当前范围的页面容器。
 * - session：当前主体资源动作和明确工作区目录。
 * 返回：撤销请求、定时器、输入和记录显示的退出函数；不使用浏览器持久存储。
 */
export function mount(root, session) {
  const status = element("p", "读取当前集群能力…", "status-pill");
  status.setAttribute("role", "status");
  const toolbar = element("div", "", "monitor-toolbar");
  const scopeLabel = element("label", "集群业务范围");
  const scope = element("select");
  scope.setAttribute("aria-label", "集群业务范围");
  if (session.permissions?.cluster?.includes("read")) {
    const option = element("option", "平台");
    option.value = "platform";
    scope.append(option);
  }
  if (session.permissions?.cache?.includes("read")) {
    for (const workspace of session.workspaces ?? []) {
      if (/^[A-Za-z0-9_.-]{1,118}$/.test(workspace.id)) {
        const option = element("option", "工作区 " + workspace.id);
        option.value = "workspace." + workspace.id;
        scope.append(option);
      }
    }
  }
  if (!scope.children.length) {
    root.replaceChildren(
      element("p", "当前主体没有集群或工作区运行态读取权限。", "panel"),
    );
    return () => {
      root.replaceChildren();
    };
  }
  scopeLabel.append(scope);
  const refresh = element("button", "读取集群能力");
  const resolveOriginal = element("button", "按原键核实");
  const reset = element("button", "开始另一项操作");
  toolbar.append(scopeLabel, refresh, resolveOriginal, reset);
  const form = element("form", "", "panel runtime-actions-form");
  const kindLabel = element("label", "集群运行态动作");
  const kind = element("select");
  kind.setAttribute("aria-label", "集群运行态动作");
  kindLabel.append(kind);
  const fields = element("section", "", "runtime-fields");
  const review = element("button", "读取并复核完整节点条件");
  review.type = "submit";
  form.append(kindLabel, fields, review);
  const preview = element("section", "", "panel runtime-action-preview");
  const confirmLabel = element(
    "label",
    "我已复核完整分母和不可自动回滚的效果",
    "runtime-confirmation",
  );
  const confirm = element("input");
  confirm.type = "checkbox";
  confirm.setAttribute("aria-label", "确认完整集群条件");
  confirmLabel.append(confirm);
  const create = element("button", "受理已复核的集群操作");
  const conditionContent = element("div");
  preview.append(conditionContent, confirmLabel, create);
  const history = element("section", "", "panel");
  const list = element("button", "读取原操作记录");
  const next = element("button", "下一页原操作");
  const records = element("div");
  history.append(element("h2", "持久原操作"), list, next, records);
  const detail = element("section", "", "panel runtime-action-result");
  root.replaceChildren(
    element(
      "p",
      "集群操作冻结全部声明节点。共享后端效果可能覆盖未列入观察分母的其它消费者；受理、共享写入、本机观察和原责任关闭分别报告。",
      "subtle",
    ),
    toolbar,
    status,
    form,
    preview,
    history,
    detail,
  );
  let alive = true;
  let epoch = 0;
  let active = null;
  let timer = null;
  let capability = null;
  let prepared = null;
  let original = null;
  let lookup = null;
  let cursor = null;
  let values = {};
  let polls = 0;

  /**
   * 业务作用：所有界面入口共同服从当前请求、已复核候选和原请求核实责任。
   * 参数说明: 无。
   * 返回：未知请求不能重新创建，读取者也不能因按钮显示而取得写入权。
   */
  function controls() {
    const busy = active !== null;
    const action = capability?.actions.find(
      (action) => action.kind === kind.value,
    );
    refresh.disabled = busy;
    scope.disabled = busy;
    kind.disabled = busy || !capability;
    review.disabled = busy || !action?.execute || !!lookup;
    create.disabled = busy || !prepared || !confirm.checked || !!lookup;
    resolveOriginal.disabled = busy || !lookup;
    reset.disabled =
      busy ||
      !lookup ||
      original?.operation_id !== lookup.id ||
      original.state !== "complete";
    list.disabled = busy || !capability;
    next.disabled = busy || !cursor;
    for (const input of Object.values(values)) {
      input.disabled = busy || !action?.execute || !!lookup;
    }
  }

  /**
   * 业务作用：撤下旧复核并停止只读轮询，编辑不能沿用旧条件或冻结正文。
   * 参数说明: 无。
   * 返回：必须重新请求完整独立条件后才能提交。
   */
  function edited() {
    prepared = null;
    confirm.checked = false;
    conditionContent.replaceChildren();
    preview.hidden = true;
    clearTimeout(timer);
    timer = null;
    controls();
  }

  /**
   * 业务作用：创建固定业务字段并将编辑绑定到旧复核撤销。
   * 参数说明：
   * - key：当前表单内部字段名。
   * - title：明确的业务输入标签。
   * - initial：当前固定默认值。
   * - maximum：字符上限，提交另验UTF-8预算。
   * - multiline：正文或方法列表是否使用多行控件。
   * 返回：当前表单控件。
   */
  function field(key, title, initial = "", maximum = 256, multiline = false) {
    const label = element("label", title);
    const input = element(multiline ? "textarea" : "input");
    input.setAttribute("aria-label", title);
    input.value = initial;
    input.maxLength = maximum;
    input.autocomplete = "off";
    input.spellcheck = false;
    input.addEventListener("input", edited);
    label.append(input);
    fields.append(label);
    values[key] = input;
    return input;
  }

  /**
   * 业务作用：固定动作变体和连接选择器，不接收任意JSON或远端地址。
   * 参数说明：
   * - key：当前有限枚举字段名。
   * - title：可访问的业务标签。
   * - choices：页面固定的值与说明。
   * 返回：变化时重建业务字段的选择控件。
   */
  function select(key, title, choices) {
    const label = element("label", title);
    const input = element("select");
    input.setAttribute("aria-label", title);
    for (const [value, title] of choices) {
      const option = element("option", title);
      option.value = value;
      input.append(option);
    }
    input.addEventListener("change", () => {
      render(input.value);
    });
    label.append(input);
    fields.append(label);
    values[key] = input;
    return input;
  }

  /**
   * 业务作用：重建当前动作完整字段，互斥变体不携带上一种动作的隐藏输入。
   * 参数说明：
   * - variant：同一动作中用户明确选中的有限变体。
   * 返回：当前动作的独立输入，原请求核实身份保持不变。
   */
  function render(variant = "") {
    edited();
    fields.replaceChildren();
    values = {};
    field("operation_ms", "操作受理窗口（毫秒，1000至300000）", "60000", 6);
    if (kind.value === "cache_invalidate") {
      field("proxy", "缓存物理入口 proxy");
      field("route", "缓存路由 route");
    } else if (kind.value === "connections") {
      const selector = select("selector", "集群长连接选择器", [
        ["route", "路由名字"],
        ["ip", "精确IP"],
        ["consumer", "可信consumer"],
        ["stale", "早于配置代的原连接集合"],
      ]);
      selector.value = variant || "route";
      if (selector.value === "stale") {
        field("before", "早于配置代（完整十进制）", "", 20);
        field("grace_ms", "原连接排空宽限期（毫秒）", "0", 20);
      } else {
        field(
          "selector_value",
          "连接精确选择值",
          "",
          selector.value === "ip" ? 64 : 256,
        );
      }
    } else if (["blacklist", "interface_disable"].includes(kind.value)) {
      const choice = select("choice", "集群规则操作", [
        ["apply", "生效"],
        ["revoke", "撤销"],
      ]);
      choice.value = variant || "apply";
      if (kind.value === "blacklist") {
        field("ip", "集群精确IP", "", 64);
      } else {
        field("id", "集群规则精确id", "", 1024);
        if (choice.value === "apply") {
          field("path", "集群接口路径Glob", "", 2048);
          field(
            "methods",
            "集群HTTP方法（每行一个，空为全部）",
            "GET",
            528,
            true,
          );
          field("status", "集群固定响应状态（200至599）", "503", 3);
          field("body", "集群固定UTF-8正文", "disabled", 4096, true);
        }
      }
      if (choice.value === "apply") {
        field("ttl", "集群规则TTL（毫秒，留空为永久）", "60000", 20);
      }
    }
    controls();
  }

  /**
   * 业务作用：构造完整类型化业务动作，配置代保持文本，正文同时受编码后的JSON预算约束。
   * 参数说明: 无。
   * 返回：受理窗口和动作；非法输入不能进入条件请求。
   */
  function candidate() {
    const operation_ms = clusterDecimal(values.operation_ms.value, "300000");
    if (BigInt(operation_ms) < 1000n) {
      throw clusterInvalid();
    }
    /**
     * 业务作用：选择器只取当前可见字段，不从上一变体残留的控件恢复目标。
     * 参数说明：
     * - key：当前动作实际呈现的字段。
     * - maximum：该精确选择器的UTF-8预算。
     * 返回：通过原样文本检查的当前输入。
     */
    const value = (key, maximum = 256) =>
      clusterText(values[key]?.value, maximum);
    const ttl =
      values.ttl?.value === "" || !values.ttl
        ? null
        : clusterDecimal(values.ttl.value);
    if (ttl === "0") {
      throw clusterInvalid();
    }
    let action;
    if (kind.value === "cache_invalidate") {
      action = {
        kind: kind.value,
        proxy: value("proxy"),
        route: value("route"),
      };
    } else if (kind.value === "connections") {
      const by = values.selector.value;
      let selector;
      if (by === "stale") {
        const grace_ms = clusterDecimal(values.grace_ms.value, "31536000000");
        if (BigInt(grace_ms) >= BigInt(operation_ms)) {
          throw clusterInvalid();
        }
        selector = {
          by,
          before: clusterDecimal(values.before.value),
          grace_ms,
        };
      } else if (["route", "consumer", "ip"].includes(by)) {
        selector = {
          by,
          [by]: value("selector_value", by === "ip" ? 64 : 256),
        };
      } else {
        throw clusterInvalid();
      }
      action = {
        kind: kind.value,
        selector,
      };
    } else if (kind.value === "blacklist") {
      action = {
        kind: kind.value,
        ip: value("ip", 64),
        blocked: values.choice.value === "apply",
        ttl_ms: ttl,
      };
    } else if (kind.value === "interface_disable") {
      let rule = null;
      if (values.choice.value === "apply") {
        const methods = values.methods.value
          .split(/\r?\n/)
          .filter((method) => method !== "");
        const status = values.status.value;
        if (
          methods.length > 16 ||
          methods.some(
            (method) => !/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$/.test(method),
          ) ||
          !/^[2-5][0-9]{2}$/.test(status) ||
          new TextEncoder().encode(values.body.value).length > 4096
        ) {
          throw clusterInvalid();
        }
        rule = {
          path: value("path", 2048),
          methods,
          status: Number(status),
          body: values.body.value,
          ttl_ms: ttl,
        };
      }
      action = {
        kind: kind.value,
        id: value("id", 1024),
        disabled: rule !== null,
        rule,
      };
    } else {
      throw clusterInvalid();
    }
    const result = {
      action,
      operation_ms,
    };
    if (new TextEncoder().encode(JSON.stringify(result)).length > 16000) {
      throw clusterInvalid();
    }
    return result;
  }

  /**
   * 业务作用：统一取消旧显示权威并启动有限请求，异步结果只能回到同一可见页面。
   * 参数说明：
   * - work：获得同一取消信号的业务读取或单次显式写入。
   * 返回：当前请求的完成Promise，失败仅显示固定说明，不重试写入。
   */
  async function run(work) {
    if (!alive || document.hidden || active) {
      return;
    }
    const round = ++epoch;
    const controller = new AbortController();
    active = controller;
    clearTimeout(timer);
    timer = null;
    controls();
    try {
      /**
       * 业务作用：响应只能发布到原可见页面，取消等待不能把迟到结果交付给另一个范围。
       * 参数说明: 无。
       * 返回：同一请求代际和可见页面仍持有显示权威时为真。
       */
      const publish = () =>
        alive &&
        !document.hidden &&
        epoch === round &&
        !controller.signal.aborted;
      await work(controller.signal, publish);
    } catch {
      if (alive && epoch === round) {
        status.textContent = lookup
          ? "原操作仍需核实；请保留原键读取，不重新提交。"
          : "当前请求未完成，请重新读取当前权限与条件。";
      }
    } finally {
      if (active === controller) {
        active = null;
      }
      controls();
    }
  }

  /**
   * 业务作用：读取当前范围的动作目录，执行关闭后原持久记录仍可读取。
   * 参数说明: 无。
   * 返回：只启用服务端当前明确声明的动作位，不根据角色名推测。
   */
  async function load() {
    edited();
    capability = null;
    // 当前读取资格重新确认前撤下旧事实；失权或失败不能让历史正文继续停留在已撤权页面。
    original = cursor = null;
    records.replaceChildren();
    detail.replaceChildren();
    detail.hidden = true;
    kind.replaceChildren();
    fields.replaceChildren();
    values = {};
    await run(async (signal, publish) => {
      const { data } = await request(
        "/api/cluster/runtime-actions?scope=" + encodeURIComponent(scope.value),
        { signal },
      );
      if (!publish()) {
        return;
      }
      if (
        data?.execution_scope !== "cluster" ||
        data.scope !== scope.value ||
        !Array.isArray(data.actions) ||
        data.actions.length > 4
      ) {
        throw clusterInvalid();
      }
      const seen = new Set();
      for (const action of data.actions) {
        if (
          !Object.hasOwn(clusterKinds, action.kind) ||
          seen.has(action.kind) ||
          action.read !== true ||
          typeof action.execute !== "boolean"
        ) {
          throw clusterInvalid();
        }
        seen.add(action.kind);
        const option = element(
          "option",
          clusterKinds[action.kind][0] + (action.execute ? "" : "（只读）"),
        );
        option.value = action.kind;
        kind.append(option);
      }
      capability = data;
      render();
      status.textContent =
        "当前范围 " + scope.value + "；原操作受理不代表节点效果完成。";
    });
  }

  /**
   * 业务作用：展示完整独立条件和原输入，操作者确认后才能创建一次原请求。
   * 参数说明：
   * - event：当前表单提交事件。
   * 返回：只读条件，不写节点，也不生成业务操作。
   */
  async function prepare(event) {
    event.preventDefault();
    if (review.disabled) {
      return;
    }
    edited();
    await run(async (signal, publish) => {
      const input = candidate();
      const { data } = await request(
        "/api/cluster/runtime-actions/conditions?scope=" +
          encodeURIComponent(scope.value),
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(input),
          signal,
        },
      );
      if (!publish()) {
        return;
      }
      clusterRoster(data, scope.value, false);
      if (
        !clusterSameAction(input.action, data.action) ||
        data.operation_ms !== input.operation_ms ||
        typeof data.can_submit !== "boolean"
      ) {
        throw clusterInvalid();
      }
      conditionContent.append(
        element("h2", "完整条件复核"),
        element(
          "p",
          "原范围 " +
            data.scope +
            " · " +
            clusterKinds[data.action.kind][0] +
            " · 受理窗口 " +
            data.operation_ms +
            " 毫秒",
        ),
        element(
          "p",
          "完整声明 " +
            data.target_count +
            " 节点；可执行 " +
            data.available_count +
            " 节点。不可用和不支持的节点仍在原分母。",
        ),
      );
      if (data.shared_effect_may_affect_unselected_consumers) {
        conditionContent.append(
          element(
            "p",
            "共享后端效果可能影响未列入此次观察分母的消费者。每个实际共享域只有原唯一写者，观察者只确认自身数据面。",
          ),
        );
      }
      for (const target of data.targets) {
        conditionContent.append(
          element(
            "p",
            target.node_id +
              " · " +
              clusterOutcomes[target.outcome] +
              " · " +
              clusterRole(target.effect_role),
          ),
        );
      }
      if (data.can_submit && data.available_count > 0) {
        prepared = {
          ...input,
          condition_sha256: data.condition_sha256,
        };
      }
      preview.hidden = false;
      status.textContent =
        "完整条件已读。原输入保持在表单中，请确认作用范围和不可自动回滚的效果。";
    });
  }

  /**
   * 业务作用：展示原持久记录并提供当前主体有权执行的明确控制，关闭阶段不升级为业务成功。
   * 参数说明：
   * - value：已经完整验证的原父操作。
   * 返回：当前完整原分母、独立证据与有限只读跟踪入口。
   */
  function show(value) {
    original = value;
    detail.hidden = false;
    detail.replaceChildren(element("h2", "原操作 " + value.operation_id));
    detail.append(
      element(
        "p",
        "原范围 " + value.scope + " · " + clusterKinds[value.action.kind][0],
      ),
      element(
        "p",
        "状态 " +
          value.state +
          "；完整分母 " +
          value.target_count +
          "；业务完成 " +
          value.completed_count +
          "；结果已知 " +
          value.settled_count +
          "；责任关闭 " +
          value.released_count +
          "；效果未知 " +
          value.effect_unknown_count,
      ),
      element(
        "p",
        "共享域写入 " +
          value.shared_write_count +
          "；本机观察 " +
          (value.local_observed_count ?? "该动作不声明") +
          "。关闭信号和连接剩余均针对原冻结集合，不代表客户端确认。",
        "subtle",
      ),
    );
    for (const target of value.targets) {
      detail.append(
        element(
          "p",
          target.node_id +
            " · " +
            clusterOutcomes[target.initial_outcome] +
            " · " +
            clusterRole(target.effect_role) +
            " · " +
            clusterEvidence(target),
        ),
      );
    }
    const read = element("button", "读取该原操作");
    read.addEventListener("click", () => {
      polls = 0;
      void readOriginal(value.scope, value.operation_id, false);
    });
    const follow = element("button", "有限跟踪该原操作（最多20次）");
    follow.disabled = value.state === "complete";
    follow.addEventListener("click", () => {
      polls = 0;
      void readOriginal(value.scope, value.operation_id, true);
    });
    detail.append(read, follow);
    for (const [choice, title] of [
      ["cancel", "取消尚未执行的原准备"],
      ["recheck", "核实原未知操作（不再执行）"],
    ]) {
      if (value.controls[choice] !== true) {
        continue;
      }
      const label = element(
        "label",
        "确认对该原操作" + title,
        "runtime-confirmation",
      );
      const checked = element("input");
      checked.type = "checkbox";
      checked.setAttribute("aria-label", "确认原操作" + choice);
      const button = element("button", title);
      button.disabled = true;
      checked.addEventListener("change", () => {
        button.disabled = !checked.checked || active !== null;
      });
      button.addEventListener("click", () => {
        if (!checked.checked || active) {
          return;
        }
        checked.checked = false;
        button.disabled = true;
        void decide(value, choice);
      });
      label.append(checked);
      detail.append(label, button);
    }
    controls();
  }

  /**
   * 业务作用：原操作只做有限读取，接管、超时或旧回执不能从页面触发另一次执行。
   * 参数说明：
   * - requestedScope：该原操作的明确范围。
   * - id：原随机操作身份。
   * - follow：是否继续最多二十次的有限读取。
   * 返回：原身份与完整分母不变的当前事实，失败停止轮询。
   */
  async function readOriginal(requestedScope, id, follow) {
    let again = false;
    await run(async (signal, publish) => {
      const { data } = await request(
        "/api/cluster/runtime-actions/" +
          id +
          "?scope=" +
          encodeURIComponent(requestedScope),
        { signal },
      );
      if (!publish()) {
        return;
      }
      const value = clusterRecord(
        data,
        requestedScope,
        original?.operation_id === id ? original : null,
      );
      show(value);
      polls += 1;
      again =
        follow &&
        polls < 20 &&
        value.state !== "complete" &&
        value.state !== "unknown";
      status.textContent =
        "已读取原操作；" +
        (again ? "继续有限只读跟踪。" : "跟踪已停止，可显式再次读取。");
    });
    if (again && alive && !document.hidden) {
      timer = setTimeout(() => {
        void readOriginal(requestedScope, id, true);
      }, 2000);
    }
  }

  /**
   * 业务作用：提交一次已确认候选，在发送前保存原键，任何未知都禁止自动或同键POST重试。
   * 参数说明: 无。
   * 返回：已受理原操作或只允许读取的未知身份，不把受理显示为效果完成。
   */
  async function submit() {
    if (create.disabled || !prepared) {
      return;
    }
    const input = prepared;
    const key = Array.from(crypto.getRandomValues(new Uint8Array(24)), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
    lookup = {
      scope: scope.value,
      key,
      id: null,
    };
    edited();
    await run(async (signal, publish) => {
      try {
        const response = await request(
          "/api/cluster/runtime-actions?scope=" +
            encodeURIComponent(lookup.scope),
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "idempotency-key": key,
            },
            body: JSON.stringify(input),
            signal,
          },
        );
        if (!publish()) {
          return;
        }
        if (response.status !== 202) {
          throw clusterInvalid();
        }
        const value = clusterRecord(response.data, lookup.scope);
        lookup.id = value.operation_id;
        show(value);
        status.textContent = "原操作已持久受理；节点效果仍以原记录为准。";
      } catch (error) {
        if (publish()) {
          status.textContent = "提交结果尚不确定；仅按原键核实，不重新提交。";
          // 只有服务端固定的提交前拒绝能解除未知责任，网络、解析错误和任何服务端异常都保留原键。
          if (
            [400, 403, 404, 409, 410, 429].includes(error.status) &&
            error.resolveOriginalKey === false
          ) {
            lookup = null;
            status.textContent = "服务端明确拒绝本次受理，请重新读取条件。";
          }
        }
      }
    });
  }

  /**
   * 业务作用：按同一原主体和原键解析持久身份，暂时缺席不证明提交已经回滚。
   * 参数说明: 无。
   * 返回：已找到的原操作，缺席或失权仍保留原键供稍后显式读取。
   */
  async function resolveKey() {
    if (!lookup) {
      return;
    }
    const expected = lookup;
    await run(async (signal, publish) => {
      const { data } = await request(
        "/api/cluster/runtime-actions/resolve?scope=" +
          encodeURIComponent(expected.scope),
        {
          headers: { "idempotency-key": expected.key },
          signal,
        },
      );
      if (!publish() || lookup !== expected) {
        return;
      }
      const value = clusterRecord(data, expected.scope);
      if (expected.id && expected.id !== value.operation_id) {
        throw clusterInvalid();
      }
      expected.id = value.operation_id;
      show(value);
      status.textContent = "已按原键找到同一操作；未重新提交。";
    });
  }

  /**
   * 业务作用：对原操作保存一次明确取消或只读核实决定，失败后只读取原操作。
   * 参数说明：
   * - value：用户明确查看并确认的原记录。
   * - choice：固定取消或核实用途。
   * 返回：原操作当前记录或未知说明，不自动重发控制请求。
   */
  async function decide(value, choice) {
    await run(async (signal, publish) => {
      try {
        const response = await request(
          "/api/cluster/runtime-actions/" +
            value.operation_id +
            "/" +
            choice +
            "?scope=" +
            encodeURIComponent(value.scope),
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ condition_sha256: value.condition_sha256 }),
            signal,
          },
        );
        if (publish()) {
          if (response.status !== 202) {
            throw clusterInvalid();
          }
          show(clusterRecord(response.data, value.scope, value));
          status.textContent = "原操作控制已受理，请继续读取原记录。";
        }
      } catch {
        if (publish()) {
          // 控制提交后的网络异常不能重开旧按钮，必须读取原事实后重新取得当前控制资格。
          show({
            ...value,
            controls: {
              cancel: false,
              recheck: false,
            },
          });
          status.textContent =
            "控制结果尚不确定，请先读取该原操作；不会重发控制请求。";
        }
      }
    });
  }

  /**
   * 业务作用：有界替换当前十六条历史页，翻页不在浏览器累积完整动作历史。
   * 参数说明：
   * - after：上一页服务端返回的规范游标，可为空。
   * 返回：同一动作和范围的有限记录，逐条点击才读取当前完整事实。
   */
  async function readPage(after = null) {
    await run(async (signal, publish) => {
      const path =
        "/api/cluster/runtime-actions/records?scope=" +
        encodeURIComponent(scope.value) +
        "&kind=" +
        encodeURIComponent(kind.value) +
        (after ? "&after=" + after : "");
      const { data } = await request(path, { signal });
      if (!publish()) {
        return;
      }
      if (
        data?.execution_scope !== "cluster" ||
        !Array.isArray(data.records) ||
        data.records.length > 16 ||
        (data.next_after !== null && !/^[0-9a-f]{32}$/.test(data.next_after))
      ) {
        throw clusterInvalid();
      }
      const page = data.records.map((record) =>
        clusterRecord(record, scope.value),
      );
      records.replaceChildren();
      for (const record of page) {
        if (record.action.kind !== kind.value) {
          throw clusterInvalid();
        }
        const button = element(
          "button",
          record.operation_id +
            " · " +
            record.state +
            " · 原分母 " +
            record.target_count,
        );
        button.addEventListener("click", () => {
          void readOriginal(record.scope, record.operation_id, false);
        });
        records.append(button);
      }
      cursor = data.next_after;
      status.textContent =
        "本页 " + page.length + " 条原操作；只读浏览不会唤醒未知任务。";
    });
  }

  /**
   * 业务作用：页面隐藏或范围变化时立即撤销显示权威，保留至多原键和原身份供显式核实。
   * 参数说明: 无。
   * 返回：全部用户正文、复核、历史和结果清空，隐藏期间无轮询或写入。
   */
  function suspend() {
    epoch += 1;
    active?.abort();
    active = null;
    clearTimeout(timer);
    timer = null;
    prepared = original = capability = cursor = null;
    values = {};
    fields.replaceChildren();
    kind.replaceChildren();
    conditionContent.replaceChildren();
    records.replaceChildren();
    detail.replaceChildren();
    detail.hidden = true;
    confirm.checked = false;
    preview.hidden = true;
    status.textContent = lookup
      ? "原请求身份已保留，请显式按原键核实。"
      : "显示已清空，请显式读取当前能力。";
    controls();
  }

  /**
   * 业务作用：隐藏页面不继续保留动作正文或后台请求，重新可见时等待明确读取。
   * 参数说明: 无。
   * 返回：隐藏时清空敏感内容，可见时不自动请求。
   */
  function visibility() {
    if (document.hidden) {
      suspend();
    }
  }
  refresh.addEventListener("click", () => {
    void load();
  });
  scope.addEventListener("change", () => {
    suspend();
    void load();
  });
  kind.addEventListener("change", () => {
    records.replaceChildren();
    cursor = null;
    render();
  });
  form.addEventListener("submit", prepare);
  confirm.addEventListener("change", controls);
  create.addEventListener("click", () => {
    void submit();
  });
  resolveOriginal.addEventListener("click", () => {
    void resolveKey();
  });
  reset.addEventListener("click", () => {
    if (!reset.disabled) {
      lookup = null;
      suspend();
      void load();
    }
  });
  list.addEventListener("click", () => {
    void readPage();
  });
  next.addEventListener("click", () => {
    if (cursor) {
      void readPage(cursor);
    }
  });
  document.addEventListener("visibilitychange", visibility);
  preview.hidden = true;
  detail.hidden = true;
  controls();
  void load();
  return () => {
    alive = false;
    lookup = null;
    suspend();
    document.removeEventListener("visibilitychange", visibility);
    root.replaceChildren();
  };
}

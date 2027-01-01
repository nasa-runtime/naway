import { element } from "../core/dom.js";
import { request } from "../core/http.js";

const states = {
  queued: "等待执行",
  running: "正在执行",
  cancelling: "正在取消，等待进程退出",
  cleanup_pending: "进程退出尚未确认，仍占用额度",
  finished: "执行结束",
  cancelled: "已取消",
  deadline: "到达期限",
  authority_changed: "权限已变化",
  grant_unavailable: "入口授权已失效",
  result_limit: "超出结果容量",
  pending: "等待派发",
  not_run: "未运行",
  passed: "通过",
  failed: "未通过",
  uncovered: "未覆盖",
};
const actions = {
  executed: "独立执行",
  simulated: "模拟应答",
  condition_false: "条件不成立",
  needs_request_path: "未提供请求路径",
  needs_response_status: "未提供最终响应状态",
  earlier_terminal: "前序已终止",
  fixture_missing: "缺少模拟应答",
  disabled: "已关闭",
  not_bound: "未绑定",
  unavailable: "无法执行",
  projection_failed: "投影失败",
};

/**
 * 业务作用：按本次样本实际所属路由显示静态变化，避免跨路由套用另一份绑定的配置。
 * 参数说明:
 * - `parent`：当前路由或样本的展示区域。
 * - `changes`：受限参数投影的差异列表。
 * 返回：按业务来源列出可见变化，不补全隐藏值。
 */
function configuration(parent, changes) {
  for (const change of changes ?? []) {
    const label =
      change.kind === "config"
        ? `${change.binding}.config${change.path} · ${JSON.stringify(change.before)} → ${JSON.stringify(change.after)}`
        : [change.binding, change.kind].filter(Boolean).join(" · ");
    parent.append(element("p", label, "subtle"));
  }
}

/**
 * 业务作用：展示每个样本实际派发、跳过、上游尝试与最终头部，保留独立的预期核对结果。
 * 参数说明:
 * - `title`：当前侧的计划名称。
 * - `outcome`：本次执行已提交的样本结果。
 * 返回：只含纯文本的执行明细。
 */
function outcomeView(title, outcome) {
  const box = element("div", "", "plugin-detail");
  box.append(
    element(
      "h4",
      `${title} · ${states[outcome.verdict]} · 独立执行 ${outcome.calls} 次 · 模拟 ${outcome.simulated_calls} 次`,
    ),
    element("p", `终态 ${outcome.terminal} · 状态 ${outcome.status ?? "未知"}`),
  );
  if (outcome.attempts.length) {
    box.append(
      element(
        "p",
        "模拟上游 · " + outcome.attempts.map((item) => item.status).join(" → "),
      ),
    );
    for (const attempt of outcome.attempts) {
      const detail = element("details");
      detail.append(
        element(
          "summary",
          `第 ${attempt.attempt} 次模拟发送 · ${attempt.status}`,
        ),
        element("code", JSON.stringify(attempt.request_headers)),
      );
      box.append(detail);
    }
  }
  if (outcome.expectation_misses.length) {
    box.append(
      element(
        "p",
        "预期不符 · " + outcome.expectation_misses.join("、"),
        "status-pill warning",
      ),
    );
  }
  const steps = element("ol", "", "plugin-steps");
  for (const event of outcome.events) {
    const row = element("li");
    row.append(
      element(
        "strong",
        [
          event.phase,
          event.binding,
          actions[event.reason] ?? event.reason,
          event.result,
        ]
          .filter(Boolean)
          .join(" · "),
      ),
    );
    for (const [name, value] of [
      ["入口投影", event.projection],
      ["输出", event.outputs],
      ["头部写入", event.set_headers],
      ["尾部写入", event.set_trailers],
      ["缓存决定", event.cache],
      ["本地响应", event.local_response],
      ["合成候选选择", event.selection],
    ]) {
      if (value && Object.keys(value).length) {
        row.append(
          element("p", name, "subtle"),
          element("code", JSON.stringify(value)),
        );
      }
    }
    if (event.phase === "quota") {
      row.append(
        element(
          "p",
          `临时额度 · ${event.policy} · 已用 ${event.used} / ${event.limit} · 本次申请 ${event.cost}`,
        ),
      );
    }
    steps.append(row);
  }
  box.append(
    steps,
    element("p", "提交的请求头和响应头", "subtle"),
    element(
      "pre",
      JSON.stringify(
        {
          request: outcome.request_headers,
          response: outcome.response_headers,
        },
        null,
        2,
      ),
    ),
  );
  return box;
}

/**
 * 业务作用：按独立执行证据区分配置变化、行为差异、调用次数和无法比较的样本。
 * 参数说明:
 * - `sample`：进度页内的单条结果或等待状态。
 * - `data`：对应任务冻结的多路由计划和配置差异。
 * 返回：可展开查看第一次分歧和双侧执行过程的样本行。
 */
function sampleView(sample, data) {
  if (sample.state !== "completed") {
    return element(
      "p",
      sample.id + " · " + (states[sample.state] ?? sample.state),
      "subtle",
    );
  }
  const diff = sample.comparison;
  const status = diff
    ? !diff.comparable
      ? "不可比较"
      : diff.behavior_changed
        ? "行为变化"
        : "行为不变"
    : states[sample.baseline.verdict];
  const detail = element("details", "", "panel");
  const title = element("summary", `${sample.id} · ${status}`);
  if (diff?.calls_changed) {
    title.append(
      element(
        "small",
        ` · 独立执行 ${sample.baseline.calls} → ${sample.candidate.calls} · 模拟 ${sample.baseline.simulated_calls} → ${sample.candidate.simulated_calls}`,
      ),
    );
  }
  detail.append(title);
  if (diff) {
    const plan =
      sample.route === data.baseline.route
        ? data
        : data.other_routes[sample.route];
    configuration(detail, plan.configuration_changes);
    if (diff.first_difference) {
      const first = diff.first_difference;
      detail.append(
        element(
          "p",
          "首次不同 · " +
            [first.phase, first.binding, first.field]
              .filter(Boolean)
              .join(" / "),
        ),
      );
    }
    if (diff.changed_fields.length) {
      detail.append(
        element("p", "变化字段 · " + diff.changed_fields.join("、")),
      );
    }
  }
  detail.append(outcomeView("活动计划", sample.baseline));
  if (sample.candidate) {
    detail.append(outcomeView("候选计划", sample.candidate));
  }
  return detail;
}

/**
 * 业务作用：在选定路由上编辑合成样本，独立运行活动版或比较已预检的草稿。
 * 参数说明:
 * - `parent`：归属于当前工作区的试跑面板。
 * - `options`：冻结的工作区、路由、配置代、可选预检结果和页面控件。
 * 返回：离开作用域时中止读取、清理定时器并丢弃结果的函数。已受理任务按服务端期限回收。
 */
export function simulations(parent, options) {
  const { base, item, generation, draft, button, field, explainStep, close } =
    options;
  const controller = new AbortController();
  const root = base + "/simulations";
  const target = {
    workspace: item.workspace,
    proxy: item.proxy,
    route: item.route,
  };
  const heading = element("h3", `隔离试跑 · ${item.proxy} / ${item.route}`);
  const controls = element("div", "", "plugin-form");
  const plan = field(controls, "试跑计划", element("select"));
  plan.append(new Option("仅活动版", "active"));
  if (draft) {
    plan.append(new Option("活动版与已预检草稿", "compare"));
    plan.value = "compare";
  }
  const binding = field(controls, "执行范围", element("select"));
  binding.append(new Option("整条执行链", ""));
  for (const step of item.steps) {
    binding.append(new Option(`${step.binding} / ${step.entry}`, step.binding));
  }
  const revision = field(controls, "模拟依赖修订", element("input"));
  revision.value = "synthetic";
  const clock = field(controls, "模拟时钟（毫秒）", element("input"));
  clock.type = "number";
  clock.value = String(Date.now());
  const editor = element("div", "", "plugin-form");
  const samples = field(editor, "合成样本 JSON", element("textarea"));
  samples.rows = 10;
  samples.maxLength = 128 * 1024;
  samples.spellcheck = false;
  samples.value = JSON.stringify(
    [
      {
        id: "example",
        method: "GET",
        request_headers: {},
        upstream: [200],
        expect: {},
      },
    ],
    null,
    2,
  );
  const bar = element("div", "", "monitor-toolbar");
  const message = element("p", "", "subtle");
  message.setAttribute("role", "status");
  const result = element("div", "", "plugin-detail");
  const note = element(
    "p",
    "只填写合成值，不要粘贴线上请求、令牌或 Cookie。可在每条样本使用 route 指定同代理的其他路由，单入口用 inputs 提供上游属性。",
    "subtle",
  );
  const launch = button("运行样本", () => perform(start));
  const explain = button("解释选中计划", () => perform(describe));
  const cancel = button("取消试跑", () =>
    perform(async () => {
      const page = await read(root + "/" + job + "/cancel", { method: "POST" });
      display(page);
    }),
  );
  const refresh = button("刷新试跑进度", () => perform(() => pageAt(offset)));
  bar.append(explain, launch, cancel, refresh, button("关闭试跑面板", close));
  parent.replaceChildren(heading, note, controls, editor, bar, message, result);
  parent.hidden = false;
  parent.scrollIntoView?.({ block: "nearest" });
  let job = null;
  let timer = null;
  let expiry = null;
  let offset = 0;
  let pending = false;
  let running = false;
  let retry = null;
  const size = 4;

  /**
   * 业务作用：保持执行中的输入和目标不变，避免将旧任务结果归给已编辑的新样本。
   * 参数说明: 无。
   * 返回：更新控制项的可用性，正在等待回收时保留查看进度入口。
   */
  function lock() {
    controls.inert = editor.inert = pending || running;
    explain.disabled = launch.disabled = pending || running;
    cancel.hidden = !running;
    cancel.disabled = pending;
    refresh.hidden = !job;
    refresh.disabled = pending;
    result.inert = pending;
  }

  /**
   * 业务作用：丢弃已变化或超过保留期的结果，禁止迟到的分页覆盖新计划。
   * 参数说明: 无。
   * 返回：清空展示与定时器，未显式取消的服务端任务仍由其原期限约束。
   */
  function reset() {
    clearTimeout(timer);
    clearTimeout(expiry);
    result.replaceChildren();
    message.textContent = "";
    running = false;
    job = null;
    offset = 0;
    retry = null;
    lock();
  }

  /**
   * 业务作用：沿原平台或项目路径发送请求并核对响应配置代。
   * 参数说明:
   * - `path`：本次访问的同源管理路径。
   * - `init`：明确的请求方法、草稿强条件或样本输入。
   * 返回：当前可见配置代的响应，离开视图或切换身份后丢弃。
   */
  async function read(path, init = {}) {
    const { data } = await request(path, {
      ...init,
      signal: controller.signal,
    });
    if (controller.signal.aborted || document.hidden || !parent.isConnected) {
      throw new DOMException("视图已关闭", "AbortError");
    }
    if (data.generation !== generation) {
      throw new Error("本机配置已变化，请刷新。");
    }
    return data;
  }

  /**
   * 业务作用：串行执行页面选择的管理动作，授权或基线变化时撤下旧结果。
   * 参数说明:
   * - `task`：计划查看、试跑、分页或取消动作。
   * 返回：完成后恢复允许的控制项，失败时不推断试跑成功。
   */
  async function perform(task) {
    if (pending || controller.signal.aborted) {
      return;
    }
    clearTimeout(timer);
    pending = true;
    lock();
    try {
      await task();
    } catch (error) {
      if (controller.signal.aborted) {
        return;
      }
      if ([401, 403, 404, 409, 412, 503].includes(error.status)) {
        reset();
      }
      message.textContent = error.message;
    } finally {
      pending = false;
      lock();
    }
  }

  /**
   * 业务作用：为每一页核对原任务号并按服务器时钟清除过期数据。
   * 参数说明:
   * - `data`：持久审计通过后返回的试跑状态和当前页。
   * 返回：更新结论、样本明细、翻页动作和执行中的进度轮询。
   */
  function display(data) {
    if (
      job !== data.id ||
      data.workspace !== item.workspace ||
      data.baseline.plan_sha256 !== item.plan_digest
    ) {
      throw new Error("任务与选中的计划不一致。");
    }
    clearTimeout(expiry);
    const left = Math.min(300000, data.expires_at_ms - data.server_time_ms);
    if (!(left > 0)) {
      reset();
      message.textContent = "试跑结果已过期。";
      return;
    }
    expiry = setTimeout(() => {
      reset();
      message.textContent = "试跑结果已过期。";
    }, left);
    running = ["queued", "running", "cancelling"].includes(data.state);
    offset = data.offset;
    const summary = data.summary;
    message.textContent = `${states[data.state] ?? data.state} · 已完成 ${data.completed} / ${data.total} · ${new Date(data.expires_at_ms).toLocaleTimeString()} 到期`;
    const evidence = element("details");
    evidence.append(element("summary", "任务与复验摘要"));
    for (const [label, value] of [
      ["本机任务", data.id],
      ["样本", data.suite_sha256],
      ["活动计划", data.baseline.plan_sha256],
      ["候选计划", data.candidate?.plan_sha256],
      ["结果", data.result_sha256],
    ]) {
      if (value) {
        evidence.append(element("p", label, "subtle"), element("code", value));
      }
    }
    result.replaceChildren(evidence);
    if (data.candidate) {
      result.append(
        element(
          "h4",
          `改动 ${data.changed_routes} 条路由，${data.completed} 条已完成样本中 ${summary.behavior_changed} 条行为变化`,
        ),
        element(
          "p",
          `调用次数变化 ${summary.calls_changed} · 不可比较 ${summary.incomparable}`,
          "subtle",
        ),
      );
      configuration(result, data.configuration_changes);
    }
    result.append(
      element(
        "p",
        `未通过 ${summary.failed} · 未覆盖 ${summary.uncovered}`,
        "subtle",
      ),
    );
    result.append(...data.samples.map((sample) => sampleView(sample, data)));
    if (offset > 0) {
      result.append(
        button("上一页样本", () =>
          perform(() => pageAt(Math.max(0, offset - size))),
        ),
      );
    }
    if (data.more) {
      result.append(
        button("下一页样本", () => perform(() => pageAt(offset + size))),
      );
    }
    if (running) {
      timer = setTimeout(() => perform(() => pageAt(offset)), 650);
    }
  }

  /**
   * 业务作用：只读取原任务中已选择的一页，不重新执行样本。
   * 参数说明:
   * - `next`：目标页第一条样本的零起始下标。
   * 返回：在同一试跑面板展示经原任务号复验的结果。
   */
  async function pageAt(next) {
    display(await read(`${root}/${job}?offset=${next}&limit=${size}`));
  }

  /**
   * 业务作用：按同一工作区和代理解释指定路由，其他路由的计划摘要也由服务端确认。
   * 参数说明:
   * - `route`：实际选择的路由名。
   * - `candidate`：是否携带已预检的变更意图。
   * - `sample`：用于解释条件的首条合成输入。
   * 返回：已核对计划版本的静态解释，不执行入口代码。
   */
  async function explanation(route, candidate = false, sample = null) {
    const headers = { "Content-Type": "application/json" };
    const body = {
      ...target,
      route,
      method: sample?.method ?? "GET",
      status: sample?.upstream?.at(-1),
      include_parameters: !!sample,
    };
    if (route === item.route) {
      body.plan_sha256 = item.plan_digest;
    }
    if (candidate) {
      headers["If-Match"] = draft.etag;
      body.candidate = draft.intent;
      body.plan_sha256 = draft.digest;
    }
    if (sample && binding.value) {
      body.binding = binding.value;
    }
    const data = await read(base + "/explain", {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    if (data.draft !== candidate || data.simulation.route !== route) {
      throw new Error("计划来源与当前选择不一致。");
    }
    return data.simulation;
  }

  /**
   * 业务作用：解释主路由的第一条样本，选择候选时明确标出草稿来源。
   * 参数说明: 无。
   * 返回：静态步骤、依赖及可见参数，不派发试跑。
   */
  async function describe() {
    reset();
    const sample = JSON.parse(samples.value).find(
      (row) => !row.route || row.route === item.route,
    );
    if (!sample) {
      throw new Error("需要一条主路由样本。");
    }
    const candidate = plan.value === "compare";
    const data = await explanation(item.route, candidate, sample);
    message.textContent =
      (candidate ? "草稿" : "活动版") + " · 静态解释 · " + sample.id;
    const steps = element("ol", "", "plugin-steps");
    for (const step of data.steps) {
      if (!binding.value || step.binding === binding.value) {
        steps.append(explainStep(step));
      }
    }
    if (!steps.childElementCount) {
      steps.append(
        element(
          "li",
          actions[data.selection?.reason ?? data.reason] ?? "没有启用的入口",
        ),
      );
    }
    result.replaceChildren(element("code", data.plan_digest), steps);
  }

  /**
   * 业务作用：把同组样本和模拟依赖绑定到各路由的确切摘要，重复请求沿用相同幂等键。
   * 参数说明: 无。
   * 返回：受理后展示本机任务；失败时不将未知受理状态标成通过。
   */
  async function start() {
    const items = JSON.parse(samples.value);
    if (!Array.isArray(items) || !items.length || items.length > 32) {
      throw new Error("请输入 1 至 32 条样本组成的数组。");
    }
    const compare = plan.value === "compare";
    const routes = new Set(items.map((row) => row.route ?? item.route));
    if (
      !routes.has(item.route) ||
      routes.size > 8 ||
      (binding.value && routes.size > 1)
    ) {
      throw new Error("需要包含主路由，整链最多 8 条路由，单入口仅限主路由。");
    }
    const body = {
      ...target,
      plan_sha256: item.plan_digest,
      suite: {
        binding: binding.value || null,
        revision: revision.value,
        now_ms: Number(clock.value),
        samples: items,
      },
      other_routes: Object.create(null),
    };
    const headers = { "Content-Type": "application/json" };
    if (compare) {
      headers["If-Match"] = draft.etag;
      body.candidate = { plan_sha256: draft.digest, intent: draft.intent };
    }
    for (const route of routes) {
      if (route === item.route) {
        continue;
      }
      const other = await explanation(route);
      const pair = { plan_sha256: other.plan_digest };
      if (compare) {
        const changed = draft.plans.find(
          (row) => row.proxy === item.proxy && row.route === route,
        );
        pair.candidate_sha256 = changed?.candidate ?? other.plan_digest;
      }
      body.other_routes[route] = pair;
    }
    const payload = JSON.stringify(body);
    if (!retry || payload !== retry.payload) {
      retry = { payload, key: crypto.randomUUID() };
    }
    headers["Idempotency-Key"] = retry.key;
    message.textContent = "正在核对计划与试跑许可…";
    result.replaceChildren();
    const data = await read(root, { method: "POST", headers, body: payload });
    job = data.id;
    retry = null;
    display(data);
  }

  controls.addEventListener("input", reset);
  editor.addEventListener("input", reset);
  lock();
  return () => {
    controller.abort();
    clearTimeout(timer);
    clearTimeout(expiry);
    parent.replaceChildren();
    parent.hidden = true;
  };
}

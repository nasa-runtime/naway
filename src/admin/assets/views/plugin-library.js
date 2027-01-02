import { element } from "../core/dom.js";

const digestPattern = /^sha256:[a-f0-9]{64}$/;
const failures = {
  verification_failed:
    "验签或包名策略未通过。请核对完整包、发布者和允许的前缀。",
  digest_mismatch: "仓库返回的内容与指定摘要不一致。",
  version_conflict: "同一发布者已经登记了该版本的其他内容。",
  authority_changed: "配置已换代或导入资格已过期，请重新读取来源。",
  artifact_capacity: "本机制品存储额度不足。",
};

/**
 * 业务作用：在登记前读取服务器复验过的版本，前端不解包也不执行发布方代码。
 * 参数说明:
 * - `ui`：当前配置代的表单、请求与草稿入口。
 * - `parent`：展示清单和登记资格的局部区域。
 * - `artifact`：已入库的精确版本摘要。
 * - `fetchData`：受当前页面代保护的请求函数。
 * 返回：只允许从当前工作区的已核实材料生成登记草稿。
 */
async function inspect(ui, parent, artifact, fetchData) {
  if (!digestPattern.test(artifact)) {
    throw new Error("制品身份不完整。");
  }
  const response = await fetchData("/api/plugins/artifacts/" + artifact);
  const item = response.artifact;
  if (
    response.generation !== ui.report.generation ||
    item?.artifact !== artifact
  ) {
    throw new Error("制品或配置代已变化，请刷新。");
  }
  parent.replaceChildren(
    element("h3", item.namespace + " / " + item.plugin),
    element("code", artifact),
    element(
      "p",
      item.runtime.kind +
        " · " +
        item.hooks.map((hook) => hook.phase + " / " + hook.entry).join("、"),
    ),
    element(
      "pre",
      JSON.stringify({ hooks: item.hooks, schema: item.schema }, null, 2),
    ),
  );
  if (item.registered) {
    parent.append(element("p", "此版本已在活动配置中登记。"));
  } else if (ui.canRegister) {
    parent.append(
      ui.button("将登记加入草稿", () =>
        ui.enqueue("登记 " + item.plugin, () => ({
          operation: "register_artifact",
          artifact: item.artifact,
          namespace: item.namespace,
          plugin: item.plugin,
        })),
      ),
    );
  } else {
    parent.append(
      element(
        "p",
        "版本已入库。登记需要平台工作区及相应写入和复核流程。",
        "subtle",
      ),
    );
  }
}

/**
 * 业务作用：按原任务号查询结果，验证未完成或网络中断时保留可人工复查的标识。
 * 参数说明:
 * - `ui`：页面请求与表单能力。
 * - `parent`：本次查询结果区域。
 * - `id`：服务端签发的任务号。
 * - `fetchData`：跟随页面生命周期的读取函数。
 * 返回：已验签的版本可继续复核登记，其他状态只显示证据和处置提示。
 */
async function receipt(ui, parent, id, fetchData) {
  if (!digestPattern.test(id)) {
    throw new Error("请输入带 sha256 前缀的导入任务号。");
  }
  const path = "/api/plugins/imports/" + id;
  const result = await fetchData(path);
  if (
    result.job?.import_id !== id ||
    result.generation !== ui.report.generation
  ) {
    throw new Error("导入任务与当前配置代不一致，请刷新后按原编号查询。");
  }
  const job = result.job;
  if (job.status === "verified") {
    await inspect(ui, parent, job.artifact, fetchData);
    parent.prepend(element("p", "验签通过 · 已入库"));
  } else if (job.status === "rejected") {
    parent.replaceChildren(
      element("p", failures[job.reason] ?? "制品未通过验证。"),
    );
  } else if (job.status === "interrupted") {
    parent.replaceChildren(
      element("p", "验证中断。请使用原操作键和相同内容重试。"),
    );
  } else {
    parent.replaceChildren(element("p", "已受理，验证中。请再次查询原任务。"));
  }
}

/**
 * 业务作用：将文件上传与仓库取件限制在节点允许的范围，未知提交结果只允许按原操作键重试。
 * 参数说明:
 * - `ui`：携带部署能力和页面代的表单接口。
 * - `parent`：导入字段与按钮区域。
 * - `output`：导入状态和验签回执区域。
 * - `ticket`：可复制的原始任务标识输入框。
 * 返回：用户主动提交时发送唯一一次取件请求，登记和启用始终是后续独立动作。
 */
function upload(ui, parent, output, ticket) {
  const sources = ui.report.capabilities.sources.filter(
    (rule) => rule.upload || rule.repositories.length,
  );
  if (!sources.length) {
    parent.append(element("p", "当前没有可用的发布来源。"));
    return;
  }
  const owner = ui.field(
    parent,
    "发布命名空间",
    ui.choose(sources.map((rule) => [rule.namespace, rule.namespace])),
  );
  const hints = element("p", "", "subtle");
  const method = ui.field(parent, "取件来源", element("select"));
  const fields = element("div");
  const key = ui.field(parent, "导入操作键", element("input"));
  key.maxLength = 128;
  key.value = crypto.randomUUID();
  let input;
  const submit = ui.button("提交验签", () =>
    ui.run(async (fetchData) => {
      const file = method.value === "";
      const body = file
        ? input.files?.[0]
        : { repository: method.value, artifact: input.value.trim() };
      if (file && (!body || !body.size || body.size > 32 * 1024 * 1024)) {
        throw new Error("请选择不超过 32 MiB 的签名包。");
      }
      if (!file && !digestPattern.test(body.artifact)) {
        throw new Error("请填写指定包的完整小写 SHA-256 摘要。");
      }
      if (!/^[A-Za-z0-9_.-]{8,128}$/.test(key.value)) {
        throw new Error("请保留原操作键或使用新的有效操作键。");
      }
      ticket.value = "";
      output.replaceChildren(
        element("p", "等待受理回执。如结果不明，请保留当前操作键和内容。"),
      );
      const task = await fetchData("/api/plugins/artifacts", {
        method: "POST",
        headers: {
          "Content-Type": file
            ? "application/octet-stream"
            : "application/json",
          "Naway-Plugin-Namespace": owner.value,
          "If-Match": ui.report.etag,
          "Idempotency-Key": key.value,
        },
        body: file ? body : JSON.stringify(body),
      });
      ticket.value = task.import_id;
      await receipt(ui, output, ticket.value, fetchData);
    }),
  );
  /**
   * 业务作用：取件方式改变时清空旧输入，不能把上一个来源的选择带入新任务。
   * 参数说明: 无。
   * 返回：只保留当前取件方式需要的文件或摘要控件。
   */
  function selectKind() {
    fields.replaceChildren();
    const file = method.value === "";
    input = ui.field(
      fields,
      file ? "签名包文件" : "仓库制品摘要",
      element("input"),
    );
    if (file) {
      input.type = "file";
      input.accept = ".nwp";
    } else {
      input.maxLength = 71;
      input.placeholder = "sha256:…";
    }
  }
  /**
   * 业务作用：只从当前命名空间的批准记录生成可选来源，禁止输入任意地址。
   * 参数说明: 无。
   * 返回：刷新包名前缀、来源和取件方式。
   */
  function selectOwner() {
    const rule = sources.find((entry) => entry.namespace === owner.value);
    hints.textContent = "允许包名前缀 · " + rule.prefixes.join("、");
    const choices = rule.repositories.map((id) => [id, "仓库 · " + id]);
    if (rule.upload) {
      choices.unshift(["", "本地签名包"]);
    }
    method.replaceChildren(...ui.choose(choices).children);
    // 转移选项时浏览器可能把每个后继选项标为选中，必须明确恢复当前来源的首选取件方式。
    method.selectedIndex = 0;
    selectKind();
  }
  method.addEventListener("change", selectKind);
  owner.addEventListener("change", selectOwner);
  parent.append(
    hints,
    fields,
    submit,
    ui.button("新建导入", () => {
      key.value = crypto.randomUUID();
      output.replaceChildren();
      ticket.value = "";
      selectKind();
    }),
  );
  selectOwner();
}

/**
 * 业务作用：在已登记目录之外管理受控取件与验签任务，入库后不自动开启业务路由。
 * 参数说明:
 * - `ui`：当前工作区、会话、候选基线与受限页面组件。
 * 返回：提供任务复查和逐页浏览，对只读身份不创建写入控件。
 */
export function library(ui) {
  const panel = ui.panel;
  const body = element("div", "", "plugin-form");
  const output = element("div", "", "plugin-detail");
  const feedback = element("div", "", "plugin-form");
  const ticket = ui.field(feedback, "导入任务号", element("input"));
  ticket.maxLength = 71;
  feedback.append(
    ui.button("查询验签结果", () =>
      ui.run((fetchData) =>
        receipt(ui, output, ticket.value.trim(), fetchData),
      ),
    ),
  );
  if (ui.report.capabilities.import) {
    upload(ui, body, output, ticket);
  }
  const pending = element("div", "", "plugin-detail");
  /**
   * 业务作用：按服务端排序和摘要游标查看尚未登记的版本，翻页不继承先前的验证结果。
   * 参数说明:
   * - `cursor`：前一页返回的游标，首页不携带。
   * 返回：只有与本代目录一致的记录可进入详情。
   */
  function browse(cursor = "") {
    return ui.run(async (fetchData) => {
      const result = await fetchData(
        "/api/plugins/artifacts?limit=32" +
          (cursor ? "&after=" + encodeURIComponent(cursor) : ""),
      );
      if (result.generation !== ui.report.generation) {
        throw new Error("配置代已变化，请刷新。");
      }
      const waiting = result.artifacts.filter((item) => !item.registered);
      pending.replaceChildren(
        element("p", "本页待登记 " + waiting.length + " 个版本"),
      );
      for (const item of waiting) {
        pending.append(
          ui.button(item.namespace + " / " + item.plugin, () =>
            ui.run((fetcher) => inspect(ui, output, item.artifact, fetcher)),
          ),
        );
      }
      if (result.next_after) {
        pending.append(ui.button("下一页", () => browse(result.next_after)));
      }
    });
  }
  panel.replaceChildren(
    element("h2", "制品导入"),
    element("p", "验签入库后，还需登记版本、申请授权并绑定路由。", "subtle"),
    body,
    feedback,
    output,
    ui.button("查看待登记版本", () => browse()),
    pending,
  );
  panel.hidden = false;
}

/**
 * 业务作用：按签名入口列出单份授权需要的字段和能力，明确区分装载权限和单次调用可见范围。
 * 参数说明:
 * - `ui`：当前工作区和受控表单接口。
 * - `version`：已登记制品的清单投影。
 * - `hook`：本次唯一要授权的业务入口。
 * 返回：用户确认后将新授权申请加入本地草稿，当前生效的授权不会被覆盖。
 */
export function grantEditor(ui, version, hook) {
  ui.edit("申请授权 · " + version.plugin + " / " + hook.entry, (box) => {
    const native = version.runtime.kind === "native";
    const remote = ["grpc", "http"].includes(version.runtime.kind);
    const wasm = version.runtime.kind === "wasm";
    const capabilities = [
      ...(native ? ["native.execute"] : []),
      ...hook.requires,
    ];
    box.append(
      element("p", "申请能力 · " + capabilities.join("、"), "plugin-parameter"),
    );
    const id = ui.field(box, "新授权 ID", element("input"));
    const proxy = ui.field(box, "代理 ID", element("input"));
    const routes = ui.field(box, "路由 ID，逗号分隔", element("input"));
    const methods = ui.field(box, "允许的方法，逗号分隔", element("input"));
    const expiry = ui.field(
      box,
      "授权截止时间（本地时间，可选）",
      element("input"),
    );
    expiry.type = "datetime-local";
    expiry.step = "1";
    expiry.max = "9999-12-31T23:59:59";
    const offline = ui.field(box, "集群最大离线秒数（可选）", element("input"));
    offline.type = "number";
    offline.min = "3";
    offline.max = "60";
    offline.step = "1";
    offline.placeholder = "同步模式默认 15，范围 3 至 60";
    const budgetFields = [
      ["timeout_ms", "调用期限上限（毫秒）", 100],
      ["max_in_flight", "最大在途调用", 1],
      ["max_input_bytes", "输入字节上限", 8192],
      ["max_output_bytes", "输出字节上限", 4096],
    ];
    if (wasm) {
      budgetFields.push(
        [
          "max_memory_bytes",
          "线性内存上限（字节）",
          2 * 1024 * 1024,
          256 * 1024,
          16 * 1024 * 1024,
        ],
        ["max_instructions", "指令额度", 100000, 100, 10000000],
      );
    }
    const limits = {};
    for (const [key, title, defaultValue, minimum = 1, maximum] of budgetFields) {
      const input = ui.field(box, title, element("input"));
      input.type = "number";
      input.min = String(minimum);
      if (maximum !== undefined) {
        input.max = String(maximum);
      }
      input.step = "1";
      input.value = String(defaultValue);
      limits[key] = input;
    }
    const data = {
      target_fields: hook.reads.target,
      principal_read: hook.reads.principal,
      config_read: hook.reads.config,
      read_headers: hook.reads.headers,
      write_headers: hook.writes.headers,
      read_trailers: hook.reads.trailers,
      write_trailers: hook.writes.trailers,
      inputs: Object.keys(hook.inputs),
      outputs: Object.keys(hook.outputs),
      overridable_paths: [],
      log_templates: hook.requires.includes("log.emit")
        ? Object.keys(version.diagnostics ?? {})
        : [],
    };
    if (remote || native) {
      data.prepare = { allow_describe: true };
    }
    if (native) {
      data.native = { isolation_profile: "native-local-v1", max_workers: 1 };
    }
    if (remote || ["select_upstream","retry_decide"].includes(hook.phase)) {
      data.services = [];
    }
    if (hook.phase === "retry_decide") data.max_retry_delay_ms = 250;
    if (hook.phase === "authenticate") {
      data.audiences = [];
      data.principal = {
        issuer: "",
        kinds: [],
        audience_from_config: "",
        data: hook.proposes?.data,
        max_age_ms: 30000,
      };
      if (hook.reads.lookup) {
        data.principal.lookup = {
          ...(hook.requires.some((capability) =>
            ["redis.lookup.resume", "service.call.resume"].includes(capability))
            ? { resume: { max_suspended: 1, max_exchange_bytes: 32768 } }
            : {}),
          ...(hook.requires.includes("service.choose")
            ? { choose: { max_nodes: 8, attributes: [], sources: [] } }
            : {}),
          alias: hook.reads.lookup,
          resource: "",
          revision: "",
          max_bytes: 4096,
          timeout_ms: 80,
        };
      }
    }
    if (hook.phase === "request_headers" && hook.reads.principal) {
      data.principal_output = { issuer: "", kind: "", audience: "", service: "" };
    }
    if (hook.phase === "authorize" && hook.requires.includes("lookup.consume")) {
      // 消费权限须点名原认证及其实际依赖。相同别名不具有跨部署、传输或修订的读取资格。
      data.principal_lookup = {
        binding: "",
        service_ref: "",
        transport: "",
        alias: hook.reads.lookup,
        resource: "",
        revision: "",
      };
    }
    if (hook.phase === "admit") {
      data.admission = { policy: "", min_cost: 1, max_cost: 1 };
    }
    if (hook.phase === "sign_attempt") {
      data.signing_templates = [];
    }
    const fields = ui.field(
      box,
      "授权字段与受管引用（JSON）",
      element("textarea"),
    );
    fields.parentElement.classList.add("plugin-parameter");
    fields.rows = 12;
    fields.maxLength = 32768;
    fields.value = JSON.stringify(data, null, 2);
    /**
     * 业务作用：要求操作者明确选择每项路由和方法，禁止空项被当成通配授权。
     * 参数说明:
     * - `field`：本次作用域中的列表输入。
     * 返回：非空的显式范围，缺项时不生成申请。
     */
    function entries(field) {
      const values = field.value.split(",").map((value) => value.trim());
      if (values.some((value) => !value)) {
        throw new Error("请填写路由和方法范围。");
      }
      return values;
    }
    return () => {
      const extra = JSON.parse(fields.value);
      if (
        !extra ||
        Array.isArray(extra) ||
        typeof extra !== "object" ||
        Object.keys(extra).some((key) => !Object.hasOwn(data, key))
      ) {
        throw new Error("请仅填写该入口的授权字段。");
      }
      const deadline = expiry.value ? Date.parse(expiry.value) : undefined;
      const seconds = offline.value ? Number(offline.value) : undefined;
      if (
        !offline.validity.valid ||
        (seconds !== undefined &&
          (!Number.isSafeInteger(seconds) || seconds < 3 || seconds > 60))
      ) {
        throw new Error("集群离线时限须为 3 至 60 的整数秒。");
      }
      if (
        !expiry.validity.valid ||
        (deadline !== undefined &&
          (!Number.isSafeInteger(deadline) || deadline <= Date.now()))
      ) {
        throw new Error("授权截止时间必须晚于现在。");
      }
      const budget = {};
      for (const [key, input] of Object.entries(limits)) {
        budget[key] = Number(input.value);
        if (
          !input.validity.valid ||
          !Number.isSafeInteger(budget[key]) ||
          budget[key] <= 0
        ) {
          throw new Error("请在允许范围内填写正整数限额。");
        }
      }
      if (!id.value.trim() || !proxy.value.trim()) {
        throw new Error("请填写新授权 ID 和代理 ID。");
      }
      return {
        operation: "request_grant",
        grant: {
          ...extra,
          expires_at_ms: deadline,
          max_offline_seconds: seconds,
          id: id.value.trim(),
          workspace: ui.workspace,
          artifact: version.artifact,
          phase: hook.phase,
          entry: hook.entry,
          scope: {
            proxy: proxy.value.trim(),
            routes: entries(routes),
            methods: entries(methods),
          },
          capabilities,
          limits: budget,
        },
      };
    };
  });
}

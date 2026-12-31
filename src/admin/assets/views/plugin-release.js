import { element } from "../core/dom.js";
import { field } from "./operations/form.js";
import { sameTarget } from "./operations/preview.js";

/**
 * 业务作用：从现有插件草稿选择有序且互斥的目标组，只有显式核对原基线后才创建共享提案。
 * 参数说明:
 * - `options`：当前认证会话、工作区、草稿读取函数、页面单一请求链和提案导航入口。
 * 返回：草稿更新、提交锁和离开时的清理句柄。网络中断后冻结原键，不自动另提变更。
 */
export function releaseEditor(options) {
  const { session, base, button, run, open, workspace, actions, status } =
    options;
  const project = session.pluginWorkspace?.id ?? "";
  const scope = project ? "workspace." + project : "platform";
  const query = new URLSearchParams({ domain: "gateway" });
  if (project) {
    query.set("workspace", project);
  }
  const api = "/api/operations/proposals";
  const root = element("section", "", "plugin-preview");
  const pick = button("选择集群发布目标", load);
  const inspect = button("冻结目标和批次", freeze);
  const submit = button("保存集群插件提案", save);
  const recover = button("核实原提交", resolve);
  const ttl = element("input");
  ttl.type = "number";
  ttl.min = "60";
  ttl.max = "86400";
  ttl.value = "600";
  const candidates = element("div", "", "plugin-form");
  const ready = element("section", "", "proposal-list");
  const instructions = element(
    "p",
    "集群提案只传递当前草稿的业务动作，各节点保留自己的配置。选择连续批次，留空的节点不加入。保存后仍须逐节点预检和独立审批。",
    "subtle",
  );
  const selection = element("div");
  selection.append(
    instructions,
    field("提案有效秒数", ttl),
    candidates,
    inspect,
  );
  const tools = element("div", "", "monitor-toolbar");
  const acknowledged = element("input");
  acknowledged.type = "checkbox";
  const consent = field("已核对原节点、批次和草稿摘要", acknowledged);
  tools.append(submit, recover);
  root.append(pick, selection, ready, consent, tools);
  let origin = null;
  let pinned = null;
  let uncertain = null;
  let saved = null;
  let available = false;
  let busy = false;
  let rows = [];
  let expiry = null;

  /**
   * 业务作用：按原草稿的可用性和是否有未知提交控制表单，不能跨受理窗口隐式重发。
   * 参数说明: 无。
   * 返回：更新控件可见性与输入资格，不触发网络动作。
   */
  function update() {
    root.hidden = !available;
    root.inert = busy;
    pick.hidden = !!uncertain || !!saved;
    selection.hidden = !origin || !!uncertain || !!saved;
    submit.hidden = consent.hidden = !pinned || !!uncertain || !!saved;
    submit.disabled = !acknowledged.checked || busy;
    recover.hidden = !uncertain;
  }

  /**
   * 业务作用：任意目标或草稿变动立即使旧的提交确认失效。
   * 参数说明: 无。
   * 返回：清空旧摘要和原确认，未核实提交仍保留请求身份。
   */
  function invalidate() {
    if (uncertain) {
      return;
    }
    clearTimeout(expiry);
    pinned = null;
    acknowledged.checked = false;
    ready.replaceChildren();
    update();
  }

  /**
   * 业务作用：从原范围取回共享提案资格和节点身份，未知节点保留原因且不自动入选。
   * 参数说明: 无。
   * 返回：打开空白批次选择器，尚未创建草稿或发布任何业务动作。
   */
  function load() {
    if (uncertain || saved || !available) {
      return;
    }
    invalidate();
    origin = null;
    candidates.replaceChildren();
    rows = [];
    return run(async (read) => {
      const context = await read(api + "/context?" + query);
      if (
        context.cluster_id !== session.operations.cluster_id ||
        context.scope !== scope ||
        !context.accept_proposals ||
        !context.permissions?.write ||
        !context.preview_allowed ||
        !context.preview_ready ||
        !Number.isSafeInteger(context.admission_epoch) ||
        context.admission_epoch < 1
      ) {
        throw new Error("当前工作区没有完整的集群提案或预检资格。");
      }
      const nodes = await read(base + "/nodes");
      if (nodes.scope !== "management" || !Array.isArray(nodes.nodes)) {
        throw new Error("节点成员视图不可用。");
      }
      for (const node of nodes.nodes) {
        const batch = element("input");
        batch.type = "number";
        batch.min = "1";
        batch.max = String(
          Math.min(nodes.nodes.length, session.operations.max_targets),
        );
        batch.placeholder = "不加入";
        batch.disabled = !(
          node.status === "queryable" ||
          (node.status === "observed" &&
            node.ready &&
            node.node_baseline &&
            node.evidence?.capabilities.preview)
        );
        batch.addEventListener("input", invalidate);
        const label = field(node.node + " 发布批次", batch);
        if (batch.disabled) {
          label.append(element("small", "节点资格未确认，请刷新后再选。"));
        }
        candidates.append(label);
        rows.push({ name: node.node, batch });
      }
      origin = context;
      status.textContent = "可按节点指定批次。冻结时将重新核对实际状态。";
      update();
    });
  }

  /**
   * 业务作用：在原受理代际内提交业务动作和目标分组，逐项核对服务端返回的完整目标。
   * 参数说明: 无。
   * 返回：仅生成短期引用和可见的基线，目标缺席或顺序改变时不开放保存。
   */
  function freeze() {
    if (!origin || uncertain || saved) {
      return;
    }
    invalidate();
    return run(async (read) => {
      const batches = [];
      const selected = new Map();
      for (const { name, batch } of rows) {
        if (!batch.checkValidity()) {
          throw new Error("请输入有效的正整数批次。");
        }
        if (batch.value === "") {
          continue;
        }
        const number = batch.valueAsNumber;
        if (
          batch.disabled ||
          !Number.isSafeInteger(number) ||
          number < 1 ||
          number > session.operations.max_targets ||
          selected.has(name)
        ) {
          throw new Error("所选节点或批次无效。");
        }
        selected.set(name, number);
        (batches[number - 1] ??= []).push(name);
      }
      if (
        !batches.length ||
        selected.size > session.operations.max_targets ||
        Array.from(batches).some((group) => !group?.length) ||
        !ttl.checkValidity() ||
        !Number.isSafeInteger(ttl.valueAsNumber)
      ) {
        throw new Error("请从第一批开始连续分组，并核对提案期限。");
      }
      const body = {
        domain: "gateway",
        admission_epoch: origin.admission_epoch,
        ttl_seconds: ttl.valueAsNumber,
        plugin_change: {
          workspace: workspace(),
          batches,
          actions: actions(),
        },
      };
      const started = performance.now();
      const data = await read(api + "/draft?" + query, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const remaining =
        Math.min(data.expires_in_seconds, 300) * 1000 -
        (performance.now() - started);
      if (
        !(remaining > 0) ||
        data.scope !== scope ||
        data.cluster_id !== origin.cluster_id ||
        data.domain !== "gateway" ||
        !/^[0-9a-f]{32}$/.test(data.draft_id) ||
        !/^[0-9a-f]{64}$/.test(data.change_sha256) ||
        data.targets?.length !== selected.size ||
        data.targets.some(
          (row) =>
            !row.node_baseline ||
            selected.get(row.node_id) !== row.plugin_batch ||
            !selected.delete(row.node_id),
        )
      ) {
        throw new Error("服务端的目标、身份或批次与本次选择不一致。");
      }
      ready.append(
        element("h3", "冻结目标"),
        element(
          "p",
          "共享意图 SHA-256 " + data.change_sha256,
          "proposal-digest",
        ),
      );
      for (const row of data.targets) {
        ready.append(
          element(
            "p",
            "第 " +
              row.plugin_batch +
              " 批 · " +
              row.node_id +
              " · 启动 " +
              row.boot_id +
              " · 代际 " +
              row.node_baseline.node_admission_epoch +
              " · 原文 " +
              row.node_baseline.documents_sha256,
            "proposal-digest",
          ),
        );
      }
      if (data.rollout_policy) {
        const policy = data.rollout_policy;
        ready.append(
          element(
            "p",
            "观察 " +
              policy.window_seconds +
              " 秒，每个变更入口至少 " +
              policy.min_samples +
              " 次。",
          ),
        );
      }
      pinned = data;
      expiry = setTimeout(() => {
        if (!uncertain && !saved && pinned === data) {
          invalidate();
          ready.append(element("p", "草稿已过期，请重新冻结。"));
        }
      }, remaining);
      status.textContent = "目标已冻结，尚未保存提案。";
      update();
    });
  }

  /**
   * 业务作用：确认本次受理与原提案完整一致，未知结果的回读使用相同条件。
   * 参数说明:
   * - `response`：创建或按原键查询取得的持久记录。
   * 返回：匹配时移交提案入口，任何差异都保留原请求继续核实。
   */
  function accept(response) {
    const record = response.proposal;
    if (
      response.cluster_id !== origin.cluster_id ||
      record?.scope !== scope ||
      record.domain !== "gateway" ||
      record.creator !== session.principal ||
      record.admission_epoch !== origin.admission_epoch ||
      !/^[0-9a-f]{32}$/.test(record.id) ||
      record.candidate_sha256 !== pinned.change_sha256 ||
      record.targets.length !== pinned.targets.length ||
      !record.targets.every((target, i) =>
        sameTarget(pinned.targets[i], target),
      )
    ) {
      throw new Error("提交记录与冻结的业务意图不符，请按原键核实。");
    }
    saved = record.id;
    uncertain = null;
    status.textContent =
      "已保存集群提案，尚未发布。请预检全部节点并交由另一位复核人确认。";
    ready.replaceChildren(
      element("p", "插件提案 " + saved),
      button("打开集群提案", () => open(saved, project)),
    );
    update();
  }

  /**
   * 业务作用：冻结唯一请求身份后只引用服务端签发的草稿，不能附加新的目标或候选正文。
   * 参数说明: 无。
   * 返回：成功后可打开原提案。请求结果未知时展示原受理代际和幂等键。
   */
  function save() {
    if (!pinned || !acknowledged.checked || busy || uncertain || saved) {
      return;
    }
    return run(async (read) => {
      clearTimeout(expiry);
      uncertain = crypto.randomUUID();
      // 先展示可回读身份，断连后不得用新键重复创建。
      ready.replaceChildren(
        element(
          "p",
          "结果待核实 · 原受理代际 " +
            origin.admission_epoch +
            " · 请求键 " +
            uncertain,
        ),
      );
      update();
      accept(
        await read(api + "?" + query, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "idempotency-key": uncertain,
          },
          body: JSON.stringify({
            domain: "gateway",
            plugin_change: { draft_id: pinned.draft_id },
          }),
        }),
      );
    });
  }

  /**
   * 业务作用：在原工作区和受理代际查询未确认提交，不依据一次未命中自动补发。
   * 参数说明: 无。
   * 返回：已保存时打开原记录入口，未确认时保留唯一请求身份。
   */
  function resolve() {
    if (!uncertain || !origin) {
      return;
    }
    return run(async (read) => {
      accept(
        await read(api + "/resolve?" + query, {
          headers: {
            "idempotency-key": uncertain,
            "naway-admission-epoch": String(origin.admission_epoch),
          },
        }),
      );
    });
  }

  ttl.addEventListener("input", invalidate);
  acknowledged.addEventListener("change", update);
  update();
  return {
    root,
    pending: () => !!uncertain,
    submitted: () => !!saved,
    lock: (locked, enabled) => {
      busy = locked;
      available = enabled && !!session.operations?.plugin_proposals && !!open;
      update();
    },
    reset: () => {
      uncertain = null;
      saved = null;
      origin = null;
      rows = [];
      candidates.replaceChildren();
      invalidate();
    },
  };
}

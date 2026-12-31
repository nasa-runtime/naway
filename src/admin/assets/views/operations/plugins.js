import { element } from "../../core/dom.js";
import { field } from "./form.js";
import { renderExecution } from "./execution.js";
import { previewView, sameTarget } from "./preview.js";
import { recoveryPanel } from "./recovery.js";

const digest = /^[a-f0-9]{64}$/;
const phases = {
  running: "执行中",
  paused: "已暂停",
  observing: "等待业务观察",
  frozen: "已冻结",
  blocked: "存在未成功的目标",
  complete: "全部应用并释放",
};
const titles = {
  installation: "安装实例",
  binding: "绑定",
  grant: "授权",
  requirement: "保护要求",
  route: "路由",
};
const verbs = {
  upgrade: "升级",
  rollback: "回滚",
  add: "新增",
  update: "更新",
  remove: "移除",
};

/**
 * 业务作用：将管理端给出的有限阻断原因还原到父提案上的原节点，提示安全后续动作。
 * 参数说明:
 * - `blocked`：经操作接口限定的错误代码、原位置和数字阈值。
 * - `record`：当前只读的父提案。
 * 返回：不包含远端原始消息的业务提示，确认基线漂移时要求另行提案。
 */
export function blockedMessage(blocked, record) {
  const labels = {
    observation_window_incomplete: "观察窗口尚未结束",
    insufficient_samples: "有效样本不足",
    insufficient_quota_samples: "额度判定样本不足",
    spare_percent: "共享并发余量不足（%）",
    unknown_quota_outcomes: "存在未确认的额度结果",
    error_ppm: "错误率超标（ppm）",
    denial_increase_ppm: "拒绝率增幅超标（ppm）",
    quota_denial_increase_ppm: "额度拒绝率增幅超标（ppm）",
    quota_identity_changed: "额度策略或后端身份不同",
    p99_us: "P99 超标（微秒）",
    p99_increase_us: "P99 增幅超标（微秒）",
    pending_baseline_changed: "待发布节点的基线已变化",
    applied_baseline_changed: "已发布节点存在后续变更",
    applied_revision_changed: "已发布节点的修订已变化",
    query_busy: "节点正在处理另一份清单",
    revision_or_state_changed: "修订或批次状态已变化",
    observation_expired: "节点观察已过期",
    release_not_observed: "仍在等待释放后的新报告",
  };
  const node = record.targets[blocked.index]?.node_id ?? "本次发布";
  const message = Object.hasOwn(labels, blocked.reason)
    ? labels[blocked.reason]
    : "请核对节点状态和审批";
  const numbers =
    blocked.observed !== null && blocked.limit !== null
      ? "，实测 " + blocked.observed + "，门槛 " + blocked.limit
      : "";
  const frozen = [
    "pending_baseline_changed",
    "applied_baseline_changed",
    "applied_revision_changed",
  ].includes(blocked.reason);
  return (
    node +
    " 未放行，" +
    message +
    numbers +
    (frozen
      ? "。剩余批次已冻结，请按当前基线重新提案。"
      : "。请核对最新进度，可继续观察、暂停或冻结。")
  );
}

/**
 * 业务作用：核实完整审批身份和每台原节点的静态计划，只显示业务差异与摘要。
 * 参数说明:
 * - `root`：本次读取的证据容器。
 * - `record`：当前提案的原目标、范围和共享意图。
 * - `data`：同一集群持久保存的审阅依据。
 * 返回：全部结果与原审批一致时交付可确认的摘要和截止时间。缺失时保留未确认状态。
 */
function evidence(root, record, data) {
  const source = data.record;
  const seal = data.plugin_review;
  if (
    source?.proposal_id !== record.id ||
    source.scope !== record.scope ||
    source.creator !== record.creator ||
    source.change_sha256 !== record.candidate_sha256 ||
    source.admission_epoch !== record.admission_epoch ||
    !Array.isArray(source.targets) ||
    source.targets.length !== record.targets.length ||
    !digest.test(seal?.review_sha256) ||
    seal.issued_at_ms !== source.issued_at_ms ||
    seal.expires_at_ms !== source.expires_at_ms ||
    !Number.isSafeInteger(seal.expires_at_ms) ||
    seal.expires_at_ms > record.expires_at_ms ||
    (record.status === "approved") !== Number.isSafeInteger(seal.approved_at_ms)
  ) {
    throw new Error("审批身份与原提案不一致，请重新读取。");
  }
  const facts = document.createDocumentFragment();
  facts.append(
    element("h3", "已保存的逐节点差异"),
    element("p", "审阅 SHA-256 " + seal.review_sha256, "proposal-digest"),
    element(
      "p",
      "首次创建批次的审批截止时间 " +
        new Date(seal.expires_at_ms).toLocaleString(),
    ),
  );
  const policy = data.rollout_policy;
  if (policy) {
    facts.append(
      element(
        "p",
        "每条入口观察 " +
          policy.window_seconds +
          " 秒，至少 " +
          policy.min_samples +
          " 次。错误率上限 " +
          policy.max_error_ppm +
          " ppm，拒绝率增幅上限 " +
          policy.max_denial_increase_ppm +
          " ppm，P99 上限 " +
          policy.max_p99_us +
          " 微秒，增幅上限 " +
          policy.max_p99_increase_us +
          " 微秒，容量余量至少 " +
          policy.min_spare_percent +
          "%。",
        "subtle",
      ),
    );
  }
  for (const [index, item] of source.targets.entries()) {
    const original = record.targets[index];
    const change = item.diff?.plugin_change;
    if (
      !sameTarget(original, item.target) ||
      change?.change_sha256 !== record.candidate_sha256 ||
      change.batch !== original.plugin_batch ||
      !Array.isArray(change.changes) ||
      !change.changes.length ||
      ![
        change.document_sha256,
        change.documents_sha256,
        change.previous_revision,
        change.revision,
        change.plan_sha256,
        change.authority_transition_sha256,
      ].every((id) => digest.test(id))
    ) {
      throw new Error("节点目标或获批计划不完整，不能确认。");
    }
    const row = element("article", "", "proposal-row");
    row.append(
      element("strong", "第 " + change.batch + " 批 · " + original.node_id),
    );
    const list = element("ul");
    for (const delta of change.changes) {
      const id = [delta.workspace, delta.proxy, delta.id]
        .filter(Boolean)
        .join(" / ");
      const summary = element(
        "li",
        (verbs[delta.change] ?? delta.change) +
          " " +
          (titles[delta.kind] ?? delta.kind) +
          " · " +
          id,
      );
      if (delta.previous_plugin || delta.next_plugin) {
        summary.append(
          element(
            "p",
            (delta.previous_plugin ?? "未安装") +
              " → " +
              (delta.next_plugin ?? "卸载"),
          ),
        );
      }
      const locks = element("details");
      locks.append(
        element("summary", "对象摘要"),
        element("p", "原值 " + (delta.before ?? "无"), "proposal-digest"),
        element("p", "目标 " + (delta.after ?? "无"), "proposal-digest"),
      );
      summary.append(locks);
      list.append(summary);
    }
    const hashes = element("details");
    hashes.append(element("summary", "核对主文档与执行计划"));
    for (const [title, key] of [
      ["主文档", "document_sha256"],
      ["配置文件组", "documents_sha256"],
      ["原修订", "previous_revision"],
      ["目标修订", "revision"],
      ["执行计划", "plan_sha256"],
      ["授权变更", "authority_transition_sha256"],
    ]) {
      hashes.append(element("p", title + " " + change[key], "proposal-digest"));
    }
    row.append(list, hashes);
    facts.append(row);
  }
  root.replaceChildren(facts);
  return seal;
}

/**
 * 业务作用：将父提案的每个固定目标与对应的子工作流关联，保留尚未执行的原节点。
 * 参数说明:
 * - `root`：执行结果区域。
 * - `record`：用户已选择的父提案。
 * - `value`：同一数据库快照中的整组进度。
 * 返回：只有完整的批次归属与原基线一致才更新当前修订，单批操作显示常规工作流。
 */
function progress(root, record, value) {
  const stage = value.rollout;
  if (!stage) {
    renderExecution(root, record, value);
    return null;
  }
  const count = Math.max(...record.targets.map((item) => item.plugin_batch));
  if (
    value.operation_id !== record.id ||
    value.target_count !== record.targets.length ||
    value.targets?.length !== record.targets.length ||
    !Number.isSafeInteger(stage.revision) ||
    stage.revision < 1 ||
    stage.batch_count !== count ||
    stage.batch < 1 ||
    stage.batch > count ||
    stage.batches?.length !== stage.batch ||
    !Object.hasOwn(phases, value.lifecycle)
  ) {
    throw new Error("分批记录与原审批不符，请重新读取。");
  }
  const rows = element("div", "", "proposal-list");
  const positions = new Map();
  let closed = 0;
  for (const [i, item] of value.targets.entries()) {
    const batch = item.plugin_batch;
    const child = stage.batches[batch - 1];
    const result = item.result;
    const position = positions.get(batch) ?? 0;
    if (
      !sameTarget(record.targets[i], item) ||
      batch <= stage.batch !== Boolean(result) ||
      (result &&
        (child?.batch !== batch ||
          !/^[a-f0-9]{32}$/.test(child.operation_id) ||
          child.operation_id !== result.operation_id ||
          result.target_index !== position))
    ) {
      throw new Error("子批次的节点或占位与原审批不符。");
    }
    positions.set(batch, position + 1);
    const row = element("article", "", "proposal-row");
    row.append(element("strong", "第 " + batch + " 批 · " + item.node_id));
    if (result) {
      closed += Number(result.released);
      row.append(
        element(
          "p",
          "准备 " +
            (result.prepare_outcome ?? "待核实") +
            " · 应用 " +
            (result.apply_outcome ?? "待核实") +
            " · " +
            (result.released ? "已释放" : "占位保留"),
        ),
        element(
          "p",
          "准备补偿 " +
            (result.prepare_compensation ?? "无") +
            " · 应用补偿 " +
            (result.apply_compensation ?? "无"),
        ),
        element("code", "子操作 " + result.operation_id),
      );
    } else {
      row.append(element("p", "尚未启动"));
    }
    rows.append(row);
  }
  if (
    closed !== value.released_count ||
    (value.lifecycle === "complete" && closed !== record.targets.length)
  ) {
    throw new Error("释放结果不完整。");
  }
  root.replaceChildren(
    element(
      "h3",
      phases[value.lifecycle] + " · 第 " + stage.batch + " / " + count + " 批",
    ),
    element(
      "p",
      "父修订 " +
        stage.revision +
        " · 已释放 " +
        closed +
        " / " +
        record.targets.length,
    ),
    rows,
  );
  return { ...stage, lifecycle: value.lifecycle };
}

/**
 * 业务作用：让提交人和独立复核人使用同一份节点差异确认插件提案，推进只作用于读到的父修订。
 * 参数说明:
 * - `root`：提案详情容器。
 * - `record`：当前范围中唯一选定的提案。
 * - `access`：当前主体的领域、插件与执行授权。
 * - `load`：读取已封存审阅的请求。
 * - `review`：按原意图批准、拒绝或取消的请求。
 * - `execute`：按双摘要和可选的父修订操作工作流。
 * - `preview`：显式发起整组节点预检。
 * - `recover`：按已核实的子批次取证和提交独立封闭动作。
 * 返回：与提案页共用的授权、执行回填和离开清理句柄。
 */
export function pluginDetail(
  root,
  record,
  access,
  load,
  review,
  execute,
  preview,
  recover,
) {
  let alive = true;
  let busy = false;
  let seal = null;
  let stage = null;
  const inspect = element("button", "预检全部插件目标");
  const read = element("button", "读取插件审阅记录");
  const acknowledgement = element("input");
  acknowledgement.type = "checkbox";
  const body = element("section", "", "proposal-list");
  const progressRoot = element("section", "", "proposal-execution");
  const recoveryRoot = element("section", "", "proposal-execution");
  const recovery = recoveryPanel(recoveryRoot, record, access, recover);
  const previewRoot = element("section", "", "proposal-preview");
  const panel = previewView(previewRoot, record);
  const tools = element("div", "", "monitor-toolbar");
  const actions = element("div", "", "monitor-toolbar");
  const pending = record.status === "awaiting_approval";
  const creator = record.creator === access.principal;
  const staged =
    record.execution_started &&
    record.targets.some((item) => item.plugin_batch > 1);
  const buttons = new Map();
  const nodes = element("ul");
  for (const target of record.targets) {
    nodes.append(
      element(
        "li",
        "第 " +
          target.plugin_batch +
          " 批 · " +
          target.node_id +
          " · 原配置代 " +
          target.base_version +
          " · 存储代际 " +
          target.node_baseline.node_admission_epoch,
      ),
    );
  }
  tools.append(inspect, read);
  root.replaceChildren(
    element("h2", "插件提案 " + record.id),
    element(
      "p",
      "创建者 " +
        record.creator +
        " · 审阅者 " +
        (record.reviewer ?? "尚无") +
        " · " +
        record.status,
    ),
    element(
      "p",
      "共享意图 SHA-256 " + record.candidate_sha256,
      "proposal-digest",
    ),
    nodes,
    tools,
    previewRoot,
    body,
    field("已核对本次操作的原目标、差异和摘要", acknowledgement),
    actions,
    progressRoot,
    recoveryRoot,
  );

  /**
   * 业务作用：撤销当前差异的确认资格，预检刷新或失权后不能复用旧摘要。
   * 参数说明: 无。
   * 返回：移除证据和可复用的确认状态，不改变持久审批。
   */
  function forget() {
    seal = null;
    acknowledgement.checked = false;
    body.replaceChildren();
  }

  /**
   * 业务作用：仅按已读修订和最新授权展示操作，刷新进度时不沿用对旧修订的确认。
   * 参数说明: 无。
   * 返回：更新可操作项，任何操作仍须通过管理端重新鉴权。
   */
  function update() {
    const locked = !alive || busy || document.hidden;
    const accepted = !!seal && acknowledgement.checked;
    inspect.hidden =
      !pending || !access.preview_supported || !access.preview_allowed;
    inspect.disabled = locked || !access.preview_ready;
    read.hidden = !(creator
      ? access.write
      : access.review && access.canReadReview);
    read.disabled = locked;
    // 放行被拒时可能已触发自动冻结，回读最新父修订之前不得确认旧的执行范围。
    acknowledgement.disabled = locked || !seal || (staged && !stage);
    for (const button of buttons.values()) {
      button.hidden = true;
      button.disabled = true;
    }
    /**
     * 业务作用：把单个明确动作与当前确认绑定，防止表单默认提交或迟到点击触发写入。
     * 参数说明:
     * - `label`：用户可见操作。
     * - `enabled`：当前动作所需的确认是否已经完成。
     * - `run`：本次操作使用的回调。
     * 返回：向操作栏加入当前动作按钮。
     */
    function add(label, enabled, run) {
      let button = buttons.get(label);
      // 进度轮询复用同一动作的原控件，每次重新绑定允许的动作及其父修订。
      if (!button) {
        button = element("button", label);
        button.type = "button";
        buttons.set(label, button);
        actions.append(button);
      }
      button.hidden = false;
      button.disabled = locked || !enabled;
      button.onclick = () => {
        if (
          alive &&
          !busy &&
          !document.hidden &&
          button.isConnected &&
          !button.disabled
        ) {
          run();
        }
      };
    }
    if (pending && access.accept_proposals) {
      if (creator && access.write) {
        add("取消自己的提案", true, () => review(record, "cancel"));
      } else if (!creator && access.review) {
        add("批准插件提案", accepted && access.canApprove, () =>
          review(record, "approve", seal.review_sha256),
        );
        add("拒绝插件提案", true, () => review(record, "reject"));
      }
    }
    if (
      record.status !== "approved" ||
      !access.write ||
      !access.canDeploy ||
      !access.execution_supported ||
      access.execution_pending
    ) {
      return;
    }
    const enabled =
      accepted &&
      access.execution_ready &&
      Number.isSafeInteger(seal?.approved_at_ms);
    if (!record.execution_started) {
      add("执行已批准插件提案", enabled, () =>
        execute(record, seal.review_sha256),
      );
    } else if (
      stage &&
      stage.batch < stage.batch_count &&
      !["frozen", "blocked"].includes(stage.lifecycle)
    ) {
      const revision = stage.revision;
      for (const [action, label] of [
        stage.action === "pause"
          ? ["resume", "恢复发布"]
          : ["pause", "暂停发布"],
        ["advance", "放行下一批"],
        ["freeze", "冻结剩余批次"],
      ]) {
        add(
          label,
          enabled && (action !== "advance" || stage.lifecycle === "observing"),
          () => {
            if (stage?.revision === revision) {
              execute(record, seal.review_sha256, { action, revision });
            }
          },
        );
      }
    }
  }

  inspect.type = read.type = "button";
  inspect.addEventListener("click", () => {
    if (alive && !busy && !inspect.disabled) {
      forget();
      panel.pending();
      preview(record);
    }
  });
  read.addEventListener("click", async () => {
    if (!alive || busy || read.disabled) {
      return;
    }
    forget();
    const value = await load(record);
    if (alive && value) {
      try {
        seal = evidence(body, record, value);
      } catch (error) {
        forget();
        body.append(element("p", error.message));
      }
      update();
    }
  });
  acknowledgement.addEventListener("change", update);
  update();
  return {
    blocked: () => {
      acknowledgement.checked = false;
      stage = null;
      update();
    },
    lock: (locked) => {
      busy = locked;
      recovery.lock(locked);
      update();
    },
    clear: () => {
      alive = false;
      recovery.clear();
      panel.clear();
      forget();
      root.replaceChildren();
    },
    authorize: (current) => {
      access = { ...access, ...current };
      if (!(creator ? access.write : access.review && access.canReadReview)) {
        forget();
        panel.clear();
      }
      update();
    },
    preview: (value) => {
      if (alive) {
        panel.show(value);
      }
    },
    execution: (value) => {
      if (alive) {
        const latest = progress(progressRoot, record, value);
        recovery.update(value);
        if (stage?.revision !== latest?.revision) {
          acknowledgement.checked = false;
        }
        stage = latest;
        update();
      }
    },
  };
}

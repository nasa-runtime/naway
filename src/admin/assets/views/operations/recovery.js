import { element } from "../../core/dom.js";
import { field } from "./form.js";

const digest = /^[a-f0-9]{64}$/;
const operation = /^[a-f0-9]{32}$/;
const stages = {
  vacant: "未受理",
  preparing: "准备中",
  prepared: "已准备",
  invalidated: "准备已失效",
  forward: "正向写入已决定",
  backward: "回退写入已决定",
  applied: "已发布",
  reverted: "已回退",
  restoring: "反向写入已决定",
  rejected: "已拒绝",
  compensated: "已补偿",
  protected: "保护中",
};
const effects = { SUCCEEDED: "成功", REJECTED: "拒绝", HALTED: "已停止" };

/**
 * 业务作用：逐项核对本次取证和原审批，防止把另一批或部分回包显示成全量确认。
 * 参数说明:
 * - `value`：管理端在原提案范围回读的证据。
 * - `target`：从已核实的发布进度选出的本批原身份。
 * 返回：核对通过后可显示全部目标，未取得证据的原目标仍保留位置。
 */
function validate(value, target) {
  const rows = value.targets;
  if (
    value.operation_id !== target.id ||
    value.candidate_sha256 !== target.candidate ||
    !Array.isArray(rows) ||
    rows.length !== target.nodes.length ||
    value.target_count !== rows.length ||
    rows.filter((row) => row.evidence != null).length !== value.known ||
    !Number.isSafeInteger(value.closed_count) ||
    value.closed_count < 0 ||
    value.closed_count > value.known
  ) {
    throw new Error("原操作或目标数量不一致，请重新读取。");
  }
  for (const [i, row] of rows.entries()) {
    const node = target.nodes[i];
    const ev = row.evidence;
    if (
      row.node_id !== node.node_id ||
      String(row.node_epoch) !==
        String(node.node_baseline.node_admission_epoch) ||
      (ev
        ? !digest.test(row.evidence_sha256) ||
          !Object.hasOwn(stages, ev.stage) ||
          !Array.isArray(ev.effects) ||
          ev.effects.length !== 4 ||
          ev.effects.some(
            (result) => result !== null && !Object.hasOwn(effects, result),
          )
        : row.evidence_sha256 !== null)
    ) {
      throw new Error("原节点或受理代际不一致，已停止处置。");
    }
  }
  for (const review of [value.proposed, value.approved]) {
    if (
      review &&
      (review.operation_id !== target.id ||
        !["close_blocked", "restore"].includes(review.disposition) ||
        (review.state === "restored" && review.disposition !== "restore") ||
        (review.state === "closed_blocked" &&
          review.disposition !== "close_blocked") ||
        !operation.test(review.recovery_id) ||
        !digest.test(review.review_sha256) ||
        !digest.test(review.reason_digest) ||
        !Array.isArray(review.evidence_sha256) ||
        review.evidence_sha256.length !== rows.length ||
        !review.evidence_sha256.every((item) => digest.test(item)) ||
        !Number.isSafeInteger(review.expires_at_ms))
    ) {
      throw new Error("处置复核记录不完整，请回查原操作。");
    }
  }
}

/**
 * 业务作用：区分原工作流效果、补偿资格和独立处置收据，空项不从当前文件或业务流量反推。
 * 参数说明:
 * - `row`：已核对位置和代际的一个原目标。
 * 返回：只包含低敏结果与证据摘要的节点条目。
 */
function item(row) {
  const ev = row.evidence;
  const card = element("article", "", "proposal-row");
  card.append(element("strong", row.node_id + " · 原代际 " + row.node_epoch));
  if (!ev) {
    card.append(element("p", "证据未知，保留原占位"));
    return card;
  }
  const direction =
    ev.direction === "forward"
      ? "正向"
      : ev.direction === "backward"
        ? "回退"
        : "未决定方向";
  card.append(
    element(
      "p",
      [
        stages[ev.stage],
        direction,
        ev.closed?.approval?.disposition === "restore"
          ? "已确认旧基线接流"
          : ev.closed
            ? "原代际已封闭"
            : ev.grants_blocked
              ? "已持久阻断"
              : ev.baseline
                ? "原基线仍获准"
                : "运行资格未证实",
        "未决 " + ev.pending + " 项",
      ].join(" · "),
    ),
    element(
      "p",
      ["准备", "应用", "撤销准备", "撤销应用"]
        .map((label, i) => label + " " + (effects[ev.effects[i]] ?? "未知"))
        .join(" · "),
    ),
    element(
      "p",
      [
        ev.documents_match ? "文件相符" : "文件不符",
        ev.dependencies_match ? "依赖相符" : "依赖不符",
        ev.plan_matches ? "计划相符" : "计划已变化",
        ev.published
          ? ev.owned
            ? "保有覆盖权"
            : "已失去覆盖权"
          : "无发布记录",
      ].join(" · "),
    ),
    element("small", "证据 SHA-256 " + row.evidence_sha256, "proposal-digest"),
  );
  return card;
}

/**
 * 业务作用：在原批次内取证并独立复核补偿或封闭。每次重读后都要重新确认实际证据。
 * 参数说明:
 * - `root`：与发布进度分开的容器，普通轮询不能替换已读证据。
 * - `record`：已经核实的当前项目插件提案。
 * - `access`：本次会话的主体和显式恢复权限。
 * - `request`：绑定当前提案域、集群和请求代际的读取与操作入口。
 * 返回：随原进度选择批次、更新锁状态与离开清理的句柄。
 */
export function recoveryPanel(root, record, access, request) {
  const read = element("button", "核对原操作恢复证据");
  const details = element("section", "", "proposal-list");
  let current = null;
  let locked = false;
  let revision = 0;
  let refresh = null;
  read.type = "button";

  /**
   * 业务作用：按最后一次独立查询决定可用动作，审批摘要不能由页面重新拼取。
   * 参数说明:
   * - `target`：已通过原进度身份核对的精确批次。
   * - `value`：本次有效的恢复证据。
   * 返回：显示所有已知和未知项，只为当前人员的实际职责生成操作。
   */
  function present(target, value) {
    validate(value, target);
    const { proposed, approved, targets } = value;
    const restored = approved?.state === "restored";
    const done = restored || approved?.state === "closed_blocked";
    if (done && value.closed_count !== targets.length) {
      throw new Error("原目标尚未全部确认，不能显示已完成。");
    }
    details.replaceChildren(
      element(
        "h4",
        restored
          ? "已恢复原版本"
          : done
            ? "已封闭结束"
            : approved
              ? "原工作流已永久停发"
              : proposed
                ? "待独立复核"
                : "原目标恢复证据",
      ),
      element(
        "p",
        "已核实 " +
          value.known +
          " / " +
          value.target_count +
          (approved?.disposition === "restore"
            ? " · 共享库已确认补偿 "
            : " · 共享库已确认封闭 ") +
          value.closed_count +
          " 个",
      ),
      element(
        "p",
        "原操作 " +
          target.id +
          " · 工作流 SHA-256 " +
          (value.workflow_sha256 ?? "未启用恢复存储"),
        "proposal-digest",
      ),
      ...targets.map(item),
    );
    const review = proposed ?? approved;
    if (review) {
      details.append(
        element(
          "p",
          (review.disposition === "restore" ? "补偿至原版本" : "封闭后结束") +
            " · 提交人 " +
            review.creator +
            " · 复核人 " +
            (review.reviewer ?? "待复核") +
            " · 截止 " +
            new Date(review.expires_at_ms).toLocaleString(),
        ),
        element(
          "p",
          "恢复操作 " +
            review.recovery_id +
            " · 审阅 SHA-256 " +
            review.review_sha256,
          "proposal-digest",
        ),
        element("p", "原因 SHA-256 " + review.reason_digest, "proposal-digest"),
      );
    }
    // 所有处置都使用原目标收据，退还占位不等于原工作流已完成。
    if (done) {
      details.append(
        element(
          "p",
          restored
            ? "所有目标都已确认原基线接流，原工作流保留历史结果，已有撤权继续生效。"
            : "所有原代际已关闭。原发布未计为成功，已有阻断继续生效。",
        ),
      );
      return;
    }
    if (
      !access.canClose ||
      !value.write_enabled ||
      !digest.test(value.workflow_sha256)
    ) {
      return;
    }
    const active = approved && approved.expires_at_ms > Date.now();
    const pending = proposed && proposed.expires_at_ms > Date.now();
    const matches =
      pending &&
      proposed.workflow_sha256 === value.workflow_sha256 &&
      targets.every(
        (row, index) => row.evidence_sha256 === proposed.evidence_sha256[index],
      );
    const proven = targets.every(
      ({ evidence: ev }) =>
        ev?.documents_match &&
        ev.dependencies_match &&
        (!ev.published || ev.owned) &&
        !["protected", "preparing"].includes(ev.stage),
    );
    const mayRestore =
      proven &&
      value.restore_enabled &&
      targets.every(
        ({ evidence: ev }) =>
          ev.baseline &&
          !ev.grants_blocked &&
          (!ev.closed || ev.closed.approval.disposition === "restore"),
      );
    const mayClose =
      proven &&
      targets.every(
        ({ evidence: ev }) =>
          ev.grants_blocked && ev.closed?.approval?.disposition !== "restore",
      );
    // 已有决议必须沿用双方确认为同一方向的用途，不能随查询结果自动变更。
    const restore = active
      ? approved.disposition === "restore"
      : matches
        ? proposed.disposition === "restore"
        : mayRestore;
    if (!active && !(restore ? mayRestore : mayClose)) {
      details.append(
        element("p", "尚未确认全部目标可恢复原基线或已持久阻断，保留原占位。"),
      );
      return;
    }
    if (
      active &&
      ![approved.creator, approved.reviewer].includes(access.principal)
    ) {
      details.append(element("p", "只有本次提交人或复核人可继续处置。"));
      return;
    }
    if (pending && !matches && proposed.creator !== access.principal) {
      details.append(
        element("p", "证据已经改变，请提交人重新核对后再次申请。"),
      );
      return;
    }
    if (pending && matches && proposed.creator === access.principal) {
      details.append(
        element(
          "p",
          restore
            ? "请另一名具备补偿权限的人员独立取证并复核。"
            : "请另一名具备封闭权限的人员独立取证并复核。",
        ),
      );
      return;
    }
    const action = active ? "finish" : matches ? "approve" : "propose";
    const ack = element("input");
    const reason = element("input");
    const button = element(
      "button",
      {
        finish: restore ? "继续补偿原目标" : "继续封闭原目标",
        approve: restore
          ? "批准补偿并永久停发原工作流"
          : "批准并永久停发原工作流",
        propose: restore ? "申请恢复原版本" : "申请封闭后结束",
      }[action],
    );
    ack.type = "checkbox";
    reason.maxLength = 512;
    button.type = "button";
    details.append(
      element(
        "p",
        restore
          ? "批准后原工作流将永久停发。只恢复当前仍获准的原版本，不撤回任何撤权。反向文件发布后需再次核实接流。"
          : "批准后原工作流将永久停发，审批过期也不会解冻。封闭保留未知效果和已有撤权。",
      ),
    );
    if (action === "propose") {
      details.append(
        field(restore ? "补偿原因或工单号" : "封闭原因或工单号", reason),
      );
    }
    details.append(
      field(
        restore
          ? "已核对原操作、全部目标和补偿后果"
          : "已核对原操作、全部目标和封闭后果",
        ack,
      ),
      button,
    );
    refresh = () => {
      ack.disabled = locked;
      reason.disabled = locked;
      button.disabled =
        locked ||
        !ack.checked ||
        (action === "propose" &&
          (!reason.value.trim() ||
            new TextEncoder().encode(reason.value).length > 512));
    };
    ack.addEventListener("change", refresh);
    reason.addEventListener("input", refresh);
    button.onclick = () => {
      if (
        button.disabled ||
        !button.isConnected ||
        target !== current ||
        document.hidden
      ) {
        return;
      }
      const payload =
        action === "propose"
          ? {
              action,
              disposition: restore ? "restore" : "close_blocked",
              candidate_sha256: value.candidate_sha256,
              workflow_sha256: value.workflow_sha256,
              evidence_sha256: targets.map((row) => row.evidence_sha256),
              reason: reason.value.trim(),
            }
          : {
              action,
              recovery_id: review.recovery_id,
              review_sha256: review.review_sha256,
            };
      query(payload);
    };
    refresh();
  }

  /**
   * 业务作用：每个动作结束后重新读取持久事实，未完成的请求不能继续沿用旧勾选或覆盖另一批。
   * 参数说明:
   * - `payload`：明确确认的操作，空时只读取证据。
   * 返回：仅更新仍被选中的原批次。未知提交要求重新核对，不自动重投。
   */
  async function query(payload) {
    if (!current || locked || document.hidden) {
      return;
    }
    const target = current;
    const generation = ++revision;
    refresh = null;
    details.replaceChildren(element("p", "正在核对原目标…"));
    const value = await request(target.id, payload);
    if (revision !== generation || target !== current || !root.isConnected) {
      return;
    }
    if (!value) {
      details.replaceChildren(
        element("p", "尚未取得一致证据，请重新核对原操作。"),
      );
      return;
    }
    try {
      present(target, value);
    } catch (error) {
      details.replaceChildren(element("p", error.message));
    }
  }
  read.onclick = () => query();
  return {
    update: (progress) => {
      if (!access.canReadRecovery || !record.execution_started) {
        return;
      }
      const latest = progress.rollout?.batches.at(-1);
      const id = latest?.operation_id ?? record.id;
      const nodes = latest
        ? record.targets.filter((node) => node.plugin_batch === latest.batch)
        : record.targets;
      const complete =
        progress.lifecycle === "complete" || progress.lifecycle === "observing";
      if (current?.id === id && !complete) {
        return;
      }
      // 换批、完成后销毁旧确认，不能借旧批证据处置当前数据。
      revision += 1;
      current = null;
      refresh = null;
      root.replaceChildren();
      details.replaceChildren();
      if (!complete && operation.test(id) && nodes.length) {
        current = {
          id,
          nodes,
          candidate: record.candidate_sha256,
        };
        root.append(
          element(
            "h3",
            "原操作恢复" + (latest ? " · 第 " + latest.batch + " 批" : ""),
          ),
          read,
          details,
        );
      }
    },
    lock: (busy) => {
      locked = busy;
      read.disabled = busy;
      refresh?.();
    },
    clear: () => {
      revision += 1;
      current = null;
      refresh = null;
      details.replaceChildren();
      root.replaceChildren();
    },
  };
}

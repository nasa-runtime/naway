# 逐节点预检和发布插件变更

管理端冻结同一组插件动作和原目标。每台数据节点按本机归档生成主文档，保留自己的端口、部署路径、其它项目及尚未求值的占位符。管理端可以比较各节点的文件与计划摘要，无需收取节点的配置内容。

## 启用条件

- 控制端启用持久提案、管理发行者和[节点插件观察](plugin-nodes.md)，使用带 `admin-operations-workflow-pgsql`、`node-actions` 的制品。
- 目标使用本地统一主配置、显式 RBAC、节点 journal 和已认证的管理连接。开启 `admin.management.reporter.plugins`、`previews`。每台节点须具有所需的受信制品与本地依赖，动作正文不包含二进制文件。
- 沿用[原目标预览](admin-target-preview.md)的领域权限。创建者还需要 `plugins/read,dry-run,write` 和实际差异所需权限。平台提案须能读取集群，项目提案按工作区的 `plugin_permissions` 校验，目标须位于 `cluster_nodes`。预览者另外需要 `plugins/read,dry-run`。
- 只有就绪且在观察期限内上报完整安装、计划、授权、撤权和持久文档基线的目标才能进入草稿。缺失节点、失联、报告过期或能力未开启时，整组申请失败。

## 创建草稿与提案

向 `GET /api/operations/proposals/context?domain=gateway&workspace=books` 读取当前 `admission_epoch`。平台作用域省略 `workspace`。同一次操作保持查询参数不变。

下面的请求将工作区内的一个绑定停用。给 `POST /api/operations/proposals/draft?domain=gateway&workspace=books` 提交 JSON。将示例中的代际、作用域、目标和对象标识替换为实际值。

```json
{
  "domain": "gateway",
  "admission_epoch": 1,
  "ttl_seconds": 600,
  "plugin_change": {
    "workspace": "books",
    "batches": [
      ["zone-a"],
      ["zone-b", "zone-c"]
    ],
    "actions": [
      {
        "operation": "disable",
        "target": {
          "proxy": "public",
          "route": "catalog"
        },
        "binding_id": "catalog-label"
      }
    ]
  }
}
```

动作沿用[插件草稿](plugins.md#在单机管理台安装和换版)的字段。一次最多 64 个动作、128 个目标。禁止跨批次重复选择节点或多次覆盖同一个对象。批次从 1 开始，返回的目标按节点 ID 排列，另有 `plugin_batch` 保留选定的顺序。草稿请求上限为 128 KiB，规范化意图同时受 256 KiB 和持久候选限额约束。最终主文档另用目标节点自己的配置预算。

收到 `draft_id`、`change_sha256` 与 `targets` 后，检查节点、批次和原文基线。在五分钟内以同一主体向同一 Admin 提交 `POST /api/operations/proposals?domain=gateway&workspace=books`，附唯一的 `Idempotency-Key`。请求只引用这份草稿。

```json
{
  "domain": "gateway",
  "plugin_change": {
    "draft_id": "从草稿响应取得的标识"
  }
}
```

未提交的引用保存在当前进程，配置换代或重启后失效。已保存提案进入共享数据库。响应不确定时通过原幂等键查询持久记录。插件意图没有共用的主文档，普通 `candidate` 下载入口不会返回意图正文。

## 阅读节点差异

向 `POST /api/operations/proposals/{id}/preview?domain=gateway&workspace=books` 发送空 JSON 对象。每个成功目标的 `diff.plugin_change` 包含以下证据。

| 字段 | 业务含义 |
| --- | --- |
| `change_sha256` | 共享意图的规范字节摘要，须与提案的 `candidate_sha256` 一致 |
| `document_bytes`、`document_sha256`、`documents_sha256` | 本机候选主文档大小、字节摘要和整组文档身份。不同节点可以不同 |
| `previous_revision`、`revision`、`transition_sha256` | 原修订、目标修订及该次变更的准备约束 |
| `previous_plan_sha256`、`plan_sha256`、`inventory_sha256` | 新旧执行计划及包含实际部署和选片的安装清单 |
| `grants_sha256`、`revocations_sha256`、`revocation_watermark` | 授权目录与当前不可逆阻断顺序 |
| `batch`、`changes` | 原批次与逐对象归属、种类、增删改、换版方向及前后摘要 |

节点按完整归属和稳定 ID 重放，不能重新按路径或标签选择路由。单节点的插件差异最多 256 个对象、24 KiB，超限时不交付部分内容。静态预检不启动执行器、不修改活动文档。失联和重启都会保留原目标并标明该行失败。普通文档的单摘要批准无法批准插件变更。

## 保存和批准审阅记录

在共享 PostgreSQL 上执行 `--admin-operations-workflow-migrate` 安装审阅表与分批发布记录后再启动发行 Admin。已有提案可继续读取。缺少审阅表时，不能用普通文档审批替代插件审批。

待审批提案的全部原目标预检成功后，响应中的 `plugin_review` 给出整组证据摘要 `review_sha256`、签发时间与截止时间，时间均为 Unix 毫秒。证据最多有效五分钟，且不超过原提案的有效期。单份审阅记录至多 4 MiB，集群内审阅记录总量另按 `max_total_candidate_bytes` 限制。新预检可替换未批准的证据。若目标返回失败，管理端撤下不晚于本次预检的待审证据。响应中断后请回读当前记录。

向 `GET /api/operations/proposals/{id}/plugin-review?domain=gateway&workspace=books` 读取 `record` 和 `plugin_review`。创建者可查本人提案，独立复核人须有原领域复核资格及 `plugin-reviews/read`。核对创建者、原代际、目标基线、批次、每个节点的差异与文件、计划摘要后，复核人还须具有 `plugin-reviews/write`，再给 `POST /api/operations/proposals/{id}/review?domain=gateway&workspace=books` 提交以下字段。

```json
{
  "decision": "approve",
  "candidate_sha256": "原提案的共享意图摘要",
  "plugin_review_sha256": "本次详情中核对过的 review_sha256"
}
```

创建者不能自批。目标失联、原启动、计划或权限发生变化时拒绝批准。审批会在提案事务内复查证据内容与期限。批准成功后记录带有 `approved_at_ms`，后续预检只能用来观察当前差异，不能替换批准内容。审批本身不会在节点上执行变更。

## 执行、核实与补偿

在[启用持久执行](admin-operations.md)后，目标还需开启 `admin.management.reporter.actions` 并上报 `capabilities.execution`。向原作用域的 `POST /api/operations/proposals/{id}/execute?domain=gateway&workspace=books` 提交操作人已核对的两份摘要。多批变更首次只启动第一批。

```json
{
  "candidate_sha256": "原提案的共享意图摘要",
  "plugin_review_sha256": "已批准的整组审阅摘要"
}
```

首次执行要求提案和审阅均未过期，执行者在原范围有网关配置和插件写权，原创建人与复核人的资格仍有效。命令签名把共享意图、整组审批、该节点的差异、主文档、三份文件身份和执行计划绑定在一起。更换投递会话不会产生新的批准。

1. 每个节点按原启动和基线校验共享正文，用本机归档重放获批动作。先静态比较逐对象差异和准备条件，吻合后才准备执行器。journal 只把获批的本机配置作为候选文件。
2. 同批全部准备成功后才开始应用。应用前重建文件与依赖并核对目标计划。文件方向持久化后，重载和跨启动恢复按这个方向检查执行修订。真实快照可见后才登记应用成功。
3. 换版若切换了绑定引用的授权，`authority_transition_sha256` 约束原归属图与批准后的目标图。目标文件、计划与权限同时匹配时，节点才能在新的归属图上交回原操作收据。额外的成员或角色变化仍会阻断。
4. 读取 `GET /api/operations/proposals/{id}/execution?domain=gateway&workspace=books`，核对 `business_status`、`lifecycle` 和全部目标的准备、应用、补偿、释放结果。中断后按原身份回读或以原摘要重试。已创建的操作在审阅期限届满后仍可核实。收到 `complete` 时还要区分业务已完成和已补偿。

准备后重启的节点不能沿用旧启动资格正向应用。发生拒绝后，原工作流只在仍有覆盖权且原计划仍获准时补偿。补偿重新检查原文、依赖、受信制品及撤权顺序。无法证明安全方向时保留原占位和材料，禁止以新提案代替收尾。

## 分批发布

例如将三个节点分为 `[["shop-3"],["shop-1","shop-2"]]`。审批绑定完整集合、顺序和每台节点的原基线。每批单独占用一份提案容量、候选字节及工作流额度。父提案保留三台节点，首批只有 `shop-3` 取得执行占位。重复提交两份摘要只回读当前批次，绝不会顺带放行下一批。

用父提案的 `GET .../{id}/execution` 读取 `rollout.revision`、`batch`、`batch_count` 和 `batches`。未启动目标保留原位置，`result` 为 `null`。用每批的 `operation_id` 代入相同的查询路径可读该批收据和工作流步骤。遇到超时先核对父修订与各批状态，避免将已提交的控制请求解释为未生效。

仍向父提案的执行入口提交两份摘要，并带上刚读到的修订。示例在首批完成后请求推进。

```json
{
  "candidate_sha256": "原提案的共享意图摘要",
  "plugin_review_sha256": "已批准的整组审阅摘要",
  "rollout": {
    "action": "advance",
    "revision": 1
  }
}
```

| 动作 | 生效条件和结果 |
|---|---|
| `pause` | 尚有未启动的批次。停止新批次，继续当前批次的执行、核实和释放，已生效的版本继续接流 |
| `resume` | 仅从暂停恢复，审批仍须有效。该请求本身不会开新批次 |
| `advance` | 所有已发目标都有准备和应用成功收据、无补偿且已释放。复查节点运行状态、原审批和权限后，一次只创建下一批 |
| `freeze` | 永久封闭剩余批次，保留已创建工作流和收据。继续变更须按最新基线重新提案 |

每个控制动作与当前修订串行核对，一次发布最多记录 1024 个修订。暂停和重启不会延长受理窗口或审批。已执行节点必须上报批准的原文与计划、原存储和紧邻的释放后代际。未启动节点必须仍在原启动、配置与原代际上。遇到漂移应冻结发布，不能删掉该节点继续。返回 `409 rollout_blocked` 时，`reason` 表示阻断原因，`target_index` 若非空则是父提案目标数组从零开始的位置。

`running` 表示仍在执行或释放，`paused` 表示已暂停，`observing` 表示当前批次已完成且仍有后续批次。核对业务流量和指标后才可主动推进。失败、补偿或停顿会显示 `blocked`，原审批到期且尚有未开启批次或主动冻结时显示 `frozen`。全部目标都应用成功并释放才显示 `complete`。

# 逐节点预检和发布插件变更

管理端冻结同一组插件动作和原目标。每台数据节点按本机归档生成主文档，保留自己的端口、部署路径、其它项目及尚未求值的占位符。管理端可以比较各节点的文件与计划摘要，无需收取节点的配置内容。

## 启用条件

- 控制端启用持久提案、管理发行者和[节点插件观察](plugin-nodes.md)，使用带 `admin-operations-workflow-pgsql`、`node-actions` 的制品。
- 目标使用本地统一主配置、显式 RBAC、节点 journal 和已认证的管理连接。开启 `admin.management.reporter.plugins`、`previews`。每台节点须具有所需的受信制品与本地依赖，动作正文不包含二进制文件。
- 沿用[原目标预览](admin-target-preview.md)的领域权限。创建者还需要 `plugins/read,dry-run,write` 和实际差异所需权限。平台提案须能读取集群，项目提案按工作区的 `plugin_permissions` 校验，目标须位于 `cluster_nodes`。预览者另外需要 `plugins/read,dry-run`。
- 只有就绪且在观察期限内上报完整安装、计划、授权、撤权和持久文档基线的目标才能进入草稿。缺失节点、失联、报告过期或能力未开启时，整组申请失败。

## 从插件中心发布

1. 在「插件中心」切到目标工作区，编辑插件动作，点「选择集群发布目标」。给每个要加入的节点填批次，从 1 开始连续编号，留空的节点不参与。比如给一台填 1，其余两台填 2，便可先观察第一台的业务表现。
2. 点「冻结目标和批次」，逐台核对节点、启动身份、配置代际和原文摘要，确认共享意图后保存。更改动作、批次或期限会撤销确认。若保存时连接中断，留在本页点「核实原提交」，按原请求键查询。未找到记录时保留请求键和受理代际，不能据此判定事务已经回滚。
3. 点「打开集群提案」进入「变更提案」，执行「预检全部插件目标」。复核人在同一范围打开原提案，点「读取插件审阅记录」，逐台检查差异、计划、业务观察门槛与两份摘要后批准。重新预检会更换待审批的审阅摘要。
4. 有执行权限的操作人在原提案重新读取批准记录并确认，点「执行已批准插件提案」。查看原目标的执行和释放情况。分批时按父修订暂停、恢复、放行或冻结剩余批次。页面会刷新进度，修订变化后需重新确认，页面不会自动放行。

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

### 重启后原发布受阻

当原文件方向、完整文档和部署依赖仍能核实，而插件修订已经失效时，节点保留受限管理入口。平台管理员在插件中心查看「原发布计划与当前许可不一致」，或读取 `GET /api/plugins` 的 `publication_blocked`。控制端的历史回执仍描述原操作，不能据此推断重启后的服务状态。

节点在首次同步时发现上述变化，或重启时已经持有新水位，都会拒绝预热原计划和分派业务。此时 `/healthz` 可以响应，`/readyz` 仍不可用。原文、依赖或 journal 本身无法核实时停止启动，须从原部署和同一持久目录核对。不得删除水位、改写原文或清空动作记录。

### 核对仍在执行的原操作

在原提案范围显式授予 `plugins/read` 和 `plugin-recovery/read`，恢复人员还须能读取该范围的网关配置。管理端和目标分别验证当前账号、项目、租户、环境及委派。保持两端管理审计与 `fsync`、执行总开关和节点动作通道开启。普通审批、发布和紧急撤权资格都不自动包含恢复权。

对原操作调用 `GET /api/operations/proposals/{id}/plugin-recovery?domain=gateway&workspace=books`，平台操作省略 `workspace`。多批发布使用实际已启动的子操作标识。查询用单独签名的管理消息，不申请写租约，不改变文件、原执行结果或节点占位。旧目标不识别该用途时保持未知。

`target_count` 是原始目标总数，`known` 是本次核实的数量。按原顺序读取 `targets`。已经确认封闭的节点直接读取共享库的原收据。其余节点缺席、正忙、跨代且无原收据或会话无法核实时，保留目标且 `evidence` 为空。请勿把空值当成未执行。

| 节点证据 | 含义 |
| --- | --- |
| `stage`、`direction` | 当前 journal 阶段和已决定的文件方向。未决定方向时为空 |
| `published`、`owned` | 有无持久发布事实、记录中是否仍保留原覆盖权。继续操作仍须核对实际身份和当前状态 |
| `pending`、`receipts` | 仍未结算的受理项数量及已保存收据数量，不能单凭数量判断成功 |
| `effects`、`closed` | 依次为准备、应用、撤销准备和撤销应用，空位没有确定结果。`closed` 仅证明原代际已封闭，不代表任何一步成功 |
| `documents_match`、`dependencies_match`、`plan_matches` | 分别核实当前文件、方向所需依赖和原执行修订。存在文件不证明插件可以运行 |
| `grants_blocked` | 原项目当前授权均受持久撤权覆盖，相关旧执行资源已退出。失联、时限过期或仅写入内存均不足以证明 |
| `evidence_sha256` | 此目标、原操作和本次证据的整体摘要。文件、权限图、journal 或撤权水位变化后需要重新核对 |

### 对两个方向都已撤权的原操作封闭收尾

只有原项目相关授权都已持久阻断、执行资源已退出且每个节点的实际文档、依赖和原效果可核实时才使用。可走原工作流完成核实或补偿的操作应先走原工作流。保护态、文件方向不明、没有覆盖权的已发布状态和未知节点仍须保留占位。封闭不会启动插件、替换文件、撤销或恢复授权。

管理员显式执行 `--admin-operations-workflow-migrate` 安装处置存储。两位独立人员都需要原范围网关配置读权、`plugins/read` 和 `plugin-recovery/read,write`。项目处置权只可授予工作区管理员。按下列顺序向上述原操作的 `plugin-recovery` 路径发送 `POST`，使用 `Content-Type: application/json`。

1. 提交人先读取完整证据。提交 `action` 为 `propose` 的请求，携带回读的 `candidate_sha256`、`workflow_sha256`、按目标顺序排列的 `evidence_sha256` 数组，以及不超过 512 字节且不含控制字符的 `reason`。仅持久保存原因摘要。响应的 `recovery_id` 和 `review_sha256` 唯一标识这次处置，期限为 15 分钟。此时没有停止原执行。
2. 另一位复核人重新读取原操作，逐一核对 `proposed` 的工作流和节点摘要。发送 `action` 为 `approve` 且包含 `recovery_id` 和 `review_sha256` 的请求。服务端重新取证，原步骤、人员权限、文件或方向变化须重新提交。**批准后永久停发原工作流**。原实例保持暂停，业务步骤和未知项原样保留。
3. 这两位人员之一用同一对标识发送 `action` 为 `finish` 的请求。每个节点在原槽取得新租约，持久封闭后独立归还该槽。`pending` 列出仍缺共享确认的原目标，可以继续提交同一请求。响应丢失先回读 `GET` 的 `closed_count` 和 `approved`。过期后对剩余工作重新取证和双人复核，首次停发和已有收据继续有效。

在 `GET .../{id}/execution` 中，处置中的 `business_status` 为 `CLOSING_BLOCKED`。全部原节点确认才转为 `CLOSED_BLOCKED`，`workflow_status` 保留原业务状态。封闭不允许放行下一批。原项目已撤销的授权继续被阻断。处于受限启动状态的节点须以当前实际文件和同一持久目录重新启动，核实同步、就绪状态及新代际后，使用新基线另提已获准的替代方案。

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

每个控制动作与当前修订串行核对，一次发布最多记录 1024 个修订。暂停和重启不会延长受理窗口或审批。已执行节点必须上报批准的原文与计划、原存储和紧邻的释放后代际。未启动节点必须仍在原启动、配置与原代际上。推进发现确定的基线或目标修订漂移后，管理端锁定原修订并重新核实同一节点，确认后持久冻结剩余批次。原节点只因心跳延迟仍显示释放前的旧基线时，等待新报告再核实。返回 `409 rollout_blocked` 时，`reason` 表示阻断原因，`target_index` 若非空则是父提案目标数组从零开始的位置。

`running` 表示仍在执行或释放，`paused` 表示已暂停，`observing` 表示当前批次已完成且仍有后续批次。失败、补偿或停顿会显示 `blocked`，原审批到期且尚有未开启批次或主动冻结时显示 `frozen`。全部目标都应用成功并释放才显示 `complete`。

## 按业务观察放行

由平台在 `ownership.workspaces.<工作区>.plugin_rollout` 设置灰度门槛，普通插件动作不能调整这些约束。下面列出默认值。创建多批草稿时，`rollout_policy` 和原批次一起进入共享意图。复核人可以在审阅详情中查看实际采用的门槛。执行时不能追加覆盖字段。

```yaml
plugin_rollout:
  window_seconds: 30
  min_samples: 20
  max_error_ppm: 10000
  max_denial_increase_ppm: 20000
  max_p99_us: 200000
  max_p99_increase_us: 50000
  min_spare_percent: 10
```

推进人需要原范围的插件读写权。平台级请求还需要集群读取权。每次 `advance` 都通过[节点清单通道](plugin-nodes.md#按需查看安装和排空)重新取证。管理端不会生成流量，也不会使用预热、预检或以前的观察充当样本。保持基准组和已升级组都有代表性流量，并为审批、执行和观察留出足够时间。窗口为 2～60 秒，临时暂停不延长审批。

* 按代理、路由和绑定核对每个受影响的启用入口。上一批释放后至少经过一个完整窗口，每个已放行入口和对应的未升级基准都须达到 `min_samples`。首度启用没有同名基准时仍须经过绝对门槛。仅安装时核对版本和安装锁，未启用的引用须没有业务调用。
* 按完成时刻保留最近的整秒桶和当前秒，舍弃跨过窗口左边界的桶。取消、超时、协议错误和执行失败计为错误，处理器明确的业务拒绝单独统计。比例以百万分之一表示，10000 对应 1%。P99 取向上舍入至二的幂的微秒上界。每个匹配的基准节点均参与拒绝率和 P99 增幅比较。
* 余量按取样时授权组共享并发上限与占用计算。启用主体额度时另核对策略、计数后端身份、样本量、超额比例变化与未确认结果。任一扣减结果未知都阻断放行。观测不包含主体和分桶键。
* 清单读取、会话或计划失效时重新取证，单次最多汇总 16384 条受影响的路由绑定。收到 `insufficient_samples` 时检查 `target_index` 对应的目标、实际路由和请求条件。收到 `p99_us`、`error_ppm` 等指标拒绝时比较 `observed` 和 `limit`，可继续观察、暂停或冻结。指标超标不消耗本次推进修订，不自动重试。收到基线漂移拒绝时应回读最新父修订和冻结状态。

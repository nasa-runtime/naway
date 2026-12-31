# 逐节点预检插件变更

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

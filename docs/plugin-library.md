# 向单机插件库导入签名包

发布者可以在自己的仓库构建、签名并上传制品，或将制品交给部署方的只读仓库。管理员在插件中心核对签名结果、申请登记版本和授予业务能力。**导入不修改网关路由，不执行插件，不自动取得授权。** 每个版本由命名空间、名称、语义版本和签名索引摘要共同标识。

## 为发布者配置取件范围

本机使用 `schema_version: 5`、文件主配置、Admin 身份认证、RBAC 和持久审计。在 `extensions.publishers` 下配置[发布工具](../sdk/rust/naway-plugin/README.md)生成的公钥。只有明确列在 `extensions.imports` 的命名空间开放取件。每个来源至少指定一个允许的包名前缀，按需开放直接上传或受管仓库。公钥和取件策略由部署方维护。

```yaml
extensions:
  publishers:
    team: "${PUBLISHER_KEY}"
  imports:
    team:
      prefixes: [shop-]
      upload: true
      repositories: [stable]
      blocked: []
```

* 该规则允许 `team` 导入名称以 `shop-` 开头的包。可用 `expires_at_ms` 设置导入截止时间，单位为 Unix 毫秒。已有运行授权的有效范围由授权策略单独决定。
* `blocked` 是完整的制品索引摘要列表。命中时拒绝取件验证及含有该登记版本的候选，换文件名不能改变结果。配置重载失败会保留活动代。立即停止执行请使用撤权流程。
* 仓库 `stable` 对应配置根内的 `naway-repositories/stable/`。部署方将只读的签名包按去掉 `sha256:` 的 64 位小写摘要命名，后缀为 `.nwp`。仓库请求只能提交别名与精确摘要。不会解析自定义 URL、版本标签或脚本。
* 保持配置根可信。服务身份需要能创建或访问同目录下的 `naway-packages` 私有目录。也可以预建该目录并仅将此目录交给服务身份，权限设为 `0700`。底层文件系统须支持 Unix 文件锁、硬链接、同目录原子更名与目录同步。使用单机持久卷保留整库，不要只备份配置 YAML。

## 通过管理台操作

为导入主体明确分配 `plugin-artifacts/read` 和 `plugin-artifacts/write`。查看插件中心还需 `plugins/read`。[登记和复核](plugins.md#在单机管理台安装和换版)另外需要对应的配置和插件操作权。普通管理员角色不会自动得到这些职责。

1. 进入“插件库 → 导入与待登记版本”。选择命名空间、签名文件或仓库、操作键，提交验签。保存任务号。网络断开时先查原任务，必要时以同一操作键和完全相同的内容重试。
2. 在“查看待登记版本”中打开清单。平台工作区管理员将登记加入草稿，完整预检并提交独立复核。登记通过后，活动目录可以选择该版本。
3. 在版本详情选择“申请授权”。填写新授权 ID、代理、路由列表、方法以及输入、输出、期限和并发上限。选填[授权截止时间](plugin-revocations.md)时，表单将浏览器本地时间转换为 Unix 毫秒。领域字段由签名入口预填。管理员必须核对服务引用、主体投影、日志模板和可覆盖参数。原生执行权限在预热前须单独生效。
4. 选择已登记的版本和已生效的授权创建安装。按路由绑定并启用。在路由详情“调整必需绑定”中指定还必须保持挂载的入口。带跳过条件、允许失败继续或未覆盖全部方法的入口不能列为必需。此表单保留该路由的认证、主体授权、准入和签名策略。

## 通过管理接口导入

先读 `GET /api/plugins/artifacts`，取得 `etag` 与可用的 `sources`。下列示例的 `ADMIN` 为同一网关管理地址，`ETAG` 保留服务器返回的引号。构建流水线从受管环境取得管理身份，`IMPORT_KEY` 为本次唯一的 8 到 128 位操作键，可含英文字母、数字、点、短横线和下划线。

```sh
curl --fail-with-body "$ADMIN/api/plugins/artifacts" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "If-Match: $ETAG" \
  -H "Idempotency-Key: $IMPORT_KEY" \
  -H 'Naway-Plugin-Namespace: team' \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @shop-ribbon.nwp
```

选择受管仓库时，保留命名空间和条件请求头，使用新的操作键、`Content-Type: application/json` 及以下请求体。将摘要占位符替换为打包回执中的 `artifact`。

```json
{
  "repository": "stable",
  "artifact": "sha256:<制品索引摘要>"
}
```

* `202` 表示任务已经受理。使用返回的 `import_id` 查询 `GET /api/plugins/imports/{import_id}` 的 `job`。状态为 `verifying`、`verified`、`rejected` 或 `interrupted`。只有 `verified` 能提供已入库的版本。内容冲突返回 `version_conflict`，摘要不符返回 `digest_mismatch`。中断后按原操作键重新提交相同材料。已经完成的同键同内容请求复用原回执。更换请求内容返回 409。
* `GET /api/plugins/artifacts?namespace=team&limit=32` 同时列出活动版本与待登记材料。按摘要排序，用响应的 `next_after` 作为下一页 `after`。每页最多 256 条。版本详情 `GET /api/plugins/artifacts/{digest}` 对持久包按当前公钥重新验签，仅提供清单和来源摘要。检查 `registered` 区分是否已登记。
* 草稿支持 `register_artifact`，字段为 `namespace`、`plugin` 和 `artifact`。文件位置由服务器推导。新授权使用 `request_grant` 并提交完整的 `grant`。保护策略使用 `set_requirement` 提交独立的 `requirement`，只调整必需绑定时使用 `require_bindings` 提交 `target` 和 `required_bindings`。均须通过实际差异检查和独立复核。

## 存储与失败边界

签名封套不支持压缩上传。单包不超过 32 MiB，正文读取上限为 30 秒。节点有两个接收槽，写入、验证和发布在目录锁内串行完成。繁忙或证据不可读时返回 503。落盘先保存受理记录，再验签并按内容创建不可覆盖的文件，最后提交索引。成功登记和每次重新装载仍核对精确版本、公钥和全部文件。

单机库最多保存 256 个不同摘要，总计 512 MiB。活动配置另有 128 MiB 的全部制品预算。任务账本上限为 2048 项，满时仅裁剪已结束且超过七天的回执。容量用尽时拒绝新导入。归档与活动配置可能共同引用同一份材料，不能为释放空间自行删除仍被引用的文件。

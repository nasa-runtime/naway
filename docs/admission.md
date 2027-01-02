# 认证后按主体限制请求

[处理器](processor.md)完成强制认证和授权后，网关可以限制每位用户的可用额度。平台决定共享范围、上限和计量单位。服务可以拒绝本次准入，或对获准的策略给出成本和更严格的上限。网关独立核验并扣减。

## 固定成本

在 `extensions.route_requirements` 的对应条目下声明 `quota`。下面的合同让同一用户在所有网关上每个固定 60 秒窗口合计最多使用 30 单位。无成本入口时按每次一个单位计量。

```yaml
quota:
  policy: catalog
  key: principal
  scope: cluster
  limit: 30
  window_ms: 60000
  timeout_ms: 500
```

- 计数身份包括部署隔离域、所有者、工作区、策略 ID、签发者、主体类型、受众和用户标识。制品摘要、绑定版本和本次建议上限均不改变计数身份。每个工作区同一策略的窗口、范围、身份合同和上限必须一致。
- `limit` 允许 1 到 1000000000，`window_ms` 允许 100 到 86400000。`timeout_ms` 允许 1 到 5000，默认 500，远端计量等待时间同时受主体剩余期限限制。改变计量口径、部署隔离域或策略 ID 前必须安排旧用量的承接。
- `scope: local` 在本机使用单调时钟，以首个窗口的起点对齐。热更沿用尚未结束的窗口。进程重启会丢失本机状态，多节点各自计数。
- `scope: cluster` 要求 `plugin-processor` 和 `redis-runtime`，窗口按 Redis 时间相对 Unix 纪元对齐。所有网关连接同一受管主库和数据库，使用相同 namespace 与计量权威。不要为该后端启用 `local_preallocation`。

```yaml
runtime_state:
  rate_limiter:
    backend: redis
    fail_mode: closed
    admission_authority: "${REDIS_RUN_ID}:${REDIS_MASTER_REPLID}"
    redis:
      url: "redis://127.0.0.1:6379/0"
      namespace: shop-catalog
```

部署前替换占位符。分别从拟用主库的 `INFO server` 和 `INFO replication` 取 `run_id` 和 `master_replid`，两个值各为 40 位小写十六进制，中间只放一个冒号。使用支持脚本 ACL 检查的 Redis 7 或更新版本，设置 `maxmemory-policy noeviction`，允许受管连接执行 `INFO` 和账本脚本所需命令。为每个部署选择独立的数据库并保留足够的内存，禁止其它写入者覆盖或删除账本。网关时钟须与计量后端同步。

每次读写都在脚本中核对进程、复制代、主库角色和淘汰策略。重启或切主后，先停止旧主对该部署的服务并核对活跃计数与回执。核对通过后再向所有节点发布新权威。无法核实时保持关闭，待全部旧窗口和回执过期再重新开放。不可在发现新主后自动跟随更新配置。部署方负责持久化、主库唯一性和数据恢复。该检查不能证明没有发生过同一进程内的人工数据回滚。

## 按请求建议成本

如果项目需要按用户等级计算成本，在处理器清单的 `hooks` 中增加以下入口。认证入口已按合同提供 `/tier`，并将它列入可提交的投影。

```yaml
- phase: admit
  entry: price
  protocols: [http]
  effects: [read_only]
  requires: [principal.read, admission.propose]
  reason_codes: [TIER_NOT_ALLOWED]
  reads:
    principal: { mode: paths, paths: [/tier] }
```

重新签发制品后，让部署与全部授权都使用同一新摘要。在 `extensions.grants` 增加一份独立授权。

```yaml
- id: price
  workspace: platform
  artifact: "${CATALOG_ARTIFACT}"
  phase: admit
  entry: price
  scope: { proxy: public, routes: [manual], methods: [GET] }
  services: [accounts]
  prepare: { allow_describe: true }
  capabilities: [principal.read, admission.propose]
  principal_read: { mode: paths, paths: [/tier] }
  admission: { policy: catalog, min_cost: 1, max_cost: 2 }
  limits: { timeout_ms: 500, max_in_flight: 32, max_input_bytes: 8192, max_output_bytes: 4096 }
```

将 `price` 加到安装的 `grants` 列表，在 `extensions.bindings` 追加以下绑定。

```yaml
- id: price
  workspace: platform
  installation: login
  grant: price
  phase: admit
  entry: price
  failure_mode: closed
  timeout_ms: 300
```

将 `price` 加到保护条目的 `required_bindings`，在路由的 `plugins` 下增加 `admit: [{ binding: price, enabled: true }]`。一条路由最多一个成本入口。它只能返回已登记的拒绝原因或一份 `Admission`，其中 `policy_id` 必须为授权的策略，`cost` 在授权区间内，`tighter_limit` 若出现必须为正数且不得大于策略上限。授权的最大成本不能超过 1000000 或策略上限。

成本建议也可由受管 HTTPS JSON 入口返回，沿用相同的独立 Grant、主体投影和宿主计量。[HTTPS JSON 准入成本](processor-https.md#https-json-准入成本)

## 结果与观测

- 认证或授权未通过不扣减。准入成功后，业务重试不再计量，回源失败或取消也不退款。用户另发的请求单独计量。网关不会处理业务扣款、退款或财务对账。
- 明确的业务拒绝返回 403，额度不足返回 429。依赖不可用、成本非法、回执无法确认、权威失配或容量不足时返回 503。调用者不能据此推断额度一定没有消耗。
- 共享账本一次写入已用量和允许或拒绝的回执。接收返回超时后只按原操作号查询，不另行提交。回执保留到受理期限之后 60 秒。回执和活跃用户窗口都会占用账本状态容量，需按峰值请求和主体数规划。
- `GET /api/plugins` 的路由 `quota` 和插件中心显示本机本代的允许次数、准入单位、超额次数与未确认次数。共享余额由账本裁决，不能用管理页的单机计数推算。
- 需要普通多窗口限额或带宽时，可在有强制认证处理器的路由使用 `traffic_limit.key: principal` 与 `fail_mode: fail_closed`。该维度只读取已验证的内部身份。普通流量账本仍遵循其自身的按策略分桶与结算规则。两套额度无法原子联合提交，禁止同时配置 `traffic_limit.quota` 与保护条目的 `quota`。

# 受管 HTTPS JSON 处理器

为编入 `plugin-processor` 的普通 HTTP 路由提供直接 Bearer 认证、授权、主体准入成本建议和逐次签名模板选择。部署方为每个入口独立批准制品、目标和投影。签名清单的参数、授权与路由配置沿用公共处理器合同。[处理器配置](processor.md)

## HTTPS JSON 授权裁决

带 `plugin-processor` 的节点在 `GET /api/plugins/capabilities` 的 `http_protocols` 公布 `naway.processor/v1`。签名包声明 `authorize` 入口，使用普通 HTTP 路由的正向授权规则与失败关闭绑定。安装把精确制品摘要、发布版本与 `service_ref` 关联到独立部署记录。[部署方锁定身份](processor.md#部署方锁定身份)

```yaml
runtime: { kind: http, protocol: naway.processor/v1, release: catalog-authorization }
hooks:
  - phase: authorize
    entry: check
    protocols: [http]
    effects: [read_only]
    reason_codes: [PERMISSION_REQUIRED]
    requires: [principal.read, request.target.read, authorization.decide]
    reads:
      principal: { mode: paths, paths: [/permissions] }
      target: [method, service]
```

服务在部署记录的 TLS 名称和固定套接字上接受两个 `POST` 请求。正文使用 `application/json`，可带 `charset=utf-8`。每个成员使用部署方批准的信任根。协商与业务调用使用独立的期限，协议不使用重定向、环境代理、压缩或透明重投。

- `/naway.processor/v1/describe` 接收 `plugin` 和 `required_features`。回复给出 `plugin`、`release`、`features` 与 `entries`，每个入口包含 `name`、`phase`、`max_input_bytes` 和 `max_output_bytes`。 `phase` 与各自清单中的 `authenticate`、`authorize`、`admit` 或 `sign_attempt` 一致。全部副本的包版本、发布版本、入口表与预算通过后才发布路由。
- `/naway.processor/v1/invoke` 接收 `call_id`、`request_id`、`generation`、`binding`、`plugin`、`entry`、`remaining_ms`、`config`、`authorize` 和已批准的可选 `target`。 `authorize.identity` 为 `{"kind":"anonymous"}` 或 `{"kind":"principal","data":{"permissions":["read"]}}`。 `data` 只有当前入口获准的主体业务字段，`authorize.resource` 当前为空数组。

成功的协议应答使用 HTTP 200 和同一 `call_id`、`generation`。后者是无前导零的十进制字符串。以下是三种可用的 `result` 对象。

- `{"outcome":"allow"}`
- `{"outcome":"deny","reason_code":"PERMISSION_REQUIRED"}`
- `{"outcome":"failure","code":"unavailable"}`

`deny` 只能使用签名入口列出的原因。 `failure.code` 可用 `unavailable`、`invalid_reply` 或 `capacity`。业务拒绝返回 403。授权撤销、连接异常、重复 JSON 字段、未知动作、响应超预算和关联不符均不能形成允许结果，受保护业务上游不会收到请求。此入口的原始 JSON 请求与响应以实际字节核算，无需接收原始凭据、主体元数据或主动诊断。

HTTPS 授权可以独立申请 `lookup.consume`，从本次认证已完成的受管账户查询读取获准主体字段。每个 HTTPS 副本须协商 `lookup.consume.v1`。Grant 的 `principal_lookup` 固定原认证绑定、部署服务、传输、别名、资源和修订，调用输入继续使用 `authorize.identity`。原认证或先行依赖撤销时，宿主关闭未结束的授权调用。[同一笔受管账户查询配置](processor.md#13-读取同一笔受管账户查询)

## HTTPS JSON Bearer 认证

签名清单在同一个 `naway.processor/v1` 运行方式下声明 `authenticate`，使用 `credential.bearer.read`、`principal.propose` 与候选主体 Schema。独立的 Grant 绑定发行者、允许的主体类别、受众、可发行字段和最长寿命。请求在同一 `invoke` 路径携带唯一的 `authenticate` 视图。[认证清单和主体 Schema](processor.md#发布方声明)

```json
{"credential":{"kind":"bearer","value_base64":"dG9rZW4="}}
```

`value_base64` 是获准 Bearer 值的标准 Base64 表示。网关先判定缺失、格式错误和重复凭据，这些请求不会调用认证服务。服务使用同一回复信封，`result` 可以是 `principal`、`invalid` 或 `failure`。以下示例返回候选主体。

```json
{"outcome":"principal","kind":"user","subject":"user-42","valid_for_ms":12000,"data":{"permissions":["read"]}}
```

`valid_for_ms` 为整数毫秒，从本次调用开始计时，最终期限取 Grant 与候选建议的较小值。网关校验主体类别、标识、业务 Schema、字段权限及剩余期限。 `{"outcome":"invalid"}` 返回 401。未经认证的请求不进入后续授权与业务发送。

## HTTPS JSON 固定账户预读

认证入口可以声明受管的 HTTPS 账户服务或 Redis 固定预读。部署及 Grant 分别锁定查询资源、修订、投影和期限。HTTPS 处理器在协商中声明实际使用的 `http.lookup.v1` 或 `redis.lookup.v1`。[HTTPS 账户服务配置](processor.md#11-的受管-https-账户查询) · [Redis 固定预读配置](processor.md#11-的单节点-redis-固定预读)

宿主完成一次查询后按授权生成 `authenticate.credential`。以下是命中时的凭据对象，未命中使用 `{"kind":"miss"}` 作为 `result`。

```json
{"kind":"lookup","alias":"login","result":{"kind":"hit","subject":"user-42","ttl_ms":8000,"data":{"permissions":["read"]}}}
```

账户视图取代 Bearer 凭据。处理器提交的主体和业务字段须与本次查询投影一致，宿主将其寿命收紧至原结果的剩余期限。查询失败或失权时停止提交，按需查询、分阶段选址及主动诊断使用相应的 gRPC 合同。

## HTTPS JSON 准入成本

签名包声明 `admit` 和 `admission.propose`。Grant 独立绑定准入策略和允许的成本范围。宿主完成认证与授权后，当前阶段的 `invoke` 请求携带 `admit`，其中 `identity` 只包含获准投影，`permitted_policy_ids` 列出这一入口可建议成本的策略。[主体准入配置](admission.md#按请求建议成本)

```json
{"outcome":"admission","policy_id":"catalog","cost":2,"tighter_limit":"20"}
```

`cost` 是正整数。`tighter_limit` 可省略，存在时使用规范十进制字符串，且为不超过部署上限的正数。合法建议由宿主计量一次，业务回源重试复用同一次扣减。服务也可用 `deny` 返回清单批准的原因，或用 `failure` 报告固定故障。服务给出允许范围外的策略、成本或上限时，宿主关闭请求入口，既不扣减也不回源。

## HTTPS JSON 签名模板选择

签名包声明 `sign_attempt` 和 `signature.select`，绑定与独立保护规则共同锁定批准的模板范围。每次业务回源选择实例后，`invoke` 携带单独的 `sign_attempt` 对象。`attempt_id` 标识本次尝试，`target_ref` 是批准的目标别名，`permitted_template_ids` 列出本次可选模板，`identity` 保留当前入口获准的业务字段。`facts` 当前为空数组。[逐次签名的保护与部署](request-signing.md)

```json
{"outcome":"sign_plan","template_id":"catalog-read"}
```

调用号关联本次尝试。服务只能选一个当前候选模板，也可返回批准的 `deny` 原因或固定 `failure`。宿主复验关联、授权与期限后使用保存在网关的密钥签署最终表示。密钥、业务请求原文和完整查询不会进入模板选择消息。未知模板、过期或失权禁止提交本次回源，业务重试使用独立尝试号和当次目标。

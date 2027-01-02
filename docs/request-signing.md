# 为每次回源单独签名

在[强制认证的 HTTP 路由](processor.md)上增加 `sign_attempt` 后，处理器只能为本次预留选择允许的模板。网关核对最终业务实例、请求方法、路径和身份头，用部署方的独立密钥执行 HMAC-SHA-256。业务服务按相同的字段顺序验签。

可使用无实体和尾部的 GET、HEAD，目标为固定 HTTP(S) 地址或 `lb://` 的显式静态实例。仅在受控网络内使用明文 HTTP。签名不能替代 TLS 的对端认证或保密能力。不能保留下游 Host、重写受保护路径、关闭证书验证或启用额外的上游凭据。服务选用 HTTP/1.1、h2c 或经 TLS 协商的 HTTP/2，不支持 HTTP/3。声明了不兼容的静态目标会拒绝加载，收到无法证明为空的上传流会拒绝发送。

## 处理器及部署

在处理器清单的 `hooks` 增加入口。处理器的 `Describe` 应报告相同的入口、阶段、部署版本和消息预算。使用新清单打包后同步更新部署、授权与安装的制品摘要。

模板选择可使用 gRPC 或受管 HTTPS JSON。两种传输使用相同的部署模板、入口授权和逐次发送复验。[HTTPS JSON 签名模板选择](processor-https.md#https-json-签名模板选择)

```yaml
- phase: sign_attempt
  entry: seal
  protocols: [http]
  effects: [read_only]
  requires: [signature.select, request.target.read]
  reads: { target: [method, service, matched_path] }
  reason_codes: [SIGN_NOT_ALLOWED]
```

在 `naway-processors.json` 对应部署记录中增加以下字段。示例覆盖一个业务实例。多实例时，所有主备地址均须获准，地址和别名在部署内一一对应。地址仅包含小写协议和实际 authority，不含路径或结尾斜杠。

```json
{
  "signing_templates": [
    {
      "id": "catalog-read",
      "service": "books",
      "targets": [{ "id": "books-primary", "origin": "http://127.0.0.1:18081" }],
      "methods": ["GET"],
      "paths": ["/manual"],
      "key_id": "books",
      "key_digest": "sha256:${KEY_SHA256}",
      "valid_for_ms": 2000
    }
  ]
}
```

部署系统向网关和接收方分别提供相同的专用随机密钥。在网关配置目录中放置只读普通文件 `naway-signing-books.key`，文件名中间部分使用 `key_id`。文件为原始 32 字节，不使用文本编码或结尾换行。将占位符替换成文件的 SHA-256 小写十六进制摘要。每个部署最多 16 个模板，每个模板最多 64 条路径、64 个目标，最长有效期为 10 到 5000 毫秒。切换密钥时先向验签方分发新密钥，使用新标识、摘要和文件共同发布。保留旧验签材料直至旧代排空且签名过期。

## 授权与保护

在 `extensions.grants` 增加以下授权，`login` 安装的 `grants` 同时加入 `seal`。

```yaml
- id: seal
  workspace: platform
  artifact: "${CATALOG_ARTIFACT}"
  phase: sign_attempt
  entry: seal
  scope: { proxy: public, routes: [manual], methods: [GET] }
  services: [accounts]
  prepare: { allow_describe: true }
  capabilities: [signature.select, request.target.read]
  target_fields: [method, service, matched_path]
  signing_templates: [catalog-read]
  limits: { timeout_ms: 500, max_in_flight: 32, max_input_bytes: 8192, max_output_bytes: 4096 }
```

在 `extensions.bindings` 增加绑定。

```yaml
- id: seal
  workspace: platform
  installation: login
  grant: seal
  phase: sign_attempt
  entry: seal
  failure_mode: closed
  timeout_ms: 300
```

将 `seal` 加入保护条目的 `required_bindings`，在同一条目增加 `signing: { binding: seal, templates: [catalog-read] }`，保留 `upstream_identity`。在路由的 `plugins` 下增加 `sign_attempt: [{ binding: seal, enabled: true }]`。每条路由只接受一个必需的签名入口，模板列表须与授权一致。处理器按 `SignAttemptInput.permitted_template_ids` 返回 `SignPlan.template_id`，不接触密钥、签名原文或签名结果。

## 接收方验签

只接受一个 `X-Naway-Signature`。字段结构如下，方案名后为一个空格，其余部分用英文冒号分隔。

```text
Naway-HMAC-SHA256 template_id:key_id:target_ref:request_id:attempt_id:issued_ms:valid_ms:mac
```

接收方在改变请求内容前，从实际业务请求和受信部署合同重建以下 JSON 数组。前 13 项为字符串，最后两项为十进制非负整数。使用 UTF-8 紧凑序列化，项间不加空白，斜杠不转义。方法保留大写，scheme 和身份头名为小写。authority 保留端口。路径和查询保持实际顺序、重复参数和百分号编码，不进行 URL 解码或重排。身份值取唯一的受保护头。

```text
["naway.http.signature/v1",template_id,key_id,service,target_ref,method,scheme,authority,path_and_query,subject_header,subject,request_id,attempt_id,issued_ms,valid_ms]
```

先核对模板、密钥、服务、接收方和方法，再核对 Unix 毫秒时间戳和有效期。网关会把有效期收窄到主体与请求的剩余整毫秒。对上述字节使用 HMAC-SHA-256，`mac` 是完整结果的 URL 安全 Base64 无填充编码。使用成熟库的恒定时间验证接口。验签服务应在有效期内按密钥与尝试号去重，并独立执行业务幂等策略。各节点要保持时钟同步。

## 连接复用与提交

启用认证和授权后，无论是否配置签名，网关都可复用到业务实例的连接。处理器的 gRPC 通道单独管理。网关先选定业务实例，按实例地址、协议、TLS 配置、拨号时限和连接池参数取得对应的发送端。连接池不保存主体、请求头或签名。

- HTTP/1.1 每次独占一条连接。只有协议驱动能够接收下一次请求，发送端才可重新借出。对同一代 HTTP/1.1 或自动协商连接池，首次受保护请求会撤下原客户端的空闲连接，让在途请求自然结束。随后普通请求与受保护请求共用新池，避免两套池各自占用实例连接名额。
- 显式 HTTP/2 和 h2c 复用同一实例的多路复用分片。受保护请求优先使用已就绪的目标分片。目标分片尚未建连时，可借用空闲的首分片。首分片繁忙时仍可按原分片策略扩展并发。HTTPS 自动协商按实际 ALPN 结果发送。
- HTTP/2 回源转给 HTTP/1 客户端时，如果非空定长响应的最后一段数据早于结束标志到达，网关只暂存这一帧，确认流结束后再交付。之前的数据照常流式传输。该处理同时适用于普通路由和受保护路由。
- 沿用 `proxies[].limits` 下的 `pool_max_connections_per_upstream`、`pool_max_per_upstream`、`pool_idle_timeout_ms`、`keepalive_requests` 和 `h2_connection_shards_per_upstream`。同一实例的物理连接上限跨代共享。`pool_max_per_upstream: 0` 禁止保留空闲连接。`keepalive_requests: 1` 让每次分配独占一代。

普通字段可通过 [逐次绑定](plugins.md#在每次业务尝试上设置普通头) 写入本次副本。网关随后完成受管头和可选的 `sign_attempt`，再等待发送端就绪。无论新建还是复用，提交前都要复核本次已使用的授权、TLS 身份和剩余期限。检查通过后只向协议层提交一次。收到业务上游的响应头后，才可对该响应执行 `response_headers`。等待期间撤权或签名过期返回 503，已交付的请求无法通过撤权撤回。

## 重试与观测

协议层不会隐式重派受保护请求。业务重试沿用逻辑请求号、身份和准入结果，重新预留目标，生成新尝试号并按本次目标重新签名。签名处理器拒绝或模板不符合要求时返回 503。

插件中心和 `GET /api/plugins` 的 `routes[].attempts` 分别显示本机本代预留、签名、排队与协议提交次数。终态包括收到响应头、提交前结束和交付后结果未知。签名成功不保证已发送，协议接收也不证明远端已经执行。接收失败、超时或取消后的业务状态需要由接收方确认。

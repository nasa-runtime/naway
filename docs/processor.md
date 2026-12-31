# 用独立 gRPC 服务认证、授权和确定准入成本

通过 `plugin-processor` 构建特性，普通 HTTP 路由可把 Bearer 验证与业务授权交给独立的 gRPC 服务。网关掌握服务身份、调用范围、主体合同和实际写头权限。授权成功后，网关可以[按可信用户计量](admission.md)，允许独立入口在指定范围内提出成本。网关不启动处理器，处理器不会取得节点文件、网关配置或其他入口的原始输入。

## 发布方声明

以下 `plugin.yaml` 对应 [Processor 协议](../sdk/rust/naway-processor/README.md)。同一个服务实现两个入口。只有 `verify` 接收凭据，`check` 只看到认证产生的权限列表和获准的目标字段。

```yaml
apiVersion: naway.extensions/v1
kind: Plugin
metadata: { name: catalog-access, version: "1.0.0" }
runtime:
  kind: grpc
  protocol: naway.extensions.v1.Processor
  release: catalog-access-v1
hooks:
  - phase: authenticate
    entry: verify
    protocols: [http]
    effects: [read_only]
    requires: [credential.bearer.read, principal.propose, request.target.read, config.read]
    reads:
      target: [method, route, service, matched_path]
      config: { mode: paths, paths: [/audience] }
    proposes:
      data: { mode: paths, paths: [/permissions, /tier] }
      schema:
        type: object
        additionalProperties: false
        required: [permissions]
        properties:
          permissions:
            type: array
            maxItems: 32
            items: { type: string, minLength: 1, maxLength: 64 }
          tier: { type: string, enum: [standard, pro] }
  - phase: authorize
    entry: check
    protocols: [http]
    effects: [read_only]
    requires: [principal.read, request.target.read, authorization.decide]
    reads:
      target: [method, service]
      principal: { mode: paths, paths: [/permissions] }
    reason_codes: [PERMISSION_REQUIRED]
config_schema: config.schema.json
```

同目录的 `config.schema.json` 明确要求字符串受众。

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["audience"],
  "properties": {
    "audience": { "type": "string", "enum": ["catalog", "orders"] }
  }
}
```

使用 [naway-plugin](../sdk/rust/naway-plugin/README.md) 的 `check`、`pack` 和 `inspect` 检查并签名。包中不含服务地址、密钥或服务端程序。在服务端部署与 `release` 对应的实现。服务校验凭据确实适用于收到的受众，按剩余寿命填写 `valid_for_ms`。主体 JSON 必须是符合声明且无重复键的完整对象。

## 部署方锁定身份

在网关主配置目录创建 `naway-processors.json`。该文件属于节点部署材料，仅由部署方管理。把示例地址替换为实际处理器的固定套接字，使用与服务证书匹配的名称和专用信任锚。文件按 JSON 原文读取，不做变量展开。将摘要替换为签名包的完整索引摘要，证书中的换行在 JSON 字符串中写成 `\n`。

```json
[
  {
    "workspace": "platform",
    "id": "accounts",
    "artifact": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "release": "catalog-access-v1",
    "address": "127.0.0.1:9443",
    "server_name": "processor.example.org",
    "ca_pem": "-----BEGIN CERTIFICATE-----\nREPLACE_WITH_CA_DATA\n-----END CERTIFICATE-----\n"
  }
]
```

每个工作区内服务 ID 唯一。网关用该地址建立 TLS 连接，只信任此记录的证书链。服务端应为相应版本设置专用身份和访问控制。节点不得把同一套身份交给不对应的部署。此通道做服务端身份验证，客户端证书和动态发现不在本配置中。部署记录变化会触发重新装配。

同一处理器部署可用 `replicas` 代替 `address`，例如 `"replicas": {"east": "192.0.2.10:7443", "west": "192.0.2.11:7443"}`。可声明一到八个具名套接字，各成员使用该部署的证书信任、服务名、签名包摘要和部署版本。启用前每个成员均须通过独立 TLS 和 `Describe` 协商，输入和输出预算采用成员共同满足的最小值。

同一绑定在通过协商的成员间轮转。每次调用交给单一成员，失败按绑定策略处理，裁决不会重新发送给其它成员。业务回源随后按自己的逻辑服务选址。管理台在绑定的远端执行器信息里显示副本名称。

## 安装方配置

将签名的 `catalog.nwp` 放在主配置目录。设置 `PUBLISHER_KEY` 和 `CATALOG_ARTIFACT`，分别为受信发布方的 Base64 公钥和与部署锁相同的完整摘要。以下配置使用 `books` 作为业务上游，认证服务单独走 `accounts`。

```yaml
schema_version: 5
admin:
  listen: "127.0.0.1:18083"
extensions:
  publishers:
    team: "${PUBLISHER_KEY}"
  artifacts:
    - namespace: team
      plugin: catalog-access@1.0.0
      artifact: "${CATALOG_ARTIFACT}"
      file: catalog.nwp
  grants:
    - id: verify
      workspace: platform
      artifact: "${CATALOG_ARTIFACT}"
      phase: authenticate
      entry: verify
      scope: { proxy: public, routes: [manual], methods: [GET] }
      services: [accounts]
      prepare: { allow_describe: true }
      capabilities: [credential.bearer.read, principal.propose, request.target.read, config.read]
      target_fields: [method, route, service, matched_path]
      config_read: { mode: paths, paths: [/audience] }
      audiences: [catalog]
      principal:
        issuer: accounts
        kinds: [user]
        audience_from_config: /audience
        data: { mode: paths, paths: [/permissions, /tier] }
        max_age_ms: 30000
      limits: { timeout_ms: 500, max_in_flight: 128, max_input_bytes: 8192, max_output_bytes: 4096 }
    - id: check
      workspace: platform
      artifact: "${CATALOG_ARTIFACT}"
      phase: authorize
      entry: check
      scope: { proxy: public, routes: [manual], methods: [GET] }
      services: [accounts]
      prepare: { allow_describe: true }
      capabilities: [principal.read, request.target.read, authorization.decide]
      target_fields: [method, service]
      principal_read: { mode: paths, paths: [/permissions] }
      limits: { timeout_ms: 500, max_in_flight: 128, max_input_bytes: 8192, max_output_bytes: 4096 }
  installations:
    - id: login
      workspace: platform
      namespace: team
      plugin: catalog-access@1.0.0
      artifact: "${CATALOG_ARTIFACT}"
      service_ref: accounts
      grants: [verify, check]
      config: { audience: catalog }
  bindings:
    - id: verify
      workspace: platform
      installation: login
      grant: verify
      phase: authenticate
      entry: verify
      failure_mode: closed
      timeout_ms: 300
    - id: check
      workspace: platform
      installation: login
      grant: check
      phase: authorize
      entry: check
      failure_mode: closed
      timeout_ms: 300
  route_requirements:
    - id: protect-manual
      workspace: platform
      target: { proxy: public, route: manual }
      resource: { proxy: public, methods: [GET], path_prefix: /manual }
      required_bindings: [check]
      authentication: { mode: required, issuer: accounts, kind: user, audience: catalog }
      authorization: { source: principal, path: /permissions, contains_all: [read] }
      quota: { policy: catalog, key: principal, limit: 30, window_ms: 60000, scope: local }
      upstream_identity: { service: books, subject_header: X-Shop-User, forward_bearer: false }
proxies:
  - id: public
    listen: "127.0.0.1:18080"
    routes:
      - id: manual
        uri: "lb://books"
        predicates: ["Method=GET", "PathExact=/manual"]
        plugins:
          authenticate: [{ binding: verify, enabled: true }]
          authorize: [{ binding: check, enabled: true }]
upstreams:
  services:
    books:
      instances:
        - uri: "http://127.0.0.1:18081"
```

## 执行与失败边界

- 示例在本机每个固定 60 秒窗口内允许同一主体使用 30 单位。未绑定 `admit` 时每次授权成功的请求耗用一个单位，超额返回 429。删除 `quota` 即可只做认证和授权。多节点共享相同额度须显式指定 `scope: cluster` 并配置共享账本。
- [逐次回源签名](request-signing.md)允许 `sign_attempt` 为已授权的无实体 GET 和 HEAD 选择模板。网关在最终请求头上完成签署，处理器不能指定任意签名内容。受保护路由可复用业务上游的 HTTP/1.1、h2c 或 TLS HTTP/2 连接，禁止关闭上游证书验证。认证结果、授权和签名都属于当前请求。每次尝试独立检查提交资格，协议层不会自动重发受保护请求。
- 单纯安装不触发业务调用。准备已启用的绑定时只发无凭据的 `Describe`。每份授权必须允许准备并明确列出服务。服务声明的插件版本、部署版本、全部入口和所需特性均须匹配。网关每代最多准备 128 个远端通道，每份授权支持 1 到 256 个在途调用。
- 受保护路由采用显式 `Method` 和单一 `PathExact`。同一代理上其余路由需要证明方法或路径不与独立范围重叠。静态目标支持 `lb://`、`http://` 和 `https://`，使用普通转发，不配置过滤器、镜像、共享缓存、协议升级或业务凭据覆盖。
- `authenticate` 必须唯一。原始 Bearer 与客户端自报的同名身份头都不会进入业务副本。没有单份有效格式的凭据或处理器明确判定无效时返回 401 并发出 Bearer 挑战。签发的主体受类型、字段、受众和剩余寿命约束。权限集合不满足或授权器返回已登记的拒绝原因时返回 403。
- 处理器调用失败、回复不完整、主体不合规、过期、撤权或调用额度不足时返回 503。处理器已经收到令牌却回答 `missing` 也属于协议错误。入口不允许失败开放。业务上游重试不重新调用认证和授权，每次发送前重新检查主体期限和已使用的裁决授权，最后覆盖 `X-Shop-User`。
- 绑定可申请 `log.emit` 并单独批准模板，此时服务必须支持 `diagnostics.batch.v1`。单次最多 8 条事件和 8192 字节诊断批次。畸形诊断会丢弃并计数，业务裁决独立核验。管理台按绑定显示已协商的部署、额度、诊断模式和分类计数。升级或回滚需重新指定目标摘要的服务与授权。

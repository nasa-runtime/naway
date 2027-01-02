# 用独立服务认证、授权和确定准入成本

通过 `plugin-processor` 构建特性，普通 HTTP 路由可把 Bearer 验证与业务授权交给独立的 gRPC 服务。网关掌握服务身份、调用范围、主体合同和实际写头权限。授权成功后，网关可以[按可信用户计量](admission.md)，允许独立入口在指定范围内提出成本。网关不启动处理器，处理器不会取得节点文件、网关配置或其他入口的原始输入。

授权也可交给[受管 HTTPS JSON 服务](#https-json-授权裁决)，与同一路由的 gRPC 认证组合。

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

## HTTPS JSON 授权裁决

带 `plugin-processor` 的节点在 `GET /api/plugins/capabilities` 的 `http_protocols` 公布 `naway.processor/v1`。签名包声明 `authorize` 入口，使用普通 HTTP 路由的正向授权规则与失败关闭绑定。安装把精确制品摘要、发布版本与 `service_ref` 关联到[独立部署记录](#部署方锁定身份)。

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

- `/naway.processor/v1/describe` 接收 `plugin` 和 `required_features`。回复给出 `plugin`、`release`、`features` 与 `entries`，每个入口包含 `name`、`phase: authorize`、`max_input_bytes` 和 `max_output_bytes`。全部副本的包版本、发布版本、入口表与预算通过后才发布路由。
- `/naway.processor/v1/invoke` 接收 `call_id`、`request_id`、`generation`、`binding`、`plugin`、`entry`、`remaining_ms`、`config`、`authorize` 和已批准的可选 `target`。 `authorize.identity` 为 `{"kind":"anonymous"}` 或 `{"kind":"principal","data":{"permissions":["read"]}}`。 `data` 只有当前入口获准的主体业务字段，`authorize.resource` 当前为空数组。

成功的协议应答使用 HTTP 200 和同一 `call_id`、`generation`。后者是无前导零的十进制字符串。以下是三种可用的 `result` 对象。

```json
{"outcome":"allow"}
{"outcome":"deny","reason_code":"PERMISSION_REQUIRED"}
{"outcome":"failure","code":"unavailable"}
```

`deny` 只能使用签名入口列出的原因。 `failure.code` 可用 `unavailable`、`invalid_reply` 或 `capacity`。业务拒绝返回 403。授权撤销、连接异常、重复 JSON 字段、未知动作、响应超预算和关联不符均不能形成允许结果，受保护业务上游不会收到请求。此入口的原始 JSON 请求与响应以实际字节核算，无需接收原始凭据、主体元数据或主动诊断。

## 11 的受管 HTTPS 账户查询

在 `plugin-processor` 构建中，`authenticate` 入口可以由宿主调用一次获准的 HTTPS 账户服务。制品清单使用
`requires: [service.call, principal.propose, config.read]`，并声明 `reads.lookup: login` 和受众配置投影。可按需增加目标字段读取。
Grant 须批准同一个别名及具体资源、修订和查询预算。处理器协商 `http.lookup.v1`，然后用收到的记录视图提交主体。
原始凭据只交给部署方批准的账户服务。

在对应的 `naway-processors.json` 部署记录中增加 `http_lookup`，例如下列资源。认证 Grant 的
`principal.lookup` 引用 `resource: accounts`、`revision: primary`、`alias: login`，并声明 `max_bytes`
和 `timeout_ms`。部署方须设定同一发布者、主体类型和受众。默认在调用认证处理器前预读。

```json
{
  "id": "accounts",
  "revision": "primary",
  "issuer": "accounts",
  "audience": "catalog",
  "kind": "user",
  "address": "192.0.2.25:8443",
  "server_name": "accounts.example.net",
  "path": "/private/introspect",
  "ca_pem": "<账户服务 CA 的 PEM 内容>",
  "connections": 4,
  "max_bytes": 2048,
  "timeout_ms": 180
}
```

宿主向批准的账户端点发起一次 HTTPS POST。请求以 `Authorization: Bearer …` 携带凭据，JSON 只包含 `audience`
与本次调用的 `call_ref`。账户服务应在 200 JSON 响应中交还同一个 `call_ref`、正数 `ttl_ms` 和 `record`。
`record` 包含 `version: 1`、`issuer`、`audience`、`kind`、`subject` 和 `data`。401 表示未找到有效会话。
目标使用声明的 DNS 身份和 CA 验证 TLS。代理、重定向、自动重试和压缩响应均关闭。

网关独立核对响应大小、调用关联和主体范围，按合同投影字段，并以账户记录及本地许可中较短的期限接收身份提案。
异常状态、无效记录和查询超时都会阻断身份发行。为该路由配置独立依赖准入后，准入拒绝发生在访问账户服务之前。
[HTTP 认证查询准入](plugins.md#http-认证查询准入)

### 从具名注册中心选择账户端点

需要账户服务实例随注册中心变化时，在 `http_lookup` 中以 `registry` 替代 `address`。保持账户服务自己的
`server_name`、`ca_pem` 和固定检查路径。例如，批准 `account-directory` 的 `primary` 来源，使用连接
`east` 下声明的 `introspection` 服务。

```json
{
  "registry": {
    "service": "account-directory",
    "source": "primary",
    "qualifier": "east",
    "registry_service": "introspection"
  }
}
```

对应的 `upstreams.services.account-directory` 使用 `source: registry` 和 `scheme: https`。在 `sources` 中声明
`{alias: primary, qualifier: east, service: introspection}`，负载均衡采用 `first` 或 `round_robin`，
传输采用 HTTP/1.1 或自动协议。预读与按需模式都从这一个来源读取健康候选，最多检查 32 个端点。
每次认证在受管账户容量内建立一次 TLS 连接。完成握手后，网关再次核对端点、主动健康、原认证和依赖许可，
通过后才提交凭据。该来源无新鲜候选、握手失败或候选退出时返回 503。业务路由的默认来源或重试无需改动。

### HTTPS 账户按需查询

需要处理器先判断是否读取账户记录时，在签名清单与入口 Grant 中同时加入 `service.call.resume`，保留
`service.call` 和相同的 `reads.lookup`。部署记录的 `http_lookup` 需要 `"allow_resume": true`，并为
启用按需模式的资源指定新修订。入口 Grant 的 `principal.lookup` 同步指定修订，并增加挂起额度和累计字节限额。

```yaml
resume:
  max_suspended: 2
  max_exchange_bytes: 32768
```

每个副本须声明 `http.lookup.v1` 与 `http.lookup.resume.v1`，并实现
[LookupProcessor.Authenticate](../sdk/rust/naway-processor/proto/processor-lookup-v1.proto)。
宿主发送带有本次操作及输入引用的 Start。处理器可直接拒绝，或提交原样引用申请一次读取。宿主验证关联、
挂起预算和独立依赖准入后才将凭据交给账户服务。结果仅恢复同一条流。命中时允许提交与投影一致的主体，
未命中时无法发行主体。恢复与最终裁决共用本次认证期限，流不完整、引用不匹配或撤权时关闭认证。

#### 处理器选择具名来源内的账户节点

在 HTTPS 按需查询的签名清单和 Grant 中同时加入 `service.choose`，并在具名 `http_lookup` 资源中设置
`"allow_choose": true`。该能力需要前述按需查询的全部许可。资源固定的 `registry.source` 决定可见范围。
`principal.lookup.choose` 限定候选数及可见拓扑字段。可用字段为 `region`、`zone` 和 `subzone`，省略时仅交付句柄。

```yaml
choose:
  max_nodes: 8
  attributes: [zone]
```

所有副本还须声明 `http.lookup.choose.v1`。Start 中的 `candidates` 只包含本次句柄及获准的字段。处理器可在 Need
中原样回填 `node_ref` 指定一个节点，也可省略该字段，由宿主在同一来源选点。超出投影数量时交付空候选表。
未知、跨请求或已失效的节点句柄使认证失败。网关只向该节点发送一次，响应仍在原 gRPC 流内恢复。

#### 处理器先选账户来源，再在该来源内选点

当账户服务在多个具名注册中心内提供相同的身份合同，可以在 `http_lookup.registry_sources` 增加其它来源。
每项沿用 `registry` 的四个字段，逻辑 `service` 必须一致，每个 `source` 分别绑定确切的
`qualifier` 和 `registry_service`。`registry` 仍决定宿主默认来源，最多批准八个来源。
在 `principal.lookup.choose.sources` 逐项列出该入口可以选择的来源别名。只需要选择来源时，
设置 `max_nodes: 0` 并省略 `attributes`。同时授权选择节点时使用正数候选上限和所需拓扑属性。

所有副本须额外声明 `http.lookup.sources.v1`。Start 只交付有新鲜证据的获批来源别名和本轮
`source_ref`。Need 回填该引用后，宿主固定此源。只有批准选择节点时，宿主才在同一流上发送
`LookupCandidates`，列出该来源的节点。下一轮 Need 必须回填同一来源，可进一步指定一个节点。
只有来源许可时，宿主直接在该来源内选点。省略显式选择时沿用部署默认来源。失效来源、重复请求或
换源提议使认证失败。额外回合使用原期限与累计字节预算，整个流程最多一次真实 HTTPS 查询。

## 11 的单节点 Redis 固定预读

需要独立关闭或收紧认证查询时，可按[Redis 认证查询准入](plugins.md#redis-认证查询准入)绑定获准的 Redis 资源及修订。固定预读和按需查询都在实际查询之前取得许可，缺少凭据以及按需入口直接给出拒绝时不会发起 Redis 查询。

同时启用 `plugin-processor` 和 `redis-runtime`。适用于同机受信回环网络、Redis 7 及以上的独立主节点和具名只读 ACL。当前不支持远程明文、TLS Redis、集群重定向、任意命令或交互式续查。认证处理器仍走已锁定的 gRPC TLS 服务。部署方须单独保护本机端口，限制写入者和可访问的键。网关不会替管理员修改 Redis ACL。

以上面的 `verify` 为例，发布方把 `requires` 中的 `credential.bearer.read` 换成 `redis.lookup`，保留原配置和目标字段，在 `reads` 增加 `lookup: login`，重新签包。每个处理器副本须在 Describe 里支持 `redis.lookup.v1`。安装方同步更新制品锁和授权，替换同一能力，并在该授权的 `principal` 内增加下面的内容。只允许一个发行者、类型和受众。

```yaml
lookup:
  alias: login
  resource: sessions
  revision: r1
  max_bytes: 4096
  timeout_ms: 80
```

在 `naway-processors.json` 的同一工作区和服务记录中增加下面的 `lookup` 字段。示例名称和业务对象可另行约定。密码由节点读取，部署记录仅保存以 `NAWAY_LOOKUP_` 开头的环境变量名。

```json
{
  "lookup": {
    "id": "sessions", "revision": "r1", "issuer": "accounts",
    "audience": "catalog", "kind": "user", "key_prefix": "catalog",
    "address": "127.0.0.1:6379", "username": "catalogreader",
    "password_env": "NAWAY_LOOKUP_CATALOG_R1",
    "connections": 4, "queue": 16, "max_bytes": 4096, "timeout_ms": 100
  }
}
```

发行方写入带正 TTL 的字符串。键为 `key_prefix + ":" + hex_lower(SHA256(Bearer 的令牌字节))`，不含认证方案和空格。值为 UTF-8 JSON。外层是固定身份合同，`data` 是业务定义的对象。

```json
{"version":1,"issuer":"accounts","audience":"catalog","kind":"user","subject":"demo-1","data":{"permissions":["read"],"tier":"pro"}}
```

* 静态预检不取密码或联网。正式准备时每个新资源池认证一条连接，不查客户键。按工作区、资源与修订复用，连接上限 1–16，等待位 0–256。相同修订的存活池拒绝不同资源参数。换密时为新版本安排独立的凭据引用，更新授权和部署修订。允许旧代排空时保留旧凭据到最后一份引用释放。环境变量需预先注入网关进程。
* 每次认证最多一次固定 `EVAL_RO`，只需允许该命令及 `PTTL`、`STRLEN`、`GET` 访问规定键空间。宿主先验寿命和大小，再取正文，按签名合同的 `proposes.data` 投影并验证 Schema。上限 65536 字节。排队、取连接、查询和校验共享预读预算，耗时也计入绑定预算。撤权、超时和不确定传输中断均不重试。
* 处理器只看到 `AuthenticateInput.lookup` 的别名和 `miss` 或 `hit`。未命中可答 `Invalid`。命中可答 `Invalid` 或为同一 subject 和投影 JSON 提交主体，不能扩展权限。宿主用认证起点计算寿命，取记录 TTL、授权上限与提案期限的最小值。依赖不可用或数据非法不调用处理器，返回 503。重试业务请求前继续检查主体和许可。
* Admin 的绑定详情下 `executor.remote.lookup` 回显同一资源池累计逻辑查询、驱动命令提交、TCP 建连和排队拒绝，以及当前使用中与空闲的连接槽。命令提交次数不代表 Redis 已确认次数。合成试跑可提供 `lookup_hit`（主体别名、claims 和 expires_at_ms）、`lookup_miss`、`lookup_unavailable`，分别模拟命中后提交、未命中后拒绝、查询故障。试跑只检查模拟裁决和计划，不访问生产数据或证明线上数据格式正确。

## 11 的按需查询

适用于以上单节点 Redis 和 gRPC 认证入口。插件先读经授权的目标和配置，可直接拒绝，也可申请一次固定查询。网关独占令牌、键、连接和结果的发行权限。插件没有通用 Redis 客户端。

1. 签名包保留 `redis.lookup` 和 `reads.lookup`，增加 `requires` 项 `redis.lookup.resume`。授权的能力列表同步增加该项。禁止同时声明读取原始 Bearer。
2. 在上述授权的 `principal.lookup` 内增加下列 `resume`。挂起上限为 1 到该授权的 `max_in_flight`。交换预算为 1024 至 524288 字节，按最多四条 protobuf 消息的长度累计，含最终诊断，不含 gRPC 帧头。每条消息还受成员协商后的输入、输出上限约束。
3. 部署记录的 `lookup` 增加 `"allow_resume": true`，更新资源修订和授权修订。每个副本的 Describe 必须同时支持 `redis.lookup.v1` 与 `redis.lookup.resume.v1`，并挂载 [LookupProcessor](../sdk/rust/naway-processor/proto/processor-lookup-v1.proto)。

```yaml
resume:
  max_suspended: 1
  max_exchange_bytes: 32768
```

```text
网关 → 同一处理器流    Start(操作号, 调用号 A, 代, 目标, 配置, 操作引用, 输入引用)
处理器 → 网关          Final(invalid 或 failure) 结束，零查询
                      或 Need(原操作引用, 原输入引用)
网关                  取得挂起位后释放执行席位，执行一次只读查询
网关 → 同一处理器流    重新取执行席位，Resume(同一操作号, 新调用号 B, 同代, 结果引用, hit 或 miss)
处理器 → 网关          Final(原结果引用, principal 或 invalid 或 failure)，以成功状态结束流
```

网关逐轮检查操作号、调用号、代和引用。只有命中后才允许提交与投影一致的主体。未命中应返回 invalid。重复 Need、多余回包、代或引用错误、截止时间到达、授权撤销和流异常均停止，不能重放或切换到另一个副本。两轮共用一次绑定总时限。查询另受资源授权的子时限约束，恢复后仍按首次认证起点保守计算 TTL。

同一工作区和授权下的路由、新代与旧代共享挂起上限。Admin 在 `executor` 分别展示 `suspended`、`suspension_limit` 和执行中的 `in_flight`。试跑用 `invalid` 模拟首轮拒绝，用上述三种查询样本覆盖 Need 后的结果。模拟调用按实际轮数计，查询失败没有恢复轮。

## 13 读取同一笔受管账户查询

授权处理器可要求主体来自同一请求中明确批准的认证查询。它的签名清单在 `reads.lookup` 声明逻辑别名，
在 `reads.principal` 声明可见字段，并要求 `lookup.consume`。部署描述必须声明 `lookup.consume.v1`。

授权 Grant 使用 `principal_lookup` 锁定认证绑定、部署引用、传输、查询别名、资源和修订，并用
`principal_read` 批准字段。传输声明接受 `https` 或 `redis`。
将此授权绑定列入路由保护的 `required_bindings`。下面的授权入口读取同一路由的 `verify` 对 `me` 的查询。

```yaml
principal_lookup:
  binding: verify
  service_ref: accounts
  transport: https
  alias: login
  resource: me
  revision: r1
principal_read:
  mode: paths
  paths: [/permissions]
```

网关只在认证实际确认主体后调用授权处理器，`AuthorizeInput.identity` 仍按授权入口自己的投影编码。
原始 Bearer、查询连接参数及未批准字段留在所属范围内。授权阶段复用已经确认的查询，外呼次数为零。
发行者失权、事实过期或绑定与修订变化时，该授权入口无法继续使用原结果。若路由使用多套认证方案，
每套启用该授权入口的方案都须与其批准的生产者一致。

## 把获准的主体字段写入请求头

适用于同时启用 `plugin-processor` 和 `lua-scripts` 的受保护普通 HTTP 路由，目标是具名 `lb://` 服务。第 11 项用原始凭据、固定预读或按需查询产生主体。第 13 项分别按自己的授权取得投影。第 15 项在整条认证和授权链成功后，允许专用 Lua 绑定从同一主体派生一个请求头。每个入口单独授予读取和输出权限。

以 `lb://books` 为例，独立签名的 Lua 包在 `hooks` 增加以下入口。

```yaml
- phase: request_headers
  entry: project
  protocols: [http]
  effects: [request_mutation]
  requires: [principal.read, principal.export, request.header.write]
  reads:
    principal: { mode: paths, paths: [/tier] }
  writes:
    headers: [x-display]
```

```lua
return function(ctx)
  local view = ctx.principal()
  return {set_headers = {["x-display"] = view.tier}}
end
```

安装方按标准 Lua 流程登记签名制品，在该授权中指定一致的投影和一个输出目标。示例的字段名称由发布方定义，网关只校验合同。

```yaml
capabilities: [principal.read, principal.export, request.header.write]
principal_read: { mode: paths, paths: [/tier] }
principal_output: { issuer: accounts, kind: user, audience: catalog, service: books }
write_headers: [x-display]
```

将绑定 ID 同时加入对应路由的 `plugins.request_headers` 和保护策略的 `required_bindings`，绑定使用 `failure_mode: closed` 并覆盖路由全部方法。其他绑定不能读写此字段或同名尾部。每个主体输出只允许一个专用的 `x-` 普通头，不接受缺值和纯空白。此入口没有请求头读取、属性连线或主动日志权限。普通入口不会取得 `ctx.principal`。

* 每次 `ctx.principal()` 返回独立副本，读取范围必须同时受发行合同与本入口投影允许。整份主体、元数据和凭据不放入共享属性。更改副本不影响下一次读取。
* 宿主先移除客户端同名值，整阶段通过后把结果收进发送许可，只在每次发往已批准服务时写入，继续复核授权和主体有效期。处理失败或缺少输出时不向业务服务发送。重试不用再次认证或查询。
* 整链试跑用合成字段 `principal` 提供 JSON 对象，须符合签名主体 Schema，并与认证样本的 `claims` 一致。例如 `{"permissions":["read"],"tier":"standard"}`。缺少样本、越过发行范围或字段矛盾均标记未覆盖。单入口试跑也必须提供符合发行合同的模拟主体。只使用虚构的可公开值。

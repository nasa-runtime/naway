# 独立插件与路由绑定

插件团队在自己的仓库编写和签名。部署方登记发布方、精确制品、安装和授权。每条路由用绑定 ID 显式选择执行入口。仅登记一个版本或创建安装不会改变任何请求。

普通 HTTP 路由可以同时选择[远端认证与授权处理器](processor.md)、[主体准入](admission.md)和 Lua、Wasm 或远端头部入口。处理器使用 `plugin-processor`，共享主体准入还需 `redis-runtime`，Lua 使用 `lua-scripts`，Wasm 使用 `wasm-plugins`。认证、授权和配置的准入策略全部通过后才进入一般请求头处理。

[原生授权插件](native-plugins.md)可作为同一受保护路由的附加裁决。启用 `native-plugins` 后，节点还需独立批准发布者和运行器，允许加载的原生库只在受限子进程中工作。

[逐次回源签名](request-signing.md)在最终实例确定后执行。业务重试沿用准入，签名只覆盖本次目标。插件中心可以分别查看签名、协议交付、未发和未知结果。

## 本地安装一个响应头入口

使用 [naway-plugin](../sdk/rust/naway-plugin/README.md) 的 `init label --name my-label` 创建工程并按说明签名。把 `label.nwp` 放在网关配置目录，独立确认发布方公钥并从 `inspect` 输出取得 `artifact`。Lua 工作进程要求网关带有 `lua-scripts` 特性。

以下单机配置将一个标签绑定到 `public/guide`。启动前设置 `PUBLISHER_KEY` 和 `LABEL_ARTIFACT`，分别对应标准 Base64 公钥和含 `sha256:` 前缀的索引摘要。私钥不进入网关配置。配置名 `platform` 表示平台域，启用归属管理时只能引用本工作区实际拥有的路由。

```yaml
schema_version: 5
admin:
  listen: "127.0.0.1:18083"
extensions:
  publishers:
    team: "${PUBLISHER_KEY}"
  artifacts:
    - namespace: team
      plugin: my-label@1.0.0
      artifact: "${LABEL_ARTIFACT}"
      file: label.nwp
  grants:
    - id: allow-label
      workspace: platform
      artifact: "${LABEL_ARTIFACT}"
      phase: response_headers
      entry: label
      scope:
        proxy: public
        routes: [guide]
        methods: [GET]
      capabilities: [response.status.read, config.read, response.header.write]
      config_read: { mode: paths, paths: [/label] }
      overridable_paths: [/label]
      write_headers: [x-content-label]
      limits:
        timeout_ms: 300
        max_in_flight: 4
        max_input_bytes: 8192
        max_output_bytes: 4096
  installations:
    - id: labels
      workspace: platform
      namespace: team
      plugin: my-label@1.0.0
      artifact: "${LABEL_ARTIFACT}"
      grants: [allow-label]
      config: { label: default }
  bindings:
    - id: guide-label
      workspace: platform
      installation: labels
      grant: allow-label
      phase: response_headers
      entry: label
      failure_mode: closed
      timeout_ms: 200
      config: { label: guide }
      when: { eq: [response.status, 200] }
proxies:
  - id: public
    listen: "127.0.0.1:18080"
    routes:
      - id: guide
        uri: "http://127.0.0.1:18081"
        predicates: ["Method=GET", "PathExact=/guide"]
        plugins:
          response_headers:
            - binding: guide-label
              enabled: true
```

上游成功返回 200 时客户端会收到 `x-content-label: guide`。改为 `enabled: false` 后引用仍被检查，但不会再调用。可先移除路由引用，再移除绑定、安装和不再使用的授权。发布新版时登记新的内容锁和对应授权，可给个别路由新建安装与绑定，其余路由维持原版本。回滚同样需要可用制品和当前有效授权。

## 签名 Wasm 头部入口

在 Unix 节点使用 `wasm-plugins`。节点在 `GET /api/plugins/capabilities` 的 `wasm_protocols` 公布支持范围。签名包包含一个核心 Wasm 模块，最多 256 KiB。包可选择普通 HTTP 的请求或响应头、完整正文、流式正文或尾部中的一个阶段。安装沿用精确制品摘要、入口 Grant 和显式路由引用，安装无需填写 `service_ref`。

```yaml
apiVersion: naway.extensions/v1
kind: Plugin
metadata: {name: wasm-label, version: 1.0.0}
runtime: {kind: wasm, protocol: naway.wasm/v1, file: entry.wasm}
hooks:
  - entry: label
    phase: response_headers
    protocols: [http]
    effects: [response_mutation]
    requires: [response.header.write]
    writes: {headers: [x-content-label]}
```

模块提供一个 32 位线性内存导出 `memory`，以及两个函数导出。

- `naway_allocate(i32 len) -> i32` 返回可写入 `len` 字节的非负偏移。
- `naway_invoke(i32 ptr, i32 len) -> i64` 读取 UTF-8 JSON 的 `naway_plugin::headers::View`，返回 UTF-8 JSON 的 `naway_plugin::headers::Action`。64 位结果高 32 位是回复偏移，低 32 位是回复长度。例如 `{"set_headers":{"x-content-label":"guide"}}`。

`naway.wasm/v1` 不接受宿主导入。两种协议均禁止 WASI 和主体投影。每次调用使用新实例，按 Grant 限制线性内存、指令、调用输入输出和并发，按绑定限制等待时间。指令额度包含模块初始化与实际调用。正式准备先在独立进程核验模块导出和初始化，握手失败时拒绝发布。运行中越界、超预算或返回未获准动作时整步丢弃，后续行为取决于绑定的 `failure_mode`。合成试跑使用自己的进程。紧急撤权会关闭准备及现役通道，已取出的动作仍须通过宿主提交前的许可检查。

Admin 的插件库为编入对应协议的节点开放 Wasm 安装。申请授权时可填写线性内存与指令额度，缺省分别为 2 MiB 和 100000。普通头部的可选绑定可选择跳过常规执行故障。预检检查入口、授权与容量，正式准备使用同一组预算。

### Wasm 正文与尾部

完整正文阶段是 `request_body` 和 `response_body`。入口用对应方向的 `*.body.read` 取得 `body_base64`，用 `*.body.write` 返回替换后的 `body_base64`。宿主在交付该方向的正文前验证完整表示。

流式正文阶段是 `request_body_stream` 和 `response_body_stream`。额外声明 `frame.read` 后，`frame.index` 和 `frame.end_of_stream` 描述当前回调。宿主按输入预算划分片段，在正常输入结束时发出独立结束回调。每个回调使用一个新实例，按帧序提交。返回空动作表示保留当前片段。

尾部阶段是 `request_trailers` 和 `response_trailers`。分别申请该方向的 `*.trailer.read` 和 `*.trailer.write`，在清单及 Grant 中列明字段。模块从 `trailers_base64` 读取获准的有序值，用 `set_trailers` 返回变更。无真实尾部时不调用，响应方向还须通过入口协议协商。需要明确拒绝请求尾部时，路由必须使用完整请求正文入口完成回源前核验。

正文及尾部绑定须使用 `failure_mode: closed`。已提交头或片段后的流式错误终止当前传输。宿主仍控制尾部声明、累计实体约束和在途撤权。

### Wasm 主动诊断

选择 `naway.wasm/v2` 并在入口的 `requires` 中声明 `log.emit`。清单 `diagnostics` 登记固定消息模板、级别和字段合同，部署方用 Grant 的 `log_templates` 指定允许的模板。Admin 从节点报告的协议能力判断是否可以安装。核心模块必须精确导入一次 `naway_v2.emit_log(i32 ptr, i32 len) -> i32`，原有内存、输入和动作导出不变。

客体在 `naway_invoke` 中传入 UTF-8 JSON，例如 `{"template":"observed","fields":{"count":1}}`。返回 1 表示在当前调用的批次中收录，返回 0 表示丢弃。启动段、内存分配、非法范围、重复字段、未授予模板及越限记录均无法进入批次。每次最多解析前 8 次调用，每条最多 1024 字节，整批最多 8192 字节。

只有已通过动作校验的回复能携带该批次。宿主独立复核模板、字段和当前授权，按监听归属、配置级别及队列预算投递。记录失败或被过滤时保留合法动作，主机重启或队列无法写入时可能丢失诊断。试跑不写业务日志，能否落盘以正常流量的管理计数为准。

## 同一安装提供多个 Lua 入口

使用 `lua-scripts` 构建的节点通过 `GET /api/plugins/capabilities` 的 `lua_protocols` 报告能力。`naway.lua/v1` 仍使用一个 `file` 和一个 hook。需要在同一安装中同时发布普通请求头与响应头入口时，使用 `naway.lua/v2`。以下是完整的最小清单。

```yaml
apiVersion: naway.extensions/v1
kind: Plugin
metadata: {name: paired-headers, version: 1.0.0}
runtime:
  kind: lua
  protocol: naway.lua/v2
  entries:
    - {entry: forward, file: forward.lua}
    - {entry: display, file: display.lua}
hooks:
  - entry: forward
    phase: request_headers
    protocols: [http]
    effects: [request_mutation]
    requires: [request.header.write]
    writes: {headers: [x-request-label]}
  - entry: display
    phase: response_headers
    protocols: [http]
    effects: [response_mutation]
    requires: [response.header.write]
    writes: {headers: [x-response-label]}
```

每个文件返回自己的函数。入口名对应 `hooks[].entry`，与文件表的位置无关。发布流程参见 [SDK 说明](../sdk/rust/naway-plugin/README.md#多入口-lua)。在 Admin 导入一次签名包，针对同一制品分别批准 `forward` 与 `display`，并在一个安装中选择这两份 Grant。为每份 Grant 新建独立绑定，例如 `send` 与 `show`。在路由上显式选择它们。

```yaml
plugins:
  request_headers: [{binding: send, enabled: true}]
  response_headers: [{binding: show, enabled: true}]
```

停用本路由的 `show` 不改变其他引用。撤销它的 Grant 会阻断仍需该 Grant 的请求。撤销制品会封闭使用它的全部入口。正式准备、延迟预热和试跑都从已验证的内存包按制品摘要与入口取件。每个绑定的进程、授权、参数及并发上限独立，跨入口数据仍需显式声明属性和输入。换版以整份安装为单位，所有受影响入口必须重新核对。未绑定脚本只做静态检查，不在网关主进程执行。

## 混合使用 Lua 和远端头部入口

启用 `plugin-processor` 即可在普通 HTTP/1、HTTP/2 代理路由上使用 [HeaderProcessor](../sdk/rust/naway-processor/proto/processor-headers-v1.proto)。与 Lua 混用时额外启用 `lua-scripts`。节点在 `/api/plugins/capabilities` 的 `grpc_protocols` 公布阶段、字段和动作。声明明确的路由方法，并用普通绑定的 `order` 和 `inputs` 指定依赖。两个执行器都只看到本次获准的字段和上一步已验证的暂存结果。

将上面的双入口示例改成远端服务时，移除两个 Lua 文件，把清单的 runtime 换为以下内容，再重新签名和批准新的制品摘要。

```yaml
runtime:
  kind: grpc
  protocol: naway.extensions.v1.HeaderProcessor
  release: headers-r1
```

沿用[独立部署记录](processor.md)，在工作区内将制品、发布版本、服务名、TLS 名称、信任根和副本地址绑定到一起。示例可以使用服务名 `header-pool`，每份入口 Grant 需指定 `services: [header-pool]` 和 `prepare: {allow_describe: true}`，安装指定 `service_ref: header-pool`。绑定不能指定地址。静态预检不建连，正式准备对每个副本执行 Describe。任一副本的版本、特性、阶段、可见字段、属性合同或可用预算不符都会阻止发布。每个绑定复用自己的通道，按调用轮换副本，单次调用不跨副本重放。

- 请求头和响应头各自只能读取、整组替换选定方向的普通字段。字段组保留 1 至 32 个有序 UTF-8 值，单个空字符串有效。首批不支持删除、追加、拒绝业务请求或主动诊断。
- 请求和响应入口都可通过 `request.target.read` 声明 `reads.target`，范围限于 `workspace`、`proxy`、`route`、`method`。Grant 的 `target_fields` 逐项匹配。只有响应入口声明并获准 `response.status.read` 才能读取状态。仅声明状态条件仍会暴露命中该条件的事实，审批时需考虑这一点。
- 远端按 [SDK 合同](../sdk/rust/naway-processor/README.md#普通-http-头部服务)回填关联号、执行代、阶段及唯一结果。宿主验证全部头组和属性，任一项失败即丢弃该步全部写入。请求头阶段失败关闭时不回源，响应头阶段失败不会触发再次回源。
- Admin 合成试跑只使用手工输入的模拟回包。以下为样本的 `fixtures` 字段，键为绑定 ID。缺少命中项的回包时结果为未覆盖。输出中 `simulated_calls` 单列模拟调用，`calls` 只计隔离执行的调用。试跑无法证明生产服务的连通性、行为和版本。

```json
{
  "send": {"outcome": "headers", "replace": [{"name": "x-request-label", "values": ["demo"]}]},
  "show": {"outcome": "headers", "replace": [{"name": "x-response-label", "values": ["ok", ""]}]}
}
```

## HTTPS JSON 头部处理器

使用 `plugin-processor`。清单使用以下 runtime，入口、授权、服务引用、受管部署文件和路由选择规则与 [gRPC 头部处理器](#混合使用-lua-和远端头部入口) 相同。部署记录的 `server_name` 为证书对应的 DNS 名称，实际建连目标取同一记录的固定 IP 和端口。每个副本使用独立的 HTTPS 连接池，信任根仅取该记录的 `ca_pem`。不使用环境代理、透明重试、重定向或响应压缩。

```yaml
runtime:
  kind: http
  protocol: naway.headers/v1
  release: headers-r1
```

### 准备期间的协商

为便于核对，以下例子只保留双入口清单中的 `forward`。网关逐副本发送 `POST /naway.headers/v1/describe`。请求和响应均使用 UTF-8 JSON，服务须返回 HTTP 200 和 `Content-Type: application/json`。协商应答最多 65536 字节。

```json
{"plugin":"paired-headers@1.0.0","required_features":["headers.text.v1"]}
```

服务返回全部已签名入口。每个列表都需要明确给出，空集合写成 `[]`。字段顺序不影响比较。同名字段、重复槽、缺项和额外入口会阻止发布。

```json
{
  "plugin":"paired-headers@1.0.0",
  "release":"headers-r1",
  "features":["headers.text.v1"],
  "entries":[{
    "name":"forward","phase":"request_headers","max_input_bytes":8192,"max_output_bytes":4096,
    "inputs":[],"outputs":[],"read_headers":[],"replace_headers":["x-request-label"],
    "read_status":false,"target_fields":[]
  }]
}
```

### 调用与结果

仅当宿主选中入口时发送一次 `POST /naway.headers/v1/invoke`。上下行均按完整 JSON 字节数校验上限，取授权和全体副本各自上限的最小值。调用关联号由宿主生成，`generation` 使用规范十进制字符串以免跨语言丢失精度。服务按 `remaining_ms` 限制处理时间。

```json
{
  "call_id":"19-456-0","request_id":"456","generation":"19","binding":"send",
  "plugin":"paired-headers@1.0.0","entry":"forward","remaining_ms":90,
  "request":{"fields":[]},"config":{},"inputs":[]
}
```

```json
{
  "call_id":"19-456-0","generation":"19","phase":"request_headers",
  "result":{"patch":{"replace":[{"name":"x-request-label","values":["demo"]}]}},
  "outputs":[]
}
```

- `request` 和 `response` 只出现一个。头组均使用上面 `replace` 中的格式。响应入口有读取权时才有 `response.status`。未授权字段直接缺席，禁止用 `null`、0 或空字符串占位。未获目标字段读权时省略 `target`。
- `inputs`、`outputs` 的槽声明形如 `{"name":"label","contract":"text/label@1"}`。调用时对应 `{"slot":{"name":"label","contract":"text/label@1"},"text":"demo"}`。文本值需属于已签名的枚举集合。
- `result` 只允许一个分支。整组替换使用 `patch`，继续使用 `{"proceed":{}}`，执行失败使用 `{"failure":{"code":"unavailable"}}`。其他失败码为 `capacity` 和 `invalid_reply`。失败时输出槽必须为空。
- 试跑使用与 gRPC 相同的合成样本，按规范紧凑 JSON 估算消息大小。真实调用逐字节限制服务实际返回的内容，包括额外空白。

## 参数、阶段和共享数据

### 在认证前收窄已匹配路由

路由的 `route_matched` 可以显式引用隔离 Lua 入口。在入口防护与归属检查通过后，该步骤先于插件认证、授权和准入执行。入口可以继续执行既定保护链，或在签名清单和本地授权都包含 `route.reject` 时返回下列拒绝结果。网关返回 403，认证处理器和业务上游均不会收到这次请求。

```lua
return { reject = true }
```

入口使用 `effects: [read_only]`，绑定使用 `failure_mode: closed`。可用 `config.read` 读取批准的配置路径。要读取 `ctx.target`，需声明 `request.target.read`，并让 `reads.target` 与授权的 `target_fields` 一致。可投影的字段为 `workspace`、`proxy`、`route` 和 `method`。该入口无法读取请求头、凭据、主体或上游地址，也无法更改路由和保护要求。异常、超时或未获准的动作按 503 结束。

### 从已加载配置映射安装参数

部署方使用 `extensions.parameter_sources` 声明已加载的业务配置数据和它的公开字段。每项由 `id`、`workspace`、`values` 和 `exports` 组成。例如，声明 `id: help-settings`，在 `values` 中提供 `labels.language`，并使用 `exports: { mode: paths, paths: [/labels/language] }` 导出字段。在同一工作区的安装记录加入 `parameter_bindings: [{ source: help-settings, source_path: /labels/language, target_path: /fallback }]`，将来源里的语言映射到该安装的 `/fallback`。路径使用 JSON Pointer。

每个目标字段只有一个安装内写入者。来源字段缺失、超出导出范围、目标路径冲突或值违反制品 Schema 时拒绝候选。网关将合并后的参数与当前执行计划一起发布。入口仍需 `config.read`、`reads.config` 和 `Grant.config_read` 才能读取结果。绑定覆盖仍须经过既有授权。在插件中心的路径解释中，导出的参数使用 `parameter_source` 作为来源标记。

对于已独立审阅的业务 YAML，可在 `extensions.parameter_documents` 中声明 `id`、`workspace`、`exports`，以及 `document.file` 和 `document.sha256`。文件必须在网关配置目录内，摘要填入审阅原文的 64 字符小写十六进制 SHA-256。宿主核验完整字节后按数据解析 YAML，占位符保留为原文。文件变化后，更新到相符摘要的候选才可生效。内联来源和文件来源共用同一个工作区来源目录及安装绑定格式。

#### 业务参数发布证明

在本地 Nacos 引导的 `plugin_parameter_documents` 中，可为某份业务原文明示发布方。将 `publisher_proof.data_id` 指向单独的 `.yml` Data ID，并填写发布方标准 Base64 编码的 32 字节 Ed25519 `public_key`。证明 Data ID 必须列入必需的 `yml.imports`。提交标记 `nacos.revision_data_id` 的文档摘要集合同时包含业务原文和证明原文。两者均按只读数据处理。

证明原文是只含 `signature` 字段的 JSON 对象。该字段存放标准 Base64 编码的 64 字节 Ed25519 签名。签名消息从 `naway/nacos-parameter-document` 的 UTF-8 字节及一个零字节开始。随后按下列顺序追加字段，每个字段由 4 字节无符号大端长度及该字段的 UTF-8 字节组成。

1. 本地引导的 `nacos.server_addr`、`nacos.namespace`、`application.name`。
2. 提交标记的 `nacos.group`、`nacos.revision_data_id`。
3. 参数声明的 `workspace`、`id`、参数 Data ID 的实际导入分组和 `data_id`。
4. 证明 Data ID 的实际导入分组和 `publisher_proof.data_id`。
5. 本地批准的参数原文 `sha256`，使用 64 字符小写十六进制。

发布方先写参数原文和对应证明，再写完整提交标记。部署方在本地引导同步批准摘要。宿主复验原文、签名与整组提交标记，验证失败时拒绝该候选，正在服务的节点保留上一有效代。入口仍按工作区、导出路径和 Grant 取得投影。

#### 自动发布签名修订

启用 `nacos-sdk,node-journal` 的节点可为自动发布声明省略 `sha256`，保留 `publisher_proof` 和整组提交标记，并在本地 Nacos 引导配置 `parameter_state_directory`。目录须由部署方预先创建并设为私有。首次登记使用 `naway --config /etc/naway/application.yml --nacos-parameter-state-init`。命令只记录当前已签名且完整提交的远端修订，不启动监听，也不会覆盖已有记录。

自动模式的证明 JSON 包含 `revision`、`sha256` 和 `signature`。`revision` 是大于零的无符号整数。签名消息使用前缀 `naway/nacos-parameter-revision` 加一个零字节，按固定摘要模式相同的顺序编码字段。摘要之后再追加十进制修订号的带长度字符串。摘要须对应同批实际参数原文。

节点在物化前持久确认已签名并在 Nacos 提交的最高修订。相同修订只接受同一作用域和同一原文摘要，重启也拒绝回退。若新修订随后未通过业务配置校验，活动节点仍使用上一有效代，发布方可签发更高修订继续更新。恢复旧业务内容也需要更高修订的有效证明。状态目录不可用、记录丢失或指向另一配置权威时拒绝启动。自动模式沿用原文、投影、目录和网关模块的发布门禁，签发者只能授权其业务参数文档。

### 在发布候选前检查生效参数

用隔离 Lua `prepare` 在正式准备阶段检查插件配置。入口声明 `effects: [read_only]` 和 `prepare.check`，绑定使用 `failure_mode: closed`。授予 `config.read` 后，`ctx.config` 提供本入口获准的生效参数。将绑定加入路由的 `plugins.prepare`，共享同一绑定的路由共用这次候选检查。

静态预检检查声明、范围和资源预算，正式准备才调用 Lua。候选启动和延后的受管准备使用同一检查。函数成功返回空动作时允许完成准备。执行失败、超限或准备期间失权会拒绝候选，已发布的计划继续使用其原有的业务授权。

### 观察版本开放

`activate` 在候选实际开放接流后通知隔离 Lua。入口声明 `effects: [read_only]`，绑定使用 `failure_mode: open`。授予 `generation.read` 后，`ctx.lifecycle.event` 为 `activated`，`ctx.lifecycle.generation` 为已开放的快照编号。入口可以读取获准的配置和发出已登记的诊断。多个路由共享的同一绑定每代只安排一次。

冷启动和热更新都在实际发布后安排通知。远端受管启动等待首次持久确认。通知失败、授权撤销或通知容量已满时，网关继续执行已发布的业务计划。

### 观察旧代排空和结束

普通 HTTP 路由可以绑定只读 Lua `drain` 和 `dispose`，使用 `failure_mode: open`。热更新关闭旧代的新请求租约后，网关可投递 `draining`。授予 `generation.read` 后，入口读取 `ctx.lifecycle.generation` 以及关闭时仍占用旧代执行器的租约数量 `ctx.lifecycle.pending`。

旧代最后一个业务租约释放后，网关可投递 `disposed`。通知入口使用自己的授权和容量，释放过程不等待它们取得新资格。每个绑定在旧代各阶段只安排一次。撤权后，尚未交付的通知会跳过，已取得有效业务租约的其他绑定按宿主规则收尾。通知容量不足时，宿主仍正常回收旧代资源。

### 处理完整 HTTP 正文

`request_body` 在业务发送之前聚合请求正文，`response_body` 在客户端响应提交之前聚合最终响应正文。两者支持普通 HTTP 的未编码完整实体。入口通过 `request.body.read` 或 `response.body.read` 读取 `ctx.body`，其中保留二进制字节。具有同方向写权限的入口可以返回 `{ body = ... }`。

绑定使用 `failure_mode: closed`。网关按获准预算收集实体，也核对进程间消息和动作大小。无正文时跳过处理。请求入口具有 `request.body.reject` 时可返回 `{ reject = true }`，宿主在任何业务发送前返回 403。超出请求聚合上限返回 413。最终响应正文验证失败时，宿主提交网关错误。

正文变更成功后，网关重建长度并移除原实体的校验与范围信息。该配置不能与会同时处理同一实体的其它正文插件、变换及本阶段无法复验的正文保护叠加。要求空实体签名的路由不允许请求正文入口改变该约束。

### 按背压处理 HTTP 正文分片

`request_body_stream` 和 `response_body_stream` 分别处理普通 HTTP 的上传和下载。每个方向可选择完整正文或流式正文。流式入口使用 `failure_mode: closed`，沿用本方向的正文读取和写入授权。授予 `frame.read` 后，可读取从 1 开始的 `ctx.frame.index` 和表示输入结束的 `ctx.frame.end_of_stream`。

网关按入口预算切分实际数据帧，保留一个待交付帧，并在输入结束时传递一次空的结束片。流式写入使用宿主管理的分帧。尾部在结束片之后保留，原表示已失效的校验字段会被清除。下游取消或执行授权撤销时停止流式任务。已经交付的字节由协议保留，后续失败通过终止流处理。

### 处理 HTTP 尾部字段

普通 HTTP 的隔离 Lua 入口 `request_trailers`、`response_trailers` 只在收到非空尾部帧时执行一次。流式正文的结束片先于尾部。两种尾部入口均使用 `failure_mode: closed`。可独立绑定，单独启用时正文仍按帧交付。HTTP/1.1 响应按客户端原始 `TE: trailers` 协商，未协商时跳过响应尾部入口。网关在提交首部前用 `Trailer` 声明可能写入的字段。尾部最多 128 个字段值，名称与值合计不超过 8192 字节，同时受各入口的输入和输出上限约束。

清单通过 `reads.trailers`、`writes.trailers` 列出规范小写的自定义 `x-` 字段。安装授权的 `read_trailers`、`write_trailers` 必须逐项一致。请求方向使用 `request.trailer.read`、`request.trailer.write`，响应方向使用 `response.trailer.read`、`response.trailer.write`。只读入口声明 `read_only`，写入按方向声明 `request_mutation` 或 `response_mutation`。普通头授权不提供尾部访问权，身份、转发、分帧、表示校验及协议控制字段保持宿主管理。

`ctx.trailers` 只提供唯一值，`ctx.trailer_values` 保留同名字段的有序字节串。返回 `{ set_trailers = { ["x-result"] = "accepted" } }` 可替换授权字段的所有值。整阶段校验通过后才生效。模拟样本可提供单值的 `request_trailers`、`response_trailers`，并在 `expect` 中核对字段。

需要由请求尾部决定放行时，给入口授予 `request.trailer.reject`，同一路由必须为每个适用方法启用完整 `request_body`。返回 `{ reject = true }` 时，网关在发送前返回 403。没有尾部时入口不会执行，不能用这个入口要求发送方必须提供尾部。流式方向的失败会终止传输，之前发送的内容无法撤回。

### 在原生 gRPC 流中处理完整消息

隔离 Lua 入口使用 `protocols: [grpc]`。路由配置 `Method=POST`、一个精确的 `PathExact=/包名.服务名/方法名` 和固定 `lb://` 服务，上游协议指定为 `h2`、`http2` 或 `h2c`。这些入口负责未压缩的原生 HTTP/2 RPC，不能同时启用普通 HTTP 实体或尾部入口、路由过滤器、其它终端和缓存。入口、上下行消息使用 `failure_mode: closed`，结束观察使用 `failure_mode: open`。

| 入口 | 授权与行为 |
|---|---|
| `grpc_start` | 使用 `grpc.method.read` 和 `read_only`，从 `ctx.rpc.method` 获取精确方法。另行授予 `grpc.reject` 后可返回 `{reject = true}`，在业务发送前以 HTTP 403 拒绝 |
| `grpc_message_in` | 使用 `grpc.message.read` 读取发往上游的单条 `ctx.body` 字节串。只读时声明 `read_only`，写入需 `grpc.message.write` 和 `request_mutation` |
| `grpc_message_out` | 按同样的消息授权处理最终响应中的单条消息，写入时声明 `response_mutation` |
| `grpc_end` | 使用 `grpc.end.read` 和 `read_only`。已开始的调用按实际响应结束、正文错误或取消产生一次终态，先于同一请求的 `complete` 观察 |

每个方向独立授予 `frame.read` 后可读取从 1 开始的 `ctx.frame.index`。宿主先核验五字节前缀和输入预算，合并跨帧片段，拆开同帧的多条消息。空消息也占一条序号。写入时返回 `{body = bytes}`，宿主重新编码长度。消息入口可使用 `grpc.reject` 停止当前流，已经发出的消息无法撤回。压缩标志、截断、长度超限或动作无效均不得交付出错的消息。

结束时 `ctx.rpc.outcome` 为 `completed`、`body_error` 或 `cancelled`。仅头部终态或真实尾部提供有效的 `grpc-status` 时，`ctx.rpc.status` 才包含 0 至 16 的整数。HTTP 200 不能证明 RPC 成功。观察失败不会改变交付结果。模拟样本用 `grpc.input_base64` 和 `grpc.output_base64` 提供两个方向的完整消息数组，合计最多 16 条，可用 `grpc.status` 声明模拟终态。整链缺少 RPC 样本时标为未覆盖。

### 在 UDP 监听器上检查会话和数据报

在统一配置的 `stream.listeners[]` 上设置 `protocol: udp` 和 `plugins`。授权范围使用 `scope.proxy: stream`，`scope.routes` 列出实际工作区持有的监听器标识，绑定方法仅为 `UDP`。例如，已声明相应授权和绑定的监听器可以这样引用。

```yaml
stream:
  listeners:
    - id: echo
      protocol: udp
      listen: 127.0.0.1:9000
      upstream: 127.0.0.1:9001
      udp:
        idle_timeout_ms: 30000
        max_sessions: 256
        max_datagram_bytes: 1200
      plugins:
        udp_session_open:
          - binding: udp-start
            enabled: true
        udp_datagram:
          - binding: udp-size
            enabled: true
        udp_session_close:
          - binding: udp-end
            enabled: true
```

三个入口使用隔离 Lua、`protocols: [udp]` 和 `effects: [read_only]`。脚本只能读取本阶段获准的元数据，不能读取报文内容或网络地址。准入和逐报文策略使用 `failure_mode: closed`，授予 `udp.reject` 才能返回 `{reject = true}`。

| 入口 | 协议事实和动作 |
|---|---|
| `udp_session_open` | `udp.open.read` 提供 `ctx.udp.ipv6`。来源与工作区检查通过后，首包先占用有界待准入队列。准入拒绝时不建立后端会话，也不触发结束观察 |
| `udp_datagram` | `udp.datagram.read` 提供 `ctx.udp` 中的 `from_client`、`index` 和 `bytes`。首包、后续上行和下行均在发送前执行。两个方向独立从 1 起计，零字节和被策略拒绝的报文也占用序号。拒绝只丢弃当前报文且不延长空闲期限 |
| `udp_session_close` | `udp.close.read` 提供 `ctx.udp` 中的 `reason`、`allowed`、`sent` 和 `dropped`。使用 `failure_mode: open`。观察权独立，通知失败不影响回收 |

`allowed` 记录通过策略的报文数，`sent` 记录套接字成功发送的报文数，`dropped` 仅记录策略明确拒绝的报文数。超长、队列已满等宿主拒绝仍由监听器指标统计。结束原因包括 `idle`、`lifetime`、`closed`、`revoked`、`policy_error`、`transport` 和 `cancelled`。必要的执行权限失效会停止原会话，同一来源重建时重新准入并从头计数。UDP 不触发 TCP 连接回调。

模拟以整条会话为单位，使用 `method: UDP` 和空 `upstream`。在 `udp` 内提供 `ipv6`、`reason` 和按到达顺序排列的 `datagrams`。每项包含 `from_client`、`bytes` 和 `sent`，第一项必须来自客户端，最多 32 条。只有通过策略且样本明确发送成功的报文才计入发送数。

### 收紧 Edge 订阅和投递范围

在启用 `grpc-edge` 和隔离 Lua 的网关上，为已有的 `grpc_edge` 路由绑定 `protocols: [grpc_edge]`、`effects: [read_only]` 和 `failure_mode: closed` 的动作入口。订阅与发布使用独立路由、凭证和授权范围，先由宿主核对方法、身份、租户和 `authz`。插件不能替代这些检查，也不能改写目标、消息或回执。普通未匹配 Edge 方法的请求仍遵循原代理路由。

| 入口 | 授权范围与调用时机 |
|---|---|
| `edge_subscribe` | 必须覆盖 POST，声明 `ws_bridge_path` 时还须覆盖 GET。在领取单会话令牌和登记订阅前检查群组。等待令牌后复验授权，撤销必要权限会释放已建立的订阅 |
| `edge_publish` | 覆盖 POST，检查单次群发和流式群发的每一条完整消息。先完成解帧和宿主节流，再进行附加检查及群组投递 |
| `edge_push` | 覆盖 POST，在本地及跨节点单推之前确认同一个目标用户 |

三个入口均须授予 `edge.scope.read`。从 `ctx.edge.scope` 读取已批准的群组或单推目标。独立授予 `edge.tenant.read` 才能读取 `ctx.edge.tenant`。群发和单推另可授予 `edge.size.read`，从 `ctx.edge.bytes` 读取不含五字节 gRPC 前缀的消息长度。授予 `edge.reject` 后返回 `{reject = true}` 拒绝当前动作。拒绝与执行不可用分别返回 gRPC 状态 7、14，桥接在升级之前返回 HTTP 403、503。

流式群发被附加策略中断时，之前完成的投递仍然有效。若已完成至少一条，响应使用 `grpc-retry-pushback-ms: -1` 阻止自动重试，并通过 `x-naway-edge-messages`、`x-naway-edge-accepted` 表达已处理的消息条数和已确认的本地入队份数。入队不能证明终端已读，未知的远端结果不计入本地数量。

模拟样本在 `edge` 中声明 `phase`、`tenant`、`scope` 和长度序列 `sizes`，不提供上游应答。订阅使用空数组，单推提供一个长度，群发提供一至十六个长度。模拟从宿主已授权的目标开始，`edge_allowed` 只表示策略允许的前缀长度，不创建订阅或真实投递。

### 按完整 SSE 事件过滤响应

将 `sse_event` 绑定到明确的 `Method=GET` 代理路由。入口采用隔离 Lua、`protocols: [sse]`、`effects: [read_only]`、`failure_mode: closed`。可配合 `response_headers`、`route_matched`、生命周期和终态观察，不能同时配置路由过滤器、WebSocket 帧处理或普通正文变换。宿主对 HTTP 200 的 `text/event-stream` 逐条解析。普通 HTTP 错误照常交付，成功响应类型不符、压缩或分段时在提交前拒绝。非事件流的 204 仍可指示停止重连。

授予 `sse.event.read` 后，`ctx.sse.event` 为事件类型，默认是 `message`，至多 128 字节。`ctx.body` 为多行 `data` 以 LF 连接的 UTF-8 文本。另授 `frame.read` 可读从 1 起计的 `ctx.frame.index`。注释心跳与独立控制字段不计入序号。授予 `sse.filter` 后返回 `{reject = true}` 过滤整条记录及其 `id` 和 `retry`，后续事件仍照常处理。脚本看不到游标，不能改写事件内容。

解析支持跨片 CR、LF 和 CRLF，输出统一使用 LF。单条记录受输入预算和 64 KiB 上限约束，投影编码后仍须满足实际授权大小。空行之前截断的业务记录、无效编码、超限、执行失败或撤权均停止流。下游未消费的帧不计入交付数量。

`stream_end` 使用 `stream.end.read` 和 `failure_mode: open`。观察按 `stream_end`、`complete` 顺序投递。通过 `ctx.sse` 读取已交付数 `sent`、过滤数 `filtered`、最后交付序号 `last_index`（无交付为 0）和 `reason`。终态区分 `eof`、`parse_error`、`policy_error`、`body_error`、`cancelled`、`revoked`、`idle`、`lifetime`、`drain`。交付指网关响应正文交出该帧，不保证客户端已经处理。模拟样本使用 `upstream: [200]`、`sse.reason` 和最多 16 条含 `event`、`data` 的 `sse.events`，省略事件样本时整链标记未覆盖。

### 在 WebSocket 会话中核验子协议和消息

为 HTTP/1.1 代理路由明确配置 `Method=GET` 和 `ws_frame`，使用隔离 Lua 与 `protocols: [websocket]`。路由需要一个 `ws_upgrade`，可选配两个方向的消息入口及独立关闭观察。可与 `route_matched`、`complete` 和生命周期通知共用，不能同时配置路由过滤器或普通实体处理。握手和消息处理均要求 `failure_mode: closed`。

- `ws_upgrade` 通过 `ws.protocol.read` 读取 `ctx.ws.protocol`，清单用 `ws_protocols` 声明 1 至 16 个允许的子协议，例如 `[shop.v1]`。宿主按客户端提议顺序选择第一个获准值，并仅发送此值。没有交集或入口主动拒绝时返回 403。上游升级未选中同一子协议时返回 502，不移交会话。
- `ws_message_in`、`ws_message_out` 分别处理客户端和上游的完整消息。授予 `ws.message.read` 后从 `ctx.body` 读取无掩码的消息字节串，`ctx.ws.text` 表示文本类型。授予 `frame.read` 后可读取各方向独立从 1 起计的 `ctx.frame.index`。控制帧不计入序号。消息变换需要 `ws.message.write` 和方向对应的 `request_mutation` 或 `response_mutation`，返回 `{body = bytes}`，必须保持原始类型、文本编码和宿主预算。无写入时声明 `read_only`。
- 握手或消息入口另获 `ws.reject` 后可返回 `{reject = true}`。升级后的拒绝按宿主帧策略关闭。撤销必要的业务授权会终止空闲或活跃会话，已交付的消息不会撤回。
- `ws_close` 仅使用 `read_only`、`ws.close.read` 和 `failure_mode: open`。双端升级成功后，在双向转发结束时安排一次观察。有效的对端或宿主关闭码通过 `ctx.ws.code` 提供，传输中断且无关闭码时该字段缺失。观察失权或容量不足时跳过，不阻塞回收。

模拟样本在 `websocket.protocol` 指定子协议，`upstream: [101]` 表示握手成功。用 `websocket.messages` 按交付顺序提供最多 16 条含 `from_client`、`text` 和 `body_base64` 的消息，可选填 `websocket.close_code`。握手未升级时消息数组须为空，不能提供关闭码。

### 限制公共响应缓存的复用和写入

启用 `proxy_cache public=true` 的普通 HTTP 转发或本地处理器路由可以绑定隔离 Lua `cache_lookup` 和 `cache_store`，每阶段最多一个入口。配置插件时至少启用一个缓存阶段。绑定使用 `failure_mode: closed` 和 `effects: [read_only]`，方法限于 GET 和 HEAD。未覆盖的方法不使用共享结果。可以同时绑定最终响应头、生命周期、终态观察和错误映射入口。请求变换、身份裁决和正文处理不能与此公共缓存组合。原生缓存对授权头、Cookie、条件请求和私有响应的限制始终有效。

查询入口可以使用 `request.header.read` 读取原生 `vary` 已覆盖且单独授权的 `accept` 或 `accept-language`。授予 `cache.partition` 时，清单必须用 `cache_partitions` 列出至多 32 个分区。返回 `{ cache_partition = "zh" }` 选择其中一个。键由宿主根据原生摘要、执行计划摘要和所选分区共同生成。L1、Redis L2、同键请求合并及后台刷新使用相同的隔离键。未选择或选择未批准的分区时跳过读取和写入。命中后依然逐次执行最终响应头入口。

写入入口只在原生响应检查通过后调用，授予 `response.status.read` 可读取 `ctx.status`。授予 `cache.ttl.limit` 可返回 `{ cache_ttl_ms = 30000 }` 限制新鲜期，取值为 1 至 604800000 毫秒。宿主取较短的有效期并扣除已有 `Age`，陈旧响应窗口仍服从原生策略。每次后台刷新也要重新执行写入入口。完整正文到达结束且许可仍然有效才允许发布。

两个阶段均可授予 `cache.skip` 并用 `{ skip_cache = true }` 放弃当前缓存操作。执行错误或无效动作会放弃缓存，保留业务转发。授权失效时仍执行网关的撤权门禁。管理台合成样本以 `cache` 指定 `outcome` 为 `bypass`、`hit` 或 `miss`。命中样本只提供 `status` 并清空 `upstream`，未命中样本以 `eligible` 表示是否允许进入写入阶段。未提供缓存事实的整链样本标为未覆盖。

### 用本地处理器交付普通 HTTP 响应

在路由上省略 `uri`，绑定唯一的隔离 Lua `handle` 入口。绑定使用 `failure_mode: closed`，入口声明 `effects: [local_response]` 和 `requires: [response.local]`。声明明确的 `Method=` 谓词，授权与绑定须覆盖全部路由方法，支持 GET、HEAD、POST、PUT、PATCH 和 DELETE。可以另行授予 `request.target.read` 并在 `reads.target` 选择 `workspace`、`proxy`、`route` 或 `method`。入口无法直接读取身份、头、上传内容或回源地址。

```lua
return function(ctx)
  return {
    local_response = {
      status = 200,
      content_type = "application/json",
      body = '{"version":2}'
    }
  }
end
```

响应状态可选 200、201、202、400、404、409、422。正文是至多 64 KiB 的 UTF-8 文本，仍受入口输出预算约束。媒体类型限于 `text/plain` 和 `application/json`，JSON 必须能完整解析。宿主生成长度并负责交付。授权和准入先于处理器，终端失败返回 503，禁止转入远端。此入口与其它业务终端、逐次回源阶段、流式上传和请求尾部互斥，专用流协议不能使用此终端。

本地处理器的公共缓存只接受 GET，不能启用陈旧响应刷新。命中时跳过处理器，未命中时根据宿主资格执行写入入口。最终响应仍通过响应出口。整链模拟无需上游样本，记录状态、媒体类型和字节数，隐藏本地正文。

对同一 Redis 权威上的公共 HTTP 缓存，可设置 `runtime_state.http_cache.fenced_fills: true`。
共享写入需在 Redis 的一次原子动作中确认随机失效域和计数、当前填充锁以及工作区容量。同一锁持有者只能
公开一次表示。旧持有者失锁或失效代已推进时，响应仍按原业务流程交付，宿主丢弃迟到的缓存实体。
本机等待者在共享提交确认后才可读取新填充。参与共享的节点须使用相同 Redis 权威、前缀和设置，
并允许同一 Redis 原子执行处理相关键。路由使用 `l2=true`，实际取得 `singleflight` 共享锁后才可填充。

### 在获准来源内选择业务节点

启用 `lua-scripts` 与 `plugin-processor` 后，已配置插件身份保护的普通 HTTP 路由可向一个隔离 Lua `select_upstream` 入口授予 `upstream.select`。路由必须固定为 `lb://服务名`。授权的 `services` 只列这个服务，入口声明 `effects: [upstream_selection]`，绑定使用 `failure_mode: closed`、覆盖全部路由方法并列入 `required_bindings`。业务选择不参与身份依赖、镜像和旁路请求。

静态服务可配置 1 至 32 个实例。具名注册服务在 `select_upstream` Grant 中增加
`registry_source: {alias: primary, qualifier: east, service: orders}`。三项分别对应服务内来源别名、
连接名称及连接内服务别名。Grant 必须匹配该服务当前的宿主默认来源。调整默认来源或重绑其
连接内服务时，要在同一候选更新授权。插件只取得这个来源的节点候选，原请求的重试仍使用该源。

允许默认、`first` 或 `round_robin` 策略。插件在宿主确定的可用层内选择节点。会话亲和、
哈希分流和上游凭据替换与此入口互斥。使用具名来源时，逐次签名和插件重试裁决不能组合。
静态服务的签名模板依然覆盖所有可能选中的目标。

网关按健康状态、主备、地域和重试排除规则生成 `ctx.candidates`。每项只含本次尝试内有效的 `handle`。另行授予 `upstream.zone.read` 后可见实例的 `zone`，授予 `attempt.index.read` 后可见 `ctx.attempt`。下例优先选择 west 区域，缺少对应实例时沿用候选顺序。

```lua
return function(ctx)
  local nodes = ctx.candidates
  for i = 1, #nodes do
    if nodes[i].zone == "west" then
      return {selected_upstream = nodes[i].handle}
    end
  end
  return {selected_upstream = nodes[1].handle}
end
```

每次重试重新生成候选与句柄。宿主核对返回值属于本次集合，按当前健康和层级重新检查实例
再预留。具名来源的节点还要在传输就绪时复验原观察者、有效期限和节点身份，证据失效后
停止交付。空集、超过 32 个节点、未知句柄、失权或复核失败均停止本次分派。

模拟样本的 `candidate_zones` 按尝试提供合成集合，例如 `[["east","west"],["east"]]`。
内层空数组表示没有合格节点，缺少对应轮次则标为未覆盖。模拟结果展示候选总数和从 1 开始的
选择位置。

#### 由插件先选择来源再选择节点

需要同时决定来源和节点时，Lua 入口在原有 `upstream.select` 之外声明
`upstream.source.select`，Grant 使用 `registry_sources` 列出本逻辑服务获准使用的来源。
每项固定服务内别名、连接及其服务别名。宿主的普通路由仍以服务的 `default_source` 选择来源。

```yaml
registry_sources:
  - { alias: primary, qualifier: east, service: orders }
  - { alias: standby, qualifier: west, service: orders }
```

首次选择时，`ctx.event.selection.step` 为 `sources`，`choices` 仅包含当前有合格节点的已批准来源，
字段为 `alias` 和 `handle`。返回 `selected_upstream` 指定来源句柄。随后的 `nodes` 步骤通过
`ctx.event.selection.source` 回显选定来源，`ctx.candidates` 只包含该来源的合格节点。
此时 `selected_upstream` 必须是同一次节点调用交付的节点句柄。

```lua
return function(ctx)
  local selection = ctx.event.selection
  if selection.step == "sources" then
    for _, source in ipairs(selection.choices) do
      if source.alias == "primary" then
        return {selected_upstream = source.handle}
      end
    end
    error("preferred source unavailable")
  end
  return {selected_upstream = ctx.candidates[1].handle}
end
```

首次选源和选点共用绑定超时。重试只在首次确定的来源刷新候选，以新的节点句柄再次调用，
所选来源失效时停止分派。配置主动健康探测后，宿主覆盖该服务所有来源中仍获确认的端点，
同一物理端点只探测一次。节点选择和协议同步交付均核对同一服务的主动摘除状态。
窗口摘除按来源独立统计失败和冷却，摘除比例由该来源的实例数决定。
如果入口只获准决定来源，在清单和 Grant 中仅声明 `upstream.source.select`，
继续用 `registry_sources` 固定允许列表。执行器只收到 `sources` 步骤及来源句柄。
宿主在选定来源内使用其原生负载均衡和独立轮询游标，首次尝试和重试都保留同一来源。节点详情
留在宿主，来源视图不受节点投影的 32 项上限影响。选源和选点可按业务需要分别批准。
只选源时还可使用 `least_conn` 或 `weighted_least_request`。被动反馈和带外 ORCA 报告只参与
所选来源的样本比较，样本不足时沿用该源的基础算法。收到带外报告时重新核对来源、端点
和证据期限，失效报告不进入调度。后台对账撤下失效的订阅。全部来源共享进程订阅上限。

隔离试跑中的普通节点样本只能覆盖单阶段节点选择，缺少来源样本时报告未覆盖。

### 在每次业务尝试上设置普通头

已启用插件身份保护的普通 HTTP 路由可绑定位于隔离 Lua 的 `before_attempt`。网关选定本次业务实例后，入口只修改该尝试的普通头副本。使用 `attempt.index.read` 可读取从 1 开始的 `ctx.attempt`。

宿主在该阶段之后完成受管头和逐次签名。本次用过的授权会在签名和业务提交时复验。重试从同一逻辑请求的已验证属性开始，每次独立处理，前一次的逐次头或输出不进入下一次尝试及最终响应。该阶段失败时，本次业务尚未发送。

### 观察每次受保护回源的结果

受插件保护的普通 HTTP 路由可绑定隔离 Lua `attempt_result`。入口使用 `effects: [read_only]`，绑定使用 `failure_mode: open`。授予 `attempt.result.read` 后，`ctx.result` 包含从 1 开始的 `attempt`、`outcome`、`cancelled`，以及收到响应头时的 `status`。`responded` 表示已收到响应头，`not_sent` 表示业务请求没有交给协议发送端，`uncertain` 表示已经提交到发送端但没有收到响应头。结果未知时，业务服务可能已经执行请求。

单独授予 `retry.stop` 后，入口可返回 `{ stop_retry = true }`，保留当前响应或错误并停止后续重试。重试方法、预算和实例选择仍由宿主管理。观察入口失权或执行失败时保留宿主的重试判断。取消时在有观察容量的情况下安排只读通知，通知结果不影响已取消的请求。

#### 重试裁决

第 61 项 `retry_decide` 运行在第 24 项观察之后、下一次第 21 项选址之前。只在受保护的普通 GET、HEAD 路由上启用。指定 `lb://` 静态单源，2 至 32 个节点，沿用第 21 项的服务范围限制，开启可用的 `next_upstream` 条件。需要同时编译 `lua-scripts` 和 `plugin-processor`。

```yaml
# 隔离 Lua 包的 hooks 项
- phase: retry_decide
  entry: vote
  protocols: [http]
  effects: [read_only]
  requires: [attempt.result.read, retry.decide, config.read]
  reads:
    config: {mode: paths, paths: [/delay_ms]}
```

例如安装此包后定义绑定 `vote-books`。绑定使用 `failure_mode: closed`，授权锁定 `services: [books]`、对应方法与路由，并填 `max_retry_delay_ms: 250`。该值为允许插件提出的最大延迟，范围 0 至 60000，零只允许停止或沿用宿主退避。在路由的 `plugins.retry_decide` 中显式引用唯一绑定，同时把 `vote-books` 列入该路由保护要求的 `required_bindings`。配置值由包的 Schema 和授权投影共同限定。

```lua
return function(ctx)
  local r = ctx.result
  if r.status ~= 503 or r.attempt ~= 1 or not r.retry.has_alternative then
    return {retry = "stop"}
  end
  if ctx.config.delay_ms >= r.retry.remaining_ms then
    return {retry = "stop"}
  end
  return {retry = ctx.config.delay_ms}  -- 示例配置为正整数
end
```

* 只有宿主允许重放、24 未建议停止、次数和预算有余量、仍有健康备选且已确认响应或未移交时才投递。已经移交且结果未知时停止。视图只增加剩余毫秒数与是否有备选，不暴露地址或凭据。
* 必须返回一个明确决定。`"stop"` 保留原结果，`"continue"` 沿用宿主退避，正整数与宿主退避取较大值。超时、错误、越权或无法完成等待均停止。退避时不持有活动重试位，结束时重验授权、重新取预算，再选址、签名和移交。失去第 61 项授权只阻止追加尝试。
* 试跑样本的 `upstream: [503, 200]` 表示可提供另一个节点的结果。用 `retry_remaining_ms: [1000]` 给出每次候选重试的剩余时间。缺失必需样本显示未覆盖。试跑报告记录决定和拟等待毫秒数，不实际休眠、占用生产预算或回源。


### 映射网关错误

一条普通 HTTP 路由可以绑定一个隔离 Lua `on_error`。宿主在响应提交前投递自己确认的认证、保护、请求正文或回源错误。入口使用 `effects: [read_only]` 和 `failure_mode: open`。授予 `error.read` 后可读取 `ctx.error.kind` 和 `ctx.error.status`。入口接收稳定的类别和状态，业务凭据、正文及后端异常文本不进入调用视图。

授予 `error.code.select` 后，入口可以返回 `{ error_code = "LOGIN_REQUIRED" }`。错误码必须在签名清单的 `reason_codes` 中声明。网关以 JSON 交付所选错误码，保留本次错误状态、`WWW-Authenticate` 和 `Retry-After` 等响应头。已启用错误映射的路由会保护宿主拒绝，使静态错误页不能改写其状态。普通路由中的错误和终态入口可与固定错误页共存，前提是该路由没有请求或响应变更入口。上游主动返回的错误继续按路由原有响应策略处理。映射超时、失权或返回未声明的错误码时，交付原来的宿主错误。

### 观察 HTTP 请求终态

在路由上绑定 `complete` 可为普通 HTTP 请求接收一次隔离 Lua 通知。入口声明 `effects: [read_only]` 和 `terminal.read`，绑定使用 `failure_mode: open`。通过 `ctx.terminal.outcome` 可区分 `completed`、`body_error`、`cancelled` 和 `handoff`。已经形成最终响应时可读取 `ctx.terminal.status`。正文完成表示网关确认本次正文结束，交接表示后续连接由协议独立管理。

通知在正文结束或取消后安排，并复验原请求的观察授权。观察通道满载或失权时记录跳过，子进程异常记录在对应入口。通过授权的诊断模板可报告结果。终态回调不会改变已经形成的响应。

* `config_defaults`、安装配置和获准的绑定覆盖依次合成。对象按键合并，数组整体替换。绑定只能写入包与 Grant 都明确列出的 `overridable_paths`。入口只读到 `reads.config` 在 `config_read` 内的投影。
* `request_headers` 在生成上游发送副本前执行，`response_headers` 在业务重试完成后执行。可选的 `request_headers` 接受 `when: {eq: [request.path, /docs/index/]}` 或 `when: {segment_prefix: [request.path, /docs]}`。只限普通 HTTP 直连或固定服务和显式方法。前缀匹配自身或其子段，根 `/` 匹配全部绝对路径。匹配公开路由时已合并重复斜杠，保留大小写、合法编码与尾斜杠，忽略查询串。非根前缀末尾不能带斜杠。字面量每段仅支持 ASCII 字母、数字和 `-._~`，禁止点段和空段。路径选择不会给插件附加读取路径的权限。响应阶段接受 `response.status` 的 `eq`、`in`、闭区间 `range` 与 `all`、`any`、`not` 组合。不命中时不编码、不调用，后续入口仍可执行。
* 生产者在清单声明 `outputs: { selected: content/language@1 }`，消费者声明 `inputs: { locale: content/language@1 }`。两份清单的 `contracts` 必须登记相同的枚举。Grant 分别授予 `property.write` 和 `property.read` 并列出 `outputs: [selected]` 和 `inputs: [locale]`。消费者绑定通过 `inputs: { locale: { installation: languages, entry: choose, output: selected } }` 连接生产者。有多个候选时再指定 `binding`。
* 属性依赖与显式顺序共同决定就绪项，就绪项按 `order` 升序和绑定 ID 排列。缺少必需生产者、歧义、循环、逆向依赖、属性生产者可能跳过、重复绑定与可能同时命中的同名写入均会阻止发布。请求内输出只在本次请求中可用，不需要通过上游可见的 HTTP 头传递。
* `extensions.route_requirements` 可声明包含 `id`、`workspace`、`target: {proxy: public, route: guide}` 和 `required_bindings: [guide-label]` 的独立保护要求。必需绑定必须移除 `when`、设置 `failure_mode: closed` 并覆盖该路由全部显式方法。删除或停用必需绑定时，候选无法发布。

### 声明头部步骤的执行顺序

业务 `request_headers` 和 `response_headers` 绑定可以声明 `before` 或 `after`。例如在 `render-label` 上设置 `after: [prepare-label]`，或在 `prepare-label` 上设置 `before: [render-label]`，都要求 `prepare-label` 先成功完成。

目标必须在同一路由方案中显式启用，并与声明处于同一阶段。每个绑定最多声明 16 个前后关系。前置必须使用 `failure_mode: closed`，覆盖后继的所有方法以及匹配路径或最终响应状态。预检用 `binding_order_invalid` 表示无效声明，`binding_order_cycle` 表示循环。重载因循环被拒绝时，服务日志列出最短循环链。顺序沿用绑定各自的读写权限和条件，不能授权覆盖另一绑定写入的字段，也不能改变宿主必需保护的次序。管理面的执行链和静态解释显示排序与约束。分叉一个绑定时，管理面在本路由的新副本中同步重连相关顺序声明。

### 同一阶段使用多个写入者

每条路由最多显式引用 16 个绑定，关闭的引用也占一个位置。在普通 HTTP 代理的 `request_headers` 或 `response_headers` 阶段，多个绑定可以写同一普通头。预检按方法、阶段和规范化字段名检查所有配对。不同方法互不冲突。相同方法要求路径或最终状态集合两两不相交，不能以顺序值解决冲突。受保护字段、尾部和唯一裁决仍按原合同检查。

例如以下四个已获准的绑定分别在两个阶段共享普通头。这里只列每个绑定的条件。

| 阶段 | 绑定 | 写入字段 | `when` |
|---|---|---|---|
| 请求头 | export-mark | x-transfer-mode | `{segment_prefix: [request.path, /orders/export]}` |
| 请求头 | preview-mark | x-transfer-mode | `{eq: [request.path, /orders/preview]}` |
| 响应头 | class-ok | x-result-class | `{range: [response.status, 200, 299]}` |
| 响应头 | class-fail | x-result-class | `{range: [response.status, 500, 599]}` |

`/orders/exported` 不匹配上述两个请求条件。先返回 503 再重试得到 204 时，响应阶段只执行 `class-ok`。如果没有写入者，原字段按普通头规则处理。动作先暂存并复核写入权，每个字段在同一阶段最多写一次。阶段中途失败关闭时不交付已暂存的变更。解释和实际运行可分别检查授权、顺序、条件、写入范围及调用计数。

### 为一条路由复制绑定

在路由详情选择“为此路由复制绑定”，输入工作区内唯一的新 ID，按需勾选获准覆盖的参数。对应的草稿动作可以写成 `{"operation":"fork_binding","target":{"proxy":"public","route":"manual"},"binding_id":"pick","id":"pick-manual","config":{"fallback":"fr-FR"}}`。新定义继承原安装、授权、条件和依赖，仅目标引用在原位置换用新 ID，启用状态保持不变。原定义和其他路由保持原样。此动作需要插件和路由写权。显式指定旧生产者 ID 的消费者也会在本路由复制并重连，按安装与入口自动定位的输入会重新解析。独立的保护要求仍约束原有绑定，未满足要求时拒绝候选。

请求头绑定可在分叉时指定 `"when":{"segment_prefix":["request.path","/docs"]}`。响应头绑定可在分叉时指定 `"when":{"eq":["response.status",201]}`，或指定 `"clear_when":true` 让本路由的副本适用于全部响应。两者互斥。省略两者保留原条件。`configure_binding` 和 `fork_binding` 可携带 `"inherit":["/fallback"]` 清除已有覆盖，重新跟随安装参数。显式填写的值即使与当前默认值相等也会保留。数组整体处理，路径重叠、缺失或同一字段同时赋值和恢复继承时拒绝。

要让单条路由先用另一版本，在路由详情选择“此路由独立安装”，填写新安装 ID 和每个原授权对应的目标授权。下面的 `artifact` 应换为同一发布者和插件名下已登记的完整摘要。

```json
{
  "operation": "fork_installation",
  "target": {"proxy": "public", "route": "manual"},
  "installation": "languages",
  "id": "manual-languages",
  "artifact": "sha256:<目标包摘要>",
  "grants": {"language-default": "language-alias"}
}
```

新安装继承原安装参数。当前路由引用的该安装全部步骤以及依赖它们的消费者会得到独立绑定。预检返回新绑定 ID、受影响的路由和候选计划摘要。旧安装的其他使用者不变。远端版本重新指定 `service_ref`，原生版本重新指定 `native`。同摘要可拆分为独立安装，切换到较低版本还需插件回退权限。

### 发布并复制执行链模板

平台管理端可通过插件草稿的 `publish_template` 操作登记 `extensions.templates` 中的模板版本。发布一份声明不会安装包或启用入口。同一工作区用 `id` 和语义化 `version` 标识一份模板。在线候选须保留已登记的版本和原内容。新内容使用新版本。

模板按 `steps` 的键固定步骤身份。每个步骤在 `package` 中声明发布命名空间、包含精确版本的 `plugin` 和完整 `artifact` 摘要。入口使用已有的 `phase`、`entry`、`timeout_ms`、`failure_mode`、`order`、`methods` 和头部条件 `when`。输入通过 `inputs.<名称>.step` 和 `inputs.<名称>.output` 指向同模板的生产者。头部步骤也可使用 `before` 和 `after` 引用同模板步骤，展开后会解析成该路由的绑定标识。

使用 `optional: true` 允许安装者省略步骤。必选步骤的生产者和排序前置必须也是必选步骤。如果选中了有排序依赖的可选步骤，它的前置也必须被选中。可以声明必选步骤在一个可选后继之前执行，省略后继时必选步骤仍可独立运行。模板登记验证完整依赖图，复制、关联和升级再次检查实际选中的步骤、授权方法和路由条件。

`GET /api/plugins/templates` 需要插件和制品读取权，返回版本和步骤摘要。管理者以 `copy_template` 为每条实际路由选定安装、授权和参数。下例复制已发布模板中的一个必选步骤。

```json
{
  "operation": "copy_template",
  "template": "content-labels",
  "version": "1.0.0",
  "id": "guide-labels",
  "placements": [
    {
      "target": {"proxy": "public", "route": "guide"},
      "steps": {
        "show-language": {
          "installation": "labels",
          "grant": "labels-guide",
          "overrides": {"fallback": "fr-FR"}
        }
      }
    }
  ]
}
```

模板的 `config` 为绑定参数，`overridable_paths` 以完整 JSON Pointer 约束安装者可设置的字段。包和本地授权仍须允许实际写入，数组按整个字段传递。绑定 ID 取决于工作区、复制 ID、原目标及稳定步骤 ID。预检验证实际目标的所有权、安装、入口授权、参数、数据依赖和既有保护要求。候选经独立审批才会生效。复制结果是逐路由显式绑定，之后发布同系列模板不会改动已复制的路由。

### 升级已关联的执行链

用 `link_template` 代替 `copy_template` 可以保留原版本、具体路由、本地安装和授权映射以及显式参数覆盖。关联记录与展开的绑定同代发布。`GET /api/plugins/templates` 的 `links` 列出当前版本及原目标。业务执行直接使用已经编译的绑定。

`update_template_link` 选择同一模板的目标版本，并可通过 `edits` 指定原目标上的步骤选择。较低版本需要插件回退权限。变更同时通过插件预检与独立审批。预检者需要配置读取权，未解决的字段冲突返回 409，包含受影响目标、步骤、JSON Pointer 和可用的原值、本地值及候选值。

- 值跟随旧模板且没有本地覆盖时，采用新默认值。已有显式覆盖在目标版本仍允许时继续保留，包括与旧默认值相等的覆盖。
- 当本地和新版分别改动同一字段，或新版收回覆盖资格时，使用 `parameters.inherit` 恢复跟随，或用 `parameters.overrides` 填写目标合同允许的覆盖。数组以整个字段比较。没有处置的冲突会使整个草稿失效。
- 新的可选步骤由管理员明确给出 `installation` 和 `grant` 后才参加执行。删除旧步骤使用 `omit: true`。仍被其它绑定消费的输出必须先处理。入口、包锁或连线变动时，对具体步骤提交 `accept_contract_change: true` 供审批人复核。
- 原路由的匹配条件或去向变化、原绑定被分叉或被其它路由共享时，升级会拒绝。新建的同标签路由需要单独选择。未变的引用保留原启用状态。

### 查看实际执行顺序和参数来源

在管理台的“路由执行链”展开路由，选择“解释条件”。静态解释列出阶段、依赖来源、顺序值、方法、路径和状态条件。解释请求和合成样本可提供 `request_path`。缺少判定所需的路径或状态时，解释标明 `needs_request_path` 或 `needs_response_status`，试跑标明未覆盖。即使指定的状态不命中某个响应入口，发送前仍须复验其许可。检查 `send_blockers` 判断哪些头部绑定会阻断回源。点击“查看绑定定义”可定位到当前工作区的绑定。解释过程不会调用入口或增加调用计数。

显式拥有 `plugins/read`、`plugins/dry-run` 和 `plugin-simulations/read`，且管理审计已启用并开启 `fsync` 时，选择“查看参数来源”可展开每个 JSON Pointer。包默认值、安装配置、绑定覆盖和最终入口投影分别展示，后层显式写入相同值仍视为覆盖。只列出实际投影的字段，每个入口最多 256 项。敏感名称、连接地址、复杂数组和超出展示预算的值不回显。应始终使用专用的凭据引用，避免在普通插件参数中放入秘密。

调用 `POST /api/plugins/explain` 或工作区内对应的 `plugins/explain`，将路由返回的 `plan_digest` 填入 `plan_sha256`。计划变更后返回 409，需要重新读取。默认只提供字段路径和来源。传入 `include_parameters: true` 时，在返回值之前持久记录操作者、配置代、请求摘要和工作区范围。缺少权限时返回 403，审计不可用时不交付参数值。

### 在本机独立试跑

在“已安装”中选择实例引用的执行链，或从“路由执行链”展开目标路由，选择“打开隔离试跑”。可以运行整条链，也可选一个已启用入口。填写合成样本后，先用“解释选中计划”检查主路由的首条样本，再用“运行样本”启动。关闭面板只停止读取。需要停止后续派发时选择“取消试跑”。

查看投影值的授权同时适用于本人发起的试跑结果。启动和取消另需显式授予 `plugin-simulations/dry-run`。平台入口为 `/api/plugins/simulations`，项目入口为 `/api/workspaces/{workspace}/plugins/simulations`。请求只使用已获授权的工作区。用 `POST` 提交 JSON，设置唯一的 `Idempotency-Key`，并将路由详情的 `plan_digest` 填入 `plan_sha256`。各路由计划及静态变化合计须留在 192 KiB 的分页元数据上限内，超过时减少同时选中的路由。

```json
{
  "workspace": "platform",
  "proxy": "public",
  "route": "manual",
  "plan_sha256": "sha256:<路由计划摘要的十六进制部分>",
  "suite": {
    "revision": "synthetic-orders",
    "now_ms": 1700000000000,
    "samples": [
      {
        "id": "manual-retry",
        "method": "GET",
        "request_headers": {"x-ui-language": "fr-FR"},
        "upstream": [503, 200],
        "expect": {
          "status": 200,
          "response_headers": {"content-language": "fr-FR"}
        }
      }
    ]
  }
}
```

`suite.revision` 标识模拟依赖的修订，`now_ms` 固定样本时钟，任务和授权期限始终使用真实时钟。`upstream` 按次给出最多 8 个模拟状态，最后一个状态和 `response_headers` 作为最终上游响应。该序列不验证真实重试策略。仅使用合成内容和小写单值头，不要提供身份凭据或线上请求原文。单入口可在 `suite.binding` 指定已启用绑定，用每个样本的 `inputs` 提供其必需属性。预期可核对 `terminal`、`status`、`calls`、`request_headers`、`response_headers` 及以绑定名分组的 `outputs`。未提供必需应答或无法模拟的能力标记为 `uncovered`。

受理返回 202 和本机任务 `id`。用 `GET .../simulations/{id}?offset=0&limit=4` 查看进度，每页最多 8 条。`finished` 表示执行结束，各条样本另有 `passed`、`failed` 或 `uncovered` 结论。`POST .../simulations/{id}/cancel` 停止派发，尚待进程退出的任务显示 `cancelling`，无法确认回收时保留额度并报告 `cleanup_pending`，其余未派发样本显示 `not_run`。换代或撤权使旧任务失去访问资格。

每组最多 32 条样本、请求体 128 KiB、执行时间 30 秒，每个工作区同时执行 1 组，全机同时执行 4 组。每个 Lua 调用使用独立进程，按冻结制品、入口合同及其计算预算执行，不使用线上进程、上游服务或流量计数。每组保留至多 1 MiB 结果，单条至多 96 KiB，超过即停并显示 `result_limit`。自受理起保留 5 分钟，工作区最多保留 16 组，全机 32 组。满额返回 429，同键不同内容返回 409。进程重启不保留试跑结果。试跑记录不能证明部署成功或实际流量已命中。

### 受保护路由的模拟应答

试跑不会调用已安装的远程处理器、原生授权代码或生产计量服务。每条样本的 `fixtures` 按绑定名提供合成裁决。以下示例给出认证、授权、定价以及两次发送各自选择的模板。

```json
{
  "id": "catalog-retry",
  "method": "GET",
  "upstream": [503, 200],
  "fixtures": {
    "verify": {
      "outcome": "authenticated",
      "subject": "reader-a",
      "claims": {"/permissions": ["read"]}
    },
    "check": {"outcome": "allowed"},
    "price": {"outcome": "price", "policy": "catalog", "cost": 1},
    "seal": {"outcome": "sign", "templates": ["catalog-read", "catalog-read"]}
  },
  "expect": {"status": 200, "simulated_calls": 5, "calls": 0}
}
```

`subject` 仅为合成别名，`claims` 用策略读取的 JSON Pointer 作为键。可指定 `expires_at_ms` 模拟过期，或用 `invalid` 表示认证失败。授权和准入可用 `denied` 模拟拒绝。`price` 的成本与可选 `tighter_limit` 必须在现有授权范围内。每次尝试核对模板是否获准，缺少对应应答即标未覆盖，试跑不生成签名。`unavailable` 表示已模拟的服务不可用。

临时账本按策略和合成主体在本次任务内累计，两侧分别计量。时间由 `now_ms` 加每条样本的 `elapsed_ms` 得出，偏移量默认零，须单调不减且最多七天。对齐到模拟时钟的固定窗口只用于检查逻辑，不能证明线上窗口起点、远端一致性或真实处理器行为。`simulated_calls` 和实际独立进程执行的 `calls` 分开报告。

### 比较活动计划与草稿

先对结构化草稿执行完整预检，点击变更清单中的“对比草稿”选择路由。拥有试算权限时，`trial_plans` 列出发生变化的路由以及 `baseline` 和 `candidate` 两个计划摘要。在试跑请求顶层保留活动计划的 `plan_sha256`，同时传入 `candidate` 对象。

```json
{
  "plan_sha256": "sha256:<预检返回的候选摘要>",
  "intent": {
    "context_id": "<草稿上下文>",
    "workspace": "platform",
    "actions": [
      {
        "operation": "configure_binding",
        "binding_id": "pick-manual",
        "config": {"fallback": "fr-FR"}
      }
    ],
    "preview_digest": "<预检返回的完整差异摘要>"
  }
}
```

请求头 `If-Match` 使用草稿上下文的原始 ETag。系统重新静态构建候选并校验原始文档、差异摘要、作用域和精确计划。仅允许使用已存在的制品、授权和保护策略，草稿有效变化限于安装、绑定及路由引用。上下文过期后须重新预检。试跑不会创建审批项。

只解释草稿时，向 `POST /api/plugins/explain` 提供同一 `If-Match`，用候选摘要作为 `plan_sha256`，并将上例的 `intent` 放入解释请求的 `candidate` 字段。传入 `binding` 可查询某个已登记绑定的执行位置、关闭或未挂载原因，以及本工作区内最多 256 条引用。未登记的绑定返回 404。

整链试跑允许同一工作区和代理下最多 8 条路由。额外路由以路由名为键放在请求顶层 `other_routes`，例如 `{"guide":{"plan_sha256":"…","candidate_sha256":"…"}}`。每个样本用 `route` 选择路由，缺省使用主路由。仅跑活动版时省略 `candidate_sha256`。未变化的候选沿用基线摘要。没有引用的路由可用静态解释取得 `not_bound` 和零步骤计划摘要。

两边依次执行相同的合成样本。`configuration_changes` 给出静态变化，`comparison.first_difference` 定位首先不同的执行事件，`changed_fields` 列出已提交的字段差异。`summary.behavior_changed` 与 `summary.calls_changed` 分开计数。缺少应答或必要输出受限时报告不可比较。显式语言不受默认值变更影响时，可以看到参数已变化而该样本的实际行为保持一致。

## 资源、故障和观测

普通公开 HTTP 转发路由每条最多引用 16 个绑定。共享缓存只接受具有明确缓存决策的受限组合。执行范围排除内部改派、镜像、分层和专用协议终端。主配置须显式声明 `schema_version: 5`。具名业务模块如声明版本，必须与主入口一致。此合同拒绝 `script_plugins`、`wasm_plugins`、`external_plugins`、`ext_proc`、旧外部鉴权过滤器及旧 WebSocket 方向链。未具备所需执行器的节点拒绝安装。

Lua 入口使用独立工作进程，准备时检查脚本工厂，调用时重建隔离状态。每个 Grant 的 `max_in_flight` 为 1 到 16，多个绑定共用该许可。允许 1 到 5000 毫秒的 `timeout_ms`，绑定只能收紧。输入预算 64 到 131072 字节，输出预算 2 到 131072 字节。`max_memory_bytes` 默认 2 MiB，可选 256 KiB 到 16 MiB。`max_instructions` 默认 100000，可选 100 到 10000000。

阶段内先暂存变更，完整成功才提交。输入非法、撤权或必需入口失败返回 503。显式设置 `failure_mode: open` 的可选入口只在调用超时、并发额度耗尽或可识别的回调失败时丢弃该入口结果并继续。进程退出、通道异常、重建失败和重建冷却期间仍拒绝该操作。制品文件变动触发重新验签，不能替换已经冻结的内容。

### 定位单次请求

在开启统一插件目录的网关上，显式授予操作人 `plugins/read` 和 `plugin-traces/read`，并开启 `admin.audit.enabled` 和 `fsync`。轨迹只读。每次成功取数前都要持久登记操作者、查询摘要和权限范围。普通管理员角色、安装权限和复核权限都不自动授予查询权。

平台从 `GET /api/plugins/traces` 读取本机近期请求，项目成员使用 `GET /api/workspaces/{workspace}/plugins/traces`。项目查询只返回请求发生时和当前均归同一租户、环境、工作区管理的路由。浏览结果按开始时间从新到旧排列，每次最多 16 条。`more` 为真时用以下条件缩小范围。

| 查询参数 | 使用方式 |
|---|---|
| `request_id` | 使用网关生成的 16 位小写十六进制内部请求号。外部请求头不能指定这个编号 |
| `plan_sha256` | 复制计划摘要，可以保留 `sha256:` 前缀。可单独使用，也可与请求号组合 |
| `cluster_id`、`node_id`、`boot_id` | 从结果复制三项并同时指定 `request_id`。启动身份不同，即使请求号相同也不能代替原记录 |

`generation` 是查询时的配置代，每条记录还保留执行时的配置代。`steps` 列出计划中的入口，`disabled` 单列停用引用。`events` 依次记录绑定判定、额度结论、投递预留和逐次签名等事实。通过 `position` 从零开始关联步骤，通过 `attempt` 关联同一次投递。预留次数 `reservations` 和转发层报告的尝试次数 `attempts` 可能不同。没有转发证据时后者为空。`dispatched` 标记交给执行器或传输的边界，不能据此推断远端副作用已经完成。状态码和耗时截至响应头裁决结束。

`not_bound`、`disabled`、`condition_not_matched`、`rejected_before_chain`、`cancelled` 分别表示没有绑定、引用已停用、条件未命中、进入插件链前结束和取消。通过 `source` 和 `cache_hit` 区分缓存与转发。共享缓存仍仅适用于允许缓存的路由。轨迹不包含正文、请求头、路径参数、凭据或身份属性值。

单进程最多保留 512 条，从请求开始计时，超过 300 秒不能查询。进程重启、切出统一目录、容量覆盖或写入争用都可能使记录缺失。单条记录最多包含 64 个事件，`truncated` 表示事件不完整。缺失的证据只能判为未知，不能据此证明请求未执行或未发送。

### 换代、撤权与排空

普通停用或换版在配置发布时停止向旧代分配新请求。已进入计划的请求可继续完成响应阶段，最后一份请求租约释放后回收对应资源。空闲长连接不持有插件执行资格。同一工作区同一授权 ID 在新旧代共享在途计数，调低限额后等待占用自然降到限额以下。

配置内的 `extensions.revocations` 接受 `{workspace: platform, grant: allow-label}`。本机发布这份配置时取消所有仍在排空的相关调用，提交结果时再次检查授权。此操作无法收回已经送往上游的请求或已发出的响应。移除撤权声明也不会恢复已取消的旧租约。多节点部署需分别确认每台节点的生效状态。

如需限定执行许可的有效期或独立于配置立即停止某个工作区、发布域、制品、授权或服务，参见[授权到期、紧急撤权及跨节点确认](plugin-revocations.md)。紧急记录跨重启保留，审批期间水位变化需重新预检。

#### 受管速率限制

启用构建特性 `plugin-processor` 后，路由可显式选择第 54 项 `rate_limit`。随网关编译的 [naway.sentinel](../plugins/builtin/sentinel/src/lib.rs) 提供连续令牌桶，使用它无需安装包或启动远端进程。外部实现使用签名插件包和独立的 [RatePolicy 协议](../sdk/rust/naway-processor/proto/sentinel-rate-v1.proto)。两者都在 14 之后、15 之前按逻辑请求计量。未选择该插件的路由不进入这一阶段。

主配置示例中，`near` 是绑定名，`alpha-rate` 是策略 ID，`alpha-local` 是本机状态域。`required_rates` 让预检拒绝缺失该策略的计划。

```yaml
schema_version: 5
sentinel_rules_file: sentinel-rules.yml
extensions:
  rate_domains:
    - id: alpha-local
      workspace: platform
      scope: local
      max_active_keys: 1
      max_state_bytes: 64
      max_pending: 32
      max_receipts: 20000
      max_receipt_bytes: 5120000
      receipt_ttl_ms: 60000
      max_snapshot_age_ms: 100
      max_retry_ms: 60000
  bindings:
    - id: near
      workspace: platform
      builtin: { id: naway.sentinel, api: 1 }
      phase: rate_limit
      entry: rate
      failure_mode: closed
      timeout_ms: 20
  route_requirements:
    - id: alpha-guard
      workspace: platform
      target: { proxy: public, route: alpha }
      resource: { proxy: public, methods: [GET], path_prefix: /alpha }
      required_rates: [alpha-rate]
proxies:
  - id: public
    listen: 127.0.0.1:18080
    routes:
      - id: alpha
        uri: http://127.0.0.1:18081
        predicates: [Method=GET, PathExact=/alpha]
        plugins:
          rate_limit: [{ binding: near, enabled: true }]
```

对应的 `sentinel-rules.yml` 如下。原有流控和熔断规则仍按原有路径运行，迁移同一条保护时移除原规则，避免重复计量。

```yaml
schema_version: 2
flow:
  - id: alpha-rate
    proxy: public
    route: alpha
    provider: { kind: builtin, binding: near }
    key: route
    rate: 100r/s
    burst: 0
    behavior: reject
    state:
      domain: alpha-local
      scope: local
      max_active_keys: 1
      max_state_bytes: 64
      idle_ttl_ms: 60000
      max_conflict_retries: 2
```

* 当前支持明确方法和 `PathExact` 的普通 HTTP 路由，目标为固定 HTTP(S) 源站。本机账本按路由或已认证主体计量，PostgreSQL 共享账本按固定路由计量。早期数据和专用协议在速率计量前拒绝。通用模拟器拒绝执行含 54 的计划，避免消耗线上令牌。
* 内置桶容量为速率数值加 `burst`，按毫秒补充。状态至少 40 字节，空闲保留时间须覆盖从空桶到满桶的时间。例如 `1r/m` 加 `burst: 1` 需要至少 120000 毫秒。进程内热重载沿用原账本，修改内置参数时按新单位换算并裁剪剩余令牌。进程重启后本机状态重新开始。
* 每项策略独占一个域。多策略在各自规则上用 `after: [前序策略ID]` 声明唯一顺序。依赖缺失、成环或顺序不唯一均拒绝发布。遇到拒绝或故障立即停止，保留此前已提交的计量。允许和拒绝均占用回执，应按峰值请求数和保留时长配置，字节预算至少为槽数的 128 倍。
* 使用 `key: principal` 时，路由必须启用强制认证，并在 `required_rates` 锁定策略。远端算法还需在 Grant 的目标项中明确填写 `key: principal`。分桶只使用经网关验证的签发方、主体类别、受众和主体身份，并受工作区归属与路由隔离。规则的 `state.max_active_keys` 限制可同时活动的主体数，不能超过计量域的 `max_active_keys`。所有主体共用该域的在途及回执额度，回执保留时间不占活跃状态名额。候选缩小容量或变更主体合同前会核对现有状态。
* 外部实现把 `provider.kind` 换成 `plugin`，引用带 `installation` 和 `grant` 的绑定。算法参数由安装配置和获准的覆盖提供，移除规则中的 `rate`、`burst` 和 `behavior`。清单声明 `naway.sentinel.v1.RatePolicy`、`rate.mode: managed`、状态格式与上限。授权显式允许 `prepare.allow_describe`、`prepare.allow_rate_check` 及每组路由、方法、域、策略和模式。准备时各副本的描述和配置检查必须一致。计算服务只提出状态变更，由网关核对响应关联、期限、版本和容量后提交。
* 提案的 `valid_before_ms` 使用账本采样时钟，必须晚于 `now_ms`。若入账前版本已变化、提案有效期已过或采样超出 `max_snapshot_age_ms`，宿主先确认没有提交，再按 `max_conflict_retries` 用原操作重读并计算。每次投递使用新的调用号，持续使用原受理截止。请求失权、超时或重算次数耗尽时停止计量。
* 策略超限返回 429，错误映射收到 `rate_limited`。主体配额耗尽使用 `quota_exhausted`。计算、许可或账本故障返回 503，错误映射收到 `policy_unavailable`。速率拒绝与相关故障响应带 `Cache-Control: no-store`。有等待提示时，按最终交付时剩余时间向上取整写入 `Retry-After`，到期后省略。错误映射仅能替换获准的表示，不能开放回源或改变保护状态。发送前复查本次路由的许可，失权或退役的计划不能继续发出请求。Admin 的路由详情按执行顺序列出策略与绑定。

#### 扩展点顺序与本机支持范围

在插件中心的“路由执行链”展开“按依赖排序的插件链与本机支持范围”，或读取 `GET /api/plugins/capabilities` 的 `capabilities.stages`。编号由 [SDK 阶段表](../sdk/rust/naway-plugin/src/stages.rs) 固定。按生命周期和触发事件识别分支，同阶段先满足数据和显式排序依赖，再按 `order` 和绑定名排序。只有显式启用、通过预检且实际到达的步骤会运行。

* `compiled` 表示本机编译了相应模块，具体协议、制品、权限与路由组合仍需预检。`not_compiled` 表示本机缺少必要的构建特性。
* `included` 表示由其他阶段执行的动作。第 74 项由第 66 项派发。
* `planned` 表示仅登记执行位置的阶段。当前目录中的 75 项均有明确的宿主接入路径。
* 普通 HTTP 每次回源在 23 之后、24 之前同步移交。重试重入 21。连接、会话、每次依赖调用及后台事件按各自触发条件执行，不能按表循环调用。

<details>
<summary>展开 75 项插件链，按依赖和触发事件排列</summary>

| 编号 | 阶段 | 作用域 | 触发条件 | 节点支持 |
|---:|---|---|---|---|
| 01 | `discover` | 目录 | `catalog_refresh` | Lua |
| 02 | `validate_config` | 目录 | `candidate` | Lua |
| 03 | `prepare` | 路由 | `prepare` | Lua |
| 04 | `activate` | 路由 | `published` | Lua |
| 05 | `connection_open` | 监听器 | `connection` | Lua |
| 06 | `tls_client_hello` | 监听器 | `client_hello` | Lua |
| 07 | `tls_established` | 监听器 | `handshake` | Lua |
| 08 | `ingress` | 入口 | `ingress` | Lua |
| 09 | `before_route` | 入口 | `before_match` | Lua |
| 66 | `route_pre_auth` | 路由 | `matched_layer` | 内置早期路由准入 |
| 74 | `challenge_select` | 路由 | `matched_layer` | 66 的动作 |
| 10 | `route_matched` | 路由 | `route` | Lua |
| 11 | `authenticate` | 路由 | `route` | 裁决处理器 |
| 12 | `select_route` | 路由 | `branch` | Lua |
| 13 | `authorize` | 路由 | `route` | 裁决处理器 |
| 14 | `admit` | 路由 | `route` | 裁决处理器 |
| 54 | `rate_limit` | 路由 | `logical_request` | `plugin-processor` 内置或受管 gRPC |
| 55 | `queue_schedule` | 路由 | `logical_request` | 内置匀速策略 |
| 15 | `request_headers` | 路由 | `request` | Lua 或头部处理器 |
| 36 | `ws_upgrade` | 路由 | `upgrade` | Lua |
| 32 | `grpc_start` | 路由 | `rpc` | Lua |
| 33 | `grpc_message_in` | 路由 | `request_message` | Lua |
| 16 | `request_body` | 路由 | `buffered_request` | Lua |
| 17 | `request_body_stream` | 路由 | `request_frame` | Lua |
| 18 | `request_trailers` | 路由 | `request_trailers` | Lua |
| 60 | `operation_claim` | 路由 | `request_frozen` | 内置持久防重 |
| 56 | `concurrency_acquire` | 路由 | `logical_request` | 内置并发策略 |
| 42 | `edge_subscribe` | 路由 | `subscribe` | Lua 与 Edge |
| 43 | `edge_publish` | 路由 | `publish` | Lua 与 Edge |
| 44 | `edge_push` | 路由 | `push` | Lua 与 Edge |
| 70 | `fanout_admit` | 宿主操作 | `audience_frozen` | 内置 Edge 本地扇出准入 |
| 19 | `cache_lookup` | 路由 | `cache_read` | Lua |
| 20 | `handle` | 路由 | `local_terminal` | Lua |
| 63 | `authorize_subrequest` | 宿主操作 | `subrequest` | 内置 BFF 子目标授权 |
| 75 | `cache_miss_admit` | 路由 | `origin_fill` | 内置公共缓存前台回填准入 |
| 57 | `circuit_acquire` | 路由 | `before_first_attempt` | 内置熔断许可 |
| 21 | `select_upstream` | 路由 | `attempt` | Lua 与裁决处理器 |
| 22 | `before_attempt` | 路由 | `attempt` | Lua 与裁决处理器 |
| 23 | `sign_attempt` | 路由 | `attempt` | 裁决处理器 |
| — | **宿主实际发送到选定的业务节点** | 每次尝试 | 传输就绪并复验通过 | 首发、重试分别计数 |
| 24 | `attempt_result` | 路由 | `attempt_end` | Lua 与裁决处理器 |
| 61 | `retry_decide` | 路由 | `retry_eligible` | Lua 与裁决处理器 |
| 58 | `circuit_record` | 路由 | `final_attempt_end` | 内置熔断结算 |
| 59 | `fallback_select` | 路由 | `open_or_failure` | 内置降级选择 |
| 25 | `cache_store` | 路由 | `cache_fill` | Lua |
| 30 | `on_error` | 路由 | `mappable_failure` | Lua |
| 26 | `response_headers` | 路由 | `final_response` | Lua 或头部处理器 |
| 27 | `response_body` | 路由 | `buffered_response` | Lua |
| 62 | `seal_response` | 路由 | `representation_frozen` | 内置响应签封 |
| 28 | `response_body_stream` | 路由 | `response_frame` | Lua |
| 34 | `grpc_message_out` | 路由 | `response_message` | Lua |
| 40 | `sse_event` | 路由 | `event` | Lua |
| 29 | `response_trailers` | 路由 | `response_trailers` | Lua |
| 35 | `grpc_end` | 路由 | `rpc_end` | Lua |
| 41 | `stream_end` | 路由 | `event_stream_end` | Lua |
| 64 | `usage_settle` | 宿主操作 | `reservation_end` | 内置本地用量结算 |
| 31 | `complete` | 路由 | `request_end` | Lua |
| 37 | `ws_message_in` | 路由 | `ws_in` | Lua |
| 38 | `ws_message_out` | 路由 | `ws_out` | Lua |
| 39 | `ws_close` | 路由 | `ws_end` | Lua |
| 45 | `stream_preread` | 监听器 | `tcp_preread` | Lua |
| 46 | `stream_route` | 监听器 | `tcp_route` | Lua |
| 47 | `stream_close` | 监听器 | `tcp_end` | Lua |
| 48 | `udp_session_open` | 监听器 | `udp_open` | Lua |
| 49 | `udp_datagram` | 监听器 | `datagram` | Lua |
| 50 | `udp_session_close` | 监听器 | `udp_end` | Lua |
| 67 | `dependency_admit` | 宿主操作 | `before_client_acquire` | 内置外部 OPA 依赖准入 |
| 68 | `body_work_admit` | 宿主操作 | `before_body_work` | 内置请求解码准入 |
| 69 | `tunnel_stream_admit` | 会话 | `before_tunnel` | 内置 WebTransport 会话及子流准入 |
| 72 | `protocol_operation_admit` | 会话 | `operation_decoded` | 内置 MQTT 订阅批次准入 |
| 65 | `session_revalidate` | 会话 | `renewal` | 内置 WebSocket 会话复验 |
| 71 | `delivery_grant` | 会话 | `before_delivery` | 内置普通 HTTP 响应交付窗口 |
| 73 | `pressure_policy` | 后台 | `window_closed` | 内置本机路由压力窗口 |
| 51 | `connection_close` | 监听器 | `connection_end` | Lua |
| 52 | `drain` | 路由 | `retired` | Lua |
| 53 | `dispose` | 路由 | `last_lease_released` | Lua |

认证内部的[单节点 Redis 预读](processor.md#11-的单节点-redis-固定预读)属于 11。它和后续 21 选择的业务服务独立，重试业务请求不重做预读。表中 67、68 在每次取得依赖客户端或开始正文工作前触发，69、72、65、71 分别随建流、操作、续权和交付触发，73 属于后台窗口。它们不在 UDP 会话结束时集中调用。

</details>

#### PostgreSQL 共享速率账本

启用 `rate-ledger-pgsql` 后，指向同一获准 PostgreSQL 主库的网关实例共用一份路由桶和裁决回执。内置 Sentinel 与外部 `RatePolicy` 均可使用该账本。外部实现仍只负责算法计算，由网关登记操作、写入状态和确认裁决。普通 HTTP 固定直连路由可绑定一个共享计量策略，必须在 `required_rates` 中锁定它。规则使用 `key: route`、`state.scope: cluster` 和 `state.max_active_keys: 1`。域也设置 `scope: cluster`、`max_active_keys: 1`。绑定的 `timeout_ms` 上限是 5000 毫秒，这段时间同时覆盖计算、账本交互和允许后发送前的复验。

在该域中添加以下配置。所有共用同一桶的网关使用相同工作区、路由、策略、算法合同、批准引用和代号。各节点从 `database_env` 读取连接串。引用须以 `NAWAY_RATE_POSTGRES_` 开头并使用大写字母、数字和下划线。到回环地址或 Unix 套接字以外的数据库连接须使用 `sslmode=verify-full`。

```yaml
postgres:
  authority: sentinel-primary
  database_env: NAWAY_RATE_POSTGRES_PRIMARY
  grant: public-alpha-write
  writer_epoch: 1
  grant_epoch: 1
```

1. 数据库管理员在目标数据库应用[共享账本初始化 SQL](../src/extensions/platform/processor/rate/cluster_authority.sql)。使用独立登录角色提供网关连接。示例中的 `naway_rate_writer` 是部署方预先创建的登录角色。

   ```sql
   GRANT USAGE ON SCHEMA public TO naway_rate_writer;
   GRANT SELECT ON public.naway_rate_authority_domain,
                   public.naway_rate_authority_operation TO naway_rate_writer;
   GRANT UPDATE (state_version, state_sample_ms, state_expires_ms, state_bytes, committed_clock_ms)
       ON public.naway_rate_authority_domain TO naway_rate_writer;
   GRANT INSERT, DELETE ON public.naway_rate_authority_operation TO naway_rate_writer;
   GRANT UPDATE (status, state_version, retry_at_ms)
       ON public.naway_rate_authority_operation TO naway_rate_writer;
   ```

2. 通过 `POST /api/config/dry-run` 查看 `rate_postgres_approvals`。将其中的 `authority` 写为域表的 `authority_id`，按原值登记 `domain_key`、`state_contract`、`grant_ref`、`writer_epoch` 和 `grant_epoch`。将 `primary_started_at` 设为目标主库的 `pg_postmaster_start_time()`，设定有限的 `grant_until` 并启用 `enabled`。首次创建域时使用默认状态字段。候选实际准备时核验这条批准，静态预检只返回所需坐标。
3. 跨节点共用 `max_pending` 和 `max_receipts`。网关在计算前登记原操作，提交时把桶状态和允许或拒绝回执置于同一个同步事务。提交结果未知且申请仍有效时，只查询该操作的原回执。限流返回 429，账本故障、撤权或无法确认回执时返回 503。网关在业务传输同步入队前再次核验允许回执和写权。回源失败或后续环节拒绝时，已提交的计量继续保留。
4. 全局撤权由管理员更新域的 `enabled` 或缩短 `grant_until`。续期或重新启用须提高 `grant_epoch`，并重新发布对应网关配置。数据库重启或主库变化后，先核实原余额、回执、时钟和旧写者隔离，再登记新的主库启动时间、提高 `writer_epoch` 并发布对应配置。主库身份或代号过期时请求关闭；共享路由的热更也要求承接同一权威。余额迁移和自动主库接续需要独立安排。

核对运行配置时，可在 Admin 的路由详情查看策略的 `postgres` 批准坐标。数据库域表的 `state_version` 和日志中的发布结果可用于核对续权前后的状态连续性。主体分桶继续使用本机域。

#### 受管匀速排队

`queue_schedule` 在独立速率计量之后、请求头插件之前执行。当前支持同一 `plugin-processor` 构建中的内置 Sentinel、单节点、明确方法和精确路径的普通 HTTP 固定直连。每条路由最多选择一份匀速策略。它可以和独立 `rate_limit` 组合，已经提交的速率用量在后续排队拒绝时保留。

使用 `builtin: {id: naway.sentinel, api: 1}`、`phase: queue_schedule`、`entry: queue` 和 `failure_mode: closed` 定义绑定，并在路由 `plugins.queue_schedule` 中显式引用。独立规则文件保持 `schema_version: 2`，沿用同级 `flow` 中的路由、状态域和 `provider: {kind: builtin, binding: queue}`。例如规则填写 `rate: 4r/s`、`behavior: queue`、`max_queue: 4`、`max_wait_ms: 1500`。该域的 `max_pending` 至少为 4。部署方可在路由保护要求的 `required_queues` 中锁定策略 ID。已有 `required_rates` 单独约束速率策略。

算法给出微秒级最小间隔，宿主按队首顺序管理预约及领取。实际领取同时受最小间隔、配置等待上限、绑定期限和请求最早截止约束。等待需要已知的正文上界与可用保留预算。饱和、截止或无法保留时返回 429，错误分类为 `queue_limited`。失权或调度状态异常返回 503。两种拒绝都阻止回源并设置 `Cache-Control: no-store`。

取消会释放原预约与内存份额。同一兼容规则热更保留最后实际放行时刻，旧计划不能继续领取。仍持有预约或未结束放行间隔时，变更调度合同的候选不得接管。重新连接不会恢复此前已经排队的请求。外部执行器、集群队列及专用协议使用各自的能力检查。

#### 受管并发许可

`concurrency_acquire` 在请求侧检查通过后、尝试缓存或回源之前，由宿主取得本机并发占位。使用 `builtin: {id: naway.sentinel, api: 1}`、`phase: concurrency_acquire`、`entry: concurrency` 和 `failure_mode: closed` 定义绑定，并在路由 `plugins.concurrency_acquire` 中显式引用。独立规则选择该绑定，并以 `limit` 声明正的并发上限。规则的 `rate`、`behavior` 及排队参数不得同时出现。域的 `max_pending` 至少等于该上限。可用 `required_concurrency` 在独立保护要求中锁定策略 ID。

当前范围为普通 HTTP 精确路由、固定回源和单进程账本。每条策略有独立的稳定身份。多条并发策略按 `after` 确定顺序，任一拒绝会立即归还尚未移交的前序许可。等待中的请求持有排队资源，完成请求侧检查后才申请并发。宿主只把实际取得的许可交给对应响应实体，保留到正文结束或请求退出。热重载沿用同一计数，调低上限后等现有占用自然收回。资源耗尽返回 429，错误分类为 `concurrency_limited`。无权取得许可或状态不可用时返回 503。拒绝响应不可缓存。

#### 受管熔断

在 Sentinel 规则文件的 `degrade` 中声明 `id`、`proxy`、`route`、`state` 及同一策略的 `providers.acquire` 和 `providers.record`。两方均使用 `{kind: builtin, binding: <绑定 ID>}`。主配置以 `builtin: {id: naway.sentinel, api: 1}` 注册两个绑定，分别使用同名的 `phase` 与 `entry`，选择 `circuit_acquire` 和 `circuit_record`，并在路由的 `plugins` 中同时启用。可在独立保护要求的 `required_circuits` 中锁定规则 ID。每条受管规则使用独有的本机域，`state.max_active_keys` 取 1，`state.max_conflict_retries` 取 0。

`strategy` 支持 `error_count`、`error_ratio` 与 `slow_ratio`。公共参数为 `window_ms`、`min_requests` 和 `break_ms`。计数策略使用 `failure_threshold`，比例策略使用 `ratio_bps`，慢请求比例另外需要 `slow_ms`。域和规则所批准的内存必须容纳统计窗口与待结算许可。宿主从规则的 `max_state_bytes` 扣除 256 字节后按每项 64 字节换算窗口与许可的合计上限。来量超出可保留窗口或结算权限失效时停止回源并返回 503。

普通 HTTP 固定回源在确定需要发出请求时取得许可，兼容关闭后台刷新的本机公共缓存。路由须声明适用的缓存入口，缓存命中时跳过熔断两方。冷却后仅允许一个实际探测。原始上游响应头在任何响应改写之前结算，客户端或网关提前终止且未提交发送时仅归还许可。已提交而结果未知、或者结算许可失效时保留证据并封闭本机规则。`GET /api/plugins` 的路由 `circuit` 字段显示保护状态、在途数和未决证据。兼容热更承接当前保护态，仍有状态时禁止变更合同。开路返回不可缓存的 503，并标记 `circuit_open`。未决证据依赖本机进程保留，操作人员应先核对上游结果，再决定是否恢复该策略。

#### 受管降级表示

在已配对的熔断规则中增加 `providers.fallback: {kind: builtin, binding: origin-fallback}`，在主配置中用 `naway.sentinel` 的 `api: 1`、`phase: fallback_select`、`entry: fallback` 和 `failure_mode: closed` 声明该绑定，再在路由的 `plugins.fallback_select` 启用。以规则的 `fallback.templates` 声明审批过的响应名、5xx 状态和最长 4096 字节的纯文本正文。用 `fallback.open` 指定明确开路时的响应，用 `fallback.failures` 将可验证的最终上游 5xx 状态映射到响应名。可单独选择任一触发条件。最终上游失败的替换只用于 GET 和 HEAD，明确开路时仍可为获准写请求交付本机错误表示。

```yaml
fallback:
  open: unavailable
  failures:
    "503": unavailable
  templates:
    unavailable:
      status: 503
      body: "Service temporarily unavailable"
```

模板使用 `Cache-Control: no-store`，跳过缓存与静态错误页。认证、授权、限流、失权、未知交付状态和本地错误保留原有结果。降级选择权限失效时使用原响应或原开路状态。降级表示不改变此前的上游样本、计量和业务写入事实。

#### 受管写入防重

在节点配置目录中预先配置权限为 `0700` 的 `naway-operation-claims`，并在其中的 `authority` 普通文件写入部署方指定的固定身份。每条 `extensions.operation_domains` 声明 `id`、`workspace`、`proxy`、`route`、`binding`、`authority`、`max_body_bytes`、`max_in_flight` 和 `max_records`。同一节点各域使用同一权威身份，记录按工作区及路由归属隔离。目录缺失、身份不一致或容量耗尽时暂停新的写入受理。

绑定使用 `builtin: {id: naway.operation, api: 1}`、`phase: operation_claim`、`entry: claim` 和 `failure_mode: closed`，并在路由 `plugins.operation_claim` 中启用。在独立路由保护要求中用 `operation_claim` 锁定域 ID，同时要求经过认证和授权的主体。首批支持固定 HTTP(S) 回源、显式 POST、PUT、PATCH 或 DELETE 与精确路径，要求固定上游主体映射且不转发客户端 Bearer 凭据。支持有界完整实体，拒绝实体压缩和请求尾部。

认证、授权及请求检查通过后才读取单一的 `Idempotency-Key`。宿主冻结实际请求、写入请求指纹并同步本机记录后，传输层才可以移交一次。相同主体、方法、路由和键的已登记请求返回 409，同一键的表示冲突返回 422。只在能核实从未移交时释放该记录。已移交的操作保留可核对的本机记录，收到 HTTP 状态不会自动判定业务已完成。记录跨重启保留，无论原客户是否收到响应。执行方使用业务权威独立核对上游结果。后端不明确或者本机账本无法读取时返回 503，响应禁止缓存。

#### 交付响应签封

在节点配置目录的私有 `naway-response-seal-keys` 子目录中保存 32 字节 Ed25519 种子文件 `<key_id>.key`。在 `extensions.response_seals` 中声明模板的 `id`、`workspace`、`proxy`、`route`、`binding`、`key_id`、`public_key`、`audience`、`max_body_bytes`、`max_in_flight` 和 `valid_for_ms`。`public_key` 是标准 Base64 编码的 Ed25519 验签公钥，节点加载时将它与种子导出的公钥核对。应用通过独立可信渠道取得验签公钥。

绑定使用 `builtin: {id: naway.response, api: 1}`、`phase: seal_response`、`entry: seal` 和 `failure_mode: closed`，并在路由 `plugins.seal_response` 启用。独立路由保护要求的 `response_seal` 锁定模板 ID。普通固定回源支持显式 GET 或 POST，以及精确路径上的完整未编码表示。部分响应、流式实体、尾部和无法确定大小的实体禁止签封。范围请求在回源前拒绝。

网关完成响应字段修改、正文变换与脱敏后，以最终实际交付的字节生成 `x-naway-response-digest` 和 `x-naway-response-seal`。成功响应在签发失败时返回不可缓存的 503。签封失败无需再次回源。已失败的业务响应保留状态和正文，清除来源提供的签封字段。

摘要为 `sha256:<小写十六进制>`。签封字段为 `Naway-Ed25519 <模板>:<密钥>:<签发毫秒>:<有效期毫秒>:<未填充 Base64URL 签名>`。签名原文是 UTF-8 编码的无空格 JSON 数组，成员顺序为协议标识 `naway.http.response-seal/v1`、模板、密钥、受众、由工作区、代理和路由组成的作用域数组、请求方法、路径和原样查询、最终状态、`Content-Type`、`Content-Language`、摘要、签发时间与有效期。没有声明的表示字段序列化为 `null`。接收方根据当前请求及收到的实体重算原文，在声明受众和允许时间范围内用批准公钥验签。HTTP 传输帧不会进入摘要。

#### BFF 子请求授权

在精确匹配 GET 的固定 `bff_aggregation` 路由上，使用 `builtin: {id: naway.subrequest, api: 1}`、`phase: authorize_subrequest`、`entry: authorize` 和 `failure_mode: closed`。通过路由 `plugins.authorize_subrequest` 挂载绑定，并在 `extensions.route_requirements` 用 `subrequest_policy` 和精确 GET 资源保留独立保护。策略位于 `extensions.subrequest_policies`。每条包含 `id`、`workspace`、`proxy`、`route`、`binding`，以及按受众分别批准的 `targets`。每个获批目标包含固定 `id`、`uri` 和 `path`，可选的 `headers` 必须是该 BFF 目标现有 `forward_headers` 的子集。未声明 `headers` 时不转发业务字段。

目标使用不含路径前缀或查询的 HTTP(S) 直连地址。网关在发起任何分支前核对全部目标，固定子请求的路径和字段投影。任一必需目标没有许可时返回 403，所有分支均不派发。可选目标没有许可时，对应键为 `null`，`_errors` 记录 `denied`。子请求不继承父请求的凭据、转发地址链、客户端证书结果或链路关联头。实际传输就绪时复验同一代权限，只允许向批准地址移交一次。镜像、动态服务选址、请求头改写和协议升级属于独立的出口能力。

#### 本地响应字节用量结算

在固定 HTTP(S) 直连、精确匹配 GET 的路由上配置 `traffic_limit`，使用 `backend: local`、`scope: route`、`fail_mode: fail_closed` 和 `quota.cost_source: response_bytes`。额度窗按 `quota.windows` 声明，超额动作设为 `reject`。绑定使用 `builtin: {id: naway.usage, api: 1}`、`phase: usage_settle`、`entry: settle` 和 `failure_mode: closed`。通过 `plugins.usage_settle` 挂载，并在 `extensions.route_requirements` 用 `usage_settlement` 及精确 GET 资源保留独立要求。对应的 `extensions.usage_settlements` 条目包含 `id`、`workspace`、`proxy`、`route`、`binding` 和 `surcharge_units`。

网关在回源前预留 `quota.reserve` 个单位。固定成本必须小于预留，每 `quota.bytes_per_unit` 个最终实体字节向上取整为一个单位。固定成本和实际移交字节组成终态用量。已知实体超出预留覆盖时，在交付上游响应头前返回 502。未知长度按实际数据帧受限，越界帧在交付前阻断。提前取消只计已移交的帧。原授权无法复核或结算提议无效时保留全部预留，结算步骤记为失败，并在启用 `traffic_limit.events` 时登记未知终态。账本和退款由同一个预留凭据持有，生命周期结束时最多结算一次。

#### WebSocket 会话复验

在已有 `ws_upgrade` 子协议保护和 `ws_frame` 预算的固定 HTTP(S) 直连 WebSocket 路由上，绑定 `builtin: {id: naway.session, api: 1}`、`phase: session_revalidate`、`entry: revalidate` 和 `failure_mode: closed`。需要 `plugin-processor` 与 `lua-scripts`。在路由 `plugins.session_revalidate` 启用，并以 `extensions.route_requirements.session_policy` 保留独立保护。策略位于 `extensions.session_policies`，需声明 `id`、`workspace`、`proxy`、`route`、`binding`、`interval_ms` 和 `max_age_ms`。接入资源是精确匹配 GET 的一个入口路径。

两端都升级后才开始计时。网关按单调时间定时检查原会话授权，空闲连接也参加复验。消息开始处理及插件返回后均检查寿命和许可。活动计划更新、权限撤回或绝对寿命耗尽会中止业务传输，并在协议边界允许时发送 WebSocket 1008。定时复验不可扩大授权或延长绝对寿命。权限来源是网关已确认的原子协议及消息授权。

#### 认证前的路由准入与边缘挑战

普通固定 HTTP(S) 路由可在入口 ACL 和方法校验之后、认证和正文读取之前执行 `route_pre_auth`。使用 `builtin: {id: naway.ingress, api: 1}`、`entry: pre_auth` 和 `failure_mode: closed`，由路由 `plugins.route_pre_auth` 启用。 `extensions.route_requirements.pre_auth_policy` 与精确路径和方法共同保留独立保护。`extensions.pre_auth_policies` 中声明 `id`、`workspace`、`proxy`、`route`、`binding`、`methods`，以及可选的 `deny`、`max_body_bytes` 或 `challenge_realm`。路由明确允许 GET 或 POST。设置字节上限后，以协议提供的原始实体长度作准，长度未知或超限返回 413。固定拒绝返回 403，必要权限无法核对时返回 503。

`challenge_select` 是 `route_pre_auth` 的一个动作。仅精确 GET 可设置 `challenge_realm`。代理使用禁用明文端口和 HTTP/3 的专用 TLS listener，且在 `tls.client_auth` 为该入口声明 `mode: optional` 和信任的边缘 CA。已由传输层确认边缘证书的请求继续通过同样的应用认证；缺少证明时返回 401、固定 `WWW-Authenticate: NawayEdge realm="<名称>"` 和 `Cache-Control: no-store`。客户端声明的证书结果或代理头不构成证明。挑战直接交给客户端，无需读取实体或调用认证服务。

#### 外部 OPA 依赖准入

为固定 GET 路由上的外部 `opa_authorization` 使用 `builtin: {id: naway.dependency, api: 1}`、`phase: dependency_admit`、`entry: admit` 和 `failure_mode: closed`。通过 `plugins.dependency_admit` 启用，并以 `extensions.route_requirements.dependency_policy` 与精确 GET 资源声明保留独立保护。`extensions.dependency_policies` 中指定 `id`、`workspace`、`proxy`、`route`、`binding`、固定的 `uri` 和 `path` 及 `timeout_ms`。可用 `deny: true` 关闭真实外呼。

本地决策缓存命中时无需取得依赖许可。实际外呼在选定用途与受众后核对许可，期限采用 OPA 原限制与依赖配置的较小值，共同限制连接、响应头和正文。传输就绪后复验同代授权，受影响的拒绝返回 503。只有同一有效许可的完整决定可进入业务授权或缓存。受管路由使用固定 HTTP(S) 直连的外部 OPA、关闭 `fail_open`、共享决策缓存和请求正文投影。

#### Redis 认证查询准入

使用[受管 Redis 认证查询](processor.md#11-的单节点-redis-固定预读)的受保护 GET 路由也可启用 `dependency_admit`。该路由的依赖策略声明 `redis_lookup: {alias: login, resource: sessions, revision: primary}`，以认证 Grant 中的真实值填写这三项。每份许可选择一个依赖目标。

固定预读在凭据格式校验后申请许可。按需模式在处理器请求该查询、宿主确认关联信息后申请许可。超时取认证剩余预算、查询上限和独立准入上限的交集。拒绝在取得 Redis 查询容量前结束，等待时撤权会取消查询，失效结果不能作为身份或业务请求的发送依据。

#### HTTP 认证查询准入

受管 HTTPS 账户查询使用同一阶段和路由保护声明。独立策略设置
`http_lookup: {alias: login, resource: accounts, revision: primary}`。别名、资源、修订和传输合同必须与
认证 Grant 及部署记录一致。许可在提交真实 HTTPS 请求前核对，连接及响应使用认证、授权和准入共同允许的最短期限。
使用按需模式时，处理器可以在首轮直接拒绝；只有正确关联的读取请求才进入准入。
[账户服务合同与配置](processor.md#11-的受管-https-账户查询)

#### 请求正文解码准入

在精确匹配 POST 的固定 HTTP(S) 路由上配置 `request_decompression`，通过 `plugins.body_work_admit` 启用 `builtin: {id: naway.body, api: 1}`、`entry: admit` 和 `failure_mode: closed`。使用 `extensions.route_requirements.body_work_policy` 和精确 POST 资源保留独立保护。对应的 `extensions.body_work_policies` 条目声明 `id`、`workspace`、`proxy`、`route`、`binding`、`max_encoded_bytes`、`max_decoded_bytes` 和 `timeout_ms`。 `deny: true` 关闭受管解码工作。

识别受支持的单层编码后，在申请解码容量和读取正文之前执行一次准入。解码器使用原路线的上限和独立批准中更小的字节及时间预算。已知过大实体在读取前返回 413，未知长度以及展开后字节按累计量约束。失权停止后续解码。没有内容编码的请求无需单独申请解码许可。

#### WebTransport 隧道与应用子流准入

在精确匹配 CONNECT 的 WebTransport 路由上启用 `plugins.tunnel_stream_admit`。绑定使用 `builtin: {id: naway.tunnel, api: 1}`、`entry: admit` 和 `failure_mode: closed`，需要 `plugin-processor` 和 `http3`。使用 `extensions.route_requirements.tunnel_policy` 保留独立的精确 CONNECT 资源保护。 `extensions.tunnel_policies` 声明 `id`、`workspace`、`proxy`、`route`、`binding`，以及与 `webtransport.upstream` 一致的 `upstream` 和 `max_lifetime_ms`。通过 `allow_session`、`allow_uni` 和 `allow_upstream` 分别批准会话、单向应用流和上游主动创建的应用流。

入口身份和 Origin 核验通过后，网关必须先取得会话许可才能拨号。现有协议与并发门通过后，每个新应用子流在创建对端任务前取得独立许可。拒绝时释放本次容量并复位该子流。已建立的其它子流仍按自己的许可运行。会话寿命使用原传输与独立策略中更短的非零值。DATAGRAM 按现有会话与字节预算治理。

#### Edge 本地扇出准入

在只启用本地投递、精确匹配一个 unary Publish 或 Push 的 gRPC Edge 路由上启用 `plugins.fanout_admit`。保留对应的 `edge_publish` 或 `edge_push` 授权绑定。扇出入口用 `builtin: {id: naway.fanout, api: 1}`、`entry: admit` 和 `failure_mode: closed`，需要 `plugin-processor`、`grpc-edge` 和 `lua-scripts`。在 `extensions.route_requirements.fanout_policy` 保留独立的精确 POST 资源保护。 `extensions.fanout_policies` 声明 `id`、`workspace`、`proxy`、`route`、`binding`、`max_members`、`max_payload_bytes` 和 `max_delivery_bytes`。

网关先核对发布方和组或用户作用域，再有界枚举本地队列。扇出准入分别核对受众数量、唯一帧大小、总交付字节。完整帧包含 gRPC 长度前缀。整批超限返回 `RESOURCE_EXHAUSTED`，入队数为零。入队时连续复验原发布许可与扇出许可。中途失权后清点已入队的份数并停止其余投递，已经入队的份数保留在原回执中。

#### 分段响应交付

普通 HTTP 固定 GET 通过 `plugins.delivery_grant` 启用响应分段授权。绑定使用 `builtin: {id: naway.delivery, api: 1}`、`entry: grant` 和 `failure_mode: closed`，需要 `plugin-processor`。 `extensions.route_requirements.delivery_policy` 指向独立批准的精确 GET 资源。 `extensions.delivery_policies` 以 `id`、`workspace`、`proxy`、`route`、`binding` 关联入口，并设置 `max_total_bytes`、`window_bytes` 和 `window_timeout_ms`。

宿主对最终成功表示逐段计量，累计长于上限的已知长度返回 502。交付窗口限制单次移交的字节数和等待期限。已经发出响应头时，耗尽预算、等待到期或权限失效会终止原响应流。特殊协议、接管处理和由其它实体所有者变换的入口拒绝装配。

#### MQTT 订阅操作准入

在启用 `mqtt-governance` 的固定直连 TCP 监听器上，使用 `plugins.protocol_operation_admit` 启用订阅批次限制。绑定使用 `builtin: {id: naway.protocol, api: 1}`、`entry: admit` 和 `failure_mode: closed`，并启用网关构建特性 `plugin-processor`。 `extensions.protocol_operation_policies` 通过 `id`、`workspace`、`listener`、`binding` 固定操作归属。 `max_filters` 指定每个完整 SUBSCRIBE 允许的过滤器数，上限同时受监听器的 MQTT 订阅预算限制。

MQTT 3.1.1 和 5.0 的订阅解析、ACL、报文标识符及在途预算先于本操作。超过追加限制的批次会终止连接，本次订阅零转发。会话内待确认的同一报文重传只复验原许可。实际写入和 broker 确认前再次校验会话权限。透传 TCP 和其它协议保持各自的治理路径。

#### 路由压力窗口

对普通固定 HTTP GET 入口，可通过 `plugins.pressure_policy` 选择本机后台压力策略。绑定使用 `builtin: {id: naway.pressure, api: 1}`、`entry: evaluate` 和 `failure_mode: closed`，需要 `plugin-processor`。使用 `extensions.route_requirements.pressure_policy` 声明独立的精确 GET 资源。 `extensions.pressure_policies` 声明 `id`、`workspace`、`proxy`、`route`、`binding`，以及采样的 `window_ms` 和请求数 `threshold`。

请求通过入口 ACL 和方法检查后计入该路由的当前窗口。窗口封存后，后台按聚合请求数评估。超过阈值时只在下一窗口内对该路由的新请求返回 503，且禁止缓存。请求线程读取当前有效的建议，同时保留宿主的准入规则。调度迟到、权限到期、紧急撤权或代际退役时结束相应建议。计数和建议只作用于该节点的指定工作区与路由。

#### 公共缓存回填准入

普通路由以精确路径使用本机 `proxy_cache` 时，可以启用 `plugins.cache_miss_admit`。绑定使用 `builtin: {id: naway.cache, api: 1}`、`entry: admit_miss` 和 `failure_mode: closed`，需要 `plugin-processor`。 `extensions.route_requirements.cache_miss_policy` 指向独立批准的资源。 `extensions.cache_miss_policies` 通过 `id`、`workspace`、`proxy`、`route` 和 `binding` 确定范围，并声明 `approved` 与最多 128 的 `max_in_flight`。默认只批准 GET。要覆盖 HEAD，在批准记录和资源范围中声明 `methods: [GET, HEAD]`，路由使用 `Method=GET,HEAD`。HEAD 命中可使用 GET 已发布的表示，HEAD 未命中须取得回源许可，只有 GET 能写入缓存表示。

前台请求在本机查找及同键有限等待结束后，只为确实需要回源的未命中申请一次批准和并发名额。新鲜命中及等待后命中直接使用已发布的表示。回填被拒绝时返回禁止缓存的 503，并释放同键等待者。获准后沿用普通回源保护，在实际发送及开放新表示前复验原代授权。原生缓存判定不适用的请求沿用普通回源保护。共享缓存无法绑定此入口。

`bypass: deny` 关闭缓存资格之外的回源。`bypass: revalidate` 允许符合公共缓存条件的请求基于自身的重新验证指令申请一次回源许可。获准请求不读取或覆盖已有缓存。包含授权头、Cookie、Range 或写入前置条件的请求无法使用该旁路。未声明 `bypass` 时沿用已有路由行为。

要使用本机陈旧窗口，在 `proxy_cache` 配置 `stale_ms`，并在批准记录中加入 `stale: { refresh_approved: true }`。`refresh_approved: false` 允许在有效陈旧窗口内交付已有表示，同时拒绝后台回源。前台命中不占回填名额。后台刷新以独立请求身份申请准入，与前台未命中共用 `max_in_flight`；同键只保留一个刷新领导者。后台只重放无查询参数的固定 GET 和公开的主机、媒体类型及语言字段。`vary` 只支持 `Accept` 和 `Accept-Language`。刷新最多运行 10 秒，路由配置了较短 `request_timeout_ms` 时沿用该期限。失权、超时或响应中断时丢弃刷新的内容。

#### 普通 HTTP 插件的逐次回源复验

在 HTTP/1 和 HTTP/2 普通代理上，启用 15 或 26 的请求每次发送都重新验证已经使用的许可和本方法仍可能命中的响应头许可。即使 26 仅处理 5xx，收到最终状态之前也不能排除它。撤权会取消尚未提交的连接等待。协议端就绪后，宿主在同一个同步读锁内复验并移交，等待响应时不占锁。首次回源前失权不发送，重试前失权不再发送，也不归为上游故障。已经移交的请求无法撤回。普通停用允许原请求以旧代排空。

`GET /api/plugins` 的 `draining` 列出仍持有旧资源的绑定。步骤的 `faults` 按本代观察到的原因计数，`executor` 展示共享许可占用与本地进程池的空闲通道、创建次数和剩余冷却时间。进程异常后短暂限制重建，避免连续故障耗尽节点资源。

在管理台的「代理配置 → 插件中心」查看本节点当前配置代、安装、引用、计划顺序以及调用、跳过、拒绝和故障计数。计数属于当前计划。主动诊断需在清单申请 `log.emit`，并在 Grant 的 `log_templates` 中批准模板 ID。`extensions.diagnostics.warn_on_err` 设定默认故障日志开关，安装和绑定可分别覆盖。日志受宿主输出范围和级别约束。

主动诊断使用 `naway::extensions::plugin`，自动故障记录使用 `naway::extensions::runtime`。宿主补充请求号、配置代、步骤、尝试号、工作区和绑定身份。主动诊断的级别和正文来自批准的模板，只有受限参数由插件填写。写 `ERROR` 不会拒绝请求。宿主确认的自动故障记录按步骤每秒至多一条，执行器失控等严重本地错误独立于自动警告开关。

展开路由执行链中的日志明细，可以核对当前输出属于监听实例、HTTP 模块还是进程全局。`diagnostics.levels` 取获准模板与实际输出级别的交集，`warn_on_err` 是继承后的开关，`diagnostics.warn_enabled` 还会考虑自动告警目标的实际过滤。Lua 的 `ctx.log.enabled(level)`、远端和原生诊断信封的 `enabled_templates` 都按请求所在快照取值。模板全部过滤时仍使用协商好的协议。切换日志范围无需修改插件授权。

每次调用至多接收 8 条主动诊断。在节点单调时钟划分的每秒窗口内，绑定、安装、工作区和节点分别最多通过 16、64、256 和 1024 条。相同绑定在多条路由和切换中的计划之间共用额度。并发争用或超额时只丢弃日志。监听私有输出和 HTTP 模块输出沿用业务快照，插件同时占用的文件队列额度最多为总容量的四分之一。写入前再次确认原授权，撤权或写入失败的记录不会改投其他目录。

`GET /api/plugins` 的计划步骤在 `diagnostics` 中分别统计收到、无效、过滤、抑制、入队、已写入、队列满、队列关闭、超长、撤权和写入失败。无法分解的无效批次按一次拒绝统计。`written` 表示目标文件写入操作成功，不能作为持久审计凭证。使用进程全局输出时只统计 `global_dispatch`。`logs` 表示通过同步检查的条数，`dropped_logs` 统计同步阶段未通过的条数。管理接口不提供原始日志内容。

## 查看安装、排空和影响范围

从插件库、授权或已安装列表展开一项，选择“查看影响范围”。同一制品可以被多个工作区共用。实例和授权 ID 只在指定工作区内解析。当前引用包含已停用的引用和未挂载定义。排空部分只计算仍持有旧代资源的真实请求，按代理、路由和计划摘要区分，后台等待退出的空闲进程不计入。

| 读取入口 | 用法 |
| --- | --- |
| `GET /api/plugins/installations` | 可按 `workspace`、`version`、`node`、`state` 及成对的 `proxy` 和 `route` 精确筛选。`state` 可选 `unbound`、`disabled`、`enabled`、`mixed`、`revoked`、`draining`。排空中的旧版本单列在 `draining` |
| `GET /api/plugins/nodes` | 开启 [节点插件观察](plugin-nodes.md) 后，按配置成员列出启动、代际、能力、清单、计划、撤权与就绪摘要。另需 `cluster/read` |
| `GET /api/plugins/nodes/{node}/installations?workspace=books` | 本机使用总览中的 `boot_id`，观察有效五秒。启用管理连接时，远端使用受信成员 ID，按[同一份限时清单分页](plugin-nodes.md#按需查看安装和排空)。未确认的版本返回空值 |
| `GET /api/plugins/bindings` | 可按 `workspace`、`installation`、`phase` 筛选。指定 `proxy` 和 `route` 后可以再给出 `method`，需要授权读权。返回已启用、已停用、可提议复用、需另建绑定或超出许可范围。复用仍需完整预检 |
| `GET /api/plugins/installations/{id}?workspace=books` | 实例当前状态、引用与旧代关系。具备授权读权时补充许可详情 |
| `GET /api/plugins/grants/{id}/impact?workspace=books` | 单份授权在当前、排空和可回滚归档中的引用 |
| `GET /api/plugins/artifacts/{digest}/impact` | 制品的跨工作区引用，可用 `workspace` 缩小范围 |

这些入口需要 `plugins/read`，制品或授权影响查询还分别需要 `plugin-artifacts/read` 或 `plugin-grants/read`。`accepting` 表示本机数据面就绪且存在已准备的有效步骤。实际调用仍取决于方法、条件、额度和当时的执行器状态。

实例详情与影响查询支持 `limit` 指定每页检查的历史代数，默认 8，最多 16。将 `next_cursor` 原样作为下一次请求的 `cursor`，保持对象和工作区不变。启动身份、活动配置代或权限变化后从第一页重新查询。每页只列命中的归档及引用未知的 `unknown_history`。同代索引只保留引用，不保留参数、凭据或可执行代码。单代索引最多 1 MiB，合计最多 16 MiB，保留代数受本机历史事件上限约束。缺失索引和未观察到的其它节点均不能用来证明制品可删除。

## 在单机管理台安装和换版

需要比较多个目标部署时，使用[逐节点预检插件变更](plugin-proposals.md)。单机草稿与持久集群提案有各自的原文基线和作用域。

部署方可以预置签名包，也可以开放[签名包导入与授权申请](plugin-library.md)。管理台会按已验签的 Schema 创建表单。选择工作区和版本，填写实例 ID，选择本版本的许可和需要填写的参数，加入草稿。实例可单独安装，已有绑定可逐路由挂载、启用或关闭。待修改的参数只在当前页面内存里存在，未选中的字段保持原值。

管理台的本机预检返回 `inspection: "static"` 和 `execution_verified: false`。预检按本机材料验证包、授权、平台选片、配置、路由计划和进程容量。两个配置 dry-run 入口也只做插件静态检查。预检和待审期间不会加载候选原生库、启动 Lua 进程或向 Processor 发起握手。静态检查通过不能证明运行时可用。

确认实际变化后提交到审批队列，由另一名有权复核的主体批准。正式准备前再次核对双方权限、当前代和撤权水位。即便安装尚未绑定，也会对照默认值、服务映射、制品及选片锁。内容漂移须重新预检。正式准备会启动所需执行器并验证握手，任一准备失败都保留原文和原活动代。全部就绪后才以文件事务替换主文档并观察热加载。

表单重新编码 YAML 时不保留原注释。未通过预检、未批准、已过期或版本漂移的候选不写文件。队列有容量和时限，待审记录只存在本次进程内。重启后从已提交的文件恢复，未执行的提案需重新提交。回执不明时先查看原审批记录和当前配置代。

启用写入需要单机文件来源、Admin 身份认证、RBAC、审计和含 `plugins` 的 `admin.approval.resources`。浏览器所在源需列入 `admin.auth.allowed_origins`。在各主体的 `grants` 列表显式授予下列动作，内置角色不自动获得插件职责。旧式单管理员模式可查看本机状态，无法发起插件审批。

| 职责 | 资源及动作 |
| --- | --- |
| 查看安装和执行链 | `plugins` 的 `read`。模拟条件另需 `dry-run` |
| 查看包与许可 | `plugin-artifacts` 和 `plugin-grants` 分别授予 `read`。未授权的清单返回空值 |
| 修改安装和绑定 | `config` 的 `write` 与 `plugins` 的 `read, dry-run, write`。影响实际路由另需 `routes` 的 `write` |
| 版本回退 | 在变更权限上增加 `plugins` 的 `rollback`。目标包应有独立有效的许可 |
| 登记制品或修改许可 | 在变更权限上分别增加 `plugin-artifacts` 或 `plugin-grants` 的 `write` |
| 本机紧急撤权 | `plugin-grants` 单独授予 `read, emergency-kill`，覆盖节点全部工作区 |
| 独立复核 | 另一主体的 `plugin-reviews` 需要 `read, write` |

按项目授权时，在工作区声明 `plugin_permissions`。项目成员从「管理范围」进入本域插件中心及审批队列，参见[按项目管理插件](plugin-workspaces.md)。

### 本机管理接口

- `GET /api/plugins` 返回本机总览。可分别读取 `/api/plugins/capabilities`、`/api/plugins/artifacts`、`/api/plugins/installations`、`/api/plugins/grants`、`/api/plugins/bindings` 和 `/api/plugins/plans`。
- 向 `POST /api/plugins/explain` 提交工作区、代理、路由、方法、可选的 `request_path` 和状态码。例如 `{"workspace":"platform","proxy":"public","route":"guide","method":"GET","status":200}`。只推演条件与撤权，不执行回调，也不会模拟未发生的裁决。
- 先取 `GET /api/plugins/drafts/context`，再用该响应中的强 ETag 作为 `If-Match`，向 `POST /api/plugins/preflight` 提交以下格式的 JSON。上下文有效五分钟，每次最多 64 个动作，128 KiB 的请求最多产生 512 项有效变化。

```json
{
  "context_id": "<context_id>",
  "workspace": "platform",
  "actions": [
    {
      "operation": "disable",
      "binding_id": "guide-label",
      "target": { "proxy": "public", "route": "guide" }
    }
  ]
}
```

- 将预检返回的 `preview_digest` 填入同一对象的顶层，保持原 `If-Match`，带上本次唯一的 `Idempotency-Key`，提交到 `POST /api/plugins/drafts`。同一主体在原基线下重复提交同键同候选会取回原待审 ID。冲突时先核对原记录。支持 `register_artifact`、`request_grant`、`set_requirement`、`require_bindings`、`install`、`configure`、`define_binding`、`configure_binding`、`fork_binding`、`fork_installation`、`bind`、`unbind`、`enable`、`disable`、`upgrade`、`rollback`、`remove_binding`、`uninstall` 和 `revoke`。
- `GET /api/changes` 按当前身份返回审批摘要。复核使用记录的 `candidate_etag` 作为 `If-Match`，向 `POST /api/changes/{id}/approve` 或 `POST /api/changes/{id}/reject` 发送明确决定。审批和实际业务命中分别观察。

手写原文走 `PUT /api/config/current`，插件变化同样需要幂等键和独立复核。与其他业务变更分开提交。发布方信任根、审批及认证边界由本机部署方维护。具名模块、普通远程配置与整份历史归档不能通过这些通道改写插件执行计划。

### TCP 监听器与释放观察

在 `stream.listeners[].plugins` 显式引用绑定。授权用 `scope.proxy: stream`、监听器 ID 和 `methods: [TCP]`，Lua 声明 `protocols: [tcp]`。各阶段独立授予 `event.read`。准入、预读和选路使用 `failure_mode: closed`，可另授 `event.reject`。两个关闭阶段只读，使用 `failure_mode: open`。Admin 列出绑定和运行计数，HTTP 请求模拟不能代替连接事件。

| 阶段 | 可见事实与动作 |
|---|---|
| `connection_open` | 处理可信 PROXY、工作区与 IP 准入后执行一次，只读协议和地址族 |
| `stream_preread` | TLS 透传使用已解析的 SNI。普通 TCP 可同时配置 `preread.prefix_bytes` 和 `stream.prefix.read` 读取 `prefix_base64`。长度 1 至 1024，不能超过 `max_bytes`，超时 1 至 30000 毫秒。禁止与 SNI、MQTT 预读或 Kafka 治理混用。宿主只回放一次 |
| `stream_route` | 按 SNI、MQTT 或默认规则命中后提供 `route`、预读产生的 `label` 及 `candidates`。单目标为 `u0`，加权目标按声明顺序从 `u0` 编号，至多 64 个。选择仅影响本次目标，仍由宿主检查健康并预留 |
| `stream_close`、`connection_close` | 依次提供 `reason`、已结算的 `sent`、`received`。原因包括 normal、rejected、timeout、failed、cancelled。未取得完整拷贝统计时字节数为零。观察队列有界，过载或撤权可丢弃 |

预读和选路各只允许一个启用 `event.choose` 的绑定。前者可返回本连接的短标签，后者可返回当前候选 ID。省略选择保留宿主策略，越界选择直接终止连接。UDP 与 TCP 的授权、数据面和关闭事件相互隔离。

### HTTP 物理连接和 TLS

在 `proxies[].connection_plugins` 逐阶段列出引用。授权 `scope.proxy: listener`，`routes` 填实际 proxy ID，`methods` 从已启用的 `HTTP`、`HTTPS`、`QUIC` 中明确选择。HTTP 和 HTTPS 的连接回调用 `protocols: [tcp]`，QUIC 独立用 `[quic]`。握手阶段用 `[tls]`。各阶段需要 `event.read`，除释放观察外可授 `event.reject`，失败策略与 TCP 相同。

* `connection_open` 在连接预算及可信来源检查后执行。HTTP 长连接只准入一次。升级成功后释放租约随隧道转移，最终释放才通知 `connection_close`。握手失败也释放。HTTP 不在关闭事件统计双向正文。
* `tls_client_hello` 可绑定 HTTPS 或实际终止 TLS 的 TCP 监听器。读取 SNI、可选的 `listener` 原配置以及双方都支持的 `http1`、`h2`。授权 `event.choose` 后可收窄 ALPN，不能更换证书、信任根或关闭客户端验证。启用 HTTPS 连接插件时握手限时 10 秒。
* `tls_established` 在 HTTPS 或 TCP 本机终止完成证书检查或 QUIC 完成握手后、业务分派前投递已协商事实。QUIC 不暴露握手前的证书选择，配置连接策略时禁止 0-RTT。L4 按 SNI 区分透传与终止时先预读、选路，只有本机终止分支回放原始 ClientHello 并触发两个握手阶段。透传不触发本机握手。

### 入口分组与分层路由

在 `proxies[].ingress_plugins` 引用 `ingress` 和 `before_route`。授权使用 `scope.proxy: ingress`，`routes` 为代理 ID，`methods` 为实际 HTTP 方法。协议与路由选择均为 Lua `[http]`、`read_only`、`event.read`、失败关闭。允许拒绝或选择时分别授予 `event.reject`、`event.choose`。每阶段只允许一个启用的选择器。

1. 来源、主机与接口守卫先执行。`ingress` 可读取方法和另行批准的公开头，生成请求内标签。未启用时不产生标签。命中入口插件的早期数据直接拒绝。
2. `before_route` 使用标签和当前代理最多 64 个 `entry_group` 名称。选择后只在相同组的公开根路由上运行正常断言，不回退到无组路由。未选择时仅匹配无组路由。组不能用于内部路由、加权路由或子路由。每次请求独立选择，客户端头不能直接设置组。
3. 分层分支的 `routes[].plugins.select_route` 由实际代理和父路由 ID 授权。该分支只允许这一类插件。父层工作区、鉴权、限额等检查通过后，宿主提供满足公开断言与可信上下文的直接子节点，至多 64 个且同工作区。插件可拒绝、保留默认顺序或返回其中一个 ID。宿主重新验证后进入该子层，继续独立执行后续保护。选择越界返回 503，明确拒绝返回 403。静态预览在需要实链选择时停止。

### 目录声明与候选校验

将一个代理作为一个独立来源。宿主在正式构建候选时对账，调用顺序为目录、校验、业务准备。普通请求只读已发布的结果。以下片段放在同一个 `proxies[]` 条目下，路由、安装、入口授权和绑定需另行声明。

```yaml
plugin_catalog:
  revision: 1
  variants:
    pair: [alpha, beta]
    single: [alpha]
    withdrawn: []
  plugins:
    discover:
      - {binding: local-source, enabled: true}
    validate_config:
      - {binding: local-check, enabled: true}
```

* 使用 `scope.proxy: catalog`、`routes: [代理ID]`、`methods: [CONTROL]`。每阶段引用一个独占的启用绑定，`max_in_flight: 1`、失败关闭。每代最多 16 个目录，每个目录最多 32 个方案、64 个不同的同工作区、无分层且非加权的公开路由。插件无权输入地址或新增服务。
* `discover` 需要 `catalog.publish`、`event.read`、`event.choose`。修订 0 可先安装来源，暂不发出声明。正式刷新发布正整数修订，插件从本次允许的方案中选择完整集合。成员全集为所有方案的并集，未选中的成员作为撤回记录。更新保留成员全集，撤回通过选择子集或空集表达。撤回的路由命中时返回 404，不回退到其它路由。全集之外的路由不受影响。同一代理仍接流时，热更新不能直接删除含未发布、已撤回或已失权成员的整个目录。保留撤回记录，或在全体成员均已获准接流时解除目录绑定。未启用持久决定时，移除整个代理可以一并移除目录。
* `validate_config` 需要 `config.validate` 和 `event.read`。可单独使用并设置空方案表，仅校验参数。使用 `config.read` 需要单独批准字段。另授 `event.reject` 后可以明确拒绝。另授 `event.choose` 后只能选择目录结果的子集。没有目录入口却设置了非空方案表时必须明确选择。
* 纯预检仅检查静态合同，实际校验在正式准备许可成立后执行。管理页面的计划数据提供修订号、方案、有效声明与撤回记录。计划使用已批准配置文件的修订进行对账，同进程换代拒绝旧修订及同一修订的冲突结果。默认重启按保存的配置重新计算。需要跨重启保留撤回决定的单节点部署可按下节启用持久目录。需要追赶管理授权时拒绝提前执行目录。此入口不向插件提供任意网络、文件或注册中心写权限。

需要指出拒绝的字段时，Lua `validate_config` 入口在 `config.read` 和 `event.reject` 之外声明
`config.field_errors`，并在 Grant 批准该能力。清单用 `reason_codes` 声明原因代码，
`reads.config` 列出入口能够指认的精确 JSON Pointer。以下是一次带字段原因的拒绝：

```lua
return {
  reject = true,
  field_errors = {{path = "/fallback", code = "FALLBACK_INCOMPATIBLE"}}
}
```

每次拒绝可列出最多 16 个不同字段，仍受入口输出预算约束。每项只有已批准路径及已声明原因。
准备失败时保留当前活动配置，候选不能同时选择目录方案。管理诊断只回显当前许可下通过合同
校验的路径和原因代码。

#### 同一路由的执行方案

在启用 `lua-scripts` 的普通固定 HTTP 转发路由上，`variant_plan` 可以让配置校验入口为该路由选择一组普通头部插件。路由的 `plugins` 声明所有允许启用的绑定。

```yaml
plugins:
  authenticate:
    - {binding: verify, enabled: true}
  authorize:
    - {binding: check, enabled: true}
  response_headers:
    - {binding: label-article, enabled: true}
variant_plan:
  selector: choose-layout
  always: [verify, check]
  cases:
    labeled: [label-article]
    plain: []
```

每个方案都包含 `always` 的绑定。`cases` 声明 2 至 16 个已批准的方案，同一绑定可被多个方案引用。预检逐支校验权限、依赖、字段写入和保护要求。`always` 和各方案的并集须覆盖全部已启用引用，方案内不能重复声明 `always` 中的绑定，也不能引用停用绑定。

当前组合支持 `authenticate`、固定的 `authorize` 与普通请求和响应头插件。可以切换没有主体读取、主体传出、拒绝动作或必需资格的 Lua `request_headers`、`response_headers`。也可以在要求认证的路由上为每个方案分别配置一个必需的 gRPC Processor `authenticate` 绑定。各认证入口必须满足原路由策略的发行者、主体类型和受众，并使用一致的授权投影、签发结构及有效期上限。认证结果仍经过公共授权链。路由过滤器、分层、入口分组、加权和带独立动作槽的受管操作不能与本配置一起使用。

`selector` 为相同工作区的 Lua `validate_config` 绑定。为它单独批准 `config.validate`、`event.read` 和 `event.choose`，Grant 使用实际路由所在的 `scope.proxy`、唯一 `routes` ID、`methods: [CONTROL]` 与 `max_in_flight: 1`。入口仅接收已批准的参数投影和 `ctx.event.candidates`，返回 `{choice = "labeled"}`。拒绝、空选择、越界或所选分支准备失败都会保留旧活动快照。静态预检不运行选择器。正式发布前为路由准备选中方案所需的执行器，已在途的请求仍持有进入时的计划。`GET /api/plugins` 在 `routes[].variant_plan` 提供候选名称与实际选择。

#### 单节点持久目录

适用于启用 `lua-scripts,node-journal` 的 Unix 本地文件部署。使用独立私有目录和支持独占锁、原子改名与目录同步的本地文件系统。网关服务的启动参数固定这份存储，配置发布者不能更改它。普通文件部署不启用此选项时保留原行为。

在上例的 `plugin_catalog` 下增加下列字段。为每份归属、代理、来源分配稳定标识。即使重用展示名，也不能把旧标识分配给新对象。每个代理和来源标识在本节点上只能使用一次。

```yaml
identity:
  owner_uid: platform-01
  proxy_uid: public-01
  source_uid: catalog-01
```

本模式要求所有目录都有身份和非空成员全集。首批支持独立明文 HTTP 监听和普通 `http://` 或 `lb://` 回源。目录成员显式配置一条 `Method` 和一条 `PathExact`，同一方法和路径只能属于一个成员。不支持该代理的主机分流、入口分组、TLS、HTTPS 跳转，或该成员的过滤器、分层、对冲及特殊转发。其它路由仍可单独配置。不能与 `--node-journal`、具名配置、Nacos 配置发布、动态配置提供者、xDS 或等待授权同步的启动方式共用发布权威。

首次登记前确认当前完整配置、成员及已批准方案。仅对全新部署执行以下前两行，初始化进程完成校验、写入首个决定后退出。日常启动和重启只使用最后一行。目录及文件必须归运行账户所有。

```sh
mkdir -m 700 /var/lib/naway/catalog
naway --config /etc/naway/gateway.yml --catalog-state /var/lib/naway/catalog --catalog-state-init
naway --config /etc/naway/gateway.yml --catalog-state /var/lib/naway/catalog
```

* **在线变更**　通过正常文件热更递增 `revision`。保持代理集合、监听地址、归属、来源、成员及其公开方法和路径不变。选择子集撤回，使用更高修订显式选回。同修订不能改变目录计划或选择。持久模式下禁止直接移除代理或目录。
* **交接**　每次发布为待撤回成员共同预留 5 秒排空时间。等待中的成员暂时返回 503，其他成员继续接流。排空超时拒绝发布。完整候选先写入 `catalog.pending`，再次核对输入和前序决定，再原子切换 `catalog.head`，同步并确认后才发布快照。提交结果不明时相应旧成员保持关闭。已确认撤回返回 404，覆盖同一方法和路径的兜底路由也不会收到该请求。
* **重启**　仅 `catalog.head` 是已提交决定。启动时复验配置集合、插件计划、授权、撤权水位和实际选择。未提交的暂存文件不能提供接流资格。如果进程在提交前中断且磁盘仍是新配置，先恢复与上次决定一致的配置和依赖，再启动并重新热更。提交后中断则使用新决定。记录缺失、损坏或输入不匹配时拒绝启动。不得通过重新初始化、撤掉启动参数或清理历史来处理。独立保存最新决定及配套配置，防止整份存储随主机备份一起回退。单机存储无法自行识别配置和决定同时回退到同一旧版本。
* **核实**　在 Admin 的路由执行链查看目录条目。`GET /api/plugins` 的 `routes[].catalog` 返回修订、批准及撤回成员，`publication` 返回身份、暂不可用成员及决定的操作号、序号、确认时间和是否从启动恢复。重启后相同操作号表示同一决定，`generation` 是当前进程的活动代。对已撤回成员解释时返回 `catalog_withdrawn`，暂停接流或授权失效时返回 `catalog_unavailable`，不会继续试跑。

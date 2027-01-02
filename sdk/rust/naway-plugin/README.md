# Naway 独立插件工具

`naway-plugin` 从业务仓库读取 `plugin.yaml`，核对入口、参数合同和交付文件，生成可由安装方独立验签的单文件包。工具和网关可以共用 Rust 库。业务代码留在插件项目中，安装位置、授权与目标服务由部署方选择。

## 从一个响应头插件开始

本地联调时，`naway` 与 `nasa-runtime-rust` 需位于同一父目录。独立构建通过本目录的 Cargo 清单加载本地 `naml` 和 `nabase`。在本目录运行 `cargo install --path . --locked`。以下命令要求工作目录可写，示例中的工程、密钥、包文件尚未创建。

```sh
naway-plugin init label --name my-label
naway-plugin check label
naway-plugin explain label
naway-plugin test label
naway-plugin run label --sample success
naway-plugin keygen --out signing.key
naway-plugin pack label --namespace team --key signing.key --out label.nwp
```

`init` 创建清单、参数 Schema、Lua 响应入口和样本。编辑 `dist/label.lua` 即可调整处理规则。`check` 只做静态检查，输出中的 `local` 是本地命名空间。实际安装使用 `pack`、`inspect` 或 `publish` 的 `artifact`。精确版本写在 `metadata.version`，内容变化后须选新版本。

`keygen` 输出 Base64 公钥，原始 32 字节的 Ed25519 私钥只写入指定文件。生产发布由发布方保管签名材料，安装方通过独立可信渠道登记公钥。以下命令中的 `PUBLIC_KEY` 是已登记的公钥。

```sh
naway-plugin inspect label.nwp --namespace team --public-key "$PUBLIC_KEY"
naway-plugin publish label.nwp --namespace team --public-key "$PUBLIC_KEY" --registry registry
```

本地制品库要求父目录已存在，受信写者独占目录管理权，文件系统支持同目录硬链接。发布位置为 `registry/team/my-label/1.0.0.nwp`。同一命名空间、包名、版本只能绑定相同的包。初次创建返回 `created: true`，相同内容重放返回 `false`。命令不配置访问控制、不修改安装或路由，也不向远程服务传输数据。部署方应限制制品目录的写权限。

## 在业务仓库试跑

`test` 使用 `samples.json` 逐项执行入口，核对 `expected` 中的动作。`run` 输出所选样本的实际动作与诊断。`naway-plugin diff label candidate` 使用左侧工程的同一批输入分别执行两个版本，`changed` 列出实际动作有差异的样本 ID。每个样本可以通过同级的 `config` 模拟安装参数，`input` 只放入口可见的状态、请求或响应头以及具名输入。单入口试跑不模拟线上路由、服务发现和上游重试。

### 多入口 Lua

[`naway.lua/v2` 清单](../../../docs/plugins.md#同一安装提供多个-lua-入口)支持 1 至 32 个普通 HTTP 头部入口。每项都需要独立的 `.lua` 源文件，每个文件最多 256 KiB。不要混用 v1 的 `runtime.file` 和 v2 的 `runtime.entries`。将要交付的脚本放在独立工程里。工具会核对文件表、链接、路径、合同、源码格式及语法，拒绝未声明的可执行文件。打包和检查不运行脚本。

```sh
naway-plugin check ./paired
naway-plugin explain ./paired --entry forward
naway-plugin run ./paired --sample display-default
naway-plugin test ./paired
```

多入口工程的 `samples.json` 逐项指定 `entry`。下面的样本适用于让两个脚本分别返回对应的 `set_headers` 动作。试跑固定同一份源码和参数合同，`diff` 两侧按相同入口名取件，不按声明顺序猜测。

```json
[
  {"id":"forward-default","entry":"forward","input":{},"expected":{"set_headers":{"x-request-label":"a"}}},
  {"id":"display-default","entry":"display","input":{},"expected":{"set_headers":{"x-response-label":"b"}}}
]
```

### Wasm 头部入口

按 [Wasm 运行合同](../../../docs/plugins.md#签名-wasm-头部入口)提供一个 `.wasm` 文件和普通 HTTP 头部入口。`check`、`pack` 和 `inspect` 可核对和交付该制品。模块的实际导出、初始化和动作经带 `wasm-plugins` 的网关在独立工作进程中核验。Wasm 的合成试跑通过网关管理接口执行，命令行的 `run`、`test` 和 `diff` 用于 Lua 样本。

### 其他入口的样本

`route_matched` 的 Lua 样本在 `input.target` 提供 `reads.target` 声明的全部字段，业务入口通过 `ctx.target` 读取。具有 `route.reject` 的入口可以返回 `{ reject = true }`，并在样本的 `expected` 中核对该动作。路由匹配入口不能改写头、选择其它路由或放宽原保护。

`prepare` 是候选准备时使用的只读 Lua 检查。授予 `prepare.check` 后，入口从 `ctx.config` 读取明确授权的参数。返回空动作表示检查通过，执行错误使该候选无法发布。

`activate` 是发布后的版本通知。声明 `generation.read` 的本地样本可用 `input.lifecycle` 提供 `event: activated` 和 `generation`。已开放的网关版本通过 `ctx.lifecycle` 投递同一结构。

`drain` 和 `dispose` 使用同一个 `ctx.lifecycle` 结构。热更新封闭旧代时投递 `event: draining`，其中 `pending` 是封闭时的执行器租约数量。确认最后一个租约释放后投递 `event: disposed`，并带上原代的 `generation`。

`request_body` 和 `response_body` 在获得正文读取授权后通过二进制 Lua 字符串 `ctx.body` 读取完整表示。具有同方向写权限时可以返回 `{ body = ... }`，独立样本使用 `input.body_base64` 提供字节并以 `body_base64` 核对返回动作。获准的请求正文入口也可以返回 `{ reject = true }`。

`request_body_stream` 和 `response_body_stream` 沿用各方向的正文能力。声明 `frame.read` 时，Lua 读取 `ctx.frame.index` 与 `ctx.frame.end_of_stream`。独立样本用 `input.frame` 提供同样的字段。输入结束片的正文为空，可返回最后一段输出。

`request_trailers` 和 `response_trailers` 在正文结束后处理真实尾部。清单的 `reads.trailers`、`writes.trailers` 只接受允许的自定义 `x-` 字段，使用对应方向的 `request.trailer.read`、`request.trailer.write` 或 `response.trailer.read`、`response.trailer.write`。独立样本用 `input.trailers_base64` 将字段名映射到有序的 Base64 数组。Lua 用 `ctx.trailer_values` 读取解码后的字节串列表，单一值也可从 `ctx.trailers` 读取。返回 `set_trailers` 按字段替换为单一文本值。只有同方法配套完整请求正文的入口可获得 `request.trailer.reject` 以在发送前拒绝。

原生 HTTP/2 的 Lua 入口声明 `protocols: [grpc]`。使用 `grpc.method.read` 的 `grpc_start` 样本填写 `input.rpc`，例如 `{"kind":"start","method":"/store.Catalog/Read"}`。两个消息方向 `grpc_message_in`、`grpc_message_out` 使用 `grpc.message.read` 和 `input.body_base64` 表达单条完整消息，省略传输前缀。授予 `frame.read` 时提供 `input.frame` 的正整数 `index` 和 `end_of_stream: false`。写入需要 `grpc.message.write` 和相应方向的变换权限。使用 `grpc.end.read` 的 `grpc_end` 示例输入为 `{"rpc":{"kind":"end","outcome":"completed","status":7}}`，缺失协议状态时省略 `status`。

UDP 的 Lua 入口使用 `protocols: [udp]`。样本通过 `input.udp` 表达当前阶段。会话准入 `udp_session_open` 需要 `udp.open.read`，输入如 `{"kind":"open","ipv6":false}`。数据报 `udp_datagram` 需要 `udp.datagram.read`，输入如 `{"kind":"datagram","from_client":true,"index":1,"bytes":0}`。已授权 `udp.reject` 时可拒绝会话或当前报文。观察 `udp_session_close` 使用 `udp.close.read`，输入如 `{"kind":"close","reason":"idle","allowed":3,"sent":2,"dropped":1}`。报文不提供正文。

Edge 使用 `protocols: [grpc_edge]` 和 `edge.scope.read`。`edge_subscribe`、`edge_publish` 从 `input.edge.scope` 取得群组，`edge_push` 读取单推目标。群发样本可用 `{"scope":"prices","bytes":128}`，仅在具有 `edge.size.read` 时填写 `bytes`。具有 `edge.tenant.read` 时还须填写 `tenant`。授予 `edge.reject` 后可返回 `{"reject":true}`，不支持返回修改后的消息和目标。

SSE 的 Lua 入口使用 `protocols: [sse]`，`sse_event` 通过 `sse.event.read` 读取完整业务事件。样本提供 `input.sse` 为 `{"kind":"event","event":"price"}`，并用 `input.body_base64` 表达已合并的 UTF-8 数据。授予 `sse.filter` 后可用 `{"reject":true}` 过滤当前记录。终态观察 `stream_end` 使用 `stream.end.read`，样本提供 `input.sse` 为 `{"kind":"end","reason":"eof","sent":2,"filtered":1,"last_index":3}`，不携带正文。

WebSocket 的 Lua 入口使用 `protocols: [websocket]`。为 `ws_upgrade` 声明 `ws_protocols: [shop.v1]` 和 `ws.protocol.read`，样本提供 `input.ws` 为 `{"kind":"upgrade","protocol":"shop.v1"}`。`ws_message_in` 与 `ws_message_out` 使用 `ws.message.read`，样本通过 `input.ws` 的 `{"kind":"message","text":true}` 与 `input.body_base64` 表达一条重组完成的文本消息。二进制时 `text` 为假。写入需要 `ws.message.write` 和对应方向变换权限，主动拒绝需要 `ws.reject`。`ws_close` 使用 `ws.close.read` 和 `{"kind":"close","code":1000}`，传输丢失时可省略关闭码。

本地 HTTP 终端 `handle` 使用 `effects: [local_response]` 和 `response.local`。Lua 返回 `{ local_response = { status = 200, content_type = "text/plain", body = "ok" } }`，SDK 样本可在 `expected.local_response` 核对三个字段。仅接受 200、201、202、400、404、409、422，正文须为至多 64 KiB 的 UTF-8 文本或有效的 `application/json` 字符串。普通文本使用 `text/plain`，分帧和响应长度由宿主管理。

`cache_lookup` 的 Lua 样本通过 `input.headers` 提供获准的协商头。声明 `cache.partition` 后，从清单的 `cache_partitions` 中选择一个 `cache_partition`。`cache_store` 可通过 `response.status.read` 读取 `input.status` 对应的状态，并在具有 `cache.ttl.limit` 时返回新鲜期上限 `cache_ttl_ms`。两个阶段均可授予 `cache.skip`，返回 `skip_cache = true` 时不再返回分区或时长。

`select_upstream` 的 Lua 入口声明 `upstream.select` 和 `effects: [upstream_selection]`。使用 `input.candidates` 提供 1 至 32 个样本节点，每个 `handle` 为不同的 32 位十六进制字符串。拥有 `upstream.zone.read` 才能提供 `zone`，拥有 `attempt.index.read` 时提供从 1 开始的 `input.attempt`。用 `expected.selected_upstream` 核对所选句柄。真实调用只能返回本次 `ctx.candidates` 内的句柄，不能持久保存或跨尝试复用。

`before_attempt` 的 Lua 样本仅在入口声明 `attempt.index.read` 时提供 `input.attempt`。运行时的 `ctx.attempt` 是从 1 开始的单次上游尝试编号。逐次入口只能写入已批准的普通请求头。

对声明 `attempt.result.read` 的 `attempt_result` 样本，`input.result` 包含 `attempt`、`outcome`、`cancelled` 和收到响应头时的 `status`。Lua 通过 `ctx.result` 读取。入口持有 `retry.stop` 时可以返回 `{ stop_retry = true }`，让网关保留这次尝试的结果。

声明 `error.read` 的 `on_error` 入口可在独立样本中用 `input.error` 提供 `kind` 和 `status`。Lua 通过 `ctx.error` 读取。持有 `error.code.select` 时可选择清单 `reason_codes` 中的符号错误码，网关交付 `{"code":"…"}`，沿用宿主错误原有的 HTTP 状态和保护头。路由模拟用 `gateway_error` 提供显式的宿主错误样本。

声明 `terminal.read` 的 `complete` 样本可用 `input.terminal` 提供 `outcome` 和可用的 `status`。实际终态来自宿主，入口通过 `ctx.terminal` 读取并可提交获准的诊断。

Lua 源码返回一个接收 `ctx` 的函数。每次调用在独立工作进程内使用新的 Lua 状态，默认不提供文件、网络和动态装载。`ctx.status` 需要 `response.status.read`，`ctx.config` 是只读来源的局部副本，`ctx.null` 表示显式空值。`ctx.values` 保存每个获准头的完整值序列，`ctx.headers` 只保留单值字段。返回 `nil` 表示无变更，也可同时返回 `set_headers` 和 `outputs`。任一变更不合法，整个动作都不生效。

声明 `property.read` 或 `property.write` 后，可通过 `inputs`、`outputs` 将本地名称指向 `contracts` 中的文本枚举，如 `content/format@1`。输入从 `ctx.inputs` 读取，必需槽位逐项校验。声明 `log.emit` 与 `diagnostics` 后可以调用 `ctx.log.info("processed", {count = 1})`。第一个参数是已登记模板 ID，级别和全部字段需与模板一致。无效或超额诊断独立丢弃。

`ctx.log.enabled("info")` 用于判断是否值得准备参数。未获授权时返回 `false`，在线调用还会考虑当前请求的输出级别。独立运行只按入口模板判断。显式提交仍须通过宿主的最终过滤、额度和授权检查。返回 `true` 不能证明文件已写入。可选级别为 `trace`、`debug`、`info`、`warn`、`error`。

`diagnostics` 按模板 ID 登记单行正文和最多八个具名字段。字段类型支持布尔、有上下限的整数和单值不超过 128 字节的字符串枚举。模板文本和字符串枚举不能包含控制字符、换行或文本方向控制符。`origin`、`request_id`、`binding`、`event`、`level` 等记录元数据由宿主提供，不能作为参数名。

```yaml
diagnostics:
  processed:
    level: info
    message: 已处理候选
    fields:
      count: {type: integer, minimum: 0, maximum: 100}
```

## 内容与可见范围

* 清单使用 `apiVersion: naway.extensions/v1` 和 `kind: Plugin`。新项目给出一个最小示例。相对路径只允许有界标识符组成的普通文件，工具只打包清单、声明的参数 Schema 和运行文件。样本、工程目录和未声明文件不进入包。
* `naway.package/v1` 使用紧凑 JSON，索引按逻辑路径排序，绑定命名空间、精确版本、文件角色、字节数与 SHA-256。签名覆盖该索引。验签时按外部提供的公钥检查原文，重建索引并比对每个文件。整个签名包最大 32 MiB。安装者还应核对版本、索引摘要、运行能力和授权。
* 参数与主体采用封闭对象，必须写出 `properties` 和 `additionalProperties: false`。支持有界同类数组、枚举、有限长度字符串、带上下界的整数、布尔与显式空值。禁止外部引用和隐式类型转换。包默认参数可部分填写，实例与绑定合并完成后检查必填项。
* `mode: paths` 按 JSON Pointer 授予叶子，数组作为一个整体。对象须用 `subtrees` 显式申请。只允许 `mode: full` 读取整个根对象。发布方声明读写意图，部署方独立批准。
* 结构检查不加载动态库、不执行 Lua，也不连接业务服务。`pending` 列出部署时需要继续核对的条件。远程服务的实际发布身份和节点运行能力须另行确认。

## 原生授权入口

在支持的平台上运行 `cargo install --path . --locked --features native-runner`，安装 CLI 和同目录的 `naway-plugin-runner`。仅开启 `native` 可以静态检查，加载和运行还需要独立的运行器。在线部署见[节点配置](../../../docs/native-plugins.md)。发布者将已编译的动态库和目标三元组写入 `runtime.targets`，按普通包流程签名。仅开放 HTTP 的 `authorize` 阶段。库在自己的进程里同步接收一次授权所需的 protobuf 字节，不能替代身份核验或直接调用网关对象。

* `naway.native/v1` 使用 [C 入口](include/naway_plugin_v1.h) 和 [基础消息](../naway-processor/proto/processor-v1.proto)。只导出 `naway_plugin_v1`。操作 1 协商插件、release、全部入口和预算，操作 2 传送单个 `InvokeRequest` 与 `InvokeReply`。
* `naway.native/v2` 只导出 [naway_plugin_v2](include/naway_plugin_v2.h)。申请 `log.emit` 时必须协商 `diagnostics.batch.v1` 并使用操作 3 的 [诊断信封](../naway-processor/proto/processor-diagnostics-v1.proto)。双向上限都覆盖完整信封，回复为裁决预留 512 字节，另预留 8 字节信封开销。诊断最多 8 个事件、8192 字节，受本次 `max_batch_bytes` 进一步约束。诊断超限独立丢弃，完整裁决仍受调用标识和代号校验。
* 仅在当前调用期间借用缓冲区，禁止保留地址、释放调用方内存或跨边界展开异常。成功写入一份非空的完整回复时返回 `NW_OK`，允许和拒绝都走此路径。其余状态要求 `written = 0`，当前进程退役，调用不自动重放。库内部异常应在导出入口捕获并返回 `NW_INTERNAL`。

以下命令各自验签。第一条只解析二进制，第二条启动一次性进程并握手，第三条另起进程执行脱敏的原始 `InvokeRequest` 文件。样本需指定正的 `generation`、唯一的 `call_id`、`request_id`、`binding`、`plugin`、`entry`、1 至 5000 的 `remaining_ms` 及已投影的 `authorize` 输入。使用 `--max-input-bytes` 和 `--max-output-bytes` 覆盖默认 8192 和 4096，进程与宿主按指定值和入口声明的较小值收紧收发上限，无法容纳必需字段时中止准备。主动日志入口需逐项指定 `--log-template`。

```sh
naway-plugin native inspect catalog.nwp --namespace team --public-key "$PUBLIC_KEY"
naway-plugin native describe catalog.nwp --namespace team --public-key "$PUBLIC_KEY" --entry check
naway-plugin native run catalog.nwp --namespace team --public-key "$PUBLIC_KEY" --entry check --sample authorize.pb
```

### 执行环境

`native-local-v1` 仅接收 `aarch64-unknown-linux-gnu` 的小端 ELF64 共享对象。只允许平台安装的 `libc.so.6`、`libgcc_s.so.1`、`libm.so.6`、`libstdc++.so.6`、`ld-linux-aarch64.so.1`，按需从受信的 `/usr/lib/aarch64-linux-gnu` 核实。库需禁用可执行栈，不可设置 RPATH、RUNPATH、文本重定位或额外导出。实际符号版本还须由节点动态链接器立即解析。其他平台可以打包，不能据此取得执行资格。

使用无特权且无附加能力的独立服务身份。节点须有可用的 procfs、支持封印的 memfd、Landlock ABI 3 或更高版本、seccomp 过滤器和父进程死亡通知。子进程先清空环境和多余句柄，禁用转储、派生进程和外部网络，限制文件访问，再通过匿名封存映像装载业务库。地址空间上限为 512 MiB，进程累计 CPU 上限为 120 秒，最多 16 个文件描述符，继承的更严上限继续生效。部署方还须限制节点进程组总资源。任一必要条件不满足时停止准备，不能改在网关或命令行主进程中装载。

### 监听器事件

TCP 的 `connection_open`、`stream_preread`、`stream_route`、`stream_close`、`connection_close` 使用 Lua、`protocols: [tcp]` 和 `effects: [read_only]`。必需 `event.read`，从 `ctx.event` 读取 `phase`、`protocol` 和 `ipv6`。允许拒绝的阶段另授 `event.reject` 后可返回 `{reject=true}`。预读另授 `event.choose` 后可返回 `{choice="blue"}`，选路可读取 `ctx.event.label` 并用同一能力返回 `{choice="u0"}`。选择值是最长 128 字节的 ASCII 字母、数字、点、下划线或连字符组成的标识。不能返回地址。关闭事件只做观察。各阶段额外字段见产品插件文档。

HTTP 入口的连接事件按 `ctx.event.protocol` 区分 HTTP、HTTPS 和 QUIC，QUIC 连接事件需独立声明 `protocols: [quic]`。两个握手阶段使用 `protocols: [tls]`。本机终止 TLS 的 TCP 与 HTTPS 入口的 `tls_client_hello` 提供 `sni` 和 `candidates`，只能通过 `event.choose` 在本次候选中选择。本机 TLS 与 QUIC 的 `tls_established` 提供 `sni`、`alpn` 和 `client_verified`，不提供证书原文。

入口插件以 `ctx.event.method` 获取方法。`ingress` 另授 `request.header.read` 并列出 `reads.headers` 后可从 `ctx.headers` 读取 `accept`、`accept-language`、`content-type` 或显式声明的 `x-public-*` 头。返回的 `choice` 成为 `before_route` 的 `ctx.event.label`。后者的 `choice` 必须属于 `ctx.event.candidates`。分层 `select_route` 使用独立的 `authenticated` 布尔值和直接子节点 `candidates`，不获取原始认证头、凭据或完整主体。三者都不能改写请求。

### 目录与校验入口

`discover`、`validate_config` 使用 `protocols: [control]`、`effects: [read_only]` 和各自独立的 `catalog.publish`、`config.validate`。都要声明 `event.read`。只读 `ctx.event.revision`、当前允许的路由 ID 列表 `declarations` 和可选方案列表 `candidates`。配置仅从批准的 `ctx.config` 投影读取。目录入口必须有 `event.choose` 并返回如 `{choice="single"}`。校验入口可返回空表沿用已选方案，或在明确授权后拒绝、缩小方案。结果不会成为任意配置补丁。控制面入口禁止日志模板和外部 I/O。纯预检不会调用 Lua。

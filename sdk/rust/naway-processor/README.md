# Naway Processor

本包为独立业务服务生成 Naway 插件的阶段消息与 gRPC 服务接口。发布方使用相同的协议定义生成其他语言的服务。部署地址、服务身份与调用授权由网关管理。

## 开发处理器

Rust 服务依赖本目录的 `naway-processor` 包，默认启用 `server`。实现 `v1::processor_server::Processor` 并使用 `ProcessorServer::new` 挂载到应用自己的 Tonic 服务。其他语言可从 [processor-v1.proto](proto/processor-v1.proto) 生成同名服务。构建 Rust 包时会自动选择随依赖提供的 protoc。

- `Describe` 只协商指定的 `name@version`、部署标识、入口和正数消息上限。部署身份还须经宿主独立核验。
- `Invoke` 每次只接收一个阶段的输入。认证产生候选主体、缺失或无效结果，授权只允许放行或登记过原因的拒绝。准入与签名阶段分别返回额度建议和模板选择，实际动作由宿主决定。以网关公布的已支持阶段为准。
- 服务原样回填 `call_id` 与 `generation`。失败使用已定义的 `Failure`，不附带凭据、堆栈或业务文本。请求期限到达或流被取消时立即停止工作。
- 仅协商了 `diagnostics.batch.v1` 时使用 [独立诊断服务](proto/processor-diagnostics-v1.proto)。将裁决按完整 `InvokeReply` 编码到 `verdict`，诊断按 `DiagnosticBatch` 单独编码到 `batch`。每项是从 1 开始连续编号的 `DiagnosticEvent`。无日志时省略批次。

业务服务可以实现 `naway.processor/v1` 的 HTTPS JSON 接口，处理直接 Bearer 或固定预读认证、授权、准入成本建议及签名模板选择。入口协商、字段投影、字节预算与关联号由网关按对应合同核对。[HTTPS JSON 裁决合同](../../../docs/processor-https.md)

## 按需查询认证

在同一服务实现 [LookupProcessor.Authenticate](proto/processor-lookup-v1.proto)，Rust 接口为 `v1::lookup_processor_server::LookupProcessor`。先消费 Start 并立即发送首轮答复，不能等待客户端关闭发送方向。首轮直接拒绝或报告故障时结果引用留空。若发送 Need，原样回填两个引用，等同一条流上的 Resume，再原样回填结果引用。两轮各自回填该轮的操作号、调用号、代。最终答复可按协商附一批诊断。主动以成功状态结束流。

服务在 Describe 中按实际实现公布 `redis.lookup.v1` 与 `redis.lookup.resume.v1`，或者 `http.lookup.v1` 与
`http.lookup.resume.v1`。两种传输分别由宿主授权。处理器在同一协议上接收获准的记录视图。
[Redis 按需查询配置](../../../docs/processor.md#11-的按需查询)和 [HTTPS 账户按需查询配置](../../../docs/processor.md#https-账户按需查询)。

实现 `http.lookup.choose.v1` 时，Start 还可能携带同一个具名来源内的 `candidates`。Need 可以使用该轮中
一个候选的 `node_ref`，省略时由宿主选择。句柄只在原流的首轮有效。处理器只能读取协商与授权共同允许的拓扑字段。

协商 `http.lookup.sources.v1` 后，Start 可携带来源别名和 `source_ref`。选定来源后回填该引用。
如果宿主返回 `LookupCandidates`，下一次 Need 要关联新调用号、原操作与输入引用及同一个来源引用，
可再指定这一轮交付的节点。没有节点选择许可时收到的是原流上的查询结果。
[多来源账户查询配置](../../../docs/processor.md#处理器先选账户来源再在该来源内选点)。

## 接收边界

启用 `client` 后，`Processor::new` 只接收调用方配置的 Tonic 通道。调用方负责服务身份、部署锁、外层本地超时、取消以及输入和裁决的业务授权。单次应答方法按逐次上限收发，并等到只收到一条消息且 RPC 成功结束才交付结果。不会自动重放业务请求。双向方法 `lookup` 返回响应流，宿主负责逐轮关联、回合与累计字节上限，并消费到成功的流尾。

`decode` 和本包的 gRPC 解码器在反序列化前检查原始字段。每条消息最多 256 KiB、2048 个字段、12 层子消息。未知字段、重复单值、互斥分支重复或缺失、无效线型、重复的资源或签名事实名称均拒绝。服务还需设置与公布能力相符的传输帧上限。内部 JSON、模板参数、具体阶段与授权的对应关系由业务边界另行检查。

## 普通 HTTP 头部服务

使用 [processor-headers-v1.proto](proto/processor-headers-v1.proto) 和同目录的公共协议生成服务，Rust 对应 `v1::header_processor_server::HeaderProcessor`。这是独立的 `headers.text.v1` 合同。用 `Describe` 返回完整的入口、阶段、目标字段、状态读权、读写头、输入输出属性合同及双向字节上限。状态筛选与状态读权独立。

每次 `InvokeHeaders` 只接收一侧头部。响应状态缺席表示不可读，存在时范围为 100 至 599。字段名用小写，每组 1 至 32 个有序 UTF-8 值，单个空串也是值。回复必须带原调用号、执行代和对应阶段，选择继续、整组替换或失败之一。属性传本地槽名、合同名和存在的文本，禁止重复、跨入口取值和失败时携带输出。宿主还须按批准的清单验证上述内容。服务接口可生成并不代表节点已开通执行能力。

## 受管速率计算

使用 [sentinel-rate-v1.proto](proto/sentinel-rate-v1.proto) 生成独立的 `naway.sentinel.v1.RatePolicy` 服务。Rust 实现 `rate::rate_policy_server::RatePolicy`。该协议只允许无外部副作用的计算。

* `Describe` 指明制品、入口、部署版本、支持的特性、状态格式和三项字节上限。
* `CheckConfig` 接收获准参数和资源边界。逐项回填调用号与参数摘要，明确要求的最大状态长度、最长重试建议和回收条件。不能安全回收的算法选 `retain`，需节点另行支持。
* `Decide` 使用本轮的单调时间和状态快照，缺席与空字节不同。原样回填调用号、执行代和配置检查引用。仅能返回下一状态与允许或限流提案，或受限故障码。插件不保管权威计数，不自行提交，也不能把已过期的判断当成有效许可。

三种应答都需单一消息和成功尾部。受管服务不得发起额外写入。宿主负责鉴别服务、检查关联与范围、执行提交以及限制冲突重算。SDK 提供消息类型不代表节点已开放执行。

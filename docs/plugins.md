# 独立插件与路由绑定

插件团队在自己的仓库编写和签名。部署方登记发布方、精确制品、安装和授权。每条路由用绑定 ID 显式选择执行入口。仅登记一个版本或创建安装不会改变任何请求。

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

## 参数、阶段和共享数据

* `config_defaults`、安装配置和获准的绑定覆盖依次合成。对象按键合并，数组整体替换。绑定只能写入包与 Grant 都明确列出的 `overridable_paths`。入口只读到 `reads.config` 在 `config_read` 内的投影。
* `request_headers` 在生成上游发送副本前执行，`response_headers` 在业务重试完成后执行。`when` 只在响应阶段接受 `response.status` 的 `eq`、`in`、闭区间 `range` 与 `all`、`any`、`not` 组合。不命中时不编码、不调用，后续入口仍可执行。
* 生产者在清单声明 `outputs: { selected: content/language@1 }`，消费者声明 `inputs: { locale: content/language@1 }`。两份清单的 `contracts` 必须登记相同的枚举。Grant 分别授予 `property.write` 和 `property.read` 并列出 `outputs: [selected]` 和 `inputs: [locale]`。消费者绑定通过 `inputs: { locale: { installation: languages, entry: choose, output: selected } }` 连接生产者。有多个候选时再指定 `binding`。
* 入口依赖优先于 `order`，同序按绑定 ID 排列。缺少必需生产者、歧义、循环、逆向依赖、条件生产者、重复绑定与相同方法范围内的同名写入均会阻止发布。请求内输出只在本次请求中可用，不需要通过上游可见的 HTTP 头传递。
* `extensions.route_requirements` 可声明包含 `id`、`workspace`、`target: {proxy: public, route: guide}` 和 `required_bindings: [guide-label]` 的独立保护要求。必需绑定必须移除 `when`、设置 `failure_mode: closed` 并覆盖该路由全部显式方法。删除或停用必需绑定时，候选无法发布。

## 资源、故障和观测

普通公开 HTTP 转发路由每条最多引用 16 个绑定。当前执行范围排除共享缓存、内部改派、镜像、分层和专用协议终端。主配置须显式声明 `schema_version: 5`。具名业务模块如声明版本，必须与主入口一致。此合同拒绝 `script_plugins`、`wasm_plugins`、`external_plugins`、`ext_proc`、旧外部鉴权过滤器及旧 WebSocket 方向链。未具备所需执行器的节点拒绝安装。

Lua 入口使用独立工作进程，准备时检查脚本工厂，调用时重建隔离状态。每个 Grant 的 `max_in_flight` 为 1 到 16，多个绑定共用该许可。允许 1 到 5000 毫秒的 `timeout_ms`，绑定只能收紧。输入预算 64 到 131072 字节，输出预算 2 到 131072 字节。`max_memory_bytes` 默认 2 MiB，可选 256 KiB 到 16 MiB。`max_instructions` 默认 100000，可选 100 到 10000000。

阶段内先暂存变更，完整成功才提交。输入非法、撤权或必需入口失败返回 503。可选入口显式使用 `failure_mode: open` 时，执行故障丢弃该入口结果并继续。配置内的 `extensions.revocations` 接受 `{workspace: platform, grant: allow-label}`，生效后该入口拒绝执行。制品文件变动触发重新验签，不能替换已经冻结的内容。

具备配置读取权限的管理员可使用 `GET /api/plugins` 查看本节点当前配置代、版本锁、授权、安装、引用、计划顺序以及调用、跳过、拒绝和故障计数。计数属于当前计划。主动诊断需在清单申请 `log.emit`，并在 Grant 的 `log_templates` 中批准模板 ID。`extensions.diagnostics.warn_on_err` 设定默认故障日志开关，安装和绑定可分别覆盖。日志受宿主输出范围和级别约束。

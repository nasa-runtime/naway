# 在独立进程中运行原生授权插件

业务团队可以交付签名的 Rust、C 或 C++ 动态库。Naway 管理预热、进程配额、换版、撤权和回收。插件只处理普通 HTTP 的 `authorize`，读取明确批准的主体和目标字段。网关保留身份验证、硬性权限检查和回源控制。加载业务库的程序是独立安装的 `naway-plugin-runner`。

## 准备节点

构建根目录的网关和独立运行器。两个可执行文件安装在同一受信目录。运行器必须由 root 持有，不能使用链接、组写、其他用户可写、setuid 或 setgid。保持部署文件只读，使用独立的无特权服务身份运行网关。容器构建可传入 `NAWAY_CARGO_FEATURES=native-plugins`，运行时还须指定非 root 用户、可写日志和 PID 文件位置。

```sh
cargo build --locked --release --bin naway --features native-plugins
cargo build --target-dir target --manifest-path sdk/rust/naway-plugin/Cargo.toml --no-default-features --features native-runner --bin naway-plugin-runner --locked --release
```

`native-local-v1` 支持 Linux AArch64、glibc、可用的 procfs、封印 memfd、父进程死亡通知、Landlock ABI 至少 3 和 seccomp。节点必须允许启用这些保护。运行器清空环境，关闭多余文件描述符，在调用业务库构造函数前限制文件访问和系统调用。业务进程不能创建子进程或发起外部网络连接。每进程最多 512 MiB 地址空间、16 个文件描述符和累计 120 秒 CPU 时间。部署方另行约束服务整体的资源。请只授信允许在同一绑定内跨请求复用内存的发布者。

在**最终安装位置**运行 `naway-plugin-runner --identity`。剥离符号或更换二进制后需重新核对摘要。将输出中的四项身份信息与节点许可合成配置目录里的 `naway-native.json`。以下占位值必须替换为实际内容，JSON 不展开环境变量。

```json
{
  "enabled": true,
  "target": "aarch64-unknown-linux-gnu",
  "runner": "naway-native-linux-gnu/1",
  "runner_digest": "sha256:<已批准的运行器摘要>",
  "isolation_profile": "native-local-v1",
  "publishers": {
    "team": "<与主配置相同的 Ed25519 Base64 公钥>"
  },
  "workspaces": {
    "platform": 8
  }
}
```

开关默认关闭。节点独立核对命名空间、公钥、工作区和运行器摘要。业务包及安装参数都不能选择可执行文件、目录、命令或环境变量。网关按已打开并校验的文件启动本代所有进程。变更节点文件会触发候选重建，校验失败时旧代继续服务。要立即终止某项业务授权，请用明确的撤权操作。仅删除运行器文件不能撤销正在使用的授权。

## 交付一个授权入口

把以下 `plugin.yaml` 与 `linux-arm64/libcatalog.so` 放在同一项目下。使用[发布工具](../sdk/rust/naway-plugin/README.md)打包和签名。共享对象应当只导出 [naway_plugin_v1](../sdk/rust/naway-plugin/include/naway_plugin_v1.h)，按 [Processor](../sdk/rust/naway-processor/README.md) 消息实现握手和裁决。选片按目标三元组精确匹配，平台依赖清单和可用的系统库见发布工具说明。

```yaml
apiVersion: naway.extensions/v1
kind: Plugin
metadata: { name: catalog-permission, version: "1.0.0" }
runtime:
  kind: native
  abi: naway.native/v1
  requires: [native.execute]
  protocol: naway.extensions.v1.Processor
  release: catalog-acl-r1
  targets:
    - { target: aarch64-unknown-linux-gnu, file: linux-arm64/libcatalog.so }
hooks:
  - phase: authorize
    entry: check
    protocols: [http]
    effects: [read_only]
    requires: [request.target.read, principal.read, authorization.decide]
    reads:
      principal: { mode: paths, paths: [/permissions] }
      target: [workspace, proxy, route, service, method, matched_path]
    reason_codes: [PERMISSION_REQUIRED]
```

`native.execute` 只批准受管装载。入口申请 `log.emit` 还需要使用 [naway.native/v2](../sdk/rust/naway-plugin/include/naway_plugin_v2.h)，声明和授权相同的诊断模板并协商 `diagnostics.batch.v1`。握手失败时不降级。无论采用哪种 ABI，授权库均不接收原始 Bearer。

## 合入已受保护的路由

沿用[认证示例](processor.md)中的 `team` 发布者、`verify` 认证、主体检查和 `books` 上游。将下面四个列表项分别**追加**到已有的 `extensions` 中。包摘要取自签名回执。管理员使用在线预检时，先让制品和授权单独生效，随后安装、绑定并启用。只登记或只安装不会运行库的构造函数。

```yaml
extensions:
  artifacts:
    - namespace: team
      plugin: catalog-permission@1.0.0
      artifact: "${ACL_ARTIFACT}"
      file: acl.nwp
  grants:
    - id: catalog-native
      workspace: platform
      artifact: "${ACL_ARTIFACT}"
      phase: authorize
      entry: check
      scope: { proxy: public, routes: [manual], methods: [GET] }
      capabilities: [native.execute, request.target.read, principal.read, authorization.decide]
      principal_read: { mode: paths, paths: [/permissions] }
      target_fields: [workspace, proxy, route, service, method, matched_path]
      prepare: { allow_describe: true }
      native: { isolation_profile: native-local-v1, max_workers: 2 }
      limits: { timeout_ms: 100, max_in_flight: 2, max_input_bytes: 8192, max_output_bytes: 4096 }
  installations:
    - id: catalog-acl
      workspace: platform
      namespace: team
      plugin: catalog-permission@1.0.0
      artifact: "${ACL_ARTIFACT}"
      grants: [catalog-native]
      native: { isolation_profile: native-local-v1, workers: 2 }
      config: {}
  bindings:
    - id: enforce
      workspace: platform
      installation: catalog-acl
      grant: catalog-native
      methods: [GET]
      phase: authorize
      entry: check
      order: 100
      failure_mode: closed
      timeout_ms: 100
```

在 `public` 的 `manual` 路由中保留原来的认证及授权，并将授权列表设为以下内容。

```yaml
plugins:
  authenticate: [{ binding: verify, enabled: true }]
  authorize:
    - { binding: check, enabled: true }
    - { binding: enforce, enabled: true }
```

如果这项裁决是不可移除的保护下限，再将 `protect-manual.required_bindings` 调整为 `[check, enforce]`。保持该策略的其他字段不变。用户必须同时通过主体检查和每项授权才能访问上游。

## 运行与处置

* 进程数按安装分配，范围为 1 到 16。同一安装下按工作区和绑定 ID 排序后均分给已启用的不同绑定，余数优先分配给排在前面的绑定。多条路由引用同一绑定共享该池。每个绑定至少一个进程。每份授权还限制跨安装合计进程数和并发调用数。
* 工作区单代总额由节点文件限定，节点单代最多 32 个进程。新旧代共用两倍单代上限。预热、重建、调用和排空均占名额，进程回收后才归还。完整预检需要允许无凭据握手，预热必须全部完成才能发布。
* 每个进程同时处理一个请求，不排队。明确拒绝返回 403。没有可用进程、授权失效、超时、退出或回包与调用不符时返回 503，不会重放原请求。取消和故障使进程退役，后台按退避时间重建并重新核对握手。换版和回滚重新选择精确的授权与切片。明确撤权同时终止旧代在途调用的提交资格。
* 插件中心的安装记录显示平台、ABI、运行器和切片摘要、工作区上限和系统依赖。路由执行详情显示实际握手时间、输入输出限额、诊断模式、空闲、在途、退役、退出及重建状态。安装材料就绪与进程握手分开显示。
* `native_approval_required` 表示当前准备所需授权尚未按完整内容生效。`runner_digest_mismatch` 要求核对最终安装的运行器。`isolation_unavailable` 要求检查平台、进程身份和内核保护。`native_workspace_capacity` 和 `native_grant_capacity` 分别提示工作区和单份授权的进程额度不足。

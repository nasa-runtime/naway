# Naway 独立插件工具

`naway-plugin` 从业务仓库读取 `plugin.yaml`，核对入口、参数合同和交付文件，生成可由安装方独立验签的单文件包。工具和网关可以共用 Rust 库。业务代码留在插件项目中，安装位置、授权与目标服务由部署方选择。

## 从一个响应头插件开始

在本目录运行 `cargo install --path . --locked`。以下命令要求工作目录可写，示例中的工程、密钥、包文件尚未创建。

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

Lua 源码返回一个接收 `ctx` 的函数。每次调用在独立工作进程内使用新的 Lua 状态，默认不提供文件、网络和动态装载。`ctx.status` 需要 `response.status.read`，`ctx.config` 是只读来源的局部副本，`ctx.null` 表示显式空值。`ctx.values` 保存每个获准头的完整值序列，`ctx.headers` 只保留单值字段。返回 `nil` 表示无变更，也可同时返回 `set_headers` 和 `outputs`。任一变更不合法，整个动作都不生效。

声明 `property.read` 或 `property.write` 后，可通过 `inputs`、`outputs` 将本地名称指向 `contracts` 中的文本枚举，如 `content/format@1`。输入从 `ctx.inputs` 读取，必需槽位逐项校验。声明 `log.emit` 与 `diagnostics` 后可以调用 `ctx.log.info("processed", {count = 1})`。第一个参数是已登记模板 ID，级别和全部字段需与模板一致。无效或超额诊断独立丢弃。

## 内容与可见范围

* 清单使用 `apiVersion: naway.extensions/v1` 和 `kind: Plugin`。新项目给出一个最小示例。相对路径只允许有界标识符组成的普通文件，工具只打包清单、声明的参数 Schema 和运行文件。样本、工程目录和未声明文件不进入包。
* `naway.package/v1` 使用紧凑 JSON，索引按逻辑路径排序，绑定命名空间、精确版本、文件角色、字节数与 SHA-256。签名覆盖该索引。验签时按外部提供的公钥检查原文，重建索引并比对每个文件。整个签名包最大 32 MiB。安装者还应核对版本、索引摘要、运行能力和授权。
* 参数与主体采用封闭对象，必须写出 `properties` 和 `additionalProperties: false`。支持有界同类数组、枚举、有限长度字符串、带上下界的整数、布尔与显式空值。禁止外部引用和隐式类型转换。包默认参数可部分填写，实例与绑定合并完成后检查必填项。
* `mode: paths` 按 JSON Pointer 授予叶子，数组作为一个整体。对象须用 `subtrees` 显式申请。只允许 `mode: full` 读取整个根对象。发布方声明读写意图，部署方独立批准。
* 结构检查不加载动态库、不执行 Lua，也不连接业务服务。`pending` 列出部署时需要继续核对的条件。远程服务的实际发布身份和节点运行能力须另行确认。

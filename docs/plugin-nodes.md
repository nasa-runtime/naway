# 在管理端核对各节点的插件

平台管理员可以从一个管理端区分“配置里有这个版本”和“这个启动实例正在使用哪个计划”。
`GET /api/plugins/nodes` 按本机明确配置的远端成员列出清单摘要，未上报的成员也占一行。
本机快照仍从[插件中心](plugins.md)读取。节点观察不能替代发布、补偿或释放收据。

## 配置管理连接

两端均需编译 `admin-grpc`。使用独立的双向 TLS 管理连接、明确的成员证书摘要及受信发行者。
接收端需有 `admin.auth.enabled`、管理监听、`receiver.nodes`、TLS 和 `receiver.issuer`。
每台上报节点都要配好 TLS、目标地址、TLS 域名和对应的 `targets[].issuer`。
在各自现有的管理配置中合并下面的开关，两侧默认均关闭。

管理端允许接收插件观察。

```yaml
admin:
  management:
    receiver:
      plugins: true
```

运行网关的节点允许向每个已配置且通过发行身份挑战的目标上报插件观察。

```yaml
admin:
  management:
    reporter:
      plugins: true
```

读取成员需要同时具有 `cluster/read` 和 `plugins/read`。只有本机存在已启用的接收端且调用方
拥有对应权限时，插件能力中的 `node_inventory` 才会开启。开启观察不会自动授予预检、执行和撤权能力。
为纯管理角色配置上报器不会使它成为接流节点。

## 如何判读

- `observed` 表示当前管理会话有一份新鲜的插件观察。按 `boot_id`、`generation` 和
  `evidence.sequence` 区分重启、换代与继续上报。序号只在同一管理会话内递增。
- `inventory_digest` 覆盖完整目录。比较实际路由和实例配置时使用 `plan_digest`，
  比较声明的发布者、授权和配置拒绝项时使用 `grants_digest`。动态撤权另有
  `revocations_digest` 和 `revocation_watermark`。同水位只表示记录数相同。
- `readiness_digest` 覆盖执行池、当前许可与排空引用。普通请求计数不参与摘要。
  `unavailable_bindings` 是启用但未具备执行条件的绑定数，多个路由共用同一绑定只计一次。
  `draining_bindings` 是仍有请求持有的旧执行槽位数。gRPC 客户端存在只证明节点完成过协商，
  实时依赖可用性仍需结合调用结果判断。
- `ready` 是节点整体的接流状态。按插件独立观察的绑定可用性和流量命中需要另行核对。
  `node_baseline` 只在节点能证明空闲动作基线时提供。其缺失不会把可用的运行观察变成已执行的收据。
- `unknown` 时不提供插件证据。常见原因包括等待上报、接收端或上报端停用、旧节点没有该能力、
  身份冲突、采样期间状态变化、报告过期或接收端不可用。不能据此认定实例不存在或已卸载。

使用接收端记录的 `observed_at_ms` 和 `expires_at_ms` 判断时效。管理心跳通常每两秒一次，
六秒未续报的证据失效。重新建立插件管理会话后必须收到新报告。观察期间有执行池换代、
旧引用排空或撤权变化时，节点会撤下不稳定的摘要，下一次稳定采样后再提供。
管理心跳不传插件参数、路径、调用方凭据或完整安装记录。

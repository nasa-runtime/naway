# 共享运行态永久域

共享事实和共享缓存通过后端保存的随机永久域识别同一权威，不从连接地址、凭据或节点名称推导。
Redis 地址别名指向同一物理目标时读取同一域；不同集合、缓存入口、路由和可信工作区归属各自定位。
普通启动、条件检查、事实提交、缓存失效和观察都不会创建域或为域续期。缺少域时共享动作不可用。

维护命令需要 `node-actions` feature，Redis 目标还需要 `redis-runtime`，Nacos 目标需要 `nacos-sdk`。
命令完整构建已有配置后退出，不自举配置、不占用节点 journal，也不开放管理或业务监听。
集群身份来自管理员明确指定的 `--runtime-domain-cluster`，必须与后续受管节点的永久集群一致。

## 只读状态与显式初始化

目标仅可选配置中的 `blacklist`、`interfaces` 或 `cache`，不能传入后端地址、物理键或文档位置。
事实集合必须已启用；缓存目标必须是当前配置里明确开启共享 L2 的精确入口与路由。

```sh
naway --config /data/naway/naway.yml \
  --runtime-domain-target blacklist --runtime-domain-cluster example-cluster \
  --runtime-domain-status
```

状态包含 `initialized`、`can_initialize`、`domain_id`、`group` 和 `expected`。
`expected` 是本次读取的固定目标、集群和后端状态令牌，不是写权限。
只有 `initialized=false` 且 `can_initialize=true` 才可初始化。
初始化之前，管理员必须停止该目标的全部业务写者和其它初始化者，并确认没有尚在途的维护写入。

```sh
naway --config /data/naway/naway.yml \
  --runtime-domain-target blacklist --runtime-domain-cluster example-cluster \
  --runtime-domain-init-expected <原状态中的完整SHA256> --runtime-domain-offline
```

成功后 `created=true`、`initialized=true`，`expected=null`；需要新状态时再执行只读命令。
已有域不能用该命令重置，状态令牌失配也不会重新生成请求或覆盖当前数据。
Redis 在单次原子操作中只创建缺失的控制键，不改变业务事实、缓存内容或失效代。
控制键永久保存，不允许附带过期时间；临时键、错误类型、畸形正文及异集群域均拒绝。

缓存目标使用相同命令，另加当前配置中的入口和路由：

```sh
naway --config /data/naway/naway.yml \
  --runtime-domain-target cache --runtime-domain-proxy public --runtime-domain-route catalog \
  --runtime-domain-cluster example-cluster --runtime-domain-status
```

初始化缓存域只建立执行权威，不代表已经执行缓存失效，也不生成新的 epoch 或计数。

## Nacos 读写者升级边界

Nacos 的域和原操作收据保存在同一事实文档的可选 `runtime_control` 字段，事实值仍保持 Base64 原文。
旧严格读者不认识该字段，会拒绝文档；必须先停止或升级该集合的全部读写者，不能混合运行。
全部读写者同时配置：

```yaml
runtime_state:
  store:
    backend: nacos
    nacos:
      require_existing: true
      # 其余连接和文档配置沿用该实际集合。
```

`require_existing` 默认关闭，以保留普通集合原有启动方式。旧制品不识别这个配置键，会拒绝配置。
共享域要求显式开启；关闭时不能取得共享域检查、事务写入、只读观察或域维护资格。
开启后，普通事实写入和 watch 遇到缺失文档直接拒绝，不能使用非原子的首次发布重新创建。
该字段属于实际后端装配条件，改变它需要重建后端。

初始化只对已经存在的有效事实文档执行一次 MD5 CAS，保留全部原事实并递增 revision。
Nacos SDK 的首次发布不保证原子“仅创建”，因此维护命令也不会创建缺失文档。
若集合尚不存在，管理员应在全体写者停止时，通过 Nacos 自身管理入口由唯一操作者建立
`{"schema_version":1,"revision":0,"entries":{}}`，确认实际目标和正文后再读取维护状态。
已有集合应先备份，不能用空文档覆盖。

Nacos 初始化命令除原状态令牌和离线声明外，还必须携带 `--runtime-domain-nacos-upgraded`，
明确确认全部读写者均已支持控制字段并开启 `require_existing=true`。
文档修改、版本溢出、体积超限或 CAS 冲突都拒绝写入；不会将独立辅助文档解释为跨文档原子事务。

维护写入发生传输错误时，结果可能未知。保持原集群和目标，使用只读状态确认实际域，不能删除控制键、
删除事实文档或改用另一集群来重复初始化。已存在的永久域和原收据必须保留。

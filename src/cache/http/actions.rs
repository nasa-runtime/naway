//! 受管共享失效使用真实永久域与原操作收据，观察者只读代号并发布本机已知状态。

use super::{
    cache_scope, generation_redis_key, CurrentGeneration, Generation, HttpCacheBackend,
    HttpCachePolicy, HttpCacheRuntime, CACHE_GENERATION_TTL,
};
use crate::{
    control::runtime_actions::{
        command::{EffectRole, Intent},
        input::{decimal, Action},
        shared::{operation, Authority, Effect, Receipt},
    },
    runtime::state::actions::{decode_control, facts::AuthorityCheck, metadata_key, Control},
};
use anyhow::{ensure, Context, Result};
use std::sync::Arc;

pub(crate) struct Target {
    runtime: Arc<HttpCacheRuntime>,
    proxy: String,
    route: String,
    namespace: Option<String>,
}

pub(crate) struct Applied {
    pub(crate) receipt: Receipt,
    pub(crate) committed: bool,
}

struct Raw {
    control: Control,
    bytes: String,
    epoch: Option<String>,
    sequence: Option<String>,
}

impl Raw {
    /// 业务作用：解析同一Redis决定中的完整缓存代，缺少任一伴随键都不能拼出旧域的初始计数。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：完整且精确的代号，或伴随键不全的缺席；畸形值拒绝。
    fn generation(&self) -> Result<Option<Generation>> {
        match (&self.epoch, &self.sequence) {
            (Some(epoch), Some(sequence)) => {
                let value = Generation {
                    epoch: epoch.clone(),
                    sequence: decimal(sequence)?,
                };
                value.validate()?;
                Ok(Some(value))
            }
            _ => Ok(None),
        }
    }

    /// 业务作用：只接受实际同域中原写者提交的完整缓存收据，另一次失效不能替代本次结果。
    ///
    /// 参数说明：
    /// - `intent`：冻结原动作及写者责任的意图。
    ///
    /// 返回：原缓存效果收据；缺席、异域、错误写者或另一操作拒绝。
    fn receipt(&self, intent: &Intent) -> Result<Receipt> {
        let receipt = self
            .control
            .receipt
            .as_ref()
            .context("runtime original shared cache receipt absent")?;
        receipt.validate(intent, &self.control.authority)?;
        let cache_receipt = match receipt.effect {
            Effect::Cache {
                ..
            } => true,
            Effect::Fact => false,
        };
        ensure!(cache_receipt, "runtime cache receipt kind differs");
        Ok(receipt.clone())
    }

    /// 业务作用：将原已知提交与同次读取的当前代一起核对，计数回退或缺代不能成为本机观察成功。
    ///
    /// 参数说明：
    /// - `intent`：原固定动作与共享责任。
    ///
    /// 返回：原完整收据和当前可用代；原域已退场时采用新随机域，原同域计数不得低于已提交收据。
    fn observation(&self, intent: &Intent) -> Result<(Receipt, Generation)> {
        let receipt = self.receipt(intent)?;
        let current = self
            .generation()?
            .context("runtime cache current generation absent")?;
        let original = receipt_generation(&receipt)?;
        ensure!(
            current.epoch != original.epoch || current.sequence >= original.sequence,
            "runtime cache generation regressed below original receipt"
        );
        Ok((receipt, current))
    }
}

impl Target {
    /// 业务作用：只从实际已装配Redis连接构造共享目标，固定路由和归属决定物理键。
    ///
    /// 参数说明：
    /// - `runtime`：当前发布实例实际持有的缓存后端代。
    /// - `proxy`：固定入口身份。
    /// - `route`：固定路由身份。
    /// - `namespace`：可信归属目录冻结的隔离域。
    ///
    /// 返回：共享目标；未装配Redis时为空，不从URL推断共享能力。
    pub(crate) fn new(
        runtime: Arc<HttpCacheRuntime>,
        proxy: &str,
        route: &str,
        namespace: Option<String>,
    ) -> Option<Self> {
        runtime.is_shared().then(|| Self {
            runtime,
            proxy: proxy.into(),
            route: route.into(),
            namespace,
        })
    }

    /// 业务作用：取得冻结后端真实连接与代号键，客户端namespace不被误当自动业务前缀。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一实际Redis连接与原生generation物理键；关闭态拒绝。
    pub(crate) fn backend(&self) -> Result<(&Arc<nasa::redis::RedisClient>, String)> {
        let HttpCacheBackend::Redis {
            client,
            prefix,
            ..
        } = &self.runtime.backend
        else {
            anyhow::bail!("runtime shared cache backend unavailable")
        };
        let scope = cache_scope(&self.proxy, &self.route, self.namespace.as_deref());
        Ok((client, generation_redis_key(prefix, &scope)))
    }

    /// 业务作用：阻止同一受控目标被借给另一入口或路由，不接受外部传入后端定位。
    ///
    /// 参数说明：
    /// - `intent`：完整签名的原业务意图。
    ///
    /// 返回：原动作与冻结目标一致时成功；非缓存或目标不一致拒绝。
    fn validate(&self, intent: &Intent) -> Result<()> {
        intent.validate()?;
        let Action::CacheInvalidate {
            proxy,
            route,
        } = &intent.action
        else {
            anyhow::bail!("runtime cache action required")
        };
        ensure!(
            proxy == &self.proxy && route == &self.route,
            "runtime cache native target differs"
        );
        Ok(())
    }

    /// 业务作用：有界原子读取永久控制记录与两个代号键，条件检查和观察均不建立或续期权威。
    ///
    /// 参数说明：
    /// - `cluster`：节点永久基线与真实发行者确认的原集群。
    ///
    /// 返回：已初始化的完整原始状态或缺席；错型、临时域、坏值、异集群及传输失败拒绝。
    async fn read(&self, cluster: &str) -> Result<Option<Raw>> {
        let (client, key) = self.backend()?;
        let metadata = metadata_key(&key)?;
        let epoch_key = format!("{key}:epoch");
        let values: Vec<Option<String>> = client
            .eval(
                include_str!("../redis/runtime_snapshot.lua"),
                &[&metadata, &key, &epoch_key],
                &[],
            )
            .await?;
        if values.is_empty() {
            return Ok(None);
        }
        ensure!(values.len() == 3, "runtime cache snapshot response differs");
        let mut values = values.into_iter();
        let bytes = values
            .next()
            .flatten()
            .context("runtime shared cache control absent")?;
        let control = decode_control(bytes.as_bytes(), cluster)?;
        if let Some(receipt) = &control.receipt {
            let cache_receipt = match receipt.effect {
                Effect::Cache {
                    ..
                } => true,
                Effect::Fact => false,
            };
            ensure!(cache_receipt, "runtime cache control receipt kind differs");
        }
        let raw = Raw {
            control,
            bytes,
            epoch: values.next().flatten(),
            sequence: values.next().flatten(),
        };
        raw.generation()?;
        Ok(Some(raw))
    }

    /// 业务作用：只读取已经显式初始化的真实共享域，地址别名或客户端凭据不产生第二个写者。
    ///
    /// 参数说明：
    /// - `cluster`：受信原集群。
    ///
    /// 返回：永久域或尚未初始化；读取失败不降级为本机失效。
    pub(crate) async fn authority(&self, cluster: &str) -> Result<Option<Authority>> {
        Ok(self.read(cluster).await?.map(|raw| raw.control.authority))
    }

    /// 业务作用：在进入观察者责任之前确认原写者收据，不能用同计数的另一随机域冒充已执行。
    ///
    /// 参数说明：
    /// - `intent`：同一原操作及唯一写者。
    /// - `check`：原工作当前资格的复验门。
    ///
    /// 返回：原完整缓存收据；缺席、异域或失权拒绝，不清L1或续期L2。
    pub(crate) async fn receipt(&self, intent: &Intent, check: &AuthorityCheck) -> Result<Receipt> {
        self.validate(intent)?;
        check()?;
        let raw = self
            .read(&intent.target.baseline.cluster_id)
            .await?
            .context("runtime shared cache domain absent")?;
        // 读取等待不能延长原会话；原收据只供本次原操作使用，不授予新的写入资格。
        check()?;
        Ok(raw.observation(intent)?.0)
    }

    /// 业务作用：在同槽原子决定中推进一次实际L2代号并保存原收据，未知回复不会自动重发。
    ///
    /// 参数说明：
    /// - `intent`：原指定共享写者的完整意图。
    /// - `check`：持实际工作许可的当前资格。
    ///
    /// 返回：首次提交或原已知收据；冲突、缺域、溢出和传输未知均失败，不回绕计数或改选写者。
    pub(crate) async fn commit(&self, intent: &Intent, check: &AuthorityCheck) -> Result<Applied> {
        self.validate(intent)?;
        let shared_writer = matches!(&intent.target.effect, EffectRole::SharedWriter { .. });
        ensure!(shared_writer, "runtime shared cache writer required");
        check()?;
        let raw = self
            .read(&intent.target.baseline.cluster_id)
            .await?
            .context("runtime shared cache domain absent")?;
        check()?;
        let group = raw
            .control
            .authority
            .group(&intent.target.baseline.cluster_id)?;
        ensure!(
            matches!(&intent.target.effect, EffectRole::SharedWriter {
    group: expected,
} if expected == &group),
            "runtime cache original authority differs"
        );
        let original = operation(intent)?;
        if raw
            .control
            .receipt
            .as_ref()
            .is_some_and(|receipt| receipt.operation_sha256 == original)
        {
            return Ok(Applied {
                receipt: raw.receipt(intent)?,
                committed: false,
            });
        }
        let next = match raw.generation()? {
            Some(current) => Generation {
                epoch: current.epoch,
                sequence: current
                    .sequence
                    .checked_add(1)
                    .filter(|value| *value <= i64::MAX as u64)
                    .context("runtime shared cache generation exhausted")?,
            },
            None => {
                let mut random = [0u8; 16];
                getrandom::getrandom(&mut random)
                    .map_err(|_| anyhow::anyhow!("runtime cache generation entropy unavailable"))?;
                let epoch: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
                ensure!(
                    raw.epoch.as_ref() != Some(&epoch),
                    "runtime cache epoch collision"
                );
                Generation {
                    epoch,
                    sequence: 1,
                }
            }
        };
        next.validate()?;
        let receipt = Receipt {
            schema: 1,
            group,
            operation_sha256: original,
            writer: intent.target.node_id.clone(),
            effect: Effect::Cache {
                epoch: next.epoch.clone(),
                generation: next.sequence.to_string(),
            },
        };
        receipt.validate(intent, &raw.control.authority)?;
        let next_control = Control {
            schema: 1,
            authority: raw.control.authority,
            receipt: Some(receipt.clone()),
        };
        let (client, key) = self.backend()?;
        let metadata = metadata_key(&key)?;
        let epoch_key = format!("{key}:epoch");
        let encoded = serde_json::to_string(&next_control)?;
        ensure!(
            encoded.len() <= 16 * 1024,
            "runtime cache control exceeds limit"
        );
        let sequence = next.sequence.to_string();
        let ttl = CACHE_GENERATION_TTL.as_millis().to_string();
        // 完整原控制正文和代号伴随键都须仍匹配；先完成全部校验再提交，不能先推进再另写收据。
        check()?;
        let committed: u64 = client
            .eval(
                include_str!("../redis/runtime_commit.lua"),
                &[&metadata, &key, &epoch_key],
                &[
                    &raw.bytes,
                    &encoded,
                    raw.epoch.as_deref().unwrap_or(""),
                    raw.sequence.as_deref().unwrap_or(""),
                    &next.epoch,
                    &sequence,
                    &ttl,
                ],
            )
            .await?;
        ensure!(committed == 1, "runtime cache original snapshot changed");
        // 服务端已经确认原提交，随后失权由调用方记录本机未观察，不能在此丢失已知共享收据。
        Ok(Applied {
            receipt,
            committed: true,
        })
    }

    /// 业务作用：只在首次已知提交后发送原生失效提示，观察者和原收据回读不产生第二次广播。
    ///
    /// 参数说明：
    /// - `intent`：原动作与唯一写者。
    /// - `receipt`：实际提交返回的原收据。
    /// - `check`：当前工作资格。
    ///
    /// 返回：提示已交给原后端；失权或通知失败不撤销已知共享提交。
    pub(crate) async fn announce(
        &self,
        intent: &Intent,
        receipt: &Receipt,
        check: &AuthorityCheck,
    ) -> Result<()> {
        self.validate(intent)?;
        let shared_writer = matches!(&intent.target.effect, EffectRole::SharedWriter { .. });
        ensure!(shared_writer, "runtime shared cache writer required");
        ensure!(
            receipt.schema == 1
                && matches!(&intent.target.effect, EffectRole::SharedWriter {
    group,
} if group == &receipt.group)
                && receipt.writer == intent.target.node_id
                && receipt.operation_sha256 == operation(intent)?,
            "runtime cache notification original receipt differs"
        );
        let generation = receipt_generation(receipt)?;
        check()?;
        self.runtime
            .publish_invalidation(
                &self.proxy,
                &self.route,
                self.namespace.as_deref(),
                &generation,
            )
            .await
    }

    /// 业务作用：只读实际原收据和当前代后校准本机L1，较新的本机表示不能被迟到观察重复清理。
    ///
    /// 参数说明：
    /// - `policy`：原配置的精确路由缓存。
    /// - `intent`：同一原操作及写者责任。
    /// - `check`：当前发布资格复验。
    ///
    /// 返回：原收据与本机单向校准均成立；坏值、缺代、换域竞争或失权拒绝，不续期或修改共享键。
    pub(crate) async fn observe(
        &self,
        policy: &HttpCachePolicy,
        intent: &Intent,
        check: &AuthorityCheck,
    ) -> Result<Receipt> {
        self.validate(intent)?;
        ensure!(policy.l2_enabled(), "runtime shared cache policy required");
        check()?;
        let observed = policy.generation.load_full();
        let raw = self
            .read(&intent.target.baseline.cluster_id)
            .await?
            .context("runtime cache domain absent")?;
        check()?;
        let (receipt, current) = raw.observation(intent)?;
        // 已取得的共享证据不能延长本机发布权；只在原观察身份或同域前进时发布，已有更新代不回退。
        check()?;
        ensure!(
            publish(policy, &observed, current),
            "runtime cache local generation changed"
        );
        Ok(receipt)
    }
}

/// 业务作用：将实际缓存收据转换为精确原生代号，字符串计数不经浮点数处理。
///
/// 参数说明：
/// - `receipt`：已经与原意图核对的实际后端收据。
///
/// 返回：完整有效的正代号；事实收据或畸形代号拒绝。
fn receipt_generation(receipt: &Receipt) -> Result<Generation> {
    let Effect::Cache {
        epoch,
        generation,
    } = &receipt.effect
    else {
        anyhow::bail!("runtime cache receipt required")
    };
    let value = Generation {
        epoch: epoch.clone(),
        sequence: decimal(generation)?,
    };
    value.validate()?;
    ensure!(value.sequence > 0, "runtime cache receipt sequence absent");
    Ok(value)
}

/// 业务作用：单向发布真实共享代，已观察到同代或更新计数时保留后来回填，不再次清L1。
///
/// 参数说明：
/// - `policy`：原配置中的同一路由缓存。
/// - `observed`：开始读取前保留的本机发布身份。
/// - `generation`：实际Redis同次读取的完整代号。
///
/// 返回：原代已不可达时为真；并发换域时为假，不覆盖或清理较新发布。
fn publish(
    policy: &HttpCachePolicy,
    observed: &Arc<CurrentGeneration>,
    generation: Generation,
) -> bool {
    let next = Arc::new(CurrentGeneration {
        value: Some(generation),
    });
    let desired = next.value.as_ref().expect("runtime validated generation");
    let mut current = policy.generation.load_full();
    loop {
        if current
            .value
            .as_ref()
            .is_some_and(|value| value.epoch == desired.epoch && value.sequence >= desired.sequence)
        {
            return true;
        }
        let same_domain_advance = current
            .value
            .as_ref()
            .is_some_and(|value| value.epoch == desired.epoch && value.sequence < desired.sequence);
        if !Arc::ptr_eq(&current, observed) && !same_domain_advance {
            // 等待期间已换域，较早读取不能以旧观察资格撤销另一发布者的当前表示。
            return false;
        }
        let previous = policy.generation.compare_and_swap(&current, next.clone());
        if Arc::ptr_eq(&previous, &current) {
            policy.invalidate_all();
            return true;
        }
        current = Arc::clone(&previous);
    }
}

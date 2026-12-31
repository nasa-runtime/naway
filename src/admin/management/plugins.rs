//! 插件管理观察独立于执行与撤权许可。节点身份和接收时间以现有双向认证管理会话为准。

pub(super) mod node;

use super::protocol::{NodeBaseline, PluginEvidence};
use crate::extensions::platform::Evidence;
use nasa::grpc::Status;
use serde_json::{json, Value};
use std::sync::Arc;

pub(super) const MAX_BYTES: usize = 512 * 1024;
pub(super) const CHUNK: usize = 24 * 1024;

/// 业务作用：把一次清单观察的目录能力、数量和摘要纳入签名请求与分页匹配条件。
///
/// 参数说明:
/// - `proof`：当前报告中已经验长的插件证据。
///
/// 返回：固定长度的证据指纹，不含实时调用次数或心跳序号。
pub(super) fn fingerprint(proof: &PluginEvidence) -> [u8; 32] {
    use nasa::grpc::codegen::prost::Message;
    use sha2::{Digest, Sha256};
    // 轨迹采用独立签名用途，协商位不能改变只识别目录的接收端计算出的清单指纹。
    let mut directory = proof.clone();
    directory.trace_query = false;
    Sha256::digest(directory.encode_to_vec()).into()
}

#[derive(Clone, Default)]
pub(in crate::admin) struct Observation {
    pub(super) evidence: Option<Arc<PluginEvidence>>,
    pub(super) supported: bool,
    pub(super) enabled: bool,
    pub(super) sequence: u64,
}

/// 业务作用：把已复核的同代摘要和本机运行能力投影到固定大小的管理心跳。
/// 参数说明:
/// - `value`：只从当前接流快照取得的清单证据。
/// - `plan`：同一配置代实际开启的报告和命令能力。
///
/// 返回：不含参数原文、服务地址、文件路径或管理凭据的节点摘要。
pub(super) fn encode(value: Evidence, plan: &super::Plan) -> PluginEvidence {
    #[cfg(feature = "native-plugins")]
    let native = naway_plugin::native::supported();
    #[cfg(not(feature = "native-plugins"))]
    let native = false;
    PluginEvidence {
        schema: 1,
        unified: value.unified,
        inventory_sha256: value.inventory.to_vec(),
        plan_sha256: value.plan.to_vec(),
        grants_sha256: value.grants.to_vec(),
        readiness_sha256: value.readiness.to_vec(),
        revocations_sha256: value.revocations.to_vec(),
        revocation_watermark: value.watermark,
        installations: value.installations,
        bindings: value.bindings,
        routes: value.routes,
        unavailable: value.unavailable,
        draining: value.draining,
        lua: cfg!(feature = "lua-scripts"),
        grpc: cfg!(feature = "plugin-processor"),
        native,
        native_compiled: cfg!(feature = "native-plugins"),
        inventory_query: true,
        trace_query: plan.report_plugins && value.unified,
        preview: plan.report_plugins && plan.previews_enabled && value.unified,
        execution: cfg!(feature = "node-actions")
            && plan.report_plugins
            && plan.previews_enabled
            && plan.actions_enabled
            && value.unified,
        revocation: false,
    }
}

impl Observation {
    /// 业务作用：为插件提案提取同一报告内的稳定配置身份，避免把就绪计数或心跳序号当作配置版本。
    /// 参数说明: 无。
    /// 返回：只有显式上报且支持逐节点预检的统一目录才有可冻结的原修订。
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub(in crate::admin) fn revision(&self) -> Option<[u8; 32]> {
        let value = self.evidence.as_deref()?;
        if !self.enabled || !self.supported || !value.unified || !value.preview {
            return None;
        }
        Some(crate::extensions::platform::revision(
            &value.inventory_sha256,
            &value.plan_sha256,
            &value.grants_sha256,
            &value.revocations_sha256,
            value.revocation_watermark,
        ))
    }

    /// 业务作用：为分批发布读取有执行能力且启用绑定全部可用的节点修订，缺席不能解释为就绪。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：同一报告包含完整执行资格且没有不可用绑定时给出当前计划身份。
    #[cfg(all(feature = "node-actions", feature = "admin-operations-workflow-pgsql"))]
    pub(in crate::admin) fn ready_revision(&self) -> Option<[u8; 32]> {
        let value = self.evidence.as_deref()?;
        if !value.execution || value.unavailable != 0 {
            return None;
        }
        self.revision()
    }

    /// 业务作用：在接收端提交报告序号前验证证据边界，阻止残缺摘要或错配基线覆盖可用观察。
    /// 参数说明:
    /// - `node`：本次经管理身份校验的数据面节点事实。
    /// - `report`：待校验的节点报告，基线与插件证据须来自同一次采样。
    /// - `receiver`：此接收端是否获准保留插件清单。
    ///
    /// 返回：合法时给出该次报告的专用观察，禁用接收时不保留证据，格式或能力矛盾时拒收整份报告。
    pub(super) fn decode(
        node: &crate::admin::cluster::facts::Facts,
        report: &super::protocol::ReportRequest,
        receiver: bool,
    ) -> Result<Self, Status> {
        let enabled = report.plugins_enabled;
        let supported = report.plugins_supported;
        let proof = report.plugins.as_ref();
        // 管理角色没有接流快照。存在基线时必须绑定本次报告，不能借用前一份计划摘要。
        if enabled && (!supported || node.mode == "admin")
            || proof.is_some() && (!enabled || node.config_version == 0)
            || report
                .node_baseline
                .as_ref()
                .is_some_and(|base: &NodeBaseline| {
                    base.plugin_plan_sha256.as_slice()
                        != proof.map_or(&[][..], |p| p.plan_sha256.as_slice())
                })
        {
            return Err(Status::invalid_argument(
                "invalid plugin observation binding",
            ));
        }
        if let Some(value) = proof {
            if value.schema != 1
                || value.trace_query && (!value.inventory_query || !value.unified)
                || value.native && !value.native_compiled
                || value.installations > 512
                || value.bindings > 2048
                || value.routes > 4096
                || value.unavailable > value.bindings
                || !value.unified
                    && (value.installations != 0 || value.routes != 0 || value.bindings != 0)
                || [
                    &value.inventory_sha256,
                    &value.plan_sha256,
                    &value.grants_sha256,
                    &value.readiness_sha256,
                    &value.revocations_sha256,
                ]
                .iter()
                .any(|digest| digest.len() != 32)
            {
                return Err(Status::invalid_argument("invalid plugin evidence"));
            }
        }
        Ok(Self {
            supported,
            enabled,
            sequence: report.sequence,
            evidence: proof.filter(|_| receiver).cloned().map(Arc::new),
        })
    }

    /// 业务作用：将已经通过新鲜度检查的节点证据转成只读清单，不把观察当成发布收据。
    /// 参数说明: 无。
    /// 返回：本次报告序号、完整摘要和能力。历史节点、停用或证据缺口分别给出不可用原因。
    pub(in crate::admin) fn describe(&self) -> Result<Value, &'static str> {
        if !self.supported {
            return Err("unsupported");
        }
        if !self.enabled {
            return Err("reporter_disabled");
        }
        let value = self.evidence.as_deref().ok_or("evidence_unavailable")?;
        Ok(json!({
            "sequence":self.sequence.to_string(),
            "unified":value.unified,
            "inventory_digest":digest(&value.inventory_sha256),
            "plan_digest":digest(&value.plan_sha256),
            "grants_digest":digest(&value.grants_sha256),
            "readiness_digest":digest(&value.readiness_sha256),
            "revocations_digest":digest(&value.revocations_sha256),
            "revocation_watermark":value.revocation_watermark.to_string(),
            "installations":value.installations,
            "bindings":value.bindings,
            "routes":value.routes,
            "unavailable_bindings":value.unavailable,
            "draining_bindings":value.draining,
            "capabilities":{
                "lua":value.lua,"grpc":value.grpc,"native":value.native,
                "native_compiled":value.native_compiled,"inventory_query":value.inventory_query,
                "trace_query":value.trace_query,
                "preview":value.preview,"execution":value.execution,"revocation":value.revocation
            }
        }))
    }
}

/// 业务作用：采用与本地插件目录相同的摘要表示，便于完整比较不同节点的计划。
/// 参数说明:
/// - `bytes`：管理报告中已验长的 SHA-256 字节。
///
/// 返回：带算法前缀的小写十六进制摘要。
fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::from("sha256:");
    for byte in bytes {
        write!(text, "{byte:02x}").expect("digest text");
    }
    text
}

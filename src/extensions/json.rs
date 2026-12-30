//! 共用的消息结构门禁。处理器主体和 WebSocket 载荷都必须在检查重复键之后才交给业务 Schema。

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;

/// 业务作用：在同一次解析中限制结构深度、节点总数和键唯一性。
///
/// 参数说明:
/// - `bytes`：已通过入口长度检查的完整 JSON 字节。
///
/// 返回：只包含一个根值的唯一 JSON 树，重复键、超限和尾随内容都会失败。
pub(crate) fn decode(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = Seed {
        depth: 0,
        nodes: &mut 0,
    }
    .deserialize(&mut decoder)?;
    decoder.end()?;
    Ok(value)
}

struct Seed<'a> {
    depth: usize,
    nodes: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    /// 业务作用：在进入下一JSON值前扣除结构预算，不依赖递归完成后再计数。
    ///
    /// 参数说明：
    /// - `decoder`：当前完整载荷的反序列化器。
    ///
    /// 返回：有限结构的下一值；深度或节点超界立即拒绝。
    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        *self.nodes += 1;
        if self.depth > 32 || *self.nodes > 4096 {
            return Err(D::Error::custom("message JSON structure exceeds budget"));
        }
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    /// 业务作用：为消息拒绝提供固定错误类型，不在错误中回显原始载荷。
    ///
    /// 参数说明：
    /// - `out`：错误描述输出。
    ///
    /// 返回：固定JSON类型说明。
    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("bounded message JSON")
    }
    /// 业务作用：保留布尔类型，供Schema按原始语义判断。
    ///
    /// 参数说明：
    /// - `value`：已经解析的布尔值。
    ///
    /// 返回：相同布尔值，不转换为字符串。
    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    /// 业务作用：保留有符号整数精度，避免Schema边界因浮点转换改变。
    ///
    /// 参数说明：
    /// - `value`：已经解析的有符号整数。
    ///
    /// 返回：精确整数值。
    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    /// 业务作用：保留无符号整数精度，避免大数被错误收敛。
    ///
    /// 参数说明：
    /// - `value`：已经解析的无符号整数。
    ///
    /// 返回：精确整数值。
    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    /// 业务作用：只接收JSON能够表达的有限浮点值，不让无穷数绕过约束。
    ///
    /// 参数说明：
    /// - `value`：已经解析的浮点值。
    ///
    /// 返回：有限数或固定错误。
    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }
    /// 业务作用：为跨工作任务持有字符串取得唯一所有权，不保留请求缓冲的悬空借用。
    ///
    /// 参数说明：
    /// - `value`：已解码的JSON字符串。
    ///
    /// 返回：拥有字节的字符串值。
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }
    /// 业务作用：直接移交反序列化器已经拥有的字符串，避免第二次复制。
    ///
    /// 参数说明：
    /// - `value`：已经拥有字节的JSON字符串。
    ///
    /// 返回：复用同一分配的字符串值。
    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }
    /// 业务作用：保留显式null与缺失字段的区别，供Schema作准确判断。
    ///
    /// 参数说明: 无。
    ///
    /// 返回：显式JSON null。
    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    /// 业务作用：在逐项结构预算内接收数组，不按对端声明提前分配巨大集合。
    ///
    /// 参数说明：
    /// - `sequence`：当前数组的顺序读取入口。
    ///
    /// 返回：原顺序数组；任一子值越界使整个消息拒绝。
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(Seed {
            depth: self.depth + 1,
            nodes: self.nodes,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    /// 业务作用：拒绝解码后重复的字段名，原始消息不能在网关和业务端形成首值/末值分歧。
    ///
    /// 参数说明：
    /// - `object`：当前对象的键值读取入口。
    ///
    /// 返回：唯一字段映射；重复、超界或畸形使整个消息拒绝。
    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(A::Error::custom("duplicate message JSON field"));
            }
            let value = object.next_value_seed(Seed {
                depth: self.depth + 1,
                nodes: self.nodes,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

#ifndef NAWAY_PLUGIN_V2_H
#define NAWAY_PLUGIN_V2_H
#include "naway_plugin_v1.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    NW_INVOKE_DIAGNOSTIC = 3
};

/**
 * 业务作用：为批准诊断信封的安装提供独立符号，未协商诊断时只接收基础消息。
 *
 * 参数说明:
 * - op：握手、基础调用或 NW_INVOKE_DIAGNOSTIC。
 * - input：同步借用的只读消息，诊断调用为 DiagnosticInvocation。
 * - input_len：完整消息的字节数。
 * - output：由调用方独占的写入区，诊断调用只写入 DiagnosticReply。
 * - output_cap：包含诊断和裁决的总字节上限。
 * - written：实际写入长度，失败时必须为零。
 *
 * 返回：成功写入完整回复时返回 NW_OK，异常在入口内转换为 NW_INTERNAL。
 */
NW_EXPORT int32_t NW_CALL naway_plugin_v2(
    uint32_t op, const uint8_t *input, uint32_t input_len,
    uint8_t *output, uint32_t output_cap, uint32_t *written
) NW_NOTHROW;

#ifdef __cplusplus
}
#endif
#endif

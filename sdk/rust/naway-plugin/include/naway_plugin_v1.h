#ifndef NAWAY_PLUGIN_V1_H
#define NAWAY_PLUGIN_V1_H
#include <stdint.h>

#if defined(_WIN32)
# define NW_EXPORT __declspec(dllexport)
# define NW_CALL __cdecl
#else
# define NW_EXPORT __attribute__((visibility("default")))
# define NW_CALL
#endif
#ifdef __cplusplus
# define NW_NOTHROW noexcept
extern "C" {
#else
# define NW_NOTHROW
#endif

enum {
    NW_DESCRIBE = 1,
    NW_INVOKE = 2
};
enum {
    NW_OK = 0,
    NW_BAD_INPUT = 1,
    NW_OUTPUT_LIMIT = 2,
    NW_UNSUPPORTED = 3,
    NW_INTERNAL = 4
};

/**
 * 业务作用：在一次同步借用内完成握手或入口裁决，禁止保存指针或跨边界展开异常。
 *
 * 参数说明:
 * - op：NW_DESCRIBE 或 NW_INVOKE。
 * - input：只读的单个 protobuf 消息。
 * - input_len：可读字节数。
 * - output：由调用方独占的写入区。
 * - output_cap：写入区的字节上限。
 * - written：实际写入长度，失败时必须为零。
 *
 * 返回：NW_OK 表示已经写入一份完整的非空回复，是否放行由回复中的业务裁决决定。
 */
NW_EXPORT int32_t NW_CALL naway_plugin_v1(
    uint32_t op, const uint8_t *input, uint32_t input_len,
    uint8_t *output, uint32_t output_cap, uint32_t *written
) NW_NOTHROW;

#ifdef __cplusplus
}
#endif
#endif

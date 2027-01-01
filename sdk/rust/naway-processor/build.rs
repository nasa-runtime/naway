/// 业务作用：让远端服务和网关从同一份描述生成类型与线格式校验依据。
///
/// 参数说明: 无。
///
/// 返回：生成消息、描述集和启用的服务接口，缺少协议或工具时终止构建。
fn main() {
    let sources = [
        "proto/processor-v1.proto",
        "proto/processor-lookup-v1.proto",
        "proto/sentinel-rate-v1.proto",
        "proto/processor-headers-v1.proto",
        "proto/processor-diagnostics-v1.proto",
    ];
    for path in sources {
        println!("cargo:rerun-if-changed={path}");
    }
    let mut config = prost_build::Config::new();
    config
        .enable_type_names()
        .protoc_executable(protoc_bin_vendored::protoc_bin_path().expect("处理器协议生成器不可用"));
    tonic_prost_build::configure()
        .build_server(cfg!(feature = "server"))
        .build_client(false)
        .codec_path("crate::wire::CheckedCodec")
        .file_descriptor_set_path(
            std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("未配置生成目录"))
                .join("processor.bin"),
        )
        .compile_with_config(config, &sources, &["proto"])
        .expect("处理器协议必须完整生成");
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/trincaro/state/consumer/v1/consumer.proto");
    let mut prost = prost_build::Config::new();
    prost.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos_with_config(
            prost,
            &["proto/trincaro/state/consumer/v1/consumer.proto"],
            &["proto"],
        )?;
    if std::env::var_os("CARGO_FEATURE_AUTHORITY_REDB").is_some() {
        use tonic_build::manual::{Builder, Method, Service};
        for (package, service_name, routes) in [
            (
                "trincaro.state.d1f.v1",
                "Effects",
                &[("submit", "Submit"), ("reconcile", "Reconcile")][..],
            ),
            (
                "trincaro.state.d1f.lifecycle.v1",
                "Lifecycle",
                &[
                    ("status", "Status"),
                    ("acknowledge_effect", "AcknowledgeEffect"),
                    ("seal_through", "SealThrough"),
                    ("retire_through", "RetireThrough"),
                    ("advance_generation", "AdvanceGeneration"),
                ][..],
            ),
        ] {
            let mut service = Service::builder().package(package).name(service_name);
            for &(name, route) in routes {
                // Inspect end-of-stream ourselves: tonic unary decoding drains extra messages.
                service = service.method(
                    Method::builder()
                        .name(name)
                        .route_name(route)
                        .client_streaming()
                        .input_type("Vec<u8>")
                        .output_type("Vec<u8>")
                        .codec_path("crate::consumer_grpc::d1f::CanonicalBytes")
                        .build(),
                );
            }
            Builder::new()
                .build_client(false)
                .compile(&[service.build()]);
        }
    }
    Ok(())
}

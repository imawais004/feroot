fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../../proto/pki/v1/ca.proto");
    println!("cargo:rerun-if-changed=../../proto/pki/v1/breakglass.proto");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "../../proto/pki/v1/ca.proto",
                "../../proto/pki/v1/breakglass.proto",
            ],
            &["../../proto"],
        )?;
    Ok(())
}

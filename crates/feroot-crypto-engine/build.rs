use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_INCLUDE_DIR");

    if env::var("CARGO_FEATURE_OPENSSL35_FFI").is_err() {
        return;
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if let Ok(openssl_dir) = env::var("OPENSSL_DIR") {
        let base = PathBuf::from(openssl_dir);
        let lib_dir = env::var("OPENSSL_LIB_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                if target_os == "windows" && base.join("x64").join("lib").exists() {
                    base.join("x64").join("lib")
                } else if base.join("lib64").exists() {
                    base.join("lib64")
                } else {
                    base.join("lib")
                }
            });
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
    } else if target_os == "linux" {
        println!("cargo:rustc-link-search=native=/usr/local/lib64");
        println!("cargo:rustc-link-search=native=/usr/local/lib");
        println!("cargo:rustc-link-search=native=/usr/lib/x86_64-linux-gnu");
    }

    if target_os == "windows" {
        println!("cargo:rustc-link-lib=dylib=libcrypto");
        println!("cargo:rustc-link-lib=dylib=libssl");
    } else {
        println!("cargo:rustc-link-lib=dylib=crypto");
        println!("cargo:rustc-link-lib=dylib=ssl");
    }
}

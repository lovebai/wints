use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/wints.rc");
    println!("cargo:rerun-if-changed=assets/wints.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "gnu" {
        let obj = out_dir.join("wints_res.o");
        let status = Command::new("windres")
            .args([
                "-I",
                "assets",
                "-i",
                "assets/wints.rc",
                "-o",
                obj.to_str().expect("invalid OUT_DIR path"),
            ])
            .status()
            .expect("failed to execute windres");
        assert!(status.success(), "windres failed to compile assets/wints.rc");
        println!("cargo:rustc-link-arg={}", obj.display());
    } else if target_env == "msvc" {
        let res = out_dir.join("wints.res");
        let status = Command::new("rc.exe")
            .args([
                "/nologo",
                "/I",
                "assets",
                "/fo",
                res.to_str().expect("invalid OUT_DIR path"),
                "assets/wints.rc",
            ])
            .status()
            .expect("failed to execute rc.exe");
        assert!(status.success(), "rc.exe failed to compile assets/wints.rc");
        println!("cargo:rustc-link-arg={}", res.display());
    }
}

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let config = slint_build::CompilerConfiguration::new().with_style("fluent-light".into());
    slint_build::compile_with_config("ui/main_window.slint", config)
        .expect("Failed to compile Slint UI (ui/main_window.slint)");

    embed_windows_icon();
}

fn find_windres() -> Option<PathBuf> {
    let candidates = [
        "x86_64-w64-mingw32-windres",
        "windres",
        r"C:\mingw64\bin\x86_64-w64-mingw32-windres.exe",
        r"C:\mingw64\bin\windres.exe",
        r"C:\msys64\ucrt64\bin\windres.exe",
        r"C:\msys64\mingw64\bin\windres.exe",
    ];
    for cand in candidates {
        let path = Path::new(cand);
        if path.is_absolute() {
            if path.is_file() {
                return Some(path.to_path_buf());
            }
        } else if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

fn embed_windows_icon() {
    println!("cargo:rerun-if-changed=ui/assets/seatool.ico");
    println!("cargo:rerun-if-changed=ui/assets/seatool.png");
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let src_ico = manifest_dir.join("ui").join("assets").join("seatool.ico");
    if !src_ico.is_file() {
        panic!("Missing Windows icon asset: {}", src_ico.display());
    }

    let dst_ico = out_dir.join("seatool.ico");
    fs::copy(&src_ico, &dst_ico).expect("Failed to copy seatool.ico to OUT_DIR");

    let rc_path = out_dir.join("seatool_icon.rc");
    fs::write(&rc_path, "1 ICON \"seatool.ico\"\r\n")
        .expect("Failed to write seatool_icon.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_env == "gnu" {
        let windres = find_windres().expect("Failed to locate windres for GNU Windows icon embedding");
        let obj_path = out_dir.join("seatool_icon.o");
        let mut cmd = Command::new(&windres);
        cmd.current_dir(&out_dir)
            .args(["-i", "seatool_icon.rc", "-O", "coff", "-o", "seatool_icon.o"]);
        match target_arch.as_str() {
            "x86_64" => {
                cmd.args(["-F", "pe-x86-64"]);
            }
            "x86" => {
                cmd.args(["-F", "pe-i386"]);
            }
            _ => {}
        }
        let output = cmd.output().expect("Failed to execute windres");
        if !output.status.success() {
            panic!(
                "windres failed (status={}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        println!("cargo:rustc-link-arg-bin=SeaTool={}", obj_path.display());
    } else if target_env == "msvc" {
        let res_path = out_dir.join("seatool_icon.res");
        match Command::new("rc.exe")
            .current_dir(&out_dir)
            .args(["/nologo", "/fo", "seatool_icon.res", "seatool_icon.rc"])
            .output()
        {
            Ok(out) if out.status.success() => {
                println!("cargo:rustc-link-arg-bin=SeaTool={}", res_path.display());
            }
            Ok(out) => {
                println!(
                    "cargo:warning=rc.exe failed to embed SeaTool icon: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Err(err) => {
                println!("cargo:warning=rc.exe not found, skipping PE icon embedding: {err}");
            }
        }
    }
}

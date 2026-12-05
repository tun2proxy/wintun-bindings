use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn profile_dir(out_dir: &Path) -> Option<PathBuf> {
    out_dir.ancestors().find_map(|ancestor| {
        if ancestor.file_name().is_some_and(|name| name == "build") {
            ancestor.parent().map(Path::to_path_buf)
        } else {
            None
        }
    })
}

fn main() {
    // This package is the primary package only for builds started from this
    // workspace. Skip downstream applications that use it as a dependency.
    if env::var("WINTUN_BINDINGS_PRIMARY_PACKAGE").ok().as_deref() != Some("1")
        || env::var("CARGO_PKG_NAME").ok().as_deref() != Some("wintun-bindings")
    {
        return;
    }

    if env::var("CARGO_CFG_TARGET_OS").ok().as_deref() != Some("windows") {
        return;
    }

    let source_arch = match env::var("CARGO_CFG_TARGET_ARCH").ok().as_deref() {
        Some("x86") => "x86",
        Some("x86_64") => "amd64",
        Some("arm") => "arm",
        Some("aarch64") => "arm64",
        Some(arch) => {
            println!("cargo:warning=unsupported target architecture for wintun.dll: {arch}");
            return;
        }
        None => return,
    };

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"));
    let source = manifest_dir
        .join("wintun")
        .join("bin")
        .join(source_arch)
        .join("wintun.dll");

    if !source.is_file() {
        println!("cargo:warning=wintun.dll was not found at {}", source.display());
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let Some(profile_dir) = profile_dir(&out_dir) else {
        println!(
            "cargo:warning=could not determine the example output directory from {}",
            out_dir.display()
        );
        return;
    };

    let example_dir = profile_dir.join("examples");
    if let Err(error) = fs::create_dir_all(&example_dir) {
        panic!(
            "failed to create example output directory {}: {error}",
            example_dir.display()
        );
    }

    let destination = example_dir.join("wintun.dll");
    if let Err(error) = fs::copy(&source, &destination) {
        panic!(
            "failed to copy {} to {}: {error}",
            source.display(),
            destination.display()
        );
    }

    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", destination.display());
}

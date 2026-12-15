use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/localnet.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let icon = manifest_dir.join("assets").join("localnet.ico");
    if !icon.is_file() {
        panic!("LocalNet Windows icon is missing: {}", icon.display());
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let resource_script = out_dir.join("localnet-icon.rc");
    let resource_file = out_dir.join("localnet-icon.res");
    let icon_for_rc = icon.display().to_string().replace('\\', "\\\\");
    fs::write(&resource_script, format!("1 ICON \"{icon_for_rc}\"\n"))
        .expect("write Windows resource script");

    let compiler = find_resource_compiler().expect("Windows SDK rc.exe was not found");
    let status = Command::new(&compiler)
        .arg("/nologo")
        .arg("/fo")
        .arg(&resource_file)
        .arg(&resource_script)
        .status()
        .unwrap_or_else(|error| panic!("failed to run {}: {error}", compiler.display()));
    if !status.success() || !resource_file.is_file() {
        panic!(
            "Windows resource compiler failed for {}",
            resource_script.display()
        );
    }

    println!(
        "cargo:rustc-link-arg-bin=localnet={}",
        resource_file.display()
    );
}

fn find_resource_compiler() -> Option<PathBuf> {
    let kits = env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(r"C:\Program Files (x86)").to_path_buf())
        .join("Windows Kits")
        .join("10")
        .join("bin");
    let mut versions = fs::read_dir(kits)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    versions.sort();
    versions.reverse();
    versions
        .into_iter()
        .map(|version| version.join("x64").join("rc.exe"))
        .find(|candidate| candidate.is_file())
}

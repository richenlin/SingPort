use std::path::Path;

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_manifest = manifest_dir.join("../../Cargo.toml");
    println!("cargo:rerun-if-changed={}", root_manifest.display());
    let version = workspace_package_version(&root_manifest);
    println!("cargo:rustc-env=SINGPORT_VERSION={version}");
    // The portable TUN bundle next to the executable must be exactly the one
    // this build was compiled with; embed the expected manifest so deployment
    // can verify it before asking for administrator rights.
    let tun_manifest = manifest_dir.join("embedded-cores/windows-tun/bundle-v2.sha256");
    println!("cargo:rerun-if-changed={}", tun_manifest.display());
    let expected = if cfg!(target_os = "windows") {
        std::fs::read_to_string(&tun_manifest).unwrap_or_default()
    } else {
        String::new()
    };
    println!(
        "cargo:rustc-env=SINGPORT_TUN_BUNDLE={}",
        expected.trim_end().replace('\n', "|")
    );
    tauri_build::build()
}

/// The shell is its own Cargo workspace, so its package version cannot inherit
/// the product version. The root manifest is the only source.
fn workspace_package_version(path: &Path) -> String {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("读取 {} 失败：{error}", path.display()));
    let mut in_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed == "[workspace.package]";
            continue;
        }
        if !in_section {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("version") else {
            continue;
        };
        let value = rest.trim().trim_start_matches('=').trim().trim_matches('"');
        if value.is_empty()
            || !value
                .split(['.', '-', '+'])
                .next()
                .is_some_and(|major| major.chars().all(|c| c.is_ascii_digit()))
        {
            panic!(
                "{} 的 workspace.package.version 无效：{value}",
                path.display()
            );
        }
        return value.to_owned();
    }
    panic!("{} 没有 [workspace.package] version", path.display());
}

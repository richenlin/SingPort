use std::path::Path;

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_manifest = manifest_dir.join("../../Cargo.toml");
    println!("cargo:rerun-if-changed={}", root_manifest.display());
    let version = workspace_package_version(&root_manifest);
    println!("cargo:rustc-env=SINGPORT_VERSION={version}");
    embed_components(&manifest_dir.join("embedded-cores"), &version);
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

// Keep recovery independent of the installed sidecars, including on Windows
// where the install destination and the original resources can be identical.
fn embed_components(dir: &Path, version: &str) {
    use flate2::{Compression, write::GzEncoder};
    use sha2::{Digest, Sha256};
    use std::{fs, io::Write};
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let target = std::env::var("TARGET").unwrap();
    let windows = target.contains("windows");
    let mut files = vec![(
        "sing-box",
        dir.join(format!(
            "singport-core-sing-box-{target}{}",
            if windows { ".exe" } else { "" }
        )),
    )];
    if windows {
        verify_windows_bundle(dir, &files[0].1, version);
        for name in [
            "singport-helper.exe",
            "wintun.dll",
            "bundle-v2.sha256",
            "Wintun-LICENSE.txt",
        ] {
            files.push((name, dir.join("windows-tun").join(name)));
        }
        files.push(("libcronet.dll", dir.join("libcronet.dll")));
    } else {
        files.push(("singport-helper", dir.join("singport-helper")));
    }
    let mut code = String::from("static PAYLOAD: &[Component] = &[\n");
    for (name, path) in files {
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "{}: {e}. Run scripts/stage-desktop-cores.sh",
                path.display()
            )
        });
        assert!(!bytes.is_empty(), "empty component {name}");
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let mut encoder = GzEncoder::new(
            fs::File::create(out.join(format!("{name}.gz"))).unwrap(),
            Compression::fast(),
        );
        encoder.write_all(&bytes).unwrap();
        encoder.finish().unwrap();
        code.push_str(&format!(r#"Component {{ name: "{name}", hash: "{hash}", bytes: include_bytes!(concat!(env!("OUT_DIR"), "/{name}.gz")) }},"#));
    }
    code.push_str("];");
    fs::write(out.join("components.rs"), code).unwrap();
}

// The repair payload reuses the ordinary core. Reject stale --no-stage
// inputs and post-manifest signing changes before building either installer.
fn verify_windows_bundle(dir: &Path, sidecar: &Path, version: &str) {
    use sha2::{Digest, Sha256};
    use std::fs;
    let tun = dir.join("windows-tun");
    let mut expected = format!("singport-helper {version}\n");
    for name in ["singport-helper.exe", "sing-box.exe", "wintun.dll"] {
        let path = tun.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(!bytes.is_empty(), "empty Windows component {name}");
        let hash = Sha256::digest(&bytes);
        if name == "sing-box.exe" {
            assert_eq!(
                hash,
                Sha256::digest(fs::read(sidecar).unwrap()),
                "TUN and repair cores differ"
            );
        }
        expected.push_str(&format!("{hash:x} *{name}\n"));
    }
    let manifest = fs::read_to_string(tun.join("bundle-v2.sha256")).unwrap();
    assert_eq!(
        manifest.replace("\r\n", "\n"),
        expected,
        "stale Windows TUN manifest"
    );
}

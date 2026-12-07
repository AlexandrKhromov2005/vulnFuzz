use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

use goblin::elf::Elf;
use vulnFuzz::{disasm::vF_disasm_raw_bytes, loader::vF_load};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "vf04-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build(output: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/build-fixtures.sh"))
        .arg(output)
        .args(extra)
        .output()
        .unwrap()
}

fn build_success(output: &Path) {
    let result = build(output, &[]);
    assert!(
        result.status.success(),
        "fixture build failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn oracle(output: &Path, variant: Option<&str>) -> std::process::Output {
    let mut command = Command::new("python3");
    command
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/oracles/check_fixtures.py"))
        .arg(output);
    if let Some(variant) = variant {
        command.args(["--variant", variant]);
    }
    command.output().unwrap()
}

#[test]
fn fixtures_are_reproducible_loadable_and_match_the_independent_oracle() {
    let directory = TestDir::new();
    let first = directory.0.join("first");
    let second = directory.0.join("second");
    build_success(&first);
    build_success(&second);
    assert_eq!(
        fs::read(first.join("manifest.json")).unwrap(),
        fs::read(second.join("manifest.json")).unwrap()
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(first.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["fixtures"].as_array().unwrap().len(), 8);
    for record in manifest["files"].as_array().unwrap() {
        let relative = record["path"].as_str().unwrap();
        assert_eq!(
            fs::read(first.join(relative)).unwrap(),
            fs::read(second.join(relative)).unwrap(),
            "{relative}"
        );
    }

    for variant in ["non-pie", "pie", "sectionless"] {
        for fixture in [
            "branches",
            "trigger",
            "time_bomb",
            "env_file",
            "stateful",
            "benign_uncovered",
            "crash_hang",
            "mapping",
        ] {
            let path = first.join("bin").join(variant).join(fixture);
            let image = vF_load(&path).unwrap();
            assert_eq!(image.is_pie(), variant != "non-pie", "{variant}/{fixture}");
            assert!(image.read_va(image.entry(), 1).is_some());
            let entry = image.read_va(image.entry(), 16).unwrap();
            assert!(
                vF_disasm_raw_bytes(entry, image.entry())
                    .unwrap()
                    .decoded_bytes
                    > 0
            );
            let bytes = fs::read(&path).unwrap();
            let elf = Elf::parse(&bytes).unwrap();
            assert_eq!(elf.section_headers.is_empty(), variant == "sectionless");
        }
    }

    let result = oracle(&first, None);
    assert!(
        result.status.success(),
        "fixture oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let duplicate = build(&first, &[]);
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("Refusing to overwrite"));
}

#[test]
fn oracle_rejects_a_modified_fixture() {
    let directory = TestDir::new();
    let fixtures = directory.0.join("fixtures");
    build_success(&fixtures);
    let path = fixtures.join("bin/non-pie/branches");
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(0);
    fs::write(path, bytes).unwrap();
    let result = oracle(&fixtures, Some("non-pie"));
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("mismatch"));
}

#[test]
#[ignore = "requires BusyBox and cpio; run explicitly for VF-04 initramfs acceptance"]
fn initramfs_contains_fixtures_but_not_their_oracles() {
    let directory = TestDir::new();
    let fixtures = directory.0.join("fixtures");
    let busybox = std::env::var_os("VF_TEST_BUSYBOX").unwrap_or_else(|| "/usr/bin/busybox".into());
    let agent = env!("CARGO_BIN_EXE_vuln-fuzz-agent");
    let result = build(
        &fixtures,
        &["--agent", agent, "--busybox", busybox.to_str().unwrap()],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(fixtures.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["inputs_sha256"]["agent"].as_str().unwrap().len(),
        64
    );
    assert_eq!(
        manifest["inputs_sha256"]["busybox"].as_str().unwrap().len(),
        64
    );
    let archive = fs::File::open(fixtures.join("vm/fixtures.cpio")).unwrap();
    let listing = Command::new("cpio")
        .args(["-it", "--quiet"])
        .stdin(archive)
        .output()
        .unwrap();
    assert!(listing.status.success());
    let listing = String::from_utf8(listing.stdout).unwrap();
    for fixture in [
        "branches",
        "trigger",
        "time_bomb",
        "env_file",
        "stateful",
        "benign_uncovered",
        "crash_hang",
        "mapping",
        "mapping_plugin.so",
    ] {
        assert!(
            listing
                .lines()
                .any(|line| line == format!("fixtures/{fixture}")),
            "missing {fixture}:\n{listing}"
        );
    }
    assert!(listing.lines().any(|line| line == "tmp/vf-work/cwd"));
    assert!(!listing.contains("oracle"));
    assert!(!listing.contains("manifest.json"));
}

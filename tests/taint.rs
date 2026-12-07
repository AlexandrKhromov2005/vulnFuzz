use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use vulnFuzz::{
    model::{
        Action, AddressSpaceIdentity, ContractArtifact, GuestRange, HexBytes, HexU64,
        MappingRecord, ProcessIdentity, Quality, SourceId, Target, TestCase, VmConfig,
    },
    symbolic::{GuestSourceRange, analyze_taint, stdin_guest_sources},
    trace::{TRACE_FOOTER_LEN, TRACE_HEADER_LEN, TRACE_RECORD_LEN, parse_trace_stream},
};

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn scenario() -> TestCase {
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"placeholder").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"image").parse().unwrap(),
            initial_snapshot_id: digest(b"initial").parse().unwrap(),
            profile: "test".into(),
            machine: "pc".into(),
            cpu: "qemu64".into(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: vec!["disk0".into()],
        },
        target: Target {
            path: "/opt/target".into(),
            binary_id: Some(digest(b"target").parse().unwrap()),
        },
        actions: vec![
            Action::WriteFile {
                action_id: "file".into(),
                path: "/tmp/vf-work/input".into(),
                data_hex: HexBytes::from(vec![1; 8]),
                mode: 0o600,
            },
            Action::SetEnv {
                action_id: "env".into(),
                name: "MODE".into(),
                value_hex: HexBytes::from(vec![2; 8]),
            },
            Action::AdvanceClock {
                action_id: "clock".into(),
                delta_ns: HexU64(1),
            },
            Action::SpawnProcess {
                action_id: "spawn".into(),
                process_ref: "main".into(),
                argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
                cwd: "/tmp/vf-work".into(),
            },
            Action::WriteStdin {
                action_id: "stdin".into(),
                process_ref: "main".into(),
                data_hex: HexBytes::from(vec![3; 8]),
                close_after: true,
            },
        ],
    };
    scenario.refresh_scenario_id().unwrap();
    scenario
}

fn mapping() -> MappingRecord {
    MappingRecord {
        mapping_id: "map-0000000000000001".parse().unwrap(),
        binary_id: digest(b"target").parse().unwrap(),
        load_bias: HexU64(0),
        address_space: AddressSpaceIdentity {
            cr3: HexU64(0x1000),
            generation: 1,
            asid: None,
        },
        process: ProcessIdentity {
            pid: 42,
            start_generation: 1,
            tgid: Some(42),
        },
        guest_start: HexU64(0x5000),
        guest_end: HexU64(0x6000),
        executable_ranges: vec![GuestRange {
            guest_start: HexU64(0x5000),
            guest_end: HexU64(0x6000),
        }],
        first_seen_step: "step-0000000000000001".parse().unwrap(),
        last_seen_step: None,
        source: "test".into(),
        verification: vec!["execution_bytes".into()],
    }
}

fn source(action_index: usize, field: &str, guest_start: u64) -> GuestSourceRange {
    GuestSourceRange {
        mapping_id: "map-0000000000000001".parse().unwrap(),
        guest_start: HexU64(guest_start),
        source_id: SourceId {
            action_index,
            field: field.into(),
            offset: 0,
            length: 8,
        },
    }
}

fn stream() -> Vec<u8> {
    let mut bytes = vec![0; TRACE_HEADER_LEN];
    bytes[..5].copy_from_slice(b"VFTRC");
    bytes[5] = 1;
    bytes[8..10].copy_from_slice(&(TRACE_HEADER_LEN as u16).to_le_bytes());
    bytes[12..16].copy_from_slice(&(TRACE_RECORD_LEN as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&16u64.to_le_bytes());
    bytes
}
fn record(bytes: &mut Vec<u8>, kind: u8, pc: u64, cr3: u64, address: u64, size: u64) {
    let start = bytes.len();
    bytes.resize(start + TRACE_RECORD_LEN, 0);
    bytes[start] = kind;
    bytes[start + 1] = u8::from(kind == 2);
    bytes[start + 2] = u8::from(kind != 4 && kind != 5);
    bytes[start + 8..start + 16].copy_from_slice(&pc.to_le_bytes());
    bytes[start + 16..start + 24].copy_from_slice(&cr3.to_le_bytes());
    bytes[start + 24..start + 32].copy_from_slice(&address.to_le_bytes());
    bytes[start + 32..start + 40].copy_from_slice(&size.to_le_bytes());
    if kind != 4 && kind != 5 {
        bytes[start + 56] = 0x90;
    }
}
fn footer(bytes: &mut Vec<u8>, count: u64, flags: u8) {
    let start = bytes.len();
    bytes.resize(start + TRACE_FOOTER_LEN, 0);
    bytes[start..start + 5].copy_from_slice(b"VFTEN");
    bytes[start + 5] = 1;
    bytes[start + 7] = flags;
    bytes[start + 8..start + 10].copy_from_slice(&(TRACE_FOOTER_LEN as u16).to_le_bytes());
    bytes[start + 16..start + 24].copy_from_slice(&count.to_le_bytes());
}

#[test]
fn all_action_sources_overlap_and_unaligned_reads_preserve_source_offsets() {
    let scenario = scenario();
    let mapping = mapping();
    let sources = vec![
        source(0, "file:/tmp/vf-work/input", 0x1000),
        source(1, "env:MODE", 0x2000),
        source(2, "clock_delta", 0x3000),
        source(4, "stdin", 0x4000),
    ];
    let mut bytes = stream();
    record(&mut bytes, 2, 0x5000, 0x1000, 0x1002, 4);
    record(&mut bytes, 2, 0x5001, 0x1000, 0x2000, 8);
    record(&mut bytes, 2, 0x5002, 0x1000, 0x3000, 8);
    record(&mut bytes, 2, 0x5003, 0x1000, 0x4000, 8);
    record(&mut bytes, 2, 0x5004, 0x1000, 0x0fff, 4);
    record(&mut bytes, 2, 0x9000, 0x1000, 0x1000, 8);
    record(&mut bytes, 2, 0x5005, 0x2000, 0x1000, 8);
    record(&mut bytes, 3, 0x5006, 0x1000, 0x999, 0);
    footer(&mut bytes, 8, 0);
    let parsed = parse_trace_stream(&bytes);
    assert_eq!(parsed.quality, Quality::Complete);
    let analysis = analyze_taint(&scenario, &mapping, &sources, &parsed).unwrap();
    assert_eq!(analysis.reads.len(), 5);
    assert_eq!(analysis.reads[0].sources[0].offset, 2);
    assert_eq!(analysis.reads[0].sources[0].length, 4);
    assert_eq!(analysis.reads[4].sources[0].offset, 0);
    assert_eq!(analysis.reads[4].sources[0].length, 3);
    assert_eq!(analysis.out_of_scope_records, 2);
    assert_eq!(analysis.taint_losses.len(), 1);
}

#[test]
fn malformed_trace_is_invalid_and_overflow_or_missing_footer_is_partial() {
    let mut malformed = stream();
    record(&mut malformed, 2, 0x5000, 0x1000, 0x1000, 8);
    malformed[TRACE_HEADER_LEN + 3] = 1;
    footer(&mut malformed, 1, 0);
    assert_eq!(parse_trace_stream(&malformed).quality, Quality::Invalid);

    let mut overflow = stream();
    record(&mut overflow, 4, 0, 0, 0, 0);
    footer(&mut overflow, 0, 1);
    let parsed = parse_trace_stream(&overflow);
    assert_eq!(parsed.quality, Quality::Partial);
    assert!(parsed.unknown_overflow);

    let mut missing = stream();
    record(&mut missing, 2, 0x5000, 0x1000, 0x1000, 8);
    let parsed = parse_trace_stream(&missing);
    assert_eq!(parsed.quality, Quality::Partial);
    assert_eq!(parsed.records.len(), 1);
}

#[test]
fn user_input_ranges_are_profile_scoped_and_preserve_split_stdin_offsets() {
    let mut bytes = stream();
    bytes[6] = 1;
    record(&mut bytes, 5, 0, 0, 0x4000, 4);
    record(&mut bytes, 5, 0, 0, 0x5000, 4);
    footer(&mut bytes, 2, 0);
    let parsed = parse_trace_stream(&bytes);
    assert_eq!(parsed.quality, Quality::Complete);
    let mut user_mapping = mapping();
    user_mapping.address_space.cr3 = HexU64(0);
    let sources = stdin_guest_sources(&scenario(), &user_mapping, &parsed).unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0].source_id.offset, 0);
    assert_eq!(sources[1].source_id.offset, 4);
    assert_eq!(sources[1].guest_start, HexU64(0x5000));

    bytes[6] = 0;
    assert_eq!(parse_trace_stream(&bytes).quality, Quality::Invalid);
    bytes[6] = 1;
    bytes[TRACE_HEADER_LEN + 32..TRACE_HEADER_LEN + 40].copy_from_slice(&16u64.to_le_bytes());
    let parsed = parse_trace_stream(&bytes);
    assert!(stdin_guest_sources(&scenario(), &user_mapping, &parsed).is_err());
}

#[test]
fn system_input_ranges_are_bound_to_the_selected_cr3() {
    let mut bytes = stream();
    record(&mut bytes, 5, 0, 0x1000, 0x4000, 4);
    record(&mut bytes, 5, 0, 0x2000, 0x9000, 8);
    record(&mut bytes, 5, 0, 0x1000, 0x5000, 4);
    footer(&mut bytes, 3, 0);
    let parsed = parse_trace_stream(&bytes);
    assert_eq!(parsed.quality, Quality::Complete);
    let sources = stdin_guest_sources(&scenario(), &mapping(), &parsed).unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0].source_id.offset, 0);
    assert_eq!(sources[0].guest_start, HexU64(0x4000));
    assert_eq!(sources[1].source_id.offset, 4);
    assert_eq!(sources[1].guest_start, HexU64(0x5000));

    bytes[TRACE_HEADER_LEN + 16..TRACE_HEADER_LEN + 24].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(parse_trace_stream(&bytes).quality, Quality::Invalid);
}

#[test]
fn host_capstone_classification_marks_unsupported_instruction_bytes() {
    let mut bytes = stream();
    record(&mut bytes, 1, 0x5000, 0x1000, 0, 0);
    bytes[TRACE_HEADER_LEN + 56] = 0xcc;
    footer(&mut bytes, 1, 0);
    let parsed = parse_trace_stream(&bytes);
    let analysis = analyze_taint(&scenario(), &mapping(), &[], &parsed).unwrap();
    assert_eq!(analysis.taint_losses.len(), 1);
    assert!(analysis.taint_losses[0].contains("int3"));
}

#[test]
fn trace_plugin_builds_and_qemu_writes_a_complete_selective_stream() {
    let plugin =
        std::path::PathBuf::from("target").join(format!("vf14-trace-{}.so", std::process::id()));
    let trace =
        std::path::PathBuf::from("target").join(format!("vf14-trace-{}.bin", std::process::id()));
    assert!(!plugin.exists() && !trace.exists());
    let build = Command::new("scripts/build-trace-plugin.sh")
        .arg(&plugin)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut child = Command::new("build/qemu/qemu-system-x86_64")
        .args([
            "-qmp",
            "stdio",
            "-display",
            "none",
            "-S",
            "-nodefaults",
            "-machine",
            "none",
            "-plugin",
        ])
        .arg(format!(
            "{},out={},start=0x1000,end=0x2000,cr3=0,max_records=4,max_memory=2",
            plugin.display(),
            trace.display()
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\n{\"execute\":\"quit\"}\n")
        .unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed = parse_trace_stream(&fs::read(&trace).unwrap());
    assert_eq!(parsed.quality, Quality::Complete);
    assert!(parsed.records.is_empty());

    let rejected_trace = trace.with_extension("rejected");
    let rejected = Command::new("build/qemu/qemu-system-x86_64")
        .args([
            "-display",
            "none",
            "-S",
            "-nodefaults",
            "-machine",
            "none",
            "-plugin",
        ])
        .arg(format!(
            "{},out={},start=0x1000,end=0x2000",
            plugin.display(),
            rejected_trace.display()
        ))
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(!rejected_trace.exists());
    fs::remove_file(plugin).unwrap();
    fs::remove_file(trace).unwrap();
}

#[test]
fn stdin_sources_select_the_traced_process_in_multi_process_scenarios() {
    let mut scenario = scenario();
    scenario.actions.push(Action::SpawnProcess {
        action_id: "spawn-second".into(),
        process_ref: "second".into(),
        argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
        cwd: "/tmp/vf-work".into(),
    });
    scenario.actions.push(Action::WriteStdin {
        action_id: "stdin-second".into(),
        process_ref: "second".into(),
        data_hex: HexBytes::from(vec![4; 4]),
        close_after: true,
    });
    scenario.refresh_scenario_id().unwrap();
    let mut bytes = stream();
    bytes[6] = 1;
    record(&mut bytes, 5, 0, 0, 0x4000, 4);
    footer(&mut bytes, 1, 0);
    let parsed = parse_trace_stream(&bytes);
    let mut user_mapping = mapping();
    user_mapping.address_space.cr3 = HexU64(0);
    let sources = vulnFuzz::symbolic::stdin_guest_sources_for_process(
        &scenario,
        &user_mapping,
        &parsed,
        "second",
    )
    .unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].source_id.action_index, 6);
    assert_eq!(sources[0].source_id.length, 4);
}

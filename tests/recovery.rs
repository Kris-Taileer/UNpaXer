use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::{Compression, GzBuilder};
use tempfile::TempDir;
use unpaxer::{Finding, Limits, Report, Span, Status, run};

const PAYLOAD: &[u8] = b"{\"device\":\"lab\",\"sample\":7}\n";

#[test]
fn cli_recovers_nested_payload_from_damaged_zip_in_pe() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("sample.exe");
    let output = work.path().join("out");

    let mut inner = gzip(PAYLOAD);
    inner[..2].copy_from_slice(b"??");
    let (mut archive, _) = zip(&[(b"config.gz", &inner, 8)]);
    archive[..4].copy_from_slice(b"BAD!");
    let mut input = pe();
    input.extend(b"overlay prefix");
    let offset = input.len();
    input.extend(archive);
    input.extend(b"overlay suffix");
    fs::write(&root, &input).unwrap();

    let command = Command::new(env!("CARGO_BIN_EXE_unpaxer"))
        .arg(&root)
        .arg("-o")
        .arg(&output)
        .arg("--json")
        .output()
        .unwrap();
    assert!(command.status.success(), "{:?}", command);
    let report: serde_json::Value = serde_json::from_slice(&command.stdout).unwrap();
    let on_disk: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("report.json")).unwrap()).unwrap();
    assert_eq!(report, on_disk);
    let findings = report["findings"].as_array().unwrap();
    assert!(findings.iter().any(|item| item["format"] == "pe-overlay"));
    assert!(findings.iter().any(|item| {
        item["format"] == "zip-entry"
            && item["container_offset"] == offset
            && item["repair"]["offset"] == offset
            && item["repair"]["before_hex"] == "42414421"
            && item["repair"]["after_hex"] == "504b0304"
            && item["output"] == 1
    }));
    assert!(findings.iter().any(|item| {
        item["format"] == "gzip"
            && item["source"] == 1
            && item["repair"]["before_hex"] == "3f3f"
            && item["output"] == 2
    }));
    assert_eq!(fs::read(output.join("000002.bin")).unwrap(), PAYLOAD);
    assert_eq!(fs::read(root).unwrap(), input);
}

#[test]
fn bad_zip_member_does_not_hide_a_valid_sibling() {
    let (mut archive, _) = zip(&[(b"bad", b"damaged data", 0), (b"good", PAYLOAD, 8)]);
    archive[33] ^= 1;
    let (work, report) = analyze(&archive, Limits::default());
    assert_eq!(finding(&report, "zip").status, Status::Partial);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.name.as_deref() == Some("bad")
                && f.status == Status::Rejected
                && f.output.is_none())
    );
    assert_eq!(artifact(&work, &report, 1), PAYLOAD);
}

#[test]
fn safe_output_names_and_content_dedup_keep_both_origins() {
    let (archive, _) = zip(&[(b"../../outside", PAYLOAD, 0), (b"/etc/test", PAYLOAD, 8)]);
    let (work, report) = analyze(&archive, Limits::default());
    assert_eq!(report.artifacts.len(), 2);
    assert_eq!(artifact(&work, &report, 1), PAYLOAD);
    let entries: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.format == "zip-entry")
        .collect();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|entry| entry.output == Some(1)));
    assert_eq!(fs::read_dir(work.path().join("out")).unwrap().count(), 2);
}

#[test]
fn discovers_gzip_across_scan_blocks_and_stops_at_member_boundary() {
    let blob = gzip(PAYLOAD);
    let offset = 64 * 1024 - 1;
    let mut input = vec![0xa5; offset];
    input.extend(&blob);
    input.extend_from_slice(b"trailing data");
    let (work, report) = analyze(&input, Limits::default());
    assert_eq!(artifact(&work, &report, 1), PAYLOAD);
    assert_eq!(
        finding(&report, "gzip").span,
        Some(Span {
            offset: offset as u64,
            length: blob.len() as u64
        })
    );
}

#[test]
fn gzip_header_fields_and_header_crc_are_checked() {
    let mut encoder = GzBuilder::new()
        .extra(vec![1, 2, 3])
        .filename("config")
        .comment("test")
        .write(Vec::new(), Compression::default());
    encoder.write_all(PAYLOAD).unwrap();
    let mut input = encoder.finish().unwrap();
    input[3] |= 2;
    let header_end = 10 + 2 + 3 + b"config\0".len() + b"test\0".len();
    let crc = crc32fast::hash(&input[..header_end]) as u16;
    input.splice(header_end..header_end, crc.to_le_bytes());

    let (work, report) = analyze(&input, Limits::default());
    assert_eq!(artifact(&work, &report, 1), PAYLOAD);

    input[header_end] ^= 1;
    let (_, report) = analyze(&input, Limits::default());
    assert_eq!(report.artifacts.len(), 1);
    assert_eq!(finding(&report, "gzip").status, Status::Rejected);
}

#[test]
fn bogus_signatures_and_corrupted_or_truncated_streams_do_not_export() {
    for input in [
        b"garbagePK\x05\x06".to_vec(),
        b"\x1f\x8b\x08\xff extra noise".to_vec(),
        {
            let mut blob = gzip(PAYLOAD);
            let crc = blob.len() - 8;
            blob[crc] ^= 1;
            blob
        },
        {
            let mut blob = gzip(PAYLOAD);
            blob.truncate(blob.len() - 3);
            blob
        },
        {
            let mut blob = zlib(PAYLOAD);
            blob.pop();
            blob
        },
        {
            let mut blob = zlib(PAYLOAD);
            *blob.last_mut().unwrap() ^= 1;
            blob
        },
    ] {
        let (work, report) = analyze(&input, Limits::default());
        assert_eq!(report.artifacts.len(), 1);
        assert!(
            report
                .findings
                .iter()
                .any(|item| item.status == Status::Rejected)
        );
        assert_eq!(fs::read_dir(work.path().join("out")).unwrap().count(), 1);
    }
}

#[test]
fn zlib_requires_a_verified_end_and_reports_preset_dictionary() {
    let (work, report) = analyze(&zlib(PAYLOAD), Limits::default());
    assert_eq!(artifact(&work, &report, 1), PAYLOAD);
    assert_eq!(finding(&report, "zlib").status, Status::Complete);

    let (_, report) = analyze(b"\x78\x20\x01\x02\x03\x04", Limits::default());
    let zlib = finding(&report, "zlib");
    assert_eq!(zlib.status, Status::Unsupported);
    assert!(zlib.detail.as_deref().unwrap().contains("0x01020304"));
}

#[test]
fn engine_accounts_for_input_output_candidate_and_depth_limits() {
    let blob = gzip(&vec![0x31; 96 * 1024]);
    for (limits, format, reason) in [
        (
            Limits {
                max_output_bytes: 40,
                ..Limits::default()
            },
            "gzip",
            "decompressed byte budget",
        ),
        (
            Limits {
                max_decoder_input_bytes: 12,
                ..Limits::default()
            },
            "gzip",
            "decoder input byte budget",
        ),
        (
            Limits {
                max_candidates: 0,
                ..Limits::default()
            },
            "scan",
            "candidate count budget",
        ),
        (
            Limits {
                max_scan_bytes: 2,
                ..Limits::default()
            },
            "scan",
            "scan byte budget",
        ),
        (
            Limits {
                max_outputs: 0,
                ..Limits::default()
            },
            "gzip",
            "output file count budget",
        ),
        (
            Limits {
                max_depth: 0,
                ..Limits::default()
            },
            "scan",
            "recursion depth budget",
        ),
        (
            Limits {
                max_seconds: 0,
                ..Limits::default()
            },
            "scan",
            "time budget",
        ),
    ] {
        let (_, report) = analyze(&blob, limits);
        let found = finding(&report, format);
        assert_eq!(found.status, Status::Limited);
        assert_eq!(found.detail.as_deref(), Some(reason));
        assert_eq!(report.artifacts.len(), 1);
    }
}

#[test]
fn does_not_replace_an_existing_destination() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("sample.gz");
    fs::write(&root, gzip(PAYLOAD)).unwrap();
    let existing = work.path().join("existing");
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join("report.json"), b"original").unwrap();
    let error = run(&root, &existing, Limits::default()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(existing.join("report.json")).unwrap(), b"original");
}

fn analyze(input: &[u8], limits: Limits) -> (TempDir, Report) {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("input");
    fs::write(&path, input).unwrap();
    let report = run(&path, &work.path().join("out"), limits).unwrap();
    (work, report)
}

fn artifact(work: &TempDir, report: &Report, id: usize) -> Vec<u8> {
    let dir = work.path().join("out");
    fs::read(dir.join(Path::new(report.artifacts[id].path.as_ref().unwrap()))).unwrap()
}

fn finding<'a>(report: &'a Report, format: &str) -> &'a Finding {
    report
        .findings
        .iter()
        .find(|item| item.format == format)
        .unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn pe() -> Vec<u8> {
    let mut pe = vec![0; 1024];
    pe[..2].copy_from_slice(b"MZ");
    put32(&mut pe, 60, 0x80);
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut pe, 0x84, 0x8664);
    put16(&mut pe, 0x86, 1);
    put16(&mut pe, 0x94, 240);
    put16(&mut pe, 0x98, 0x20b);
    put32(&mut pe, 0x98 + 60, 512);
    let section = 0x98 + 240;
    pe[section..section + 5].copy_from_slice(b".text");
    put32(&mut pe, section + 16, 512);
    put32(&mut pe, section + 20, 512);
    pe[512] = 0xc3;
    pe
}

fn zip(entries: &[(&[u8], &[u8], u16)]) -> (Vec<u8>, usize) {
    let mut local = Vec::new();
    let mut central = Vec::new();
    for &(name, data, method) in entries {
        let source = if method == 8 {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        } else {
            data.to_vec()
        };
        let crc = crc32fast::hash(data);
        let mut entry = [0u8; 46];
        entry[..4].copy_from_slice(b"PK\x01\x02");
        put16(&mut entry, 4, 20);
        put16(&mut entry, 6, 20);
        put16(&mut entry, 10, method);
        put32(&mut entry, 16, crc);
        put32(&mut entry, 20, source.len() as u32);
        put32(&mut entry, 24, data.len() as u32);
        put16(&mut entry, 28, name.len() as u16);
        put32(&mut entry, 42, local.len() as u32);
        central.extend(entry);
        central.extend(name);

        let mut header = [0u8; 30];
        header[..4].copy_from_slice(b"PK\x03\x04");
        put16(&mut header, 4, 20);
        put16(&mut header, 8, method);
        put32(&mut header, 14, crc);
        put32(&mut header, 18, source.len() as u32);
        put32(&mut header, 22, data.len() as u32);
        put16(&mut header, 26, name.len() as u16);
        local.extend(header);
        local.extend(name);
        local.extend(source);
    }
    let index = local.len();
    let mut end = [0u8; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    put16(&mut end, 8, entries.len() as u16);
    put16(&mut end, 10, entries.len() as u16);
    put32(&mut end, 12, central.len() as u32);
    put32(&mut end, 16, index as u32);
    local.extend(central);
    local.extend(end);
    (local, index)
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

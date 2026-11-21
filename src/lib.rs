mod codec;
mod report;
mod scan;
mod zip;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use codec::{Codec, Decoded};
pub use report::{Artifact, Finding, Repair, Report, Span, Status};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Limits {
    pub max_depth: usize,
    pub max_scan_bytes: u64,
    pub max_decoder_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_outputs: usize,
    pub max_candidates: usize,
    pub max_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_scan_bytes: 512 * 1024 * 1024,
            max_decoder_input_bytes: 1024 * 1024 * 1024,
            max_output_bytes: 1024 * 1024 * 1024,
            max_outputs: 1024,
            max_candidates: 4096,
            max_seconds: 60,
        }
    }
}

struct Budget {
    started: Instant,
    duration: Duration,
    scan_left: u64,
    decoder_left: u64,
    output_left: u64,
    candidates_left: usize,
    entries_left: usize,
}

impl Budget {
    fn check_time(&self) -> Result<(), Problem> {
        if self.started.elapsed() >= self.duration {
            return Err(Problem::Limited("time budget"));
        }
        Ok(())
    }

    fn charge_entry(&mut self) -> Result<(), Problem> {
        self.entries_left = self
            .entries_left
            .checked_sub(1)
            .ok_or(Problem::Limited("ZIP directory entry count budget"))?;
        Ok(())
    }

    fn charge_candidate(&mut self) -> Result<(), Problem> {
        self.candidates_left = self
            .candidates_left
            .checked_sub(1)
            .ok_or(Problem::Limited("candidate count budget"))?;
        Ok(())
    }
}

enum Problem {
    Invalid(String),
    Unsupported(String),
    Limited(&'static str),
    Io(io::Error),
}

impl From<io::Error> for Problem {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn invalid(message: impl Into<String>) -> Problem {
    Problem::Invalid(message.into())
}

impl Finding {
    fn failed(&mut self, error: Problem) -> io::Result<()> {
        let (status, detail) = match error {
            Problem::Invalid(detail) => (Status::Rejected, detail),
            Problem::Unsupported(detail) => (Status::Unsupported, detail),
            Problem::Limited(detail) => (Status::Limited, detail.into()),
            Problem::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                (Status::Rejected, "unexpected end of input".into())
            }
            Problem::Io(error) => return Err(error),
        };
        self.status = status;
        self.detail = Some(detail);
        Ok(())
    }
}

struct Engine<'a> {
    directory: &'a Path,
    budget: Budget,
    report: Report,
    by_hash: HashMap<String, usize>,
}

/// Analyze a regular file and write verified outputs plus report.json to a new directory.
/// Offsets in each finding are relative to its source artifact.
pub fn run(input_path: &Path, directory: &Path, limits: Limits) -> io::Result<Report> {
    if !fs::metadata(input_path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input must be a regular file",
        ));
    }
    let mut input = File::open(input_path)?;
    let size = input.metadata()?.len();
    let started = Instant::now();
    fs::create_dir(directory)?;

    let mut engine = Engine {
        directory,
        budget: Budget {
            started,
            duration: Duration::from_secs(limits.max_seconds),
            scan_left: limits.max_scan_bytes,
            decoder_left: limits.max_decoder_input_bytes,
            output_left: limits.max_output_bytes,
            candidates_left: limits.max_candidates,
            entries_left: limits.max_candidates,
        },
        report: Report {
            schema_version: 1,
            engine_version: env!("CARGO_PKG_VERSION"),
            limits,
            artifacts: vec![Artifact {
                id: 0,
                path: None,
                sha256: None,
                size,
                depth: 0,
            }],
            findings: Vec::new(),
            scanned_bytes: 0,
            decoder_input_bytes: 0,
            decoded_bytes: 0,
        },
        by_hash: HashMap::new(),
    };
    engine.analyze(0, &mut input)?;

    let mut id = 1;
    while id < engine.report.artifacts.len() {
        if engine.budget.check_time().is_err() {
            engine.note_limit(id, "time budget");
            break;
        }
        let name = engine.report.artifacts[id].path.as_ref().unwrap();
        let mut artifact = File::open(directory.join(name))?;
        engine.analyze(id, &mut artifact)?;
        id += 1;
    }

    engine.report.scanned_bytes = limits.max_scan_bytes - engine.budget.scan_left;
    engine.report.decoder_input_bytes = limits.max_decoder_input_bytes - engine.budget.decoder_left;
    engine.report.decoded_bytes = limits.max_output_bytes - engine.budget.output_left;
    let path = directory.join("report.json");
    let mut file = BufWriter::new(OpenOptions::new().write(true).create_new(true).open(path)?);
    serde_json::to_writer_pretty(&mut file, &engine.report)?;
    writeln!(file)?;
    file.flush()?;
    Ok(engine.report)
}

impl Engine<'_> {
    fn analyze(&mut self, id: usize, input: &mut File) -> io::Result<()> {
        let size = self.report.artifacts[id].size;
        if self.budget.check_time().is_err() {
            self.note_limit(id, "time budget");
            return Ok(());
        }
        let prefix = scan::prefix(input, size)?;
        match scan::pe_overlay(input, size, &prefix, &self.budget) {
            Ok(Some(overlay)) => {
                let mut pe = Finding::new(id, "pe", 0);
                pe.span = Some(Span {
                    offset: 0,
                    length: overlay.offset,
                });
                pe.evidence.push("valid PE section ranges");
                self.report.findings.push(pe);
                if overlay.length > 0 {
                    let mut finding = Finding::new(id, "pe-overlay", overlay.offset);
                    finding.span = Some(overlay);
                    finding.evidence.push("data beyond the end of PE sections");
                    self.report.findings.push(finding);
                }
            }
            Ok(None) => {}
            Err(Problem::Limited(reason)) => {
                self.note_limit(id, reason);
                return Ok(());
            }
            Err(Problem::Io(error)) => return Err(error),
            Err(_) => unreachable!("PE probe only returns I/O or time errors"),
        }
        if self.report.artifacts[id].depth >= self.report.limits.max_depth {
            self.note_limit(id, "recursion depth budget");
            return Ok(());
        }
        let candidates = scan::find(input, size, &mut self.budget, id == 0)?;
        if let Some(hash) = candidates.sha256 {
            self.by_hash.insert(hash.clone(), id);
            self.report.artifacts[id].sha256 = Some(hash);
        }
        if let Some(reason) = candidates.limited {
            self.note_limit(id, reason);
        }
        let mut covered = BTreeMap::new();
        let mut found_zip = false;
        for end in candidates.zip.into_iter().rev() {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if contains(&covered, end) {
                continue;
            }
            if let Some((span, complete)) = self.extract_zip(id, input, size, end)? {
                found_zip = true;
                if complete {
                    cover(&mut covered, span);
                }
            }
        }
        if !found_zip && candidates.limited.is_none() && &prefix == zip::LOCAL {
            let mut zip = Finding::new(id, "zip", 0);
            zip.status = Status::Unsupported;
            zip.evidence.push("ZIP local signature at input start");
            zip.detail = Some("no usable ZIP central directory found".into());
            self.report.findings.push(zip);
        }
        for offset in candidates.gzip {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if contains(&covered, offset) {
                continue;
            }
            if let Some(span) = self.extract_stream(
                id,
                input,
                size,
                offset,
                "gzip",
                Codec::Gzip {
                    damaged_signature: None,
                },
            )? {
                cover(&mut covered, span);
            }
        }
        if !contains(&covered, 0) && size >= 6 && zlib_prefix(prefix) {
            if let Err(Problem::Limited(reason)) = self.budget.charge_candidate() {
                self.note_limit(id, reason);
                return Ok(());
            }
            if prefix[1] & 32 != 0 {
                let mut zlib = Finding::new(id, "zlib", 0);
                zlib.status = Status::Unsupported;
                zlib.detail = Some(format!(
                    "preset dictionary 0x{:08x} required",
                    dictionary_id(input)?
                ));
                self.report.findings.push(zlib);
            } else {
                if let Some(span) = self.extract_stream(id, input, size, 0, "zlib", Codec::Zlib)? {
                    cover(&mut covered, span);
                }
            }
        }
        if !contains(&covered, 0)
            && size >= 20
            && prefix[2] == 8
            && prefix[3] & 0xe0 == 0
            && !prefix.starts_with(scan::GZIP)
        {
            if let Err(Problem::Limited(reason)) = self.budget.charge_candidate() {
                self.note_limit(id, reason);
                return Ok(());
            }
            self.extract_stream(
                id,
                input,
                size,
                0,
                "gzip",
                Codec::Gzip {
                    damaged_signature: Some([prefix[0], prefix[1]]),
                },
            )?;
        }
        Ok(())
    }

    fn extract_zip(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        end: u64,
    ) -> io::Result<Option<(Span, bool)>> {
        let mut finding = Finding::new(id, "zip", end);
        let archive = match zip::Archive::probe(input, size, end, &mut self.budget) {
            Ok(archive) => archive,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(None);
            }
        };
        finding.offset = archive.span.offset;
        finding.span = Some(archive.span);
        finding
            .evidence
            .push("consistent ZIP end record and central directory");
        let container = self.report.findings.len();
        self.report.findings.push(finding);

        let mut complete = true;
        for entry in &archive.entries {
            let mut finding = Finding::new(id, "zip-entry", entry.header_offset);
            finding.name = Some(entry.name.clone());
            finding.container_offset = Some(archive.span.offset);
            let outcome = self.extract_entry(id, input, &archive, entry, &mut finding);
            if let Err(error) = outcome {
                finding.failed(error)?;
                complete = false;
            }
            let time_exhausted = self.budget.check_time().is_err();
            self.report.findings.push(finding);
            if time_exhausted {
                self.note_limit(id, "time budget");
                complete = false;
                break;
            }
        }

        if !complete {
            self.report.findings[container].status = Status::Partial;
        }
        Ok(Some((archive.span, complete)))
    }

    fn extract_entry(
        &mut self,
        id: usize,
        input: &mut File,
        archive: &zip::Archive,
        entry: &zip::Entry,
        finding: &mut Finding,
    ) -> Result<(), Problem> {
        self.budget.check_time()?;
        let member = archive.member(input, entry)?;
        finding.span = Some(member.data);
        finding
            .evidence
            .push("matching local and central ZIP metadata");
        if let Some(before) = member.damaged_signature {
            finding
                .evidence
                .push("local ZIP signature inferred from central directory");
            finding.repair = Some(repair(entry.header_offset, before, "504b0304"));
        }
        if entry.directory {
            if entry.crc != 0 {
                return Err(invalid("ZIP directory has a nonzero CRC"));
            }
            finding.evidence.push("empty ZIP directory");
            return Ok(());
        }
        let codec = if entry.method == 0 {
            Codec::Stored
        } else {
            Codec::Deflate
        };
        let decoded = self.decode(input, member.data, codec, Some(entry.size))?;
        if decoded.read != member.data.length
            || decoded.size != entry.size
            || decoded.crc != entry.crc
        {
            return Err(invalid(
                "ZIP compressed range, extracted size, or CRC mismatch",
            ));
        }
        finding
            .evidence
            .push("ZIP compressed length, extracted size and CRC32 verified");
        finding.output = Some(self.store(id, decoded)?);
        Ok(())
    }

    fn extract_stream(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        format: &'static str,
        codec: Codec,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, format, offset);
        let input_span = Span {
            offset,
            length: size - offset,
        };
        let mut span = None;
        match self.decode(input, input_span, codec, None) {
            Ok(decoded) => {
                let consumed = Span {
                    offset,
                    length: decoded.read,
                };
                finding.span = Some(consumed);
                let evidence = match codec {
                    Codec::Gzip { damaged_signature } => {
                        if let Some(before) = damaged_signature {
                            finding
                                .evidence
                                .push("gzip signature inferred from header and verified trailer");
                            finding.repair = Some(repair(offset, before, "1f8b"));
                        }
                        "gzip end marker, CRC32 and ISIZE verified"
                    }
                    Codec::Zlib => "zlib end marker and Adler-32 verified",
                    _ => unreachable!("stream probes only use wrapped compression"),
                };
                finding.evidence.push(evidence);
                match self.store(id, decoded) {
                    Ok(output) => {
                        finding.output = Some(output);
                        span = Some(consumed);
                    }
                    Err(error) => finding.failed(error)?,
                }
            }
            Err(error) => finding.failed(error)?,
        }
        self.report.findings.push(finding);
        Ok(span)
    }

    fn decode(
        &mut self,
        input: &mut File,
        span: Span,
        codec: Codec,
        expected_size: Option<u64>,
    ) -> Result<Decoded, Problem> {
        if self.report.artifacts.len() > self.report.limits.max_outputs {
            return Err(Problem::Limited("output file count budget"));
        }
        codec::decode(
            input,
            span,
            codec,
            self.directory,
            &mut self.budget,
            expected_size,
        )
    }

    fn store(&mut self, parent: usize, decoded: Decoded) -> Result<usize, Problem> {
        if let Some(&id) = self.by_hash.get(&decoded.sha256) {
            return Ok(id);
        }
        let id = self.report.artifacts.len();
        let name = format!("{id:06}.bin");
        decoded
            .file
            .persist_noclobber(self.directory.join(&name))
            .map_err(|error| error.error)?;
        self.by_hash.insert(decoded.sha256.clone(), id);
        self.report.artifacts.push(Artifact {
            id,
            path: Some(name),
            sha256: Some(decoded.sha256),
            size: decoded.size,
            depth: self.report.artifacts[parent].depth + 1,
        });
        Ok(id)
    }

    fn note_limit(&mut self, id: usize, reason: &str) {
        let mut finding = Finding::new(id, "scan", 0);
        finding.status = Status::Limited;
        finding.detail = Some(reason.into());
        self.report.findings.push(finding);
    }
}

fn zlib_prefix(prefix: [u8; 4]) -> bool {
    prefix[0] & 15 == 8
        && prefix[0] >> 4 <= 7
        && u16::from_be_bytes([prefix[0], prefix[1]]).is_multiple_of(31)
}

fn dictionary_id(input: &mut File) -> io::Result<u32> {
    let mut bytes = [0; 4];
    read_at(input, 2, &mut bytes)?;
    Ok(u32::from_be_bytes(bytes))
}

fn repair<const N: usize>(offset: u64, before: [u8; N], after_hex: &'static str) -> Repair {
    Repair {
        offset,
        before_hex: before.iter().map(|byte| format!("{byte:02x}")).collect(),
        after_hex,
    }
}

fn contains(ranges: &BTreeMap<u64, u64>, offset: u64) -> bool {
    ranges
        .range(..=offset)
        .next_back()
        .is_some_and(|(_, &end)| offset < end)
}

fn cover(ranges: &mut BTreeMap<u64, u64>, span: Span) {
    let mut start = span.offset;
    let mut end = span.offset + span.length;
    if let Some((&previous, &previous_end)) = ranges.range(..=start).next_back()
        && previous_end >= start
    {
        start = previous;
        end = end.max(previous_end);
        ranges.remove(&previous);
    }
    while let Some((&next, &next_end)) = ranges.range(start..=end).next() {
        end = end.max(next_end);
        ranges.remove(&next);
    }
    ranges.insert(start, end);
}

fn read_at(input: &mut File, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    input.seek(SeekFrom::Start(offset))?;
    input.read_exact(buffer)
}

fn le16(buffer: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(buffer[offset..offset + 2].try_into().unwrap())
}

fn le32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap())
}

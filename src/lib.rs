mod codec;
mod executable;
mod hexdump;
mod jpeg;
mod nrv;
mod report;
mod scan;
mod tar;
mod upx;
mod upx_pe;
mod upx_rebuild;
mod wrp;
mod zip;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use codec::{Codec, Decoded, Output};
use executable::{Kind, PackedPe};
pub use executable::{PeDirectory, PeImage, PeSection};
pub use report::{
    Artifact, DecoderAttempt, Finding, JpegImage, PeComparison, Repair, Report, Span, Status,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
pub use upx_pe::{UpxHeader, UpxPayload, UpxPeSection};
pub use upx_rebuild::PeFixups;
pub use wrp::{WrpLayer, WrpMetadata};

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

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Options {
    pub native_only: bool,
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
            .ok_or(Problem::Limited("archive entry count budget"))?;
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
    run_with_options(input_path, directory, limits, Options::default())
}

/// Analyze a regular file with an explicit decoder policy.
pub fn run_with_options(
    input_path: &Path,
    directory: &Path,
    limits: Limits,
    options: Options,
) -> io::Result<Report> {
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
            options,
            artifacts: vec![Artifact {
                id: 0,
                path: None,
                sha256: None,
                size,
                depth: 0,
                pe: None,
            }],
            findings: Vec::new(),
            scanned_bytes: 0,
            decoder_input_bytes: 0,
            decoded_bytes: 0,
            pe_comparisons: Vec::new(),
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
    engine.report.compare_pe_outputs();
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
        let executable = match executable::probe(input, size, &prefix, &self.budget) {
            Ok(executable) => executable,
            Err(Problem::Limited(reason)) => {
                self.note_limit(id, reason);
                return Ok(());
            }
            Err(Problem::Io(error)) => return Err(error),
            Err(_) => unreachable!("executable probe only returns I/O or time errors"),
        };
        if let Some(executable) = &executable {
            self.note_executable(id, size, executable);
        }
        if self.report.artifacts[id].depth >= self.report.limits.max_depth {
            self.note_limit(id, "recursion depth budget");
            return Ok(());
        }
        let is_elf = executable
            .as_ref()
            .is_some_and(|exe| matches!(exe.kind, Kind::Elf { .. }));
        let is_executable = executable.is_some();
        let candidates = scan::find(input, size, &mut self.budget, id == 0, is_elf)?;
        if let Some(hash) = candidates.sha256 {
            self.by_hash.insert(hash.clone(), id);
            self.report.artifacts[id].sha256 = Some(hash);
        }
        if let Some(reason) = candidates.limited {
            self.note_limit(id, reason);
        }
        if let Some(exe) = executable
            && let Some(marker) = exe.upx_section.or(candidates.elf_upx_marker)
        {
            self.extract_upx(id, input, size, exe.kind, marker, exe.upx_pe)?;
        }
        let mut covered = BTreeMap::new();
        let mut found_root_zip = false;
        for end in candidates.zip.into_iter().rev() {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if contains(&covered, end) {
                continue;
            }
            if let Some((span, complete)) = self.extract_zip(id, input, size, end)? {
                found_root_zip |= span.offset == 0;
                if complete {
                    cover(&mut covered, span);
                }
            }
        }
        if !found_root_zip
            && candidates.limited.is_none()
            && &prefix == zip::LOCAL
            && let Some(span) = self.recover_local_zip(id, input, size)?
        {
            cover(&mut covered, span);
        }
        for offset in candidates.wrp {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if !contains(&covered, offset)
                && let Some(span) = self.extract_wrp(id, input, size, offset, false)?
            {
                cover(&mut covered, span);
            }
        }
        for marker in candidates.tar {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if let Some(offset) = marker.checked_sub(tar::MAGIC_OFFSET)
                && !contains(&covered, offset)
                && let Some(span) = self.extract_tar(id, input, size, offset)?
            {
                cover(&mut covered, span);
            }
        }
        let mut streams = Vec::new();
        for (codec, offsets) in [
            (
                Codec::Gzip {
                    damaged_signature: None,
                },
                candidates.gzip,
            ),
            (
                Codec::Xz {
                    damaged_signature: None,
                },
                candidates.xz,
            ),
            (Codec::Bzip2, candidates.bzip2),
            (Codec::Zstd, candidates.zstd),
            (Codec::Lz4, candidates.lz4),
        ] {
            streams.extend(offsets.into_iter().map(|offset| (offset, codec)));
        }
        streams.sort_unstable_by_key(|&(offset, _)| offset);
        for (offset, codec) in streams {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if contains(&covered, offset) {
                continue;
            }
            if let Some(span) = self.extract_stream(id, input, size, offset, codec)? {
                cover(&mut covered, span);
            }
        }
        for offset in candidates.hexdump {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if !contains(&covered, offset)
                && let Some(span) = self.extract_hexdump(id, input, size, offset)?
            {
                cover(&mut covered, span);
            }
        }
        for offset in candidates.jpeg {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if !contains(&covered, offset)
                && let Some(span) = self.extract_jpeg(id, input, size, offset)?
            {
                cover(&mut covered, span);
            }
        }
        if !is_executable
            && !contains(&covered, 0)
            && let Some(before) = codec::damaged_xz(input, size)?
        {
            if let Err(Problem::Limited(reason)) = self.budget.charge_candidate() {
                self.note_limit(id, reason);
                return Ok(());
            }
            if let Some(span) = self.extract_stream(
                id,
                input,
                size,
                0,
                Codec::Xz {
                    damaged_signature: Some(before),
                },
            )? {
                cover(&mut covered, span);
            }
        }
        if !is_executable
            && !contains(&covered, 0)
            && &prefix != wrp::MAGIC
            && wrp::damaged_prefix(input, size)?
        {
            if let Err(Problem::Limited(reason)) = self.budget.charge_candidate() {
                self.note_limit(id, reason);
                return Ok(());
            }
            if let Some(span) = self.extract_wrp(id, input, size, 0, true)? {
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
                if let Some(span) = self.extract_stream(id, input, size, 0, Codec::Zlib)? {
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
                Codec::Gzip {
                    damaged_signature: Some([prefix[0], prefix[1]]),
                },
            )?;
        }
        Ok(())
    }

    fn note_executable(&mut self, id: usize, size: u64, executable: &executable::Executable) {
        if let Some(pe_image) = &executable.pe {
            self.report.artifacts[id].pe = Some(pe_image.clone());
            let overlay = pe_image.overlay;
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
        } else {
            let mut elf = Finding::new(id, "elf", 0);
            elf.span = Some(Span {
                offset: 0,
                length: size,
            });
            elf.evidence
                .push("valid ELF header and loadable segment ranges");
            self.report.findings.push(elf);
        }
    }

    fn extract_upx(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        kind: Kind,
        marker: u64,
        layout: Option<PackedPe>,
    ) -> io::Result<()> {
        let mut finding = Finding::new(id, "upx", marker);
        finding.span = Some(Span {
            offset: 0,
            length: size,
        });
        finding.evidence.push(match kind {
            Kind::Pe { .. } => "UPX0 and UPX1 PE section names",
            Kind::Elf { .. } => "UPX marker within the first 64 KiB of an ELF executable",
        });
        if let Some(layout) = layout {
            match upx_pe::probe(input, layout.data, kind) {
                Ok(header) => {
                    finding.evidence.push("UPX packed header checksum verified");
                    finding.upx_header = Some(header);
                }
                Err(Problem::Io(error)) => return Err(error),
                Err(_) => {}
            }
            if self.report.options.native_only {
                return self.extract_native_upx(id, input, layout, kind, finding);
            }
        }
        let result = if self.report.options.native_only {
            Err(Problem::Unsupported(
                "external UPX decoder disabled in native-only mode".into(),
            ))
        } else {
            self.budget
                .charge_candidate()
                .and_then(|()| self.check_output_count())
                .and_then(|()| upx::decode(input, size, kind, self.directory, &mut self.budget))
                .and_then(|output| self.store(id, output).map_err(Problem::from))
        };
        match result {
            Ok(output) => {
                finding
                    .evidence
                    .push("sandboxed UPX decompressor returned success");
                finding
                    .evidence
                    .push("decoded executable structure and architecture match");
                finding.output = Some(output);
            }
            Err(error @ (Problem::Invalid(_) | Problem::Unsupported(_)))
                if !self.report.options.native_only && layout.is_some() =>
            {
                let (status, detail) = match error {
                    Problem::Invalid(detail) => (Status::Rejected, detail),
                    Problem::Unsupported(detail) => (Status::Unsupported, detail),
                    _ => unreachable!(),
                };
                finding.decoder_attempts.push(DecoderAttempt {
                    decoder: "external-upx",
                    status,
                    detail,
                });
                finding
                    .evidence
                    .push("external UPX did not decode the file. Trying native recovery");
                return self.extract_native_upx(id, input, layout.unwrap(), kind, finding);
            }
            Err(error) => finding.failed(error)?,
        }
        self.report.findings.push(finding);
        Ok(())
    }

    fn extract_native_upx(
        &mut self,
        id: usize,
        input: &mut File,
        layout: PackedPe,
        kind: Kind,
        mut finding: Finding,
    ) -> io::Result<()> {
        let recovered = self
            .budget
            .charge_candidate()
            .and_then(|()| self.check_output_count())
            .and_then(|()| {
                upx_pe::recover(
                    input,
                    layout,
                    kind,
                    finding.upx_header.as_ref(),
                    &mut self.budget,
                )
            })
            .and_then(|recovered| {
                Ok((
                    codec::write_output(&recovered.bytes, self.directory, &self.budget, None)?,
                    recovered,
                ))
            });
        let (raw, mut recovered) = match recovered {
            Ok(pair) => pair,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(());
            }
        };

        finding.span = Some(recovered.span);
        finding
            .evidence
            .push("decoded PE metadata and executable section validated");
        if let Some(header) = &finding.upx_header {
            finding
                .evidence
                .push("compressed and decoded UPX Adler-32 verified");
            if let Some(before) = header.damaged_signature {
                finding.repair = Some(repair(header.offset, before, "55505821"));
            }
        } else {
            finding
                .evidence
                .push("compressed stream located from AMD64 UPX entry stub");
            finding
                .evidence
                .push("NRV end marker and loader alignment padding verified");
        }
        let mapped = self.store(id, raw)?;
        finding.output = Some(mapped);
        finding.status = Status::Partial;
        finding.detail = Some("decoded block contains mapped section data and UPX metadata".into());

        let mut rebuild = Finding::new(id, "upx-pe", recovered.span.offset);
        rebuild.span = Some(recovered.span);
        rebuild.intermediate = Some(mapped);
        let entry = recovered.payload.entry_rva;
        let result = self.check_output_count().and_then(|()| {
            let packed = self.report.artifacts[id].pe.as_ref().unwrap();
            upx_rebuild::rebuild(
                input,
                packed,
                layout,
                finding.upx_header.as_ref(),
                &mut recovered,
                self.directory,
                &mut self.budget,
            )
        });
        finding.upx_payload = Some(recovered.payload);
        self.report.findings.push(finding);
        match result {
            Ok(mut restored) => {
                let decoded = restored.output.file.as_file_mut();
                let size = restored.output.size;
                let prefix = scan::prefix(decoded, size)?;
                let verified = executable::probe(decoded, size, &prefix, &self.budget);
                match verified {
                    Ok(Some(exe))
                        if exe.kind == kind
                            && exe.pe.as_ref().is_some_and(|pe| {
                                pe.entry_rva == entry
                                    && (entry == 0 || pe.entry_file_offset.is_some())
                            }) =>
                    {
                        let output = self.store(id, restored.output)?;
                        self.report.artifacts[output].pe = exe.pe;
                        rebuild.output = Some(output);
                        rebuild.pe_fixups = Some(restored.fixups);
                        rebuild.evidence.push(
                            "rebuilt PE headers, raw section ranges and entry point validated",
                        );
                    }
                    Ok(_) => rebuild.failed(invalid("rebuilt image is not a compatible PE"))?,
                    Err(error) => rebuild.failed(error)?,
                }
            }
            Err(error) => rebuild.failed(error)?,
        }
        self.report.findings.push(rebuild);
        Ok(())
    }

    fn extract_hexdump(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        marker: u64,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, "hexdump", marker);
        let result = hexdump::decode(input, size, marker, &mut self.budget)
            .and_then(|(span, bytes)| Ok((span, self.store_bytes(id, &bytes)?)));
        let span = match result {
            Ok((span, output)) => {
                finding.offset = span.offset;
                finding.span = Some(span);
                finding.output = Some(output);
                finding
                    .evidence
                    .push("contiguous offsets and hexadecimal bytes verified");
                Some(span)
            }
            Err(error) => {
                finding.failed(error)?;
                None
            }
        };
        self.report.findings.push(finding);
        Ok(span)
    }

    fn extract_wrp(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        infer_signature: bool,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, "wrp1", offset);
        let result = wrp::decode(input, size, offset, infer_signature, &mut self.budget).and_then(
            |decoded| {
                let output = self.store_bytes(id, &decoded.bytes[..decoded.metadata.count])?;
                Ok((decoded, output))
            },
        );
        let span = match result {
            Ok((decoded, output)) => {
                finding.output = Some(output);
                finding.span = Some(decoded.span);
                finding.evidence.push("WRP1 framed body CRC32 verified");
                finding
                    .evidence
                    .push("complete frames, reversed field count and bit padding verified");
                if let Some(before) = decoded.damaged_signature {
                    finding.repair = Some(repair(offset, before, "57525031"));
                }
                finding.wrp = Some(decoded.metadata);
                Some(decoded.span)
            }
            Err(error) => {
                finding.failed(error)?;
                None
            }
        };
        self.report.findings.push(finding);
        Ok(span)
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
        let codec = entry.codec()?;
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
        self.decode_zip_entry(id, input, member.data, entry, codec, finding)
    }

    fn decode_zip_entry(
        &mut self,
        id: usize,
        input: &mut File,
        data: Span,
        entry: &zip::Entry,
        codec: Codec,
        finding: &mut Finding,
    ) -> Result<(), Problem> {
        if entry.directory {
            if entry.crc != 0 {
                return Err(invalid("ZIP directory has a nonzero CRC"));
            }
            finding.evidence.push("empty ZIP directory");
            return Ok(());
        }
        let decoded = self.decode(input, data, codec, Some(entry.size))?;
        if decoded.read != data.length
            || decoded.output.size != entry.size
            || decoded.crc != entry.crc
        {
            return Err(invalid(
                "ZIP compressed range, extracted size, or CRC mismatch",
            ));
        }
        finding
            .evidence
            .push("ZIP compressed length, extracted size and CRC32 verified");
        finding.output = Some(self.store(id, decoded.output)?);
        Ok(())
    }

    fn recover_local_zip(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, "zip", 0);
        finding.status = Status::Partial;
        finding.detail =
            Some("central directory unavailable; recovering consecutive local records".into());
        let container = self.report.findings.len();
        self.report.findings.push(finding);
        let mut next = 0;
        let mut verified = true;
        while size - next >= 4 {
            let mut signature = [0; 4];
            read_at(input, next, &mut signature)?;
            if &signature != zip::LOCAL {
                break;
            }
            let mut finding = Finding::new(id, "zip-entry", next);
            finding.container_offset = Some(0);
            let record = self
                .budget
                .check_time()
                .and_then(|()| self.budget.charge_entry())
                .and_then(|()| zip::Entry::recover_local(input, next, size));
            let (entry, data) = match record {
                Ok(record) => record,
                Err(error) => {
                    finding.failed(error)?;
                    if next == 0 {
                        self.report.findings[container].status = finding.status;
                    }
                    self.report.findings.push(finding);
                    verified = false;
                    break;
                }
            };
            finding.name = Some(entry.name.clone());
            finding.span = Some(data);
            finding
                .evidence
                .push("member located using its ZIP local header");
            if let Err(error) = entry.codec().and_then(|codec| {
                self.decode_zip_entry(id, input, data, &entry, codec, &mut finding)
            }) {
                finding.failed(error)?;
                verified = false;
            }
            let stop = finding.status == Status::Limited;
            self.report.findings.push(finding);
            next = data.offset + data.length;
            if stop {
                break;
            }
        }
        let span = (next > 0).then_some(Span {
            offset: 0,
            length: next,
        });
        self.report.findings[container].span = span;
        Ok(span.filter(|_| verified))
    }

    fn extract_stream(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        codec: Codec,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, codec.format(), offset);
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
                    Codec::Xz { damaged_signature } => {
                        if let Some(before) = damaged_signature {
                            finding
                                .evidence
                                .push("XZ signature inferred from header CRC and verified stream");
                            finding.repair = Some(repair(offset, before, "fd377a585a00"));
                        }
                        "XZ stream end, structure and any declared integrity check verified"
                    }
                    Codec::Bzip2 => "bzip2 end marker and CRCs verified",
                    Codec::Zstd => "Zstd frame end and any declared content checksum verified",
                    Codec::Lz4 => "LZ4 frame end, header and any declared checksums verified",
                    _ => unreachable!("stream probes only use wrapped compression"),
                };
                finding.evidence.push(evidence);
                match self.store(id, decoded.output) {
                    Ok(output) => {
                        finding.output = Some(output);
                        span = Some(consumed);
                    }
                    Err(error) => finding.failed(error.into())?,
                }
            }
            Err(error) => finding.failed(error)?,
        }
        self.report.findings.push(finding);
        Ok(span)
    }

    fn extract_tar(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, "tar", offset);
        let archive = match tar::Archive::probe(input, size, offset, &mut self.budget) {
            Ok(archive) => archive,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(None);
            }
        };
        finding.span = Some(archive.span);
        finding
            .evidence
            .push("TAR header checksums, member ranges and two end records verified");
        let container = self.report.findings.len();
        self.report.findings.push(finding);
        for entry in archive.entries {
            let mut finding = Finding::new(id, "tar-entry", entry.offset);
            finding.name = Some(entry.name);
            finding.container_offset = Some(offset);
            finding.span = Some(entry.data);
            let outcome = match entry.kind {
                0 | b'0' => self
                    .decode(input, entry.data, Codec::Stored, Some(entry.data.length))
                    .and_then(|decoded| {
                        if decoded.output.size != entry.data.length {
                            return Err(invalid("truncated TAR member data"));
                        }
                        finding.output = Some(self.store(id, decoded.output)?);
                        finding
                            .evidence
                            .push("member length verified against TAR header");
                        Ok(())
                    }),
                b'1'..=b'6' if entry.data.length == 0 => {
                    finding.evidence.push("TAR metadata entry");
                    Ok(())
                }
                kind => Err(Problem::Unsupported(format!(
                    "TAR member type 0x{kind:02x}"
                ))),
            };
            if let Err(error) = outcome {
                finding.failed(error)?;
                self.report.findings[container].status = Status::Partial;
            }
            self.report.findings.push(finding);
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                self.report.findings[container].status = Status::Partial;
                break;
            }
        }
        Ok(Some(archive.span))
    }

    fn extract_jpeg(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, "jpeg", offset);
        let outcome =
            jpeg::probe(input, size, offset, &mut self.budget).and_then(|(span, image)| {
                finding.span = Some(span);
                finding.jpeg = Some(image);
                finding
                    .evidence
                    .push("JPEG frame and scan headers, segment bounds and end marker checked");
                if offset == 0 {
                    return Ok(None);
                }
                let decoded = self.decode(input, span, Codec::Stored, Some(span.length))?;
                if decoded.read != span.length {
                    return Err(invalid("truncated JPEG during extraction"));
                }
                finding.output = Some(self.store_with_extension(id, decoded.output, "jpg")?);
                Ok(Some(span))
            });
        let span = match outcome {
            Ok(span) => span,
            Err(error) => {
                finding.failed(error)?;
                None
            }
        };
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
        self.check_output_count()?;
        codec::decode(
            input,
            span,
            codec,
            self.directory,
            &mut self.budget,
            expected_size,
        )
    }

    fn check_output_count(&self) -> Result<(), Problem> {
        if self.report.artifacts.len() > self.report.limits.max_outputs {
            return Err(Problem::Limited("output file count budget"));
        }
        Ok(())
    }

    fn store_bytes(&mut self, parent: usize, bytes: &[u8]) -> Result<usize, Problem> {
        let mut hash = Sha256::new();
        for block in bytes.chunks(64 * 1024) {
            self.budget.check_time()?;
            hash.update(block);
        }
        let sha256 = format!("{:x}", hash.finalize());
        if let Some(&id) = self.by_hash.get(&sha256) {
            return Ok(id);
        }
        self.check_output_count()?;
        let output = codec::write_output(bytes, self.directory, &self.budget, Some(sha256))?;
        Ok(self.store(parent, output)?)
    }

    fn store(&mut self, parent: usize, decoded: Output) -> io::Result<usize> {
        self.store_with_extension(parent, decoded, "bin")
    }

    fn store_with_extension(
        &mut self,
        parent: usize,
        decoded: Output,
        extension: &str,
    ) -> io::Result<usize> {
        if let Some(&id) = self.by_hash.get(&decoded.sha256) {
            return Ok(id);
        }
        let id = self.report.artifacts.len();
        let name = format!("{id:06}.{extension}");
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
            pe: None,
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

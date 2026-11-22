mod archive;
mod codec;
mod executable;
mod hexdump;
mod image;
mod jpeg;
mod nrv;
mod report;
mod scan;
mod stego;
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
    Artifact, DecoderAttempt, Finding, ImageInfo, JpegImage, PeComparison, Repair, Report, Span,
    Status, StegoInfo,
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ContainerCandidate {
    ZipEnd,
    Tar,
    ZipLocal,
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
    run_with_stego(input_path, directory, limits, options, false)
}

/// Analyze a regular file and optionally inspect decoded image samples for hidden payloads.
pub fn run_with_stego(
    input_path: &Path,
    directory: &Path,
    limits: Limits,
    options: Options,
    stego_analysis: bool,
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
            stego_analysis,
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
        let mut candidates = scan::find(input, size, &mut self.budget, id == 0, is_elf)?;
        if let Some(hash) = candidates.sha256.take() {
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
        self.extract_containers(id, input, size, &candidates, &mut covered)?;
        for (seven, offsets) in [(true, candidates.seven), (false, candidates.rar)] {
            for offset in offsets {
                if !contains(&covered, offset)
                    && let Some(span) =
                        self.extract_native_archive(id, input, size, offset, seven)?
                {
                    cover(&mut covered, span);
                }
            }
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
        let mut images = candidates.images;
        images.sort_unstable_by_key(|&(offset, _)| offset);
        for (offset, kind) in images {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if !contains(&covered, offset)
                && let Some(span) = self.extract_image(id, input, size, offset, kind)?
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
                .and_then(|()| upx::decode(input, size, kind, self.directory, &mut self.budget))
                .and_then(|output| self.store(id, output))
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
        let mapped = match self.store(id, raw) {
            Ok(mapped) => mapped,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(());
            }
        };
        finding.output = Some(mapped);
        finding.status = Status::Partial;
        finding.detail = Some("decoded block contains mapped section data and UPX metadata".into());

        let mut rebuild = Finding::new(id, "upx-pe", recovered.span.offset);
        rebuild.span = Some(recovered.span);
        rebuild.intermediate = Some(mapped);
        let entry = recovered.payload.entry_rva;
        let result = {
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
        };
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
                        match self.store(id, restored.output) {
                            Ok(output) => {
                                self.report.artifacts[output].pe = exe.pe;
                                rebuild.output = Some(output);
                                rebuild.pe_fixups = Some(restored.fixups);
                                rebuild.evidence.push(
                                    "rebuilt PE headers, raw section ranges and entry point validated",
                                );
                            }
                            Err(error) => rebuild.failed(error)?,
                        }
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

    fn extract_containers(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        candidates: &scan::Candidates,
        covered: &mut BTreeMap<u64, u64>,
    ) -> io::Result<()> {
        use std::cmp::Reverse;

        // Start offsets let outer containers claim ranges before embedded records are visited.
        let mut jobs = Vec::new();
        for &end in &candidates.zip {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            jobs.push((
                zip::start_hint(input, end)?,
                ContainerCandidate::ZipEnd,
                Reverse(end),
            ));
        }
        jobs.extend(
            candidates
                .zip_local
                .iter()
                .map(|&offset| (offset, ContainerCandidate::ZipLocal, Reverse(offset))),
        );
        jobs.extend(candidates.tar.iter().filter_map(|&offset| {
            let start = offset.checked_sub(tar::MAGIC_OFFSET)?;
            Some((start, ContainerCandidate::Tar, Reverse(start)))
        }));
        jobs.sort_unstable();

        // A readable ZIP directory takes precedence over recovery from its local records.
        // Even a partially unpacked archive keeps that relationship.
        let mut recognized_zip = BTreeMap::new();
        for (start, kind, Reverse(marker)) in jobs {
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                return Ok(());
            }
            if contains(covered, start) && contains(covered, marker) {
                continue;
            }
            let zip = match kind {
                ContainerCandidate::ZipEnd => self.extract_zip(id, input, size, marker)?,
                ContainerCandidate::ZipLocal if !contains(&recognized_zip, start) => {
                    self.recover_local_zip(id, input, size, start)?
                }
                ContainerCandidate::Tar => {
                    self.extract_tar(id, input, size, start, covered)?;
                    continue;
                }
                ContainerCandidate::ZipLocal => continue,
            };
            if let Some((span, complete)) = zip {
                cover(&mut recognized_zip, span);
                if complete {
                    cover(covered, span);
                }
            }
        }
        for &offset in &candidates.zip_short {
            if !contains(covered, offset) {
                let mut finding = Finding::new(id, "zip", offset);
                finding.failed(invalid("truncated ZIP end record"))?;
                self.report.findings.push(finding);
            }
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
        let comment_start = end + zip::END_HEADER_LEN;
        let archive_end = archive.span.offset + archive.span.length;
        if comment_start < archive_end {
            let mut comment = Finding::new(id, "zip-comment", comment_start);
            comment.container_offset = Some(archive.span.offset);
            comment.span = Some(Span {
                offset: comment_start,
                length: archive_end - comment_start,
            });
            self.report.findings.push(comment);
        }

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
        let body = Span {
            offset: archive.span.offset,
            length: comment_start - archive.span.offset,
        };
        Ok(Some((body, complete)))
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
        offset: u64,
    ) -> io::Result<Option<(Span, bool)>> {
        let mut finding = Finding::new(id, "zip", offset);
        finding.status = Status::Partial;
        finding.detail =
            Some("central directory unavailable; recovering consecutive local records".into());
        let container = self.report.findings.len();
        self.report.findings.push(finding);
        let mut next = offset;
        let mut verified = true;
        while size - next >= 4 {
            let mut signature = [0; 4];
            read_at(input, next, &mut signature)?;
            if &signature != zip::LOCAL {
                break;
            }
            let mut finding = Finding::new(id, "zip-entry", next);
            finding.container_offset = Some(offset);
            let record = self
                .budget
                .check_time()
                .and_then(|()| self.budget.charge_entry())
                .and_then(|()| zip::Entry::recover_local(input, next, size));
            let (entry, data, descriptor) = match record {
                Ok(record) => record,
                Err(error) => {
                    finding.failed(error)?;
                    if next == offset {
                        self.report.findings[container].status = finding.status;
                    }
                    self.report.findings.push(finding);
                    verified = false;
                    break;
                }
            };
            finding.name = Some(entry.name.clone());
            finding
                .evidence
                .push("member located using its ZIP local header");
            let outcome = entry.codec().and_then(|codec| {
                if let Some(zip64) = descriptor {
                    let data = if matches!(codec, Codec::Stored) && entry.compressed == 0 {
                        zip::locate_stored_descriptor(input, data, zip64, &mut self.budget)?
                    } else {
                        data
                    };
                    let decoded =
                        self.decode(input, data, codec, (entry.size != 0).then_some(entry.size))?;
                    if entry.crc != 0 && decoded.crc != entry.crc
                        || entry.compressed != 0 && decoded.read != entry.compressed
                        || entry.size != 0 && decoded.output.size != entry.size
                    {
                        return Err(invalid("ZIP stream disagrees with local metadata"));
                    }
                    let end = data.offset + decoded.read;
                    next = zip::verify_descriptor(input, end, size, zip64, &decoded)?;
                    finding.span = Some(Span {
                        offset: data.offset,
                        length: decoded.read,
                    });
                    finding
                        .evidence
                        .push("ZIP data descriptor CRC and sizes verified");
                    finding.output = Some(self.store(id, decoded.output)?);
                    return Ok(());
                }
                finding.span = Some(data);
                self.decode_zip_entry(id, input, data, &entry, codec, &mut finding)
            });
            if let Err(error) = outcome {
                finding.failed(error)?;
                verified = false;
            }
            let stop = finding.status == Status::Limited
                || (descriptor.is_some() && finding.status != Status::Complete);
            self.report.findings.push(finding);
            if descriptor.is_none() {
                next = data.offset + data.length;
            }
            if stop {
                break;
            }
        }
        let span = (next > offset).then_some(Span {
            offset,
            length: next - offset,
        });
        self.report.findings[container].span = span;
        Ok(span.map(|span| (span, verified)))
    }

    fn extract_native_archive(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        seven: bool,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, if seven { "7z" } else { "rar" }, offset);
        let (kind, span) = match archive::probe(input, offset, size, seven, &mut self.budget) {
            Ok(value) => value,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(None);
            }
        };
        finding.format = kind.name();
        finding.span = Some(span);
        finding
            .evidence
            .push("archive header checksums and byte range verified");
        let bytes = match archive::archive_bytes(input, span, &mut self.budget) {
            Ok(bytes) => bytes,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(None);
            }
        };
        let container = self.report.findings.len();
        self.report.findings.push(finding);
        let result = self.read_native_entries(id, kind, span, &bytes);
        match result {
            Ok(complete) => {
                if !complete {
                    self.report.findings[container].status = Status::Partial;
                }
                Ok(complete.then_some(span))
            }
            Err(error) => {
                let had_output = self.report.findings[container + 1..]
                    .iter()
                    .any(|item| item.output.is_some());
                self.report.findings[container].failed(error)?;
                if had_output {
                    self.report.findings[container].status = Status::Partial;
                }
                Ok(None)
            }
        }
    }

    fn read_native_entries(
        &mut self,
        id: usize,
        kind: archive::Kind,
        span: Span,
        bytes: &[u8],
    ) -> Result<bool, Problem> {
        let mut reader = archive::Reader::open(bytes, kind)?;
        let mut complete = true;
        loop {
            self.budget.check_time()?;
            let Some(entry) = reader.next()? else {
                return Ok(complete);
            };
            self.budget.charge_entry()?;
            let mut finding = Finding::new(id, kind.entry_name(), span.offset);
            finding.container_offset = Some(span.offset);
            finding.name = entry.name;
            finding.detail = entry.warning;
            let result = if entry.encrypted {
                Err(Problem::Unsupported("encrypted archive entry".into()))
            } else if entry.regular {
                (|| {
                    let decoded =
                        codec::capture(self.directory, &mut self.budget, entry.size, |buffer| {
                            reader.read(buffer)
                        })?;
                    finding.output = Some(self.store(id, decoded)?);
                    finding.evidence.push("libarchive finished decoding the entry and checked available integrity data");
                    Ok(())
                })()
            } else {
                finding.evidence.push("archive metadata entry");
                Ok(())
            };
            if let Err(error) = result {
                let stop = matches!(error, Problem::Limited(reason) if reason != "output file count budget");
                finding.failed(error)?;
                complete = false;
                if stop {
                    self.report.findings.push(finding);
                    return Ok(false);
                }
            }
            self.report.findings.push(finding);
        }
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
                    Err(error) => finding.failed(error)?,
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
        covered: &mut BTreeMap<u64, u64>,
    ) -> io::Result<()> {
        let mut finding = Finding::new(id, "tar", offset);
        let archive = match tar::Archive::probe(input, size, offset, &mut self.budget) {
            Ok(archive) => archive,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(());
            }
        };
        finding.span = Some(archive.span);
        finding
            .evidence
            .push("TAR header checksums, member ranges and two end records verified");
        let container = self.report.findings.len();
        self.report.findings.push(finding);
        for entry in archive.entries {
            // The signature scan also finds each member header as a potential TAR start.
            cover(
                covered,
                Span {
                    offset: entry.offset,
                    length: 1,
                },
            );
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
            if finding.output.is_some() && entry.data.length != 0 {
                cover(covered, entry.data);
            }
            self.report.findings.push(finding);
            if self.budget.check_time().is_err() {
                self.note_limit(id, "time budget");
                self.report.findings[container].status = Status::Partial;
                break;
            }
        }
        Ok(())
    }

    fn extract_image(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        kind: image::Kind,
    ) -> io::Result<Option<Span>> {
        if kind.damaged() {
            return self.repair_image(id, input, size, offset, kind);
        }
        let mut finding = Finding::new(id, kind.name(), offset);
        let image = match image::probe(input, size, offset, kind, &mut self.budget) {
            Ok(Some(image)) => image,
            Ok(None) => return Ok(None),
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(None);
            }
        };
        let span = image.span;
        finding.format = image.kind.name();
        finding.span = Some(span);
        finding.image = Some(image.info);
        finding.jpeg = image.jpeg;
        finding.evidence.push(image.evidence);
        if offset == 0 {
            self.report.findings.push(finding);
            self.extract_image_metadata(id, input, span, image.kind)?;
            if self.report.stego_analysis
                && matches!(
                    image.kind,
                    image::Kind::Jpeg | image::Kind::Png | image::Kind::Bmp
                )
            {
                self.inspect_stego(id, input, span, image.kind)?;
            }
            return Ok(None);
        }
        let outcome = (|| {
            let decoded = self.decode(input, span, Codec::Stored, Some(span.length))?;
            if decoded.read != span.length {
                return Err(invalid("truncated image during extraction"));
            }
            let output = self.store_with_extension(id, decoded.output, image.kind.extension())?;
            finding.output = Some(output);
            Ok(Some(span))
        })();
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

    fn inspect_stego(
        &mut self,
        id: usize,
        input: &mut File,
        span: Span,
        kind: image::Kind,
    ) -> io::Result<()> {
        let result = (|| {
            let bytes = archive::archive_bytes(input, span, &mut self.budget)?;
            if kind == image::Kind::Png {
                self.extract_idat_extras(id, span, &bytes)?;
            }
            let Some(carrier) = stego::read(kind, &bytes)? else {
                return Ok(());
            };
            let mut emitted = std::collections::HashSet::new();
            let mut hints = std::collections::HashSet::new();
            stego::views(
                &carrier,
                |stego::View {
                     info: mut transform,
                     bytes: view,
                     matches,
                     text,
                 }| {
                    stego::charge_view(&mut self.budget, view)?;
                    for (offset, payload) in matches {
                        self.budget.charge_candidate()?;
                        let candidate = &view[offset..];
                        match self.validate_stego(candidate, payload) {
                            Ok((length, extension)) => {
                                let output =
                                    self.emit_bytes(id, &candidate[..length], extension)?;
                                if emitted.insert(output) {
                                    transform.derived_offset = Some(offset);
                                    let mut finding =
                                        Finding::new(id, "stego-payload", span.offset);
                                    finding.span = Some(span);
                                    finding.name = Some(payload.name().into());
                                    finding.output = Some(output);
                                    finding.stego = Some(transform);
                                    finding.evidence.push(
                                        "payload structure validated in derived sample bytes",
                                    );
                                    self.report.findings.push(finding);
                                }
                            }
                            Err(Problem::Invalid(_) | Problem::Unsupported(_))
                                if offset == 0
                                    && !matches!(payload, stego::Payload::Zlib)
                                    && hints.len() < 8
                                    && hints.insert(payload.name().to_string()) =>
                            {
                                transform.derived_offset = Some(offset);
                                let mut finding = self.stego_hint(id, span, transform);
                                finding.name = Some(payload.name().into());
                                finding.detail = Some(
                                    "signature in derived bytes without a validated payload".into(),
                                );
                                self.report.findings.push(finding);
                            }
                            Err(Problem::Invalid(_) | Problem::Unsupported(_)) => (),
                            Err(Problem::Io(error))
                                if error.kind() == io::ErrorKind::UnexpectedEof => {}
                            Err(error) => return Err(error),
                        }
                    }
                    if hints.len() < 8
                        && let Some(text) = text
                        && hints.insert(text.clone())
                    {
                        transform.derived_offset = Some(0);
                        let mut finding = self.stego_hint(id, span, transform);
                        finding.detail = Some(text);
                        finding
                            .evidence
                            .push("printable text prefix in derived sample bytes");
                        self.report.findings.push(finding);
                    }
                    Ok(())
                },
            )
        })();
        if let Err(error) = result {
            let mut finding = Finding::new(id, "stego", span.offset);
            finding.span = Some(span);
            finding.failed(error)?;
            self.report.findings.push(finding);
        }
        Ok(())
    }

    fn extract_idat_extras(&mut self, id: usize, span: Span, bytes: &[u8]) -> Result<(), Problem> {
        for extra in image::metadata::idat_extras(bytes, &mut self.budget)? {
            let mut finding = Finding::new(id, "png-idat-extra", span.offset);
            finding.span = Some(span);
            finding.name = Some(extra.name.into());
            finding.output = Some(self.emit_bytes(id, &extra.bytes, "bin")?);
            finding
                .evidence
                .push("IDAT chunk CRCs, zlib stream end and scanline lengths verified");
            self.report.findings.push(finding);
        }
        Ok(())
    }

    fn stego_hint(&self, id: usize, span: Span, transform: StegoInfo) -> Finding {
        let mut finding = Finding::new(id, "stego-hint", span.offset);
        finding.span = Some(span);
        finding.status = Status::Heuristic;
        finding.stego = Some(transform);
        finding
    }

    fn validate_stego(
        &mut self,
        bytes: &[u8],
        payload: stego::Payload,
    ) -> Result<(usize, &'static str), Problem> {
        let mut temporary = tempfile::tempfile_in(self.directory)?;
        temporary.write_all(bytes)?;
        let length = bytes.len() as u64;
        match payload {
            stego::Payload::Image(kind) => {
                let image = image::probe(&mut temporary, length, 0, kind, &mut self.budget)?
                    .ok_or_else(|| invalid("derived bytes do not have an image brand"))?;
                Ok((image.span.length as usize, image.kind.extension()))
            }
            stego::Payload::Archive { seven } => {
                let (kind, span) =
                    archive::probe(&mut temporary, 0, length, seven, &mut self.budget)?;
                let mut reader = archive::Reader::open(&bytes[..span.length as usize], kind)?;
                self.budget.check_time()?;
                reader
                    .next()?
                    .ok_or_else(|| invalid("derived archive has no validated entry header"))?;
                Ok((span.length as usize, if seven { "7z" } else { "rar" }))
            }
            stego::Payload::Zip => {
                let finder = memchr::memmem::FinderRev::new(zip::END);
                for end in finder.rfind_iter(bytes) {
                    self.budget.charge_entry()?;
                    match zip::Archive::probe(&mut temporary, length, end as u64, &mut self.budget)
                    {
                        Ok(archive) if archive.span.offset == 0 && !archive.entries.is_empty() => {
                            for entry in &archive.entries {
                                archive.member(&mut temporary, entry)?;
                            }
                            return Ok((archive.span.length as usize, "zip"));
                        }
                        Ok(_) | Err(Problem::Invalid(_) | Problem::Unsupported(_)) => continue,
                        Err(Problem::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(invalid(
                    "no ZIP directory could be validated in derived bytes",
                ))
            }
            stego::Payload::Gzip | stego::Payload::Zlib => {
                let (codec, extension) = if matches!(payload, stego::Payload::Gzip) {
                    (
                        Codec::Gzip {
                            damaged_signature: None,
                        },
                        "gz",
                    )
                } else {
                    (Codec::Zlib, "zlib")
                };
                let decoded =
                    self.decode(&mut temporary, Span { offset: 0, length }, codec, None)?;
                Ok((decoded.read as usize, extension))
            }
        }
    }

    fn extract_image_metadata(
        &mut self,
        id: usize,
        input: &mut File,
        image_span: Span,
        kind: image::Kind,
    ) -> io::Result<()> {
        let parts = match image::metadata::parts(input, image_span, kind, &mut self.budget) {
            Ok(parts) => parts,
            Err(error) => {
                let mut finding = Finding::new(id, "image-metadata", image_span.offset);
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(());
            }
        };
        for part in parts {
            let mut finding = Finding::new(
                id,
                if part.thumbnail {
                    "exif-thumbnail"
                } else {
                    "png-metadata"
                },
                part.span.offset,
            );
            finding.container_offset = Some(image_span.offset);
            finding.name = Some(part.name.into());
            finding.span = Some(part.span);
            let result = (|| {
                if part.thumbnail {
                    let (span, jpeg) = jpeg::probe(
                        input,
                        part.span.offset + part.span.length,
                        part.span.offset,
                        &mut self.budget,
                    )?;
                    if span != part.span {
                        return Err(invalid("EXIF thumbnail length differs from JPEG span"));
                    }
                    finding.jpeg = Some(jpeg);
                }
                let decoded = self.decode(input, part.span, part.codec, None)?;
                if decoded.read != part.span.length {
                    return Err(invalid(
                        "image metadata stream does not cover the declared range",
                    ));
                }
                finding.output =
                    Some(self.store_with_extension(id, decoded.output, part.extension)?);
                finding
                    .evidence
                    .push("image metadata range and payload structure checked");
                Ok(())
            })();
            if let Err(error) = result {
                finding.failed(error)?;
            }
            self.report.findings.push(finding);
        }
        Ok(())
    }

    fn repair_image(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        kind: image::Kind,
    ) -> io::Result<Option<Span>> {
        let mut finding = Finding::new(id, "image-signature-repair", offset);
        let repaired = image::probe_repair(input, size, offset, kind, &mut self.budget);
        let image::SignatureRepair { kind, span, magic } = match repaired {
            Ok(result) => result,
            Err(error) => {
                finding.failed(error)?;
                self.report.findings.push(finding);
                return Ok(None);
            }
        };
        finding.span = Some(span);
        let result = (|| {
            let mut bytes = archive::archive_bytes(input, span, &mut self.budget)?;
            let repair = match kind {
                image::Kind::Png => {
                    repair::<8>(offset, bytes[..8].try_into().unwrap(), "89504e470d0a1a0a")
                }
                image::Kind::Jpeg => repair::<2>(offset, bytes[..2].try_into().unwrap(), "ffd8"),
                _ => unreachable!(),
            };
            bytes[..magic.len()].copy_from_slice(magic);
            finding.output = Some(self.emit_bytes(id, &bytes, kind.extension())?);
            finding.repair = Some(repair);
            finding
                .evidence
                .push("image header structure and end marker survived signature damage");
            Ok(())
        })();
        if let Err(error) = result {
            finding.failed(error)?;
        }
        let output = finding.output.map(|_| span);
        self.report.findings.push(finding);
        Ok(output)
    }

    fn emit_bytes(&mut self, id: usize, bytes: &[u8], extension: &str) -> Result<usize, Problem> {
        let mut reader = io::Cursor::new(bytes);
        let output = codec::capture(
            self.directory,
            &mut self.budget,
            Some(bytes.len() as u64),
            |buffer| Ok(reader.read(buffer)?),
        )?;
        self.store_with_extension(id, output, extension)
    }

    fn decode(
        &mut self,
        input: &mut File,
        span: Span,
        codec: Codec,
        expected_size: Option<u64>,
    ) -> Result<Decoded, Problem> {
        if self.report.limits.max_outputs == 0 {
            self.check_output_count()?;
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
        self.store(parent, output)
    }

    fn store(&mut self, parent: usize, decoded: Output) -> Result<usize, Problem> {
        self.store_with_extension(parent, decoded, "bin")
    }

    fn store_with_extension(
        &mut self,
        parent: usize,
        decoded: Output,
        extension: &str,
    ) -> Result<usize, Problem> {
        if let Some(&id) = self.by_hash.get(&decoded.sha256) {
            return Ok(id);
        }
        self.check_output_count()?;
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

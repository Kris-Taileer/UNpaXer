use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use unpaxer::{Limits, Options, run_with_stego};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Local binary, archive, or compression stream
    input: PathBuf,

    /// New directory for extracted artifacts and report.json
    #[arg(short, long)]
    output: PathBuf,

    /// Also print the complete JSON report to standard output
    #[arg(long)]
    json: bool,

    /// Use built-in parsers and decoders exclusively
    #[arg(long)]
    native_only: bool,

    /// Search image sample bits and JPEG coefficients for hidden payloads
    #[arg(long)]
    stego: bool,

    /// Maximum number of transformations from the original input
    #[arg(long, default_value_t = Limits::default().max_depth)]
    max_depth: usize,

    /// Combined scan budget in bytes
    #[arg(long, default_value_t = Limits::default().max_scan_bytes)]
    max_scan_bytes: u64,

    /// Combined decoder input budget in bytes
    #[arg(long, default_value_t = Limits::default().max_decoder_input_bytes)]
    max_decoder_input_bytes: u64,

    /// Combined decompressed byte budget, including failed attempts
    #[arg(long, default_value_t = Limits::default().max_output_bytes)]
    max_output_bytes: u64,

    /// Maximum number of stored output files
    #[arg(long, default_value_t = Limits::default().max_outputs)]
    max_outputs: usize,

    /// Combined extraction candidate and archive entry limits, each bounded by this value
    #[arg(long, default_value_t = Limits::default().max_candidates)]
    max_candidates: usize,

    /// Time budget in seconds. Checked between reads and decompression steps
    #[arg(long, default_value_t = Limits::default().max_seconds)]
    max_seconds: u64,
}

fn main() -> ExitCode {
    match execute(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("unpaxer: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: Args) -> io::Result<()> {
    let limits = Limits {
        max_depth: args.max_depth,
        max_scan_bytes: args.max_scan_bytes,
        max_decoder_input_bytes: args.max_decoder_input_bytes,
        max_output_bytes: args.max_output_bytes,
        max_outputs: args.max_outputs,
        max_candidates: args.max_candidates,
        max_seconds: args.max_seconds,
    };
    let report = run_with_stego(
        &args.input,
        &args.output,
        limits,
        Options {
            native_only: args.native_only,
        },
        args.stego,
    )?;
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    if args.json {
        serde_json::to_writer_pretty(&mut stdout, &report)?;
        writeln!(stdout)?;
    } else {
        if report.findings.is_empty() {
            writeln!(stdout, "No supported wrapper found.")?;
        }
        for finding in &report.findings {
            write!(
                stdout,
                "#{} +0x{:x} {} {:?}",
                finding.source, finding.offset, finding.format, finding.status
            )?;
            if let Some(name) = &finding.name {
                write!(stdout, " {name:?}")?;
            }
            if let Some(output) = finding.output {
                if let Some(path) = &report.artifacts[output].path {
                    write!(stdout, " -> #{output} {path}")?;
                } else {
                    write!(stdout, " -> #{output} (input)")?;
                }
            }
            if let Some(repair) = &finding.repair {
                write!(
                    stdout,
                    " [inferred {} -> {}]",
                    repair.before_hex, repair.after_hex
                )?;
            }
            if let Some(detail) = &finding.detail {
                write!(stdout, " ({detail})")?;
            }
            writeln!(stdout)?;
            if let Some(wrp) = &finding.wrp {
                writeln!(
                    stdout,
                    "  WRP1 v{}  {} frames  payload {} bytes  version {}  flags 0x{:x}  type 0x{:x}  counter 0x{:x}",
                    wrp.container_version,
                    wrp.frames,
                    wrp.count,
                    wrp.version,
                    wrp.flags,
                    wrp.kind,
                    wrp.counter
                )?;
            }
            if let Some(fixups) = &finding.pe_fixups {
                writeln!(
                    stdout,
                    "  Rebuilt {} branch targets, {} imports across {} modules, {} relocations",
                    fixups.branch_targets,
                    fixups.import_thunks,
                    fixups.import_modules,
                    fixups.relocations
                )?;
            }
        }
        for comparison in &report.pe_comparisons {
            writeln!(
                stdout,
                "PE #{} -> #{}  {} -> {} bytes ({:+})  entry RVA 0x{:x} -> 0x{:x}",
                comparison.source,
                comparison.output,
                comparison.source_size,
                comparison.output_size,
                comparison.size_delta,
                comparison.packed_entry_rva,
                comparison.unpacked_entry_rva
            )?;
            writeln!(
                stdout,
                "  Sections {:?} -> {:?}",
                comparison.packed_sections, comparison.unpacked_sections
            )?;
        }
        writeln!(
            stdout,
            "Report: {}",
            args.output.join("report.json").display()
        )?;
    }
    stdout.flush()
}

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};

use crate::{Budget, Engine, Finding, Problem, Span, Status, invalid, le16, le32, range, sandbox};

pub(crate) const MAGIC: &[u8; 4] = b"hsqs";

impl Engine<'_> {
    pub(crate) fn extract_squashfs(
        &mut self,
        source: usize,
        input: &mut File,
        size: u64,
        offset: u64,
    ) -> io::Result<()> {
        let mut volume = Finding::new(source, "squashfs", offset);
        let result = (|| {
            let region = Span {
                offset,
                length: size - offset,
            };
            let span = probe(input, region, &mut self.budget)?;
            volume.span = Some(span);
            volume
                .evidence
                .push("SquashFS superblock and table ranges checked");
            if self.report.options.native_only {
                return Err(Problem::Unsupported(
                    "SquashFS extraction requires sandboxed 7-Zip".into(),
                ));
            }
            let archive = sandbox::Input::stage(input, span, self.directory, &mut self.budget)?;
            let listing = sandbox::run(
                &archive,
                "7z",
                &[
                    "l",
                    "-tSquashFS",
                    "-slt",
                    "-ba",
                    "-sccUTF-8",
                    "--",
                    "/input",
                ],
                4 * 1024 * 1024,
                self.directory,
                &mut self.budget,
            )?;
            let listing = String::from_utf8(listing.bytes()?)
                .map_err(|_| invalid("invalid SquashFS listing encoding"))?;
            Ok((archive, listing))
        })();
        let (archive, listing) = match result {
            Ok(result) => result,
            Err(error) => {
                volume.failed(error)?;
                self.report.findings.push(volume);
                return Ok(());
            }
        };
        let index = self.report.findings.len();
        self.report.findings.push(volume);
        let mut seen = HashSet::new();
        for record in listing
            .trim_end_matches('\n')
            .split("\n\n")
            .filter(|record| !record.is_empty())
        {
            let mut child = Finding::new(source, "squashfs-entry", offset);
            child.container_offset = Some(offset);
            let result = (|| {
                self.budget.charge_entry()?;
                let Some((path, length)) = entry(record)? else {
                    return Ok(false);
                };
                child.name = Some(path.to_owned());
                if !seen.insert(path) {
                    return Err(invalid("duplicate SquashFS path"));
                }
                let output = sandbox::run(
                    &archive,
                    "7z",
                    &[
                        "x",
                        "-tSquashFS",
                        "-so",
                        "-spd",
                        "-sccUTF-8",
                        "--",
                        "/input",
                        path,
                    ],
                    length.saturating_add(1),
                    self.directory,
                    &mut self.budget,
                )?;
                if output.length != length {
                    return Err(invalid("SquashFS output size differs from listed size"));
                }
                child.output = Some(self.store(source, output.output(&self.budget)?)?);
                child
                    .evidence
                    .push("regular file extracted from SquashFS and size checked");
                Ok(true)
            })();
            match result {
                Ok(false) => continue,
                Ok(true) => self.report.findings.push(child),
                Err(error) => {
                    let stop = matches!(error, Problem::Limited(_) | Problem::Unsupported(_));
                    child.failed(error)?;
                    self.report.findings[index].status = Status::Partial;
                    self.report.findings.push(child);
                    if stop {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

fn entry(record: &str) -> Result<Option<(&str, u64)>, Problem> {
    let mut path = None;
    let mut mode = None;
    let mut size = None;
    for line in record.lines() {
        let (key, value) = line
            .split_once(" = ")
            .ok_or_else(|| invalid("invalid SquashFS listing record"))?;
        let slot = match key {
            "Path" => &mut path,
            "Mode" => &mut mode,
            "Size" => &mut size,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(invalid("ambiguous SquashFS listing record"));
        }
    }
    if !mode
        .ok_or_else(|| invalid("missing SquashFS inode mode"))?
        .starts_with('-')
    {
        return Ok(None);
    }
    let path = path
        .filter(|path| {
            !path.is_empty() && !path.starts_with(['@', '/']) && !path.chars().any(char::is_control)
        })
        .ok_or_else(|| invalid("invalid SquashFS member selector"))?;
    let size = size
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| invalid("invalid SquashFS member size"))?;
    Ok(Some((path, size)))
}

fn probe(file: &mut File, region: Span, budget: &mut Budget) -> Result<Span, Problem> {
    let mut reader = range::Reader::new(file, region, budget);
    let mut header = [0; 96];
    let result = reader.read_exact(&mut header);
    if let Some(reason) = reader.finish(budget) {
        return Err(Problem::Limited(reason));
    }
    result?;
    if &header[..4] != MAGIC {
        return Err(invalid("invalid SquashFS signature"));
    }
    if le16(&header, 28) != 4 || le16(&header, 30) != 0 {
        return Err(Problem::Unsupported(
            "SquashFS version other than 4.0".into(),
        ));
    }
    let block = le32(&header, 12);
    let length = u64_at(&header, 40);
    let inode = u64_at(&header, 64);
    let directories = u64_at(&header, 72);
    if le32(&header, 4) == 0
        || !(4096..=1048576).contains(&block)
        || !block.is_power_of_two()
        || block.trailing_zeros() != u32::from(le16(&header, 22))
        || !(96..=region.length).contains(&length)
        || !(96..directories).contains(&inode)
        || directories > length
        || [48, 56, 80, 88]
            .iter()
            .map(|&position| u64_at(&header, position))
            .any(|position| position != u64::MAX && !(directories..length).contains(&position))
    {
        return Err(invalid("invalid SquashFS superblock geometry"));
    }
    Ok(Span {
        offset: region.offset,
        length,
    })
}

fn u64_at(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index..index + 8].try_into().unwrap())
}

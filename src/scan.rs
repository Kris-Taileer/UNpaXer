use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use memchr::memmem::Finder;
use sha2::{Digest, Sha256};

use crate::{Budget, Problem, Span, le16, le32, read_at, zip};

pub(crate) const GZIP: &[u8; 3] = b"\x1f\x8b\x08";
const CHUNK: usize = 64 * 1024;
const OVERLAP: usize = 3;

#[derive(Default)]
pub(crate) struct Candidates {
    pub zip: Vec<u64>,
    pub gzip: Vec<u64>,
    pub limited: Option<&'static str>,
    pub sha256: Option<String>,
}

pub(crate) fn find(
    input: &mut File,
    size: u64,
    budget: &mut Budget,
    hash_input: bool,
) -> io::Result<Candidates> {
    let mut result = Candidates::default();
    let length = size.min(budget.scan_left);
    let mut hash = (hash_input && length == size).then(Sha256::new);
    let mut block = vec![0; CHUNK + OVERLAP];
    let zip = Finder::new(zip::END);
    let gzip = Finder::new(GZIP);
    input.seek(SeekFrom::Start(0))?;
    let mut offset = 0;
    let mut carry = 0;
    'scan: while offset < length {
        if budget.check_time().is_err() {
            result.limited = Some("time budget");
            return Ok(result);
        }
        let count = (length - offset).min(CHUNK as u64) as usize;
        input.read_exact(&mut block[carry..carry + count])?;
        if let Some(hash) = &mut hash {
            hash.update(&block[carry..carry + count]);
        }
        budget.scan_left -= count as u64;
        let available = carry + count;
        for (finder, dest, width) in [
            (&zip, &mut result.zip, zip::END.len()),
            (&gzip, &mut result.gzip, GZIP.len()),
        ] {
            for found in finder.find_iter(&block[..available]) {
                if found + width <= carry {
                    continue;
                }
                if let Err(Problem::Limited(reason)) = budget.charge_candidate() {
                    result.limited = Some(reason);
                    if offset + count as u64 == size {
                        offset = size;
                    }
                    break 'scan;
                }
                dest.push(offset - carry as u64 + found as u64);
            }
        }
        offset += count as u64;
        carry = OVERLAP.min(available);
        block.copy_within(available - carry..available, 0);
    }
    if result.limited.is_none() && length < size {
        result.limited = Some("scan byte budget");
    }
    if offset == size {
        result.sha256 = hash.map(|hash| format!("{:x}", hash.finalize()));
    }
    Ok(result)
}

pub(crate) fn prefix(input: &mut File, size: u64) -> io::Result<[u8; 4]> {
    let mut prefix = [0; 4];
    read_at(input, 0, &mut prefix[..size.min(4) as usize])?;
    Ok(prefix)
}

pub(crate) fn pe_overlay(
    input: &mut File,
    size: u64,
    prefix: &[u8; 4],
    budget: &Budget,
) -> Result<Option<Span>, Problem> {
    if !prefix.starts_with(b"MZ") || size < 64 {
        return Ok(None);
    }
    let mut ptr = [0; 4];
    read_at(input, 60, &mut ptr)?;
    let offset = u64::from(le32(&ptr, 0));
    if offset < 64 || offset + 24 > size {
        return Ok(None);
    }
    let mut coff = [0; 24];
    read_at(input, offset, &mut coff)?;
    if &coff[..4] != b"PE\0\0" {
        return Ok(None);
    }
    let count = u64::from(le16(&coff, 6));
    let optional = u64::from(le16(&coff, 20));
    let sections = offset + 24 + optional;
    let table_end = sections + count * 40;
    if count == 0 || count > 96 || optional < 64 || table_end > size {
        return Ok(None);
    }
    let mut header = [0; 64];
    read_at(input, offset + 24, &mut header)?;
    let minimum = match le16(&header, 0) {
        0x10b => 96,
        0x20b => 112,
        _ => return Ok(None),
    };
    let headers_end = u64::from(le32(&header, 60));
    if optional < minimum || headers_end < table_end || headers_end > size {
        return Ok(None);
    }

    let mut end = headers_end;
    let mut section = [0; 40];
    input.seek(SeekFrom::Start(sections))?;
    for _ in 0..count {
        budget.check_time()?;
        input.read_exact(&mut section)?;
        let length = u64::from(le32(&section, 16));
        let start = u64::from(le32(&section, 20));
        if length != 0 {
            if start < headers_end || start + length > size {
                return Ok(None);
            }
            end = end.max(start + length);
        }
    }
    Ok(Some(Span {
        offset: end,
        length: size - end,
    }))
}

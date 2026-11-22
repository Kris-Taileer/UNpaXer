use std::fs::File;

use crate::{Budget, Problem, Span, invalid, read_at};

pub(crate) const MAGIC: &[u8; 5] = b"ustar";
pub(crate) const MAGIC_OFFSET: u64 = 257;
const BLOCK: u64 = 512;

pub(crate) struct Archive {
    pub span: Span,
    pub entries: Vec<Entry>,
}

pub(crate) struct Entry {
    pub name: String,
    pub offset: u64,
    pub data: Span,
    pub kind: u8,
}

impl Archive {
    pub fn probe(
        input: &mut File,
        size: u64,
        offset: u64,
        budget: &mut Budget,
    ) -> Result<Self, Problem> {
        let mut entries = Vec::new();
        let mut next = offset;
        let mut header = [0; BLOCK as usize];
        loop {
            budget.check_time()?;
            read_block(input, size, next, &mut header, budget)?;
            let data = next + BLOCK;
            if header.iter().all(|&byte| byte == 0) {
                read_block(input, size, data, &mut header, budget)?;
                if entries.is_empty() || header.iter().any(|&byte| byte != 0) {
                    return Err(invalid("invalid TAR end records"));
                }
                return Ok(Self {
                    span: Span {
                        offset,
                        length: data + BLOCK - offset,
                    },
                    entries,
                });
            }
            let gnu = match &header[257..265] {
                b"ustar\x0000" => false,
                b"ustar  \0" => true,
                _ => return Err(invalid("invalid TAR header signature or version")),
            };
            let checksum = header[..148]
                .iter()
                .chain(&header[156..])
                .map(|&byte| u64::from(byte))
                .sum::<u64>()
                + 8 * 32;
            if octal(&header[148..156]) != Some(checksum) {
                return Err(invalid("TAR header checksum mismatch"));
            }
            budget.charge_entry()?;
            let length = member_size(&header[124..136], gnu)
                .ok_or_else(|| invalid("invalid TAR member size"))?;
            let kind = header[156];
            if matches!(kind, b'x' | b'g' | b'L' | b'K' | b'S') {
                return Err(Problem::Unsupported(
                    "TAR extended headers or sparse members".into(),
                ));
            }
            let name = field(&header[..100]);
            if name.is_empty() {
                return Err(invalid("empty TAR member name"));
            }
            let prefix = if gnu { b"" } else { field(&header[345..500]) };
            let name = if prefix.is_empty() {
                String::from_utf8_lossy(name).into_owned()
            } else {
                format!(
                    "{}/{}",
                    String::from_utf8_lossy(prefix),
                    String::from_utf8_lossy(name)
                )
            };
            entries.push(Entry {
                name,
                offset: next,
                data: Span {
                    offset: data,
                    length,
                },
                kind,
            });
            next = length
                .div_ceil(BLOCK)
                .checked_mul(BLOCK)
                .and_then(|length| data.checked_add(length))
                .filter(|&end| end <= size)
                .ok_or_else(|| invalid("TAR member extends beyond input"))?;
        }
    }
}

fn read_block(
    input: &mut File,
    size: u64,
    offset: u64,
    header: &mut [u8],
    budget: &mut Budget,
) -> Result<(), Problem> {
    if size - offset < BLOCK {
        return Err(invalid("truncated TAR header or end records"));
    }
    budget.decoder_left = budget
        .decoder_left
        .checked_sub(BLOCK)
        .ok_or(Problem::Limited("decoder input byte budget"))?;
    read_at(input, offset, header)?;
    Ok(())
}

fn field(bytes: &[u8]) -> &[u8] {
    &bytes[..memchr::memchr(0, bytes).unwrap_or(bytes.len())]
}

fn octal(bytes: &[u8]) -> Option<u64> {
    let value = std::str::from_utf8(bytes).ok()?.trim_matches(['\0', ' ']);
    if value.bytes().any(|byte| !matches!(byte, b'0'..=b'7')) {
        return None;
    }
    u64::from_str_radix(value, 8).ok()
}

fn member_size(bytes: &[u8], gnu: bool) -> Option<u64> {
    if gnu && bytes[0] == 0x80 {
        return bytes[1..].iter().try_fold(0u64, |size, &byte| {
            size.checked_mul(256)?.checked_add(u64::from(byte))
        });
    }
    octal(bytes)
}

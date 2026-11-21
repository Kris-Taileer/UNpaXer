use std::fs::File;
use std::io::{self, Read, Seek};
use std::str;

use crate::{Budget, Problem, Span, invalid, le16, le32, read_at};

pub(crate) const END: &[u8; 4] = b"PK\x05\x06";
pub(crate) const LOCAL: &[u8; 4] = b"PK\x03\x04";
const CENTRAL: &[u8; 4] = b"PK\x01\x02";
const ZIP64_LOCATOR: &[u8; 4] = b"PK\x06\x07";

pub(crate) struct Archive {
    pub span: Span,
    pub entries: Vec<Entry>,
    central_offset: u64,
}

pub(crate) struct Entry {
    pub name: String,
    pub method: u16,
    pub size: u64,
    pub compressed: u64,
    pub crc: u32,
    pub header_offset: u64,
    pub directory: bool,
    raw_name: Vec<u8>,
    flags: u16,
}

pub(crate) struct Member {
    pub data: Span,
    pub damaged_signature: Option<[u8; 4]>,
}

impl Archive {
    pub fn probe(
        input: &mut File,
        file_size: u64,
        end_offset: u64,
        budget: &mut Budget,
    ) -> Result<Self, Problem> {
        let mut end = [0; 22];
        read_at(input, end_offset, &mut end)?;
        let archive_end = end_offset
            .checked_add(22 + u64::from(le16(&end, 20)))
            .filter(|&end| end <= file_size)
            .ok_or_else(|| invalid("ZIP comment extends beyond input"))?;
        let count = le16(&end, 10);
        let size = le32(&end, 12);
        let relative_offset = le32(&end, 16);
        if end_offset >= 20 {
            let mut locator = [0; 4];
            read_at(input, end_offset - 20, &mut locator)?;
            if &locator == ZIP64_LOCATOR {
                return Err(Problem::Unsupported("ZIP64".into()));
            }
        }
        if count == u16::MAX || size == u32::MAX || relative_offset == u32::MAX {
            return Err(Problem::Unsupported("ZIP64".into()));
        }
        if le16(&end, 4) != 0 || le16(&end, 6) != 0 || le16(&end, 8) != count {
            return Err(Problem::Unsupported("multi-disk ZIP".into()));
        }
        let central_offset = end_offset
            .checked_sub(u64::from(size))
            .ok_or_else(|| invalid("ZIP central directory starts before input"))?;
        let origin = central_offset
            .checked_sub(u64::from(relative_offset))
            .ok_or_else(|| invalid("invalid ZIP central directory offset"))?;
        if u64::from(count) * 46 > u64::from(size) {
            return Err(invalid("ZIP central directory is too short"));
        }

        // The central directory duplicates the metadata used to verify each local record.
        let mut entries = Vec::new();
        let mut first_header = central_offset;
        if count == 0 && (size != 0 || relative_offset != 0) {
            return Err(invalid("inconsistent empty ZIP directory"));
        }
        input.seek(io::SeekFrom::Start(central_offset))?;
        let mut next = central_offset;
        for _ in 0..count {
            budget.check_time()?;
            budget.charge_entry()?;
            let mut info = [0; 46];
            if end_offset - next < info.len() as u64 {
                return Err(invalid("truncated ZIP directory entry"));
            }
            input.read_exact(&mut info)?;
            if &info[..4] != CENTRAL {
                return Err(invalid("invalid ZIP central directory signature"));
            }
            let name_size = usize::from(le16(&info, 28));
            let extra_size = u64::from(le16(&info, 30));
            let comment_size = u64::from(le16(&info, 32));
            let compressed = le32(&info, 20);
            let size = le32(&info, 24);
            let local = le32(&info, 42);
            if [compressed, size, local].contains(&u32::MAX) {
                return Err(Problem::Unsupported("ZIP64 entry".into()));
            }
            if le16(&info, 34) != 0 {
                return Err(Problem::Unsupported("multi-disk ZIP entry".into()));
            }
            let record_len = 46 + name_size as u64 + extra_size + comment_size;
            if record_len > end_offset - next || name_size == 0 {
                return Err(invalid("invalid ZIP directory field lengths"));
            }
            if name_size > 4096 {
                return Err(Problem::Limited("ZIP filename length"));
            }
            let header_offset = origin + u64::from(local);
            if header_offset >= central_offset {
                return Err(invalid("ZIP local header starts outside its data area"));
            }
            next += record_len;
            first_header = first_header.min(header_offset);
            let mut raw_name = vec![0; name_size];
            input.read_exact(&mut raw_name)?;
            let flags = le16(&info, 8);
            if flags & (1 << 11) != 0 && str::from_utf8(&raw_name).is_err() {
                return Err(invalid("ZIP entry has an invalid UTF-8 filename"));
            }
            let directory = raw_name.ends_with(b"/") && size == 0 && compressed == 0;
            entries.push(Entry {
                name: String::from_utf8_lossy(&raw_name).into_owned(),
                method: le16(&info, 10),
                size: u64::from(size),
                compressed: u64::from(compressed),
                crc: le32(&info, 16),
                header_offset,
                directory,
                raw_name,
                flags,
            });
            input.seek(io::SeekFrom::Start(next))?;
        }
        if next != end_offset {
            return Err(invalid(
                "unexpected records follow the ZIP central directory",
            ));
        }
        Ok(Self {
            span: Span {
                offset: first_header,
                length: archive_end - first_header,
            },
            entries,
            central_offset,
        })
    }

    pub fn member(&self, input: &mut File, entry: &Entry) -> Result<Member, Problem> {
        if entry.flags & (1 | 1 << 6 | 1 << 13) != 0 {
            return Err(Problem::Unsupported("encrypted ZIP entry".into()));
        }
        if !matches!(entry.method, 0 | 8) {
            return Err(Problem::Unsupported(format!(
                "ZIP compression method {}",
                entry.method
            )));
        }
        if entry.flags & !((1 << 1) | (1 << 2) | (1 << 3) | (1 << 11)) != 0 {
            return Err(Problem::Unsupported(format!(
                "ZIP entry flags 0x{:04x}",
                entry.flags
            )));
        }
        let mut header = [0; 30];
        if self.central_offset - entry.header_offset < header.len() as u64 {
            return Err(invalid("truncated ZIP local header"));
        }
        read_at(input, entry.header_offset, &mut header)?;
        let name_size = usize::from(le16(&header, 26));
        let extra_size = u64::from(le16(&header, 28));
        let header_size = 30 + name_size as u64 + extra_size;
        if name_size != entry.raw_name.len()
            || header_size > self.central_offset - entry.header_offset
            || le16(&header, 6) != entry.flags
            || le16(&header, 8) != entry.method
        {
            return Err(invalid("ZIP local and central headers disagree"));
        }
        let descriptor = entry.flags & 8 != 0;
        for (local, expected) in [
            (le32(&header, 14), u64::from(entry.crc)),
            (le32(&header, 18), entry.compressed),
            (le32(&header, 22), entry.size),
        ] {
            if !(u64::from(local) == expected || (descriptor && local == 0)) {
                return Err(invalid(
                    "ZIP local sizes or CRC disagree with the directory",
                ));
            }
        }
        let mut name = vec![0; name_size];
        input.read_exact(&mut name)?;
        if name != entry.raw_name {
            return Err(invalid("ZIP local filename disagrees with the directory"));
        }
        let offset = entry.header_offset + header_size;
        if entry.compressed > self.central_offset - offset
            || (entry.method == 0 && entry.size != entry.compressed)
        {
            return Err(invalid("invalid ZIP compressed data range"));
        }
        Ok(Member {
            data: Span {
                offset,
                length: entry.compressed,
            },
            damaged_signature: (&header[..4] != LOCAL).then(|| header[..4].try_into().unwrap()),
        })
    }
}

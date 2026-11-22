use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::LazyLock;

use memchr::memmem::Finder;
use sha2::{Digest, Sha256};

use crate::{Budget, Problem, archive, codec::XZ_MAGIC, hexdump, image, read_at, tar, wrp, zip};

pub(crate) const GZIP: &[u8; 3] = b"\x1f\x8b\x08";
const CHUNK: usize = 64 * 1024;
const OVERLAP: usize = scan_overlap();
static FINDERS: LazyLock<[Finder<'static>; 12]> = LazyLock::new(|| {
    [
        Finder::new(zip::END),
        Finder::new(GZIP),
        Finder::new(wrp::MAGIC),
        Finder::new(hexdump::FIRST_ROW),
        Finder::new(XZ_MAGIC),
        Finder::new(b"BZh"),
        Finder::new(b"\x28\xb5\x2f\xfd"),
        Finder::new(b"\x04\x22\x4d\x18"),
        Finder::new(tar::MAGIC),
        Finder::new(zip::LOCAL),
        Finder::new(archive::SEVEN),
        Finder::new(archive::RAR),
    ]
});
static IMAGE_FINDERS: LazyLock<Vec<Finder<'static>>> = LazyLock::new(|| {
    image::SIGNATURES
        .iter()
        .map(|signature| Finder::new(signature.bytes))
        .collect()
});

const fn scan_overlap() -> usize {
    let mut width = XZ_MAGIC.len();
    let mut index = 0;
    while index < image::SIGNATURES.len() {
        let signature = &image::SIGNATURES[index];
        let window = signature.before + signature.lookahead;
        if window > width {
            width = window;
        }
        index += 1;
    }
    width - 1
}

#[derive(Default)]
pub(crate) struct Candidates {
    pub zip: Vec<u64>,
    pub zip_short: Vec<u64>,
    pub zip_local: Vec<u64>,
    pub seven: Vec<u64>,
    pub rar: Vec<u64>,
    pub gzip: Vec<u64>,
    pub wrp: Vec<u64>,
    pub hexdump: Vec<u64>,
    pub xz: Vec<u64>,
    pub bzip2: Vec<u64>,
    pub zstd: Vec<u64>,
    pub lz4: Vec<u64>,
    pub tar: Vec<u64>,
    pub images: Vec<(u64, image::Kind)>,
    pub elf_upx_marker: Option<u64>,
    pub limited: Option<&'static str>,
    pub sha256: Option<String>,
}

pub(crate) fn find(
    input: &mut File,
    size: u64,
    budget: &mut Budget,
    hash_input: bool,
    elf: bool,
) -> io::Result<Candidates> {
    let mut result = Candidates::default();
    let length = size.min(budget.scan_left);
    let mut hash = (hash_input && length == size).then(Sha256::new);
    let mut block = vec![0; length.min(CHUNK as u64) as usize + OVERLAP];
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
        if elf && offset == 0 {
            result.elf_upx_marker =
                memchr::memmem::find(&block[..count], b"UPX!").map(|found| found as u64);
        }
        let available = carry + count;
        let destinations = [
            &mut result.zip,
            &mut result.gzip,
            &mut result.wrp,
            &mut result.hexdump,
            &mut result.xz,
            &mut result.bzip2,
            &mut result.zstd,
            &mut result.lz4,
            &mut result.tar,
            &mut result.zip_local,
            &mut result.seven,
            &mut result.rar,
        ];
        for (finder, dest) in FINDERS.iter().zip(destinations) {
            let width = finder.needle().len();
            for found in finder.find_iter(&block[..available]) {
                if found + width <= carry {
                    continue;
                }
                let position = offset - carry as u64 + found as u64;
                if finder.needle() == zip::END && size - position < zip::END_HEADER_LEN {
                    result.zip_short.push(position);
                    continue;
                }
                if let Err(Problem::Limited(reason)) = budget.charge_candidate() {
                    result.limited = Some(reason);
                    if offset + count as u64 == size {
                        offset = size;
                    }
                    break 'scan;
                }
                dest.push(position);
            }
        }
        if let Err(Problem::Limited(reason)) = find_images(
            &block[..available],
            offset,
            carry,
            budget,
            &mut result.images,
        ) {
            result.limited = Some(reason);
            if offset + count as u64 == size {
                offset = size;
            }
            break;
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

fn find_images(
    block: &[u8],
    offset: u64,
    carry: usize,
    budget: &mut Budget,
    images: &mut Vec<(u64, image::Kind)>,
) -> Result<(), Problem> {
    for (finder, signature) in IMAGE_FINDERS.iter().zip(image::SIGNATURES) {
        for found in finder.find_iter(block) {
            let end = found + signature.lookahead;
            if end <= carry || end > block.len() || found < signature.before {
                continue;
            }
            let start = found - signature.before;
            if signature.plausible(&block[start..end]) {
                budget.charge_candidate()?;
                images.push((offset - carry as u64 + start as u64, signature.kind));
            }
        }
    }
    Ok(())
}

pub(crate) fn prefix(input: &mut File, size: u64) -> io::Result<[u8; 4]> {
    let mut prefix = [0; 4];
    read_at(input, 0, &mut prefix[..size.min(4) as usize])?;
    Ok(prefix)
}

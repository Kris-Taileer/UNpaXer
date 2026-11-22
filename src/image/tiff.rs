use std::collections::HashSet;

use super::{Layout, Source};
use crate::{Problem, invalid};

pub(super) fn probe(source: &mut Source<'_>) -> Result<Layout, Problem> {
    let header = source.bytes::<8>(0)?;
    let order = match &header[..4] {
        b"II*\0" => Order::Little,
        b"MM\0*" => Order::Big,
        _ => return Err(invalid("invalid TIFF signature")),
    };
    let first = u64::from(order.u32(&header[4..]));
    let mut pending = vec![(first, true)];
    let mut seen = HashSet::new();
    let mut length = 8;
    let mut dimensions = None;
    while let Some((offset, image_directory)) = pending.pop() {
        if offset < 8 || offset % 2 != 0 || !seen.insert(offset) {
            return Err(invalid("invalid, cyclic or repeated TIFF directory offset"));
        }
        source.budget.charge_entry()?;
        let count = u64::from(order.u16(&source.bytes::<2>(offset)?));
        let next_pos = source.end(offset + 2, count * 12)?;
        length = length.max(source.end(next_pos, 4)?);
        let next = u64::from(order.u32(&source.bytes::<4>(next_pos)?));
        if next != 0 {
            pending.push((next, image_directory));
        }

        let mut width = None;
        let mut height = None;
        let mut strips = [None; 2];
        let mut tiles = [None; 2];
        let mut jpeg = [None; 2];
        for index in 0..count {
            source.budget.charge_entry()?;
            let pos = offset + 2 + 12 * index;
            let field = source.bytes::<12>(pos)?;
            let tag = order.u16(&field[..2]);
            let kind = order.u16(&field[2..4]);
            let values = u64::from(order.u32(&field[4..8]));
            let unit = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => return Err(Problem::Unsupported(format!("TIFF field type {kind}"))),
            };
            let bytes = values * unit;
            let data = if bytes <= 4 {
                pos + 8
            } else {
                u64::from(order.u32(&field[8..]))
            };
            if bytes > 4 && data < 8 {
                return Err(invalid("invalid TIFF field value offset"));
            }
            length = length.max(source.end(data, bytes)?);
            let value = Field {
                kind,
                count: values,
                data,
            };
            match tag {
                256 => width = Some(value.scalar(source, order)?),
                257 => height = Some(value.scalar(source, order)?),
                273 => strips[0] = Some(value),
                279 => strips[1] = Some(value),
                324 => tiles[0] = Some(value),
                325 => tiles[1] = Some(value),
                513 => jpeg[0] = Some(value),
                514 => jpeg[1] = Some(value),
                330 | 34665 | 34853 | 40965 => {
                    if value.count > source.budget.entries_left as u64 {
                        return Err(Problem::Limited("TIFF directory count budget"));
                    }
                    source.budget.entries_left -= value.count as usize;
                    for index in 0..value.count {
                        let referenced = u64::from(value.number(source, order, index)?);
                        if referenced != 0 {
                            pending.push((referenced, tag == 330));
                        }
                    }
                }
                _ => (),
            }
        }

        let mut found_data = false;
        for pair in [strips, tiles, jpeg] {
            let (offsets, sizes) = match pair {
                [Some(offsets), Some(sizes)]
                    if offsets.count == sizes.count && offsets.count > 0 =>
                {
                    (offsets, sizes)
                }
                [None, None] => continue,
                _ => return Err(invalid("TIFF data offsets and byte counts disagree")),
            };
            if offsets.count > source.budget.entries_left as u64 {
                return Err(Problem::Limited("TIFF data range count budget"));
            }
            source.budget.entries_left -= offsets.count as usize;
            for index in 0..offsets.count {
                let offset = u64::from(offsets.number(source, order, index)?);
                let size = u64::from(sizes.number(source, order, index)?);
                if (offset, size) == (0, 0) {
                    continue;
                }
                if offset < 8 || size == 0 {
                    return Err(invalid("invalid TIFF image data range"));
                }
                length = length.max(source.end(offset, size)?);
                found_data = true;
            }
        }

        if image_directory {
            let (Some(width), Some(height)) = (width, height) else {
                return Err(invalid("missing TIFF image dimensions"));
            };
            if width == 0 || height == 0 || !found_data {
                return Err(invalid("empty TIFF dimensions or image data"));
            }
            dimensions.get_or_insert((width, height));
        }
    }
    Ok(Layout {
        length,
        dimensions,
        evidence: "classic TIFF directories and referenced image and metadata ranges checked",
    })
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn u16(self, buffer: &[u8]) -> u16 {
        let word = buffer[..2].try_into().unwrap();
        match self {
            Self::Little => u16::from_le_bytes(word),
            Self::Big => u16::from_be_bytes(word),
        }
    }

    fn u32(self, buffer: &[u8]) -> u32 {
        let word = buffer[..4].try_into().unwrap();
        match self {
            Self::Little => u32::from_le_bytes(word),
            Self::Big => u32::from_be_bytes(word),
        }
    }
}

#[derive(Clone, Copy)]
struct Field {
    kind: u16,
    count: u64,
    data: u64,
}

impl Field {
    fn scalar(self, source: &mut Source<'_>, order: Order) -> Result<u32, Problem> {
        if self.count != 1 {
            return Err(invalid("invalid TIFF field value count"));
        }
        self.number(source, order, 0)
    }

    fn number(self, source: &mut Source<'_>, order: Order, index: u64) -> Result<u32, Problem> {
        match self.kind {
            3 => Ok(u32::from(
                order.u16(&source.bytes::<2>(self.data + index * 2)?),
            )),
            4 | 13 => Ok(order.u32(&source.bytes::<4>(self.data + index * 4)?)),
            _ => Err(invalid("invalid TIFF offset, byte count or dimension type")),
        }
    }
}

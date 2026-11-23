use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use crate::{
    Budget, Codec, Coverage, Engine, Finding, Problem, Span, Status, invalid, le16, le32, range,
};

pub(crate) const MARKER: &[u8] = b"WAVE";

struct Layout {
    length: u64,
    samples: Span,
    format: Audio,
}

struct Audio {
    kind: &'static str,
    channels: u16,
    bits: u16,
    rate: u32,
    align: u16,
}

impl Engine<'_> {
    pub(crate) fn extract_wave(
        &mut self,
        id: usize,
        input: &mut File,
        size: u64,
        offset: u64,
        covered: &mut Coverage,
    ) -> io::Result<()> {
        let available = size - offset;
        let mut parent = Finding::new(id, "wave", offset);
        let mut input_range = range::Reader::new(
            input,
            Span {
                offset,
                length: available,
            },
            &self.budget,
        );
        let layout = probe(&mut input_range, available, &mut self.budget);
        let limited = input_range.finish(&mut self.budget);
        let layout = match limited.map_or(layout, |reason| Err(Problem::Limited(reason))) {
            Ok(layout) => layout,
            Err(error) => {
                parent.failed(error)?;
                self.report.findings.push(parent);
                return Ok(());
            }
        };
        parent.span = Some(Span {
            offset,
            length: layout.length,
        });
        parent.profile = Some(layout.format.kind);
        parent
            .evidence
            .push("WAVE container extent, format and sample alignment checked");
        let span = Span {
            offset: offset + layout.samples.offset,
            length: layout.samples.length,
        };
        let mut entry = Finding::new(id, "wave-data", span.offset);
        entry.span = Some(span);
        entry.container_offset = Some(offset);
        entry.detail = Some(format!(
            "{} channels, {} Hz, {} bits per sample",
            layout.format.channels, layout.format.rate, layout.format.bits,
        ));
        match self
            .decode(input, span, Codec::Stored, Some(span.length))
            .and_then(|decoded| {
                if decoded.read != span.length {
                    return Err(invalid("truncated WAVE samples"));
                }
                self.store_with_extension(id, decoded.output, "pcm")
            }) {
            Ok(output) => entry.output = Some(output),
            Err(error) => {
                entry.failed(error)?;
                parent.status = Status::Partial;
            }
        }
        covered.retain_output(&entry);
        self.report.findings.extend([parent, entry]);
        Ok(())
    }
}

fn probe(
    reader: &mut range::Reader<'_>,
    available: u64,
    budget: &mut Budget,
) -> Result<Layout, Problem> {
    let mut header = [0; 12];
    reader.read_exact(&mut header)?;
    if &header[8..] != MARKER {
        return Err(invalid("invalid WAVE form marker"));
    }
    let mut position = 12;
    let mut rf_samples = None;
    let mut rf_size = None;
    let size = match &header[..4] {
        b"RIFF" => u64::from(le32(&header, 4)),
        b"RF64" => {
            let mut ds64 = [0; 36];
            reader.read_exact(&mut ds64)?;
            let length = u64::from(le32(&ds64, 4));
            if &ds64[..4] != b"ds64" || le32(&header, 4) != u32::MAX || length < 28 {
                return Err(invalid("missing or invalid RF64 ds64 chunk"));
            }
            if le32(&ds64, 32) != 0 {
                return Err(Problem::Unsupported(
                    "RF64 additional size table entries".into(),
                ));
            }
            position += 8 + length.next_multiple_of(2);
            rf_size = Some(u64::from_le_bytes(ds64[16..24].try_into().unwrap()));
            rf_samples = Some(u64::from_le_bytes(ds64[24..32].try_into().unwrap()));
            u64::from_le_bytes(ds64[8..16].try_into().unwrap())
        }
        _ => return Err(invalid("invalid RIFF header")),
    };
    let end = size
        .checked_add(8)
        .filter(|&end| end <= available && end >= position)
        .ok_or_else(|| invalid("WAVE extent exceeds bounded input"))?;
    let mut audio = None;
    let mut samples = None;
    while position < end {
        budget.check_time()?;
        budget.charge_entry()?;
        if end - position < 8 {
            return Err(invalid("truncated WAVE chunk"));
        }
        reader.seek(SeekFrom::Start(position))?;
        let mut chunk = [0; 8];
        reader.read_exact(&mut chunk)?;
        let start = position + 8;
        let mut length = u64::from(le32(&chunk, 4));
        if &chunk[..4] == b"data" && length == u64::from(u32::MAX) {
            length = rf_size
                .take()
                .ok_or_else(|| invalid("missing RF64 data size"))?;
        }
        position = length
            .checked_next_multiple_of(2)
            .and_then(|length| start.checked_add(length))
            .filter(|&end_of_chunk| end_of_chunk <= end)
            .ok_or_else(|| invalid("WAVE chunk exceeds its container"))?;
        match &chunk[..4] {
            b"fmt " if audio.is_none() => audio = Some(audio_format(reader, length)?),
            b"data" if samples.is_none() => {
                samples = Some(Span {
                    offset: start,
                    length,
                })
            }
            b"fmt " | b"data" => return Err(invalid("duplicate WAVE format or data chunk")),
            _ => (),
        }
    }
    let format = audio.ok_or_else(|| invalid("missing WAVE format chunk"))?;
    let samples = samples.ok_or_else(|| invalid("missing WAVE sample data chunk"))?;
    let align = u64::from(format.align);
    if !samples.length.is_multiple_of(align)
        || rf_samples.is_some_and(|count| count != 0 && count != samples.length / align)
    {
        return Err(invalid("WAVE sample length or count mismatch"));
    }
    Ok(Layout {
        length: end,
        samples,
        format,
    })
}

fn audio_format(reader: &mut impl Read, length: u64) -> Result<Audio, Problem> {
    let mut header = [0; 40];
    if length < 16 {
        return Err(invalid("truncated WAVE format"));
    }
    let read = length.min(header.len() as u64) as usize;
    reader.read_exact(&mut header[..read])?;
    let mut code = le16(&header, 0);
    if code == 0xfffe {
        if read != 40
            || le16(&header, 16) < 22
            || &header[26..] != b"\0\0\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71"
        {
            return Err(Problem::Unsupported("WAVE extended sample subtype".into()));
        }
        code = le16(&header, 24);
    }
    let kind = match code {
        1 => "pcm",
        3 => "ieee-float",
        _ => return Err(Problem::Unsupported(format!("WAVE sample encoding {code}"))),
    };
    let channels = le16(&header, 2);
    let rate = le32(&header, 4);
    let align = le16(&header, 12);
    let bits = le16(&header, 14);
    if channels == 0
        || rate == 0
        || bits == 0
        || bits > 64
        || u32::from(channels) * u32::from(bits.div_ceil(8)) != u32::from(align)
        || u64::from(rate) * u64::from(align) != u64::from(le32(&header, 8))
        || code == 3 && !matches!(bits, 32 | 64)
    {
        return Err(invalid("inconsistent WAVE audio parameters"));
    }
    Ok(Audio {
        kind,
        channels,
        bits,
        rate,
        align,
    })
}

# UNpaXer

UNpaXer is a Rust CLI and library that finds, unpacks, and recovers embedded files. Give it an archive, executable, image, or hex dump. It verifies what it finds and scans each extracted layer again.

## Quick start

Build on Linux with Rust, a C compiler, and the libarchive and libjpeg development packages.

```sh
cargo build --release --locked
target/release/unpaxer sample.bin -o extracted
```

Use a new output directory. Extracted files are numbered. The accompanying `report.json` records byte ranges, SHA-256 hashes, repairs, and which layer produced each file.

## What it handles

- ZIP and ZIP64, including missing-directory recovery and repair of erased local fields. ZIP profiles identify APK, DOCX, XLSX, PPTX, and EPUB.
- TAR with PAX and GNU sparse entries, AR/DEB, newc/CRC CPIO, single-volume CAB, XAR, RPM with standard CPIO payloads, and 7z/RAR4/RAR5 up to 64 MiB.
- gzip, zlib, XZ, bzip2, Zstd, LZ4 (including legacy), lzip, framed Snappy, Unix compress, WRP1, and hex dumps. Some damaged gzip and XZ signatures can be recovered in embedded streams.
- Embedded JPEG, PNG, GIF, WebP, BMP, TIFF, ICO, AVIF, and HEIF. Also extracts EXIF thumbnails and PNG metadata, and recovers some damaged PNG and JPEG signatures.
- ID3 and FLAC cover art, and PCM/IEEE float samples in RIFF and RF64 WAVE.
- OLE/CFB streams, including embedded MSI cabinets. Installer file tables and external MSI media require separate handling.
- ISO 9660, raw MBR/GPT partition maps with GPT backup recovery, and FAT12/16/32 files.
- UPX-packed executables, including native recovery for supported PE files. Optional sandboxed UPX on Linux uses `upx`, `bwrap`, and `prlimit`.

Use `--stego` to look for hidden payloads in PNG and BMP pixels and JPEG coefficients. Use `--native-only` for in-process decoding, `--json` to print the report, and `--help` for limits and options.

## Test

```sh
cargo test --locked
python3 bench/corpus.py
```

Run `python3 bench/holdout.py` to download and check pinned upstream image fixtures.

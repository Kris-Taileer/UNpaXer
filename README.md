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
- TAR with PAX and GNU sparse entries, AR/DEB, newc/CRC CPIO, single-volume CAB, XAR, RPM with standard CPIO payloads, and 7z/RAR4/RAR5 up to 64 MiB. Also extracts supported NSIS and Inno Setup installers.
- gzip, zlib, XZ, bzip2, Zstd and Zstd seekable, LZ4 and legacy LZ4, lzip, lzop, framed Snappy, Unix compress, WRP1, and hex dumps. Some damaged or missing gzip and XZ signatures can be recovered.
- Embedded JPEG, PNG, GIF, WebP, BMP, TIFF, BigTIFF, DNG, ICO, AVIF, HEIF, JPEG 2000, boxed JPEG XL, PSD, and PSB. Also finds EXIF thumbnails and PNG metadata and recovers some damaged PNG and JPEG signatures. Bare JPEG XL is checked at the start of a layer.
- ID3 and FLAC cover art, PCM/IEEE float WAVE samples, and supported audio, video, and subtitle tracks in AVI, Ogg, MP4, and Matroska.
- OLE/CFB streams, including embedded MSI cabinets. Installer file tables and external MSI media require separate handling.
- MIME and PDF attachments. ISO 9660, MBR/GPT with GPT backup recovery, FAT12/16/32, ext, NTFS, exFAT, SquashFS 4, Android sparse images, and FIT firmware components.
- Embedded PE, ELF and Mach-O files, PE resources, universal Mach-O slices, and native recovery for supported UPX-packed PE files.

Optional Linux decoders run with `bwrap` and `prlimit` and use `upx`, `ffmpeg` and `ffprobe`, `qpdf`, `7z`, `innoextract` and `tar`, or Sleuth Kit (`fls`, `icat`, and `tsk_recover`), depending on the format. Limits and unsupported variants appear in the report.

Use `--stego` to look for hidden payloads in PNG and BMP pixels and JPEG coefficients. Use `--native-only` for in-process decoding, `--json` to print the report, and `--help` for limits and options.

## Test

```sh
cargo test --locked
python3 bench/corpus.py
```

Run `python3 bench/holdout.py` to download and check pinned upstream image fixtures.

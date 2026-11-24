# UNpaXer

UNpaXer is a Rust CLI and library for unpacking files by their contents. It finds embedded files, repairs some damaged headers, and scans each extracted layer again.

## Quick start

On Linux, install Rust, a C compiler, and the libarchive and libjpeg development packages.

```sh
cargo build --release --locked
target/release/unpaxer unknown.bin -o extracted
```

Use a new output directory. `report.json` records where each file came from, its byte range and SHA-256 when available, and any repairs or limits.

## What it handles today

- Archives and compression including ZIP, TAR, 7z, RAR, gzip, XZ, Zstd, LZ4, and lzop.
- Images and media including embedded pictures, EXIF thumbnails, cover art, and separate audio, video, and subtitle tracks.
- Executables and installers including UPX, PE resources, embedded PE and ELF, Mach-O, NSIS, and Inno Setup.
- Disk images, firmware, and documents including MBR/GPT, FAT, ext, NTFS, exFAT, SquashFS, Android sparse, FIT, and PDF or MIME attachments.

Use `--stego` to search PNG, BMP, and JPEG for hidden data, `--native-only` to skip external decoders, or `--json` to print the report. Optional decoders use `bwrap` and `prlimit` on Linux. Depending on the format, they also need UPX, 7-Zip, qpdf, FFmpeg, innoextract with tar, or Sleuth Kit.

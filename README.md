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

- ZIP and ZIP64, including recovery from missing central directories, plus TAR, 7z, and RAR4/RAR5. The 7z and RAR input limit is 64 MiB.
- gzip, zlib, XZ, bzip2, Zstd, LZ4, WRP1, and hex dumps.
- Embedded JPEG, PNG, GIF, WebP, BMP, TIFF, ICO, AVIF, and HEIF. Also extracts EXIF thumbnails and PNG metadata, and recovers some damaged PNG and JPEG signatures.
- UPX-packed executables, including native recovery for supported PE files. Optional sandboxed UPX on Linux uses `upx`, `bwrap`, and `prlimit`.

Use `--stego` to look for hidden payloads in PNG and BMP pixels and JPEG coefficients. Use `--native-only` for in-process decoding, `--json` to print the report, and `--help` for limits and options.

## Test

```sh
cargo test --locked
python3 bench/corpus.py
```

Run `python3 bench/holdout.py` to download and check pinned upstream image fixtures.

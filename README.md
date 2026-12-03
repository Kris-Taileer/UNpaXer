# UNpaXer

UNpaXer is a Rust CLI and library for recursive file extraction. It identifies formats by their contents, finds embedded files, and repairs some damaged headers.

The built-in decoders are tested on Linux x86-64, Windows x86-64, and macOS Apple Silicon. [Cross-platform CI](.github/workflows/ci.yml)

## Quick start

If the release includes a package for your platform, extract it and run `./unpaxer --native-only unknown.bin -o extracted` from the package directory. In Windows PowerShell, use `.\unpaxer.exe`. [GitHub Releases](https://github.com/Kris-Taileer/UNpaXer/releases)

## Build from source

Install Rust, a C compiler, and the libarchive and libjpeg development packages. On Ubuntu, the library packages are `libarchive-dev` and `libjpeg-dev`.

<details>
<summary>macOS setup</summary>

With Homebrew and the Xcode command-line tools installed, run these commands in your build shell.

```sh
brew install libarchive jpeg-turbo
export UNPAXER_LIBARCHIVE_DIR="$(brew --prefix libarchive)"
export UNPAXER_LIBJPEG_DIR="$(brew --prefix jpeg-turbo)"
```

</details>

<details>
<summary>Windows setup</summary>

Use the Rust MSVC toolchain and Visual Studio C++ Build Tools. Set `$vcpkg` to your vcpkg installation in PowerShell.

```powershell
$vcpkg = 'C:\vcpkg'
& "$vcpkg\vcpkg.exe" install libarchive libjpeg-turbo --triplet x64-windows
$prefix = Join-Path $vcpkg 'installed\x64-windows'
$env:UNPAXER_LIBARCHIVE_DIR = $prefix
$env:UNPAXER_LIBJPEG_DIR = $prefix
$env:Path = "$prefix\bin;$env:Path"
```

</details>

From the repository root, pass an input file and a new output directory.

```sh
cargo run --release --locked -- --native-only unknown.bin -o extracted
```

The CLI shows an extraction summary and reports if a large input may take a while. Use `--verbose` for per-finding details. `report.json` records each finding's source, status, byte range when known, and any repairs or limits. Extracted files have a SHA-256 hash.

## What it handles today

- Archives and streams including ZIP, TAR, 7z, RAR, gzip, XZ, Zstd, LZ4, and lzop.
- Embedded images, EXIF thumbnails, cover art, and basic steganographic analysis with `--stego`.
- PE resources, embedded PE and ELF, Mach-O/FAT, and recovery of some UPX-packed PE files.
- ISO9660, MBR/GPT, FAT, Android sparse images, FIT firmware, and MIME attachments.

Use `--json` to also print the report to stdout. On Linux, omit `--native-only` to enable optional decoders for media tracks, PDF attachments, installers, filesystems, and more. This requires `bwrap`, `prlimit`, and a format-specific tool such as FFmpeg, qpdf, 7-Zip, innoextract with tar, Sleuth Kit, or UPX.

## License

Copyright © 2026 Kris Taileer. Licensed under [GPL-3.0-or-later](LICENSE). See [NOTICE](NOTICE).

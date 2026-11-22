# UNpaXer

A Rust CLI and library for finding, recovering, and recursively extracting layers of a local binary.

```sh
cargo build --release --locked
target/release/unpaxer sample.bin --output extracted
target/release/unpaxer --help
```

Pass a new output directory. Verified results are stored as numbered files. Member names in the input are recorded in the report. Use `--json` to also print the report to standard output.

The built-in scanner recognizes gzip, XZ, bzip2, Zstd, and LZ4 frames at the start of an artifact or inside another file. It exports concatenated frames individually and records each compressed byte range. It also recognizes zlib at the start of an artifact. At the start of an artifact, the gzip and XZ signatures can be inferred from the structure and integrity checks. XZ signature recovery requires a declared block integrity check. [XZ format](https://tukaani.org/xz/xz-file-format.txt) · [LZ4 frame format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md)

ZIP discovery reads the end record and central directory, including for embedded archives and single-volume ZIP64 with a fixed-size end record. Entries can use Stored, DEFLATE, bzip2, or Zstd. UNpaXer can infer damaged local ZIP signatures from matching metadata and the entry CRC. For a file starting with intact local records, it can also recover members using their declared sizes and CRC when the central directory is missing. The container is marked `partial` in that case. ZIP data descriptors without a central directory and encrypted entries require other recovery methods. [ZIP format](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)

TAR support covers USTAR and basic GNU headers. It checks member header checksums, declared sizes, and both end records. TAR headers provide a checksum for metadata. Files carried in TAR have no checksum supplied by the archive. Members with unsupported types are recorded in the report. Extended headers such as PAX and sparse members are outside current coverage. [TAR format](https://www.gnu.org/software/tar/manual/html_node/Standard.html)

UNpaXer recognizes JPEG frames and extracts additional JPEGs from the same file, including consecutive images. The report records each frame's dimensions, offset, and length. JPEGs carved at nonzero offsets are saved byte-for-byte as numbered `.jpg` files. The frame at offset zero is listed in the report and can be opened directly from the input file. JPEG validation checks the marker structure without decoding pixels. [JPEG specification](https://www.w3.org/Graphics/JPEG/itu-t81.pdf)

The report records a source artifact ID, offsets within that artifact, the inferred byte changes, checks performed, and the ID of each output. Identical artifacts share storage. Rejected, unsupported, and budget-limited candidates are visible in the report. A successful CLI exit means the report was written. Check finding statuses for the result of each extraction.

The scan, decoder input, output, depth, count, and time budgets are configurable. XZ decoding has a 128 MiB memory cap. Zstd caps its decoder window at 128 MiB. Built-in recovery currently requires dictionary-free zlib, Zstd, and LZ4 streams.

## UPX

On Linux, put `upx`, `bwrap` (with user namespace support), and `prlimit` on PATH to enable the external UPX decoder. The CLI detects candidates from PE section names or an UPX marker within the first 64 KiB of a structurally valid ELF. For PE files with a supported layout, the CLI attempts native recovery if the external decoder is unavailable or rejects the file and records the external attempt under `decoder_attempts`.

Bubblewrap isolates the external decompressor from the network and binds a private read-only copy of the input plus one writable output file. The decoder has a 512 MiB address-space limit, the remaining output byte budget as its file-size limit, and the run deadline. UNpaXer checks the decoded executable's structure, architecture and bitness before exporting it and scanning it for more layers. A decoded PE can differ byte-for-byte from the executable before packing. The current backend handles candidates accepted by the installed UPX decoder.

```sh
target/release/unpaxer --native-only sample.exe --output extracted
```

`--native-only` uses built-in decoders exclusively. It exports the decoded block from NRV2B, NRV2D, and NRV2E UPX PE images. Intact block metadata enables input and output Adler-32 validation. For AMD64 PE with missing block metadata, UNpaXer checks the standard loader's source and destination pointers, the NRV end marker and alignment padding, and the recovered PE section table. Native UPX blocks and rebuilt files have a 64 MiB size cap. [UPX block header](https://github.com/upx/upx/blob/devel/src/packhead.cpp) · [AMD64 loader](https://github.com/upx/upx/blob/devel/src/stub/src/amd64-win64.pe.S)

For supported AMD64 images, the `upx-pe` step writes a separate PE artifact. It reverses the UPX branch filter, restores imports and DIR64 relocations, builds the original section layout, and checks the resulting PE and entry point. The JSON report links the raw block and records a before-and-after comparison with sizes, SHA-256, entry RVAs and file offsets, directories, and section ranges. Native reconstruction currently handles images without exports, resources, or CLR metadata. Validation is static and does not require loading the rebuilt image. [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

## WRP1 containers and textual dumps

The built-in WRP1 v2 decoder recognizes standalone and embedded containers. It checks the framed body CRC32, verifies frame boundaries and the end marker, and reverses the rolling XOR, nibble swap, RLE, bit-packed fields, and byte deltas. The output file contains the payload bytes. The `wrp` JSON entry records the payload fields and byte counts at every layer. At the start of an artifact, a damaged signature can be inferred when the remaining header, CRC, and inner layers agree.

Offset-prefixed hexadecimal dumps with contiguous decimal or hexadecimal offsets can also feed this pipeline. UNpaXer first decodes the bytes from at least two consecutive rows, then probes the result for containers. The text decoder accepts individual bytes and grouped hexadecimal words with an optional ASCII preview. The report links the decoded output to its text span.

## Tests

```sh
cargo test --locked
```

The UPX round-trip tests build their own fixtures using `cc`, `clang`, and `lld-link` alongside the backend tools. The built-in decoder test also runs with the external tools removed from PATH.

```sh
cargo test --locked --test upx -- --ignored
```

## Reproducible corpus

```sh
cargo build --release --locked
python3 bench/corpus.py --runs 5 --json-out target/corpus.json
python3 bench/corpus.py --compare /path/to/older/unpaxer --runs 5
```

The corpus creates local fixtures with known payloads and checks the hashes of the files written to disk. It checks nested extraction, damaged headers, and negative examples. `zstd` and `lz4` on PATH generate extra fixtures. Both versions run against the same cases in `--native-only` mode. The timings include CLI startup and report writing. Peak RSS, where available, is based on `wait4` process accounting and can include the memory footprint before `exec`. These cases measure regression coverage on the included inputs.

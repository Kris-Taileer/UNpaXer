# UNpaXer

A Rust CLI and library for finding, recovering, and recursively extracting layers of a local binary.

Building requires a C compiler and the libarchive and libjpeg development libraries. The `7z` and `rar` executables are only used to generate optional test fixtures.

```sh
cargo build --release --locked
target/release/unpaxer sample.bin --output extracted
target/release/unpaxer --help
```

Pass a new output directory. Verified results are stored as numbered files. Member names in the input are recorded in the report. Use `--json` to also print the report to standard output.

The built-in scanner recognizes gzip, XZ, bzip2, Zstd, and LZ4 frames at the start of an artifact or inside another file. It exports concatenated frames individually and records each compressed byte range. It also recognizes zlib at the start of an artifact. At the start of an artifact, the gzip and XZ signatures can be inferred from the structure and integrity checks. XZ signature recovery requires a declared block integrity check. [XZ format](https://tukaani.org/xz/xz-file-format.txt) · [LZ4 frame format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md)

ZIP discovery reads the end record and central directory, including for embedded archives and single-volume ZIP64 with a fixed-size end record. Entries can use Stored, DEFLATE, bzip2, or Zstd. UNpaXer can infer damaged local ZIP signatures from matching metadata and the entry CRC. When the directory is missing, it recovers local records at any scanned offset using declared sizes or verified data descriptors. For unknown-length Stored entries, it tests descriptor signatures, the next local or central header, and end of input within the search budget. The container is marked `partial`. Encrypted ZIP entries are outside this coverage. [ZIP format](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)

UNpaXer carves 7z, RAR4, and RAR5 archives at arbitrary scanned offsets using header checksums and declared boundaries. It passes the bounded span to the in-process libarchive decoder and exports regular entries as numbered files. The native archive input cap is 64 MiB. RAR recovery requires a readable end record. Multi-volume archives and encrypted entries are outside current coverage. [7z format](https://github.com/ip7z/7zip/blob/main/DOC/7zFormat.txt) · [RAR 5 format](https://www.rarlab.com/technote.htm)

TAR support covers USTAR and basic GNU headers. It checks member header checksums, declared sizes, and both end records. TAR headers provide a checksum for metadata. Files carried in TAR have no checksum supplied by the archive. Members with unsupported types are recorded in the report. Extended headers such as PAX and sparse members are outside current coverage. [TAR format](https://www.gnu.org/software/tar/manual/html_node/Standard.html)

UNpaXer recognizes **JPEG, PNG, GIF, WebP, BMP, TIFF, ICO, AVIF, and HEIF** by signatures and headers. The input filename can have any extension. The report records the offset, length, and dimensions when available. Images at nonzero offsets are copied byte-for-byte with a format-specific extension. An image at offset zero is listed in the report and remains in the source file.

Validation checks format structure without rendering pixels. PNG includes chunk CRC checks. TIFF extraction covers classic TIFF and derives the extent from referenced directories and data ranges. AVIF and HEIF are identified by ISO BMFF image brands and checked using explicit box sizes and supported local item extents or sequence tracks. BigTIFF, external or indirect item extents, and ISO BMFF boxes with implicit lengths are currently outside this coverage. [JPEG specification](https://www.w3.org/Graphics/JPEG/itu-t81.pdf) · [PNG specification](https://www.w3.org/TR/png-3/) · [WebP specification](https://developers.google.com/speed/webp/docs/riff_container) · [AVIF specification](https://aomediacodec.github.io/av1-avif/)

JPEG APP1 and PNG eXIf records can yield verified JPEG thumbnails through their EXIF offsets. PNG zTXt, iTXt, iCCP, and private ancillary chunks feed the recursive pipeline. Complete PNG chunks with valid CRCs and JPEG streams with surviving JFIF or Exif metadata can be used to infer damaged leading signatures at arbitrary scanned offsets. The report records the original and inferred bytes. The source file remains untouched.

## Steganography

```sh
target/release/unpaxer --native-only --stego sample.jpg --output extracted
```

The optional mode tests the lowest bit planes of PNG and uncompressed BMP samples, including indexed samples, in row and column order with common channel groupings. For JPEG it reads the quantized AC coefficients through libjpeg and tests lower-bit and parity variants. For PNG it also joins IDAT chunks and checks for bytes after the zlib stream or decoded data beyond the declared scanlines.

Sample views test both bit orders and initial bit alignment. Known JPEG, PNG, other image, ZIP, 7z, RAR, gzip, and zlib signatures are checked within the first 64 bytes of each derived view. The report includes the method, channels, ordering, bit plane, and derived offset. Only structurally validated payloads are exported. Printable text and unconfirmed signatures can be reported as `heuristic` without an artifact. The sample cap is four million pixels. PNG analysis covers the first frame. Keyed embedding, encrypted payloads, and arbitrary pixel permutations are outside this coverage.

The report records a source artifact ID, offsets within that artifact, the inferred byte changes, checks performed, and the ID of each output. Identical artifacts share storage. Rejected, unsupported, and budget-limited candidates are visible in the report. A successful CLI exit means the report was written. Check finding statuses for the result of each extraction.

For scanned ranges of at least 4 MiB, UNpaXer uses up to eight Rust threads to search overlapping segments. The main thread orders candidates by source offset, applies extraction budgets, and writes findings. When a decoded stream or archive member already hands a byte range to recursion, the scanner skips candidates inside that range. ZIP archive and entry comments remain available for detection inside the original file.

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

The corpus creates local fixtures with known payloads and checks the hashes of the files written to disk. It checks nested extraction, damaged headers, and negative examples. `zstd`, `lz4`, `7z`, `rar`, and ImageMagick's `magick` on PATH generate extra fixtures. The image cases include format-independent filenames, signatures at scan block boundaries, truncated images, and mixed concatenated formats. Both versions run against the same cases in `--native-only` mode. The timings include CLI startup and report writing. Peak RSS, where available, is based on `wait4` process accounting and can include the memory footprint before `exec`. These cases measure regression coverage on the included inputs.

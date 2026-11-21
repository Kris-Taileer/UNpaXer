# UNpaXer

A Rust CLI and library for finding, recovering, and recursively extracting layers of a local binary.

```sh
cargo build --release --locked
target/release/unpaxer sample.bin --output extracted
target/release/unpaxer --help
```

Pass a new output directory. Verified results are stored as numbered files. Member names in the input are recorded in the report. Use `--json` to also print the report to standard output.

The first release handles classic ZIP entries using Stored or DEFLATE, gzip members, zlib streams at the start of an artifact, and discovery of PE overlays. ZIP discovery uses the end record and central directory, including when the archive is embedded at a nonzero offset. ZIP local signatures can be inferred from matching metadata and checked with the entry's CRC. The first two gzip bytes can be inferred at the start of an artifact if the method and flags are plausible and the decoded data passes the trailer checks.

The report records a source artifact ID, offsets within that artifact, the inferred byte changes, checks performed, and the ID of each output. Identical artifacts share storage. Rejected, unsupported, and budget-limited candidates are visible in the report. A successful CLI exit means the report was written. Check finding statuses for the result of each extraction.

ZIP recovery requires a readable central directory. ZIP64, encrypted entries, zlib preset dictionaries, and executable packers are outside the current format coverage. Concatenated gzip members are exported individually. The scan, decoder input, output, depth, count, and time budgets are configurable.

```sh
cargo test --locked
```

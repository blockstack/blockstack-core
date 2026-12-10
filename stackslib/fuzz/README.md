# Fuzz Testing

This directory contains fuzz targets for the stackslib package using [libfuzzer-sys](https://docs.rs/libfuzzer-sys/).

## Targets

| Target | Input | Checks |
|---|---|---|
| `bitcoin_blocks_parser_parse_tx_raw` | A Bitcoin transaction, at an arbitrary block height and epoch | Parsing it for burnchain operations doesn't panic |
| `p2p_message` | Bytes from a p2p peer | Decoding them as a `Preamble` and as a `StacksMessage`, logging the message, and checking a handshake's signature against the key it carries doesn't panic; each decoded value re-encodes to bytes that decode to the same value |
| `p2p_inbound` | A byte stream from an inbound p2p peer, split into arbitrary reads, with and without the peer's key known | `ConversationP2P::recv` doesn't panic; the messages framed, and whether the connection fails, don't depend on how the stream was split; no message is framed from fewer bytes than the smallest message |

## Requirements

- Rust nightly toolchain, required by `cargo fuzz` for sanitizer
  instrumentation (the default `-s address`). The fuzz targets themselves build
  on stable, so `cargo fuzz run -s none <target_name>` also works on stable.
- `cargo-fuzz` (installed automatically by the coverage script)
- `llvm-tools` component (installed automatically by the coverage script)

## Running Fuzz Tests

List available targets:

```bash
cargo +nightly fuzz list
```

Run a fuzz target:

```bash
cargo +nightly fuzz run <target_name>
```

## Coverage Reports

The `report-coverage.sh` script generates HTML/text coverage reports for fuzz targets.

### Basic Usage

```bash
bash report-coverage.sh <target_name>
```

### Options

Use `text` to show a console summary:

```bash
bash report-coverage.sh <target_name> text
```

### Output

The script creates:

- **HTML Report**: `coverage/<target>/html/index.html` - Interactive coverage view
- **Text Report**: Console summary (when using `text` option)

### File Locations

- Profile data: `coverage/<target>/coverage.profdata`
- HTML reports: `coverage/<target>/html/`
- Coverage binaries: `target/*/coverage/*/release/<target>`

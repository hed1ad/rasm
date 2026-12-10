# rasm

A Linux-first reverse-engineering tool (binaries: `dasm`, `dasm-gui`): a native disassembler with a headless core, written in Rust with a Qt 6 interface.

> **Status: preview (0.2).** It analyses x86-64 ELF binaries and opens them in a desktop UI, but it is not hardened yet. **Do not open untrusted or malicious files with this version.**

## What works

- **ELF loading** with a bounds-checked parser: segments, sections, symbols, relocations, PLT/GOT, TLS, DWARF names and `.eh_frame` function boundaries.
- **x86-64 analysis**: recursive descent, control-flow graphs, cross-references, strings, tail calls and `noreturn` detection, running in the background.
- **`dasm` CLI**: headless analysis with stable JSON output.
- **`dasm-gui`**: a virtualized listing, function, string and import lists, a Ctrl+K command palette, navigation history, inline rename and comments, and undo/redo.
- **Projects**: edits are stored in a SQLite journal and survive restarts.

## Known limitations

- x86-64 only. No decompiler, graph view, hex view or plugins yet.
- C++ and Rust names are not demangled.
- Analysis resolves bounded x86-64 `switch` tables with absolute addresses or signed offsets relative to the table. Other dispatch patterns remain indirect.
- Byte edits and function or code/data changes trigger a fresh background analysis. Large inputs can reach analysis limits.
- The interface is functional but unpolished; a redesign is planned.

## Building

You need Rust 1.89+, Qt 6.8+, CMake, Ninja and a C++ compiler. The UI build fetches the pinned CXX-Qt CMake helpers.

```bash
cargo build --release -p dasm-cli
cmake -S ui -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

### Offline GUI builds

Prepare local copies of [cxx-qt-cmake 0.10.0](https://github.com/KDAB/cxx-qt-cmake/tree/0.10.0)
and [Corrosion 0.5.2](https://github.com/corrosion-rs/corrosion/tree/v0.5.2).
Populate Cargo's cache with `cargo fetch --locked` while online, or supply
vendored crates through Cargo's source configuration. Then build with:

```bash
cmake -S ui -B build/offline -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDASM_OFFLINE=ON \
  -DFETCHCONTENT_SOURCE_DIR_CXXQT=/path/to/cxx-qt-cmake \
  -DFETCHCONTENT_SOURCE_DIR_CORROSION=/path/to/corrosion
cmake --build build/offline
```

If CMake can find an installed Corrosion package, the Corrosion source path
can be omitted. Offline mode uses the checked-in Cargo lockfile and fails if
a dependency is missing locally.

## Usage

```bash
target/release/dasm analyze /usr/bin/ls
target/release/dasm analyze /usr/bin/ls --json | jq .stats
target/release/dasm analyze /usr/bin/ls --project ls.dasm

build/dasm-gui /usr/bin/ls
```

In the GUI:

| Key | Action |
|---|---|
| Ctrl+K | Command palette: go to a function, address or string, or run a command |
| Alt+← / Alt+→ | Navigate back and forward |
| Enter or click | Follow a reference |
| N | Rename |
| ; | Comment |
| Ctrl+Z / Ctrl+Shift+Z | Undo / redo |

## Development

```bash
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cmake -S ui -B build/tests -G Ninja -DDASM_TEST_HOOKS=ON
cmake --build build/tests
QT_QPA_PLATFORM=offscreen ctest --test-dir build/tests

scripts/fixtures/build.sh
DASM_BIN=target/release/dasm DASM_STRICT=1 cargo test -p dasm-tests --test golden
```

To measure first analysis publication, event-loop gaps and listing repaint time
on a real ELF, run the optional Qt benchmark:

```bash
QT_QPA_PLATFORM=offscreen DASM_BENCH_BINARY=/path/to/binary build/tests/test-listing realBinaryLatency
```

The golden tests compare results against `readelf`, `objdump` and `nm`. Fuzz targets are in [`fuzz/`](fuzz/README.md). Architecture decisions are in [`docs/adr/`](docs/adr/README.md) and the design document is [`docs/design.md`](docs/design.md); both are currently in Russian.

To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## License

Apache-2.0, see [`LICENSE`](LICENSE). The UI links against Qt (LGPL-3.0).

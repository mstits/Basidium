# Contributing to Basidium

## Before You Start

All contributions must be for authorized, defensive, or diagnostic use cases. Pull requests that add capabilities intended for unauthorized use against third-party systems will not be accepted.

## How to Contribute

1. Fork the repository and create a branch from `main`
2. Make your changes
3. Build cleanly with zero warnings:
   ```sh
   make clean && make
   ```
4. Run the test suites (no root required):
   ```sh
   make check          # selftest + scenario validation across examples/
   make test           # cargo test: every flag, error path, packet-builder
                       # content, RNG determinism, profile loader,
                       # --diff regression detection, exit contracts
   make golden         # 44-case golden contract vs the frozen v2.6.1 captures
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   ```
   `make check-all` runs the tests, golden, format and lint steps together.
   `rust-toolchain.toml` pins the Rust version, so rustup picks the right one.
   Live injection is tested by hand with `scripts/on-metal.sh`, only on an
   isolated lab bench.
5. New CLI flags must add `cargo test` accept and reject cases, plus a
   golden case when the flag produces stable artifacts (reports, pcap
   bytes, stdout).
6. Open a pull request with a clear description of what changed and why.

## Code Style

- rustfmt (`cargo fmt`); clippy pedantic clean — any `allow` needs a
  justifying comment
- `unsafe` is denied crate-wide except in `src/pcap_ffi.rs`, `src/live.rs`
  and `src/tui.rs`
- No `unwrap`/`expect` outside startup and tests
- New packet builders must include a corresponding selftest case
- Frames are built with explicit byte writes, not packed structs, and each
  new builder gets a golden wire fixture
- Rate/mode handoff to the engine goes through the shared `TuiLive` cell
  and per-tick config shadows — do not introduce other write paths

## Reporting Bugs

Open a GitHub issue with:
- What you ran (full command)
- What you expected vs. what happened
- OS, rustc version, libpcap version

For security issues, see [SECURITY.md](SECURITY.md).

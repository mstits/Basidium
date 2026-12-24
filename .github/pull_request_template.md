## What does this change?

## Why is this change needed?

## Checklist
- [ ] `make clean && make` builds with zero warnings
- [ ] `make check` passes (selftest and scenario validation)
- [ ] `make check-all` passes (tests, golden contract, rustfmt, clippy)
- [ ] New CLI flags have accept and reject cases in `tests/cli_suite.rs`
- [ ] New packet builders have a selftest case and a golden wire fixture
- [ ] No `unwrap` or `expect` outside startup and tests
- [ ] No new `unsafe` outside `src/pcap_ffi.rs`, `src/live.rs` and `src/tui.rs`
- [ ] README, man page, `--help` and bash completion match the change

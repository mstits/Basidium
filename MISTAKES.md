# Mistakes ledger

Evidence log, newest first. Each entry has four fields: what happened, root
cause, consequence, prevention. The bracketed tag names the root-cause family.
Past six entries, a script derives a tally table here.

## 2026-12-23 [docs-drift] v3.0.0 docs described features the Rust code lacks

- **What happened:** README, man page and `--help` promised multi-threaded sending and
  macOS/BSD NIC statistics. `src/live.rs` sends from one thread and `src/nic_stats.rs`
  reads Linux sysfs only. The PR and issue templates still described the C build.
- **Root cause:** The cutover swept docs for C names, not for behavior. The gaps were
  recorded in module comments and the PR text, not in user docs.
- **Consequence:** Anyone using `-t 16` for load would have trusted a rate that was
  never sent. Checking the claims also exposed a TUI path bug (`/sys` instead of
  `/sys/class/net`) that hid NIC statistics on Linux. Both corrected before the push.
- **Prevention:** A divergence noted in code goes in the README's known gaps in the same commit.

## 2026-12-23 [stale-build] Makefile does not rebuild after a source edit

- **What happened:** After merging `rust-cutover` (`9f226ab`), `make -n -W src/tui.rs all`
  reports "Nothing to be done". `make install` on a clean tree also stops with
  "No rule to make target target/release/basidium".
- **Root cause:** `$(TARGET)` in `Makefile` lists no prerequisites, so make only
  checks that the file exists. `install` depends on `$(RELEASE)`, which has no rule.
- **Consequence:** `make check`, `make golden` and `make precedence` can pass against
  an old binary. The merge results are unaffected: `cargo build` ran first.
  Fixed the same day: both binary targets are phony and `$(RELEASE)` has a rule.
- **Prevention:** A make target that wraps cargo is phony, so cargo decides what is stale.

## 2026-12-23 [toolchain-drift] Clippy gate fails on the local toolchain

- **What happened:** `cargo clippy --all-targets -- -D warnings` fails at
  `src/tui.rs:1257` (`collapsible_match`) on Rust 1.95.0. The branch was checked on 1.97.0.
- **Root cause:** The 1.97.0 pin lived only in `.github/workflows/ci.yml`. No
  `rust-toolchain.toml` applied it locally.
- **Consequence:** The lint gate gives different answers on different machines. Build
  and tests are unaffected. Fixed the same day with `rust-toolchain.toml`. The workflow
  was deleted, so the version has one home.
- **Prevention:** Pin the toolchain in the repo, where local commands read it.

# Basidium ROADMAP

## Rust migration status

The v3.0.0 Rust migration is on `main`. GitHub marks
[PR #1](https://github.com/mstits/Basidium/pull/1) as closed without a merge.
The final `rust-cutover` commit
[`700d92d`](https://github.com/mstits/Basidium/commit/700d92d1f84959a4b47b521ef04984e8ea06d44d)
and [`9f226ab` on `main`](https://github.com/mstits/Basidium/commit/9f226ab5f0b274aa737096de25ac82afe1975ff1)
have the same Git tree. Every tracked file at the tip of the PR was therefore
present on `main` before the follow-up changes. No separate merge is pending.

The [changelog](CHANGELOG.md) tracks subsequent changes, including the
stricter checks for incomplete reports. The migration phases below are a
historical record. Live hardware validation remains open.

## Open Items

| Item | Notes |
|---|---|
| Live hardware checks | Throughput against C, the sniffer, and the TUI on a real terminal. Run `scripts/on-metal.sh` on a lab bench |
| Multi-threaded sending | `-t` is accepted but one thread sends. C used one sender per thread |
| NIC statistics on macOS and BSD | The C `getifaddrs` reader is not ported |
| `cargo-fuzz` targets | The offline smoke suite runs in `cargo test`; long fuzz runs do not exist yet |
| AF_XDP sender | The faster TX backend |
| Multi-host coordination | Designed alongside the AF_XDP sender |
| Receiver mode for `--detect` | Closes the macOS gap where BPF captures our own frames |

## The Destination — Complete Rust Migration

Basidium migrates from C to Rust in full. Not a port of the docs — a port of
the engine, judged by four bars:

| Bar | Gate |
|---|---|
| **Optimized** | TX fast path meets or beats C's Mpps/core on identical hardware and run configs; no allocation in the steady-state send loop; equal or better pps accuracy at low rates |
| **Stable** | No panics on any input path (no `unwrap`/`expect` outside startup and tests); graceful SIGINT/SIGTERM behavior preserved; MSRV pinned |
| **Secure** | `unsafe` confined to named, audited socket/BPF shims with documented invariants; `cargo-deny` + `cargo-audit` run locally before a release; every parser fuzz-clean under `cargo-fuzz` |
| **Reliable** | Contract parity pinned by tests: every CLI flag and exit code (including `--stop-on-degradation` → 2), NDJSON/CSV/compact report schemas, `--seed`/`--diff` determinism, `cargo test` plus the 44-case golden harness passing against the Rust binary |

Why: v2.6.1 alone shipped an ASan-confirmed stack overflow
(`-J 9216 -V N --qinq M`), a divide-by-zero SIGFPE, and a silently disabled
fail-fast exit code. These are bug classes Rust removes by construction
instead of by review cycle. The C era's defenses — packed structs with
`_Static_assert`, three sanitizer suites, 163 assertions — become unnecessary
overhead the day the last raw pointer leaves.

End state (stated 2026-12-23): the finished repo contains **no C code at
all**. Every `.c`/`.h` file is deleted as its Rust replacement passes the
gates — not commented out, not kept "for reference". The gcc build rules
leave the Makefile, `tests/run-all.sh` is superseded by `cargo test` plus
the golden harness, and `tests/rng_probe.c` is retired once its anchors are
re-verified in-tree. What remains is Rust sources, data files (`examples/`,
`tests/golden/`), and docs (README, man page, ROADMAP/AUDIT/THREAT-MODEL).

## Compatibility Contract (frozen during and after migration)

Basidium's users are scripts, TUIs, and CI gates. During migration nothing
observable changes:

- CLI flags and semantics
- Exit-code matrix (`--stop-on-degradation` exits 2; `--diff` gates stay
  sign-tolerant)
- Report formats: NDJSON, CSV, compact — field names and ordering
- `--seed` determinism: same seed → same RNG stream. The SplitMix64-seeded
  128-bit state machine in flood.c:132–152 is ported bit-exact, not
  re-derived from a Rust RNG crate
- Wire format: every `build_packet_*` frame (mac, arp, dhcp, pfc, nd, lldp,
  stp, igmp, …) byte-identical, verified against pcap fixtures
- Named profiles load in both directions across the cutover

## Phase 0 — Freeze the Contract (C stays the oracle)

Status: complete 2026-12-23. `tests/golden/` holds the 40-case manifest
(18 byte-exact wire fixtures, 2 structural report fixtures, 17 exit-code
cases, 3 deterministic-stdout cases) — `make golden` verifies 40/40 against
the C oracle. Cargo scaffold green (clippy pedantic, rustfmt, MSRV pinned).
The manifest records current behavior
*including* the usage-error exit-2 wart (THREAT-MODEL T4) — any contract
amendment is a conscious fixture change in the same commit as the fix.

- Golden fixtures emitted by the C binary, consumed by both tracks: pcap-out
  captures per flood mode, NDJSON/CSV report snapshots, exit-code matrix
- Cargo workspace scaffold (`basidium` lib + bin), MSRV pin, clippy pedantic
  + rustfmt, local gates (test, clippy, fuzz-smoke, perf-smoke)

## Phase 1 — Pure Logic, Zero Unsafe

Port in risk order; each module is diffed byte-for-byte against C output on
fixture inputs before its C source is deleted:

1. `diff.c` → regression diff engine
2. `report.c` → NDJSON/CSV/compact emitters
3. `profiles.c` → profile loader/validator
4. `tco.c` → scenario parser
5. `nccl.c` → nccl-tests output parser
6. `nic_stats.c`

`cargo-fuzz` on every parser. The differential harness runs the C binary and
the Rust build side by side on identical inputs.

Fuzz status after the cutover: `tests/fuzz_smoke.rs` provides the offline
half — 80k+ deterministic mutations of the golden-fixture corpus through
every privileged-context parser (pcapfile, json, diff, nccl, profiles,
tco), asserting clean `Result`/`Option` outcomes with coverage probes that
fail if the corpus stops reaching the deep layers.  It found and fixed a
real gap before libFuzzer ran: the replay reader honored an unbounded
attacker-supplied `snaplen` (the C tool delegated this to libpcap's
`pcap_check_header`, which clamps to `MAXIMUM_SNAPLEN`) — fixed with the
same clamp.  The remaining half is nightly `cargo-fuzz` targets once the
network allows the install; the smoke suite runs in `cargo test` today.  The
exotic flag-precedence combinations are verified by
`tests/golden/precedence_diff.py` (39 combos byte-identical against
the C v2.6.1 oracle, `make precedence`).

Status 2026-12-23: `diff.c` ported (`src/json.rs` + `src/diff.rs`, zero
unsafe). Gates green: 17/17 unit tests, clippy pedantic `-D warnings`, fmt;
golden C contract still 40/40; golden Rust subset 14/14 (`--contract rust`);
differential C-vs-Rust byte-identical stdout + equal exit codes on all five
diff fixture pairs at `-60` busbw threshold. AUDIT fixes landed in the port:
M2/H8 (bounded string-aware JSON replaces substring scanning; >256-step
reports refused with a diagnostic instead of silently truncated — verified:
C exits 0 on a 300-step report, Rust exits 1) and H4 (usage errors exit 1,
recorded as `RUST_AMENDMENTS` in the golden harness).

Also 2026-12-23: `report.c` ported (`src/report.rs`).  Emitters are pure
functions over a `ReportData` snapshot; byte layout pinned against C-oracle
captures (`tests/golden/report-c/`) inside `cargo test` — JSON and CSV both
match after masking the same volatile fields the golden harness masks.  The
compact form is now rendered in memory and written once (fixes the
compact-rewrite truncation-without-unlink hazard, report.c:276-298); the
unlink-on-failure guarantee covers both paths.  Engine-side wiring (who
fills `ReportData`) lands in Phase 3; the auto-generated report filename is
deferred there too (needs localtime; golden cases always pass explicit
paths).

Also 2026-12-23: `profiles.c` ported (`src/profiles.rs`, with `src/config.rs`
holding the effective-config snapshot + `print_effective_config` port and
`src/modes.rs` the mode-name table).  Gated end-to-end: ten captured
profile fixtures (`tests/golden/profile-c/`) run through both binaries with
`--profile NAME --print-config` — nine byte-identical on stdout+stderr+exit,
`--list-profiles` matches as a set, and the four load-failure cases have
byte-identical stderr including the `errx` line.  One documented amendment:
C silently ignores indented keys (`  pps=777` parses as key "  pps" and
vanishes — C exits 0); Rust refuses with a line-numbered diagnostic
(audited as a silent-drop hazard on a network-impacting tool).  AUDIT F9
also fixed in-port: profile names ≥ 64 bytes are refused at load entry
(C saved them but hid them from `--list-profiles`).  Suite now 47/47.

Also 2026-12-23: `tco.c`'s scenario parser ported (`src/tco.rs`) with the
`--validate` CLI action and store-only `--scenario` wired (C loads the
scenario at engine start, after `--print-config` exits, so a store is
faithful).  Twelve captured fixtures (`tests/golden/tco-c/`): ten
byte-identical on stdout+stderr+exit, plus `--scenario --print-config`
parity.  Two documented amendments, both killing C scanf artifacts: the
`%15s` token cap (over-long mode tokens get a misleading generic error in
C; Rust reports `unknown mode '<full token>'`) and silent absorption of
junk durations (`mac 1000 5x` parses as 5 s in C; Rust refuses).  Suite
now 56/56.  Remaining Phase 1 queue: nccl → nic_stats, then `cargo-fuzz`
on all parsers.

Also 2026-12-23: `nccl.c`'s pure surface ported (`src/nccl.rs`) — the
`nccl-tests` output-line parser and the baseline selection rule, pinned
against an 18-vector probe compiled against the real `nccl_parse_line`
(scratch harness; verdicts transcribed as a test table, float fields
compared by `to_bits`).  Two documented amendments kill scanf artifacts:
clean numeric tokens required (C accepts `-5` → `u64::MAX-4` and 23-digit
sizes via `strtoull` wraparound) and no `%15s` cap (C drops rows whose
type/redop token exceeds 15 chars via the glue effect).  The fork/execvp
orchestration and the shared `nccl_state` are Phase 3 engine material —
and Rust ownership makes the audited H1 `results[-1]` race structurally
impossible.  Suite now 60/60.

Also 2026-12-23: `nic_stats.c`'s Linux sysfs branch ported
(`src/nic_stats.rs`) with a synthetic-sysfs-root test design (the reader
takes the sysfs root as a parameter; production passes `/sys/class/net`).
Interface names are validated before touching a path — C's
`snprintf("/sys/class/net/%s/…")` accepted `/`-containing names that
escape into arbitrary paths (red-team finding, fixed in-port).  The
macOS/BSD `getifaddrs` branch and unknown-platform stub stay C until the
Phase 3 shim layer (unsafe FFI, same as pcap).  Suite now 64/64.

## Phase 2 — Packet Builders — COMPLETE

`flood.c`'s `build_packet_*` family → `builders.rs`.

Also 2026-12-23: **Phase 2 complete — packet builders ported**
(`src/builders.rs`): all eight frame builders (`build_packet_{mac,arp,
dhcp,pfc,nd,lldp,stp,igmp}`), `ip_checksum`, `randomize_mac`,
`get_target_ip`, VLAN/QinQ tag insertion, payload patterns, the
`build_for_mode` dispatch, and the worker loop's build side as a pure
`emit_frames` (template-then-overwrite fast path + memset-on-mode-switch
hygiene, exactly as flood.c:791-860).  The wire contract is now pinned
**byte-exact**: 18 fixtures captured from the C oracle
(`tests/golden/wire/*.bin`, digests cross-checked against
`MANIFEST.json`'s `frames_sha256`) all match the Rust output under
`--seed 42` — including the fast path (template + 2 raw-u64 MAC draws,
r1→source r2→dest), stealth OUI, VLAN range, QinQ jumbo guard, payload
patterns, and targeted/suffix IPs.  Suite now 73/73.  Documented
amendments: ND keeps C's zero ICMPv6 checksum by design (audited
finding); the learning-aware source-MAC redraw is deferred with the
sniffer (needs the learned set; `emit_frames` refuses `learning=1`
meanwhile).  Plan deltas from the original Phase 2 list below: the wire
structs are built by explicit byte writes instead of `#[repr(C, packed)]`
(no ABI games in Rust; the length invariants moved into the byte-exact
fixtures), and the proptest dependency is still pending the offline
tooling constraint — the golden fixtures carry those regression duties.

## Phase 2 — Packet Builders (original plan)

`flood.c`'s `build_packet_*` family → `builders.rs`.

- `#[repr(C, packed)]` wire structs with const size asserts — the direct
  successor to the `_Static_assert` ABI guards in CONTRIBUTING.md
- Property-test suites (proptest): IP checksums, the RFC 2236 IGMP checksum,
  header field invariants, QinQ/jumbo buffer bounds — the 2.6.1 overflow
  class gets a compile-time and property-test guarantee instead of an ASan
  run
- pcap fixture byte-parity gate per mode

## Phase 3 — Fast Path and Runtime

### 3a — offline engine — launcher + orchestrators COMPLETE (2026-12-23)

- **`nccl::run_nccl`** (port of `nccl_run_thread`, nccl.c:90-183): no-shell
  `Command` spawn (preserving the execvp fix), strtok_r-equivalent
  space/tab tokenization, ≤16 result collection, C's exit-code mapping
  (`128+signal`, spawn failure → 127 + "nccl-tests exited with code 127"),
  `rc != 0 && no rows` → error state, `rc != 0 && rows` → DONE with
  partials.  Amendments: parses stdout only (C merged stderr into the
  pipe; stderr is drained concurrently for deadlock-safety), no silent
  64-argv cap, no 512-byte fgets cap.  7 launcher tests with stub shell
  scripts mirroring run-all.sh §23-25.
- **`engine.rs`** — `sweep_thread_func`, `tco_thread_func`, the CLI status
  loop, and `log_event` as clock/runner/NIC-injected pure functions
  (`run_offline`).  19 tests on a frozen clock: 2-step sweep structure,
  degradation gate (exit 2, `halted_early`, SWEEP_STOP event, baseline =
  max while representative = last), first-step-trip (last < max),
  baseline-set-once, 128-step cap, TCO mode switching, `+nccl` logged
  unconditionally on the step, TCO_STEP_DONE's baseline-gated nccl
  segment, `-n` budget truncation across steps, NDJSON byte format,
  unscaled C wraparound NIC deltas, event-log escaping, UTC civil-date
  formatter.
- Known divergences (documented, fixture-masked): `pps_achieved`/
  `duration_s`/`peak_pps` are idealized; `-l` timestamps are UTC (C stamps
  localtime with a bogus `Z`); report `generated` is true UTC.
- Suite 99/99; clippy pedantic `-D warnings`; `make golden` 40/40;
  `make check` pass.  Zero unsafe.

### Next in Phase 3

- Full getopt CLI port (all flags with exact `parse_int_range`/getopt error
  semantics) wiring `run_offline`, `--report`/`--csv` emission, `--pcap-out`
  (pure-Rust pcap writer), `--pcap-replay` parse path
- Differential fixtures: `--dry-run --sweep --nccl-binary stub.sh` deg/flat/
  inf reports vs the C oracle (masked-field compare)
- Live injection shim (raw socket/pcap FFI — first `unsafe` carve-out),
  sniffer, fail-open detector, signals

- libpcap TX loop, rate limiter, per-thread `rng_state`, sweep and TCO
  threads, signal handling
- Perf gate before the C fast path retires: equal or better Mpps/core at the
  same CPU; the gate is a merge blocker, not a follow-up
- **The AF_XDP TX backend lands here, in Rust.** v2.7's "faster TX backend"
  is built once in the destination language, not twice
- Miri on the logic crates; zero UB tolerable anywhere

## Phase 4 — TUI — COMPLETE (2026-12-23)

- `tui.c` (~48 KB of ncurses) → `src/tui.rs`: pure-std ANSI, not ratatui —
  the migrated repo builds offline, no ncurses dependency.  Same key
  bindings, same panels (header/stats/sparkline/config/NCCL/log/keys),
  same disclaimer/intro/help/profile overlays, same STANDBY gate and
  fail-open alert.  Keys and panel content are the contract, pixels are
  not (per the risk note below — upheld by design).

## Phase 5 — Cutover — COMPLETE (2026-12-23)

- Every `.c`/`.h` deleted (basidium, flood, nccl, tco, profiles,
  nic_stats, report, diff, tui), plus `tests/run-all.sh` and
  `tests/rng_probe.c` — the end state above is reached: no C code at all.
- Makefile rewritten cargo-only (`make test` = `cargo test`, `make golden`
  verifies the Rust binary against the frozen C captures under
  `--contract rust`); man page + README rewritten around the Rust layout;
  version stamped 3.0.0.
- Remaining open item, on-metal only: the perf gate (TX fast path
  Mpps/core) and live TUI interaction on real interfaces — tracked for
  the PR target system.

## Risks

- **RNG parity.** No Rust RNG crate will reproduce flood.c's stream. The
  state machine must be ported verbatim or `--seed`/`--diff` regression gates
  break at cutover.
- **Fast-path regression.** The libpcap send loop is where abstraction costs
  frames. The perf gate blocks the merge.
- **TUI drift.** ncurses → ratatui will not be pixel-identical; key bindings
  and panel content are the contract, pixel positions are not.
- ~~**Two toolchains.**~~ RESOLVED at cutover: one toolchain remains; the
  differential harness ran both to parity (44/44) until the C code retired.

## Non-Goals (unchanged from README Scope)

- Not a realistic PFC backpressure simulator
- Not a substitute for a real training workload
- Never for production fabrics

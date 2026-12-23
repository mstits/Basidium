# Basidium v2.6.1 — Adversarial Audit (full codebase, line-by-line)

Date: 2026-12-23. Method: personal line-by-line reads of the two
highest-stakes files (flood.c 1,483 lines; basidium.c 910) plus profiles.c,
nccl.h, and all headers; two independent review squads covered tui.c/tui.h
and report/diff/profiles/nccl/tco/nic_stats. Every critical/high finding was
spot-verified first-hand against the cited lines before promotion. All
reproductions are OFFLINE (`--dry-run`, `--pcap-out`, `--validate`,
`--diff`, `--selftest`, pty-driven `--tui`); no probe ever passed `-i` and no
packet ever left the machine (standing rule: live injection only in an
isolated lab window). Groundwork: suite 163/163 PASS, golden contract 40/40,
clean -Wall/-Wextra build.

Severity = real-world impact for the tool's actual jobs: lab qualification
runs and CI gates that consume exit codes and reports.

---

## HIGH

### H1. NCCL results race: `result_count` re-read unmutexed → `results[-1]` OOB, garbage busbw into the degradation gate
- flood.c:1103 checks `nccl.status == NCCL_DONE && nccl.result_count > 0`,
  flood.c:1106 re-reads `nccl.result_count` to index `nccl.results[...]` —
  no mutex (nccl.c:35's `nccl_mutex` is `static`, so external readers *cannot*
  take it). Same pattern at tco.c:195-197.
- Any thread may call `nccl_launch()` concurrently (TUI 'n' key, tui.c:1295);
  it zeroes `result_count` under the mutex readers don't hold (nccl.c:197).
  Interleaving: consumer passes the check → launch zeroes count → consumer
  indexes `results[-1]` → garbage busbw stored as the step's NCCL result,
  marked valid, consumed by `--stop-on-degradation` (flood.c:1117-1128) and
  the report. C11 data race on plain fields; nccl.h:41-48's publication
  comment only orders same-run producer/consumer pairs, not launch-reset.
- Spot-verified first-hand (mutex visibility, double-read, zeroing).

### H2. TUI profile load mid-session: silent teardown, UAF window, and a deterministic SIGABRT in dry-run
- tui.c:861 calls `profiles_load(..., &conf)` with no `is_started`/`is_running`
  guard and ignores the return. `profiles_load` rewrites ~27 conf fields
  including the sweep block (profiles.c:321-325) while the sweep thread
  re-reads those fields every iteration (flood.c:1045-1070) — a load from a
  non-sweep profile makes the loop condition fail and tears the session down
  with "Done." (reproduced in a dry-run pty session mid-sweep, exit 0).
- `profiles_load` does `free(cfg->interface)` (profiles.c:269). In
  `--dry-run`/`--pcap-out` sessions `conf.interface` is a string literal
  ("dry-run"/"pcap-writer", basidium.c:680/692) → free of a non-heap pointer
  → SIGABRT. Reproduced deterministically offline ("pointer being freed was
  not allocated"). With `-i`, sweep/TCO threads pass `conf.interface` to
  `nic_stats_read` up to a hold-period after the load → use-after-free window.
- Also races per-frame plain reads (vlan_id, packet_size, payload,
  burst_count; flood.c:316-389, 863-877) against a mid-burst load.

### H3. SIGINT/SIGTERM swallowed while any TUI overlay is open; `--duration` unenforced during overlays
- Signal handler only sets `signal_stop` (basidium.c:121); only the main loop
  propagates it (basidium.c:801). draw_help/draw_profile_menu block in
  `getch()` loops that discard ERR (tui.c:855, no default case at tui.c:790),
  so Ctrl-C and `kill -TERM` cannot stop active injection while help/profiles/
  intro is open, and the `--duration` window is overrun for as long as the
  operator sits in the overlay (duration checked only in the main loop,
  basidium.c:808-813). Reproduced: SIGINT with help open → alive at +2s;
  control exits <1s. (conf.count is still honored by workers, flood.c:792.)

### H4. Exit-code collision: usage errors exit 2 — the same code the docs define as "regression detected"
- basidium.c:613 (unknown flag) and basidium.c:697 (missing -i) call
  `usage_and_exit(2)`. README:429: "# Exit 2 means regression — fail the
  job." The suite itself pins validation errors at 1
  (tests/run-all.sh:108,122,129,184,475). Live-verified: typo'd flag → 2;
  `-M arp` without -i → 2. In a CI gate, a broken invocation reads as a
  fabric regression (false alarm), and alarm fatigue erodes the real signal.
- Fix is a conscious contract amendment (usage/validation → 1), golden
  fixtures amended in the same commit. THREAT-MODEL T4.

### H5. ICMPv6 ND frames ship with checksum 0 — the mode is partially defeated against its stated target
- flood.c:570 `ns->checksum = 0;` (acknowledged flood.h:133). RFC 4443
  requires a valid checksum; routers — the actual target of an ND flood —
  validate it and drop the frames. Same defect class as the 2.6.1 IGMP fix.
  The measurement silently degrades to noise on compliant targets.

### H6. Fail-open detector: 16-bit ip_id match with no correlation — false positives are arithmetic, spoofable by any segment host
- The sniffer flags fail-open on ANY IPv4 frame whose ip_id equals the 16-bit
  probe signature. At ~10k IP frames/s that's a false hit every ~6.5k frames
  (~0.15/s) by birthday math; any host can also spoof it deliberately →
  false "fail-open detected" → exit 2 / false CI alarm (THREAT-MODEL T6).

### H7. Silent failure → cosmetic success (three independent paths)
- Workers hitting 256 consecutive inject failures exit silently; the run
  still ends "Done. Total sent: N" with exit 0 (flood.c worker tail).
- Replay thread that cannot open the interface warns once and continues
  (flood.c:978-1023); main reports success.
- nccl-tests child that dies AFTER emitting ≥1 data row is published as
  NCCL_DONE with partial rows (nccl.c:171 `if (rc != 0 && count == 0)`) —
  sweep/TCO mark the step valid from a failed measurement.
- For a tool whose job is gating, swallowed failures are the most dangerous
  category. Live repro excluded by the lab rule; code-verified throughout.

### H8. `--diff` silently drops steps beyond 256 → demonstrated false "OK" (exit 0)
- parse_steps caps at MAX_STEPS=256 with no diagnostic (diff.c:167) and the
  "step counts differ" note fires only when counts differ (diff.c:220-223) —
  two >256-step reports both truncate to 256, the note never prints, and a
  regression confined to steps 257+ yields "OK: no step exceeded thresholds."
  Demonstrated with crafted 300-step reports (exit 0; in-range control
  correctly exits 2). Self-produced reports cap at 128/64 steps, so this
  bites exactly the untrusted/hand-merged inputs diff.c says it must defend.

---

## MEDIUM

### M1. Default NCCL args emit 26 rows but parsing stops at 16 — the "largest message" representative is the 256 KiB row; early fclose can SIGPIPE the child
- Default `-b 8 -e 256M -f 2 -g 1` (nccl.c:30) → 26 data rows; the read loop
  breaks at NCCL_MAX_RESULTS=16 (nccl.c:154-156). Every consumer treats the
  last parsed row as the largest/representative (nccl.c:243, flood.c:1104,
  tco.c:196, nccl_set_baseline) → baselines and degradation percentages are
  computed from the 256 KiB operating point; the large-message rows that
  characterize fabric health are silently discarded. The parent also fcloses
  the pipe (nccl.c:161) before waitpid (nccl.c:164) — a still-writing child
  dies by SIGPIPE (rc=141), which then feeds H7's partial-DONE path.

### M2. `--diff` array/step scanning ignores JSON string context — silent misalignment
- The depth scan walks raw bytes with no string-literal state (diff.c:159-
  163): a `]` or `[` inside a step string terminates/extends the array scan
  at the wrong offset (demonstrated: 0 steps parsed → gate exit 0). Per-step
  framing uses strchr '{'/'}' (diff.c:168-171) with the same blindness, and a
  malformed step can borrow the next step's value across its own `}`
  (demonstrated: spurious -90% row for a step that had no data). diff.c:9-12
  promises to fail loudly on hand-edited reports; these paths silently
  misalign instead.

### M3. Profiles: malformed/indented/unknown lines silently skipped — typo'd rate loads as UNLIMITED
- Lines failing `sscanf("%63[^=]=%255[^\n]")`, keys with leading whitespace,
  and unknown keys all continue with no diagnostic (profiles.c:260). conf is
  memset to 0, so `pps 1000` (missing `=`) loads as pps=0 — documented as
  "unlimited" — and the load reports success (demonstrated via
  `--profile X --print-config`: pps=0, exit 0, no warning). Values >255 chars
  silently truncate. Severity: an operator who typos the rate gets an
  uncapped injection run.

### M4. `profiles_save` writes the interface value unescaped — newline injects config lines into persisted state
- profiles.c:195 emits `interface=%s\n` verbatim; any `\n<key>=<value>`
  inside the value becomes a real profile line honored by later loads
  (demonstrated: interface "eth0\npps=42\nmode=arp" → pps=42, mode=arp).
  Reachable via wrapper scripts with hostile inventory data; the injected
  keys persist and propagate to every future `--profile` run.

### M5. NIC counter deltas wrap to ~1.8e19 when counters reset mid-sweep
- `nic_after.X - nic_before.X` on uint64_t (flood.c:1084-1089, tco.c:178-183)
  has no reset guard: a driver reload or link bounce between snapshots puts
  ~2^64-small into the step delta, emitted verbatim into JSON/CSV
  (report.c:124-127 etc.) — silently poisoning the deliverable.

### M6. `--dry-run` + `--pcap-out` silently writes no pcap
- basidium.c:686 `if (conf.pcap_out_file && !conf.dry_run)` — dry-run wins,
  the requested capture is never written, and the "PCAP output mode" banner
  is suppressed. Verified live (probe wrote no file). Fix: reject the combo
  or honor it (dump to file instead of /dev/null).

### M7. TUI '+/-' rate keys fight an active sweep/TCO controller and corrupt step attribution
- tui.c:1260 writes conf.pps (atomic, so no torn read — semantic conflict)
  with no sweep/TCO guard while the keys bar advertises the keys in RUNNING
  state (tui.c:1208-1211). Workers pace from conf.pps per frame
  (flood.c:877); the controller overwrites it at the next boundary
  (flood.c:1048, tco.c:136). The rest of the current hold samples a rate the
  step never requested, and the config panel hides the Rate line while
  sweep/TCO is active (tui.c:1045/1084) — the benchmark curve is silently
  skewed and mis-attributed.

### M8. peak_pps pollution after overlay-blocked gaps
- update_per_second only runs from tui_draw, which overlays skip
  (tui.c:924-927); after closing an overlay, one sample spans the whole gap
  (tui.c:147) — sparkline rescaled to nothing (tui.c:157-160) and a bogus
  peak_pps persisted into the report and summary (tui.c:174-175,
  basidium.c:883-885). Example: 2 minutes in help during a 50k pps run
  records ~6M peak.

### M9. `-n` check-then-act race (bounded overshoot) — latent, timing-dependent
- flood.c:792 per-packet check vs flood.c:944 add is not atomic; overshoot is
  bounded by threads-1 frames. Code-verified; 15 offline trials at
  `-n 50 -t 16` produced 0 overshoots. Report as latent, not observed.

### M10. C parsing idioms with sharp edges (operator input)
- strtol base 0 → octal: `-V 010` = 8 (basidium.c:56). inet_addr legacy
  forms: `1/24` → 0.0.0.1/24; 255.255.255.255 untargetable (INADDR_NONE
  collision, basidium.c:603-605). `--duration` day-multiplication can
  overflow long → UB (basidium.c:519-523). tco.c uses sscanf %d (UB on
  overflow; "mac 1 5000000000" validates OK as a mangled value, tco.c:75).

### M11. Sniffer busy-spins on persistent pcap_next_ex error
- rc <= 0 → continue with no backoff, log, or propagation (flood.c:262-265);
  a removed NIC/erroring fd spins until SIGINT.

### M12. Failed profile loads report success with partial mutation
- tui.c:861-862 logs "Profile loaded" unconditionally; profiles_load applies
  fields as it parses and only returns -1 at the end (profiles.c:330), so
  leading fields stay applied; diagnostics go to stderr, invisible/clobbered
  under curses. Reproduced: pps=5000 applied from a profile rejected for
  threads=99, log said "Profile loaded: bad".

---

## LOW

- L1. `q` in the help overlay also terminates a running session
  (tui.c:790/799) — one unconfirmed keypress kills a benchmark mid-window.
- L2. Disclaimer prompt treats SIGINT/SIGWINCH as refusal: "Aborted:
  authorization not confirmed", exit 0 (tui.c:393-415) — a terminal resize
  kills the launch; scripted launchers can't distinguish refusal from abort.
- L3. Fail-open alert overlaps the status badge on the header line
  (tui.c:949-955) — the tool's most safety-critical line garbles itself.
- L4. Narrow race on sweep_step_nccl_valid[0]/busbw[0] in the TUI sn==1
  branch (tui.c:1077-1081 vs flood.c:1105-1107, plain stores, no fence).
- L5. tco: unknown 4th token silently disables the step's NCCL measurement
  ("nccl-typo" accepted, tco.c:105) — quietly weakened qualification.
- L6. Report `generated` timestamp is localtime() labeled "Z" (report.c:57-58)
  — cross-machine correlation misorders by the UTC offset.
- L7. Raw ≥0x80 bytes pass into JSON strings (report.c:29-30) — non-UTF-8
  argv makes the whole report unparseable by strict consumers.
- L8. Compact-report rewrite failure leaves a truncated/empty file
  (fopen "w" then error paths without unlink; report.c:276-298 vs the
  primary path's unlink at 246).
- L9. Report nccl block never emits status/last_error (report.c:196-216) — a
  failed NCCL environment is indistinguishable from "never ran" downstream.
- L10. Profile names: no length check → silently truncated alias paths that
  can shadow other profiles (profiles.c:59-71, 184-185, 243-244); leading-
  whitespace keys silently ignored (profiles.c:260).
- L11. Per-event fopen/fclose in log_event (flood.c:80-95) — fd churn/perf
  noise only.
- L12. Unaligned struct-pointer eth->type load (flood.c:267) contradicts the
  code's own alignment discipline (flood.c:284-286) — benign on
  x86-64/aarch64.
- L13. get_target_ip can select the all-ones host suffix → frames aimed at
  x.x.x.255 (flood.c:228-229) — operator chose the CIDR; information only.

---

## Verified SAFE (checked and cleared — do not re-raise)

- DHCP DISCOVER frames are valid (cookie + options 53/1/1/255, flood.c:501-505).
- Profile names cannot traverse paths: strict allowlist (profiles.c:59-71).
- No root-exec via profiles: no nccl_binary key; binary path is argv-only.
- profiles_dir refuses /tmp fallback when HOME is unset (profiles.c:95-103).
- nccl subprocess: fork+execvp, no shell anywhere; parent drains the pipe
  before waitpid (no deadlock); child pre-exec code is async-signal-safe.
- Non-finite busbw/algbw rejected at parse (nccl.c:68) — inf/nan can't reach
  JSON/CSV or the gate.
- conf.pps and conf.mode are _Atomic (flood.h:161,165) — step reconfiguration
  and +/- keys are not torn-read races.
- nccl_get_summary is mutex-guarded on both sides (nccl.c:170-180, 229-265) —
  the TUI's summary display is race-free (H1 is about the OTHER readers).
- TUI reads of sweep/tco arrays for sn>=2 are correctly published
  (seq_cst store of the step counter orders the plain stores).
- write_report unlinks partial output on failure; CSV rows field-aligned.
- profiles_list is bounds-safe by construction (profiles.c:349-353).
- IGMP checksum and sweep SIGFPE — fixed in 2.6.1, regression-tested.
- Help content fits its buffer (115 entries <= 120); profile-key overflow in
  log ring guarded; +/- overflow-guarded.

---

## Groundwork evidence

- Suite: `make test` → 163/163 PASS (all offline).
- Golden contract: tests/golden/MANIFEST.json — 40 cases, 40/40 verify
  against ./basidium (18 byte-exact wire fixtures, 2 structural report
  fixtures, 17 exit-code cases incl. the H4 wart, 3 stdout fixtures).
- Toolchain/build: gcc -Wall -Wextra -Wformat=2 -Wshadow -O2 FORTIFY=2, clean.
- Squads: tui.c (1,340 lines, 38 API calls, 7 pty repro scenarios) and the
  six small modules (24 API calls, crafted-input demos for every claim).
  Full transcripts under ~/.hermes/cache/delegation/live/deleg_a26302d7/.

## Where each finding lands in the migration

- Contract amendments (conscious, golden fixtures updated in the same
  commit): H4 (usage exit 1), H5 (valid ND checksum), H7/H1/M1 (failures
  propagate; error states in reports), M6 (reject the dry-run+pcap-out combo).
- Rust-fix-by-construction (no amendment needed — current C behavior is
  simply wrong): H2/H3 (ownership + signal semantics), M3/M4/M10 (strict
  parsers), M5 (checked deltas), M9 (atomics/design), H8/M2 (real JSON
  parser, not substring scanning), L6-L8 (report correctness).
- Design-level (THREAT-MODEL T#: P# pass criteria): H6 (probe correlation +
  rate limiting), M7/M8 (TUI input gating under automation).

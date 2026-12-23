# Basidium Threat Model — STRIDE per element

Written 2026-12-23 during the v2.6.1 adversarial audit, before the Rust
migration. Grounding rule: every threat cites code evidence; unverified ideas
are labeled HYPOTHESIS and must be confirmed or exploited before they drive
design. Citations name the v2.6.1 C sources (deleted at the 3.0.0 cutover);
the findings carry over as contract amendments where noted, and the evidence
lines are historical anchors, not current code. Companion documents: ROADMAP.md (phases), tests/golden/ (frozen
contract), AUDIT.md (full findings — pending squad completion).

## 1. What are we building?

A tool a root/sudo operator runs on a lab fabric segment to inject Layer-2
stress frames and correlate them with NCCL runs. Consumers: operators
(interactive), CI gates (exit codes + reports), scripts (NDJSON). Two
postures: (a) offline (`--dry-run`, `--pcap-out`, `--validate`, `--diff`,
`--selftest`) — no NIC touched; (b) live injection — only ever in an isolated
lab window where nothing else on the network can be impacted (standing
operator rule, verified enforced by basidium.c:697).

## 2. Data-flow diagram

    operator ─argv/env─> basidium (root) ─frames─> fabric segment
       │                     │  └─fork+exec─> nccl-tests ─stdout─> parser
       ├─.tco scenario──────>│─report JSON/CSV/event log─> files ─┐
       ├─profile .conf──────>│─NDJSON stdout──────────────────────┤
       ├─baseline JSON (--diff)───────────────────────────────────┤
       └─pcap file (--pcap-replay)────────────────────────────────┤
                                                                  v
    fabric segment ─rx frames─> sniffer ─fail-open verdict─> exit codes ─> CI gate

## 3. Trust boundaries

- TB1 operator → argv/env. Trusted (operator is root): mistakes, not attacks.
- TB2 files → parsers (.tco, .conf, --diff baseline JSON, --pcap-replay).
  Semi-trusted: these files travel inside repos and shared dirs; a tampered
  file steers a root process or a CI verdict.
- TB3 basidium → nccl-tests subprocess (path from argv; fork+execvp, no shell).
- TB4 basidium → CI gate. The exit code and stdout are the highest-value
  asset: whoever controls them controls the "fabric regressed" verdict.
- TB5 fabric → sniffer. Fully untrusted: any host on the segment can emit
  frames the sniffer parses.

## 4. Assets

A1 exit-code semantics (CI verdict integrity) — A2 measurement integrity —
A3 root process integrity — A4 filesystem written as root — A5 the fabric
itself (blast radius of injection).

## 5. Threat register

| ID | Boundary | STRIDE | Scenario | Evidence | Status | Rust-port action |
|----|----------|--------|----------|----------|--------|------------------|
| T1 | TB2 profiles | E | hand-edited/shared profile drives dangerous config | profiles.c:133-171 validates every numeric field; :59-71 strict name allowlist; no `nccl_binary` key (only the 0/1 `nccl` flag, :310) → no exec primitive via profile | VERIFIED-SAFE (two hypotheses refuted by read) | keep allowlist + validate-then-use; fuzz |
| T2 | TB2 profile name | I | >64-char `--profile` name silently truncates into an alias path | profiles.c:184-185, 243-244 (snprintf cap, no length check in profile_name_safe) | VERIFIED low | reject names >63 chars with a diagnostic |
| T3 | TB2 profiles | T | leading-whitespace key (` threads=16`) silently ignored → defaults used | profiles.c:260 sscanf pattern | VERIFIED low | reject unknown/malformed lines loudly |
| T4 | TB4 exit codes | T/S | usage error (typo flag, missing -i) exits 2 — the same code the docs define as "regression detected" (README:429); suite pins validation errors at 1 elsewhere (run-all.sh:108,122,129,184,475) | basidium.c:613, :697; live-verified | VERIFIED high | contract amendment: usage/validation → 1; golden fixtures amended in the same commit |
| T5 | TB4 reports | T/I | tampered baseline JSON forces exit 0 (hide a real regression) or exit 2 (false alarm); baselines live in git → repo-write access steers the gate | --diff consumes untrusted file; parser hardening (depth/size limits) pending squad M | VERIFIED threat; parser status pending | schema-versioned, size-bounded, fuzz-clean parser |
| T6 | TB5 sniffer | S | spoofed IPv4 frame with ip_id == the 16-bit probe signature → false fail-open verdict → exit 2 / false CI alarm; no MAC/protocol correlation; ~0.15 false hits/s at 10k IP frames/s (birthday math) | flood.c sniffer block | VERIFIED high | correlate probe identity (MAC+proto+id) and rate-limit verdicts; make signature configurable |
| T7 | TB5 sniffer | D | runt/malformed frames read past caplen within the pcap buffer (crash unconfirmed); persistent rc==-1 busy-spins the thread with no backoff/log | flood.c:262-265 | spin VERIFIED; crash HYPOTHESIS | fuzz the frame parser with runt corpus; error backoff |
| T8 | TB2 .tco / nccl output | D | parser bombs (huge counts, deep structures) | constants bound most fields; squad M verifying | pending | fuzz all parsers, bound all loops |
| T9 | TB3 | E | nccl binary path → arbitrary exec | path from operator argv only; fork+execvp, no shell | VERIFIED-SAFE | keep no-shell exec; canonicalize + document |
| T10 | A4 root writes | E/T | report/pcap/log writes follow symlinks in an attacker-writable CWD | fopen("w") pattern throughout | VERIFIED pattern — ACCEPT (operator context) | create-new/no-follow where cheap; document assumption |
| T11 | A2 measurement | I | ND frames ship with ICMPv6 checksum 0 → RFC-4443-validating routers drop them → the test silently measures nothing | flood.c:570 (acknowledged flood.h:133) | VERIFIED high | fix in Rust (same class as the 2.6.1 IGMP fix); wire fixtures amended consciously |
| T12 | A2 measurement | I | silent failure→success: workers hitting 256 consecutive inject failures, and replay threads that cannot open the interface, still end "Done. Total sent: N" with exit 0 | flood.c worker/replay tails | VERIFIED code (live repro excluded by lab rule) | send failures are errors that propagate to exit codes; never cosmetic success |
| T13 | TB1 | I | strtol base-0 octal (`-V 010` → 8), inet_addr legacy forms (`1/24` → 0.0.0.1/24; 255.255.255.255 untargetable), --duration overflow UB | basidium.c:56, :519-523, :603-605 | VERIFIED code | strict parsers: real IP parser, checked arithmetic, no octal surprises |

## 6. Red-team pass criteria for the Rust port

- P1 — fuzz-clean (≥24 h, seeded corpus incl. runt frames) on: profile,
  tco, diff-JSON, nccl-output, pcap-read, and sniffer-frame parsers.
- P2 — every T# above closes with a named test in the Rust tree.
- P3 — panic-free on all input paths (no unwrap/expect outside startup/tests).
- P4 — exit-code amendment (T4) shipped with the golden fixtures updated in
  the same commit — a conscious contract change, never silent drift.
- P5 — no process execution without explicit operator argv; no shell, ever.
- P6 — tests/golden `--verify --bin` green against the C oracle before any
  C source retires; differential harness runs both toolchains side by side.

## 7. Accepted / out of scope

- The operator is root; we do not defend against the operator (TB1).
- Live-injection blast radius is managed by process (isolated lab window
  rule), not by code — the code's job is to make offline operation the
  default for anything automated.
- Symlink-write hazards in operator-writable directories (T10): accepted,
  documented.

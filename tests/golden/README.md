# tests/golden — the migration contract (Phase 0)

The C binary (`./basidium`, v2.6.1) is the **oracle**.  `MANIFEST.json` pins
what the Rust implementation must reproduce before the C code can retire:

- **Wire format** (`frames_sha256`): byte-exact concatenated frame bytes from
  a seeded `--pcap-out` run, per mode and per flag combination.  pcap/record
  headers are stripped, so the contract is format-independent.
- **Reports** (`json_sha256` / `csv_sha256`): structural.  Keys, nesting,
  types and column layout are pinned; timing-derived values
  (`generated`, `peak_pps`, `pps_achieved`, NIC deltas, NCCL bandwidth) are
  masked with a sentinel so fixtures don't flake under machine load.
- **Exit-code matrix**: every flag family's exit code, including the
  documented fail-fast contract (`--diff` breach → 2) and the current
  usage-error behavior (unknown flag / missing `-i` → 2 — flagged in
  AUDIT.md as a defect; fixtures record current behavior so any change is a
  conscious contract change, not drift).
- **Deterministic stdout**: `--version --json`, `--list-modes`, seeded
  `--print-config`.

Every case is offline: no case passes `-i`, so no case can inject packets.
Live injection must never appear here (ROADMAP.md network-safety rule).

## Commands

    make golden                                          # verify ./basidium
    python3 tests/golden/generate.py --generate          # regenerate all
    python3 tests/golden/generate.py --verify --bin ./target/release/basidium

Regenerate only when the C contract changes on purpose — a regeneration is a
contract amendment and belongs in the same commit as the change that forced
it.  `--generate` runs every artifact case twice and aborts if the normalized
digests disagree, so a flaky fixture can't slip in silently.

## Verifying the Rust build (in-progress surface)

The Rust binary implements the migration surface phase by phase; unimplemented
flags refuse with exit 1 (AUDIT H4 amendment).  Two harness options support
this:

    python3 tests/golden/generate.py --verify \
        --bin target/debug/basidium --contract rust \
        --only exit-diff-identical,exit-diff-busbw-breach

- `--contract rust` applies `RUST_AMENDMENTS` (generate.py): the conscious,
  finding-linked deltas from the C oracle — currently H4 (usage errors exit
  1 instead of 2).  Verifying the C oracle without this flag stays bit-frozen.
- `--only id[,id...]` runs a subset: exactly the cases the Rust build
  implements so far.  The implemented surface grows each phase; cases for
  not-yet-ported features are simply not selected yet.

Byte-level parity for already-ported modules is additionally pinned inside
`cargo test` via C-oracle captures: `report-c/` holds raw C report/CSV
outputs consumed by `src/report.rs` unit tests, and `profile-c/` holds
profile files plus their `--profile NAME --print-config` / `--list-profiles`
captures consumed by `src/profiles.rs`.  Each directory's README documents
the regeneration commands.

## Amending the contract

Adding or changing an amendment: edit `RUST_AMENDMENTS` in generate.py, cite
the AUDIT finding id in the comment, and land it in the same commit as the
Rust change that justifies it.  Retiring one (C catches up) removes the entry.

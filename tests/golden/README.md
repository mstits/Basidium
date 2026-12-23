# tests/golden — the migration contract (Phase 0)

The fixtures were captured from the C binary (`./basidium`, v2.6.1), which
was the migration **oracle**.  As of the Phase 5 cutover the C code is gone;
`MANIFEST.json` pins what the Rust build must keep reproducing — the frozen
captures are now the only remaining record of the C behavior:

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

    make golden                                          # verify target/debug/basidium (contract=rust)
    python3 tests/golden/generate.py --verify --bin target/release/basidium --contract rust
    python3 tests/golden/generate.py --only <id[,id...]> --verify --bin target/debug/basidium --contract rust

`--generate` required the C oracle and is retired with it: a fixture change
now means hand-editing `MANIFEST.json`, which is a contract amendment and
belongs in the same commit as the change that forced it, with justification.
`--contract rust` applies the documented `RUST_AMENDMENTS` (AUDIT H4:
usage errors exit 1) on every verify run.

## Verifying the Rust build

Since cutover this is the default path (`make golden` runs it):

    python3 tests/golden/generate.py --verify \
        --bin target/debug/basidium --contract rust \
        --only exit-diff-identical,exit-diff-busbw-breach

- `--contract rust` applies `RUST_AMENDMENTS` (generate.py): the conscious,
  finding-linked deltas from the C oracle — currently H4 (usage errors exit
  1 instead of 2).
- `--only id[,id...]` runs a subset, useful for fast iteration on one
  case family.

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

## Flag-precedence differential (`make precedence`)

`precedence_diff.py` extends this contract to the combinations the 44
frozen cases do not cover: VLAN/QinQ/PFC/stealth stacking, duplicate
flags, multi-error validation order, `--sweep` vs `--scenario`
conflicts, burst timing, payload fills, and `--pcap-out` wire bytes
under exotic stacking.  It runs both the C v2.6.1 oracle (rebuilt from
git history: `git worktree add /tmp/basidium-c e8090ec && make -C
/tmp/basidium-c`) and the Rust binary over 39 offline combinations and
requires byte-identical output under the same normalization this
harness freezes (exit codes compared under the documented H4
amendment).  Every case is offline: no case passes `-i`.

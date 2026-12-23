# Wire fixtures (`wire/*.bin`)

Byte-exact frame captures from the C oracle (v2.6.1, `./basidium`), one
`.bin` per `frames` case in `MANIFEST.json`.  Each file is the plain
concatenation of the `--pcap-out` run's frame payloads (pcap record
headers stripped); `MANIFEST.json` additionally stores
`frames_sha256(concat || str(frame_count))` as the C-side contract
(generate.py:87-105).

## What they pin

- All eight builders (`mac arp dhcp pfc nd lldp stp igmp`) plus the MAC
  fast path (template build + per-frame MAC overwrite, flood.c:810-831),
  VLAN/QinQ tag insertion, payload patterns, the 60-byte minimum pad, and
  the jumbo+tag overflow guard (9216-byte cap).
- Determinism under `--seed 42`, single thread (RNG offset 0): MACs, IPs,
  DHCP transaction IDs, IGMP groups, ND targets, and the probe signature
  embedded in MAC/IGMP `ip_id` (`(seed * 0x9E3779B97F4A7C15) & 0xFFFF`,
  zero mapped to 1 — basidium.c:629-632).

## Regeneration

    python3 /Users/stits/.hermes/cache/scratch/bas0/capture_wire.py

(or inline: run `./basidium <argv from MANIFEST> --pcap-out tmp.pcap`,
strip the 16-byte pcap record headers, concatenate frames, verify the
manifest digest, and write the bytes here).  The Rust side consumes these
via `include_bytes!` in `src/builders.rs` (`wire_fixtures_are_byte_exact`);
**any byte difference is a port bug — never regenerate to make a test
pass.**  Regenerate only when a C-side behavior change is the deliberate
contract amendment, in the same commit as the fix and its ROADMAP note.

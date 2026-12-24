#!/usr/bin/env python3
"""Basidium golden-fixture generator and differential verifier (Phase 0).

The C binary (./basidium) is the contract oracle.  Fixtures pin, per the
ROADMAP migration contract: packet wire format, report/CSV structure, and
the exit-code matrix.  The Rust implementation is verified against the same
manifest via --verify --bin, so both toolchains are measured by one harness.

All cases are OFFLINE: none passes -i, so no case can inject packets
(basidium.c:697 refuses to run without -i; --dry-run / --pcap-out use
pcap_open_dead).  Live injection is never part of this harness — see ROADMAP.md.

Report fixtures are structural, not byte-exact: JSON keys/nesting/types and
CSV columns are pinned, while timing-derived values (generated, peak_pps,
pps_achieved, NIC deltas, NCCL bandwidth) are masked with a sentinel so the
contract stays stable across machine load.  Wire-format fixtures ARE
byte-exact: the concatenated frame bytes of a seeded --pcap-out run.

Usage:
  python3 tests/golden/generate.py --generate    # (re)generate fixtures
  python3 tests/golden/generate.py --verify      # verify ./basidium (default)
  python3 tests/golden/generate.py --verify --bin ./target/release/basidium
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOLDEN_DIR = os.path.join(ROOT, "tests", "golden")
MANIFEST = os.path.join(GOLDEN_DIR, "MANIFEST.json")
SEED = "42"

# Values that legitimately vary run-to-run under machine load.  VOLATILE_JSON_KEYS
# mask at any depth (pps_achieved lives inside sweep/scenario steps);
# VOLATILE_ROOT_KEYS mask only at the report root — e.g. top-level duration_s is
# the *measured* wall time, while scenario.steps[N].duration_s is config and
# must stay pinned.
VOLATILE_JSON_KEYS = {"generated", "peak_pps", "pps_achieved", "total_packets",
                      "binary"}  # binary: the stub's absolute path is env-dependent
VOLATILE_ROOT_KEYS = {"duration_s"}
VOLATILE_CSV_COLS = {
    "pps_achieved", "nccl_busbw", "nccl_degradation_pct",
    "nic_tx_packets", "nic_tx_dropped", "nic_tx_errors",
    "nccl_binary",
}

# --- canonical --diff inputs (verbatim from tests/run-all.sh section 14) ---
DIFF_INPUTS = {
    "d-old.json": '{"sweep": {"steps": [\n'
                  '  {"pps_target": 1000, "pps_achieved": 1000, "nccl_busbw": 100.0},\n'
                  '  {"pps_target": 5000, "pps_achieved": 5000, "nccl_busbw": 95.0}\n'
                  ']}}\n',
    "d-new-good.json": '{"sweep": {"steps": [\n'
                       '  {"pps_target": 1000, "pps_achieved": 1000, "nccl_busbw": 100.0},\n'
                       '  {"pps_target": 5000, "pps_achieved": 4995, "nccl_busbw": 94.5}\n'
                       ']}}\n',
    "d-new-bad.json": '{"sweep": {"steps": [\n'
                      '  {"pps_target": 1000, "pps_achieved": 1000, "nccl_busbw": 100.0},\n'
                      '  {"pps_target": 5000, "pps_achieved": 5000, "nccl_busbw": 50.0}\n'
                      ']}}\n',
    "d-pps-bad.json": '{"sweep": {"steps": [\n'
                      '  {"pps_target": 1000, "pps_achieved": 600},\n'
                      '  {"pps_target": 5000, "pps_achieved": 5000}\n'
                      ']}}\n',
    "d-scenario.json": '{"scenario": {"steps": [\n'
                       '  {"mode": "mac", "pps_target": 1000, "pps_achieved": 1000, "nccl_busbw": 100.0},\n'
                       '  {"mode": "pfc", "pps_target": 5000, "pps_achieved": 4500, "nccl_busbw": 70.0}\n'
                       ']}}\n',
    "d-trailing.json": '{\n'
                       '  "mode": "mac",\n'
                       '  "sweep": {"start": 1000, "end": 2000, "step": 1000, "hold_s": 10, "steps": [\n'
                       '    {"pps_target": 1000, "pps_achieved": 990,  "nccl_busbw": 100.0, "nic_delta": {"tx_packets": 9900,  "tx_bytes": 6, "tx_dropped": 0, "tx_errors": 0}},\n'
                       '    {"pps_target": 2000, "pps_achieved": 1980, "nccl_busbw": 95.0,  "nic_delta": {"tx_packets": 19800, "tx_bytes": 6, "tx_dropped": 0, "tx_errors": 0}}\n'
                       '  ]},\n'
                       '  "scenario": null,\n'
                       '  "nccl": {"binary": "/x", "last_busbw_gbps": 95.0, "last_algbw_gbps": 47.5, "runs": 2},\n'
                       '  "nic_stats": {"tx_packets": 100, "tx_bytes": 6400, "tx_dropped": 0, "tx_errors": 0}\n'
                       '}\n',
}
BAD_TCO = "bogus 100 10\n"


def frames_sha256(pcap_bytes: bytes) -> str:
    """Digest over concatenated frame payloads (skips pcap/record headers so
    the contract is format- and endianness-independent).  Record headers are
    parsed little-endian, matching tests/run-all.sh and the build host."""
    i = 24
    h = hashlib.sha256()
    n = 0
    while i + 16 <= len(pcap_bytes):
        cl = int.from_bytes(pcap_bytes[i + 8:i + 12], "little")
        i += 16
        if i + cl > len(pcap_bytes):
            raise ValueError(f"truncated pcap record at offset {i} (caplen {cl})")
        h.update(pcap_bytes[i:i + cl])
        i += cl
        n += 1
    if n == 0:
        raise ValueError("pcap contains no records")
    h.update(str(n).encode())
    return h.hexdigest()


def normalize_json(obj, path=""):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            child = f"{path}.{k}" if path else k
            volatile = k in VOLATILE_JSON_KEYS or (path == "" and k in VOLATILE_ROOT_KEYS)
            # A scenario `file` is pinned when it names a repo-relative
            # fixture (examples/ci-smoke.tco) but volatile when the case
            # materialized it into a harness temp dir (absolute path).
            if k == "file" and isinstance(v, str) and v.startswith("/"):
                volatile = True
            out[k] = "@@volatile@@" if volatile else normalize_json(v, child)
        return out
    if isinstance(obj, list):
        return [normalize_json(v, f"{path}[]") for v in obj]
    return obj


def normalize_csv(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln]
    if not lines:
        return ""
    header = lines[0].split(",")
    volatile_idx = {i for i, name in enumerate(header) if name in VOLATILE_CSV_COLS}
    out = [",".join(header)]
    for ln in lines[1:]:
        cells = ln.split(",")
        for i in volatile_idx:
            if i < len(cells):
                cells[i] = "@@"
        out.append(",".join(cells))
    return "\n".join(out) + "\n"


DEG_TCO = "mac 1000 1 nccl\npfc 1000 1 nccl\n"

# Stub nccl-tests binaries (mirrors tests/run-all.sh sections 23-24).  The
# drop stub keeps a call counter so sweep/scenario stages see a falling
# busbw; the harness gives every invocation a fresh directory, which resets
# the counter deterministically.
STUB_DROP = """#!/bin/bash
n=$(cat "{cnt}"); echo $((n+1)) > "{cnt}"
echo "#   size  count  type  redop  time  algbw  busbw  #wrong"
if [ "$n" -eq 0 ]; then bw=100.0; else bw=10.0; fi
echo "  33554432  8388608  float  sum  820.5  40.89  $bw  0"
"""
STUB_FLAT = """#!/bin/bash
echo "#hdr"
echo "  33554432  8388608  float  sum  820.5  40.89  100.0  0"
"""
STUB_INF = """#!/bin/bash
echo "#hdr"
echo "  33554432  8388608  float  sum  820.5  40.89  inf  0"
echo "  16777216  4194304  float  sum  410.2  20.10  nan  0"
"""


def _make_stub(tmpdir: str, name: str, body: str) -> str:
    p = os.path.join(tmpdir, name)
    with open(p, "w") as f:
        f.write(body.format(cnt=os.path.join(tmpdir, name + ".calls")))
    os.chmod(p, 0o755)
    with open(os.path.join(tmpdir, name + ".calls"), "w") as f:
        f.write("0\n")
    return p


def resolve_argv(argv: list[str], tmpdir: str) -> list[str]:
    out = []
    for a in argv:
        if a == "{tmp_bad_tco}":
            p = os.path.join(tmpdir, "bad.tco")
            with open(p, "w") as f:
                f.write(BAD_TCO)
            out.append(p)
        elif a == "{tmp_deg_tco}":
            p = os.path.join(tmpdir, "deg.tco")
            with open(p, "w") as f:
                f.write(DEG_TCO)
            out.append(p)
        elif a == "{stub_drop}":
            out.append(_make_stub(tmpdir, "nccl-drop.sh", STUB_DROP))
        elif a == "{stub_flat}":
            out.append(_make_stub(tmpdir, "nccl-flat.sh", STUB_FLAT))
        elif a == "{stub_inf}":
            out.append(_make_stub(tmpdir, "nccl-inf.sh", STUB_INF))
        elif a.startswith("{diff_dir}/"):
            out.append(os.path.join(GOLDEN_DIR, "diff-inputs", a[len("{diff_dir}/"):]))
        elif a == "{examples_dir}/":
            out.append(os.path.join(ROOT, "examples"))
        else:
            out.append(a)
    return out


def run_bin(bin_path: str, argv: list[str], timeout: float = 120.0):
    return subprocess.run([bin_path] + argv, cwd=ROOT, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def artifact_digests(bin_path: str, case: dict, tmpdir: str) -> dict:
    """Run one artifact case, return the normalized digest set."""
    kind = case["kind"]
    out_paths = {}
    argv = list(case["argv"])
    if kind == "frames":
        pcap = os.path.join(tmpdir, f"{case['id']}.pcap")
        out_paths["pcap"] = pcap
        argv += ["--pcap-out", pcap]
    elif kind == "report":
        j = os.path.join(tmpdir, f"{case['id']}.json")
        c = os.path.join(tmpdir, f"{case['id']}.csv")
        out_paths["json"] = j
        out_paths["csv"] = c
        argv += ["--report", j, "--csv", c]
    argv = resolve_argv(argv, tmpdir)
    proc = run_bin(bin_path, argv)
    if proc.returncode != case.get("expect_exit", 0):
        raise RuntimeError(
            f"{case['id']}: exit {proc.returncode} != {case.get('expect_exit', 0)}\n"
            f"stderr: {proc.stderr.decode(errors='replace')[:400]}")
    digests = {"exit": proc.returncode}
    if kind == "frames":
        digests["frames_sha256"] = frames_sha256(open(out_paths["pcap"], "rb").read())
    elif kind == "report":
        jobj = json.load(open(out_paths["json"]))
        norm = json.dumps(normalize_json(jobj), indent=2, sort_keys=False)
        digests["json_sha256"] = hashlib.sha256(norm.encode()).hexdigest()
        digests["csv_sha256"] = hashlib.sha256(
            normalize_csv(open(out_paths["csv"]).read()).encode()).hexdigest()
    return digests


def deterministic_digests(bin_path: str, case: dict, tmpdir: str) -> dict:
    """Artifact cases: run twice and demand identical normalized digests."""
    a = artifact_digests(bin_path, case, tmpdir)
    b = artifact_digests(bin_path, case, tmpdir)
    if a != b:
        raise RuntimeError(
            f"{case['id']}: non-deterministic under fixed seed — "
            f"diff={ {k: (a.get(k), b.get(k)) for k in a if a.get(k) != b.get(k)} }")
    return a


def stdout_digest(bin_path: str, case: dict, tmpdir: str) -> dict:
    argv = resolve_argv(case["argv"], tmpdir)
    proc = run_bin(bin_path, argv)
    if proc.returncode != case.get("expect_exit", 0):
        raise RuntimeError(f"{case['id']}: exit {proc.returncode} != {case.get('expect_exit', 0)}: "
                           f"{proc.stderr.decode(errors='replace')[:400]}")
    return {"exit": proc.returncode,
            "stdout_sha256": hashlib.sha256(proc.stdout).hexdigest()}


def build_cases() -> list[dict]:
    s = SEED
    cases: list[dict] = []
    frame_cases = [
        ("pcap-mac", ["-M", "mac", "-n", "64"]),
        ("pcap-mac-jumbo", ["-M", "mac", "-n", "8", "-J", "9216"]),
        ("pcap-mac-vlan", ["-M", "mac", "-n", "16", "-V", "100", "--vlan-pcp", "5"]),
        ("pcap-mac-qinq", ["-M", "mac", "-n", "16", "-V", "100", "--qinq", "200"]),
        ("pcap-mac-qinq-jumbo-guard", ["-M", "mac", "-n", "1", "-J", "9216", "-V", "100", "--qinq", "200"]),
        ("pcap-mac-payload-dead", ["-M", "mac", "-n", "8", "--payload", "dead"]),
        ("pcap-mac-payload-incr", ["-M", "mac", "-n", "8", "--payload", "incr"]),
        ("pcap-mac-stealth", ["-M", "mac", "-n", "16", "-S", "00:11:22"]),
        ("pcap-mac-targets", ["-M", "mac", "-n", "16", "-T", "10.0.0.0/24", "-T", "192.168.1.0/28"]),
        ("pcap-arp", ["-M", "arp", "-n", "32"]),
        ("pcap-dhcp", ["-M", "dhcp", "-n", "16"]),
        ("pcap-dhcp-random-chaddr", ["-M", "dhcp", "-n", "16", "-R"]),
        ("pcap-pfc", ["-M", "pfc", "-n", "8"]),
        ("pcap-pfc-p5", ["-M", "pfc", "-n", "8", "--pfc-priority", "5", "--pfc-quanta", "123"]),
        ("pcap-nd", ["-M", "nd", "-n", "16"]),
        ("pcap-lldp", ["-M", "lldp", "-n", "16"]),
        ("pcap-stp", ["-M", "stp", "-n", "16"]),
        ("pcap-igmp", ["-M", "igmp", "-n", "16"]),
    ]
    for name, argv in frame_cases:
        cases.append({"id": name, "kind": "frames",
                      "argv": argv + ["--seed", s], "expect_exit": 0})
    # NOTE: no multi-thread frame fixture — per-thread RNG streams are
    # deterministic but the merge order across threads is not; frame-level
    # determinism is a single-thread contract, thread counts are pinned by
    # tests/run-all.sh (bounded -n) instead.
    cases.append({"id": "report-scenario", "kind": "report",
                  "argv": ["--dry-run", "-M", "arp", "-n", "2048",
                           "--scenario", "examples/ci-smoke.tco", "--seed", "1"],
                  "expect_exit": 0})
    cases.append({"id": "report-sweep", "kind": "report",
                  "argv": ["--dry-run", "-M", "arp",
                           "--sweep", "1000:2000:1000:1", "--seed", s],
                  "expect_exit": 0})
    # NCCL-stub sweep/scenario variants (mirrors tests/run-all.sh §23-24):
    # degradation trip → exit 2 + halted_early, flat control, and the
    # non-finite-row filter.
    cases.append({"id": "report-sweep-nccl-deg", "kind": "report",
                  "argv": ["--dry-run", "-M", "mac",
                           "--sweep", "1000:3000:1000:1", "--seed", "1",
                           "--nccl-binary", "{stub_drop}",
                           "--stop-on-degradation", "30"],
                  "expect_exit": 2})
    cases.append({"id": "report-sweep-nccl-flat", "kind": "report",
                  "argv": ["--dry-run", "-M", "mac",
                           "--sweep", "1000:2000:1000:1", "--seed", "1",
                           "--nccl-binary", "{stub_flat}",
                           "--stop-on-degradation", "30"],
                  "expect_exit": 0})
    cases.append({"id": "report-sweep-nccl-inf", "kind": "report",
                  "argv": ["--dry-run", "-M", "mac",
                           "--sweep", "1000:2000:1000:1", "--seed", "1",
                           "--nccl-binary", "{stub_inf}"],
                  "expect_exit": 0})
    cases.append({"id": "report-scenario-nccl-deg", "kind": "report",
                  "argv": ["--dry-run", "--scenario", "{tmp_deg_tco}",
                           "--seed", "1",
                           "--nccl-binary", "{stub_drop}",
                           "--stop-on-degradation", "30"],
                  "expect_exit": 2})
    exit_cases = [
        ("exit-version", ["--version"], 0),
        ("exit-help", ["--help"], 0),
        ("exit-list-modes", ["--list-modes"], 0),
        ("exit-print-config-seeded", ["--print-config", "--seed", s], 0),
        ("exit-validate-good", ["--validate", "examples/ci-smoke.tco"], 0),
        ("exit-validate-bad", ["--validate", "{tmp_bad_tco}"], 1),
        ("exit-unknown-flag", ["--definitely-not-a-flag"], 2),
        ("exit-missing-interface", ["-M", "arp"], 2),
        ("exit-seed-non-numeric", ["--seed", "abc"], 1),
        ("exit-diff-identical",
         ["--diff", "{diff_dir}/d-old.json", "{diff_dir}/d-old.json"], 0),
        ("exit-diff-within-threshold",
         ["--diff", "{diff_dir}/d-old.json", "{diff_dir}/d-new-good.json"], 0),
        ("exit-diff-busbw-breach",
         ["--diff", "{diff_dir}/d-old.json", "{diff_dir}/d-new-bad.json"], 2),
        ("exit-diff-pps-breach",
         ["--diff", "{diff_dir}/d-old.json", "{diff_dir}/d-pps-bad.json"], 2),
        ("exit-diff-scenario-breach",
         ["--diff", "{diff_dir}/d-old.json", "{diff_dir}/d-scenario.json"], 2),
        ("exit-diff-stricter-threshold-ok",
         ["--diff", "{diff_dir}/d-old.json", "{diff_dir}/d-new-bad.json",
          "--diff-threshold-busbw", "-60"], 0),
        ("exit-diff-missing-file",
         ["--diff", "{diff_dir}/no-such.json", "{diff_dir}/d-old.json"], 1),
        ("exit-diff-no-args", ["--diff"], 1),
    ]
    for name, argv, code in exit_cases:
        cases.append({"id": name, "kind": "exit", "argv": argv, "expect_exit": code})
    cases.append({"id": "stdout-version-json", "kind": "stdout",
                  "argv": ["--version", "--json"], "expect_exit": 0})
    cases.append({"id": "stdout-list-modes", "kind": "stdout",
                  "argv": ["--list-modes"], "expect_exit": 0})
    cases.append({"id": "stdout-print-config", "kind": "stdout",
                  "argv": ["--print-config", "--seed", s], "expect_exit": 0})
    return cases


def generate(bin_path: str) -> None:
    cases = build_cases()
    results = []
    with tempfile.TemporaryDirectory(prefix="basidium-golden.") as tmpdir:
        os.makedirs(os.path.join(GOLDEN_DIR, "diff-inputs"), exist_ok=True)
        for name, content in DIFF_INPUTS.items():
            with open(os.path.join(GOLDEN_DIR, "diff-inputs", name), "w") as f:
                f.write(content)
        for case in cases:
            if case["kind"] in ("frames", "report"):
                d = deterministic_digests(bin_path, case, tmpdir)
            elif case["kind"] == "stdout":
                d = stdout_digest(bin_path, case, tmpdir)
            else:  # exit
                argv = resolve_argv(case["argv"], tmpdir)
                proc = run_bin(bin_path, argv)
                if proc.returncode != case["expect_exit"]:
                    raise RuntimeError(
                        f"{case['id']}: oracle exit {proc.returncode} != "
                        f"{case['expect_exit']}: {proc.stderr.decode(errors='replace')[:400]}")
                d = {"exit": proc.returncode}
            results.append({**case, **d})
            print(f"  captured {case['id']}")
    manifest = {
        "tool_version": subprocess.run([bin_path, "--version", "--json"], cwd=ROOT,
                                       capture_output=True).stdout.decode().strip(),
        "seed": SEED,
        "notes": "C binary is the oracle; wire fixtures are byte-exact, "
                 "report fixtures structural (volatile keys masked).",
        "cases": results,
    }
    with open(MANIFEST, "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print(f"wrote {MANIFEST} ({len(results)} cases)")


# Contract amendments for the Rust port (AUDIT.md): conscious deltas from
# the C oracle's behavior, each tied to a finding id.  Applied only when
# verifying with --contract rust; the C oracle keeps the frozen contract.
RUST_AMENDMENTS = {
    # H4: usage/validation errors exit 1 in the Rust build (C exits 2,
    # colliding with the "exit 2 means regression" contract).  Regression,
    # fail-open, degradation, and diff-breach stay exit 2.
    "exit-unknown-flag": {"exit": 1},
    "exit-missing-interface": {"exit": 1},
}


def verify(bin_path: str, contract: str = "c", only: str | None = None) -> int:
    with open(MANIFEST) as f:
        manifest = json.load(f)
    selected = set(only.split(",")) if only else None
    cases = [c for c in manifest["cases"] if selected is None or c["id"] in selected]
    failures = 0
    with tempfile.TemporaryDirectory(prefix="basidium-golden.") as tmpdir:
        for case in cases:
            want = {k: case[k] for k in
                    ("frames_sha256", "json_sha256", "csv_sha256", "stdout_sha256")
                    if k in case}
            want_exit = case.get("exit", case.get("expect_exit", 0))
            if contract == "rust" and case["id"] in RUST_AMENDMENTS:
                want_exit = RUST_AMENDMENTS[case["id"]].get("exit", want_exit)
            try:
                if case["kind"] in ("frames", "report"):
                    got = artifact_digests(bin_path, case, tmpdir)
                elif case["kind"] == "stdout":
                    got = stdout_digest(bin_path, case, tmpdir)
                else:
                    argv = resolve_argv(case["argv"], tmpdir)
                    proc = run_bin(bin_path, argv)
                    got = {"exit": proc.returncode}
            except Exception as e:  # noqa: BLE001 — report and continue
                print(f"FAIL {case['id']}: {e}")
                failures += 1
                continue
            if got.get("exit") != want_exit:
                print(f"FAIL {case['id']}: exit {got.get('exit')} != {want_exit}")
                failures += 1
                continue
            bad = [k for k in want if got.get(k) != want[k]]
            if bad:
                print(f"FAIL {case['id']}: digest mismatch in {bad}")
                failures += 1
            else:
                print(f"PASS {case['id']}")
    print(f"\n{len(cases) - failures}/{len(cases)} cases pass"
          f" against {bin_path} (contract={contract})")
    return 1 if failures else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--generate", action="store_true", help="capture fixtures from the oracle")
    g.add_argument("--verify", action="store_true", help="verify a binary against fixtures")
    ap.add_argument("--bin", default=os.path.join(ROOT, "basidium"))
    ap.add_argument("--contract", choices=("c", "rust"), default="c",
                    help="apply RUST_AMENDMENTS when verifying the rust build")
    ap.add_argument("--only", help="comma-separated case ids to verify (subset runs)")
    args = ap.parse_args()
    if not os.path.exists(args.bin):
        print(f"binary not found: {args.bin} (run make first)", file=sys.stderr)
        return 2
    return generate(args.bin) is None and 0 if args.generate else verify(
        args.bin, contract=args.contract, only=args.only)


if __name__ == "__main__":
    sys.exit(main())

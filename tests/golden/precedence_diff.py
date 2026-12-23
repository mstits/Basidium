#!/usr/bin/env python3
"""Flag-precedence differential: C v2.6.1 oracle vs the Rust port.

The golden harness pins 44 cases the migration chose to freeze; this
driver extends the same normalization machinery to the exotic flag
combinations golden does not cover — the precedence interactions the
port had to re-implement by hand (VLAN/QinQ/PFC/stealth stacking,
conflicting stop conditions, duplicate flags, multi-error validation).

Every case is offline (`--dry-run`, never `-i`) per the network-safety
rule in tests/golden/README.md.  Run it on a machine where the C oracle
can be built (`git worktree add /tmp/basidium-c e8090ec && make`):

    python3 tests/golden/precedence_diff.py \
        --c-bin /tmp/basidium-c/basidium \
        --rust-bin target/debug/basidium

Exit codes are compared under the documented H4 amendment: usage and
validation errors exit 1 in Rust (C exited 2); exit 2 is reserved for
regression/fail-open/degradation/diff-breach.

Output: one line per case, `OK` / `MISMATCH <what>`; exit 1 if any case
mismatched.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from generate import (  # noqa: E402  (reuses the frozen normalization)
    normalize_csv,
    normalize_json,
)

# The version strings legitimately differ between oracle and port.
def scrub(text: str) -> str:
    for v in ("2.6.1", "3.0.0"):
        text = text.replace(f"Basidium v{v}", "Basidium vX")
        text = text.replace(f"v{v}", "vX")
    return text


def run(bin_path: str, argv: list[str], cwd: str, timeout: float = 60.0):
    p = subprocess.run([bin_path] + argv, cwd=cwd, timeout=timeout,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


def exits_agree(c: int, r: int) -> bool:
    if c == r:
        return True
    # H4: usage/validation errors exit 1 in Rust where C exited 2.
    return (c, r) == (2, 1)


# (id, argv-template, what-to-compare)
#   argv placeholders: {report} {csv} {pcap} — resolved into a fresh
#   temp dir per case, per binary.
COMBOS: list[tuple[str, list[str], str]] = [
    # -- print-config: the pure precedence surface ------------------------
    ("pc-pfc-stack",       ["--dry-run", "-M", "pfc", "--pfc-quanta", "100", "--pfc-priority", "5", "-V", "3", "--print-config", "--seed", "1"], "stdout"),
    ("pc-pfc-vlan-clash",  ["--dry-run", "-M", "pfc", "-V", "5", "--vlan-range", "100", "--qinq", "4088", "--print-config", "--seed", "1"], "stdout"),
    ("pc-vlan-triple",     ["--dry-run", "-M", "mac", "-V", "5", "--vlan-range", "100", "--qinq", "4088", "--vlan-pcp", "7", "--print-config", "--seed", "1"], "stdout"),
    ("pc-stealth-target",  ["--dry-run", "-M", "arp", "-S", "00:11:22", "-T", "10.0.0.0/24", "--print-config", "--seed", "1"], "stdout"),
    ("pc-dhcp-random",     ["--dry-run", "-M", "dhcp", "-R", "-S", "0a:0b:0c", "--print-config", "--seed", "1"], "stdout"),
    ("pc-nd-jumbo",        ["--dry-run", "-M", "nd", "-J", "9000", "--print-config", "--seed", "1"], "stdout"),
    ("pc-stp-pfc-flag",    ["--dry-run", "-M", "stp", "--pfc-quanta", "0", "--print-config", "--seed", "1"], "stdout"),
    ("pc-igmp-vlan-edge",  ["--dry-run", "-M", "igmp", "--vlan-pcp", "7", "-V", "4094", "--vlan-range", "4094", "--print-config", "--seed", "1"], "stdout"),
    ("pc-rate-count-threads", ["--dry-run", "-r", "0", "-n", "1000", "-t", "4", "--print-config", "--seed", "1"], "stdout"),
    ("pc-burst",           ["--dry-run", "-M", "mac", "--burst", "8:3", "--print-config", "--seed", "1"], "stdout"),
    ("pc-payload-variants", ["--dry-run", "-M", "mac", "--payload", "incr", "-J", "1500", "--print-config", "--seed", "1"], "stdout"),
    ("pc-dup-seed",        ["--dry-run", "--seed", "42", "--seed", "43", "--print-config"], "stdout"),
    ("pc-duration-forms",  ["--dry-run", "--duration", "5m", "--print-config", "--seed", "1"], "stdout"),
    ("pc-learning-stack",  ["--dry-run", "-L", "-A", "-U", "-M", "mac", "--print-config", "--seed", "1"], "stdout"),
    ("pc-detect",          ["--dry-run", "-M", "mac", "--detect", "--print-config", "--seed", "1"], "stdout"),
    # -- validation precedence: multiple bad flags — which error wins ------
    ("val-two-bad-flags",  ["--dry-run", "-M", "bogus", "-V", "4095", "--print-config"], "stdout+exit"),
    ("val-bad-jumbo-rate", ["--dry-run", "-J", "59", "-r", "-5", "--print-config"], "stdout+exit"),
    ("val-bad-threads",    ["--dry-run", "-t", "17", "-n", "0", "--print-config"], "stdout+exit"),
    ("val-sweep-and-scenario", ["--dry-run", "-M", "mac", "--sweep", "500:1500:500:1", "--scenario", "examples/ci-smoke.tco", "--print-config"], "stdout+exit"),
    ("val-positional",     ["--dry-run", "-M", "mac", "-V", "3", "extra-positional", "--print-config"], "stdout+exit"),
    ("val-missing-profile", ["--dry-run", "--profile", "no-such-profile-xyz", "--print-config"], "stdout+exit"),
    ("val-quanta-edge",    ["--dry-run", "-M", "pfc", "--pfc-quanta", "65536", "--print-config"], "stdout+exit"),
    # -- report level: normalized JSON over exotic stacking ----------------
    ("rep-pfc-exotic",     ["--dry-run", "-M", "pfc", "--pfc-quanta", "12345", "--pfc-priority", "6", "--seed", "7", "-n", "512", "--report", "{report}"], "report"),
    ("rep-nd-jumbo-stealth", ["--dry-run", "-M", "nd", "-J", "9000", "-S", "aa:bb:cc", "--seed", "3", "-n", "256", "--report", "{report}"], "report"),
    ("rep-stp-vlan-range", ["--dry-run", "-M", "stp", "-V", "4000", "--vlan-range", "4010", "--seed", "5", "-n", "384", "--report", "{report}"], "report"),
    ("rep-igmp-pcp-jumbo", ["--dry-run", "-M", "igmp", "--vlan-pcp", "3", "-J", "1500", "--seed", "9", "-n", "1024", "--report", "{report}"], "report"),
    ("rep-dhcp-random",    ["--dry-run", "-M", "dhcp", "-R", "-S", "0a:0b:0c", "-T", "10.1.0.0/16", "--seed", "11", "-n", "640", "--report", "{report}"], "report"),
    ("rep-mac-qinq-jumbo", ["--dry-run", "-M", "mac", "-V", "5", "--qinq", "4088", "-J", "9000", "--seed", "13", "-n", "2048", "--report", "{report}"], "report"),
    ("rep-lldp-unlimited", ["--dry-run", "-M", "lldp", "--seed", "15", "-n", "512", "-r", "0", "--report", "{report}"], "report"),
    ("rep-sweep-with-flags", ["--dry-run", "-M", "arp", "--sweep", "500:1500:500:1", "--seed", "2", "-J", "9000", "--report", "{report}"], "report"),
    ("rep-scenario-count", ["--dry-run", "-M", "mac", "--scenario", "examples/ci-smoke.tco", "--seed", "4", "-n", "999", "--report", "{report}"], "report"),
    ("rep-compact",        ["--dry-run", "-M", "arp", "--seed", "6", "-n", "512", "--report-compact", "--report", "{report}"], "report"),
    ("rep-csv",            ["--dry-run", "-M", "arp", "--sweep", "500:1000:500:1", "--seed", "8", "--report", "{report}", "--csv", "{csv}"], "csv"),
    # -- pcap-out byte level: wire bytes under exotic stacking --------------
    ("cap-pfc-vlan",       ["--dry-run", "-M", "pfc", "--pfc-quanta", "100", "-V", "3", "--seed", "21", "-n", "64", "--pcap-out", "{pcap}"], "pcap"),
    ("cap-nd-jumbo",       ["--dry-run", "-M", "nd", "-J", "9000", "--seed", "22", "-n", "64", "--pcap-out", "{pcap}"], "pcap"),
    ("cap-mac-qinq",       ["--dry-run", "-M", "mac", "-V", "5", "--qinq", "4088", "--seed", "23", "-n", "64", "--pcap-out", "{pcap}"], "pcap"),
    ("cap-dhcp-random",    ["--dry-run", "-M", "dhcp", "-R", "--seed", "24", "-n", "64", "--pcap-out", "{pcap}"], "pcap"),
    ("cap-stp",            ["--dry-run", "-M", "stp", "--seed", "25", "-n", "64", "--pcap-out", "{pcap}"], "pcap"),
    ("cap-burst",          ["--dry-run", "-M", "mac", "--burst", "4:2", "--seed", "26", "-n", "64", "--pcap-out", "{pcap}"], "pcap"),
]


def compare(case_id: str, argv_t: list[str], what: str,
            c_bin: str, r_bin: str, root: str) -> tuple[bool, str]:
    outs = {}
    for tag, binp in (("c", c_bin), ("r", r_bin)):
        d = tempfile.mkdtemp(dir=root, prefix=f"{case_id}-{tag}-")
        argv = [a.format(report=os.path.join(d, "report.json"),
                         csv=os.path.join(d, "steps.csv"),
                         pcap=os.path.join(d, "cap.pcap"))
                for a in argv_t]
        rc, out, err = run(binp, argv, cwd=d)
        payload: dict = {"exit": rc, "stdout": scrub(out.decode(errors="replace")),
                         "stderr": scrub(err.decode(errors="replace"))}
        report_p = os.path.join(d, "report.json")
        if os.path.exists(report_p):
            try:
                with open(report_p) as f:
                    payload["report"] = json.dumps(normalize_json(json.load(f)),
                                                   indent=2, sort_keys=False)
            except (ValueError, OSError):
                payload["report"] = "<<unparseable>>"
        csv_p = os.path.join(d, "steps.csv")
        if os.path.exists(csv_p):
            payload["csv"] = normalize_csv(open(csv_p).read())
        pcap_p = os.path.join(d, "cap.pcap")
        if os.path.exists(pcap_p):
            from generate import frames_sha256
            try:
                payload["pcap_frames"] = frames_sha256(open(pcap_p, "rb").read())
            except (ValueError, OSError):
                payload["pcap_frames"] = "<<bad pcap>>"
        shutil.rmtree(d, ignore_errors=True)
        outs[tag] = payload
    c, r = outs["c"], outs["r"]
    if what in ("stdout", "stdout+exit"):
        if scrub(c["stdout"]) != scrub(r["stdout"]):
            return False, "stdout bytes differ"
        if scrub(c["stderr"]) != scrub(r["stderr"]):
            return False, "stderr bytes differ"
        if not exits_agree(c["exit"], r["exit"]):
            return False, f"exit codes differ: C={c['exit']} R={r['exit']}"
    if what == "report":
        if c.get("report") != r.get("report"):
            return False, "normalized report JSON differs"
        if not exits_agree(c["exit"], r["exit"]):
            return False, f"exit codes differ: C={c['exit']} R={r['exit']}"
    if what == "csv":
        if c.get("csv") != r.get("csv"):
            return False, "normalized CSV differs"
    if what == "pcap":
        if c.get("pcap_frames") != r.get("pcap_frames"):
            return False, "frame digests differ"
    return True, ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--c-bin", required=True)
    ap.add_argument("--rust-bin", required=True)
    args = ap.parse_args()
    # Cases run with cwd=tempdir; resolve binaries up front.
    c_bin = os.path.abspath(args.c_bin)
    r_bin = os.path.abspath(args.rust_bin)
    root = tempfile.mkdtemp(prefix="basidium-precedence-")
    bad = 0
    try:
        for case_id, argv_t, what in COMBOS:
            ok, why = compare(case_id, argv_t, what, c_bin, r_bin, root)
            print(f"{'OK' if ok else 'MISMATCH'}  {case_id}  ({what})"
                  + ("" if ok else f" — {why}"))
            bad += 0 if ok else 1
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"\n{len(COMBOS) - bad}/{len(COMBOS)} combos byte-identical "
          "(normalized) between C v2.6.1 and the Rust port")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

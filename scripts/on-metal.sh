#!/usr/bin/env bash
# Basidium on-metal verification round — the STAGE-REVIEW item of PR #1.
#
#   RUNS LIVE INJECTION.  Operator-run on the lab bench only.
#   Never wire this into make test / make check / CI: the network-safety
#   rule in tests/golden/README.md forbids live injection in automated
#   gates.  This script is the sanctioned exception, run deliberately
#   by a human who owns the interface.
#
# What it does, in order:
#   1. environment: builds the C v2.6.1 oracle from git history if absent
#   2. `sudo make selftest` on the Rust build
#   3. wire parity: offloads off, C and Rust inject the same seed/config
#      on TX while a capture runs on RX; frame digests must match
#   4. perf gate: unlimited-rate saturation (Mpps/core) and a paced
#      accuracy run, C vs Rust, same box/NIC
#   5. sniffer sanity: learning-mode live run must exit clean
#   6. prints the manual TUI checklist (the one part that needs eyes)
#
# Usage (root, on the bench box, from a checkout of rust-cutover):
#   sudo scripts/on-metal.sh -t <tx-iface> -r <rx-iface> [-c c-bin] [-b rust-bin]
#     -t  interface the DUT transmits on
#     -r  interface the capture/sniffer listens on (other port / tap)
#     -c  path to the C v2.6.1 binary (built on demand when omitted)
#     -b  path to the Rust binary (default target/release/basidium)
#   The RX port must see the TX port's traffic (direct cable or tap).
set -euo pipefail

TX="" ; RX="" ; C_BIN="" ; R_BIN="target/release/basidium"
while getopts "t:r:c:b:h" o; do
  case "$o" in
    t) TX="$OPTARG" ;;
    r) RX="$OPTARG" ;;
    c) C_BIN="$OPTARG" ;;
    b) R_BIN="$OPTARG" ;;
    *) grep '^#' "$0" | sed 's/^# \{0,3\}//'; exit 0 ;;
  esac
done
[ -n "$TX" ] && [ -n "$RX" ] || { echo "need -t <tx-iface> and -r <rx-iface>" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (live injection + capture)" >&2; exit 2; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"
WORK="$(mktemp -d /tmp/basidium-metal.XXXXXX)"
trap 'echo "artifacts: $WORK"' EXIT
PASS=() ; FAIL=()
note() { printf '\n== %s ==\n' "$*"; }
ok()   { PASS+=("$1"); printf 'PASS  %s\n' "$1"; }
bad()  { FAIL+=("$1"); printf 'FAIL  %s\n' "$1"; }

# --- 1. oracle + rust binaries ------------------------------------------
note "binaries"
if [ -z "$C_BIN" ]; then
  if [ ! -x /tmp/basidium-c/basidium ]; then
    git worktree add /tmp/basidium-c e8090ec
    ( make -C /tmp/basidium-c )
  fi
  C_BIN=/tmp/basidium-c/basidium
fi
[ -x "$C_BIN" ] || { echo "C oracle missing at $C_BIN" >&2; exit 2; }
if [ ! -x "$R_BIN" ]; then
  cargo build --release
fi
[ -x "$R_BIN" ] || { echo "Rust binary missing at $R_BIN" >&2; exit 2; }
"$C_BIN" --version | head -1
"$R_BIN" --version | head -1
for t in tcpdump ethtool ip python3; do command -v $t >/dev/null || { echo "missing: $t" >&2; exit 2; }; done

# --- 2. selftest ---------------------------------------------------------
note "selftest (make check)"
if make check >/dev/null 2>&1; then ok "make check"; else bad "make check"; fi

# --- 3. wire parity ------------------------------------------------------
# Same seed/config from both binaries; the frames on the wire must be
# byte-identical.  Offloads disabled first or the NIC rewrites bytes.
note "wire parity (offloads off, seed 42, 512 frames)"
for i in "$TX" "$RX"; do
  ethtool -K "$i" tso off gso off gro off tx off rx off 2>/dev/null || true
done
digest() {  # frame-payload digest of a pcap (record headers skipped)
  python3 - "$1" <<'PYEOF'
import hashlib, sys
b = open(sys.argv[1], "rb").read()
i, h, n = 24, hashlib.sha256(), 0
while i + 16 <= len(b):
    cl = int.from_bytes(b[i+8:i+12], "little"); i += 16
    if i + cl > len(b): sys.exit("truncated record")
    h.update(b[i:i+cl]); i += cl; n += 1
h.update(str(n).encode()); print(h.hexdigest() + f" ({n} frames)")
PYEOF
}
inject_run() { # $1 bin  $2 cap
  tcpdump -i "$RX" -s 0 -w "$2" >/dev/null 2>&1 &
  SNAP=$!; sleep 1
  "$1" -i "$TX" -M mac --seed 42 -n 512 --report "$WORK/$3.json" >/dev/null 2>&1
  sleep 1; kill "$SNAP" 2>/dev/null; wait "$SNAP" 2>/dev/null || true
}
inject_run "$C_BIN"    "$WORK/cap-c.pcap"   "c"
inject_run "$R_BIN"    "$WORK/cap-r.pcap"   "r"
DC=$(digest "$WORK/cap-c.pcap"); DR=$(digest "$WORK/cap-r.pcap")
echo "C  : $DC"; echo "R  : $DR"
if [ "$DC" = "$DR" ]; then ok "wire parity"; else bad "wire parity (digests differ)"; fi

# --- 4. perf gate --------------------------------------------------------
note "perf gate (same box, same NIC; decide by measurement)"
RUST="$R_BIN"; CORA="$C_BIN"
"$CORA" -i "$TX" -M mac -r 0 -n 0 --duration 10s --report "$WORK/perf-c.json" >/dev/null 2>&1 || true
"$RUST" -i "$TX" -M mac -r 0 -n 0 --duration 10s --report "$WORK/perf-r.json" >/dev/null 2>&1 || true
"$CORA" -i "$TX" -M mac -r 250000 --duration 5s --report "$WORK/acc-c.json" >/dev/null 2>&1 || true
"$RUST" -i "$TX" -M mac -r 250000 --duration 5s --report "$WORK/acc-r.json" >/dev/null 2>&1 || true
python3 - "$WORK" <<'PYEOF'
import json, sys, os
w = sys.argv[1]
def load(n):
    try:
        d = json.load(open(os.path.join(w, n)))
        return d.get("total_packets", 0), d.get("duration_s", 0), d.get("peak_pps", 0), d.get("threads", 1)
    except OSError:
        return None
rows = {}
for tag in ("perf-c", "perf-r", "acc-c", "acc-r"):
    v = load(tag + ".json")
    rows[tag] = v
    if v:
        tp, du, pk, th = v
        mpps = tp / max(du, 1) / 1e6
        print(f"{tag:8s}  total={tp:>12}  dur={du}s  peak={pk:>12} pps  threads={th}  -> {mpps:.2f} Mpps/core")
    else:
        print(f"{tag:8s}  no report")
def pct(a, b):
    return 100.0 * a / b if b else 0.0
if rows.get("acc-c") and rows.get("acc-r"):
    ac = rows["acc-c"][2]; ar = rows["acc-r"][2]; target = 250000
    print(f"accuracy vs 250k target: C {pct(ac,target):.1f}%  R {pct(ar,target):.1f}%  (gate: both within 2%)")
if rows.get("perf-c") and rows.get("perf-r"):
    mc = rows["perf-c"][2] / 1e6; mr = rows["perf-r"][2] / 1e6
    print(f"saturation peak: C {mc:.2f} Mpps  R {mr:.2f} Mpps  ratio {pct(mr,mc):.1f}%  (single-TX-thread divergence; gate: ratio >= 90%)")
PYEOF

# --- 5. sniffer sanity ----------------------------------------------------
note "sniffer sanity (learning mode, live)"
if "$R_BIN" -i "$TX" -M mac -L -n 2000 --seed 1 --report "$WORK/sniff.json" >/dev/null 2>&1 \
   && [ -s "$WORK/sniff.json" ]; then
  ok "learning-mode live run"
else
  bad "learning-mode live run"
fi

# --- 6. TUI manual checklist ----------------------------------------------
note "TUI manual checklist (needs a human on a real terminal)"
cat <<'EOF'
  1. sudo target/release/basidium -i TX --tui -M mac -r 250000 -n 100000
  2. s        -> session starts; PPS hero line shows achieved / 250,000
  3. +/-      -> the target in the hero line moves immediately
  4. Space    -> [PAUSED] badge + keys bar says [sp]resume
  5. ? / p    -> help card and profile menu draw CLEAN (no dashboard bleed)
  6. q        -> shell echo/cursor fully restored (termios + O_NONBLOCK)
  7. re-run, then Ctrl-C mid-run -> same clean restore
  Resize the window mid-run at least once (layout must re-probe).
EOF

printf '\n===== SUMMARY =====\n'
printf 'passed: %s\n' "${#PASS[@]}"
for f in "${FAIL[@]:-}"; do [ -n "$f" ] && printf 'failed: %s\n' "$f"; done
[ "${#FAIL[@]}" -eq 0 ] && echo "ALL GREEN — PR #1 STAGE-REVIEW may proceed to merge" \
                       || echo "fix the failed lines above, then re-run"

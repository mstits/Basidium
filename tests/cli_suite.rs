//! CLI-level port of the retired C suite (`tests/run-all.sh`, deleted at the
//! 3.0.0 cutover).  The C shell suite ran the compiled binary and asserted
//! exit codes, `--print-config` arithmetic, signal handling, and report-file
//! forms; these integration tests do the same against the Rust binary via
//! `CARGO_BIN_EXE_basidium`, so the C assertions carry over one-for-one.
//!
//! Contract note (AUDIT H4): the C binary exited 2 on usage errors (unknown
//! flag, missing `-i`) and 1 on value-validation errors; the Rust build
//! normalizes all of those to exit 1.  Every expectation below is the Rust
//! contract; the C suite's original expectation is noted per case where it
//! differed.
//!
//! Sections 2/16/16b and the RNG determinism/report/diff/NCCL sections live
//! in the golden harness (`make golden`); 16e/18 (UBSan/TSan builds) are
//! C-toolchain artifacts superseded by `unsafe_code = "deny"`; section 1 is
//! `make selftest`; 16c is covered by `profiles::tests`; 20/22 by engine and
//! builder unit tests.

use std::process::{Command, Output};

fn basidium() -> Command {
    Command::new(env!("CARGO_BIN_EXE_basidium"))
}

/// Fresh scratch dir per call — tests run in parallel in one process, so
/// `process::id()` alone would collide.
fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "basidium-cli-{}-{:?}-{}",
        std::process::id(),
        std::thread::current().id(),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    basidium().args(args).output().expect("spawn basidium")
}

fn exit(args: &[&str]) -> i32 {
    run(args).status.code().unwrap_or(-1)
}

// --- section 3: input validation — should reject (34 C assertions) --------

fn reject(args: &[&str]) {
    let code = exit(args);
    assert_eq!(code, 1, "expected exit 1 (reject), got {code}: {args:?}");
}

#[test]
fn cli_reject_matrix() {
    //vlan
    reject(&["-V", "5000"]);
    reject(&["-V", "abc"]);
    reject(&["-V", "-1"]);
    //threads
    reject(&["-t", "0"]);
    reject(&["-t", "17"]);
    //rate
    reject(&["-r", "-5"]);
    //frame size
    reject(&["-J", "59"]);
    reject(&["-J", "99999"]);
    //stealth OUI
    reject(&["-S", "00:11"]);
    reject(&["-S", "zzz"]);
    reject(&["-S", "100:200:300"]);
    //target prefix
    reject(&["-T", "10.0.0.0/40"]);
    reject(&["-T", "10.0.0.0/-1"]);
    reject(&["-T", "10.0.0.0"]);
    reject(&["-T", "999.999.999.999/24"]);
    //pfc / qinq / vlan-range
    reject(&["--vlan-pcp", "8"]);
    reject(&["--pfc-priority", "8"]);
    reject(&["--pfc-quanta", "70000"]);
    reject(&["--qinq", "0"]);
    reject(&["--qinq", "5000"]);
    reject(&["--vlan-range", "0"]);
    //duration suffix forms
    reject(&["--duration", "5x"]);
    reject(&["--duration", "30sX"]);
    reject(&["--duration", "-5"]);
    reject(&["--duration", "abc"]);
    //payload / seed
    reject(&["--payload", "neon"]);
    reject(&["--seed", "abc"]);
    //sweep + burst grammar
    reject(&["--sweep", "1:2"]);
    reject(&["--sweep", "1:1:1"]);
    reject(&["--sweep", "1:100:0"]);
    reject(&["--burst", "0:50"]);
    reject(&["--burst", "64"]);
    //mode + the usage error (C exited 2 here; H4 normalizes to 1)
    reject(&["-M", "nope"]);
    reject(&[]);
}

#[test]
fn cli_unknown_flag_rejects() {
    // C exited 2 (golden exit-unknown-flag); H4 amendment: 1.
    assert_eq!(exit(&["--no-such-flag"]), 1);
}

// --- section 2: -h / --version exit 0 --------------------------------------

#[test]
fn cli_help_and_version_exit_zero() {
    assert_eq!(exit(&["--version"]), 0);
    assert_eq!(exit(&["--help"]), 0);
    assert_eq!(exit(&["-h"]), 0);
}

// --- section 4: input validation — should accept (21 C assertions) ---------

#[test]
fn cli_accept_matrix() {
    for args in [
        &["-V", "0"][..],
        &["-V", "4094"],
        &["-t", "1"],
        &["-t", "16"],
        &["-J", "60"],
        &["-J", "9216"],
        &["--pfc-priority", "0"],
        &["--pfc-priority", "7"],
        &["--pfc-quanta", "0"],
        &["--pfc-quanta", "65535"],
        &["-T", "10.0.0.0/0"],
        &["-T", "10.0.0.0/32"],
        &["--duration", "30"],
        &["--duration", "30s"],
        &["--duration", "5m"],
        &["--duration", "2h"],
        &["--duration", "1d"],
        &["--payload", "zeros"],
        &["--payload", "ff"],
        &["--payload", "dead"],
        &["--payload", "incr"],
    ] {
        let mut full: Vec<&str> = args.to_vec();
        full.push("--print-config");
        let code = exit(&full);
        assert_eq!(code, 0, "expected exit 0 (accept), got {code}: {full:?}");
    }
}

// --- section 5: effective-config arithmetic (5 C assertions) ----------------

fn config_value(args: &[&str], key_prefix: &str) -> String {
    let out = run(args);
    assert_eq!(out.status.code(), Some(0), "{args:?} failed");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find(|l| l.starts_with(key_prefix))
        .unwrap_or_else(|| panic!("no {key_prefix} line in print-config for {args:?}"))
        .split('=')
        .nth(1)
        .expect("key=value form")
        .to_string()
}

#[test]
fn config_duration_and_degradation_arithmetic() {
    assert_eq!(
        config_value(&["--duration", "1d", "--print-config"], "session_duration="),
        "86400"
    );
    assert_eq!(
        config_value(&["--duration", "2h", "--print-config"], "session_duration="),
        "7200"
    );
    assert_eq!(
        config_value(&["--duration", "5m", "--print-config"], "session_duration="),
        "300"
    );
    // Positive values normalize to negative percentages (a drop threshold).
    assert_eq!(
        config_value(
            &["--stop-on-degradation", "30", "--print-config"],
            "stop_on_deg"
        ),
        "-30.00"
    );
    assert_eq!(
        config_value(
            &["--stop-on-degradation", "-25", "--print-config"],
            "stop_on_deg"
        ),
        "-25.00"
    );
}

// --- section 19: --report optional-argument forms (3 C assertions) ----------

#[test]
fn report_space_and_eq_forms_and_stray_positional() {
    let dir = scratch("report");
    let space = dir.join("rep-space.json");
    let eq = dir.join("rep-eq.json");
    let space_s = space.to_string_lossy().into_owned();
    let eq_s = eq.to_string_lossy().into_owned();

    assert_eq!(
        exit(&["--dry-run", "-M", "mac", "-n", "5", "--report", &space_s]),
        0
    );
    assert!(
        space.metadata().is_ok_and(|m| m.len() > 0),
        "--report FILE (space form) must write the named file"
    );
    assert_eq!(
        exit(&[
            "--dry-run",
            "-M",
            "mac",
            "-n",
            "5",
            &format!("--report={eq_s}")
        ]),
        0
    );
    assert!(
        eq.metadata().is_ok_and(|m| m.len() > 0),
        "--report=FILE (equals form) must write the named file"
    );

    // A stray positional is a loud error (exit 1), not silently ignored.
    assert_eq!(
        exit(&["--dry-run", "-M", "mac", "-n", "5", "bogus_positional"]),
        1
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// --- section 21: frame minimum-size + unicast-dest invariants ---------------

fn frame_dests(args: &[&str]) -> Vec<u8> {
    let dir = scratch("frames");
    let pcap = dir.join("frames.pcap");
    let pcap_s = pcap.to_string_lossy().into_owned();
    let mut full: Vec<&str> = args.to_vec();
    full.push("--pcap-out");
    full.push(&pcap_s);
    let out = basidium().args(&full).output().expect("spawn");
    assert_eq!(out.status.code(), Some(0), "{full:?} failed");
    let buf = std::fs::read(&pcap).expect("pcap written");
    let reader = basidium::pcapfile::Reader::new(std::io::Cursor::new(&buf)).expect("pcap parses");
    let dests: Vec<u8> = reader
        .filter_map(std::result::Result::ok)
        .filter_map(|f| f.data.first().copied())
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    dests
}

#[test]
fn arp_frame_padded_to_60_byte_minimum() {
    // The C suite read the include length out of the record header; reading
    // the frame through our own reader and asserting its length is the same
    // property (ARP is 42 bytes bare; builders pad to the 60-byte minimum).
    let dir = scratch("arp60");
    let pcap = dir.join("arp60.pcap");
    let pcap_s = pcap.to_string_lossy().into_owned();
    let out = basidium()
        .args(["--pcap-out", &pcap_s, "-n", "1", "-M", "arp", "--seed", "7"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let buf = std::fs::read(&pcap).expect("pcap written");
    let reader = basidium::pcapfile::Reader::new(std::io::Cursor::new(&buf)).expect("parses");
    for frame in reader.filter_map(std::result::Result::ok) {
        assert_eq!(
            frame.data.len(),
            60,
            "ARP frame padded to 60-byte Ethernet minimum"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mac_fast_path_destinations_stay_unicast() {
    let dests = frame_dests(&["-n", "1000", "-M", "mac", "--seed", "7"]);
    assert_eq!(dests.len(), 1000);
    assert!(
        dests.iter().all(|d| d & 1 == 0),
        "default MAC fast path must emit 0 multicast dest MACs over 1000 frames"
    );
}

#[test]
fn allow_multicast_flag_re_enables_multicast_dests() {
    let dests = frame_dests(&["-n", "1000", "-M", "mac", "-U", "--seed", "7"]);
    assert_eq!(dests.len(), 1000);
    assert!(
        dests.iter().any(|d| d & 1 == 1),
        "-U must re-enable multicast dest MACs (expected ~half of 1000)"
    );
}

// --- section 16d: profiles_dir refuses the /tmp fallback (1 C assertion) ----

#[test]
fn missing_home_profile_load_writes_no_tmp_fallback() {
    // C pre-v2.6 fell back to /tmp/.basidium when HOME was unusable — a
    // symlink-following hazard for root.  The refusal is a security property.
    let tmp_marker = std::path::Path::new("/tmp/.basidium");
    let _ = std::fs::remove_dir_all(tmp_marker);
    let status = basidium()
        .env("HOME", "/nonexistent-no-such-path")
        .env("BASIDIUM_PROFILE_DIR", "")
        .args(["--profile", "nonexistent-name"])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("spawn");
    let _ = status; // exit code is a diagnostic, not the property under test
    assert!(
        !tmp_marker.exists(),
        "/tmp/.basidium was created — the /tmp fallback is still active"
    );
}

// --- section 17: bash completion parses (1 C assertion) ---------------------

#[test]
fn bash_completion_has_no_syntax_errors() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = manifest.join("contrib/basidium.bash");
    let out = Command::new("bash")
        .arg("-n")
        .arg(&script)
        .output()
        .expect("bash available");
    assert!(
        out.status.success(),
        "bash -n contrib/basidium.bash failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// --- section 15: signal handling (2 C assertions) ----------------------------
//
// SIGINT/SIGTERM during a long dry-run must exit 0 (graceful stop), not
// abort.  The child runs a million-frame dry run so it is still alive when
// the signal lands 500 ms in; the signal handler flips the stop latch and
// main() returns 0 with the partial report.

fn signaled_exit(signal: &str) -> i32 {
    let mut child = basidium()
        .args(["--dry-run", "-M", "arp", "-r", "1000", "-n", "1000000"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn basidium");
    std::thread::sleep(std::time::Duration::from_millis(500));
    let kill = Command::new("kill")
        .args(["-s", signal, &child.id().to_string()])
        .output()
        .expect("kill available");
    assert!(kill.status.success(), "kill -s {signal} failed");
    child.wait().expect("wait").code().unwrap_or(-1)
}

#[test]
fn sigint_exits_zero() {
    assert_eq!(
        signaled_exit("INT"),
        0,
        "SIGINT must exit 0 (graceful stop)"
    );
}

#[test]
fn sigterm_exits_zero() {
    assert_eq!(
        signaled_exit("TERM"),
        0,
        "SIGTERM must exit 0 (graceful stop)"
    );
}

// silence unused-import lint if Path use changes
#[allow(unused_imports)]
use std::path::Path;

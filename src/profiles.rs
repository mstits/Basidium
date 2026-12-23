//! Port of profiles.c — named config profile save/load.
//!
//! Parse/validate logic is pure over text ([`apply_profile`]); directory
//! resolution and file I/O live in [`profiles_dir`]/[`load`] for the CLI to
//! call.  Byte-level diagnostics mirror profiles.c so stderr stays identical.
//!
//! Documented divergences from C (all amendments, not drift):
//! - **Leading-whitespace keys are refused** (AUDIT: C silently ignored
//!   `sscanf("%63[^=]=…")` keys like `"  pps"` — the operator's line just
//!   vanished).  Basidium drives network-impacting runs from these files, so
//!   a visible key that silently does nothing is a hazard: the load fails
//!   with a line-numbered diagnostic instead of guessing intent.
//! - **Name length is validated at load/save entry** (AUDIT F9: C never
//!   checks `PROFILE_NAME_MAX`, so >63-char names save fine but are
//!   invisible to `--list-profiles`).  Rust refuses names ≥ 64 bytes up
//!   front with a diagnostic.
//! - **No 512-byte line / 255-byte value caps**: values are read whole.
//!   Only reachable divergence: a >255-char value whose first 255 chars
//!   parse cleanly and whose tail is junk — C truncated-and-accepted it,
//!   Rust rejects it.
//! - **1 MiB file cap** in [`load`] (bounded input; C had none).
//! - `getpwuid` fallback for unset `HOME` is deferred to the Phase 3 shim
//!   layer; [`profiles_dir`] returns `None` and callers refuse, matching the
//!   no-fallback-to-/tmp rule.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::config::{Config, MAX_PACKET_SIZE, MAX_THREADS};

pub const PROFILE_DIR_MAX: usize = 256;
/// C buffer bound including the NUL, so names must be < 64 bytes.
pub const PROFILE_NAME_MAX: usize = 64;
pub const PROFILE_LIST_MAX: usize = 32;
/// Bound for [`load`]; a legitimate profile is a few hundred bytes.
pub const MAX_PROFILE_BYTES: usize = 1024 * 1024;

/// Sanitize a profile name (profiles.c:59-71): non-empty, no leading '.',
/// no ".." anywhere, no '/' or '\', and only ASCII alphanumerics, '-' and
/// '_'.  This is the traversal guard — keep it byte-exact.
#[must_use]
pub fn profile_name_safe(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return false;
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Resolve the profile directory (profiles.c:84-116):
/// 1. `$BASIDIUM_PROFILE_DIR` when non-empty,
/// 2. `$HOME/.basidium` when it already exists as a directory,
/// 3. `$XDG_CONFIG_HOME/basidium`, else `$HOME/.basidium`.
///
/// `None` means "no home resolvable" — callers refuse (no /tmp fallback).
#[must_use]
pub fn profiles_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("BASIDIUM_PROFILE_DIR") {
        if !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    let home = match std::env::var("HOME") {
        Ok(h) if !h.is_empty() => PathBuf::from(h),
        // getpwuid fallback deferred (see module docs).
        _ => return None,
    };
    let legacy = home.join(".basidium");
    if legacy.is_dir() {
        return Some(legacy);
    }
    match std::env::var("XDG_CONFIG_HOME") {
        Ok(x) if !x.is_empty() => Some(PathBuf::from(x).join("basidium")),
        _ => Some(legacy),
    }
}

/// C `strtol(s, &end, 10)` + full-consumption check: skip leading
/// whitespace, optional sign, decimal digits, no trailing junk, no
/// overflow (ERANGE).  Used so `pps= 100` and `pps=+100` parse exactly
/// like C while `pps=100abc` and `pps=0x10` fail exactly like C.
fn parse_strtol_i64(s: &str) -> Option<i64> {
    let t = s.trim_start_matches([' ', '\t', '\n', '\r', '\u{b}', '\u{c}']);
    t.parse::<i64>().ok()
}

/// C `sscanf(val, "%x:%x:%x", …)` for the stealth OUI: three hex fields
/// (each with scanf's numeric conversions: leading whitespace skipped,
/// optional sign, optional 0x prefix) separated by literal colons, each
/// fitting in a byte after 32-bit wraparound semantics; trailing junk
/// after the third field is ignored, exactly like sscanf stopping there.
// The u32→u8 cast is guarded by the `v > 0xFF` check on every path.
#[allow(clippy::cast_possible_truncation)]
fn parse_sscanf_hex_triple(s: &str) -> Option<[u8; 3]> {
    fn one_field(s: &str) -> Option<(u32, usize)> {
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
            i += 1;
        }
        let mut neg = false;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            neg = b[i] == b'-';
            i += 1;
        }
        if i + 1 < b.len() && b[i] == b'0' && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            i += 2;
        }
        let start = i;
        let mut val: u32 = 0;
        while i < b.len() && b[i].is_ascii_hexdigit() {
            // 32-bit unsigned accumulation with wraparound, like %x.
            val = val
                .wrapping_mul(16)
                .wrapping_add((b[i] as char).to_digit(16)?);
            i += 1;
        }
        if i == start {
            return None;
        }
        // %x into unsigned int: negative values wrap modulo 2^32.
        let v = if neg { val.wrapping_neg() } else { val };
        Some((v, i))
    }

    let mut out = [0u8; 3];
    let mut rest = s;
    for (slot, out_slot) in out.iter_mut().enumerate() {
        let (v, used) = one_field(rest)?;
        if slot < 2 {
            let b = rest.as_bytes();
            if b.get(used) != Some(&b':') {
                return None;
            }
            rest = &rest[used + 1..];
        }
        if v > 0xFF {
            return None;
        }
        *out_slot = v as u8;
    }
    Some(out)
}

/// One field application failure: the exact stderr line profiles.c emitted.
type Diag = String;

fn int_field(val: &str, field: &str, lo: i64, hi: i64, name: &str) -> Result<i32, Diag> {
    let Some(v) = parse_strtol_i64(val) else {
        return Err(format!(
            "profile '{name}': {field}='{val}' is not an integer\n"
        ));
    };
    if v < lo || v > hi {
        return Err(format!(
            "profile '{name}': {field}={v} out of range ({lo}..{hi})\n"
        ));
    }
    #[allow(clippy::cast_possible_truncation)] // range-checked against i32 bounds
    Ok(v as i32)
}

/// Apply one parsed `key=value` pair.  Returns `Ok(true)` when the key was
/// known, `Ok(false)` for unknown keys (silently ignored, like C).
// Flat key dispatch mirroring profiles.c's strcmp chain 1:1; splitting it
// into helpers would obscure the parity mapping against the original.
#[allow(clippy::too_many_lines)]
fn apply_kv(cfg: &mut Config, key: &str, val: &str, name: &str) -> Result<bool, Diag> {
    let i = |f: &str, lo: i64, hi: i64| int_field(val, f, lo, hi, name);
    match key {
        "interface" => {
            cfg.interface = val.to_string();
            Ok(true)
        }
        "mode" => match crate::modes::parse(val) {
            Some(m) => {
                cfg.mode = m;
                Ok(true)
            }
            None => Err(format!(
                "profile '{name}': mode='{val}' is not a known mode\n"
            )),
        },
        "threads" => i("threads", 1, i64::from(MAX_THREADS)).map(|v| {
            cfg.threads = v;
            true
        }),
        "pps" => i("pps", 0, i64::from(i32::MAX)).map(|v| {
            cfg.pps = v;
            true
        }),
        "packet_size" => {
            let v = int_field(val, "packet_size", 0, i64::from(MAX_PACKET_SIZE), name)?;
            if v != 0 && v < 60 {
                Err(format!(
                    "profile '{name}': packet_size={v} (must be 0 or 60..{MAX_PACKET_SIZE})\n"
                ))
            } else {
                cfg.packet_size = v;
                Ok(true)
            }
        }
        "stealth" => i("stealth", 0, 1).map(|v| {
            cfg.stealth = v;
            true
        }),
        "stealth_oui" => match parse_sscanf_hex_triple(val) {
            Some(oui) => {
                cfg.stealth_oui = oui;
                Ok(true)
            }
            None => Err(format!(
                "profile '{name}': stealth_oui='{val}' must be xx:xx:xx hex\n"
            )),
        },
        "learning" => i("learning", 0, 1).map(|v| {
            cfg.learning = v;
            true
        }),
        "adaptive" => i("adaptive", 0, 1).map(|v| {
            cfg.adaptive = v;
            true
        }),
        "allow_multicast" => i("allow_multicast", 0, 1).map(|v| {
            cfg.allow_multicast = v;
            true
        }),
        "random_client_mac" => i("random_client_mac", 0, 1).map(|v| {
            cfg.random_client_mac = v;
            true
        }),
        "session_duration" => i("session_duration", 0, i64::from(i32::MAX)).map(|v| {
            cfg.session_duration = v;
            true
        }),
        "nccl" => i("nccl", 0, 1).map(|v| {
            cfg.nccl = v;
            true
        }),
        "vlan_id" => i("vlan_id", 0, 4094).map(|v| {
            cfg.vlan_id = v;
            true
        }),
        "vlan_pcp" => i("vlan_pcp", 0, 7).map(|v| {
            cfg.vlan_pcp = v;
            true
        }),
        "vlan_range_end" => i("vlan_range_end", 0, 4094).map(|v| {
            cfg.vlan_range_end = v;
            true
        }),
        "qinq_outer_vid" => i("qinq_outer_vid", 0, 4094).map(|v| {
            cfg.qinq_outer_vid = v;
            true
        }),
        "payload_pattern" => i("payload_pattern", 0, 3).map(|v| {
            cfg.payload_pattern = v;
            true
        }),
        "pfc_priority" => i("pfc_priority", 0, 7).map(|v| {
            cfg.pfc_priority = v;
            true
        }),
        "pfc_quanta" => i("pfc_quanta", 0, 0xFFFF).map(|v| {
            cfg.pfc_quanta = v;
            true
        }),
        "burst_count" => i("burst_count", 0, i64::from(i32::MAX)).map(|v| {
            cfg.burst_count = v;
            true
        }),
        "burst_gap_ms" => i("burst_gap_ms", 0, i64::from(i32::MAX)).map(|v| {
            cfg.burst_gap_ms = v;
            true
        }),
        "detect_failopen" => i("detect_failopen", 0, 1).map(|v| {
            cfg.detect_failopen = v;
            true
        }),
        "sweep_enabled" => i("sweep_enabled", 0, 1).map(|v| {
            cfg.sweep_enabled = v;
            true
        }),
        "sweep_start" => i("sweep_start", 0, i64::from(i32::MAX)).map(|v| {
            cfg.sweep_start = v;
            true
        }),
        "sweep_end" => i("sweep_end", 0, i64::from(i32::MAX)).map(|v| {
            cfg.sweep_end = v;
            true
        }),
        "sweep_step" => i("sweep_step", 0, i64::from(i32::MAX)).map(|v| {
            cfg.sweep_step = v;
            true
        }),
        "sweep_hold" => i("sweep_hold", 0, i64::from(i32::MAX)).map(|v| {
            cfg.sweep_hold = v;
            true
        }),
        _ => Ok(false),
    }
}

/// Post-parse validation (profiles.c:133-171).  Corruption is rejected,
/// never clamped.
fn validate(cfg: &Config, name: &str) -> Result<(), Diag> {
    let err = if !(0..=MAX_THREADS).contains(&cfg.threads) {
        "threads out of range (0..16)"
    } else if cfg.pps < 0 {
        "pps must be >= 0"
    } else if cfg.packet_size != 0 && !(60..=MAX_PACKET_SIZE).contains(&cfg.packet_size) {
        "packet_size must be 0 or 60..9216"
    } else if !(0..=4094).contains(&cfg.vlan_id) {
        "vlan_id must be 0..4094"
    } else if !(0..=7).contains(&cfg.vlan_pcp) {
        "vlan_pcp must be 0..7"
    } else if !(0..=4094).contains(&cfg.vlan_range_end) {
        "vlan_range_end must be 0..4094"
    } else if !(0..=4094).contains(&cfg.qinq_outer_vid) {
        "qinq_outer_vid must be 0..4094"
    } else if !(0..=7).contains(&cfg.pfc_priority) {
        "pfc_priority must be 0..7"
    } else if !(0..=0xFFFF).contains(&cfg.pfc_quanta) {
        "pfc_quanta must be 0..65535"
    } else if !(0..=3).contains(&cfg.payload_pattern) {
        "payload_pattern must be 0..3"
    } else if cfg.session_duration < 0 {
        "session_duration must be >= 0"
    } else if cfg.sweep_enabled != 0
        && (cfg.sweep_start <= 0 || cfg.sweep_end <= cfg.sweep_start || cfg.sweep_step <= 0)
    {
        // Mirrors the CLI's --sweep validation; without it sweep_step=0
        // reaches the sweep loop where the step-count division is a SIGFPE.
        "sweep_enabled requires 0 < sweep_start < sweep_end and sweep_step > 0"
    } else {
        return Ok(());
    };
    Err(format!("profile '{name}': {err}\n"))
}

/// Port of `profiles_load`'s parse loop, pure over the file text.
///
/// Diagnostics are RETURNED, not printed, so tests can pin them byte-exact;
/// the CLI prints them in order and then exits 1, reproducing C's stderr.
/// C keeps parsing after a bad line and fails at the end — so do we: every
/// diagnostic is collected, in file order.
///
/// # Errors
/// Every diagnostic line (with trailing newline) in file order, wrapped in
/// a single error string; empty diagnostics never happen on `Err`.
pub fn apply_profile(cfg: &mut Config, name: &str, text: &str) -> Result<(), Vec<Diag>> {
    let mut diags: Vec<Diag> = Vec::new();
    for (idx, raw_line) in text.split('\n').enumerate() {
        let line = raw_line.trim_end_matches(['\r', '\n', ' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Amendment: C's sscanf silently ignored indented keys; we refuse.
        if line.starts_with(' ') || line.starts_with('\t') {
            diags.push(format!(
                "profile '{name}': line {}: leading whitespace before key (C silently ignored such lines; refusing to guess intent)\n",
                idx + 1
            ));
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue; // no '=' → sscanf mismatch → skipped, like C
        };
        match apply_kv(cfg, key, val, name) {
            Ok(_) => {}
            Err(d) => diags.push(d),
        }
    }
    if !diags.is_empty() {
        return Err(diags);
    }
    validate(cfg, name).map_err(|d| vec![d])
}

/// Load `<dir>/<name>.conf` into `cfg` (`profiles_load` including the file
/// read and its bounds).
///
/// # Errors
/// Diagnostics (already formatted, in order) on parse/validation failure,
/// or a single-line diagnostic for unsafe names / IO problems.
pub fn load(cfg: &mut Config, name: &str, dir: &Path) -> Result<(), Vec<Diag>> {
    if !profile_name_safe(name) {
        return Err(vec![format!("profiles: unsafe profile name '{name}'\n")]);
    }
    // AUDIT F9 amendment: C never enforced PROFILE_NAME_MAX here.
    if name.len() >= PROFILE_NAME_MAX {
        return Err(vec![format!(
            "profiles: profile name '{name}' is {} bytes; names must be shorter than {PROFILE_NAME_MAX} bytes\n",
            name.len()
        )]);
    }
    let path = dir.join(format!("{name}.conf"));
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return Err(vec![format!(
                "profiles: cannot open {}: {}\n",
                path.display(),
                io_error_message(&e)
            )]);
        }
    };
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err(vec![format!(
            "profiles: {} is {} bytes; profiles are capped at {MAX_PROFILE_BYTES} bytes\n",
            path.display(),
            bytes.len()
        )]);
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(vec![format!(
            "profiles: {} is not valid UTF-8\n",
            path.display()
        )]);
    };
    apply_profile(cfg, name, &text)
}

fn io_error_message(e: &std::io::Error) -> String {
    // Match C strerror(errno) for the common cases; fall back to Display.
    match e.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".to_string(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".to_string(),
        _ => e.to_string(),
    }
}

/// Byte-exact port of `profiles_save`'s fprintf sequence (profiles.c:194-223).
#[must_use]
pub fn render_profile_save(name: &str, cfg: &Config) -> String {
    let mut o = String::with_capacity(512);
    let _ = writeln!(o, "# Basidium profile: {name}");
    let _ = writeln!(o, "interface={}", cfg.interface);
    let _ = writeln!(o, "mode={}", cfg.mode);
    let _ = writeln!(o, "threads={}", cfg.threads);
    let _ = writeln!(o, "pps={}", cfg.pps);
    let _ = writeln!(o, "packet_size={}", cfg.packet_size);
    let _ = writeln!(o, "stealth={}", cfg.stealth);
    let _ = writeln!(
        o,
        "stealth_oui={:02x}:{:02x}:{:02x}",
        cfg.stealth_oui[0], cfg.stealth_oui[1], cfg.stealth_oui[2]
    );
    let _ = writeln!(o, "learning={}", cfg.learning);
    let _ = writeln!(o, "adaptive={}", cfg.adaptive);
    let _ = writeln!(o, "allow_multicast={}", cfg.allow_multicast);
    let _ = writeln!(o, "random_client_mac={}", cfg.random_client_mac);
    let _ = writeln!(o, "session_duration={}", cfg.session_duration);
    let _ = writeln!(o, "nccl={}", cfg.nccl);
    let _ = writeln!(o, "vlan_id={}", cfg.vlan_id);
    let _ = writeln!(o, "vlan_pcp={}", cfg.vlan_pcp);
    let _ = writeln!(o, "vlan_range_end={}", cfg.vlan_range_end);
    let _ = writeln!(o, "qinq_outer_vid={}", cfg.qinq_outer_vid);
    let _ = writeln!(o, "payload_pattern={}", cfg.payload_pattern);
    let _ = writeln!(o, "pfc_priority={}", cfg.pfc_priority);
    let _ = writeln!(o, "pfc_quanta={}", cfg.pfc_quanta);
    let _ = writeln!(o, "burst_count={}", cfg.burst_count);
    let _ = writeln!(o, "burst_gap_ms={}", cfg.burst_gap_ms);
    let _ = writeln!(o, "detect_failopen={}", cfg.detect_failopen);
    let _ = writeln!(o, "sweep_enabled={}", cfg.sweep_enabled);
    let _ = writeln!(o, "sweep_start={}", cfg.sweep_start);
    let _ = writeln!(o, "sweep_end={}", cfg.sweep_end);
    let _ = writeln!(o, "sweep_step={}", cfg.sweep_step);
    let _ = writeln!(o, "sweep_hold={}", cfg.sweep_hold);
    o
}

/// Port of `profiles_list` (profiles.c:334-360): `*.conf` entries, dotfiles
/// skipped, basenames ≥ 64 bytes skipped, at most [`PROFILE_LIST_MAX`]
/// names.  Order follows the OS directory read — C makes no ordering
/// promise either, so callers sort if they need one.
#[must_use]
pub fn list_profiles(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if names.len() >= PROFILE_LIST_MAX {
            break;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Some(base) = name.strip_suffix(".conf") else {
            continue;
        };
        if base.len() >= PROFILE_NAME_MAX {
            continue;
        }
        names.push(base.to_string());
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_config;

    macro_rules! fixture {
        ($name:literal) => {
            (
                include_str!(concat!("../tests/golden/profile-c/", $name, ".conf")),
                include_str!(concat!("../tests/golden/profile-c/", $name, ".stdout")),
                include_str!(concat!("../tests/golden/profile-c/", $name, ".stderr")),
                include_str!(concat!("../tests/golden/profile-c/", $name, ".exit")),
            )
        };
    }

    /// Load + render against the C capture.  Successful cases compare
    /// stdout byte-exact; failing cases compare the diagnostics (the C
    /// capture's stderr minus the trailing `basidium: failed to load
    /// profile …` line, which main.rs emits).
    fn check_case(name: &str) {
        let (conf, stdout, stderr, exit) = match name {
            "full" => fixture!("full"),
            "minimal" => fixture!("minimal"),
            "crlf" => fixture!("crlf"),
            "unknownkeys" => fixture!("unknownkeys"),
            "dupkeys" => fixture!("dupkeys"),
            "badmode" => fixture!("badmode"),
            "badrange" => fixture!("badrange"),
            "badoui" => fixture!("badoui"),
            "trailingjunk" => fixture!("trailingjunk"),
            _ => panic!("unknown fixture {name}"),
        };
        let mut cfg = default_config();
        let result = apply_profile(&mut cfg, name, conf);
        match result {
            Ok(()) => {
                assert_eq!(exit.trim(), "0", "{name}: expected load failure");
                assert_eq!(crate::config::render_effective_config(&cfg), stdout);
            }
            Err(diags) => {
                assert_eq!(exit.trim(), "1", "{name}: expected load success");
                let mine: String = diags.concat();
                let theirs: String = stderr
                    .lines()
                    .filter(|l| !l.starts_with("basidium: failed to load profile"))
                    .fold(String::new(), |mut acc, l| {
                        acc.push_str(l);
                        acc.push('\n');
                        acc
                    });
                assert_eq!(mine, theirs, "{name}: diagnostics differ");
            }
        }
    }

    #[test]
    fn full_profile_matches_c_print_config() {
        check_case("full");
    }

    #[test]
    fn minimal_profile_matches_c_print_config() {
        check_case("minimal");
    }

    #[test]
    fn crlf_profile_matches_c_print_config() {
        check_case("crlf");
    }

    #[test]
    fn unknown_keys_are_ignored_like_c() {
        check_case("unknownkeys");
    }

    #[test]
    fn duplicate_keys_last_wins_like_c() {
        check_case("dupkeys");
    }

    #[test]
    fn bad_mode_diagnostic_matches_c() {
        check_case("badmode");
    }

    #[test]
    fn out_of_range_diagnostic_matches_c() {
        check_case("badrange");
    }

    #[test]
    fn bad_oui_diagnostic_matches_c() {
        check_case("badoui");
    }

    #[test]
    fn trailing_junk_diagnostic_matches_c() {
        check_case("trailingjunk");
    }

    /// Amendment: C exit 0 with the indented key silently dropped
    /// (tests/golden/profile-c/leadws.*); Rust refuses with a diagnostic.
    #[test]
    fn leading_whitespace_key_is_refused_not_ignored() {
        let mut cfg = default_config();
        let err = apply_profile(&mut cfg, "leadws", "mode=arp\n  pps=777\n")
            .expect_err("must refuse indented keys");
        assert!(err[0].contains("line 2: leading whitespace"));
        // mode still applied; the refused line must NOT have applied.
        assert_eq!(cfg.mode, "arp");
        assert_eq!(cfg.pps, 0);
    }

    #[test]
    fn name_safety_table() {
        for ok in ["ci", "lab-1", "A_b-9", "0"] {
            assert!(profile_name_safe(ok), "{ok}");
        }
        for bad in ["", ".hidden", "..", "a/../b", "a/b", "a\\b", "a b", "é"] {
            assert!(!profile_name_safe(bad), "{bad}");
        }
    }

    #[test]
    fn strtol_parity() {
        for (s, want) in [
            ("100", Some(100)),
            (" 100", Some(100)),
            ("+100", Some(100)),
            ("-5", Some(-5)),
            ("0x10", None),
            ("100abc", None),
            ("abc", None),
            ("", None),
            ("99999999999999999999", None), // ERANGE
        ] {
            assert_eq!(parse_strtol_i64(s), want, "{s:?}");
        }
    }

    #[test]
    fn oui_sscanf_parity() {
        for (s, want) in [
            ("aa:bb:cc", Some([0xaa, 0xbb, 0xcc])),
            ("AA:BB:CC", Some([0xaa, 0xbb, 0xcc])),
            ("0:1:2", Some([0, 1, 2])),
            // %x is base 16: "255" is 0x255 = 597 → refused.  Decimal-looking
            // OUI strings are HEX under C sscanf — pinned here deliberately.
            ("0xff:0:255", None),
            ("10:20:30", Some([0x10, 0x20, 0x30])),
            ("ff:ee:dd:cc", Some([0xff, 0xee, 0xdd])), // trailing ignored
            ("gg:hh:ii", None),
            ("ff:ee", None),
            ("ff:ee:1ff", None),
            ("-1:2:3", None), // wraps > 0xFF
        ] {
            assert_eq!(parse_sscanf_hex_triple(s), want, "{s:?}");
        }
    }

    #[test]
    fn long_name_refused() {
        let mut cfg = default_config();
        let name = "a".repeat(70);
        let dir = Path::new("/nonexistent");
        let err = load(&mut cfg, &name, dir).expect_err("must refuse");
        assert!(err[0].contains("names must be shorter than 64"));
    }

    #[test]
    fn list_profiles_filters_and_caps() {
        let tmp = std::env::temp_dir().join(format!("basidium-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        for n in [
            "a.conf",
            "b.conf",
            ".hidden.conf",
            "c.txt",
            "conf",
            &format!("{}.conf", "x".repeat(70)),
        ] {
            std::fs::write(tmp.join(n), "mode=arp\n").unwrap();
        }
        let mut names = list_profiles(&tmp);
        names.sort();
        assert_eq!(names, vec!["a", "b"]);
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn save_render_layout() {
        let mut cfg = default_config();
        cfg.interface = "eth0".into();
        cfg.stealth = 1;
        cfg.stealth_oui = [0x0a, 0x0b, 0x0c];
        let text = render_profile_save("lab", &cfg);
        assert!(text.starts_with("# Basidium profile: lab\n"));
        assert!(text.contains("interface=eth0\n"));
        assert!(text.contains("stealth_oui=0a:0b:0c\n"));
        assert!(text.contains("pfc_priority=3\n"));
        assert!(text.ends_with("sweep_hold=0\n"));
    }

    #[test]
    fn validate_rejects_zero_step_sweep() {
        let mut cfg = default_config();
        cfg.sweep_enabled = 1;
        let err = apply_profile(&mut cfg, "s", "").expect_err("must refuse");
        assert!(err[0].contains("sweep_enabled requires 0 < sweep_start"));
    }
}

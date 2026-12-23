//! Basidium Rust binary — the full CLI (Phase 3).
//!
//! A faithful port of the C getopt loop (basidium.c:339-712): long options
//! with `=`/space forms and unambiguous-prefix matching, bundled short
//! options, the exact `parse_long_range`/`strtoull`/`strtod`/sscanf
//! semantics, and the byte-exact `usage()` text.  The offline engine
//! (`--dry-run`, `--pcap-out`, `--sweep`, `--scenario`, `--report`, `--csv`,
//! `--ndjson`) drives `engine::run_offline`; `--diff`, `--profile`,
//! `--list-profiles`, `--print-config`, `--validate` are the Phase-1
//! actions.
//!
//! Exit contract (AUDIT H4 amendment): usage/validation errors exit 1 in
//! the Rust build (C exits 2, colliding with "exit 2 means regression");
//! regression/fail-open/degradation/diff-breach stay exit 2.  Live
//! injection, the sniffer (`-L`/`-A`/`--detect`), `--pcap-replay`, `--tui`
//! and `--selftest` refuse loudly with exit 1 until their Phase 3b/4/5
//! units land.  The C tool remains the oracle for everything not yet
//! migrated.

// The CLI is a line-for-line port of basidium.c's getopt loop: the numeric
// casts wrap and truncate exactly like strtol/strtoull/strtod (pinned by
// the differential fixtures), the flag switch stays one function so each
// case sits beside its basidium.c line reference, and the deferred-action
// flags mirror C's int flags.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

use std::io::Write as _;

use basidium::builders;
use basidium::config::{self, Config};
use basidium::diff;
use basidium::engine;
use basidium::json;
use basidium::live;
use basidium::modes;
use basidium::profiles;
use basidium::report;
use basidium::tco;
use basidium::tui;

/// C limits (flood.h).
const MAX_THREADS: i32 = 16;
const MAX_TARGETS: usize = 64;
const MAX_PACKET_SIZE: i32 = 9216;
const INT_MAX: i64 = i32::MAX as i64;

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = raw.iter().map(String::as_str).collect();
    std::process::exit(run(&args));
}

fn errx(code: i32, msg: &str) -> ! {
    eprintln!("basidium: {msg}");
    std::process::exit(code);
}

fn run(args: &[&str]) -> i32 {
    // Subcommand-style entry: `basidium --diff a.json b.json` short-circuits
    // before getopt parsing so positional args work intuitively
    // (basidium.c:361-376).
    if args.first() == Some(&"--diff") {
        if args.len() < 3 {
            errx(
                1,
                "--diff: usage: basidium --diff old.json new.json \
[--diff-threshold-pps N] [--diff-threshold-busbw N]",
            );
        }
        return run_diff_subcommand(args);
    }
    if args.is_empty() {
        // C: no args falls through getopt to the missing-interface check →
        // usage + exit 2 (Rust amendment: 1).
        usage_and_exit(1);
    }

    let mut cfg = config::default_config();
    let mut deferred = Deferred::default();
    if let Err(code) = parse_args(args, &mut cfg, &mut deferred) {
        return code;
    }

    // Deferred actions — these print and exit after option parsing so they
    // see any --profile / --print-config combination (basidium.c:635-661).
    if deferred.print_version {
        if deferred.version_json {
            println!("{{\"version\": \"{}\"}}", basidium::version());
        } else {
            println!("Basidium v{}", basidium::version());
        }
        return 0;
    }
    if deferred.list_modes {
        for m in modes::MODES {
            println!("{m}");
        }
        return 0;
    }
    if deferred.list_profiles {
        let dir = profiles::profiles_dir().unwrap_or_default();
        for name in profiles::list_profiles(std::path::Path::new(&dir)) {
            println!("{name}");
        }
        return 0;
    }
    if let Some(path) = deferred.validate_path {
        return match tco::load(&path) {
            Ok(sc) => {
                let plural = if sc.steps.len() == 1 { "" } else { "s" };
                println!("OK: {path} — {} step{plural}", sc.steps.len());
                0
            }
            Err(diag) => {
                eprint!("{diag}");
                1
            }
        };
    }
    if deferred.print_config {
        print!("{}", config::render_effective_config(&cfg));
        return 0;
    }

    // --selftest runs the built-in validation suite (basidium.c:663-664,
    // flood.c:run_selftest): same 14 checks, byte-identical output.
    if deferred.self_test {
        return basidium::selftest::run();
    }

    let cfg = Config {
        tui: i32::from(deferred.tui),
        ..cfg
    };
    run_engine(&cfg)
}

/// Deferred print-and-exit actions (basidium.c:416-423, 663-664).
#[derive(Debug, Default)]
struct Deferred {
    print_config: bool,
    list_modes: bool,
    list_profiles: bool,
    version_json: bool,
    print_version: bool,
    self_test: bool,
    tui: bool,
    validate_path: Option<String>,
}

// ---------------------------------------------------------------------------
// Numeric parsers — exact strtol/strtoull/strtod/sscanf semantics
// ---------------------------------------------------------------------------

/// C `strtol(s, &end, 0)`: skip whitespace, optional sign, base detection
/// (`0x` hex, leading `0` octal, else decimal).  Returns the value and the
/// index of the first unconsumed byte.  `Err(())` = ERANGE (outside i64).
fn strtol_base0(s: &str) -> Result<(i64, usize), ()> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let (radix, start) = if i + 2 < b.len()
        && b[i] == b'0'
        && (b[i + 1] == b'x' || b[i + 1] == b'X')
        && b[i + 2].is_ascii_hexdigit()
    {
        (16_u32, i + 2)
    } else if i + 1 < b.len() && b[i] == b'0' && b[i + 1].is_ascii_digit() {
        (8_u32, i + 1)
    } else {
        (10_u32, i)
    };
    let mut val: i128 = 0;
    let mut any = false;
    let mut j = start;
    while j < b.len() {
        let Some(d) = (b[j] as char).to_digit(radix) else {
            break;
        };
        val = val * i128::from(radix) + i128::from(d);
        if val > i128::from(i64::MAX) + 1 {
            return Err(()); // ERANGE
        }
        any = true;
        j += 1;
    }
    if !any {
        // No digits consumed: strtol yields 0 with end just after the
        // whitespace/sign it consumed.
        return Ok((0, if neg { i - 1 } else { i }));
    }
    if neg && val == i128::from(i64::MAX) + 1 {
        return Ok((i64::MIN, j));
    }
    let signed = if neg { -val } else { val };
    if signed > i128::from(i64::MAX) || signed < i128::from(i64::MIN) {
        return Err(());
    }
    Ok((signed as i64, j))
}

/// C `parse_long_range` (basidium.c:51-67) — ERANGE is checked before the
/// trailing-junk check, exactly as written.
fn parse_long_range(s: &str, lo: i64, hi: i64, what: &str) -> i64 {
    if s.is_empty() {
        errx(1, &format!("--{what}: missing value"));
    }
    match strtol_base0(s) {
        Err(()) => errx(1, &format!("--{what}: value '{s}' out of range")),
        Ok((v, rest)) => {
            if !s[rest..].is_empty() {
                errx(1, &format!("--{what}: value '{s}' is not an integer"));
            }
            if !(lo..=hi).contains(&v) {
                errx(1, &format!("--{what}: value {v} out of range ({lo}..{hi})"));
            }
            v
        }
    }
}

fn parse_int_range(s: &str, lo: i64, hi: i64, what: &str) -> i32 {
    parse_long_range(s, lo, hi, what) as i32
}

/// C `strtoull(s, &endp, 0)` for `--seed`: base-0 detection; negative
/// values wrap modulo 2^64 exactly as strtoull does; ERANGE beyond.
fn parse_seed(s: &str) -> u64 {
    match strtol_base0(s) {
        Err(()) => errx(1, &format!("--seed: '{s}' is not a valid 64-bit integer")),
        Ok((v, rest)) => {
            if !s[rest..].is_empty() {
                errx(1, &format!("--seed: '{s}' is not a valid 64-bit integer"));
            }
            v as u64
        }
    }
}

/// C strtod for `--stop-on-degradation`: leading whitespace skipped, then
/// Rust's f64 parser.  Documented divergence: hex-float literals ("0x1p4")
/// and denormal-underflow ERANGE are refused as "not a number".
fn parse_stop_threshold(s: &str) -> f64 {
    let t = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C']);
    match t.parse::<f64>() {
        Ok(v) => v,
        Err(_) => errx(1, &format!("--stop-on-degradation: '{s}' is not a number")),
    }
}

/// sscanf `"%x"` on one field: skip whitespace, optional sign (the value
/// wraps modulo 2^32, so `-1` parses as 0xFFFFFFFF), optional `0x`
/// prefix, then hex digits.  Returns the value and consumed length.
fn sscanf_hex(s: &str) -> Option<(u32, usize)> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    if i + 1 < b.len() && b[i] == b'0' && (b[i + 1] == b'x' || b[i + 1] == b'X') {
        i += 2;
    }
    let mut val: u32 = 0;
    let mut any = false;
    while i < b.len() {
        let Some(d) = (b[i] as char).to_digit(16) else {
            break;
        };
        val = val.wrapping_mul(16).wrapping_add(d);
        any = true;
        i += 1;
    }
    if !any {
        return None;
    }
    Some((if neg { val.wrapping_neg() } else { val }, i))
}

/// sscanf `"%d"`: decimal, optional sign, leading whitespace.
fn sscanf_dec(s: &str) -> Option<(i64, usize)> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let mut val: i128 = 0;
    let mut any = false;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + i128::from(i64::from(b[i] - b'0'));
        if val > i128::from(i64::MAX) {
            return None; // sscanf %d overflow: treat as no-conversion
        }
        any = true;
        i += 1;
    }
    if !any {
        return None;
    }
    Some((if neg { -(val as i64) } else { val as i64 }, i))
}

/// Legacy `inet_addr` (BSD algorithm): 1-4 dot-separated parts, each parsed
/// with strtoul base-0 semantics; the last part may span the remaining
/// bytes.  `None` = failure — including 255.255.255.255, which `inet_addr`
/// cannot return distinguishably (== `INADDR_NONE`).
fn inet_addr(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = [0_u32; 4];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        let Ok((v, rest)) = strtol_base0(part) else {
            return None; // ERANGE → overflow → invalid
        };
        if !part[rest..].is_empty() {
            return None;
        }
        if v < 0 {
            return None;
        }
        vals[idx] = v as u32;
    }
    let n = parts.len();
    let last_max: u32 = match n {
        1 => u32::MAX,
        2 => 0x00FF_FFFF,
        3 => 0x0000_FFFF,
        _ => 0x0000_00FF,
    };
    if vals[n - 1] > last_max {
        return None;
    }
    for v in &vals[..n - 1] {
        if *v > 0xFF {
            return None;
        }
    }
    let result = match n {
        1 => vals[0],
        2 => (vals[0] << 24) | vals[1],
        3 => (vals[0] << 24) | (vals[1] << 16) | vals[2],
        _ => (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3],
    };
    if result == u32::MAX {
        None
    } else {
        Some(result)
    }
}

// ---------------------------------------------------------------------------
// getopt_long port
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum ArgKind {
    NoArg,
    Required,
    /// getopt `optional_argument`: binds only via `--name=value`; the C code
    /// then does its own space-form look-ahead (basidium.c:452-463).
    Optional,
}

/// Long-option table (basidium.c:378-414) in the exact C order.
const LONG_OPTIONS: &[(&str, ArgKind)] = &[
    ("selftest", ArgKind::NoArg),
    ("pcap-out", ArgKind::Required),
    ("pcap-replay", ArgKind::Required),
    ("tui", ArgKind::NoArg),
    ("nccl", ArgKind::NoArg),
    ("nccl-binary", ArgKind::Required),
    ("duration", ArgKind::Required),
    ("profile", ArgKind::Required),
    ("vlan-pcp", ArgKind::Required),
    ("pfc-priority", ArgKind::Required),
    ("pfc-quanta", ArgKind::Required),
    ("sweep", ArgKind::Required),
    ("report", ArgKind::Optional),
    ("burst", ArgKind::Required),
    ("vlan-range", ArgKind::Required),
    ("detect", ArgKind::NoArg),
    ("qinq", ArgKind::Required),
    ("payload", ArgKind::Required),
    ("version", ArgKind::NoArg),
    ("dry-run", ArgKind::NoArg),
    ("scenario", ArgKind::Required),
    ("validate", ArgKind::Required),
    ("print-config", ArgKind::NoArg),
    ("list-modes", ArgKind::NoArg),
    ("list-profiles", ArgKind::NoArg),
    ("seed", ArgKind::Required),
    ("ndjson", ArgKind::NoArg),
    ("csv", ArgKind::Required),
    ("report-compact", ArgKind::NoArg),
    ("stop-on-failopen", ArgKind::NoArg),
    ("stop-on-degradation", ArgKind::Required),
    ("json", ArgKind::NoArg),
    ("help", ArgKind::NoArg),
];

/// getopt's unambiguous-prefix rule: exact match first, then a unique
/// prefix.  Ambiguous or unknown → `None` (getopt's `'?'`).
fn resolve_long(name: &str) -> Option<(&'static str, ArgKind)> {
    if let Some(&(n, k)) = LONG_OPTIONS.iter().find(|(n, _)| *n == name) {
        return Some((n, k));
    }
    let mut matches = LONG_OPTIONS.iter().filter(|(n, _)| n.starts_with(name));
    let first = matches.next()?;
    match matches.next() {
        Some(_) => None, // ambiguous
        None => Some((first.0, first.1)),
    }
}

/// One parsed option.  The `'\u{0}'` name/char is getopt's `'?'` sentinel
/// (unknown option, ambiguous abbreviation, or missing required argument).
enum Opt<'a> {
    Long(&'static str, Option<&'a str>),
    Short(char, Option<&'a str>),
}

/// Sequential getopt scanner over optstring `i:M:t:r:J:LAS:T:l:vn:RUV:h`.
/// A required argument consumes the next argv unconditionally (even when it
/// looks like another option), short options bundle (`-vR`), and
/// argument-taking shorts consume the rest of the token (`-n1024`) or the
/// next argv — all exactly as getopt does.
struct Scanner<'a> {
    args: &'a [&'a str],
    i: usize,
    /// `(token, byte_index)` of a partially consumed short bundle
    /// (getopt keeps its position inside `-vR` between calls).
    bundle: Option<(&'a str, usize)>,
}

impl<'a> Scanner<'a> {
    /// Short options that take an argument (`i:M:t:r:J:S:T:l:`).
    const ARG_SHORTS: [char; 10] = ['i', 'M', 't', 'r', 'J', 'S', 'T', 'l', 'n', 'V'];

    fn next(&mut self) -> Option<Opt<'a>> {
        // Resume an in-flight bundle without touching optind.
        if let Some((a, idx)) = self.bundle.take() {
            return self.take_short(a, idx);
        }
        let a = *self.args.get(self.i)?;
        self.i += 1;
        if a == "--" {
            // getopt terminator: the first leftover is an error.
            if let Some(rest) = self.args.get(self.i) {
                errx(
                    1,
                    &format!("unexpected argument '{rest}' (no positional arguments accepted)"),
                );
            }
            return None;
        }
        if !a.starts_with('-') || a == "-" {
            // No subcommand takes positional arguments (basidium.c:617-623).
            errx(
                1,
                &format!("unexpected argument '{a}' (no positional arguments accepted)"),
            );
        }
        if let Some(rest) = a.strip_prefix("--") {
            let (name, inline) = match rest.find('=') {
                Some(p) => (&rest[..p], Some(&rest[p + 1..])),
                None => (rest, None),
            };
            let Some((canon, kind)) = resolve_long(name) else {
                eprintln!("basidium: unrecognized option '{a}'");
                return Some(Opt::Long("\u{0}", None)); // getopt '?'
            };
            debug_assert!(self.bundle.is_none());
            let val = match kind {
                ArgKind::NoArg => {
                    if inline.is_some() {
                        eprintln!("basidium: option '--{canon}' doesn't allow an argument");
                        return Some(Opt::Long("\u{0}", None));
                    }
                    None
                }
                ArgKind::Required => {
                    let Some(v) = inline.or_else(|| {
                        let v = self.args.get(self.i)?;
                        self.i += 1;
                        Some(*v)
                    }) else {
                        eprintln!("basidium: option requires an argument -- '{canon}'");
                        return Some(Opt::Long("\u{0}", None));
                    };
                    Some(v)
                }
                ArgKind::Optional => inline,
            };
            return Some(Opt::Long(canon, val));
        }
        // A fresh '-…' token: walk its flags one getopt step at a time.
        self.take_short(a, 1)
    }

    /// The getopt short-option step for token `a` starting at byte `idx`:
    /// flag shorts are returned one per call with the bundle position
    /// saved; argument-taking shorts consume the rest of the token (`-n42`)
    /// or the next argv (`-n 42`).
    fn take_short(&mut self, a: &'a str, idx: usize) -> Option<Opt<'a>> {
        let Some(c) = a[idx..].chars().next() else {
            // Empty bundle tail: continue with the next argv token.
            self.bundle = None;
            return self.next();
        };
        if Self::ARG_SHORTS.contains(&c) {
            let rest = &a[idx + c.len_utf8()..];
            let val = if rest.is_empty() {
                if let Some(v) = self.args.get(self.i) {
                    self.i += 1;
                    *v
                } else {
                    eprintln!("basidium: option requires an argument -- '{c}'");
                    return Some(Opt::Short('\u{0}', None));
                }
            } else {
                rest
            };
            // An argument-taking short consumes the rest of the token.
            self.bundle = None;
            return Some(Opt::Short(c, Some(val)));
        }
        match c {
            'L' | 'A' | 'R' | 'U' | 'v' | 'h' => {
                let next = idx + c.len_utf8();
                self.bundle = if next >= a.len() {
                    None // bundle exhausted
                } else {
                    Some((a, next))
                };
                Some(Opt::Short(c, None))
            }
            _ => {
                self.bundle = None;
                eprintln!("basidium: invalid option -- '{c}'");
                Some(Opt::Short('\u{0}', None)) // getopt '?'
            }
        }
    }
}

/// Flag loop: the faithful port of the C getopt body (basidium.c:425-614).
/// Usage errors print their diagnostic and yield `Err(exit_code)`.
fn parse_args(args: &[&str], cfg: &mut Config, d: &mut Deferred) -> Result<(), i32> {
    let mut scanner = Scanner {
        args,
        i: 0,
        bundle: None,
    };
    while let Some(opt) = scanner.next() {
        match opt {
            Opt::Long("\u{0}", _) | Opt::Short('\u{0}', _) => return Err(usage_code()),
            Opt::Long(name, val) => match name {
                "selftest" => d.self_test = true,
                "dry-run" => cfg.dry_run = 1,
                "pcap-out" => cfg.pcap_out_file = val.unwrap_or_default().to_string(),
                "pcap-replay" => cfg.pcap_replay_file = val.unwrap_or_default().to_string(),
                "tui" => d.tui = true,
                "nccl" => cfg.nccl = 1,
                "nccl-binary" => {
                    cfg.nccl = 1;
                    cfg.nccl_binary = val.unwrap_or_default().to_string();
                }
                "profile" => {
                    let pname = val.unwrap_or_default();
                    if let Err(diags) = load_profile(cfg, pname) {
                        for diag in diags {
                            eprint!("{diag}");
                        }
                        eprintln!(
                            "basidium: failed to load profile '{pname}' — check \
~/.basidium/{pname}.conf"
                        );
                        return Err(1);
                    }
                }
                "vlan-pcp" => {
                    cfg.vlan_pcp = parse_int_range(val.unwrap_or_default(), 0, 7, "vlan-pcp");
                }
                "pfc-priority" => {
                    cfg.pfc_priority =
                        parse_int_range(val.unwrap_or_default(), 0, 7, "pfc-priority");
                }
                "pfc-quanta" => {
                    cfg.pfc_quanta =
                        parse_int_range(val.unwrap_or_default(), 0, 0xFFFF, "pfc-quanta");
                }
                "report" => {
                    // getopt binds optional args only via --report=FILE;
                    // accept the space form by consuming the next argv when
                    // it isn't another option (basidium.c:452-463).
                    let val = match val {
                        Some(v) => Some(v),
                        None => match args.get(scanner.i) {
                            Some(next) if !next.starts_with('-') => {
                                scanner.i += 1;
                                Some(*next)
                            }
                            _ => None,
                        },
                    };
                    cfg.report_path = val.unwrap_or_default().to_string();
                    cfg.report_path_set = true;
                }
                "version" => d.print_version = true,
                "json" => d.version_json = true,
                "help" => usage_and_exit(0),
                "sweep" => {
                    let s = val.unwrap_or_default();
                    let mut f = [0_i64; 4];
                    let mut got = 0;
                    let mut rest = s;
                    for field in &mut f {
                        let Some((v, used)) = sscanf_dec(rest) else {
                            break;
                        };
                        *field = v;
                        got += 1;
                        rest = &rest[used..];
                        if !rest.starts_with(':') {
                            break;
                        }
                        rest = &rest[1..];
                    }
                    if got < 3 {
                        errx(
                            1,
                            &format!(
                                "--sweep format: start:end:step[:hold_s]  e.g. \
1000:50000:5000:10  (got '{s}')"
                            ),
                        );
                    }
                    let (a, b, c) = (f[0], f[1], f[2]);
                    if a <= 0 || b <= a || c <= 0 {
                        errx(
                            1,
                            &format!(
                                "--sweep: need start < end with positive step (got {a}:{b}:{c})"
                            ),
                        );
                    }
                    // Guard against overflow on (b-a) and the step-count
                    // multiply (basidium.c:474-481).
                    let planned = (b - a) / c + 1;
                    if planned > i64::from(engine::MAX_SWEEP_STEPS) {
                        errx(
                            1,
                            &format!(
                                "--sweep: {planned} steps would exceed \
MAX_SWEEP_STEPS={} — increase step",
                                engine::MAX_SWEEP_STEPS
                            ),
                        );
                    }
                    cfg.sweep_enabled = 1;
                    cfg.sweep_start = a as i32;
                    cfg.sweep_end = b as i32;
                    cfg.sweep_step = c as i32;
                    cfg.sweep_hold = if f[3] > 0 { f[3] as i32 } else { 10 };
                }
                "burst" => {
                    let s = val.unwrap_or_default();
                    let bad = || errx(1, &format!("--burst format: count:gap_ms (got '{s}')"));
                    let Some((bc, used)) = sscanf_dec(s) else {
                        bad()
                    };
                    let after = s[used..].strip_prefix(':').unwrap_or("");
                    let Some((bg, _)) = sscanf_dec(after) else {
                        bad()
                    };
                    if bc <= 0 || bg < 0 {
                        bad();
                    }
                    cfg.burst_count = bc as i32;
                    cfg.burst_gap_ms = bg as i32;
                }
                "vlan-range" => {
                    cfg.vlan_range_end =
                        parse_int_range(val.unwrap_or_default(), 1, 4094, "vlan-range");
                }
                "detect" => cfg.detect_failopen = 1,
                "payload" => {
                    let s = val.unwrap_or_default();
                    cfg.payload_pattern = match s {
                        "zeros" => 0,
                        "ff" => 1,
                        "dead" => 2,
                        "incr" => 3,
                        _ => errx(
                            1,
                            &format!("--payload: unknown pattern '{s}' (use: zeros|ff|dead|incr)"),
                        ),
                    };
                }
                "qinq" => {
                    cfg.qinq_outer_vid = parse_int_range(val.unwrap_or_default(), 1, 4094, "qinq");
                }
                "duration" => {
                    let s = val.unwrap_or_default();
                    let Ok((mut v, used)) = strtol_base10(s) else {
                        errx(1, &format!("--duration: '{s}' is not a valid duration"));
                    };
                    let suffix = &s[used..];
                    match suffix {
                        "" | "s" => {}
                        "m" => v *= 60,
                        "h" => v *= 3600,
                        "d" => v *= 86_400,
                        _ => errx(
                            1,
                            &format!("--duration: unknown suffix '{suffix}' (use s/m/h/d)"),
                        ),
                    }
                    if v > INT_MAX {
                        errx(1, &format!("--duration: {v} too large"));
                    }
                    cfg.session_duration = v as i32;
                }
                "scenario" => cfg.scenario_file = val.unwrap_or_default().to_string(),
                "validate" => d.validate_path = Some(val.unwrap_or_default().to_string()),
                "print-config" => d.print_config = true,
                "list-modes" => d.list_modes = true,
                "list-profiles" => d.list_profiles = true,
                "seed" => {
                    cfg.rng_seed = parse_seed(val.unwrap_or_default());
                    cfg.seed_set = true;
                }
                "ndjson" => cfg.ndjson = 1,
                "csv" => cfg.csv_path = val.unwrap_or_default().to_string(),
                "report-compact" => cfg.report_compact = 1,
                "stop-on-failopen" => {
                    cfg.stop_on_failopen = 1;
                    cfg.detect_failopen = 1;
                }
                "stop-on-degradation" => {
                    // Operator may say "30" or "-30" — both mean "stop at
                    // 30% drop" (basidium.c:556-558).
                    let v = parse_stop_threshold(val.unwrap_or_default());
                    cfg.stop_on_degradation_pct = if v > 0.0 { -v } else { v };
                }
                _ => unreachable!("resolve_long only returns table entries"),
            },
            Opt::Short(c, val) => match c {
                'i' => cfg.interface = val.unwrap_or_default().to_string(),
                'V' => {
                    cfg.vlan_id = parse_int_range(val.unwrap_or_default(), 0, 4094, "V (vlan)");
                }
                'M' => {
                    let s = val.unwrap_or_default();
                    let Some(m) = modes::parse(s) else {
                        errx(
                            1,
                            &format!(
                                "Unknown mode '{s}' — valid: mac arp dhcp pfc nd lldp stp igmp"
                            ),
                        );
                    };
                    cfg.mode = m;
                }
                't' => {
                    cfg.threads = parse_int_range(
                        val.unwrap_or_default(),
                        1,
                        i64::from(MAX_THREADS),
                        "t (threads)",
                    );
                }
                'r' => cfg.pps = parse_int_range(val.unwrap_or_default(), 0, INT_MAX, "r (pps)"),
                'n' => {
                    cfg.count = parse_int_range(val.unwrap_or_default(), 0, INT_MAX, "n (count)");
                }
                'J' => {
                    cfg.packet_size = parse_int_range(
                        val.unwrap_or_default(),
                        60,
                        i64::from(MAX_PACKET_SIZE),
                        "J (frame size)",
                    );
                }
                'S' => {
                    // sscanf("%x:%x:%x") — three hex bytes, colon-separated;
                    // values above 0xFF are refused (basidium.c:584-594).
                    let s = val.unwrap_or_default();
                    let mut oui = [0_u32; 3];
                    let mut rest = s;
                    let mut ok = true;
                    for (idx, field) in oui.iter_mut().enumerate() {
                        if idx > 0 {
                            if let Some(r) = rest.strip_prefix(':') {
                                rest = r;
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        let Some((v, used)) = sscanf_hex(rest) else {
                            ok = false;
                            break;
                        };
                        *field = v;
                        rest = &rest[used..];
                    }
                    if !ok || oui[0] > 0xFF || oui[1] > 0xFF || oui[2] > 0xFF {
                        errx(
                            1,
                            &format!("-S OUI: '{s}' must be three hex bytes (e.g. 00:11:22)"),
                        );
                    }
                    cfg.stealth = 1;
                    cfg.stealth_oui = [oui[0] as u8, oui[1] as u8, oui[2] as u8];
                }
                'T' => {
                    // sscanf("%31[^/]/%d") + inet_addr (basidium.c:595-611).
                    let s = val.unwrap_or_default();
                    let bad = || errx(1, &format!("-T: '{s}' must be CIDR (e.g. 10.0.0.0/24)"));
                    if cfg.targets.len() >= MAX_TARGETS {
                        errx(1, &format!("-T: too many targets (max {MAX_TARGETS})"));
                    }
                    let Some(slash) = s.find('/') else { bad() };
                    if slash > 31 {
                        bad(); // %31[^/] would have stopped early
                    }
                    let ip_str = &s[..slash];
                    let tail = &s[slash + 1..];
                    let Some((mask_bits, used)) = sscanf_dec(tail) else {
                        bad()
                    };
                    if used != tail.len() || !(0..=32).contains(&mask_bits) {
                        bad();
                    }
                    let Some(ipv) = inet_addr(ip_str) else {
                        errx(1, &format!("-T: '{s}' has invalid IP"));
                    };
                    let mask = if mask_bits == 0 {
                        0
                    } else {
                        0xFFFF_FFFF_u32 << u32::try_from(32 - mask_bits).expect("mask_bits 0..=32")
                    };
                    cfg.targets.push(crate::config::Target {
                        ip_be: ipv,
                        mask_host: mask,
                    });
                }
                'L' => cfg.learning = 1,
                'A' => cfg.adaptive = 1,
                'R' => cfg.random_client_mac = 1,
                'U' => cfg.allow_multicast = 1,
                'v' => cfg.verbose = 1,
                'l' => cfg.log_file = val.unwrap_or_default().to_string(),
                'h' => usage_and_exit(0),
                _ => unreachable!("scanner only emits known shorts or the sentinel"),
            },
        }
    }
    Ok(())
}

/// strtol base 10 (for `--duration`, which accepts no 0x prefixes).
fn strtol_base10(s: &str) -> Result<(i64, usize), ()> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let mut val: i128 = 0;
    let mut any = false;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + i128::from(i64::from(b[i] - b'0'));
        if val > i128::from(i64::MAX) + 1 {
            return Err(());
        }
        any = true;
        i += 1;
    }
    if !any {
        return Ok((0, if neg { i - 1 } else { i }));
    }
    if neg && val == i128::from(i64::MAX) + 1 {
        return Ok((i64::MIN, i));
    }
    let signed = if neg { -val } else { val };
    if !(i128::from(i64::MIN)..=i128::from(i64::MAX)).contains(&signed) {
        return Err(());
    }
    Ok((signed as i64, i))
}

/// The getopt `'?'` path: usage on stdout + the amended exit code.
/// The exact `usage()` output (version header + body), ANSI escapes
/// included — C prints them unconditionally (no `isatty/no_color` check).
fn print_usage() {
    println!(
        "\n\u{1b}[1mBasidium v{}\u{1b}[0m - \u{1b}[36mLayer-2 Hardware Stress & \
Evaluation Tool\u{1b}[0m",
        basidium::version()
    );
    print!("{USAGE}");
    let _ = std::io::stdout().flush();
}

/// The getopt `'?'` path: usage on stdout + the amended exit code.
fn usage_code() -> i32 {
    print_usage();
    1 // C usage_and_exit(2); Rust amendment H4 → 1
}

fn usage_and_exit(code: i32) -> ! {
    print_usage();
    // H4 amendment: C's usage errors exit 2; the Rust build exits 1 so
    // "exit 2" stays reserved for regression/fail-open/degradation.
    std::process::exit(if code == 2 { 1 } else { code })
}

// ---------------------------------------------------------------------------
// Engine dispatch (basidium.c:663-910)
// ---------------------------------------------------------------------------

fn run_engine(cfg: &Config) -> i32 {
    let mut cfg = cfg.clone();

    // Dry-run (basidium.c:674-682): one thread; the interface defaults to
    // the synthetic name the report pins.
    if cfg.dry_run != 0 {
        cfg.threads = 1;
        if cfg.interface.is_empty() {
            cfg.interface = "dry-run".to_string();
        }
    }

    // PCAP-out mode (basidium.c:684-696): dump to a file, single thread, the
    // interface defaults to a synthetic name.
    if !cfg.pcap_out_file.is_empty() && cfg.dry_run == 0 {
        cfg.threads = 1;
        if cfg.interface.is_empty() {
            cfg.interface = "pcap-writer".to_string();
        }
    }

    // Missing interface (basidium.c:697) — live and replay runs included.
    if cfg.interface.is_empty() && cfg.dry_run == 0 {
        return usage_code();
    }

    // Profile-supplied thread counts bypass getopt's range check
    // (basidium.c:698-700).
    if cfg.threads < 1 || cfg.threads > MAX_THREADS {
        errx(
            1,
            &format!("Thread count must be 1-{MAX_THREADS} (got {})", cfg.threads),
        );
    }

    // --scenario and --sweep are mutually exclusive (basidium.c:756-760).
    if !cfg.scenario_file.is_empty() && cfg.sweep_enabled != 0 {
        eprintln!("Error: --scenario and --sweep are mutually exclusive");
        return 1;
    }

    // C loads the scenario at engine start; failures exit 1 after the
    // loader's own diagnostics (basidium.c:761-763).  run_offline re-parses
    // via cfg; validating here keeps that path total.
    if !cfg.scenario_file.is_empty() {
        if let Err(diag) = tco::load(&cfg.scenario_file) {
            eprint!("{diag}");
            return 1;
        }
    }

    let is_replay = !cfg.pcap_replay_file.is_empty();
    let is_live = cfg.dry_run == 0 && cfg.pcap_out_file.is_empty() && !is_replay;

    // The run seed and probe (probe_signature_for(seed)) — needed before
    // the sniffer starts (the sniffer matches ip_id against the probe).
    let seed = if cfg.seed_set {
        cfg.rng_seed
    } else {
        engine::entropy_seed()
    };
    let probe = builders::probe_signature_for(seed);

    // Signals are global (basidium.c: install_signals() runs before the
    // sniffer branch, so dry-run/report-only runs still stop gracefully on
    // SIGINT/SIGTERM — the C suite's section 15 pins exit 0 for both).
    live::install_signal_handlers();

    // The sniffer (basidium.c:703-728): live and replay runs only.
    // The sniffer serves learning, the adaptive throttle, and fail-open
    // detection; C prints the one-line notice and sleeps a full second
    // before the workers start so the sniffer is listening first.
    if is_live || is_replay && (cfg.learning != 0 || cfg.adaptive != 0 || cfg.detect_failopen != 0)
    {
        let flags = live::SniffFlags {
            learning: cfg.learning != 0,
            adaptive: cfg.adaptive != 0,
            detect: cfg.detect_failopen != 0,
        };
        if let Err(e) = live::spawn_sniffer(
            cfg.interface.clone(),
            flags,
            probe,
            cfg.stop_on_failopen != 0,
        ) {
            errx(1, &format!("failed to start sniffer thread: {e}"));
        }
        if cfg.ndjson == 0 {
            println!(
                "Sniffer running (learning={} adaptive={} detect={})",
                cfg.learning, cfg.adaptive, cfg.detect_failopen
            );
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }

    // --pcap-replay (basidium.c:770-780): replay a capture onto the wire.
    // C's sweep/TCO threads would run alongside; the Rust port refuses the
    // combination instead of racing the replay's own pacing.
    if is_replay {
        if cfg.sweep_enabled != 0 || !cfg.scenario_file.is_empty() {
            eprintln!(
                "Error: --pcap-replay with --sweep/--scenario is not supported \
(sweep pacing would fight the replay)"
            );
            return 1;
        }
        return match live::run_replay(&cfg) {
            Ok(out) => finish_run(&cfg, &out, false),
            Err(e) => errx(1, &e),
        };
    }

    if cfg.tui != 0 {
        return run_tui_mode(&cfg, is_live, seed, probe);
    }

    // CLI live runs begin injecting immediately; the TUI path gates on
    // the standby latch until the user starts the session (C: the CLI
    // main loop never waits on is_started — that is TUI-only).
    if is_live {
        live::mark_started();
    }
    let mut out = run_engine_inner(&cfg, is_live, seed, probe, None);

    // Stop the sniffer and fold its events into the run's (C joins the
    // sniffer thread after the main loop, basidium.c:868-871).
    if is_live {
        live::STOP.store(true, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(150));
        engine::drain_global_events(&mut out.events);
    }

    // Exit 2 when fail-open was detected (basidium.c:898-900) — checked
    // before the degradation exit so both contract codes survive.
    let failopen_exit = is_live && cfg.detect_failopen != 0 && live::fail_open_detected();
    finish_run(&cfg, &out, failopen_exit)
}

/// `--tui` (basidium.c:793-820): the interactive dashboard.  The engine
/// runs on a worker thread; the TUI owns the shared `TuiLive` cell and
/// holds the standby gate until the user starts the session, then folds
/// the engine result through the normal tail.
fn run_tui_mode(cfg: &Config, is_live: bool, seed: u64, probe: u16) -> i32 {
    // Documented divergence: --pcap-replay under the TUI is refused —
    // replay pacing would fight the dashboard's status loop (C's replay
    // thread ignores the TUI's pause/standby gates).
    if !cfg.pcap_replay_file.is_empty() {
        eprintln!("Error: --pcap-replay with --tui is not supported");
        return 1;
    }

    let cell = std::sync::Arc::new(std::sync::Mutex::new(engine::TuiLive {
        pps: cfg.pps,
        stealth: cfg.stealth,
        stealth_oui: cfg.stealth_oui,
        vlan_id: cfg.vlan_id,
        mode: u8::try_from(
            crate::modes::MODES
                .iter()
                .position(|m| *m == cfg.mode)
                .unwrap_or(0),
        )
        .unwrap_or(0),
        ..engine::TuiLive::default()
    }));
    let eng_cell = std::sync::Arc::clone(&cell);
    let eng_cfg = cfg.clone();
    let handle = std::thread::spawn(move || {
        run_engine_inner(&eng_cfg, is_live, seed, probe, Some(&eng_cell))
    });

    let mut out = tui::run(cfg, cell, handle);

    // C's tail after the TUI loop: stop the sniffer, fold its events in.
    live::STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_millis(150));
    engine::drain_global_events(&mut out.events);

    let failopen_exit = is_live && cfg.detect_failopen != 0 && live::fail_open_detected();
    finish_run(cfg, &out, failopen_exit)
}

/// (sink, successful-send counter, shared rate cell) — what the live sink
/// publishes for the engine; all None where offline.
type SinkParts = (
    Option<Box<dyn engine::FrameSink>>,
    Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    Option<std::sync::Arc<std::sync::atomic::AtomicI32>>,
);

/// The engine run body shared by the CLI and TUI paths: clock, sink,
/// counter, deps, `run_offline`.
fn run_engine_inner(
    cfg: &Config,
    is_live: bool,
    seed: u64,
    probe: u16,
    tui_cell: Option<&std::sync::Mutex<engine::TuiLive>>,
) -> engine::EngineOutput {
    let mut clock: Box<dyn engine::Clock> = if is_live {
        Box::new(engine::WallClock::new())
    } else {
        Box::new(engine::RealClock)
    };
    let mut nccl_runner = if cfg.nccl != 0 {
        Some(engine::SubprocessNccl::new(
            &cfg.nccl_binary,
            &cfg.nccl_args,
        ))
    } else {
        None
    };
    let mut nic = engine::SysfsNic;

    // Sink selection (flood.c:735-742 + basidium.c:684-696): live runs
    // transmit through libpcap; --pcap-out dumps to a file INSTEAD of
    // injecting (C's `if (global_pd) ... else if (pcap_inject...)`); every
    // other offline mode just counts frames.
    let (sink_box, counter_arc, rate_arc): SinkParts = if is_live {
        match live::LiveSink::open(cfg) {
            Ok(ls) => {
                let c = ls.counter();
                let r = ls.rate_cell();
                (Some(Box::new(ls)), Some(c), Some(r))
            }
            // C's worker warns and returns — the run continues, total stays
            // 0 (flood.c:737-742).
            Err(msg) => {
                eprintln!("Worker 0 open failed: {msg}");
                (None, None, None)
            }
        }
    } else if cfg.dry_run == 0 && !cfg.pcap_out_file.is_empty() {
        match std::fs::File::create(&cfg.pcap_out_file) {
            Ok(f) => (Some(Box::new(engine::PcapSink::new(f))), None, None),
            Err(e) => {
                eprintln!("Cannot open pcap output: {}", cfg.pcap_out_file);
                eprintln!("basidium: {e}");
                errx(1, "pcap output open failed");
            }
        }
    } else {
        (None, None, None)
    };

    // The successful-send counter: the sink's own when it opened, a pinned
    // zero when the interface open failed (C's dead worker never counts).
    let counter = counter_arc.or_else(|| {
        if is_live {
            Some(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)))
        } else {
            None
        }
    });

    let mut deps = engine::EngineDeps {
        clock: clock.as_mut(),
        nccl: nccl_runner
            .as_mut()
            .map(|n| n as &mut dyn engine::NcclRunner),
        nic: Some(&mut nic as &mut dyn engine::NicSampler),
        start_time: engine::unix_now(),
        sink: sink_box,
        rng: None,
        seed,
        probe,
        live_stop: is_live,
        sent_counter: counter,
        rate_cell: rate_arc,
        live: is_live,
        tui_cell,
    };

    engine::run_offline(cfg, &mut deps)
}

/// The shared run tail (basidium.c:858-894): stdout, `-l` events, session
/// report (with auto-name), CSV — then the fail-open-aware exit code.
fn finish_run(cfg: &Config, out: &engine::EngineOutput, failopen_exit: bool) -> i32 {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(&out.stdout);
    let _ = lock.flush();

    // Event log (`-l`): C appends each event as it fires; writing them in
    // order at exit yields the identical file content.
    if !cfg.log_file.is_empty() {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.log_file)
        {
            for ev in &out.events {
                let _ = writeln!(f, "{}", ev.to_line());
            }
        }
    }

    // Session report (basidium.c:887-892): --report (even bare), --sweep,
    // --nccl, or --scenario produces one.  `--report` with no value
    // auto-names the file (report.c:38-49).
    if let Some(data) = &out.report {
        let path = if !cfg.report_path_set || cfg.report_path.is_empty() {
            auto_report_name()
        } else {
            cfg.report_path.clone()
        };
        let body = report::render_report(data, cfg.report_compact != 0);
        match std::fs::write(&path, body) {
            Ok(()) => {
                if cfg.ndjson == 0 {
                    println!("Report written to: {path}");
                }
            }
            Err(e) => {
                eprintln!("report: cannot open {path} for writing: {e}");
            }
        }
    }

    // CSV (basidium.c:893-894): best-effort; failures unlink the file.
    if !cfg.csv_path.is_empty() {
        if let Some(data) = &out.report {
            let (body, _) = report::render_csv(data);
            if std::fs::write(&cfg.csv_path, body).is_err() {
                eprintln!("csv: write to {} failed — file removed", cfg.csv_path);
                let _ = std::fs::remove_file(&cfg.csv_path);
            }
        }
    }

    if failopen_exit {
        return 2;
    }
    out.exit_code
}

/// C `write_report`'s auto-name (report.c:38-49), UTC instead of localtime
/// (the filename is not contract-pinned; documented divergence).
fn auto_report_name() -> String {
    let (y, mo, d, h, mi, sec) = engine::utc_parts(engine::unix_now());
    format!("basidium-{y:04}{mo:02}{d:02}-{h:02}{mi:02}{sec:02}.json")
}

/// `--profile NAME`: resolve the directory, read + apply the file.
fn load_profile(cfg: &mut Config, name: &str) -> Result<(), Vec<String>> {
    let Some(dir) = profiles::profiles_dir() else {
        return Err(vec![
            "profiles: HOME unset and getpwuid() failed — refusing /tmp fallback\n".to_string(),
        ]);
    };
    profiles::load(cfg, name, &dir)
}

fn run_diff_subcommand(args: &[&str]) -> i32 {
    let mut pps_thr = -10.0_f64;
    let mut bw_thr = -10.0_f64;
    let mut i = 3;
    while i < args.len() {
        match args[i] {
            "--diff-threshold-pps" if i + 1 < args.len() => {
                match diff::parse_threshold(args[i + 1]) {
                    Ok(t) => {
                        pps_thr = t;
                        i += 2;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                }
            }
            "--diff-threshold-busbw" if i + 1 < args.len() => {
                match diff::parse_threshold(args[i + 1]) {
                    Ok(t) => {
                        bw_thr = t;
                        i += 2;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                }
            }
            other => errx(1, &format!("--diff: unknown option '{other}'")),
        }
    }
    run_diff(args[1], args[2], pps_thr, bw_thr)
}

fn run_diff(old_path: &str, new_path: &str, pps_thr: f64, bw_thr: f64) -> i32 {
    let outcome = (|| -> Result<i32, String> {
        let a = load_report(old_path)?;
        let b = load_report(new_path)?;
        let pa = diff::parse_report(&a)?;
        let pb = diff::parse_report(&b)?;
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        diff::diff_reports(&pa, &pb, pps_thr, bw_thr, &mut lock)
    })();
    match outcome {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn load_report(path: &str) -> Result<json::Value, String> {
    let md = std::fs::metadata(path).map_err(|e| format!("diff: cannot open {path}: {e}"))?;
    if md.len() > diff::MAX_REPORT_BYTES {
        return Err(format!(
            "diff: {path}: implausible size {} (cap {})",
            md.len(),
            diff::MAX_REPORT_BYTES
        ));
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("diff: cannot read {path}: {e}"))?;
    json::parse(&text)
}

/// The exact `usage()` text (basidium.c:212-332), ANSI coloring included —
/// C prints the escapes unconditionally (no `isatty/no_color` check).
const USAGE: &str = concat!(
    "================================================================\n\n",
    "\x1b[1mUSAGE:\x1b[0m\n",
    "  sudo ./basidium -i <interface> [options]\n\n",
    "\x1b[1mFLOOD MODES (-M):\x1b[0m\n",
    "  \x1b[32mmac\x1b[0m    Standard MAC flood — fills CAM tables (default)\n",
    "  \x1b[32marp\x1b[0m    Gratuitous ARP broadcast flood\n",
    "  \x1b[32mdhcp\x1b[0m   DHCP Discover starvation flood\n",
    "  \x1b[32mpfc\x1b[0m    802.1Qbb PFC PAUSE flood (RoCE/RDMA fabric testing)\n",
    "  \x1b[32mnd\x1b[0m     IPv6 Neighbor Discovery flood (ICMPv6 NS)\n",
    "  \x1b[32mlldp\x1b[0m   LLDP frame flood (stresses switch CPU / LLDP table)\n",
    "  \x1b[32mstp\x1b[0m    STP TCN BPDU flood (forces periodic MAC table flush)\n",
    "  \x1b[32migmp\x1b[0m   IGMPv2 Membership Report flood (exhausts IGMP snooping table)\n\n",
    "\x1b[1mVLAN & PFC OPTIONS:\x1b[0m\n",
    "  -V <id>              802.1Q VLAN tag (1-4094); applies to mac/arp/dhcp/igmp modes\n",
    "  --vlan-pcp <0-7>     802.1p priority bits in VLAN tag (default: 0)\n",
    "  --vlan-range <end>   Cycle VLAN IDs from -V <start> to <end> (random per frame)\n",
    "  --qinq <outer-vid>   802.1ad QinQ outer tag (combined with -V for true double-tag)\n",
    "  --pfc-priority <0-7> Priority class to pause in PFC mode (default: 3 = RDMA)\n",
    "  --pfc-quanta <val>   PFC pause quanta 0-65535 (default: 65535 = max)\n\n",
    "\x1b[1mINTERFACE & PERFORMANCE:\x1b[0m\n",
    "  -i <iface>   Network interface (required)\n",
    "  -t <num>     Worker threads (default: 1, max: 16)\n",
    "  -r <pps>     Rate limit in packets/sec (0 = unlimited)\n",
    "  -J <bytes>   Frame size 60-9216 bytes (jumbo frame support)\n",
    "  -n <count>   Stop after N packets\n\n",
    "\x1b[1mSTEALTH & TARGETING:\x1b[0m\n",
    "  -S <oui>     Stealth OUI prefix (e.g. 00:11:22)\n",
    "  -T <cidr>    Target IP subnet (e.g. 10.0.0.0/24)\n",
    "  -L           Learning mode — sniff real MACs, skip them\n",
    "  -A           Adaptive mode — throttle when broadcast RX rate spikes\n",
    "  -U           Allow multicast source MACs\n",
    "  -R           Randomize DHCP client MAC independently\n\n",
    "\x1b[1mOUTPUT & LOGGING:\x1b[0m\n",
    "  -v              Verbose: per-thread startup and live PPS\n",
    "  -l <file>       JSON event log file\n",
    "  --tui           Interactive ncurses TUI (iptraf-ng style)\n",
    "  --report [file] Write JSON session report on exit\n",
    "                  Default filename: basidium-<timestamp>.json\n\n",
    "\x1b[1mRATE SWEEP:\x1b[0m\n",
    "  --sweep <start:end:step[:hold_s]>  Ramp rate from start to end pps\n",
    "                                     step    increment per stage (pps)\n",
    "                                     hold_s  seconds per stage (default: 10)\n",
    "  With --nccl: auto-measures NCCL busbw at each step for correlation.\n",
    "  Tip: pair --sweep with --report to produce a full benchmark JSON report.\n\n",
    "\x1b[1mTCO (TARGETED CONGESTION ORCHESTRATION):\x1b[0m\n",
    "  --scenario <file.tco>  Run a multi-step congestion scenario\n",
    "                         Each line: mode  pps  duration_s  [nccl]\n",
    "                         Switches modes at runtime across workers.\n",
    "                         Mutually exclusive with --sweep.\n\n",
    "\x1b[1mNETWORK I/O:\x1b[0m\n",
    "  --pcap-out <file>     Write packets to .pcap instead of live inject\n",
    "  --pcap-replay <file>  Replay .pcap frames onto the interface\n\n",
    "\x1b[1mNCCL CORRELATION:\x1b[0m\n",
    "  --nccl                Enable NCCL busbw correlation (TUI + sweep + scenario)\n",
    "  --nccl-binary <path>  Path to nccl-tests binary (implies --nccl)\n\n",
    "\x1b[1mPROFILES & SESSIONS:\x1b[0m\n",
    "  --profile <name>      Load named profile from ~/.basidium/<name>.conf\n",
    "  --duration <time>     Auto-stop after duration (e.g. 30, 5m, 2h, 1d)\n\n",
    "\x1b[1mBURST & ADVANCED:\x1b[0m\n",
    "  --burst <count:gap_ms>  Send <count> frames back-to-back then pause <gap_ms> ms\n",
    "  --detect                Fail-open detection: alert when switch echoes injected frames\n",
    "  --payload <pattern>     MAC flood payload fill: zeros ff dead incr (default: zeros)\n\n",
    "\x1b[1mSTOP CONDITIONS:\x1b[0m\n",
    "  --stop-on-failopen        Halt run on first fail-open detection (exit 2)\n",
    "  --stop-on-degradation N   Halt sweep/scenario when NCCL drops past -N% (exit 2)\n\n",
    "\x1b[1mOUTPUT:\x1b[0m\n",
    "  --ndjson           One status object per line on stdout (machine-readable)\n",
    "  --csv <file>       Emit sweep/scenario steps as CSV in addition to --report\n",
    "  --report-compact   Single-line JSON report instead of pretty-printed\n\n",
    "\x1b[1mDIAGNOSTICS:\x1b[0m\n",
    "  --selftest        Run built-in validation suite (builders + parsers)\n",
    "  --validate <file> Validate a .tco scenario file and exit\n",
    "  --print-config    Print effective merged config as KV and exit\n",
    "  --list-modes      Print supported flood modes and exit\n",
    "  --list-profiles   Print saved profile names and exit\n",
    "  --diff a.json b.json   Compare two reports for regression and exit\n",
    "  --diff-threshold-pps N      pps regression threshold (default -10)\n",
    "  --diff-threshold-busbw N    NCCL busbw regression threshold (default -10)\n",
    "  --seed N          Seed RNG deterministically (default: OS entropy)\n",
    "  --version         Print version and exit (--version --json for JSON)\n",
    "  --dry-run         Build & count packets without injecting (no sudo needed)\n\n",
    "\x1b[1mEXAMPLES:\x1b[0m\n",
    "  sudo ./basidium -i eth0 -t 4\n",
    "  sudo ./basidium -i eth0 -M arp -r 5000 --tui\n",
    "  sudo ./basidium -i eth0 -S 00:03:93 -A -L\n",
    "  sudo ./basidium -i eth0 --pcap-replay capture.pcap\n",
    "  sudo ./basidium -i eth0 -V 10 --vlan-range 20 -t 4\n",
    "  sudo ./basidium -i eth0 --sweep 1000:50000:5000:10 --report\n",
    "  sudo ./basidium -i eth0 --sweep 1000:50000:5000:30 --nccl --report\n",
    "  sudo ./basidium -i eth0 --scenario scenario.tco --nccl --report\n",
    "  sudo ./basidium -i eth0 --detect -A\n",
    "  sudo ./basidium -i eth0 --burst 64:100\n",
    "  basidium --diff baseline.json today.json\n\n"
);

//! Port of tco.c's scenario parser (`tco_load`); the orchestrator thread is
//! Phase 3 engine material and lives out of scope here.
//!
//! Format (tco.h): `# comment`, blank lines, then `mode pps duration_s [nccl]`.
//! Diagnostics are byte-identical to C's, keyed by path-as-given and 1-based
//! line number; `tests/golden/tco-c/` pins them.
//!
//! Documented divergences from C (amendments, not drift):
//! - **No `%15s` token truncation**: C caps each scanf token at 15 bytes, so
//!   an over-long mode token leaves its tail glued to the numeric field and
//!   fails with the misleading "expected: mode pps duration [nccl]" message.
//!   Rust tokenizes whole words and reports `unknown mode '<full token>'`.
//! - **Clean integer tokens required**: C's scanf accepts `mac 1000 5x`
//!   because the leftover `x` is silently absorbed by the optional `%15s`
//!   slot.  Rust rejects it (same generic diagnostic as any malformed line).
//! - **No 512-byte line cap**: lines are read whole (C would split long
//!   lines into bogus chunks).
//! - **Input must be valid UTF-8 after lossy conversion**: invalid bytes
//!   become U+FFFD and fail mode matching instead of byte-comparing.

use crate::modes;

/// C `TCO_MAX_STEPS` (tco.h:28).
pub const TCO_MAX_STEPS: usize = 64;
/// C `name[64]` — includes the NUL, so names hold at most 63 bytes.
pub const TCO_NAME_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub struct TcoStep {
    pub mode: &'static str,
    pub pps: i32,
    pub duration_s: i32,
    /// 1 = launch an NCCL measurement during this step (C `run_nccl`).
    pub run_nccl: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scenario {
    /// Basename with the extension stripped, capped at 63 bytes
    /// (C `strncpy(tco_scenario.name, base, 63)`).
    pub name: String,
    pub steps: Vec<TcoStep>,
}

/// C's name derivation (tco.c:42-47): basename, strip from the LAST '.',
/// truncate to 63 bytes.  A leading dot therefore yields an empty name,
/// exactly like C.
#[must_use]
pub fn scenario_name(path: &str) -> String {
    let base = match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    };
    // Byte-truncate to 63, staying on a char boundary (C would cut
    // mid-byte and print raw bytes; lossy conversion inserts U+FFFD).
    let bytes = base.as_bytes();
    let cut = bytes.len().min(TCO_NAME_MAX - 1);
    let truncated = String::from_utf8_lossy(&bytes[..cut]);
    let mut name = truncated.into_owned();
    if let Some(dot) = name.rfind('.') {
        name.truncate(dot);
    }
    name
}

/// Port of `tco_load` (tco.c:32-118).  Fails fast on the first error, like
/// C: one diagnostic, `Err`.
///
/// # Errors
/// The exact stderr line C would print (with trailing newline) for: file
/// open failure, too many steps, malformed line, unknown mode, negative
/// pps, non-positive duration, or zero steps.
pub fn load(path: &str) -> Result<Scenario, String> {
    let bytes = std::fs::read(path).map_err(|_| format!("tco: cannot open scenario: {path}\n"))?;
    let text = String::from_utf8_lossy(&bytes);

    let mut steps: Vec<TcoStep> = Vec::new();
    for (idx, raw_line) in text.split('\n').enumerate() {
        let lineno = idx + 1;
        // C skips leading isspace() (which includes \v); unlike profiles,
        // indented step lines are legitimate here.
        let line = raw_line.trim_start_matches([' ', '\t', '\n', '\r', '\u{b}', '\u{c}']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if steps.len() >= TCO_MAX_STEPS {
            return Err(format!(
                "tco: {path}:{lineno}: too many steps (max {TCO_MAX_STEPS})\n"
            ));
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err(format!(
                "tco: {path}:{lineno}: expected: mode pps duration [nccl]\n"
            ));
        }
        let Some(mode) = modes::parse(tokens[0]) else {
            return Err(format!(
                "tco: {path}:{lineno}: unknown mode '{}'\n",
                tokens[0]
            ));
        };
        let Ok(pps) = tokens[1].parse::<i32>() else {
            return Err(format!(
                "tco: {path}:{lineno}: expected: mode pps duration [nccl]\n"
            ));
        };
        let Ok(duration_s) = tokens[2].parse::<i32>() else {
            return Err(format!(
                "tco: {path}:{lineno}: expected: mode pps duration [nccl]\n"
            ));
        };
        if pps < 0 {
            return Err(format!("tco: {path}:{lineno}: pps must be >= 0\n"));
        }
        if duration_s <= 0 {
            return Err(format!("tco: {path}:{lineno}: duration must be > 0\n"));
        }
        steps.push(TcoStep {
            mode,
            pps,
            duration_s,
            run_nccl: tokens.get(3) == Some(&"nccl"),
        });
    }

    if steps.is_empty() {
        return Err(format!("tco: {path}: no steps found\n"));
    }
    Ok(Scenario {
        name: scenario_name(path),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            (
                include_str!(concat!("../tests/golden/tco-c/", $name, ".stdout")),
                include_str!(concat!("../tests/golden/tco-c/", $name, ".stderr")),
                include_str!(concat!("../tests/golden/tco-c/", $name, ".exit")),
            )
        };
    }

    fn check(name: &str, path: &str) {
        let (stdout, stderr, exit) = match name {
            "good" => fixture!("good"),
            "nccl" => fixture!("nccl"),
            "extra-token" => fixture!("extra-token"),
            "bad-mode" => fixture!("bad-mode"),
            "neg-pps" => fixture!("neg-pps"),
            "zero-dur" => fixture!("zero-dur"),
            "malformed" => fixture!("malformed"),
            "empty" => fixture!("empty"),
            "overflow" => fixture!("overflow"),
            "missing" => fixture!("missing"),
            _ => panic!("unknown fixture {name}"),
        };
        match load(path) {
            Ok(sc) => {
                assert_eq!(exit.trim(), "0", "{name}: expected load failure");
                assert_eq!(
                    format!(
                        "OK: {path} — {} step{}\n",
                        sc.steps.len(),
                        if sc.steps.len() == 1 { "" } else { "s" }
                    ),
                    stdout
                );
            }
            Err(diag) => {
                assert_eq!(exit.trim(), "1", "{name}: expected load success");
                assert_eq!(diag, stderr, "{name}: diagnostic differs");
            }
        }
    }

    #[test]
    fn good_scenario_matches_c() {
        check("good", "tests/golden/tco-c/good.tco");
    }

    #[test]
    fn nccl_scenario_matches_c() {
        check("nccl", "tests/golden/tco-c/nccl.tco");
    }

    #[test]
    fn extra_tokens_ignored_like_c() {
        check("extra-token", "tests/golden/tco-c/extra-token.tco");
    }

    #[test]
    fn error_diagnostics_match_c() {
        check("bad-mode", "tests/golden/tco-c/bad-mode.tco");
        check("neg-pps", "tests/golden/tco-c/neg-pps.tco");
        check("zero-dur", "tests/golden/tco-c/zero-dur.tco");
        check("malformed", "tests/golden/tco-c/malformed.tco");
        check("empty", "tests/golden/tco-c/empty.tco");
        check("overflow", "tests/golden/tco-c/overflow.tco");
        check("missing", "tests/golden/tco-c/missing.tco");
    }

    /// C exit 0 (`x` swallowed by the optional %15s slot); Rust refuses.
    #[test]
    fn junk_duration_is_refused_not_absorbed() {
        let err = load("tests/golden/tco-c/junk-dur.tco").expect_err("must refuse");
        assert!(err.contains("expected: mode pps duration [nccl]"));
    }

    /// C fails with the misleading "expected:" message (%15s glue); Rust
    /// reports the unknown mode with the full token.
    #[test]
    fn long_mode_token_reports_full_token() {
        let err = load("tests/golden/tco-c/longmode.tco").expect_err("must refuse");
        assert!(err.contains("unknown mode 'macXXXXXXXXXXXXXxxxx'"), "{err}");
    }

    #[test]
    fn nccl_token_is_case_sensitive_and_exact() {
        let dir = std::env::temp_dir().join(format!("basidium-tco-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.tco"),
            "mac 1000 1 nccl\npfc 1000 1 NCCL\npfc 1000 1 ncclx\n",
        )
        .unwrap();
        let sc = load(dir.join("a.tco").to_str().unwrap()).unwrap();
        assert!(sc.steps[0].run_nccl);
        assert!(!sc.steps[1].run_nccl);
        assert!(!sc.steps[2].run_nccl);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn max_steps_boundary() {
        let dir = std::env::temp_dir().join(format!("basidium-tco2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.tco");
        std::fs::write(&path, "mac 1000 1\n".repeat(64)).unwrap();
        assert!(load(path.to_str().unwrap()).is_ok());
        std::fs::write(&path, "mac 1000 1\n".repeat(65)).unwrap();
        let err = load(path.to_str().unwrap()).expect_err("65 steps must fail");
        assert!(err.contains(":65: too many steps (max 64)"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn name_derivation() {
        assert_eq!(scenario_name("examples/ci-smoke.tco"), "ci-smoke");
        assert_eq!(scenario_name("ci-smoke.tco"), "ci-smoke");
        assert_eq!(scenario_name("/abs/path/a.b.tco"), "a.b");
        assert_eq!(scenario_name("no-ext"), "no-ext");
        assert_eq!(scenario_name("trailing."), "trailing");
        assert_eq!(scenario_name("dir/.hidden.tco"), ".hidden");
        // 63-byte cap.
        assert_eq!(
            scenario_name(&format!("{}.tco", "n".repeat(70))),
            "n".repeat(63)
        );
        // Leading dot (no stem) — empty, like C.
        assert_eq!(scenario_name(".tco"), "");
    }
}

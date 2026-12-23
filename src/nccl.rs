//! Port of nccl.c's pure surface: the `nccl-tests` output-line parser
//! ([`parse_line`]) and the baseline helper ([`best_bus_bw`]).
//!
//! The subprocess orchestration (fork/execvp/read loop) and the shared
//! `nccl_state` are Phase 3 engine material — and Rust ownership makes the
//! audited H1 race (`results[-1]` via an unmutexed re-read plus a TUI
//! zeroing path) structurally impossible: results will be an owned `Vec`
//! handed to the reporter, never a shared array indexed behind a half-held
//! mutex.
//!
//! Documented divergences from C (amendments, not drift):
//! - **Clean numeric tokens required**: C's scanf prefix-parses and wraps —
//!   `-5` becomes `u64::MAX-4` and a 23-digit size becomes `u64::MAX`, both
//!   accepted.  Rust refuses such rows (nonsense sizes from a degenerate
//!   tool should not enter the report).  Real nccl-tests never emits them.
//! - **No `%15s` cap**: a >15-char type/redop token glues its tail onto the
//!   next field in C, which then fails and the row is dropped; Rust accepts
//!   the row (type/redop are parsed but discarded).
//! - **No 512-byte line cap**: lines are read whole.

/// C `NCCL_MAX_RESULTS` (nccl.h:22) — the collection cap the engine keeps.
pub const NCCL_MAX_RESULTS: usize = 16;
pub const NCCL_BINARY_MAX: usize = 256;
pub const NCCL_ARGS_MAX: usize = 512;

/// One parsed nccl-tests data row (C `struct nccl_result`).
#[derive(Debug, Clone, PartialEq)]
pub struct NcclResult {
    /// Message size in bytes (C `size_t`).
    pub msg_size: u64,
    /// Average time in microseconds.
    pub time_us: f64,
    /// Algorithm bandwidth GB/s.
    pub alg_bw: f64,
    /// Bus bandwidth GB/s — the degradation-threshold input.
    pub bus_bw: f64,
}

/// C `nccl_status_t` for the Phase 3 engine state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NcclStatus {
    Idle,
    Running,
    Done,
    Error,
}

/// Port of `nccl_parse_line` (nccl.c:46-76): `None` for anything that is
/// not a finite data row.
///
/// Line shape: `size count type redop time algbw busbw [#wrong …]`, where
/// size/count are integers and the three bandwidths are finite decimals
/// (nccl-tests prints `inf`/`nan` on degenerate runs; those rows are
/// dropped at the source — the v2.6.1 fix — so no bare `inf`/`nan` token
/// can reach the JSON/CSV report).
#[must_use]
pub fn parse_line(line: &str) -> Option<NcclResult> {
    // C checks the raw first byte for '#' / '\n' / '\0'; Rust callers pass
    // single lines, so the equivalent skips are '#' or nothing at all.
    // A line starting with whitespace proceeds to tokenization, same as C.
    if line.starts_with('#') {
        return None;
    }
    let mut tokens = line.split_whitespace();
    let size_tok = tokens.next()?;
    let count_tok = tokens.next()?;
    let type_tok = tokens.next()?;
    let redop_tok = tokens.next()?;
    let time_tok = tokens.next()?;
    let alg_tok = tokens.next()?;
    let bus_tok = tokens.next()?;

    // C parses %zu/%llu but discards count; Rust enforces integer-ness on
    // both (see module docs for the wraparound amendment).
    let msg_size = size_tok.parse::<u64>().ok()?;
    let count = count_tok.parse::<u64>().ok()?;
    let _ = (count, type_tok, redop_tok);

    let time_us: f64 = time_tok.parse().ok()?;
    let alg_bw: f64 = alg_tok.parse().ok()?;
    let bus_bw: f64 = bus_tok.parse().ok()?;
    if !time_us.is_finite() || !alg_bw.is_finite() || !bus_bw.is_finite() {
        return None;
    }
    Some(NcclResult {
        msg_size,
        time_us,
        alg_bw,
        bus_bw,
    })
}

/// Port of `nccl_set_baseline`'s selection rule (nccl.c:216-227): the
/// largest busbw among parsed results, 0.0 when there are none — the
/// caller only publishes a baseline when this is > 0.
#[must_use]
pub fn best_bus_bw(results: &[NcclResult]) -> f64 {
    results.iter().map(|r| r.bus_bw).fold(0.0_f64, f64::max)
}

/// Outcome of one launcher invocation — the Rust equivalent of the
/// `nccl_*` global state after a completed `nccl_run_thread`.
#[derive(Debug, Clone, PartialEq)]
pub struct NcclRun {
    /// Parsed rows (≤ [`NCCL_MAX_RESULTS`]; C drops the rest mid-line).
    pub results: Vec<NcclResult>,
    /// Process exit code, `128 + signal` on termination by signal (C's
    /// waitpid mapping), `-1` for unfathomable wait states, `127` when the
    /// binary could not be spawned (C: execvp failure → `_exit(127)`).
    pub exit_code: i32,
    /// C `last_error`: set iff `exit_code != 0 && results.is_empty()`
    /// (nccl.c:171-174).
    pub error: Option<String>,
}

impl NcclRun {
    /// C post-run state: `DONE` with results unless the run failed with
    /// nothing parsed.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        !self.results.is_empty()
    }

    /// The representative result — C uses the LAST (largest message) row
    /// for sweep/TCO busbw and the report summary (flood.c:1106,
    /// report.c:200).
    #[must_use]
    pub fn last(&self) -> Option<&NcclResult> {
        self.results.last()
    }
}

/// Port of `nccl_run_thread`'s spawn+collect (nccl.c:90-183), synchronous:
/// the Phase 3 engine starts a run and joins it around the measurement
/// window; the detached TUI thread is Phase 4.
///
/// Divergences from C (documented amendments):
/// - C merges child stdout+stderr into one pipe and parses the merge; this
///   port parses stdout only (`stderr` is drained into a scratch buffer so
///   it can never deadlock the pipe).  nccl-tests prints its data rows to
///   stdout, and a merged pipe can no longer reorder them usefully.
/// - C silently truncates the argument vector at 64 entries; this port
///   passes every token through (silently changing test parameters is the
///   kind of quiet misbehavior AUDIT.md flags).
/// - C's `fgets` 512-byte line cap does not apply (see [`parse_line`]).
///
/// No shell: `Command::new` + argument list, preserving nccl.c:93-99's
/// `execvp` fix (profile-controlled strings never reach `/bin/sh`).
#[must_use]
pub fn run_nccl(binary: &str, args: &str) -> NcclRun {
    // strtok_r on " \t": split on space/tab runs, skip empties.
    let tokens: Vec<&str> = args.split([' ', '\t']).filter(|t| !t.is_empty()).collect();
    let child = std::process::Command::new(binary)
        .args(&tokens)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn();

    // execvp failure in C lands here as exit 127 with no results.
    let Ok(mut child) = child else {
        return NcclRun {
            results: Vec::new(),
            exit_code: 127,
            error: Some("nccl-tests exited with code 127".to_string()),
        };
    };

    // Drain stderr concurrently: a child that fills the stderr pipe while
    // we read stdout would otherwise deadlock both sides.
    let mut stderr_drain = child.stderr.take().map(|mut s| {
        std::thread::spawn(move || {
            use std::io::Read as _;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
    });

    let mut results = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::BufRead as _;
        let reader = std::io::BufReader::new(&mut out);
        for line in reader.lines() {
            // C stops consuming at the cap (child may then get EPIPE).
            if results.len() >= NCCL_MAX_RESULTS {
                break;
            }
            let Ok(line) = line else { break };
            if let Some(r) = parse_line(&line) {
                results.push(r);
            }
        }
    }
    if let Some(h) = stderr_drain.take() {
        let _ = h.join();
    }

    let exit_code = child.wait().map_or(-1, exit_code_of);

    if exit_code != 0 && results.is_empty() {
        NcclRun {
            results,
            exit_code,
            error: Some(format!("nccl-tests exited with code {exit_code}")),
        }
    } else {
        NcclRun {
            results,
            exit_code,
            error: None,
        }
    }
}

/// C's waitpid → rc mapping (nccl.c:163-168).
fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return 128 + sig;
    }
    -1
}

#[cfg(test)]
#[allow(clippy::float_cmp)] // every literal is exactly representable
mod tests {
    use super::*;

    /// Verdicts transcribed from the C probe (scratch `nccl_probe.c` run
    /// against the real `nccl_parse_line`).  Rows 8/10 show C's
    /// strtoull wraparound — the documented Rust amendment refuses them.
    #[test]
    fn probe_vector_parity() {
        /// (line, expected `msg_size`/`time_us`/`alg_bw`/`bus_bw` when Some)
        type Case = (&'static str, Option<(u64, f64, f64, f64)>);
        let cases: &[Case] = &[
            (
                "#   size  count  type  redop  time  algbw  busbw  #wrong",
                None,
            ),
            (
                "  33554432  8388608  float  sum  820.5  40.89  100.0  0",
                Some((33_554_432, 820.5, 40.89, 100.0)),
            ),
            (
                "33554432 8388608 float sum 820.5 40.89 100.0 0",
                Some((33_554_432, 820.5, 40.89, 100.0)),
            ),
            (
                "  33554432  8388608  float  sum  820.5  40.89  inf  0",
                None,
            ),
            (
                "  16777216  4194304  float  sum  410.2  20.10  nan  0",
                None,
            ),
            (
                "  33554432  8388608  float  sum  inf  40.89  100.0  0",
                None,
            ),
            ("  33554432  8388608  float  sum", None),
            ("junk  33554432  float  sum  820.5  40.89  100.0  0", None),
            // C ACCEPTS with msg_size = u64::MAX-4 (strtoull wraparound);
            // the amendment refuses negative sizes.
            ("  -5  8388608  float  sum  820.5  40.89  100.0  0", None),
            ("  1.5  8388608  float  sum  820.5  40.89  100.0  0", None),
            // C ACCEPTS with msg_size = u64::MAX (overflow clamp); refused.
            ("  99999999999999999999999  1  float  sum  1  1  1  0", None),
            // %zu is base 10: hex-float sizes never parse in C either.
            ("  0x1p4  1  float  sum  1  1  1  0", None),
            // Six numeric fields (no trailing #wrong column) is a full row.
            (
                "  33554432  8388608  float  sum  820.5  40.89  100.0",
                Some((33_554_432, 820.5, 40.89, 100.0)),
            ),
            ("", None),
            ("   ", None),
            ("\n", None),
            (
                "  1024  1  f  s  1.5e3  2.5  3.5  0",
                Some((1024, 1500.0, 2.5, 3.5)),
            ),
            // C drops this row (%15s glue breaks the next field); the
            // amendment accepts it — type/redop are discarded anyway.
            (
                "  2048  1  long-type-name-exceeding-15-chars  s  1  2  3  0",
                Some((2048, 1.0, 2.0, 3.0)),
            ),
        ];
        for (line, want) in cases {
            let got = parse_line(line);
            match (*want, &got) {
                (None, None) => {}
                (Some((msg, time, alg, bus)), Some(g)) => {
                    assert_eq!(g.msg_size, msg, "{line:?} size");
                    assert_eq!(g.time_us.to_bits(), time.to_bits(), "{line:?} time");
                    assert_eq!(g.alg_bw.to_bits(), alg.to_bits(), "{line:?} alg");
                    assert_eq!(g.bus_bw.to_bits(), bus.to_bits(), "{line:?} bus");
                }
                _ => panic!("verdict mismatch for {line:?}: got {got:?}"),
            }
        }
    }

    #[test]
    fn trailing_columns_and_extra_rows_are_ignored() {
        let r = parse_line("8 4 f s 1 2 3 99 -1 #wrong 0 extra").unwrap();
        assert_eq!(r.msg_size, 8);
        assert_eq!(r.bus_bw.to_bits(), 3.0f64.to_bits());
    }

    // --- launcher (run_nccl) -------------------------------------------------

    /// Deterministic stub binaries written to a temp dir; each prints a
    /// canned nccl-tests stream.  The C suite exercises the same paths with
    /// shell stubs (tests/run-all.sh sections 23-25).
    fn stub(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("basidium-nccl-stub-{name}"));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    #[test]
    fn launcher_collects_rows_and_exits_zero() {
        let p = stub(
            "rows.sh",
            "#!/bin/sh\necho \"# header\"\necho \"1048576 262144 float sum 820.5 40.89 100.0 0\"\necho \"33554432 8388608 float sum 820.5 40.89 90.5 0\"\n",
        );
        let run = run_nccl(p.to_str().unwrap(), "");
        assert!(run.error.is_none());
        assert_eq!(run.exit_code, 0);
        assert_eq!(run.results.len(), 2);
        assert_eq!(run.last().unwrap().bus_bw, 90.5);
    }

    #[test]
    fn launcher_args_are_tokenized_not_shelled() {
        // A shell metacharacter must reach the child as a literal argument,
        // not be interpreted: `echo $(:)` would fail if the shell got it.
        let p = stub("echo-args.sh", "#!/bin/sh\necho \"$1 $2 $3\"\n");
        let run = run_nccl(p.to_str().unwrap(), "a;b|c  d\te  'quoted arg'");
        // The stub echoes its argv back; parse_line only takes data rows, so
        // just require a clean exit — the child must not have been routed
        // through a shell (which would have tried to run `b|c`).
        assert_eq!(run.exit_code, 0, "run: {run:?}");
        assert!(run.error.is_none());
    }

    #[test]
    fn launcher_missing_binary_maps_to_127() {
        let run = run_nccl("/nonexistent/basidium-nccl-tests", "");
        assert_eq!(run.exit_code, 127);
        assert!(run.results.is_empty());
        assert_eq!(
            run.error.as_deref(),
            Some("nccl-tests exited with code 127")
        );
    }

    #[test]
    fn launcher_nonzero_without_rows_is_error() {
        let p = stub("fail.sh", "#!/bin/sh\necho \"boom\" >&2\nexit 3\n");
        let run = run_nccl(p.to_str().unwrap(), "");
        assert_eq!(run.exit_code, 3);
        assert!(run.results.is_empty());
        assert_eq!(run.error.as_deref(), Some("nccl-tests exited with code 3"));
    }

    #[test]
    fn launcher_nonzero_with_rows_is_done() {
        // C: rc != 0 but rows parsed → DONE with the partial results.
        let p = stub(
            "partial.sh",
            "#!/bin/sh\necho \"8388608 2097152 float sum 100.0 5.0 6.25 0\"\nexit 1\n",
        );
        let run = run_nccl(p.to_str().unwrap(), "");
        assert_eq!(run.exit_code, 1);
        assert!(run.error.is_none());
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].bus_bw, 6.25);
    }

    #[test]
    fn launcher_result_cap_is_sixteen() {
        let mut script = String::from("#!/bin/sh\n");
        for _ in 0..20 {
            script.push_str("echo \"8388608 2097152 float sum 100.0 5.0 6.25 0\"\n");
        }
        let p = stub("many.sh", &script);
        let run = run_nccl(p.to_str().unwrap(), "");
        assert_eq!(run.results.len(), NCCL_MAX_RESULTS);
        assert!(run.error.is_none());
    }

    #[test]
    fn launcher_signal_maps_to_128_plus_sig() {
        // kill -TERM self after printing one row: rc = 128 + 15 = 143.
        let p = stub(
            "sigterm.sh",
            "#!/bin/sh\necho \"8388608 2097152 float sum 100.0 5.0 6.25 0\"\nkill -TERM $$\n",
        );
        let run = run_nccl(p.to_str().unwrap(), "");
        // With a parsed row C lands in DONE regardless of rc; the mapping
        // itself is what this test pins.
        assert_eq!(run.exit_code, 143);
        assert_eq!(run.results.len(), 1);
        assert!(run.error.is_none());
    }

    #[test]
    fn best_bus_bw_picks_max_and_defaults_zero() {
        assert_eq!(best_bus_bw(&[]).to_bits(), 0.0f64.to_bits());
        let rs = vec![
            NcclResult {
                msg_size: 1,
                time_us: 1.0,
                alg_bw: 1.0,
                bus_bw: 12.5,
            },
            NcclResult {
                msg_size: 2,
                time_us: 1.0,
                alg_bw: 1.0,
                bus_bw: 100.0,
            },
            NcclResult {
                msg_size: 3,
                time_us: 1.0,
                alg_bw: 1.0,
                bus_bw: 3.0,
            },
        ];
        assert_eq!(best_bus_bw(&rs).to_bits(), 100.0f64.to_bits());
    }

    #[test]
    fn max_results_constant_matches_c() {
        assert_eq!(NCCL_MAX_RESULTS, 16);
    }
}

//! Port of diff.c — compare two Basidium JSON reports for regression
//! detection.  Exit contract: 0 clean, 1 invalid comparison, 2 regression.
//!
//! Differences from C (documented AUDIT.md fixes, not drift):
//! - Real JSON parser ([`crate::json`]) instead of substring scanning:
//!   string-literal-aware (AUDIT M2), no phantom steps, no cross-step
//!   value borrowing.
//! - Reports with more than [`MAX_STEPS`] steps are REFUSED with a
//!   diagnostic instead of silently compared as a prefix (AUDIT H8).

use std::io::Write;

use crate::json::Value;

/// Step-count ceiling.  Self-produced reports max out at 128 sweep / 64 TCO
/// steps; anything larger is untrusted input and gets refused, not trimmed.
pub const MAX_STEPS: usize = 256;
/// Input size ceiling, matching the C slurp cap.
pub const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

pub struct Step {
    #[allow(dead_code)] // parity with the C struct; unused by the table yet
    pub pps_target: i64,
    pub pps_achieved: i64,
    pub nccl_busbw: f64,
    pub have_pps: bool,
    pub have_nccl: bool,
    pub mode: String,
}

pub struct Parsed {
    pub which: &'static str,
    pub steps: Vec<Step>,
}

/// Extract the sweep or scenario steps from a parsed report.  Sweep wins
/// when present, matching the C anchor order (and d-trailing.json, whose
/// `scenario` is null beside a live `sweep`).
///
/// # Errors
/// When the sweep or scenario is missing, incomplete, malformed, or
/// contains more than [`MAX_STEPS`] steps.
pub fn parse_report(root: &Value) -> Result<Parsed, String> {
    let found = steps_of(root, "sweep").or_else(|| steps_of(root, "scenario"));
    let (container, arr, which) =
        found.ok_or_else(|| "diff: report has neither sweep nor scenario steps".to_string())?;
    if arr.len() > MAX_STEPS {
        return Err(format!(
            "diff: report has {} steps; more than MAX_STEPS={MAX_STEPS} is refused, not truncated (AUDIT H8)",
            arr.len()
        ));
    }
    if arr.is_empty() {
        return Err(format!("diff: {which} has no steps"));
    }
    match container.get("halted_early") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Err(format!("diff: {which} halted early")),
        Some(_) => return Err(format!("diff: invalid {which} halted_early flag")),
    }
    if let Some(planned) = container.get("steps_planned") {
        // MAX_STEPS bounds the count, so it is exact in the JSON number format.
        let count = u32::try_from(arr.len()).map_err(|_| "diff: step count overflow")?;
        if planned != &Value::Number(f64::from(count)) {
            return Err(format!(
                "diff: {which} steps_planned does not match {count} steps"
            ));
        }
    }
    let mut steps = Vec::with_capacity(arr.len());
    for (i, v) in arr.iter().enumerate() {
        steps.push(step_from(v).map_err(|e| format!("diff: step {}: {e}", i + 1))?);
    }
    Ok(Parsed { which, steps })
}

fn steps_of<'a>(
    root: &'a Value,
    key: &'static str,
) -> Option<(&'a Value, &'a [Value], &'static str)> {
    let container = root.get(key)?;
    let arr = container.get("steps")?.as_array()?;
    Some((container, arr, key))
}

fn step_from(v: &Value) -> Result<Step, String> {
    if !matches!(v, Value::Object(_)) {
        return Err("entry is not an object".to_string());
    }
    Ok(Step {
        pps_target: v.get("pps_target").and_then(Value::as_i64).unwrap_or(0),
        pps_achieved: v.get("pps_achieved").and_then(Value::as_i64).unwrap_or(0),
        have_pps: v.get("pps_achieved").and_then(Value::as_f64).is_some(),
        nccl_busbw: v.get("nccl_busbw").and_then(Value::as_f64).unwrap_or(0.0),
        have_nccl: v.get("nccl_busbw").and_then(Value::as_f64).is_some(),
        mode: v
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

/// C's `%Ns` pads by BYTES; Rust's width syntax pads by CHARS, which differs
/// for the multi-byte "Δ" header cells.  These helpers keep the table
/// byte-identical to the C tool's output.
fn pad_right_bytes(s: &str, w: usize) -> String {
    let mut out = s.to_string();
    while out.len() < w {
        out.push(' ');
    }
    out
}

fn pad_left_bytes(s: &str, w: usize) -> String {
    let mut out = String::new();
    while out.len() + s.len() < w {
        out.push(' ');
    }
    out.push_str(s);
    out
}

/// Compare two parsed reports, printing the C-compatible table and verdict.
/// Returns the process exit code: 0 clean, 2 regression.
///
/// # Errors
/// Unequal step counts or an output error. The CLI maps both to exit 1.
pub fn diff_reports(
    old: &Parsed,
    new: &Parsed,
    pps_threshold_pct: f64,
    nccl_threshold_pct: f64,
    out: &mut dyn Write,
) -> Result<i32, String> {
    let w = |out: &mut dyn Write, s: String| {
        out.write_all(s.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(|e| format!("diff: write failed: {e}"))
    };

    let n = old.steps.len();
    if n != new.steps.len() {
        return Err(format!(
            "diff: step counts differ (old {n}, new {})",
            new.steps.len()
        ));
    }
    if old.which != new.which {
        w(
            out,
            format!(
                "note: report types differ ({} vs {}) — comparing in order",
                old.which, new.which
            ),
        )?;
    }
    w(
        out,
        format!(
            "\n{} {} {} {} {}   {} {} {}",
            pad_right_bytes("step", 5),
            pad_right_bytes("mode", 6),
            pad_left_bytes("old_pps", 12),
            pad_left_bytes("new_pps", 12),
            pad_left_bytes("\u{0394}pps%", 10),
            pad_left_bytes("old_busbw", 10),
            pad_left_bytes("new_busbw", 10),
            pad_left_bytes("\u{0394}busbw%", 10),
        ),
    )?;
    w(
        out,
        format!(
            "{} {} {} {} {}   {} {} {}",
            pad_right_bytes("----", 5),
            pad_right_bytes("----", 6),
            pad_left_bytes("-------", 12),
            pad_left_bytes("-------", 12),
            pad_left_bytes("-----", 10),
            pad_left_bytes("---------", 10),
            pad_left_bytes("---------", 10),
            pad_left_bytes("-------", 10),
        ),
    )?;

    let mut regressed = false;
    for i in 0..n {
        let sa = &old.steps[i];
        let sb = &new.steps[i];
        let d = render_row(out, i + 1, sa, sb)?;

        if pps_threshold_pct < 0.0
            && sa.have_pps
            && sb.have_pps
            && sa.pps_achieved > 0
            && d.dpps <= pps_threshold_pct
        {
            regressed = true;
        }
        if nccl_threshold_pct < 0.0
            && sa.have_nccl
            && sb.have_nccl
            && sa.nccl_busbw > 0.0
            && d.dbw <= nccl_threshold_pct
        {
            regressed = true;
        }
    }

    w(out, String::new())?;
    if regressed {
        w(
            out,
            format!(
                "REGRESSION: at least one step exceeded threshold (pps<={pps_threshold_pct:.1}%, busbw<={nccl_threshold_pct:.1}%)"
            ),
        )?;
        Ok(2)
    } else {
        w(out, String::from("OK: no step exceeded thresholds."))?;
        Ok(0)
    }
}

struct Deltas {
    dpps: f64,
    dbw: f64,
}

/// Emit one comparison row (C-compatible layout) and return its percentage
/// deltas for the caller's threshold checks.
///
/// C computed `(double)(new - old) / old * 100.0` from `long` counters; the
/// i64→f64 casts reproduce that arithmetic (counters stay far below 2^53).
#[allow(clippy::cast_precision_loss)]
fn render_row(out: &mut dyn Write, step_no: usize, sa: &Step, sb: &Step) -> Result<Deltas, String> {
    let w = |out: &mut dyn Write, s: String| {
        out.write_all(s.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(|e| format!("diff: write failed: {e}"))
    };

    let mode: &str = if !sb.mode.is_empty() {
        &sb.mode
    } else if !sa.mode.is_empty() {
        &sa.mode
    } else {
        "-"
    };

    let mut deltas = Deltas {
        dpps: 0.0,
        dbw: 0.0,
    };
    let mut dpps_str = String::from("-");
    if sa.have_pps && sb.have_pps && sa.pps_achieved > 0 {
        deltas.dpps = (sb.pps_achieved - sa.pps_achieved) as f64 / sa.pps_achieved as f64 * 100.0;
        let dpps = deltas.dpps;
        dpps_str = format!("{dpps:+9.1}%");
    }

    let old_bw = if sa.have_nccl {
        format!("{:9.2}", sa.nccl_busbw)
    } else {
        String::from("-")
    };
    let new_bw = if sb.have_nccl {
        format!("{:9.2}", sb.nccl_busbw)
    } else {
        String::from("-")
    };
    let mut dbw_str = String::from("-");
    if sa.have_nccl && sb.have_nccl && sa.nccl_busbw > 0.0 {
        deltas.dbw = (sb.nccl_busbw - sa.nccl_busbw) / sa.nccl_busbw * 100.0;
        let dbw = deltas.dbw;
        dbw_str = format!("{dbw:+9.1}%");
    }

    w(
        out,
        format!(
            "{} {} {} {} {}   {} {} {}",
            pad_right_bytes(&format!("{step_no}"), 5),
            pad_right_bytes(mode, 6),
            pad_left_bytes(
                &format!("{}", if sa.have_pps { sa.pps_achieved } else { 0 }),
                12
            ),
            pad_left_bytes(
                &format!("{}", if sb.have_pps { sb.pps_achieved } else { 0 }),
                12
            ),
            pad_left_bytes(&dpps_str, 10),
            pad_left_bytes(&old_bw, 10),
            pad_left_bytes(&new_bw, 10),
            pad_left_bytes(&dbw_str, 10),
        ),
    )?;
    Ok(deltas)
}

/// Port of basidium.c `parse_threshold`: positive values are negated so
/// `30` and `-30` both mean "30% drop" (2.6.1 sign tolerance), 0 disables
/// the axis (the regression check requires threshold < 0.0).
///
/// # Errors
/// Non-numeric or non-finite input, matching the 2.6.1 fix that turned
/// silent `strtod → 0.0` into a hard error.
pub fn parse_threshold(s: &str) -> Result<f64, String> {
    let v: f64 = s
        .parse()
        .map_err(|_| format!("diff: threshold '{s}' is not a number"))?;
    if !v.is_finite() {
        return Err(format!("diff: threshold '{s}' is not finite"));
    }
    Ok(if v > 0.0 { -v } else { v })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    fn parse_pair(old: &str, new: &str) -> (Parsed, Parsed) {
        (
            parse_report(&json::parse(old).unwrap()).unwrap(),
            parse_report(&json::parse(new).unwrap()).unwrap(),
        )
    }

    fn run(old: &str, new: &str, pps: f64, bw: f64) -> (i32, String) {
        let (pa, pb) = parse_pair(old, new);
        let mut buf: Vec<u8> = Vec::new();
        let code = diff_reports(&pa, &pb, pps, bw, &mut buf).unwrap();
        (code, String::from_utf8(buf).unwrap())
    }

    const OLD: &str = r#"{"sweep":{"steps":[
        {"pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0},
        {"pps_target":5000,"pps_achieved":5000,"nccl_busbw":95.0}]}}"#;

    #[test]
    fn breach_and_clean_match_c_exit_contract() {
        let bad = r#"{"sweep":{"steps":[
            {"pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0},
            {"pps_target":5000,"pps_achieved":5000,"nccl_busbw":50.0}]}}"#;
        assert_eq!(run(OLD, bad, -10.0, -10.0).0, 2);
        let good = r#"{"sweep":{"steps":[
            {"pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0},
            {"pps_target":5000,"pps_achieved":4995,"nccl_busbw":94.5}]}}"#;
        assert_eq!(run(OLD, good, -10.0, -10.0).0, 0);
    }

    #[test]
    fn matching_prefix_cannot_pass_in_either_order() {
        let short = r#"{"sweep":{"steps":[
            {"pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0}]}}"#;
        for (a, b) in [(OLD, short), (short, OLD)] {
            let (old, new) = parse_pair(a, b);
            let mut out = Vec::new();
            let err = diff_reports(&old, &new, -10.0, -10.0, &mut out).unwrap_err();
            assert!(err.contains("step counts differ"));
            assert!(out.is_empty(), "no partial table or verdict");
        }
    }

    #[test]
    fn incomplete_reports_are_rejected_even_before_pairing() {
        for report in [
            r#"{"sweep":{"steps":[]}}"#,
            r#"{"scenario":{"halted_early":true,"steps":[{"pps_achieved":1000}]}}"#,
            r#"{"sweep":{"steps_planned":2,"steps":[{"pps_achieved":1000}]}}"#,
        ] {
            assert!(parse_report(&json::parse(report).unwrap()).is_err());
        }
        let complete = r#"{"scenario":{"halted_early":false,"steps_planned":1,
            "steps":[{"pps_achieved":1000}]}}"#;
        assert_eq!(run(complete, complete, -10.0, -10.0).0, 0);
    }

    #[test]
    fn sign_tolerant_thresholds_and_disable() {
        // Exact float checks via bit patterns (all values are exactly
        // representable; clippy::float_cmp dislikes `==` regardless).
        assert_eq!(
            parse_threshold("30").unwrap().to_bits(),
            (-30.0_f64).to_bits()
        );
        assert_eq!(
            parse_threshold("-30").unwrap().to_bits(),
            (-30.0_f64).to_bits()
        );
        assert_eq!(parse_threshold("0").unwrap().to_bits(), 0.0_f64.to_bits());
        assert!(parse_threshold("neon").is_err());
        assert!(parse_threshold("inf").is_err());
        // 0 disables the axis: the check requires threshold < 0.0.
        let (code, _) = run(OLD, OLD, 0.0, 0.0);
        assert_eq!(code, 0);
    }

    #[test]
    fn stricter_threshold_does_not_fire() {
        let bad = r#"{"sweep":{"steps":[
            {"pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0},
            {"pps_target":5000,"pps_achieved":5000,"nccl_busbw":50.0}]}}"#;
        // -50% busbw drop vs a -60% threshold: no breach.
        assert_eq!(run(OLD, bad, -10.0, -60.0).0, 0);
    }

    #[test]
    fn scenario_reports_and_type_note() {
        let scen = r#"{"scenario":{"steps":[
            {"mode":"mac","pps_target":1000,"pps_achieved":1000,"nccl_busbw":100.0},
            {"mode":"pfc","pps_target":5000,"pps_achieved":4500,"nccl_busbw":70.0}]}}"#;
        let (code, out) = run(OLD, scen, -10.0, -10.0);
        assert_eq!(code, 2);
        assert!(out.contains("note: report types differ (sweep vs scenario)"));
        assert!(out.contains("REGRESSION:"));
    }

    #[test]
    fn trailing_report_uses_sweep_not_phantom_rows() {
        // d-trailing.json shape: sweep steps plus scenario:null plus a
        // trailing nccl object that the C scanner once counted as steps.
        let t = r#"{"mode":"mac",
            "sweep":{"start":1000,"end":2000,"step":1000,"hold_s":10,"steps":[
              {"pps_target":1000,"pps_achieved":990,"nccl_busbw":100.0},
              {"pps_target":2000,"pps_achieved":1980,"nccl_busbw":95.0}]},
            "scenario":null,
            "nccl":{"binary":"/x","last_busbw_gbps":95.0,"runs":2},
            "nic_stats":{"tx_packets":100}}"#;
        let (pa, pb) = parse_pair(t, t);
        assert_eq!(pa.steps.len(), 2, "no phantom rows from nccl/nic_stats");
        let mut buf: Vec<u8> = Vec::new();
        assert_eq!(diff_reports(&pa, &pb, -10.0, -10.0, &mut buf).unwrap(), 0);
    }

    #[test]
    fn over_max_steps_is_refused_not_truncated() {
        use std::fmt::Write as _;
        let mut steps = String::from(r#"{"sweep":{"steps":["#);
        for i in 0..300 {
            let _ = write!(steps, r#"{{"pps_achieved":{i}}},"#);
        }
        steps.push_str(r#"{"pps_achieved":0}]}}"#);
        let v = json::parse(&steps).unwrap();
        assert!(parse_report(&v).is_err(), "H8: refuse, never truncate");
    }

    #[test]
    fn string_with_bracket_parses_all_steps() {
        let s = r#"{"scenario":{"steps":[{"mode":"a]b","pps_achieved":1},{"pps_achieved":2}]}}"#;
        let v = json::parse(s).unwrap();
        let p = parse_report(&v).unwrap();
        assert_eq!(p.steps.len(), 2, "M2 fixed: no early array termination");
    }

    #[test]
    fn table_row_matches_c_layout() {
        let (code, out) = run(OLD, OLD, -10.0, -10.0);
        assert_eq!(code, 0);
        let row = out
            .lines()
            .find(|l| l.starts_with("1    "))
            .expect("data row");
        assert!(row.contains("100.00"));
        assert!(out.contains("\u{0394}pps%"));
    }
}

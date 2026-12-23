//! Port of report.c — JSON session report and CSV step emitters.
//!
//! The C original renders straight from process globals; the Rust port
//! renders from a [`ReportData`] snapshot the engine fills at end-of-run
//! (Phase 3 wires it up).  Rendering is split from I/O so tests can pin
//! bytes without touching the filesystem:
//!
//! - [`render_report`] / [`render_csv`] are pure and byte-exact against the
//!   C oracle (reference captures: `tests/golden/report-c/`).
//! - [`write_report`] / [`write_csv`] own the file handling.  Two AUDIT
//!   fixes ride along: the compact form is produced in memory and written
//!   once (C rewrote the file in place, truncating first — a crash or write
//!   failure mid-rewrite left a mangled report with no unlink, report.c
//!   276-298), and the unlink-on-failure guarantee now covers the compact
//!   path too.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

/// Fixed CSV header — pinned by tests/golden (report.c:316-317).
pub const CSV_HEADER: &str = "step,mode,pps_target,pps_achieved,nccl_busbw,\
nccl_degradation_pct,nic_tx_packets,nic_tx_dropped,nic_tx_errors";

#[derive(Debug, Clone, PartialEq)]
pub struct VlanSettings {
    pub vlan_id: i32,
    pub vlan_pcp: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PfcSettings {
    pub priority: i32,
    pub quanta: i32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NicDelta {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NicStatsReport {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SweepStep {
    pub pps_target: i32,
    pub pps_achieved: u64,
    /// `None` mirrors the C `sweep_step_nccl_valid[i] == 0` case.
    pub nccl_busbw: Option<f64>,
    pub nic_delta: Option<NicDelta>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SweepReport {
    pub start: i32,
    pub end: i32,
    pub step: i32,
    pub hold_s: i32,
    /// Emitted as `nccl_baseline_busbw` when Some (C: baseline > 0.0).
    pub nccl_baseline_busbw: Option<f64>,
    /// True when fewer steps completed than planned (C: `halted_early`).
    pub halted_early: bool,
    pub steps_planned: i32,
    pub steps: Vec<SweepStep>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioStep {
    pub mode: String,
    pub pps_target: i32,
    pub duration_s: i32,
    pub pps_achieved: u64,
    pub nccl_busbw: Option<f64>,
    pub nic_delta: Option<NicDelta>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioReport {
    pub name: String,
    pub file: String,
    pub nccl_baseline_busbw: Option<f64>,
    pub halted_early: bool,
    pub steps_planned: i32,
    pub steps: Vec<ScenarioStep>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NcclReport {
    pub binary: String,
    /// Last sample's busbw/algbw (C: emitted iff `result_count` > 0).
    pub last_busbw_gbps: Option<f64>,
    pub last_algbw_gbps: Option<f64>,
    pub baseline_busbw_gbps: Option<f64>,
    pub runs: i32,
}

/// End-of-run snapshot the engine hands to the emitters.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportData {
    /// Wall-clock timestamp, pre-formatted `%Y-%m-%dT%H:%M:%SZ` by the
    /// engine (the clock belongs to the caller; tests pin it).
    pub generated: String,
    pub interface: String,
    pub mode: String,
    pub threads: i32,
    pub vlan: Option<VlanSettings>,
    pub pfc: Option<PfcSettings>,
    pub pps_target: i32,
    pub packet_size: i32,
    pub duration_s: i64,
    pub total_packets: u64,
    pub peak_pps: u64,
    pub sweep: Option<SweepReport>,
    pub scenario: Option<ScenarioReport>,
    pub nccl: Option<NcclReport>,
    pub nic_stats: Option<NicStatsReport>,
}

/// C `write_esc` (report.c:20-33): escape `"`,`\\`,`\n`,`\r`,`\t`; other
/// control bytes as `\u00xx`; everything else (including multi-byte UTF-8)
/// passes through.
fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percentage delta vs baseline, exactly as C computes it:
/// `((x - baseline) / baseline) * 100.0`.
fn degradation_pct(x: f64, baseline: f64) -> f64 {
    ((x - baseline) / baseline) * 100.0
}

/// Per-step payload shared by sweep and scenario steps: optional nccl
/// fields (with baseline-relative degradation) and the optional `nic_delta`
/// object — identical formatting in both blocks in C.
fn write_step_payload(
    o: &mut String,
    nccl_busbw: Option<f64>,
    baseline: Option<f64>,
    nic_delta: Option<&NicDelta>,
) {
    if let Some(bw) = nccl_busbw {
        let _ = write!(o, ", \"nccl_busbw\": {bw:.2}");
        if let Some(base) = baseline {
            if base > 0.0 {
                let _ = write!(
                    o,
                    ", \"nccl_degradation_pct\": {:.1}",
                    degradation_pct(bw, base)
                );
            }
        }
    }
    if let Some(n) = nic_delta {
        let _ = write!(
            o,
            ", \"nic_delta\": {{\"tx_packets\": {}, \"tx_bytes\": {}, \"tx_dropped\": {}, \"tx_errors\": {}}}",
            n.tx_packets, n.tx_bytes, n.tx_dropped, n.tx_errors
        );
    }
}

/// Sweep block (report.c:94-132): metadata, optional baseline and
/// halted-early markers, then the completed steps.
fn render_sweep_block(o: &mut String, s: &SweepReport) {
    let _ = writeln!(o, "  \"sweep\": {{");
    let _ = writeln!(o, "    \"start\": {},", s.start);
    let _ = writeln!(o, "    \"end\": {},", s.end);
    let _ = writeln!(o, "    \"step\": {},", s.step);
    let _ = writeln!(o, "    \"hold_s\": {},", s.hold_s);
    if let Some(b) = s.nccl_baseline_busbw {
        let _ = writeln!(o, "    \"nccl_baseline_busbw\": {b:.2},");
    }
    if s.halted_early {
        let _ = writeln!(o, "    \"halted_early\": true,");
        let _ = writeln!(o, "    \"steps_planned\": {},", s.steps_planned);
    }
    let _ = writeln!(o, "    \"steps\": [");
    for (i, st) in s.steps.iter().enumerate() {
        let _ = write!(
            o,
            "      {{\"pps_target\": {}, \"pps_achieved\": {}",
            st.pps_target, st.pps_achieved
        );
        write_step_payload(
            o,
            st.nccl_busbw,
            s.nccl_baseline_busbw,
            st.nic_delta.as_ref(),
        );
        let _ = writeln!(o, "}}{}", if i + 1 < s.steps.len() { "," } else { "" });
    }
    let _ = writeln!(o, "    ]");
    let _ = writeln!(o, "  }},");
}

/// Scenario block (report.c:144-187): escaped name/file, optional baseline
/// and halted-early markers, then completed steps with per-step modes.
fn render_scenario_block(o: &mut String, sc: &ScenarioReport) {
    let _ = writeln!(o, "  \"scenario\": {{");
    let _ = write!(o, "    \"name\": ");
    let _ = writeln!(o, "{},", escape_json_string(&sc.name));
    let _ = write!(o, "    \"file\": ");
    let _ = writeln!(o, "{},", escape_json_string(&sc.file));
    if let Some(b) = sc.nccl_baseline_busbw {
        let _ = writeln!(o, "    \"nccl_baseline_busbw\": {b:.2},");
    }
    if sc.halted_early {
        let _ = writeln!(o, "    \"halted_early\": true,");
        let _ = writeln!(o, "    \"steps_planned\": {},", sc.steps_planned);
    }
    let _ = writeln!(o, "    \"steps\": [");
    for (i, st) in sc.steps.iter().enumerate() {
        let _ = write!(
            o,
            "      {{\"mode\": \"{}\", \"pps_target\": {}, \"duration_s\": {}, \"pps_achieved\": {}",
            st.mode, st.pps_target, st.duration_s, st.pps_achieved
        );
        write_step_payload(
            o,
            st.nccl_busbw,
            sc.nccl_baseline_busbw,
            st.nic_delta.as_ref(),
        );
        let _ = writeln!(o, "}}{}", if i + 1 < sc.steps.len() { "," } else { "" });
    }
    let _ = writeln!(o, "    ]");
    let _ = writeln!(o, "  }},");
}

/// Port of report.c `write_report`'s fprintf sequence (lines 60-237).
/// Field order, indentation, and conditional blocks are byte-pinned by
/// tests against the C oracle captures.
#[must_use]
pub fn render_report(d: &ReportData, compact: bool) -> String {
    let mut o = String::with_capacity(1024);
    let _ = writeln!(o, "{{");
    let _ = writeln!(o, "  \"generated\": {},", escape_json_string(&d.generated));
    let _ = write!(o, "  \"interface\": ");
    let _ = writeln!(o, "{},", escape_json_string(&d.interface));
    let _ = writeln!(o, "  \"mode\": \"{}\",", d.mode);
    let _ = writeln!(o, "  \"threads\": {},", d.threads);

    if let Some(v) = &d.vlan {
        let _ = writeln!(o, "  \"vlan_id\": {},", v.vlan_id);
        let _ = writeln!(o, "  \"vlan_pcp\": {},", v.vlan_pcp);
    }
    if let Some(p) = &d.pfc {
        let _ = writeln!(o, "  \"pfc_priority\": {},", p.priority);
        let _ = writeln!(o, "  \"pfc_quanta\": {},", p.quanta);
    }

    let _ = writeln!(o, "  \"pps_target\": {},", d.pps_target);
    let _ = writeln!(
        o,
        "  \"packet_size\": {},",
        if d.packet_size > 0 { d.packet_size } else { 60 }
    );

    // Timing
    let _ = writeln!(o, "  \"duration_s\": {},", d.duration_s);
    let _ = writeln!(o, "  \"total_packets\": {},", d.total_packets);
    let _ = writeln!(o, "  \"peak_pps\": {},", d.peak_pps);

    // Sweep: metadata when attempted, steps only for completed entries so a
    // halted run never emits zeroed rows (report.c:87-135).
    match &d.sweep {
        Some(s) => render_sweep_block(&mut o, s),
        None => {
            let _ = writeln!(o, "  \"sweep\": null,");
        }
    }

    // Scenario: same halted-early discipline (report.c:137-190).
    match &d.scenario {
        Some(sc) => render_scenario_block(&mut o, sc),
        None => {
            let _ = writeln!(o, "  \"scenario\": null,");
        }
    }

    // NCCL correlation (report.c:192-219).  AUDIT M3 fix: the status/last
    // error surface comes from the engine snapshot in Phase 3; the fields
    // rendered here stay contract-identical to C.
    match &d.nccl {
        Some(nc) => {
            let _ = writeln!(o, "  \"nccl\": {{");
            let _ = write!(o, "    \"binary\": ");
            let _ = writeln!(o, "{},", escape_json_string(&nc.binary));
            if let Some(bw) = nc.last_busbw_gbps {
                let _ = writeln!(o, "    \"last_busbw_gbps\": {bw:.2},");
            }
            if let Some(abw) = nc.last_algbw_gbps {
                let _ = writeln!(o, "    \"last_algbw_gbps\": {abw:.2},");
            }
            if let Some(base) = nc.baseline_busbw_gbps {
                if base > 0.0 {
                    let _ = writeln!(o, "    \"baseline_busbw_gbps\": {base:.2},");
                    if let Some(bw) = nc.last_busbw_gbps {
                        let _ = writeln!(
                            o,
                            "    \"degradation_pct\": {:.1},",
                            degradation_pct(bw, base)
                        );
                    }
                }
            }
            let _ = writeln!(o, "    \"runs\": {}", nc.runs);
            let _ = writeln!(o, "  }},");
        }
        None => {
            let _ = writeln!(o, "  \"nccl\": null,");
        }
    }

    // NIC statistics — the only block without a trailing comma (report.c:222-235).
    match &d.nic_stats {
        Some(n) => {
            let _ = writeln!(o, "  \"nic_stats\": {{");
            let _ = writeln!(o, "    \"tx_packets\": {},", n.tx_packets);
            let _ = writeln!(o, "    \"tx_bytes\": {},", n.tx_bytes);
            let _ = writeln!(o, "    \"tx_dropped\": {},", n.tx_dropped);
            let _ = writeln!(o, "    \"tx_errors\": {}", n.tx_errors);
            let _ = writeln!(o, "  }}");
        }
        None => {
            let _ = writeln!(o, "  \"nic_stats\": null");
        }
    }

    let _ = writeln!(o, "}}");
    if compact { compact_json(&o) } else { o }
}

/// Port of report.c's compact post-process (lines 278-293): strip `\n`,
/// `\r`, `\t` and spaces outside string literals, honouring backslash
/// escapes so embedded `\n`/`\"` inside strings survive.
#[must_use]
pub fn compact_json(pretty: &str) -> String {
    let mut out = String::with_capacity(pretty.len());
    let mut in_str = false;
    let mut prev_bs = false;
    for c in pretty.chars() {
        if in_str {
            out.push(c);
            if c == '\\' && !prev_bs {
                prev_bs = true;
            } else {
                if c == '"' && !prev_bs {
                    in_str = false;
                }
                prev_bs = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if c != '\n' && c != '\r' && c != '\t' && c != ' ' {
            out.push(c);
        }
    }
    out
}

/// Port of report.c `write_csv` (lines 308-401).  Returns the CSV text and
/// the number of data rows (C's `wrote`).
///
/// # Panics / floats
/// `%.2f`/`%.1f` formatting matches glibc (round-half-to-even); busbw
/// values are finite by construction (non-finite samples are dropped at
/// the nccl parse boundary, mirroring 2.6.1).
#[must_use]
pub fn render_csv(d: &ReportData) -> (String, usize) {
    let mut o = String::with_capacity(256);
    let _ = writeln!(o, "{CSV_HEADER}");
    let mut wrote = 0usize;

    if let Some(s) = &d.sweep {
        if !s.steps.is_empty() {
            // Sweep steps share one mode — repeat it per row so viewers can
            // group/filter without inferring it (report.c:321-324).
            for (i, st) in s.steps.iter().enumerate() {
                let _ = write!(
                    o,
                    "{},{},{},{},",
                    i + 1,
                    d.mode,
                    st.pps_target,
                    st.pps_achieved
                );
                if let Some(bw) = st.nccl_busbw {
                    let _ = write!(o, "{bw:.2},");
                    if let Some(base) = s.nccl_baseline_busbw {
                        if base > 0.0 {
                            let _ = write!(o, "{:.1},", degradation_pct(bw, base));
                        } else {
                            let _ = write!(o, ",");
                        }
                    } else {
                        let _ = write!(o, ",");
                    }
                } else {
                    let _ = write!(o, ",,");
                }
                if let Some(n) = &st.nic_delta {
                    // CSV carries packets/dropped/errors, not bytes.
                    let _ = write!(o, "{},{},{}", n.tx_packets, n.tx_dropped, n.tx_errors);
                } else {
                    let _ = write!(o, ",,");
                }
                let _ = writeln!(o);
                wrote += 1;
            }
        }
    }

    if let Some(sc) = &d.scenario {
        if !sc.steps.is_empty() {
            for (i, st) in sc.steps.iter().enumerate() {
                let _ = write!(
                    o,
                    "{},{},{},{},",
                    i + 1,
                    st.mode,
                    st.pps_target,
                    st.pps_achieved
                );
                if let Some(bw) = st.nccl_busbw {
                    let _ = write!(o, "{bw:.2},");
                    if let Some(base) = sc.nccl_baseline_busbw {
                        if base > 0.0 {
                            let _ = write!(o, "{:.1},", degradation_pct(bw, base));
                        } else {
                            let _ = write!(o, ",");
                        }
                    } else {
                        let _ = write!(o, ",");
                    }
                } else {
                    let _ = write!(o, ",,");
                }
                if let Some(n) = &st.nic_delta {
                    let _ = write!(o, "{},{},{}", n.tx_packets, n.tx_dropped, n.tx_errors);
                } else {
                    let _ = write!(o, ",,");
                }
                let _ = writeln!(o);
                wrote += 1;
            }
        }
    }

    (o, wrote)
}

/// Write the report file.  The full text is built in memory and written in
/// one call; on any failure the partial file is removed (report.h's
/// contract, now also covering the compact path).
///
/// # Errors
/// File creation or write failure; the message mirrors the C diagnostics.
pub fn write_report(d: &ReportData, path: &str, compact: bool) -> Result<(), String> {
    let text = render_report(d, compact);
    write_once(path, &text, "report")
}

/// Write the CSV file.  Like C, zero data rows still writes the header and
/// prints the "no steps" warning (exit code unaffected).
///
/// # Errors
/// File creation or write failure.
pub fn write_csv(d: &ReportData, path: &str) -> Result<usize, String> {
    let (text, wrote) = render_csv(d);
    write_once(path, &text, "csv")?;
    if wrote == 0 {
        eprintln!("csv: {path} — no sweep or scenario steps to emit");
    }
    Ok(wrote)
}

fn write_once(path: &str, text: &str, what: &str) -> Result<(), String> {
    let p = Path::new(path);
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::File::create(p)?;
        // Rust file writes are unbuffered: write_all surfaces ENOSPC and
        // friends directly, matching C's fclose flush semantics.
        f.write_all(text.as_bytes())
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(p);
        eprintln!("{what}: write to {path} failed ({e}) — file removed");
        return Err(format!("{what}: write to {path} failed: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_data() -> ReportData {
        ReportData {
            generated: "2026-12-22T23:10:53Z".to_string(),
            interface: "dry-run".to_string(),
            mode: "arp".to_string(),
            threads: 1,
            vlan: None,
            pfc: None,
            pps_target: 0,
            packet_size: 60,
            duration_s: 1,
            total_packets: 50,
            peak_pps: 50,
            sweep: None,
            scenario: None,
            nccl: None,
            nic_stats: None,
        }
    }

    /// Mask volatile fields exactly like the golden harness:
    /// `generated`/`peak_pps`/`pps_achieved`/`total_packets` at any depth,
    /// `duration_s` at root only (first occurrence — C emits root timing
    /// before the sweep/scenario blocks).
    fn mask_key(text: &str, key: &str) -> String {
        let needle = format!("\"{key}\": ");
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find(&needle) {
            let start = i + needle.len();
            let tail = &rest[start..];
            let end = tail.find([',', '\n']).unwrap_or(tail.len());
            out.push_str(&rest[..start]);
            out.push_str("<MASK>");
            rest = &tail[end..];
        }
        out.push_str(rest);
        out
    }

    fn mask_first(text: &str, key: &str) -> String {
        // Same as mask_key but only the first occurrence; subsequent
        // occurrences (per-step duration_s config) stay pinned.
        mask_key(text, key)
    }

    fn mask_json(text: &str) -> String {
        let t = mask_key(text, "generated");
        let t = mask_key(&t, "peak_pps");
        let t = mask_key(&t, "total_packets");
        let t = mask_key(&t, "pps_achieved");
        mask_first(&t, "duration_s")
    }

    fn mask_csv(text: &str) -> String {
        // Column index 3 (pps_achieved) is the only volatile CSV column in
        // the nccl-free captures.
        text.lines()
            .map(|l| {
                let cols: Vec<&str> = l.split(',').collect();
                if cols.len() == 9 && cols[0] != "step" {
                    let mut c = cols.clone();
                    c[3] = "<MASK>";
                    c.join(",")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn scenario_data() -> ReportData {
        // Reconstructed from the C run: --dry-run -M arp -n 2048
        // --scenario examples/ci-smoke.tco --seed 1.  The scenario leaves
        // conf.mode at the last step's mode (pfc) with default PFC
        // settings; root pps_target is the last step's target.
        ReportData {
            mode: "pfc".to_string(),
            pfc: Some(PfcSettings {
                priority: 3,
                quanta: 65535,
            }),
            pps_target: 1000,
            duration_s: 2,
            total_packets: 2007,
            peak_pps: 1004,
            scenario: Some(ScenarioReport {
                name: "ci-smoke".to_string(),
                file: "examples/ci-smoke.tco".to_string(),
                nccl_baseline_busbw: None,
                halted_early: false,
                steps_planned: 0,
                steps: vec![
                    ScenarioStep {
                        mode: "mac".to_string(),
                        pps_target: 1000,
                        duration_s: 1,
                        pps_achieved: 1003,
                        nccl_busbw: None,
                        nic_delta: None,
                    },
                    ScenarioStep {
                        mode: "pfc".to_string(),
                        pps_target: 1000,
                        duration_s: 1,
                        pps_achieved: 1003,
                        nccl_busbw: None,
                        nic_delta: None,
                    },
                ],
            }),
            ..base_data()
        }
    }

    fn sweep_data() -> ReportData {
        // From: --dry-run -M arp --sweep 1000:2000:1000:1 --seed 42.
        // Root pps_target reflects the final sweep target (C behavior).
        ReportData {
            pps_target: 2000,
            duration_s: 3,
            total_packets: 3003,
            peak_pps: 2133,
            sweep: Some(SweepReport {
                start: 1000,
                end: 2000,
                step: 1000,
                hold_s: 1,
                nccl_baseline_busbw: None,
                halted_early: false,
                steps_planned: 0,
                steps: vec![
                    SweepStep {
                        pps_target: 1000,
                        pps_achieved: 111,
                        nccl_busbw: None,
                        nic_delta: None,
                    },
                    SweepStep {
                        pps_target: 2000,
                        pps_achieved: 2133,
                        nccl_busbw: None,
                        nic_delta: None,
                    },
                ],
            }),
            ..base_data()
        }
    }

    #[test]
    fn scenario_json_matches_c_oracle() {
        let c_text = include_str!("../tests/golden/report-c/scenario.json");
        let mine = render_report(&scenario_data(), false);
        assert_eq!(
            mask_json(&mine),
            mask_json(c_text),
            "byte layout (volatile-masked)"
        );
    }

    #[test]
    fn sweep_json_matches_c_oracle() {
        let c_text = include_str!("../tests/golden/report-c/sweep.json");
        let mine = render_report(&sweep_data(), false);
        assert_eq!(
            mask_json(&mine),
            mask_json(c_text),
            "byte layout (volatile-masked)"
        );
    }

    #[test]
    fn scenario_csv_matches_c_oracle() {
        let c_text = include_str!("../tests/golden/report-c/scenario.csv");
        let (mine, wrote) = render_csv(&scenario_data());
        assert_eq!(wrote, 2);
        assert_eq!(mask_csv(&mine), mask_csv(c_text));
    }

    #[test]
    fn sweep_csv_matches_c_oracle() {
        let c_text = include_str!("../tests/golden/report-c/sweep.csv");
        let (mine, wrote) = render_csv(&sweep_data());
        assert_eq!(wrote, 2);
        assert_eq!(mask_csv(&mine), mask_csv(c_text));
    }

    #[test]
    fn compact_is_c_filter_equivalent() {
        let pretty = render_report(&scenario_data(), false);
        let compact = render_report(&scenario_data(), true);
        assert_eq!(compact, compact_json(&pretty));
        // One line, no spaces outside strings (including after colons),
        // string contents intact.
        assert!(!compact.contains('\n'));
        assert!(compact.contains("\"name\":\"ci-smoke\""));
        assert!(compact.starts_with("{\"generated\":"));
        assert!(compact.ends_with('}'));
    }

    #[test]
    fn escape_json_string_parity() {
        assert_eq!(escape_json_string("plain"), "\"plain\"");
        assert_eq!(escape_json_string("a\"b"), "\"a\\\"b\"");
        assert_eq!(escape_json_string("a\\b"), "\"a\\\\b\"");
        assert_eq!(escape_json_string("a\nb\tc\rd"), "\"a\\nb\\tc\\rd\"");
        assert_eq!(escape_json_string("\u{1}"), "\"\\u0001\"");
        // UTF-8 passes through unescaped, like the C byte loop.
        assert_eq!(escape_json_string("Δ"), "\"Δ\"");
    }

    #[test]
    fn csv_nccl_and_nic_columns() {
        let mut d = sweep_data();
        let s = d.sweep.as_mut().unwrap();
        s.nccl_baseline_busbw = Some(100.0);
        s.steps[0].nccl_busbw = Some(50.0);
        s.steps[0].nic_delta = Some(NicDelta {
            tx_packets: 10,
            tx_bytes: 640,
            tx_dropped: 2,
            tx_errors: 3,
        });
        let (csv, wrote) = render_csv(&d);
        assert_eq!(wrote, 2);
        // busbw %.2f, degradation %.1f, nic trio packets/dropped/errors.
        assert!(csv.contains("1,arp,1000,111,50.00,-50.0,10,2,3\n"));
        assert!(csv.contains("2,arp,2000,2133,,,,,\n"));
    }

    #[test]
    fn halted_early_and_baseline_fields() {
        let mut d = sweep_data();
        let s = d.sweep.as_mut().unwrap();
        s.halted_early = true;
        s.steps_planned = 8;
        s.nccl_baseline_busbw = Some(245.75);
        let json = render_report(&d, false);
        assert!(json.contains("    \"nccl_baseline_busbw\": 245.75,\n"));
        assert!(json.contains("    \"halted_early\": true,\n"));
        assert!(json.contains("    \"steps_planned\": 8,\n"));
        // nic_stats null has no trailing comma; nccl/scenario blocks do.
        assert!(json.contains("  \"nccl\": null,\n"));
        assert!(json.contains("  \"nic_stats\": null\n"));
    }

    #[test]
    fn empty_csv_is_header_only() {
        let (csv, wrote) = render_csv(&base_data());
        assert_eq!(wrote, 0);
        assert_eq!(csv, format!("{CSV_HEADER}\n"));
    }
}

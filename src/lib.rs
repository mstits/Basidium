//! Basidium — Layer-2 fabric stress, NCCL correlation, and reproducible-diff
//! harness for lab qualification of GPU cluster fabrics.
//!
//! This crate is the Rust implementation migrating from the C codebase
//! (v2.6.1).  The migration contract is frozen in `tests/golden/` and
//! ROADMAP.md: CLI flags, exit codes, report schemas, `--seed` RNG streams,
//! and on-the-wire frame bytes must remain identical to the C tool.
//!
//! Phase map (each module replaces its C counterpart once it passes the
//! golden/differential gates):
//! - `rng`      ← flood.c RNG (xorshift128plus + `SplitMix64`, bit-exact)
//! - `json`     ← NEW: bounded, string-aware JSON parser (replaces the
//!   substring scanning behind AUDIT M2/H8)
//! - `diff`     ← diff.c        (regression diff, exit-2 gate; H8/M2 fixed)
//! - `report`   ← report.c      (JSON/CSV emitters over a `ReportData`
//!   snapshot; byte-pinned vs C captures; compact-rewrite hazard fixed)
//! - `profiles` ← profiles.c    (named profile loader/validator)
//! - `tco`      ← tco.c         (Targeted Congestion Orchestration scenarios)
//! - `nccl`     ← nccl.c        (nccl-tests busbw parsing, subprocess)
//! - `packet`   ← flood.c builders (wire-format frames, checksums)
//! - `engine`   ← flood.c workers/sweep/sniffer (Phase 3, perf-gated)
//! - `tui`      ← tui.c         (Phase 4, ratatui)

/// The TOOL version printed by `--version` (C `BASIDIUM_VERSION`).  Bumped
/// to 3.0.0 at the Phase 5 cutover — the first all-Rust release.  The
/// golden fixtures keep the frozen v2.6.1 C-oracle captures for behavior;
/// `tool_version` in `MANIFEST.json` is informational and not verified.
#[must_use]
pub fn version() -> &'static str {
    "3.0.0"
}

pub mod builders;
pub mod config;
pub mod diff;
pub mod engine;
pub mod json;
pub mod learned;
pub mod live;
pub mod modes;
pub mod nccl;
pub mod nic_stats;
pub mod pcap_ffi;
pub mod pcapfile;
pub mod profiles;
pub mod report;
pub mod rng;
pub mod selftest;
pub mod tco;
pub mod tui;

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_semver() {
        let v = super::version();
        let release = v.split('-').next().unwrap();
        let parts: Vec<&str> = release.split('.').collect();
        assert!(parts.len() == 3, "version {v} release part is not X.Y.Z");
        assert!(
            parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit())),
            "version {v} not numeric"
        );
    }
}

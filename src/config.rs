//! Effective-config snapshot + the `--print-config` renderer.
//!
//! `Config` mirrors the fields `print_effective_config` (basidium.c:153-210)
//! renders and the profile loader mutates.  [`default_config`] replicates
//! the C startup state: memset-0 plus `threads=1`, `pfc_priority=3`,
//! `pfc_quanta=65535` (basidium.c:346-352).
//!
//! Integer fields stay `i32` with C flag semantics (0/1) until the engine
//! phases replace them with enums — the golden contract pins the printed
//! bytes, so keeping the wire types identical avoids translation bugs.

use std::fmt::Write as _;

/// Limits shared with flood.h (kept in sync; asserted by tests).
pub const MAX_THREADS: i32 = 16;
pub const MAX_PACKET_SIZE: i32 = 9216;

#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// IPv4 in network byte order (C `s_addr`).
    pub ip_be: u32,
    /// Mask in HOST order (C stores it host-order at parse time).
    pub mask_host: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub interface: String,
    pub mode: &'static str,
    pub threads: i32,
    pub pps: i32,
    pub count: i32,
    pub packet_size: i32,
    pub session_duration: i32,
    pub vlan_id: i32,
    pub vlan_pcp: i32,
    pub vlan_range_end: i32,
    pub qinq_outer_vid: i32,
    pub pfc_priority: i32,
    pub pfc_quanta: i32,
    pub stealth: i32,
    pub stealth_oui: [u8; 3],
    pub learning: i32,
    pub adaptive: i32,
    pub allow_multicast: i32,
    pub random_client_mac: i32,
    pub verbose: i32,
    /// C `conf.dry_run` (basidium.c:431): build-and-count without TX.
    pub dry_run: i32,
    pub log_file: String,
    pub pcap_out_file: String,
    pub pcap_replay_file: String,
    pub report_path: String,
    /// C distinguishes `report_path = NULL` (unset) from `--report` with no
    /// value (`strdup("")` → auto-named file).  Both print the same in
    /// `--print-config`; only the NULL-ness gates the report write
    /// (basidium.c:887).
    pub report_path_set: bool,
    pub payload_pattern: i32,
    pub burst_count: i32,
    pub burst_gap_ms: i32,
    pub detect_failopen: i32,
    pub nccl: i32,
    /// C `nccl.binary` default (nccl.c:29).  Not printed by
    /// `print_effective_config` — C doesn't print it either.
    pub nccl_binary: String,
    /// C `nccl.args` default (nccl.c:30).
    pub nccl_args: String,
    pub scenario_file: String,
    pub targets: Vec<Target>,
    pub sweep_enabled: i32,
    pub sweep_start: i32,
    pub sweep_end: i32,
    pub sweep_step: i32,
    pub sweep_hold: i32,
    pub stop_on_failopen: i32,
    pub stop_on_degradation_pct: f64,
    pub rng_seed: u64,
    /// C `conf.seed_set`: `--seed` given (else the engine derives entropy).
    pub seed_set: bool,
    pub ndjson: i32,
    pub report_compact: i32,
    pub csv_path: String,
    /// C `conf.tui`: the interactive dashboard (basidium.c:793).  Not
    /// printed by `print_effective_config` — C doesn't print it either.
    pub tui: i32,
}

/// C startup defaults (basidium.c:346-352).
#[must_use]
pub fn default_config() -> Config {
    Config {
        interface: String::new(),
        mode: crate::modes::default(),
        threads: 1,
        pps: 0,
        count: 0,
        packet_size: 0,
        session_duration: 0,
        vlan_id: 0,
        vlan_pcp: 0,
        vlan_range_end: 0,
        qinq_outer_vid: 0,
        pfc_priority: 3,
        pfc_quanta: 0xFFFF,
        stealth: 0,
        stealth_oui: [0, 0, 0],
        learning: 0,
        adaptive: 0,
        allow_multicast: 0,
        random_client_mac: 0,
        verbose: 0,
        dry_run: 0,
        log_file: String::new(),
        pcap_out_file: String::new(),
        pcap_replay_file: String::new(),
        report_path: String::new(),
        report_path_set: false,
        payload_pattern: 0,
        burst_count: 0,
        burst_gap_ms: 0,
        detect_failopen: 0,
        nccl: 0,
        nccl_binary: "/usr/local/bin/all_reduce_perf".to_string(),
        nccl_args: "-b 8 -e 256M -f 2 -g 1".to_string(),
        scenario_file: String::new(),
        targets: Vec::new(),
        sweep_enabled: 0,
        sweep_start: 0,
        sweep_end: 0,
        sweep_step: 0,
        sweep_hold: 0,
        stop_on_failopen: 0,
        stop_on_degradation_pct: 0.0,
        rng_seed: 0,
        seed_set: false,
        ndjson: 0,
        tui: 0,
        report_compact: 0,
        csv_path: String::new(),
    }
}

fn dotted_quad(ip_be: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip_be >> 24) & 0xFF,
        (ip_be >> 16) & 0xFF,
        (ip_be >> 8) & 0xFF,
        ip_be & 0xFF
    )
}

/// Byte-exact port of `print_effective_config` (basidium.c:153-210).
#[must_use]
pub fn render_effective_config(c: &Config) -> String {
    let mut o = String::with_capacity(512);
    let _ = writeln!(o, "# Basidium effective config");
    let _ = writeln!(o, "interface={}", c.interface);
    let _ = writeln!(o, "mode={}", c.mode);
    let _ = writeln!(o, "threads={}", c.threads);
    let _ = writeln!(o, "pps={}", c.pps);
    let _ = writeln!(o, "count={}", c.count);
    let _ = writeln!(o, "packet_size={}", c.packet_size);
    let _ = writeln!(o, "session_duration={}", c.session_duration);
    let _ = writeln!(o, "vlan_id={}", c.vlan_id);
    let _ = writeln!(o, "vlan_pcp={}", c.vlan_pcp);
    let _ = writeln!(o, "vlan_range_end={}", c.vlan_range_end);
    let _ = writeln!(o, "qinq_outer_vid={}", c.qinq_outer_vid);
    let _ = writeln!(o, "pfc_priority={}", c.pfc_priority);
    let _ = writeln!(o, "pfc_quanta={}", c.pfc_quanta);
    let _ = writeln!(o, "stealth={}", c.stealth);
    if c.stealth != 0 {
        let _ = writeln!(
            o,
            "stealth_oui={:02x}:{:02x}:{:02x}",
            c.stealth_oui[0], c.stealth_oui[1], c.stealth_oui[2]
        );
    }
    let _ = writeln!(o, "learning={}", c.learning);
    let _ = writeln!(o, "adaptive={}", c.adaptive);
    let _ = writeln!(o, "allow_multicast={}", c.allow_multicast);
    let _ = writeln!(o, "random_client_mac={}", c.random_client_mac);
    let _ = writeln!(o, "verbose={}", c.verbose);
    let _ = writeln!(o, "log_file={}", c.log_file);
    let _ = writeln!(o, "pcap_out_file={}", c.pcap_out_file);
    let _ = writeln!(o, "pcap_replay_file={}", c.pcap_replay_file);
    let _ = writeln!(o, "report_path={}", c.report_path);
    let _ = writeln!(o, "payload_pattern={}", c.payload_pattern);
    let _ = writeln!(o, "burst_count={}", c.burst_count);
    let _ = writeln!(o, "burst_gap_ms={}", c.burst_gap_ms);
    let _ = writeln!(o, "detect_failopen={}", c.detect_failopen);
    let _ = writeln!(o, "nccl={}", c.nccl);
    let _ = writeln!(o, "scenario_file={}", c.scenario_file);
    let _ = writeln!(o, "target_count={}", c.targets.len());
    for (i, t) in c.targets.iter().enumerate() {
        // C counts leading one-bits of the host-order mask (basidium.c:193-194).
        let prefix = t.mask_host.leading_ones();
        let _ = writeln!(o, "target[{i}]={}/{}", dotted_quad(t.ip_be), prefix);
    }
    let _ = writeln!(o, "sweep_enabled={}", c.sweep_enabled);
    if c.sweep_enabled != 0 {
        let _ = writeln!(o, "sweep_start={}", c.sweep_start);
        let _ = writeln!(o, "sweep_end={}", c.sweep_end);
        let _ = writeln!(o, "sweep_step={}", c.sweep_step);
        let _ = writeln!(o, "sweep_hold={}", c.sweep_hold);
    }
    let _ = writeln!(o, "stop_on_failopen={}", c.stop_on_failopen);
    let _ = writeln!(
        o,
        "stop_on_degradation_pct={:.2}",
        c.stop_on_degradation_pct
    );
    let _ = writeln!(o, "rng_seed={}", c.rng_seed);
    let _ = writeln!(o, "ndjson={}", c.ndjson);
    let _ = writeln!(o, "report_compact={}", c.report_compact);
    let _ = writeln!(o, "csv_path={}", c.csv_path);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_c_startup() {
        let c = default_config();
        assert_eq!(c.threads, 1);
        assert_eq!(c.pfc_priority, 3);
        assert_eq!(c.pfc_quanta, 65535);
        assert_eq!(c.mode, "mac");
        assert!(c.interface.is_empty());
        assert_eq!(c.stealth_oui, [0, 0, 0]);
    }

    #[test]
    fn target_prefix_and_quad() {
        let t = Target {
            ip_be: 0x0A_00_01_02,
            mask_host: 0xFFFF_FF00,
        };
        assert_eq!(dotted_quad(t.ip_be), "10.0.1.2");
        assert_eq!(t.mask_host.leading_ones(), 24);
    }
}

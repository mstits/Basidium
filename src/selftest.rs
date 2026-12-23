//! The built-in validation suite (C `run_selftest`, flood.c:1161-1483) —
//! the same 14 checks over the Rust builders and parsers, with the same
//! byte-exact stdout and the same "FAIL: …" `errx(1)` aborts.

// The suite is a line-for-line port of flood.c's run_selftest: one long
// function so each test sits beside its flood.c line reference, and the
// failure path mirrors C's errx(msg) by value.
#![allow(clippy::too_many_lines, clippy::needless_pass_by_value)]

use std::io::Write as _;

use crate::builders::{
    FloodMode, build_arp, build_dhcp, build_igmp, build_lldp, build_mac, build_nd, build_pfc,
    build_stp, ip_checksum, mode_from_name, probe_signature_for,
};
use crate::config::default_config;
use crate::nccl;
use crate::rng::init_seed;
use crate::tco;

const MAX_PACKET_SIZE: usize = 9216;

fn errx(msg: &str) -> ! {
    eprintln!("basidium: FAIL: {msg}");
    eprintln!("basidium: aborting self-test");
    std::process::exit(1);
}

fn pass(out: &mut Vec<u8>, label: &str) {
    let _ = writeln!(out, "[PASS] {label}");
}

/// Runs all 14 checks; on success prints the pass lines and
/// "All 14 Tests Passed." and returns 0.  Any failure prints
/// `basidium: FAIL: …` on stderr and exits 1 (C's errx contract).
#[must_use]
pub fn run() -> i32 {
    let mut out = Vec::new();
    let _ = writeln!(out, "Running Self-Test Suite...");

    let mut rng = init_seed(42, 0);
    let mut buf = vec![0_u8; MAX_PACKET_SIZE];

    // Test 1: MAC (flood.c:1171-1181)
    buf.fill(0);
    let mut cfg = default_config();
    let len = build_mac(&mut buf, &cfg, &mut rng, probe_signature_for(42));
    if len < 60 {
        errx(&format!("MAC packet too small ({len})"));
    }
    let ethertype = u16::from_be_bytes([buf[12], buf[13]]);
    if ethertype != 0x0800 {
        errx(&format!("MAC ethertype incorrect (0x{ethertype:04x})"));
    }
    if ip_checksum(&buf[14..34]) != 0 {
        errx("MAC IP checksum verification failed");
    }
    pass(&mut out, "MAC Builder (with IP checksum)");

    // Test 2: ARP (flood.c:1183-1190)
    buf.fill(0);
    let len = build_arp(&mut buf, &cfg, &mut rng);
    if len < 42 {
        errx(&format!("ARP packet too small ({len})"));
    }
    if u16::from_be_bytes([buf[12], buf[13]]) != 0x0806 {
        errx("ARP ethertype incorrect");
    }
    // ARP header: htype(2) ptype(2) hlen(1) plen(1) oper(2)…
    let oper = u16::from_be_bytes([buf[20], buf[21]]);
    if oper != 1 {
        errx(&format!("ARP opcode not Request (oper={oper})"));
    }
    pass(&mut out, "ARP Builder");

    // Test 3: DHCP (flood.c:1192-1203)
    buf.fill(0);
    let _ = build_dhcp(&mut buf, &cfg, &mut rng);
    if u16::from_be_bytes([buf[12], buf[13]]) != 0x0800 {
        errx("DHCP ethertype not IP");
    }
    let ip_proto = buf[14 + 9];
    if ip_proto != 17 {
        errx(&format!("DHCP not UDP (proto={ip_proto})"));
    }
    // DHCP payload sits at eth + ip(20) + udp(8); op is its first byte and
    // the magic cookie follows the 236-byte fixed header.
    let dhcp = 14 + 20 + 8;
    if buf[dhcp] != 1 {
        errx(&format!("DHCP op not BootRequest (op={})", buf[dhcp]));
    }
    let cookie = u32::from_be_bytes([
        buf[dhcp + 236],
        buf[dhcp + 237],
        buf[dhcp + 238],
        buf[dhcp + 239],
    ]);
    if cookie != 0x6382_5363 {
        errx(&format!("DHCP cookie invalid (0x{cookie:08x})"));
    }
    pass(&mut out, "DHCP Builder");

    // Test 4: 802.1Q VLAN tagging (flood.c:1205-1225)
    buf.fill(0);
    cfg.vlan_id = 100;
    cfg.vlan_pcp = 5;
    let base_len = build_mac(&mut buf, &cfg, &mut rng, probe_signature_for(42));
    let tpid = u16::from_be_bytes([buf[12], buf[13]]);
    let tci = u16::from_be_bytes([buf[14], buf[15]]);
    let inner = u16::from_be_bytes([buf[16], buf[17]]);
    if tpid != 0x8100 {
        errx(&format!("VLAN TPID incorrect (got 0x{tpid:04x})"));
    }
    if tci != ((5 & 0x7) << 13) | (0x064 & 0x0FFF) {
        errx(&format!("VLAN TCI incorrect (got 0x{tci:04x})"));
    }
    if inner != 0x0800 {
        errx(&format!("VLAN inner EtherType not IP (got 0x{inner:04x})"));
    }
    if base_len < 64 {
        errx(&format!("VLAN-tagged frame too short ({base_len})"));
    }
    cfg.vlan_id = 0;
    cfg.vlan_pcp = 0;
    pass(&mut out, "VLAN Tagging");

    // Test 5: PFC PAUSE frame (flood.c:1227-1257)
    buf.fill(0);
    cfg.pfc_priority = 3;
    cfg.pfc_quanta = 0xFFFF;
    let pfc_len = build_pfc(&mut buf, &cfg, &mut rng);
    if buf[..6] != [0x01, 0x80, 0xC2, 0x00, 0x00, 0x01] {
        errx("PFC destination MAC incorrect");
    }
    let ptype = u16::from_be_bytes([buf[12], buf[13]]);
    if ptype != 0x8808 {
        errx(&format!("PFC EtherType incorrect (got 0x{ptype:04x})"));
    }
    if buf[14] != 0x01 || buf[15] != 0x01 {
        errx(&format!(
            "PFC opcode incorrect ({:02x} {:02x})",
            buf[14], buf[15]
        ));
    }
    let pev = u16::from_be_bytes([buf[16], buf[17]]);
    if pev != 1 << 3 {
        errx(&format!(
            "PFC priority enable vector incorrect (0x{pev:04x})"
        ));
    }
    let quanta = u16::from_be_bytes([buf[18 + 3 * 2], buf[19 + 3 * 2]]);
    if quanta != 0xFFFF {
        errx(&format!(
            "PFC quanta for priority 3 incorrect (0x{quanta:04x})"
        ));
    }
    for (i, pair) in buf[18..18 + 16].chunks_exact(2).enumerate() {
        if i == 3 {
            continue;
        }
        let q = u16::from_be_bytes([pair[0], pair[1]]);
        if q != 0 {
            errx(&format!("PFC quanta for priority {i} should be 0"));
        }
    }
    if pfc_len != 60 {
        errx(&format!("PFC frame length {pfc_len} (expected 60)"));
    }
    cfg.pfc_priority = 0;
    cfg.pfc_quanta = 0;
    pass(&mut out, "PFC Builder");

    // Test 6: IPv6 ND (flood.c:1259-1290)
    buf.fill(0);
    let nd_len = build_nd(&mut buf, &cfg, &mut rng);
    if u16::from_be_bytes([buf[12], buf[13]]) != 0x86DD {
        errx("ND EtherType not IPv6");
    }
    if buf[0] != 0x33 || buf[1] != 0x33 || buf[2] != 0xff {
        errx("ND dst MAC not solicited-node multicast");
    }
    // IPv6 header: version nibble at byte 0 of the payload; next_header at
    // byte 6; dst address at bytes 8..24.
    let ip6 = 14;
    if buf[ip6] >> 4 != 6 {
        errx(&format!("ND IPv6 version not 6 ({})", buf[ip6] >> 4));
    }
    if buf[ip6 + 6] != 58 {
        errx(&format!(
            "ND next_header not ICMPv6 (58, got {})",
            buf[ip6 + 6]
        ));
    }
    let ns_type = buf[ip6 + 40];
    if ns_type != 135 {
        errx(&format!("ND ICMPv6 type not 135 (got {ns_type})"));
    }
    let dst = &buf[ip6 + 24..ip6 + 40];
    let target = &buf[ip6 + 48..ip6 + 64]; // NS: rsv(4) + target(16)
    if dst[0] != 0xff || dst[1] != 0x02 {
        errx(&format!(
            "ND IPv6 dst prefix not ff02:: ({:02x}{:02x})",
            dst[0], dst[1]
        ));
    }
    if dst[11] != 0x01 || dst[12] != 0xff {
        errx(&format!(
            "ND IPv6 dst bytes 11/12 not 0x01/0xff ({:02x}/{:02x})",
            dst[11], dst[12]
        ));
    }
    if dst[13..16] != target[13..16] {
        errx("ND IPv6 dst low 24 bits do not match target's low 24 bits");
    }
    // Ethernet sol-node MAC (33:33:ff:XX:YY:ZZ) mirrors the same low bits.
    if buf[3..6] != target[13..16] {
        errx("ND L2 sol-node MAC does not match target's low 24 bits");
    }
    if nd_len != 86 {
        errx(&format!("ND frame length {nd_len} (expected 86)"));
    }
    pass(&mut out, "ND Builder");

    // Test 7: LLDP (flood.c:1292-1307)
    buf.fill(0);
    let lldp_len = build_lldp(&mut buf, &cfg, &mut rng);
    if buf[..6] != [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E] {
        errx("LLDP dst MAC incorrect");
    }
    if u16::from_be_bytes([buf[12], buf[13]]) != 0x88CC {
        errx("LLDP EtherType incorrect");
    }
    let tlv1 = u16::from_be_bytes([buf[14], buf[15]]);
    if tlv1 >> 9 != 1 {
        errx(&format!(
            "LLDP first TLV not Chassis ID (type {})",
            tlv1 >> 9
        ));
    }
    if lldp_len != 60 {
        errx(&format!("LLDP frame length {lldp_len} (expected 60)"));
    }
    pass(&mut out, "LLDP Builder");

    // Test 8: STP TCN BPDU (flood.c:1309-1325)
    buf.fill(0);
    let stp_len = build_stp(&mut buf, &cfg, &mut rng);
    if buf[..6] != [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00] {
        errx("STP dst MAC incorrect");
    }
    if u16::from_be_bytes([buf[12], buf[13]]) != 7 {
        errx("STP 802.3 length field incorrect");
    }
    let llc = &buf[14..];
    if llc[0] != 0x42 || llc[1] != 0x42 || llc[2] != 0x03 {
        errx("STP LLC header incorrect");
    }
    if llc[6] != 0x80 {
        errx(&format!("STP BPDU type not TCN (0x{:02x})", llc[6]));
    }
    if stp_len != 60 {
        errx(&format!("STP frame length {stp_len} (expected 60)"));
    }
    pass(&mut out, "STP TCN Builder");

    // Test 9: QinQ double-tagging (flood.c:1327-1348)
    buf.fill(0);
    cfg.vlan_id = 100;
    cfg.qinq_outer_vid = 200;
    let qq_len = build_mac(&mut buf, &cfg, &mut rng, probe_signature_for(42));
    let outer_tpid = u16::from_be_bytes([buf[12], buf[13]]);
    let outer_tci = u16::from_be_bytes([buf[14], buf[15]]);
    let inner_tpid = u16::from_be_bytes([buf[16], buf[17]]);
    let inner_tci = u16::from_be_bytes([buf[18], buf[19]]);
    if outer_tpid != 0x88A8 {
        errx(&format!(
            "QinQ outer TPID incorrect (got 0x{outer_tpid:04x})"
        ));
    }
    if outer_tci & 0x0FFF != 200 {
        errx(&format!(
            "QinQ outer VID incorrect (got {})",
            outer_tci & 0x0FFF
        ));
    }
    if inner_tpid != 0x8100 {
        errx(&format!(
            "QinQ inner TPID not 0x8100 (got 0x{inner_tpid:04x})"
        ));
    }
    if inner_tci & 0x0FFF != 100 {
        errx(&format!(
            "QinQ inner VID incorrect (got {})",
            inner_tci & 0x0FFF
        ));
    }
    if qq_len < 68 {
        errx(&format!("QinQ frame too short ({qq_len})"));
    }
    cfg.vlan_id = 0;
    cfg.qinq_outer_vid = 0;
    pass(&mut out, "QinQ Double-Tag");

    // Test 10: IGMP Membership Report (flood.c:1350-1372)
    buf.fill(0);
    let igmp_len = build_igmp(&mut buf, &cfg, &mut rng, probe_signature_for(42));
    if buf[0] != 0x01 || buf[1] != 0x00 || buf[2] != 0x5E {
        errx("IGMP dst MAC not 01:00:5E multicast prefix");
    }
    if u16::from_be_bytes([buf[12], buf[13]]) != 0x0800 {
        errx("IGMP EtherType not IP");
    }
    if buf[14 + 9] != 2 {
        errx(&format!("IGMP IP protocol not 2 ({}),", buf[14 + 9]));
    }
    if buf[14 + 8] != 1 {
        errx(&format!("IGMP IP TTL not 1 ({}),", buf[14 + 8]));
    }
    let igmp = 14 + 20;
    if buf[igmp] != 0x16 {
        errx(&format!(
            "IGMP type not 0x16 (Membership Report v2, got 0x{:02x})",
            buf[igmp]
        ));
    }
    // RFC 2236: the checksum must verify to zero over the 8-byte message.
    if ip_checksum(&buf[igmp..igmp + 8]) != 0 {
        errx("IGMP checksum does not verify");
    }
    if igmp_len != 60 {
        errx(&format!("IGMP frame length {igmp_len} (expected 60)"));
    }
    pass(&mut out, "IGMP Builder (with checksum)");

    // Test 11: payload pattern (flood.c:1374-1384)
    buf.fill(0);
    cfg.packet_size = 128;
    cfg.payload_pattern = 2;
    let pl_len = build_mac(&mut buf, &cfg, &mut rng, probe_signature_for(42));
    if buf[34] != 0xDE || buf[35] != 0xAD || buf[36] != 0xBE || buf[37] != 0xEF {
        errx("payload pattern 0xDEADBEEF not present at offset 34");
    }
    if pl_len != 128 {
        errx(&format!(
            "payload pattern frame length {pl_len} (expected 128)"
        ));
    }
    cfg.packet_size = 0;
    cfg.payload_pattern = 0;
    pass(&mut out, "Payload Pattern");

    // Test 12: IP checksum correctness (flood.c:1386-1397)
    {
        let mut hdr: [u8; 20] = [
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10,
            0x0a, 0x63, 0xac, 0x10, 0x0a, 0x0c,
        ];
        let ck = ip_checksum(&hdr);
        // Rust's ip_checksum sums 16-bit words BIG-endian (C's uses native
        // little-endian loads; the two differ internally but the builders'
        // htons-equivalent store makes the WIRE bytes identical — pinned by
        // the wire fixtures).  The selftest must therefore store the
        // checksum in network order for the round-trip to verify.
        hdr[10..12].copy_from_slice(&ck.to_be_bytes());
        if ip_checksum(&hdr) != 0 {
            errx("IP checksum verification failed on known header");
        }
        pass(&mut out, "IP Checksum");
    }

    // Test 13: TCO scenario parser (flood.c:1399-1456)
    {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("basidium-tco-selftest-{}", std::process::id()));
        if let Err(e) = std::fs::write(
            &path,
            "# header comment\n\nmac  1000  30\npfc  5000  60  nccl\narp   200  15\n",
        ) {
            errx(&format!("TCO could not create temp file: {e}"));
        }
        let loaded = match tco::load(&path.to_string_lossy()) {
            Ok(sc) => sc,
            Err(diag) => {
                let _ = std::fs::remove_file(&path);
                errx(&format!("TCO parser rejected valid scenario: {diag}"));
            }
        };
        let _ = std::fs::remove_file(&path);
        if loaded.steps.len() != 3 {
            errx(&format!(
                "TCO step_count={} (expected 3)",
                loaded.steps.len()
            ));
        }
        let s = &loaded.steps;
        if mode_from_name(s[0].mode) != Some(FloodMode::Mac)
            || s[0].pps != 1000
            || s[0].duration_s != 30
            || s[0].run_nccl
        {
            errx("TCO step 0 fields incorrect");
        }
        if mode_from_name(s[1].mode) != Some(FloodMode::Pfc)
            || s[1].pps != 5000
            || s[1].duration_s != 60
            || !s[1].run_nccl
        {
            errx("TCO step 1 fields incorrect");
        }
        if mode_from_name(s[2].mode) != Some(FloodMode::Arp)
            || s[2].pps != 200
            || s[2].duration_s != 15
        {
            errx("TCO step 2 fields incorrect");
        }

        // Negative: unknown mode must be rejected (stderr suppressed).
        let bad = dir.join(format!("basidium-tco-bad-{}", std::process::id()));
        std::fs::write(&bad, "bogus 1000 10\n").ok();
        // The loader's diagnostics go to stderr (C suppresses them with a
        // freopen dance); the Rust port just checks the outcome.
        let bad_rc = match tco::load(&bad.to_string_lossy()) {
            Ok(_) => 0,
            Err(_) => 1,
        };
        let _ = std::fs::remove_file(&bad);
        if bad_rc == 0 {
            errx("TCO accepted unknown mode");
        }
        pass(&mut out, "TCO Scenario Parser");
    }

    // Test 14: NCCL output parser (flood.c:1458-1479)
    {
        let data = "  33554432  8388608  float  sum  820.5  40.89  76.67  N/A  0\n";
        let Some(r) = nccl::parse_line(data) else {
            errx("NCCL parser rejected valid data line");
        };
        if r.msg_size != 33_554_432 {
            errx(&format!("NCCL msg_size={} (expected 33554432)", r.msg_size));
        }
        if !(40.88..=40.90).contains(&r.alg_bw) {
            errx(&format!("NCCL alg_bw={:.3} (expected ~40.89)", r.alg_bw));
        }
        if !(76.66..=76.68).contains(&r.bus_bw) {
            errx(&format!("NCCL bus_bw={:.3} (expected ~76.67)", r.bus_bw));
        }

        if nccl::parse_line("# size  count  type  redop  time  algbw  busbw\n").is_some() {
            errx("NCCL parser accepted header/comment line");
        }
        if nccl::parse_line("\n").is_some() {
            errx("NCCL parser accepted blank line");
        }
        if nccl::parse_line("   123  456\n").is_some() {
            errx("NCCL parser accepted truncated line");
        }
        pass(&mut out, "NCCL Output Parser");
    }

    let _ = writeln!(out, "All 14 Tests Passed.");
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(&out);
    let _ = lock.flush();
    0
}

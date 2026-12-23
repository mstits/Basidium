//! Port of flood.c's pure frame builders (flood.c:315-728) plus the
//! worker's frame-emission sequence (flood.c:730-860, build side only).
//!
//! PARITY CONTRACT: with `--seed S` the emitted frame bytes are part of the
//! golden contract (`tests/golden/wire/*.bin`, captured from the C oracle);
//! the RNG stream is consumed in exactly C's order, so any reordering or
//! "cleanup" here silently breaks every fixture.  The wire structs are built
//! by explicit byte writes (`to_be_bytes`/`to_le_bytes`) — no `repr(C)`
//! alignment games, no casts that could silently truncate.
//!
//! Documented divergences from C (amendments, not drift):
//! - The learning-aware source-MAC redraw (`is_learned_mac` loop,
//!   flood.c:381-383) reads the sniffer's learned set from `crate::learned`;
//!   with an empty set it performs exactly one draw.
//! - ND neighbor solicitations keep the C zero `ICMPv6` checksum by design
//!   (flood.c:569-571 — audited finding, unchanged in port).
//! - Inject/pcap/threads/rate-limiting are engine concerns (Phase 3);
//!   `emit_frames` reproduces the *build* sequence a single worker executes
//!   for a bounded `--count` run, which is what the wire fixtures pin.
//!
//! C's scanf-era numeric gaps don't apply here: every input field
//! (`packet_size`, VLAN IDs, PFC priority/quanta) is range-validated by the
//! CLI before reaching a builder; the `as` casts below carry that invariant
//! and would be replaced by typed fields in Phase 3.

use crate::config::Config;
use crate::rng::{RngState, init_seed};

/// Byte-count form of flood.h's `MAX_PACKET_SIZE` (config.rs keeps the
/// C-facing `i32` for `--print-config` parity).
const MAX_FRAME: usize = 9216;

pub const ETHERTYPE_IP: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_PAUSE: u16 = 0x8808;
pub const ETHERTYPE_LLDP: u16 = 0x88CC;
pub const ETHERTYPE_QINQ: u16 = 0x88A8;

/// C `flood_mode_t` (flood.h:28-38) — discriminants matter for the
/// dispatch table and the TCO mode-switch logic, so keep this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloodMode {
    Mac,
    Arp,
    Dhcp,
    Pfc,
    Nd,
    Lldp,
    Stp,
    Igmp,
}

/// Port of `mode_from_string` (flood.c:40-60): exact-match on the eight
/// canonical names.
#[must_use]
pub fn mode_from_name(name: &str) -> Option<FloodMode> {
    match name {
        "mac" => Some(FloodMode::Mac),
        "arp" => Some(FloodMode::Arp),
        "dhcp" => Some(FloodMode::Dhcp),
        "pfc" => Some(FloodMode::Pfc),
        "nd" => Some(FloodMode::Nd),
        "lldp" => Some(FloodMode::Lldp),
        "stp" => Some(FloodMode::Stp),
        "igmp" => Some(FloodMode::Igmp),
        _ => None,
    }
}

/// `basidium.c:629-632`: with `--seed S` the probe signature is derived
/// from the seed so MAC-flood IP IDs are deterministic (`0` maps to `1`).
#[must_use]
pub fn probe_signature_for(seed: u64) -> u16 {
    let s = (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) & 0xFFFF) as u16;
    if s == 0 { 1 } else { s }
}

/// Port of `ip_checksum` (flood.c:162-177): 16-bit ones' complement sum
/// with an odd-tail byte and end-around carry.
///
/// # Panics
/// Only if the post-fold sum exceeds `u16`, which the fold loop makes
/// impossible; the `expect` documents the invariant.
#[must_use]
pub fn ip_checksum(data: &[u8]) -> u16 {
    if data.is_empty() {
        return 0; // C early-out: len <= 0 returns 0, not ~0.
    }
    let mut sum = 0u32;
    let mut pairs = data.chunks_exact(2);
    for p in &mut pairs {
        sum += u32::from(u16::from_be_bytes([p[0], p[1]]));
    }
    if let [tail] = pairs.remainder() {
        sum += u32::from(*tail);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // The fold loop guarantees sum < 0x10000 here.
    !u16::try_from(sum).expect("post-fold sum fits u16")
}

fn put_be16(buf: &mut [u8], v: u16) {
    buf[..2].copy_from_slice(&v.to_be_bytes());
}

/// Port of `randomize_mac` (flood.c:181-200).  Draw order: one `rng_rand`
/// in stealth mode, two otherwise — identical to C.
fn randomize_mac(cfg: &Config, rng: &mut RngState) -> [u8; 6] {
    let mut mac = [0u8; 6];
    if cfg.stealth != 0 {
        mac[..3].copy_from_slice(&cfg.stealth_oui);
        let le = rng.next_u32().to_le_bytes();
        mac[3] = le[0];
        mac[4] = le[1];
        mac[5] = le[2];
    } else {
        let r1 = rng.next_u32().to_le_bytes();
        let r2 = rng.next_u32().to_le_bytes();
        mac[0] = r1[0];
        mac[1] = r1[1];
        mac[2] = r1[2];
        mac[3] = r2[0];
        mac[4] = r2[1];
        mac[5] = r2[2];
    }
    if cfg.allow_multicast == 0 {
        mac[0] &= 0xfe; /* enforce unicast */
    }
    mac
}

/// Port of `get_target_ip` (flood.c:221-230), returned as the four wire
/// bytes.  Without `-T` the top octet is forced into 1..223 to stay in
/// routable unicast space; with targets, `rng_rand % count` picks the
/// target and the host-order mask carves the random suffix.
fn get_target_ip_bytes(cfg: &Config, rng: &mut RngState) -> [u8; 4] {
    if cfg.targets.is_empty() {
        let r = rng.next_u32();
        // (uint8_t)(r >> 24) % 223 — the top byte, reduced mod 223.
        let octet0 = 1 + (r.to_be_bytes()[0] % 223);
        let host = (u32::from(octet0) << 24) | (r & 0x00FF_FFFF);
        host.to_be_bytes()
    } else {
        let idx = (rng.next_u32() as usize) % cfg.targets.len();
        let t = &cfg.targets[idx];
        let suffix = rng.next_u32() & !t.mask_host;
        // config.rs stores `ip_be` as the big-endian octet number (i.e. the
        // host-order value `dotted_quad` prints directly), so the wire bytes
        // are simply its big-endian encoding with the random host suffix.
        (t.ip_be | suffix).to_be_bytes()
    }
}

/// Port of `vlan_tag_frame` (flood.c:315-336): insert an 802.1Q tag after
/// the eth header.  Consumes one RNG draw only when a VLAN range is active.
fn vlan_tag_frame(buf: &mut [u8], len: &mut usize, cfg: &Config, rng: &mut RngState) {
    if cfg.vlan_id == 0 || *len + 4 > MAX_FRAME {
        return;
    }
    buf.copy_within(12..*len, 16);
    put_be16(&mut buf[12..14], ETHERTYPE_VLAN);
    let vid = if cfg.vlan_range_end > cfg.vlan_id {
        // i32 arithmetic is positive here (validated range), so the usize
        // modulo matches C's `rng_rand % (end - id + 1)`.
        let span = u32::try_from(cfg.vlan_range_end - cfg.vlan_id + 1)
            .expect("CLI validates vlan-range to 1..=4094");
        let draw = i32::try_from(rng.next_u32() % span).expect("draw < span <= 4094");
        cfg.vlan_id + draw
    } else {
        cfg.vlan_id
    };
    let tci = u16::try_from(((cfg.vlan_pcp & 0x7) << 13) | (vid & 0x0FFF))
        .expect("pcp<=7 and vid<=4095 make the TCI fit u16");
    put_be16(&mut buf[14..16], tci);
    *len += 4;
}

/// Port of `qinq_tag_frame` (flood.c:338-351): insert the 802.1ad outer
/// tag in front of any 802.1Q tag.  Consumes no RNG.
fn qinq_tag_frame(buf: &mut [u8], len: &mut usize, cfg: &Config) {
    if cfg.qinq_outer_vid == 0 || *len + 4 > MAX_FRAME {
        return;
    }
    buf.copy_within(12..*len, 16);
    put_be16(&mut buf[12..14], ETHERTYPE_QINQ);
    let tci = u16::try_from(cfg.qinq_outer_vid & 0x0FFF).expect("CLI validates --qinq to 1..=4094");
    put_be16(&mut buf[14..16], tci);
    *len += 4;
}

/// Port of `apply_payload_pattern` (flood.c:355-373).
fn apply_payload_pattern(buf: &mut [u8], hdr_end: usize, frame_len: usize, pattern: i32) {
    if frame_len <= hdr_end {
        return;
    }
    match pattern {
        1 => buf[hdr_end..frame_len].fill(0xFF),
        2 => {
            const DEAD: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
            for (i, b) in buf[hdr_end..frame_len].iter_mut().enumerate() {
                *b = DEAD[i & 3];
            }
        }
        3 => {
            for (i, b) in buf[hdr_end..frame_len].iter_mut().enumerate() {
                *b = i.to_le_bytes()[0]; // (uint8_t)(i - hdr_end), wraps at 256 like C
            }
        }
        _ => {}
    }
}

/// IPv4 header over `buf[ip]..ip+20` — shared field layout for the IP
/// builders (`struct ip` at flood.c:388).
struct Ipv4<'a>(&'a mut [u8]);

impl Ipv4<'_> {
    fn init(&mut self, total_len: u16, id: u16, ttl: u8, proto: u8, tos: u8) {
        self.0[14] = 0x45; // version 4, IHL 5
        self.0[15] = tos;
        put_be16(&mut self.0[16..18], total_len);
        put_be16(&mut self.0[18..20], id);
        self.0[22] = ttl;
        self.0[23] = proto;
    }
    fn set_addrs(&mut self, src: [u8; 4], dst: [u8; 4]) {
        self.0[26..30].copy_from_slice(&src);
        self.0[30..34].copy_from_slice(&dst);
    }
    /// Zero-then-checksum (flood.c:409-410).
    fn seal(&mut self) {
        put_be16(&mut self.0[24..26], 0);
        let sum = ip_checksum(&self.0[14..34]);
        put_be16(&mut self.0[24..26], sum);
    }
}

/// Port of `build_packet_mac` (flood.c:377-418).
///
/// # Panics
/// Only via the range-checked conversions above, which the CLI's
/// validation makes impossible.
pub fn build_mac(buf: &mut [u8], cfg: &Config, rng: &mut RngState, probe: u16) -> usize {
    // flood.c:381-383: learning-aware redraw — the MAC builder is the only
    // one that avoids spoofing a source the sniffer observed; the fast
    // path is excluded via fast_mac_eligible.
    let mut src = randomize_mac(cfg, rng);
    while cfg.learning != 0 && crate::learned::is_learned(&src) {
        src = randomize_mac(cfg, rng);
    }
    let dst = randomize_mac(cfg, rng);
    buf[..6].copy_from_slice(&dst);
    buf[6..12].copy_from_slice(&src);
    put_be16(&mut buf[12..14], ETHERTYPE_IP);

    let mut frame_len = if cfg.packet_size > 60 {
        usize::try_from(cfg.packet_size).expect("CLI validates -J to 60..=9216")
    } else {
        60
    };
    // Reserve room for the VLAN/QinQ tags so they are never silently
    // dropped by the per-tag guard (flood.c:394-396).
    let tag_overhead = usize::from(cfg.vlan_id != 0) * 4 + usize::from(cfg.qinq_outer_vid != 0) * 4;
    if frame_len > MAX_FRAME - tag_overhead {
        frame_len = MAX_FRAME - tag_overhead;
    }

    let mut ip = Ipv4(buf);
    let ip_len = u16::try_from(frame_len - 14).expect("frame <= 9216");
    ip.init(ip_len, probe, 64, 0, 0);
    let src_ip = get_target_ip_bytes(cfg, rng);
    let dst_ip = get_target_ip_bytes(cfg, rng);
    ip.set_addrs(src_ip, dst_ip);
    ip.seal();

    apply_payload_pattern(buf, 34, frame_len, cfg.payload_pattern);
    vlan_tag_frame(buf, &mut frame_len, cfg, rng);
    qinq_tag_frame(buf, &mut frame_len, cfg);
    frame_len
}

/// Port of `build_packet_arp` (flood.c:420-450).
pub fn build_arp(buf: &mut [u8], cfg: &Config, rng: &mut RngState) -> usize {
    let mac = randomize_mac(cfg, rng);
    buf[..6].copy_from_slice(&[0xFF; 6]);
    buf[6..12].copy_from_slice(&mac);
    put_be16(&mut buf[12..14], ETHERTYPE_ARP);

    put_be16(&mut buf[14..16], 1); // htype
    put_be16(&mut buf[16..18], ETHERTYPE_IP); // ptype
    buf[18] = 6; // hlen
    buf[19] = 4; // plen
    put_be16(&mut buf[20..22], 1); // oper = request
    buf[22..28].copy_from_slice(&mac); // sha
    buf[28..32].copy_from_slice(&get_target_ip_bytes(cfg, rng)); // spa
    buf[32..38].copy_from_slice(&[0; 6]); // tha
    buf[38..42].copy_from_slice(&get_target_ip_bytes(cfg, rng)); // tpa

    let mut len = 42;
    buf[len..60].fill(0); // pad to the 60-byte Ethernet minimum
    len = 60;
    vlan_tag_frame(buf, &mut len, cfg, rng);
    qinq_tag_frame(buf, &mut len, cfg);
    len
}

/// Port of `build_packet_dhcp` (flood.c:452-512).
pub fn build_dhcp(buf: &mut [u8], cfg: &Config, rng: &mut RngState) -> usize {
    let mac = randomize_mac(cfg, rng);
    buf[..6].copy_from_slice(&[0xFF; 6]);
    buf[6..12].copy_from_slice(&mac);
    put_be16(&mut buf[12..14], ETHERTYPE_IP);

    let mut ip = Ipv4(buf);
    ip.init(20 + 8 + 548, 0, 64, 17, 0);
    ip.set_addrs([0, 0, 0, 0], [0xFF, 0xFF, 0xFF, 0xFF]);
    ip.seal();

    put_be16(&mut buf[34..36], 68); // udp src
    put_be16(&mut buf[36..38], 67); // udp dst
    put_be16(&mut buf[38..40], 8 + 548); // udp len
    put_be16(&mut buf[40..42], 0); // udp checksum (0 = unused for IPv4)

    let d = 42; // DHCP payload offset
    buf[d] = 1; // op = BOOTREQUEST
    buf[d + 1] = 1; // htype = ethernet
    buf[d + 2] = 6; // hlen
    put_be32(&mut buf[d + 4..d + 8], rng.next_u32()); // xid
    if cfg.random_client_mac != 0 {
        let r1 = rng.next_u32().to_le_bytes();
        let r2 = rng.next_u32().to_le_bytes();
        buf[d + 28..d + 34].copy_from_slice(&[r1[0], r1[1], r1[2], r2[0], r2[1], r2[2]]);
    } else {
        buf[d + 28..d + 34].copy_from_slice(&mac);
    }
    put_be32(&mut buf[d + 236..d + 240], 0x6382_5363); // magic cookie
    buf[d + 240] = 53; // option: DHCP message type
    buf[d + 241] = 1;
    buf[d + 242] = 1; // DISCOVER
    buf[d + 243] = 255; // end option

    let mut len = 590;
    vlan_tag_frame(buf, &mut len, cfg, rng);
    qinq_tag_frame(buf, &mut len, cfg);
    len
}

fn put_be32(buf: &mut [u8], v: u32) {
    buf[..4].copy_from_slice(&v.to_be_bytes());
}

/// Port of `build_packet_nd` (flood.c:514-580).  Returns 86 bytes; no
/// VLAN/QinQ tagging, no payload pattern, no minimum-length padding.
pub fn build_nd(buf: &mut [u8], cfg: &Config, rng: &mut RngState) -> usize {
    let src_mac = randomize_mac(cfg, rng);
    let mut target_ip6 = [0u8; 16];
    for chunk in target_ip6.chunks_exact_mut(4) {
        // C memcpy()s the u32 in host byte order (little-endian here).
        chunk.copy_from_slice(&rng.next_u32().to_le_bytes());
    }

    buf[0] = 0x33;
    buf[1] = 0x33;
    buf[2] = 0xff;
    buf[3] = target_ip6[13];
    buf[4] = target_ip6[14];
    buf[5] = target_ip6[15];
    buf[6..12].copy_from_slice(&src_mac);
    put_be16(&mut buf[12..14], 0x86DD); // IPv6

    buf[14] = 0x60; // version 6, traffic class 0
    put_be16(&mut buf[18..20], 32); // payload_len = sizeof(icmpv6_ns_pkt)
    buf[20] = 58; // next header = ICMPv6
    buf[21] = 255; // hop limit
    // fe80::/64 + EUI-64 interface identifier (U/L bit flipped).
    buf[22] = 0xfe;
    buf[23] = 0x80;
    buf[30] = src_mac[0] ^ 0x02;
    buf[31] = src_mac[1];
    buf[32] = src_mac[2];
    buf[33] = 0xff;
    buf[34] = 0xfe;
    buf[35] = src_mac[3];
    buf[36] = src_mac[4];
    buf[37] = src_mac[5];
    // RFC 4291 §2.7.1 solicited-node multicast (flood.c:551-563).
    buf[38] = 0xff;
    buf[39] = 0x02;
    buf[49] = 0x01;
    buf[50] = 0xff;
    buf[51] = target_ip6[13];
    buf[52] = target_ip6[14];
    buf[53] = target_ip6[15];

    let ns = 54; // ICMPv6 NS offset
    buf[ns] = 135; // type = Neighbor Solicitation
    buf[ns + 1] = 0; // code
    put_be16(&mut buf[ns + 2..ns + 4], 0); // checksum: zero by design
    buf[ns + 8..ns + 24].copy_from_slice(&target_ip6);
    buf[ns + 24] = 1; // opt type = Source Link-Layer Address
    buf[ns + 25] = 1; // opt len (units of 8 bytes)
    buf[ns + 26..ns + 32].copy_from_slice(&src_mac);

    14 + 40 + 32
}

/// Port of `build_packet_igmp` (flood.c:582-629), including the v2.6.1
/// fix: the IGMP membership-report checksum is computed (RFC 2236 §2.3).
pub fn build_igmp(buf: &mut [u8], cfg: &Config, rng: &mut RngState, probe: u16) -> usize {
    let group_h = 0xE000_0000 | (rng.next_u32() & 0x0FFF_FFFF);
    let group_be = group_h.to_be_bytes();

    let src = randomize_mac(cfg, rng);
    buf[0] = 0x01;
    buf[1] = 0x00;
    buf[2] = 0x5E;
    buf[3] = group_h.to_be_bytes()[1] & 0x7F;
    buf[4] = group_h.to_be_bytes()[2];
    buf[5] = group_h.to_be_bytes()[3];
    buf[6..12].copy_from_slice(&src);
    put_be16(&mut buf[12..14], ETHERTYPE_IP);

    let mut ip = Ipv4(buf);
    ip.init(20 + 8, probe, 1, 2, 0xC0);
    let src_ip = get_target_ip_bytes(cfg, rng);
    ip.set_addrs(src_ip, group_be);
    ip.seal();

    let g = 34;
    buf[g] = 0x16; // type = membership report (v2)
    buf[g + 1] = 0; // max response time
    put_be16(&mut buf[g + 2..g + 4], 0);
    buf[g + 4..g + 8].copy_from_slice(&group_be);
    let sum = ip_checksum(&buf[g..g + 8]);
    put_be16(&mut buf[g + 2..g + 4], sum);

    let mut len = 42;
    buf[len..60].fill(0);
    len = 60;
    vlan_tag_frame(buf, &mut len, cfg, rng);
    qinq_tag_frame(buf, &mut len, cfg);
    len
}

/// Port of `build_packet_lldp` (flood.c:631-666).  No VLAN/QinQ tagging.
pub fn build_lldp(buf: &mut [u8], cfg: &Config, rng: &mut RngState) -> usize {
    const LLDP_DST: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E];
    let src = randomize_mac(cfg, rng);
    buf[..6].copy_from_slice(&LLDP_DST);
    buf[6..12].copy_from_slice(&src);
    put_be16(&mut buf[12..14], ETHERTYPE_LLDP);

    let p = 14;
    let mut off = p;
    // Chassis ID: type 1, len 7, subtype 4 (MAC address), 6-byte MAC.
    put_be16(&mut buf[off..off + 2], (1 << 9) | 7);
    off += 2;
    buf[off] = 4;
    off += 1;
    buf[off..off + 6].copy_from_slice(&src);
    off += 6;
    // Port ID: type 2, len 6, subtype 7 (locally assigned), "port1".
    put_be16(&mut buf[off..off + 2], (2 << 9) | 6);
    off += 2;
    buf[off] = 7;
    off += 1;
    buf[off..off + 5].copy_from_slice(b"port1");
    off += 5;
    // TTL: type 3, len 2, 120 seconds.
    put_be16(&mut buf[off..off + 2], (3 << 9) | 2);
    off += 2;
    put_be16(&mut buf[off..off + 2], 120);
    off += 2;
    // END of LLDPDU.
    put_be16(&mut buf[off..off + 2], 0);
    off += 2;

    let len = off;
    buf[len..60].fill(0);
    60
}

/// Port of `build_packet_stp` (flood.c:668-687).  Ethertype field carries
/// the 802.3 LLC length (7); source MAC is forced unicast regardless of
/// `allow_multicast`.  No VLAN/QinQ tagging.
pub fn build_stp(buf: &mut [u8], cfg: &Config, rng: &mut RngState) -> usize {
    const STP_DST: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00];
    let mut src = randomize_mac(cfg, rng);
    src[0] &= 0xfe;
    buf[..6].copy_from_slice(&STP_DST);
    buf[6..12].copy_from_slice(&src);
    put_be16(&mut buf[12..14], 7);

    let p = 14;
    buf[p..p + 7].copy_from_slice(&[0x42, 0x42, 0x03, 0x00, 0x00, 0x00, 0x80]);
    buf[p + 7..60].fill(0);
    60
}

/// Port of `build_packet_pfc` (flood.c:689-713).  No VLAN/QinQ tagging.
///
/// # Panics
/// Only via the range-checked conversions below, which the CLI's
/// validation makes impossible.
pub fn build_pfc(buf: &mut [u8], cfg: &Config, rng: &mut RngState) -> usize {
    const PFC_DST: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x01];
    let src = randomize_mac(cfg, rng);
    buf[..6].copy_from_slice(&PFC_DST);
    buf[6..12].copy_from_slice(&src);
    put_be16(&mut buf[12..14], ETHERTYPE_PAUSE);

    let p = 14;
    buf[p] = 0x01; // subtype = PFC
    buf[p + 1] = 0x01; // length/type = 1
    let pev = 1u16 << (cfg.pfc_priority & 0x7);
    put_be16(&mut buf[p + 2..p + 4], pev);
    buf[p + 4..p + 20].fill(0); // 8 quanta slots, all zero first
    // CLI validates quanta to 0..=65535, so the cast is lossless.
    let q = u16::try_from(cfg.pfc_quanta).expect("CLI clamps quanta to 0..=65535");
    let slot = p + 4 + usize::try_from(cfg.pfc_priority & 0x7).expect("0..=7") * 2;
    put_be16(&mut buf[slot..slot + 2], q);

    buf[p + 20..60].fill(0);
    60
}

/// Port of `build_for_mode` (flood.c:717-728).
#[must_use]
pub fn build_for_mode(
    buf: &mut [u8],
    cfg: &Config,
    rng: &mut RngState,
    mode: FloodMode,
    probe: u16,
) -> usize {
    match mode {
        FloodMode::Arp => build_arp(buf, cfg, rng),
        FloodMode::Dhcp => build_dhcp(buf, cfg, rng),
        FloodMode::Pfc => build_pfc(buf, cfg, rng),
        FloodMode::Nd => build_nd(buf, cfg, rng),
        FloodMode::Lldp => build_lldp(buf, cfg, rng),
        FloodMode::Stp => build_stp(buf, cfg, rng),
        FloodMode::Igmp => build_igmp(buf, cfg, rng, probe),
        FloodMode::Mac => build_mac(buf, cfg, rng, probe),
    }
}

/// Fast-path eligibility (flood.c:766-773): plain MAC flood with a fixed
/// template — no scenario, learning, stealth, targeting, or VLAN range.
#[must_use]
fn fast_mac_eligible(cfg: &Config) -> bool {
    cfg.scenario_file.is_empty()
        && cfg.learning == 0
        && cfg.stealth == 0
        && cfg.targets.is_empty()
        && cfg.vlan_range_end <= cfg.vlan_id
}

/// Port of the worker loop's build side (flood.c:791-860) for a bounded
/// run: exactly `count` frames, replicating C's template-then-overwrite
/// fast path and the memset-on-mode-switch hygiene.  `probe` is the
/// fail-open probe signature (`probe_signature_for(seed)` under `--seed`).
///
/// # Panics
/// Panics if `learning` is set (needs the Phase 3 sniffer) or `count` is 0
/// (C would run forever; the golden fixtures are all bounded).
#[must_use]
pub fn emit_frames(
    cfg: &Config,
    seed: u64,
    thread_id: i32,
    count: usize,
    probe: u16,
) -> Vec<Vec<u8>> {
    assert!(count > 0, "emit_frames is for bounded runs (count > 0)");
    let mut rng = init_seed(seed, thread_id);
    emit_frames_with(cfg, &mut rng, probe, count)
}

/// Streaming variant: `rng` continues across calls so the engine's
/// per-tick batches draw one continuous worker stream (C's worker inits
/// its RNG once and builds every frame from it).
///
/// # Panics
///
/// Never for `count == 0` (returns an empty batch).
pub fn emit_frames_with(
    cfg: &Config,
    rng: &mut RngState,
    probe: u16,
    count: usize,
) -> Vec<Vec<u8>> {
    if count == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; MAX_FRAME];
    let mut cur_mode: Option<FloodMode> = None;
    let mut len = 0usize;
    let mut out = Vec::with_capacity(count);

    for _ in 0..count {
        let live = mode_from_name(cfg.mode).expect("CLI-validated mode");
        if Some(live) != cur_mode {
            buf.fill(0);
            cur_mode = Some(live);
            // Template build: consumes RNG and fixes `len` for the fast path.
            len = build_for_mode(&mut buf, cfg, rng, live, probe);
        }
        if fast_mac_eligible(cfg) && cur_mode == Some(FloodMode::Mac) {
            // flood.c:810-831: r1 drives the SOURCE MAC (buf[6..12]), r2 the
            // DEST MAC (buf[0..6]); each masked to unicast independently.
            let r1 = rng.next_u64().to_le_bytes();
            let r2 = rng.next_u64().to_le_bytes();
            let mut src6 = [r1[0], r1[1], r1[2], r1[3], r1[4], r1[5]];
            let mut dst6 = [r2[0], r2[1], r2[2], r2[3], r2[4], r2[5]];
            if cfg.allow_multicast == 0 {
                src6[0] &= 0xfe;
                dst6[0] &= 0xfe;
            }
            buf[6..12].copy_from_slice(&src6);
            buf[..6].copy_from_slice(&dst6);
        } else {
            len = build_for_mode(&mut buf, cfg, rng, live, probe);
        }
        out.push(buf[..len].to_vec());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Target, default_config};

    fn cfg(mode: &'static str) -> Config {
        let mut c = default_config();
        c.mode = mode;
        c
    }

    #[test]
    fn ip_checksum_known_vectors() {
        // Sum 0x0001 → ~1 = 0xFFFE.
        assert_eq!(
            ip_checksum(&[0x00, 0x01]).to_be_bytes(),
            0xFFFEu16.to_be_bytes()
        );
        // Sum 0xFFFF does not fold further (carry is 0).
        assert_eq!(
            ip_checksum(&[0xFF, 0xFF]).to_be_bytes(),
            0x0000u16.to_be_bytes()
        );
        // Odd tail: RFC 1071 pads with a zero byte, same as C's `p[i]` add.
        assert_eq!(ip_checksum(&[0x01]).to_be_bytes(), 0xFFFEu16.to_be_bytes());
        assert_eq!(
            ip_checksum(&[0x01, 0x02, 0x03]).to_be_bytes(),
            0xFEFAu16.to_be_bytes()
        );
        // Empty input returns 0 like C's early-out.
        assert_eq!(ip_checksum(&[]).to_be_bytes(), 0x0000u16.to_be_bytes());
    }

    #[test]
    fn probe_signature_matches_c_derivation() {
        // (42 * 0x9E3779B97F4A7C15) & 0xFFFF == 0x5B72 (basidium.c:629-632).
        assert_eq!(probe_signature_for(42), 0x5B72);
        // Seed 0 maps the wrapped zero to 1.
        assert_eq!(
            probe_signature_for(0x9E37_79B9_7F4A_7C15_u64.wrapping_mul(0x1_0000)),
            1
        );
    }

    #[test]
    fn mode_names_map_exactly() {
        for (name, want) in [
            ("mac", FloodMode::Mac),
            ("arp", FloodMode::Arp),
            ("dhcp", FloodMode::Dhcp),
            ("pfc", FloodMode::Pfc),
            ("nd", FloodMode::Nd),
            ("lldp", FloodMode::Lldp),
            ("stp", FloodMode::Stp),
            ("igmp", FloodMode::Igmp),
        ] {
            assert_eq!(mode_from_name(name), Some(want));
        }
        assert_eq!(mode_from_name("MAC"), None);
        assert_eq!(mode_from_name("mac "), None);
        assert_eq!(mode_from_name(""), None);
    }

    #[test]
    fn frame_lengths_match_c() {
        let mut rng = init_seed(42, 0);
        let probe = probe_signature_for(42);
        let mut buf = vec![0u8; MAX_FRAME];

        assert_eq!(build_mac(&mut buf, &cfg("mac"), &mut rng, probe), 60);
        let j = cfg("mac");
        let mut j = j;
        j.packet_size = 9216;
        assert_eq!(build_mac(&mut buf, &j, &mut rng, probe), 9216);
        assert_eq!(build_arp(&mut buf, &cfg("arp"), &mut rng), 60);
        assert_eq!(build_dhcp(&mut buf, &cfg("dhcp"), &mut rng), 590);
        assert_eq!(build_nd(&mut buf, &cfg("nd"), &mut rng), 86);
        assert_eq!(build_lldp(&mut buf, &cfg("lldp"), &mut rng), 60);
        assert_eq!(build_stp(&mut buf, &cfg("stp"), &mut rng), 60);
        assert_eq!(build_pfc(&mut buf, &cfg("pfc"), &mut rng), 60);
        assert_eq!(build_igmp(&mut buf, &cfg("igmp"), &mut rng, probe), 60);
    }

    #[test]
    fn vlan_grows_and_jumbo_guard_caps() {
        let mut rng = init_seed(42, 0);
        let probe = probe_signature_for(42);
        let mut buf = vec![0u8; MAX_FRAME];

        let mut c = cfg("mac");
        c.vlan_id = 100;
        c.vlan_pcp = 5;
        assert_eq!(build_mac(&mut buf, &c, &mut rng, probe), 64);

        let mut c = cfg("mac");
        c.packet_size = 9216;
        c.vlan_id = 100;
        c.qinq_outer_vid = 200;
        // Template caps at MAX-8 so both tags fit: 9208 + 4 + 4 = 9216.
        assert_eq!(build_mac(&mut buf, &c, &mut rng, probe), 9216);
    }

    #[test]
    fn igmp_checksum_is_computed_rfc2236() {
        // v2.6.1 regression: an all-zero checksum would make RFC-compliant
        // snoopers drop every report.
        let mut rng = init_seed(42, 0);
        let mut buf = vec![0u8; MAX_FRAME];
        build_igmp(&mut buf, &cfg("igmp"), &mut rng, probe_signature_for(42));
        let sum = u16::from_be_bytes([buf[36], buf[37]]);
        assert_ne!(sum, 0, "igmp frame: {:02x?}", &buf[..42]);
        // Recompute over the message with the checksum field zeroed and
        // compare with the value the builder embedded.
        let msg0 = [
            buf[34], buf[35], buf[36], buf[37], buf[38], buf[39], buf[40], buf[41],
        ];
        let expect = u16::from_be_bytes([msg0[2], msg0[3]]);
        let mut msg = msg0;
        msg[2] = 0;
        msg[3] = 0;
        assert_eq!(ip_checksum(&msg), expect);
    }

    #[test]
    fn nd_checksum_is_zero_by_design() {
        let mut rng = init_seed(42, 0);
        let mut buf = vec![0u8; MAX_FRAME];
        build_nd(&mut buf, &cfg("nd"), &mut rng);
        assert_eq!(&buf[56..58], &[0, 0]); // ICMPv6 checksum stays 0
    }

    fn targets_fixture() -> Vec<Target> {
        vec![
            Target {
                ip_be: u32::from_be_bytes([10, 0, 0, 0]),
                mask_host: 0xFFFF_FF00, // /24
            },
            Target {
                ip_be: u32::from_be_bytes([192, 168, 1, 0]),
                mask_host: 0xFFFF_FFF0,
            },
        ]
    }

    /// The 18 golden wire cases (tests/golden/wire/*.bin, captured from
    /// the C oracle with `--seed 42`, single thread).  Any byte difference
    /// is a port bug — do not regenerate the fixtures to make this pass.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn wire_fixtures_are_byte_exact() {
        let seed = 42u64;
        let probe = probe_signature_for(seed);

        let mut jumbo = cfg("mac");
        jumbo.packet_size = 9216;
        let mut vlan = cfg("mac");
        vlan.vlan_id = 100;
        vlan.vlan_pcp = 5;
        let mut qinq = cfg("mac");
        qinq.vlan_id = 100;
        qinq.qinq_outer_vid = 200;
        let mut guard = cfg("mac");
        guard.packet_size = 9216;
        guard.vlan_id = 100;
        guard.qinq_outer_vid = 200;
        let mut dead = cfg("mac");
        dead.payload_pattern = 2;
        let mut incr = cfg("mac");
        incr.payload_pattern = 3;
        let mut stealth = cfg("mac");
        stealth.stealth = 1;
        stealth.stealth_oui = [0x00, 0x11, 0x22];
        let mut targets = cfg("mac");
        targets.targets = targets_fixture();
        let mut rchaddr = cfg("dhcp");
        rchaddr.random_client_mac = 1;
        let mut pfc5 = cfg("pfc");
        pfc5.pfc_priority = 5;
        pfc5.pfc_quanta = 123;

        let cases: &[(&str, &Config, usize, &[u8])] = &[
            (
                "pcap-mac",
                &cfg("mac"),
                64,
                include_bytes!("../tests/golden/wire/pcap-mac.bin"),
            ),
            (
                "pcap-mac-jumbo",
                &jumbo,
                8,
                include_bytes!("../tests/golden/wire/pcap-mac-jumbo.bin"),
            ),
            (
                "pcap-mac-vlan",
                &vlan,
                16,
                include_bytes!("../tests/golden/wire/pcap-mac-vlan.bin"),
            ),
            (
                "pcap-mac-qinq",
                &qinq,
                16,
                include_bytes!("../tests/golden/wire/pcap-mac-qinq.bin"),
            ),
            (
                "pcap-mac-qinq-jumbo-guard",
                &guard,
                1,
                include_bytes!("../tests/golden/wire/pcap-mac-qinq-jumbo-guard.bin"),
            ),
            (
                "pcap-mac-payload-dead",
                &dead,
                8,
                include_bytes!("../tests/golden/wire/pcap-mac-payload-dead.bin"),
            ),
            (
                "pcap-mac-payload-incr",
                &incr,
                8,
                include_bytes!("../tests/golden/wire/pcap-mac-payload-incr.bin"),
            ),
            (
                "pcap-mac-stealth",
                &stealth,
                16,
                include_bytes!("../tests/golden/wire/pcap-mac-stealth.bin"),
            ),
            (
                "pcap-mac-targets",
                &targets,
                16,
                include_bytes!("../tests/golden/wire/pcap-mac-targets.bin"),
            ),
            (
                "pcap-arp",
                &cfg("arp"),
                32,
                include_bytes!("../tests/golden/wire/pcap-arp.bin"),
            ),
            (
                "pcap-dhcp",
                &cfg("dhcp"),
                16,
                include_bytes!("../tests/golden/wire/pcap-dhcp.bin"),
            ),
            (
                "pcap-dhcp-random-chaddr",
                &rchaddr,
                16,
                include_bytes!("../tests/golden/wire/pcap-dhcp-random-chaddr.bin"),
            ),
            (
                "pcap-pfc",
                &cfg("pfc"),
                8,
                include_bytes!("../tests/golden/wire/pcap-pfc.bin"),
            ),
            (
                "pcap-pfc-p5",
                &pfc5,
                8,
                include_bytes!("../tests/golden/wire/pcap-pfc-p5.bin"),
            ),
            (
                "pcap-nd",
                &cfg("nd"),
                16,
                include_bytes!("../tests/golden/wire/pcap-nd.bin"),
            ),
            (
                "pcap-lldp",
                &cfg("lldp"),
                16,
                include_bytes!("../tests/golden/wire/pcap-lldp.bin"),
            ),
            (
                "pcap-stp",
                &cfg("stp"),
                16,
                include_bytes!("../tests/golden/wire/pcap-stp.bin"),
            ),
            (
                "pcap-igmp",
                &cfg("igmp"),
                16,
                include_bytes!("../tests/golden/wire/pcap-igmp.bin"),
            ),
        ];

        for &(id, c, count, fixture) in cases {
            let frames = emit_frames(c, seed, 0, count, probe);
            let joined: Vec<u8> = frames.concat();
            assert_eq!(joined.len(), fixture.len(), "{id}: total length");
            if joined.as_slice() != fixture {
                // Frame-indexed diagnostic: first differing byte with context.
                let mut flat = 0usize;
                for (fi, frame) in frames.iter().enumerate() {
                    let base = fixture.len().min(flat);
                    let _ = base;
                    for (bi, b) in frame.iter().enumerate() {
                        if flat + bi >= fixture.len() || fixture[flat + bi] != *b {
                            let ctx = |s: &[u8]| {
                                s.iter()
                                    .map(|x| format!("{x:02x}"))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            };
                            let fs = flat + bi;
                            panic!(
                                "{id}: frame {fi} byte {bi} differs: rust={} c={} rust[{bi}..+16]={}",
                                b,
                                fixture.get(fs).map_or("EOF".into(), |v| format!("{v:02x}")),
                                ctx(&frame[bi.saturating_sub(8)..(bi + 16).min(frame.len())])
                            );
                        }
                    }
                    flat += frame.len();
                }
                panic!("{id}: length equal but no byte diff found — bug in the diff code");
            }
        }
    }

    #[test]
    fn emit_frames_learning_and_zero_count() {
        // flood.c:381-383: learning switches the MAC builder off the fast
        // path (fast_mac_eligible excludes learning), so the stream differs
        // from the plain draw even with an empty learned ring — lengths
        // stay identical.
        let plain = emit_frames(&cfg("mac"), 42, 0, 4, 1);
        let mut c = cfg("mac");
        c.learning = 1;
        let learned = emit_frames(&c, 42, 0, 4, 1);
        assert_eq!(plain.len(), learned.len());
        assert_eq!(
            plain.iter().map(Vec::len).sum::<usize>(),
            learned.iter().map(Vec::len).sum::<usize>()
        );
        // `count == 0` still refuses (C would run forever; fixtures are
        // bounded).
        assert!(std::panic::catch_unwind(|| emit_frames(&cfg("mac"), 42, 0, 0, 1)).is_err());
    }

    #[test]
    fn emit_frames_redraws_around_learned_sources() {
        // Learning-aware redraw: with a learned MAC in the ring, no built
        // MAC-mode frame may spoof it (flood.c:381-383).  The learned MAC
        // is taken from the plain stream itself so the guard demonstrably
        // changes the output.
        crate::learned::reset();
        let plain = emit_frames(&cfg("mac"), 42, 0, 64, 1);
        let learned_mac = [
            plain[0][6],
            plain[0][7],
            plain[0][8],
            plain[0][9],
            plain[0][10],
            plain[0][11],
        ];
        crate::learned::learn(&learned_mac);
        let mut c = cfg("mac");
        c.learning = 1;
        let frames = emit_frames(&c, 42, 0, 64, 1);
        assert!(frames.iter().all(|f| f[6..12] != learned_mac));
        crate::learned::reset();
    }
}

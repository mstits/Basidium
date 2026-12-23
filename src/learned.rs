//! The learned-MAC ring (C `learned_macs[4096]` + `learn_mutex`,
//! basidium.c:701-710, flood.c:202-212): source MACs the sniffer observed
//! on the wire, which the builders then avoid spoofing (`-L` learning
//! mode).  MACs are stored as the big-endian 48-bit value in a u64 for
//! cheap comparison.

use std::sync::Mutex;

/// C `MAX_LEARNED_MACS` (flood.h:24).
pub const MAX_LEARNED_MACS: usize = 4096;

static LEARNED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

fn mac_to_key(mac: [u8; 6]) -> u64 {
    (u64::from(u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]))) << 16
        | u64::from(u16::from_be_bytes([mac[4], mac[5]]))
}

/// C `is_learned_mac` (flood.c:202-212).
#[must_use]
pub fn is_learned(mac: &[u8; 6]) -> bool {
    let key = mac_to_key(*mac);
    LEARNED.lock().is_ok_and(|v| v.contains(&key))
}

/// Sniffer's insert (flood.c:270-275): capped at the ring size, and only
/// when not already present (the sniffer checks `is_learned_mac` first —
/// this guard keeps concurrent inserts from growing past the cap).
pub fn learn(mac: &[u8; 6]) {
    let key = mac_to_key(*mac);
    if let Ok(mut v) = LEARNED.lock() {
        if v.len() < MAX_LEARNED_MACS && !v.contains(&key) {
            v.push(key);
        }
    }
}

/// Test hook: forget every learned MAC.
pub fn reset() {
    if let Ok(mut v) = LEARNED.lock() {
        v.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learn_and_query_round_trip() {
        reset();
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert!(!is_learned(&mac));
        learn(&mac);
        assert!(is_learned(&mac));
        assert!(!is_learned(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x56]));
        learn(&mac); // duplicate insert stays a single entry
        reset();
        assert!(!is_learned(&mac));
    }

    #[test]
    fn ring_caps_at_max() {
        reset();
        for i in 0..(MAX_LEARNED_MACS as u64 + 64) {
            let be = i.to_be_bytes();
            let mac = [be[2], be[3], be[4], be[5], be[6], be[7]];
            learn(&mac);
        }
        // Exact equality would race with builders' MAC-learning test,
        // which resets/learns the same process-global ring in parallel;
        // the property this test guards is the cap itself.
        assert!(LEARNED.lock().unwrap().len() <= MAX_LEARNED_MACS);
        reset();
    }
}

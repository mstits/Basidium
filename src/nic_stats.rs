//! Port of `nic_stats.c`'s Linux sysfs reader.
//!
//! Phase 1 scope: the Linux branch (`/sys/class/net/<iface>/statistics/`)
//! is pure std and fully testable against a synthetic sysfs root.  The
//! macOS/BSD `getifaddrs` branch and the unknown-platform stub are Phase 3
//! shim material (unsafe FFI, like pcap); until then the engine wires the
//! Linux reader on Linux targets and reports "stats unavailable" elsewhere
//! — the C tool on macOS already degrades the same way for sysfs paths.
//!
//! Documented divergences from C (amendments, not drift):
//! - **Interface names are validated**: C formats the iface straight into
//!   `/sys/class/net/%s/statistics/%s`, so a name containing `/` escapes
//!   into arbitrary paths (a red-team finding in waiting).  Rust refuses
//!   empty names, `/`, `..`, and leading `.` up front.
//! - **Clean counters required**: C's `fscanf("%llu")` prefix-parses
//!   (`"42abc"` → 42) and wraps negatives (`"-1"` → `u64::MAX`).  Real
//!   sysfs files are clean decimals; Rust refuses anything else.
//! - **No 256-byte path cap**: names are bounded by validation instead.

use std::path::Path;

/// NIC TX/RX counters (C `struct nic_stats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NicStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub tx_errors: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

/// The six counters C reads, in field order (nic_stats.c:35-40).
const STAT_FILES: [&str; 6] = [
    "tx_packets",
    "tx_bytes",
    "tx_dropped",
    "tx_errors",
    "rx_packets",
    "rx_bytes",
];

/// Validate an interface name before it touches a path (see module docs).
#[must_use]
pub fn iface_name_safe(iface: &str) -> bool {
    !iface.is_empty()
        && !iface.starts_with('.')
        && !iface.contains('/')
        && !iface.contains("..")
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' || b == b':')
}

/// Port of the Linux `nic_stats_read` (nic_stats.c:19-42) against a sysfs
/// root (pass `/sys/class/net` in production; tests pass a synthetic tree).
/// `None` = unavailable (C's -1): unsafe interface name, or any missing or
/// unparseable counter — matching C's accumulate-and-fail (`r |= …`); the
/// engine treats it as "stats unavailable" exactly as it treats C's -1.
///
/// # Errors
/// None — see the summary above; the `Option` models C's 0/-1 contract.
#[must_use]
pub fn read_linux(iface: &str, sys_net_root: &str) -> Option<NicStats> {
    if !iface_name_safe(iface) {
        return None;
    }
    let base = Path::new(sys_net_root).join(iface).join("statistics");
    let mut vals = [0u64; 6];
    for (stat, slot) in STAT_FILES.iter().zip(vals.iter_mut()) {
        // sysfs files are "<value>\n"; C's fscanf prefix-parses, the Rust
        // amendment requires the whole trimmed token to be the counter.
        let text = std::fs::read_to_string(base.join(stat)).ok()?;
        *slot = text.trim().parse::<u64>().ok()?;
    }
    Some(NicStats {
        tx_packets: vals[0],
        tx_bytes: vals[1],
        tx_dropped: vals[2],
        tx_errors: vals[3],
        rx_packets: vals[4],
        rx_bytes: vals[5],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_sysfs(root: &Path, iface: &str, values: &[&str]) {
        let dir = root.join(iface).join("statistics");
        std::fs::create_dir_all(&dir).unwrap();
        for (stat, val) in STAT_FILES.iter().zip(values) {
            std::fs::write(dir.join(stat), format!("{val}\n")).unwrap();
        }
    }

    #[test]
    fn reads_all_six_counters() {
        let root = std::env::temp_dir().join(format!("basidium-nic-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        write_sysfs(&root, "eth0", &["100", "150000", "2", "3", "77", "99000"]);
        let s = read_linux("eth0", root.to_str().unwrap()).unwrap();
        assert_eq!(s.tx_packets, 100);
        assert_eq!(s.tx_bytes, 150_000);
        assert_eq!(s.tx_dropped, 2);
        assert_eq!(s.tx_errors, 3);
        assert_eq!(s.rx_packets, 77);
        assert_eq!(s.rx_bytes, 99_000);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn missing_or_junky_counter_fails_whole_read() {
        let root = std::env::temp_dir().join(format!("basidium-nic2-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        write_sysfs(&root, "eth0", &["1", "2", "3", "4", "5", "6"]);
        std::fs::remove_file(root.join("eth0/statistics/rx_bytes")).unwrap();
        assert!(read_linux("eth0", root.to_str().unwrap()).is_none());

        write_sysfs(&root, "eth1", &["1", "2", "3", "4", "5", "42abc"]);
        assert!(read_linux("eth1", root.to_str().unwrap()).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn interface_validation_table() {
        for ok in ["eth0", "en0", "eth0.100", "br-lan", "enp3s0f0", "eth0_1"] {
            assert!(iface_name_safe(ok), "{ok}");
        }
        for bad in ["", "../etc", "a/b", "..", ".hidden", "eth0\x00", "a b"] {
            assert!(!iface_name_safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn counters_are_u64_wrapping_free() {
        // u64::MAX parses (a legitimately saturated counter); negatives and
        // overflow refuse, unlike C's wraparound.
        let root = std::env::temp_dir().join(format!("basidium-nic3-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        write_sysfs(
            &root,
            "eth9",
            &["18446744073709551615", "0", "0", "0", "0", "0"],
        );
        let s = read_linux("eth9", root.to_str().unwrap()).unwrap();
        assert_eq!(s.tx_packets, u64::MAX);
        write_sysfs(&root, "eth9", &["-1", "0", "0", "0", "0", "0"]);
        assert!(read_linux("eth9", root.to_str().unwrap()).is_none());
        write_sysfs(
            &root,
            "eth9",
            &["99999999999999999999999", "0", "0", "0", "0", "0"],
        );
        assert!(read_linux("eth9", root.to_str().unwrap()).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }
}

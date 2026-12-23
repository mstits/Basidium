//! Canonical flood-mode names (`flood.c` `mode_to_string`/`mode_from_string`).
//!
//! The engine's `Mode` enum arrives in Phase 2/3; until then the mode
//! travels as its canonical lowercase string, validated here.  Ordering in
//! [`MODES`] matches `print_modes()` output order.

/// All eight modes, in `print_modes()` order.
pub const MODES: [&str; 8] = ["mac", "arp", "dhcp", "pfc", "nd", "lldp", "stp", "igmp"];

/// Exact-match parse (C `mode_from_string`): no trimming, case-sensitive.
/// The profile loader rejects unknown names; nothing here guesses.
#[must_use]
pub fn parse(s: &str) -> Option<&'static str> {
    MODES.iter().copied().find(|m| *m == s)
}

/// The zero-value mode: C `memset()`s config to 0 and `MODE_MAC` is 0, so an
/// untouched config reports "mac" (basidium.c:346).
#[must_use]
pub fn default() -> &'static str {
    "mac"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_is_exact_match() {
        for m in MODES {
            assert_eq!(parse(m), Some(m));
        }
        assert_eq!(parse("ARP"), None);
        assert_eq!(parse(" arp"), None);
        assert_eq!(parse("bogus"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn default_is_mac() {
        assert_eq!(default(), "mac");
        assert_eq!(MODES[0], "mac");
    }
}

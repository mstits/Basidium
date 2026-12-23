//! Bit-exact port of flood.c's RNG (Xorshift128+ + SplitMix64-style seeding).
//!
//! PARITY CONTRACT: the output stream must match C bit-for-bit — `--seed`
//! reproducibility and the `--diff` regression gate depend on it (see
//! ROADMAP.md "Risks"). Do not "improve" the algorithm here; the golden
//! wire fixtures are the referee.

/// Per-thread generator state (`struct rng_state`, flood.h).
#[derive(Clone, Copy, Debug)]
pub struct RngState {
    pub s: [u64; 2],
}

/// Port of `rng_init_seed` (flood.c:141-146): SplitMix64-scatter the seed
/// across two 64-bit words; the all-zero state is remapped because xorshift
/// requires non-zero.
#[must_use]
pub fn init_seed(base: u64, seed_offset: i32) -> RngState {
    let base = if base == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        base
    };
    // Sign-extension is intentional and matches C's `(uint64_t)seed_offset`
    // on the same inputs (flood.c:143-144); offsets are thread indices >= 0.
    #[allow(clippy::cast_sign_loss)]
    let off = seed_offset as u64;
    let s0 = mix64(base.wrapping_add(off));
    let s1 = mix64(base.wrapping_add(off).wrapping_add(0xDEAD_BEEF_CAFE_BABE));
    let mut st = RngState { s: [s0, s1] };
    if st.s[0] == 0 && st.s[1] == 0 {
        st.s[0] = 1;
    }
    st
}

/// Port of `xorshift128plus` (flood.c:99-106), including the wrapping
/// `s[1] + y` output add.
#[must_use]
pub fn xorshift128plus(s: &mut [u64; 2]) -> u64 {
    let mut x = s[0];
    let y = s[1];
    s[0] = y;
    x ^= x << 23;
    s[1] = x ^ y ^ (x >> 17) ^ (y >> 26);
    s[1].wrapping_add(y)
}

/// Port of `rng_rand` (flood.c:152-154): low 32 bits of the next u64.
impl RngState {
    #[must_use]
    pub fn next_u32(&mut self) -> u32 {
        (xorshift128plus(&mut self.s) & 0xFFFF_FFFF) as u32
    }

    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        xorshift128plus(&mut self.s)
    }
}

/// Port of `mix64` (flood.c:135-139) — `SplitMix64` finalizer.
#[must_use]
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known-answer anchors captured from the C oracle via tests/rng_probe.c
    // (functions copied verbatim from flood.c:99-154; regenerate by rebuilding
    // and rerunning that probe).  seed 42, offsets 0..3, 8 values each.
    const ANCHORS: [[u32; 8]; 4] = [
        [
            389_953_200,
            3_642_959_165,
            4_106_714_767,
            1_178_534_516,
            1_370_344_976,
            969_958_880,
            1_770_690_361,
            4_188_615_963,
        ],
        [
            306_501_809,
            1_798_045_169,
            1_215_433_433,
            2_899_859_204,
            1_776_944_733,
            4_196_871_719,
            910_439_759,
            1_814_754_380,
        ],
        [
            218_299_925,
            2_198_478_423,
            2_032_925_877,
            7_512_087,
            4_214_876_010,
            984_051_373,
            2_344_355_563,
            356_843_569,
        ],
        [
            861_899_204,
            3_822_250_703,
            164_918_258,
            2_892_234_842,
            1_308_905_869,
            1_176_394_869,
            2_322_316_528,
            18_372_487,
        ],
    ];

    // xorshift128plus from the fixed state {0x1111…, 0x2222…} — raw u64
    // anchor for the core primitive (probe line "raw:").
    #[test]
    fn matches_c_oracle_raw_u64() {
        let mut s: [u64; 2] = [0x1111_1111_1111_1111, 0x2222_2222_2222_2222];
        let expected: [u64; 4] = [
            15_987_243_911_359_338_901,
            4_919_291_420_401_502_898,
            1_537_329_717_282_360_536,
            9_684_639_172_752_781_537,
        ];
        for (i, want) in expected.iter().enumerate() {
            assert_eq!(xorshift128plus(&mut s), *want, "raw value {i}");
        }
    }

    #[test]
    fn matches_c_oracle_streams() {
        for (off, expected) in ANCHORS.iter().enumerate() {
            let mut rng = init_seed(42, i32::try_from(off).unwrap());
            for (i, want) in expected.iter().enumerate() {
                assert_eq!(rng.next_u32(), *want, "seed 42 offset {off} value {i}");
            }
        }
    }

    #[test]
    fn zero_seed_is_remapped_not_zero() {
        let rng = init_seed(0, 0);
        assert!(rng.s[0] != 0 || rng.s[1] != 0, "all-zero state locks up");
    }
}

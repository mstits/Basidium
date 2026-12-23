//! Deterministic parser fuzz-smoke (the offline half of the fuzz bar).
//!
//! libFuzzer targets live on the ROADMAP follow-up (needs nightly +
//! network to install `cargo-fuzz`); this suite gets the same first-order
//! guarantee another way: tens of thousands of deterministic mutations of
//! the golden fixtures — bit flips, splices, truncations, insertions,
//! header-field corruption — through every parser a privileged context
//! feeds untrusted input to, asserting the only outcomes are clean
//! `Result`/`Option` values.  No panic is acceptable; panics are the
//! vulnerability class root-run parsers must not have.
//!
//! Priority order (privilege context, from the principal-engineer review):
//! 1. `pcapfile`    — root parses attacker-supplied `.pcap` during replay
//! 2. `json`        — the `--diff` report path parses machine output
//! 3. `diff`        — same path; threshold strings come from CLI/file
//! 4. `nccl`        — `parse_line` consumes external nccl-tests stdout
//! 5. `profiles`    — `apply_profile` parses user-writable profile text
//! 6. `tco`         — scenario files (file-backed, so fewer iterations)
//!
//! Every run is reproducible: the RNG is the crate's own bit-exact
//! xorshift128plus (`rng::RngState`), seeded per target.

use basidium::diff;
use basidium::json;
use basidium::nccl;
use basidium::pcapfile::Reader as PcapReader;
use basidium::profiles;
use basidium::rng::RngState;
use basidium::tco;
use std::io::Cursor;
use std::path::PathBuf;

/// The crate's own bit-exact RNG, driven as a fuzzer source.
struct Fuzz(u64);

impl Fuzz {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn below(&mut self, n: u64) -> u64 {
        // Lemire-style bounded draw from the bit-exact stream.
        let mut s = RngState {
            s: [self.0, 0x9E37_79B9_7F4A_7C15 ^ n],
        };
        let v = s.next_u64();
        self.0 = v;
        if n == 0 { 0 } else { v % n }
    }
    fn byte(&mut self) -> u8 {
        u8::try_from(self.below(256)).unwrap_or(0)
    }
}

/// Mutate one of `seeds` with a random op mix.  Mutations are length-
/// bounded so a single case can never balloon the run.
fn mutate(f: &mut Fuzz, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = seeds
        [usize::try_from(f.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(0)]
    .clone();
    let ops = 1 + f.below(6);
    for _ in 0..ops {
        match f.below(6) {
            0 => {
                // bit flips, 1..=8 of them
                for _ in 0..=f.below(8) {
                    let idx = usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1)))
                        .unwrap_or(0);
                    if let Some(b) = buf.get_mut(idx) {
                        *b ^= 1_u8 << f.below(8);
                    }
                }
            }
            1 => {
                // truncate
                let keep =
                    usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1))).unwrap_or(0);
                buf.truncate(keep);
            }
            2 => {
                // insert 1..=8 random bytes
                let at =
                    usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1))).unwrap_or(0);
                let at = at.min(buf.len());
                let n = usize::try_from(f.below(8) + 1).unwrap_or(1);
                let bytes: Vec<u8> = (0..n).map(|_| f.byte()).collect();
                let end = at + n;
                buf.splice(at..at, bytes.iter().copied());
                let _ = end;
            }
            3 => {
                // delete 1..=16 bytes
                if buf.len() > 1 {
                    let at = usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1)))
                        .unwrap_or(0);
                    let n = usize::try_from(1 + f.below(16)).unwrap_or(1);
                    let end = (at + n).min(buf.len());
                    buf.drain(at..end);
                }
            }
            4 => {
                // splice a slice from another seed
                let other =
                    &seeds[usize::try_from(f.below(u64::try_from(seeds.len()).unwrap_or(1)))
                        .unwrap_or(0)];
                if !other.is_empty() && !buf.is_empty() {
                    let a = usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1)))
                        .unwrap_or(0);
                    let b = usize::try_from(f.below(u64::try_from(other.len()).unwrap_or(1)))
                        .unwrap_or(0);
                    let take = usize::try_from(1 + f.below(24))
                        .unwrap_or(1)
                        .min(other.len() - b);
                    let taken: Vec<u8> = other[b..(b + take)].to_vec();
                    let a = a.min(buf.len());
                    buf.splice(a..a, taken);
                }
            }
            _ => {
                // overwrite a run with random bytes
                if !buf.is_empty() {
                    let at = usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1)))
                        .unwrap_or(0);
                    let n = usize::try_from(1 + f.below(16))
                        .unwrap_or(1)
                        .min(buf.len() - at);
                    for b in &mut buf[at..(at + n)] {
                        *b = f.byte();
                    }
                }
            }
        }
    }
    if buf.len() > 1 << 20 {
        buf.truncate(1 << 20);
    }
    buf
}

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

/// The golden wire fixtures are raw Ethernet frames; wrap them into
/// proper classic-pcap containers (all four magic spellings) so the
/// corpus reaches the record layer — the deep parsing where the real
/// logic lives.  Raw frames ride along as payload mutation material.
fn pcap_seeds() -> Vec<Vec<u8>> {
    let dir = golden_dir().join("wire");
    let mut frames: Vec<Vec<u8>> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            if e.path().extension().is_some_and(|x| x == "bin") {
                if let Ok(b) = std::fs::read(e.path()) {
                    frames.push(b);
                }
            }
        }
    }
    assert!(
        !frames.is_empty(),
        "no golden wire fixtures found in {}",
        dir.display()
    );
    let header = |magic: &[u8; 4]| -> Vec<u8> {
        let mut h = magic.to_vec();
        h.extend_from_slice(&2_u16.to_le_bytes()); // vmaj
        h.extend_from_slice(&4_u16.to_le_bytes()); // vmin
        h.extend_from_slice(&0_i32.to_le_bytes()); // thiszone
        h.extend_from_slice(&0_u32.to_le_bytes()); // sigfigs
        h.extend_from_slice(&262_144_u32.to_le_bytes()); // snaplen
        h.extend_from_slice(&1_u32.to_le_bytes()); // DLT_EN10MB
        h
    };
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for magic in [
        &[0xd4_u8, 0xc3, 0xb2, 0xa1], // LE µs
        &[0xa1_u8, 0xb2, 0xc3, 0xd4], // BE µs
        &[0x4d_u8, 0x3c, 0xb2, 0xa1], // LE ns
        &[0xa1_u8, 0xb2, 0x3c, 0x4d], // BE ns
    ] {
        let mut cap = header(magic);
        for (i, frame) in frames.iter().take(4).enumerate() {
            cap.extend_from_slice(
                &(1_700_000_000_u32 + u32::try_from(i).unwrap_or(0)).to_le_bytes(),
            );
            cap.extend_from_slice(&0_u32.to_le_bytes()); // ts_frac
            cap.extend_from_slice(&u32::try_from(frame.len()).unwrap_or(0).to_le_bytes());
            cap.extend_from_slice(&u32::try_from(frame.len()).unwrap_or(0).to_le_bytes());
            cap.extend_from_slice(frame);
        }
        seeds.push(cap);
    }
    seeds.extend(frames);
    seeds
}

/// Drive a mutated buffer through the replay parser exactly as
/// `engine`'s replay loop does: header first, then records to exhaustion.
/// The only acceptable outcomes are `Ok`/`Err` — never a panic, never an
/// unbounded allocation.
fn fuzz_pcap(f: &mut Fuzz, seeds: &[Vec<u8>], iters: u32) -> u64 {
    let mut records_parsed = 0_u64;
    for _ in 0..iters {
        let buf = mutate(f, seeds);
        if buf.is_empty() {
            continue;
        }
        // Header-preserving mode half the time: pure random bytes rarely
        // keep a valid magic, which would blind the fuzzer to the record
        // layer where the real logic lives.
        let buf = if f.below(2) == 0 && buf.len() > 24 {
            let mut b = seeds
                [usize::try_from(f.below(u64::try_from(seeds.len()).unwrap_or(1))).unwrap_or(0)]
            .clone();
            let keep = usize::try_from(f.below(u64::try_from(buf.len()).unwrap_or(1)))
                .unwrap_or(0)
                .min(b.len());
            for (dst, src) in b.iter_mut().zip(buf[..keep].iter()) {
                *dst = *src;
            }
            b
        } else {
            buf
        };
        let Ok(mut rdr) = PcapReader::new(Cursor::new(buf)) else {
            continue; // clean rejection is fine
        };
        // Bounded record walk: a real capture has bounded records; the
        // parser must terminate or error well inside this bound.
        for _ in 0..4096 {
            match rdr.next_record() {
                Ok(Some(_)) => records_parsed += 1,
                Ok(None) | Err(_) => break,
            }
        }
    }
    records_parsed
}

fn fuzz_json(f: &mut Fuzz, seeds: &[&[u8]], iters: u32) -> u64 {
    let owned: Vec<Vec<u8>> = seeds.iter().map(|b| b.to_vec()).collect();
    let mut parsed = 0_u64;
    for _ in 0..iters {
        let buf = mutate(f, &owned);
        let text = String::from_utf8_lossy(&buf);
        if let Ok(v) = json::parse(&text) {
            parsed += 1;
            // Values that parse must survive a debug format (no infinite
            // recursion via the Display impls).
            let _ = format!("{v:.4?}");
        }
    }
    parsed
}

fn fuzz_nccl(f: &mut Fuzz, seeds: &[&[u8]], iters: u32) -> u64 {
    let owned: Vec<Vec<u8>> = seeds.iter().map(|b| b.to_vec()).collect();
    let mut parsed = 0_u64;
    for _ in 0..iters {
        let buf = mutate(f, &owned);
        let text = String::from_utf8_lossy(&buf);
        for line in text.split('\n') {
            if nccl::parse_line(line).is_some() {
                parsed += 1;
            }
        }
    }
    parsed
}

fn fuzz_profiles(f: &mut Fuzz, seeds: &[&[u8]], iters: u32) -> u64 {
    let owned: Vec<Vec<u8>> = seeds.iter().map(|b| b.to_vec()).collect();
    let mut applied = 0_u64;
    for _ in 0..iters {
        let buf = mutate(f, &owned);
        let text = String::from_utf8_lossy(&buf);
        let mut cfg = basidium::config::default_config();
        if profiles::apply_profile(&mut cfg, "fuzz", &text).is_ok() {
            applied += 1;
        }
    }
    applied
}

fn fuzz_diff(f: &mut Fuzz, seeds: &[&[u8]], iters: u32) {
    let owned: Vec<Vec<u8>> = seeds.iter().map(|b| b.to_vec()).collect();
    for _ in 0..iters {
        let a = String::from_utf8_lossy(&mutate(f, &owned)).into_owned();
        let b = String::from_utf8_lossy(&mutate(f, &owned)).into_owned();
        if let (Ok(va), Ok(vb)) = (json::parse(&a), json::parse(&b)) {
            if let (Ok(ra), Ok(rb)) = (diff::parse_report(&va), diff::parse_report(&vb)) {
                let mut sink = Vec::new();
                let _ = diff::diff_reports(&ra, &rb, 0.05, 0.05, &mut sink);
            }
        }
        let _ = diff::parse_threshold(&String::from_utf8_lossy(&mutate(f, &owned)));
    }
}

fn fuzz_tco(f: &mut Fuzz, seeds: &[&[u8]], iters: u32) {
    // tco::load is file-backed; exercise the same parser through temp
    // files at a lower iteration count (fs cost dominates).
    let dir = std::env::temp_dir();
    let path = dir.join(format!("basidium-fuzz-tco-{}", std::process::id()));
    let owned: Vec<Vec<u8>> = seeds.iter().map(|b| b.to_vec()).collect();
    for _ in 0..iters {
        let buf = mutate(f, &owned);
        if std::fs::write(&path, &buf).is_err() {
            break;
        }
        let _ = tco::load(path.to_string_lossy().as_ref());
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn parsers_survive_deterministic_mutation() {
    let mut f = Fuzz::new(0xBA51_D00D);
    let pcap = pcap_seeds();
    // The counts double as coverage probes: a corpus that never reaches
    // the deep layers would fuzz nothing.  Zero any of these and the
    // mutation engine or the seeds have broken.
    let records = fuzz_pcap(&mut f, &pcap, 20_000);

    let report_seeds: Vec<Vec<u8>> = golden_dir()
        .join("report-c")
        .read_dir()
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| std::fs::read(e.path()).ok())
                .collect()
        })
        .unwrap_or_default();
    let json_seeds: Vec<&[u8]> = report_seeds.iter().map(Vec::as_slice).collect();
    assert!(!json_seeds.is_empty(), "no golden report fixtures found");
    let jsons = fuzz_json(&mut f, &json_seeds, 20_000);
    fuzz_diff(&mut f, &json_seeds, 10_000);

    let nccl_lines: &[&[u8]] = &[
        // nccl-tests data rows: size count type redop time algbw busbw
        b"8589934592 32 char sum 42.1 203.8 187.43\n",
        b"1048576 8192 float sum 12.5 83.9 167.7\n",
        b"#        size    count    type   redop     time  algbw   busbw\n",
    ];
    let nccls = fuzz_nccl(&mut f, nccl_lines, 20_000);

    let profile_seeds: Vec<Vec<u8>> = golden_dir()
        .join("profile-c")
        .read_dir()
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    if e.path().extension().is_some_and(|x| x == "conf") {
                        std::fs::read(e.path()).ok()
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let prof_refs: Vec<&[u8]> = profile_seeds.iter().map(Vec::as_slice).collect();
    assert!(!prof_refs.is_empty(), "no golden profile fixtures found");
    let profs = fuzz_profiles(&mut f, &prof_refs, 10_000);

    let tco_seeds: Vec<Vec<u8>> = golden_dir()
        .join("tco-c")
        .read_dir()
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| std::fs::read(e.path()).ok())
                .collect()
        })
        .unwrap_or_default();
    if !tco_seeds.is_empty() {
        let tco_refs: Vec<&[u8]> = tco_seeds.iter().map(Vec::as_slice).collect();
        fuzz_tco(&mut f, &tco_refs, 2_000);
    }
    assert!(records > 0, "pcap corpus never reached the record layer");
    assert!(jsons > 0, "json corpus never parsed a value");
    assert!(nccls > 0, "nccl corpus never parsed a line");
    assert!(profs > 0, "profile corpus never applied cleanly");
}

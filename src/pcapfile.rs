//! Pure-Rust pcap capture reader — the `--pcap-replay` parse path.
//!
//! Classic libpcap files only (both endiannesses and the nanosecond
//! magic), which is what `PcapSink` writes and what `pcap_open_offline`
//! reads for the same formats.  pcapng is rejected up front (C's
//! `pcap_open_offline` >= 1.1 would accept it; we error instead of
//! half-supporting it).
//!
//! The replay pacing/injection lives in [`crate::live::replay`]; this
//! module is deliberately free of FFI so the parse path is unit-testable
//! headlessly — including a cross-check against every golden wire fixture
//! (round-trip: rebuild the frames from the fixture's argv and compare all
//! bytes).

use std::io::Read;
use std::path::Path;

/// Parse failure with the same spirit as libpcap's error text.
#[derive(Debug)]
pub struct PcapError(pub String);

impl std::fmt::Display for PcapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PcapError {}

fn err<T>(msg: impl Into<String>) -> Result<T, PcapError> {
    Err(PcapError(msg.into()))
}

fn io_err(ctx: &str) -> impl Fn(std::io::Error) -> PcapError + '_ {
    move |e| PcapError(format!("{ctx}: {e}"))
}

/// Global header as parsed (byte order normalised to host order).
#[derive(Debug, Clone, Copy)]
pub struct GlobalHeader {
    /// File's recorded `snaplen`.
    pub snaplen: u32,
    /// File's network value (only `DLT_EN10MB` = 1 is accepted).
    pub network: u32,
    /// True for the nanosecond-magic variants (timestamps scaled 1e-9).
    pub nanosecond: bool,
    /// True when the file's integers are byte-swapped relative to the host.
    pub swapped: bool,
}

/// One record: capture timestamp in whole seconds + nanoseconds, and the
/// frame bytes (caplen).
#[derive(Debug, Clone)]
pub struct Record {
    pub ts_sec: u32,
    pub ts_nsec: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

/// libpcap's `MAXIMUM_SNAPLEN` for Ethernet (262144): the bound
/// `pcap_check_header` clamps oversized or zero snaplens to.
pub const MAXIMUM_SNAPLEN: u32 = 262_144;

/// Streaming classic-pcap reader.
pub struct Reader<R: Read> {
    inner: R,
    header: GlobalHeader,
    swap: bool,
}

impl Reader<std::io::BufReader<std::fs::File>> {
    /// Open a file and read its global header.
    ///
    /// # Errors
    /// I/O errors and structural pcap errors (bad magic, wrong DLT, pcapng).
    pub fn open(path: &str) -> Result<Self, PcapError> {
        let file =
            std::fs::File::open(Path::new(path)).map_err(|e| PcapError(format!("{path}: {e}")))?;
        Reader::new(std::io::BufReader::new(file))
    }
}

impl<R: Read> Reader<R> {
    /// Wrap any reader and read its global header.
    ///
    /// # Errors
    /// See [`Reader::open`].
    pub fn new(mut inner: R) -> Result<Self, PcapError> {
        let mut magic = [0_u8; 4];
        inner
            .read_exact(&mut magic)
            .map_err(io_err("truncated global header"))?;
        let (swap, nanosecond) = match &magic {
            // The magic stored little-endian (0xa1b2c3d4 as LE u32) is the
            // host-order file; the BE spelling needs swapping.
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false), // little-endian µs
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),  // big-endian µs
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),  // little-endian ns
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),   // big-endian ns
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                return err("pcapng capture files are not supported — re-save with tcpdump -w");
            }
            _ => return err("unknown pcap file format (bad magic)"),
        };
        let mut g = [0_u8; 20];
        inner
            .read_exact(&mut g)
            .map_err(io_err("truncated global header"))?;
        // Classic pcap global header after the 4-byte magic (libpcap
        // savefile.c): u16 vmaj, u16 vmin, i32 thiszone, u32 sigfigs,
        // u32 snaplen, u32 network — 20 bytes here.
        let u16_at = |off: usize| -> u16 {
            let b = [g[off], g[off + 1]];
            if swap {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            }
        };
        let u32_at = |off: usize| -> u32 {
            let b = [g[off], g[off + 1], g[off + 2], g[off + 3]];
            if swap {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        let vmaj = u16_at(0);
        let vmin = u16_at(2);
        let mut snaplen = u32_at(12);
        let network = u32_at(16);
        // libpcap `pcap_check_header` semantics: the C tool delegated replay
        // parsing to pcap_next_ex, whose header clamp bounds every later
        // record allocation.  Keep the same bound here — an unbounded
        // attacker-supplied snaplen would let a 24-byte file demand a
        // multi-gigabyte record allocation from a root process.
        if snaplen == 0 || snaplen > MAXIMUM_SNAPLEN {
            snaplen = MAXIMUM_SNAPLEN;
        }
        if vmaj != 2 || vmin != 4 {
            return err(format!("unsupported pcap version {vmaj}.{vmin} (need 2.4)"));
        }
        if network != 1 {
            return err(format!(
                "unsupported DLT {network} (only Ethernet, DLT_EN10MB = 1)"
            ));
        }
        Ok(Self {
            inner,
            header: GlobalHeader {
                snaplen,
                network,
                nanosecond,
                swapped: swap,
            },
            swap,
        })
    }

    /// The parsed global header.
    #[must_use]
    pub fn header(&self) -> GlobalHeader {
        self.header
    }

    /// Read the next record, or `None` at clean EOF.
    ///
    /// # Errors
    /// Truncated records, `caplen`/`orig_len` inconsistencies (C's
    /// `pcap_next_ex` surfaces these as -2 plus error text; we raise here).
    pub fn next_record(&mut self) -> Result<Option<Record>, PcapError> {
        // Phase 1: one byte tells clean EOF (0 read) apart from a
        // truncated record (partial read).
        let mut rh = [0_u8; 16];
        match self.inner.read(&mut rh[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(PcapError(e.to_string())),
        }
        self.inner
            .read_exact(&mut rh[1..])
            .map_err(io_err("truncated packet record header"))?;

        let u32_at = |off: usize| -> u32 {
            let b = [rh[off], rh[off + 1], rh[off + 2], rh[off + 3]];
            if self.swap {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        let ts_sec = u32_at(0);
        let frac = u32_at(4);
        let caplen = u32_at(8);
        let orig_len = u32_at(12);
        // libpcap rejects caplen == 0, caplen > snaplen, caplen > orig_len.
        if caplen == 0 || caplen > self.header.snaplen {
            return err(format!(
                "invalid packet caplen {caplen} (snaplen {})",
                self.header.snaplen
            ));
        }
        if caplen > orig_len {
            return err(format!(
                "invalid packet record: caplen {caplen} > orig_len {orig_len}"
            ));
        }
        let mut data = vec![0_u8; usize::try_from(caplen).unwrap_or(0)];
        self.inner
            .read_exact(&mut data)
            .map_err(io_err("truncated packet data"))?;
        let ts_ns = if self.header.nanosecond {
            frac
        } else {
            frac.saturating_mul(1000)
        };
        Ok(Some(Record {
            ts_sec,
            ts_nsec: ts_ns,
            orig_len,
            data,
        }))
    }
}

/// Iterate records.
impl<R: Read> Iterator for Reader<R> {
    type Item = Result<Record, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_record().transpose()
    }
}

// The `inner` reader is deliberately not dumped: it may be a live file
// handle whose buffered state isn't meaningful to print.
#[allow(clippy::missing_fields_in_debug)]
impl<R: Read> std::fmt::Debug for Reader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("header", &self.header)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::FrameSink;
    use std::io::Cursor;

    /// Round-trip: frames built by the engine, written through the
    /// pcap-out sink, read back byte-identical.
    #[test]
    fn round_trip_through_pcap_sink() {
        let mut cfg = crate::config::default_config();
        cfg.mode = "arp";
        cfg.seed_set = true;
        cfg.rng_seed = 42;
        let frames = crate::builders::emit_frames(&cfg, 42, 0, 5, 0);

        let mut buf = Vec::new();
        {
            let mut sink = crate::engine::PcapSink::new(&mut buf);
            for f in &frames {
                sink.emit(f);
            }
        }
        let mut reader = Reader::new(Cursor::new(&buf)).expect("reader");
        let hdr = reader.header();
        assert_eq!(hdr.snaplen, 65_535);
        assert_eq!(hdr.network, 1);
        assert!(!hdr.nanosecond);
        assert!(!hdr.swapped);
        let mut seen = Vec::new();
        while let Some(rec) = reader.next_record().expect("record") {
            seen.push(rec.data);
        }
        assert_eq!(seen, frames);
    }

    /// Big-endian variant: hand-build the header + one record with BE
    /// integers and read it back.
    #[test]
    fn reads_big_endian_files() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]); // BE magic
        buf.extend_from_slice(&2_u16.to_be_bytes()); // vmaj
        buf.extend_from_slice(&4_u16.to_be_bytes()); // vmin
        buf.extend_from_slice(&0_u32.to_be_bytes()); // thiszone
        buf.extend_from_slice(&0_u32.to_be_bytes()); // sigfigs
        buf.extend_from_slice(&65_535_u32.to_be_bytes()); // snaplen
        buf.extend_from_slice(&1_u32.to_be_bytes()); // DLT_EN10MB
        // one record: ts 1.0, caplen = origlen = 14
        buf.extend_from_slice(&1_u32.to_be_bytes());
        buf.extend_from_slice(&0_u32.to_be_bytes());
        buf.extend_from_slice(&14_u32.to_be_bytes());
        buf.extend_from_slice(&14_u32.to_be_bytes());
        buf.extend_from_slice(&[0xff; 6]);
        buf.extend_from_slice(&[0x00; 6]);
        buf.extend_from_slice(&[0x08, 0x00]);

        let mut reader = Reader::new(Cursor::new(&buf)).expect("reader");
        assert!(reader.header().swapped);
        let rec = reader.next_record().expect("record").expect("some");
        assert_eq!(rec.ts_sec, 1);
        assert_eq!(rec.ts_nsec, 0);
        assert_eq!(rec.data.len(), 14);
        assert_eq!(rec.orig_len, 14);
        assert!(reader.next_record().expect("eof").is_none());
    }

    #[test]
    fn rejects_bad_magic() {
        let mut buf = vec![0xde, 0xad, 0xbe, 0xef];
        buf.extend_from_slice(&[0; 20]);
        let e = Reader::new(Cursor::new(&buf)).expect_err("bad magic");
        assert!(e.to_string().contains("magic"));
    }

    #[test]
    fn rejects_pcapng() {
        let mut buf = vec![0x0a, 0x0d, 0x0d, 0x0a];
        buf.extend_from_slice(&[0; 20]);
        let e = Reader::new(Cursor::new(&buf)).expect_err("pcapng");
        assert!(e.to_string().contains("pcapng"));
    }

    #[test]
    fn rejects_wrong_version_and_dlt() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        buf.extend_from_slice(&2_u16.to_le_bytes());
        buf.extend_from_slice(&3_u16.to_le_bytes()); // vmin 3
        buf.extend_from_slice(&[0; 16]);
        let e = Reader::new(Cursor::new(&buf)).expect_err("version");
        assert!(e.to_string().contains("version"));

        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        buf.extend_from_slice(&2_u16.to_le_bytes());
        buf.extend_from_slice(&4_u16.to_le_bytes());
        buf.extend_from_slice(&[0; 8]);
        buf.extend_from_slice(&65_535_u32.to_le_bytes());
        buf.extend_from_slice(&113_u32.to_le_bytes()); // DLT_LINUX_SLL
        let e = Reader::new(Cursor::new(&buf)).expect_err("dlt");
        assert!(e.to_string().contains("DLT"));
    }

    #[test]
    fn rejects_truncated_files_and_records() {
        // No header at all.
        assert!(Reader::new(Cursor::new(&[][..])).is_err());
        // Half a header.
        assert!(Reader::new(Cursor::new(&[0xd4_u8, 0xc3, 0xb2][..])).is_err());

        // Valid header, then a truncated record payload.
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        buf.extend_from_slice(&2_u16.to_le_bytes());
        buf.extend_from_slice(&4_u16.to_le_bytes());
        buf.extend_from_slice(&[0; 8]);
        buf.extend_from_slice(&65_535_u32.to_le_bytes());
        buf.extend_from_slice(&1_u32.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes()); // ts
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&60_u32.to_le_bytes()); // caplen 60...
        buf.extend_from_slice(&60_u32.to_le_bytes());
        buf.extend_from_slice(&[0; 20]); // ...but only 20 bytes follow
        let mut reader = Reader::new(Cursor::new(&buf)).expect("reader");
        let e = reader.next_record().expect_err("truncated");
        assert!(e.to_string().contains("truncated"));
    }

    #[test]
    fn rejects_impossible_lengths() {
        let header = || {
            let mut b = Vec::new();
            b.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
            b.extend_from_slice(&2_u16.to_le_bytes());
            b.extend_from_slice(&4_u16.to_le_bytes());
            b.extend_from_slice(&[0; 8]);
            b.extend_from_slice(&100_u32.to_le_bytes()); // snaplen 100
            b.extend_from_slice(&1_u32.to_le_bytes());
            b
        };
        // caplen > snaplen.
        let mut buf = header();
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&200_u32.to_le_bytes()); // caplen
        buf.extend_from_slice(&200_u32.to_le_bytes());
        let mut reader = Reader::new(Cursor::new(&buf)).expect("reader");
        let e = reader.next_record().expect_err("caplen");
        assert!(e.to_string().contains("caplen"));

        // caplen > orig_len.
        let mut buf = header();
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&80_u32.to_le_bytes()); // caplen
        buf.extend_from_slice(&60_u32.to_le_bytes()); // orig_len
        let mut reader = Reader::new(Cursor::new(&buf)).expect("reader");
        let e = reader.next_record().expect_err("orig");
        assert!(e.to_string().contains("caplen"));
    }
}

#[cfg(test)]
mod fuzz_contract_tests {
    use super::*;
    use std::io::Cursor;

    /// Regression for the snaplen-clamp fix: a hostile 24-byte header
    /// declaring a 4 GiB snaplen must clamp to libpcap's bound, and a
    /// record claiming a 4 GiB caplen must be rejected — never allocated.
    #[test]
    fn hostile_snaplen_is_clamped_not_honored() {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE µs magic (file order)
        hdr.extend_from_slice(&2_u16.to_le_bytes()); // vmaj
        hdr.extend_from_slice(&4_u16.to_le_bytes()); // vmin
        hdr.extend_from_slice(&0_i32.to_le_bytes()); // thiszone
        hdr.extend_from_slice(&0_u32.to_le_bytes()); // sigfigs
        hdr.extend_from_slice(&u32::MAX.to_le_bytes()); // snaplen: hostile
        hdr.extend_from_slice(&1_u32.to_le_bytes()); // DLT_EN10MB
        // A record claiming caplen = 4 GiB (passes caplen<=snaplen BEFORE
        // the clamp; must fail AFTER it — and must not allocate).
        let mut rec = u32::MAX.to_le_bytes().to_vec(); // ts_sec
        rec.extend_from_slice(&0_u32.to_le_bytes()); // ts_frac
        rec.extend_from_slice(&u32::MAX.to_le_bytes()); // caplen
        rec.extend_from_slice(&u32::MAX.to_le_bytes()); // orig_len
        let mut buf = hdr;
        buf.extend_from_slice(&rec);
        let mut rdr = Reader::new(Cursor::new(buf)).expect("header should parse");
        let res = rdr.next_record();
        let msg = res.unwrap_err().0;
        assert!(msg.contains("invalid packet caplen"), "{msg}");
        assert!(msg.contains("262144"), "clamped snaplen must appear: {msg}");
    }
}

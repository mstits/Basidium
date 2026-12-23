//! Minimal libpcap FFI — the live layer's unsafe carve-out (ROADMAP Phase 3).
//!
//! This module is one of the two sanctioned `unsafe_code` carve-outs (the
//! other is `live.rs`): everything here is direct libpcap/libc linkage
//! with no logic of its own, and every handle stays behind a safe owning
//! wrapper.  Exactly the libpcap surface the C tool uses: `pcap_open_live`,
//! `pcap_next_ex`, `pcap_inject`, `pcap_geterr`, `pcap_close` for the
//! worker/sniffer paths, and nothing else.  The offline reader
//! (`crate::pcapfile`) parses capture files in safe code; only the
//! live interface needs the C library.
//!
//! Safety: every handle is wrapped in an owning type (`LiveTx`, `Sniffer`)
//! whose `Drop` closes it; the handles are thread-confined — the live
//! engine uses one handle per thread exactly like C's worker model.

#![allow(unsafe_code)] // FFI shim: raw libpcap/libc linkage, no logic (see above)
#![allow(clippy::module_name_repetitions)]

use std::os::raw::{c_char, c_int, c_void};

/// Opaque libpcap capture handle.
#[repr(C)]
pub struct pcap_t {
    _opaque: [u8; 0],
}

/// Platform `struct timeval` — libpcap embeds it in `pcap_pkthdr`, so the
/// field widths must match the host libc exactly.
#[cfg(target_os = "macos")]
#[repr(C)]
pub struct timeval_t {
    pub tv_sec: i64,
    pub tv_usec: i32,
}

#[cfg(not(target_os = "macos"))]
#[repr(C)]
pub struct timeval_t {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

/// `struct pcap_pkthdr` (libpcap): a host timeval followed by two u32s.
#[repr(C)]
pub struct pcap_pkthdr {
    pub ts: timeval_t,
    pub caplen: u32,
    pub len: u32,
}

pub const PCAP_ERRBUF_SIZE: usize = 256;

#[link(name = "pcap")]
unsafe extern "C" {
    pub fn pcap_open_live(
        dev: *const c_char,
        snaplen: c_int,
        promisc: c_int,
        to_ms: c_int,
        errbuf: *mut c_char,
    ) -> *mut pcap_t;
    pub fn pcap_close(p: *mut pcap_t);
    pub fn pcap_inject(p: *mut pcap_t, data: *const c_void, len: usize) -> c_int;
    pub fn pcap_next_ex(
        p: *mut pcap_t,
        pkt_header: *mut *mut pcap_pkthdr,
        pkt_data: *mut *const u8,
    ) -> c_int;
    pub fn pcap_geterr(p: *mut pcap_t) -> *const c_char;
}

// `nanosleep` for the sub-second live pacing (C flood.c:884-931).  Direct
// libc declaration keeps the pacing dependency-free.
unsafe extern "C" {
    pub fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> c_int;
}

/// `struct timespec` (POSIX: `time_t` seconds + `long` nanoseconds).
#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// Sleep for `ns` nanoseconds, retrying on EINTR (C's nanosleep is not
/// wrapped here either, but a signal-interrupted sleep must not skew the
/// pacing schedule — C resyncs on lateness instead; we complete the sleep).
pub fn sleep_ns(ns: u64) {
    // `tv_sec`/`tv_nsec` are i64 on every supported target and the caller
    // passes sub-second intervals — the casts cannot wrap or truncate.
    #[allow(clippy::cast_possible_wrap, clippy::cast_possible_truncation)]
    let mut req = Timespec {
        tv_sec: (ns / 1_000_000_000) as i64,
        tv_nsec: (ns % 1_000_000_000) as i64,
    };
    let mut rem = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: both pointers are valid `Timespec`s for the duration of the
    // call; nanosleep does not retain them.
    while unsafe { nanosleep(std::ptr::addr_of!(req), std::ptr::addr_of_mut!(rem)) } == -1 {
        // EINTR: continue with the remaining time.
        req = Timespec {
            tv_sec: rem.tv_sec,
            tv_nsec: rem.tv_nsec,
        };
        if req.tv_sec == 0 && req.tv_nsec == 0 {
            break;
        }
    }
}

// `signal(3)` — the live run's SIGINT/SIGTERM handling.  A bare fn-pointer
// handler that flips an atomic is async-signal-safe.
unsafe extern "C" {
    pub fn signal(signum: c_int, handler: usize) -> usize;
}

pub const SIGINT: c_int = 2;
pub const SIGTERM: c_int = 15;

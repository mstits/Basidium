//! The live layer: libpcap TX, the sniffer (learning / adaptive / fail-open
//! detection), pcap replay, and signal handling.
//!
//! Ports flood.c's runtime paths (worker send loop 736-968, sniffer thread
//! 234-311, replay thread 978-1023) onto the engine's tick model: the
//! orchestrators stay shared with the offline engine; a `LiveSink` turns
//! each tick's frame batch into real `pcap_inject` calls with C's pacing
//! semantics (per-frame pacing at `-r`, burst gaps, adaptive throttle,
//! inject-failure bail-out).
//!
//! Divergences from C (documented, on-metal-testable only):
//! - Single TX thread: C spreads the rate across `threads` pcap handles;
//!   the Rust engine drives one handle.  Aggregate pps is identical at
//!   rates one handle sustains; the Mpps/core perf gate (ROADMAP Phase 5)
//!   still has to be measured on real hardware.
//!
//! Pacing parity restored before the first release: per-frame ABSOLUTE
//! shot times (C's `clock_gettime` token bucket — frame k lands at
//! start + k*period), so scheduler jitter is absorbed rather than
//! accumulated, and the rate is read from a shared cell every frame, so
//! TUI +/- and sweep-step rate changes take effect immediately as in C.

#![allow(unsafe_code)] // FFI shim: pcap handles + nanosleep/signal, see module doc

use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::config::Config;
use crate::engine::FrameSink;
use crate::learned;
use crate::pcap_ffi as ffi;

/// C `MAX_INJECT_FAILURES` (flood.h): consecutive inject failures before
/// the worker gives up.
const MAX_INJECT_FAILURES: u32 = 256;
/// C main loop: adaptive throttle sleeps 5 ms when the broadcast-RX delta
/// over the last 1024 sent frames exceeds this (flood.c:954-958).
const ADAPTIVE_BCAST_DELTA: u64 = 2048;
/// Adaptive check cadence: every 1024 sent frames (flood.c:954).
const ADAPTIVE_CHECK_MASK: u64 = 1023;

// ---------------------------------------------------------------------------
// Shared live-run state (C globals: is_running, bcast_rx, fail_open_detected)
// ---------------------------------------------------------------------------

/// C `is_running`: cleared by SIGINT/SIGTERM and `--stop-on-failopen`.
pub static STOP: AtomicBool = AtomicBool::new(false);

/// C `bcast_rx`: broadcast frames counted by the sniffer (adaptive input).
static BCAST_RX: AtomicU64 = AtomicU64::new(0);

/// C `is_started` (basidium.c): the TUI's standby gate — workers hold
/// until the user starts the session.  CLI runs set it immediately.
pub static STARTED: AtomicBool = AtomicBool::new(false);

/// C `is_paused`: the TUI's space key — workers hold between frames.
pub static PAUSED: AtomicBool = AtomicBool::new(false);

/// Clear the TUI session latches (the `is_started` gate and the pause)
/// for a fresh run — CLI live runs call the started setter instead.
pub fn reset_session_state() {
    STARTED.store(false, Ordering::SeqCst);
    PAUSED.store(false, Ordering::SeqCst);
}

/// CLI live runs: begin injecting immediately (C's CLI loop never gates
/// on `is_started` — that is TUI-only).
pub fn mark_started() {
    STARTED.store(true, Ordering::SeqCst);
}

/// Is the session paused from the TUI?
#[must_use]
pub fn paused() -> bool {
    PAUSED.load(Ordering::SeqCst)
}

/// Total frames the sniffer has seen (the TUI's `Bcast RX` row).
#[must_use]
pub fn bcast_rx() -> u64 {
    BCAST_RX.load(Ordering::SeqCst)
}

/// The engine's `total_sent`, published per tick for the TUI (C's workers
/// and main loop share the `total_sent` global directly).
static PUBLISHED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Publish the engine's running total (called by the engine per tick).
pub fn publish_total(n: u64) {
    PUBLISHED_TOTAL.store(n, Ordering::SeqCst);
}

/// The published total for dashboard display.
#[must_use]
pub fn sent_total() -> u64 {
    PUBLISHED_TOTAL.load(Ordering::SeqCst)
}

/// C `fail_open_detected`.
static FAIL_OPEN: AtomicBool = AtomicBool::new(false);

/// Bytes successfully injected since the run began (frames x wire length).
/// The TUI derives the live wire-rate figure from it; C showed pps only.
static BYTES_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Bytes injected so far (see `BYTES_TOTAL`).
#[must_use]
pub fn bytes_total() -> u64 {
    BYTES_TOTAL.load(Ordering::SeqCst)
}

/// Test hook: add to the shared byte counter (the sink is not
/// constructible headlessly — it needs a live pcap handle).
#[doc(hidden)]
pub fn debug_add_bytes(n: u64) {
    BYTES_TOTAL.fetch_add(n, Ordering::SeqCst);
}

/// Signal handler: flip the stop flag — async-signal-safe.
extern "C" fn on_signal(_sig: std::os::raw::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Install SIGINT/SIGTERM handlers (C registers `handle_signal` for both
/// before the run starts).
pub fn install_signal_handlers() {
    // SAFETY: `on_signal` only touches an atomic; the raw fn pointer is the
    // handler libc will call.
    unsafe {
        ffi::signal(
            ffi::SIGINT,
            on_signal as extern "C" fn(std::os::raw::c_int) as usize,
        );
        ffi::signal(
            ffi::SIGTERM,
            on_signal as extern "C" fn(std::os::raw::c_int) as usize,
        );
    }
}

/// Has a signal or `--stop-on-failopen` asked the run to stop?
#[must_use]
pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Did the sniffer observe a fail-open echo?
#[must_use]
pub fn fail_open_detected() -> bool {
    FAIL_OPEN.load(Ordering::SeqCst)
}

/// Test hook: clear every live-run latch.
pub fn reset_live_state() {
    STOP.store(false, Ordering::SeqCst);
    FAIL_OPEN.store(false, Ordering::SeqCst);
    BCAST_RX.store(0, Ordering::SeqCst);
    BYTES_TOTAL.store(0, Ordering::SeqCst);
    learned::reset();
}

// ---------------------------------------------------------------------------
// Live TX handle
// ---------------------------------------------------------------------------

/// An open libpcap TX handle on one interface.  Construction validates the
/// interface exactly like C's `pcap_open_live` failure path.
pub struct LiveTx {
    handle: *mut ffi::pcap_t,
}

// SAFETY: libpcap handles are thread-confined by convention; the live layer
// keeps each handle on one thread (the engine's emitter).  libpcap itself
// has no global mutable state that pcap_inject touches on a dedicated handle.
unsafe impl Send for LiveTx {}

impl LiveTx {
    /// `pcap_open_live(dev, MAX_PACKET_SIZE, 1, 1000)` (flood.c:736).
    ///
    /// # Errors
    /// Returns the libpcap error text when the interface cannot be opened.
    pub fn open(interface: &str) -> Result<Self, String> {
        let mut errbuf = [0_i8; ffi::PCAP_ERRBUF_SIZE];
        let ciface = std::ffi::CString::new(interface)
            .map_err(|_| format!("invalid interface name '{interface}'"))?;
        // SAFETY: ciface lives for the call; errbuf is a valid buffer with
        // libpcap's documented size.
        let handle = unsafe {
            ffi::pcap_open_live(
                ciface.as_ptr(),
                crate::config::MAX_PACKET_SIZE,
                1,
                1000,
                errbuf.as_mut_ptr().cast::<std::os::raw::c_char>(),
            )
        };
        if handle.is_null() {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            return Err(msg);
        }
        Ok(Self { handle })
    }

    /// `pcap_inject` (flood.c:845).  `true` when the full frame went out.
    pub fn send(&mut self, frame: &[u8]) -> bool {
        // SAFETY: handle is a live pcap_t from pcap_open_live; frame is a
        // valid read-only buffer for the call.
        // Frame lengths are bounded by MAX_PACKET_SIZE (9216), far below
        // i32::MAX — the conversion cannot fail.
        let flen = i32::try_from(frame.len()).unwrap_or(i32::MAX);
        unsafe { ffi::pcap_inject(self.handle, frame.as_ptr().cast(), frame.len()) >= flen }
    }

    /// `pcap_geterr` for the last failure.
    #[must_use]
    pub fn last_error(&self) -> String {
        // SAFETY: handle is live; the returned string is libpcap-owned
        // static storage valid until the next call.
        unsafe { CStr::from_ptr(ffi::pcap_geterr(self.handle)) }
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for LiveTx {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: handle was opened by pcap_open_live and is not yet closed.
            unsafe { ffi::pcap_close(self.handle) };
        }
    }
}

// ---------------------------------------------------------------------------
// LiveSink — the FrameSink that actually transmits
// ---------------------------------------------------------------------------

/// Live pacing state (the per-thread schedule state C keeps in locals).
struct Pacing {
    /// Frames sent since the last adaptive check.
    since_adaptive: u64,
    /// `bcast_rx` at the last adaptive check.
    last_bcast: u64,
    /// Burst counter: frames since the last burst gap.
    burst_local: u64,
    /// Consecutive inject failures.
    inject_failures: u32,
    /// Warned-once latch for the failure message.
    warned: bool,
    /// Next absolute shot time for the paced rate (C's `clock_gettime`
    /// token bucket: frames land at start + k*period, so scheduler jitter
    /// is absorbed instead of accumulating as with relative sleeps).
    next_shot: Option<std::time::Instant>,
}

impl Pacing {
    /// Advance the token bucket for one frame and return the wait until
    /// this frame's absolute shot time (C's `clock_gettime` schedule:
    /// frame k lands at start + k*period, so a late scheduler wakeup is
    /// absorbed by the next shot instead of shifting every later frame).
    /// `None` = send immediately.
    fn pace_shot(
        &mut self,
        now: std::time::Instant,
        period: std::time::Duration,
    ) -> Option<std::time::Duration> {
        match self.next_shot {
            None => {
                self.next_shot = Some(now + period);
                None
            }
            Some(d) if d > now => {
                self.next_shot = Some(d + period);
                Some(d - now)
            }
            Some(d) => {
                // Fell behind (stall or pause resume): skip missed shots in
                // one arithmetic step.  The resumed schedule point is
                // within one period of `now` by construction (skipped =
                // behind/period + 1); on an absurd stall the u128->u64
                // saturation fallback clamps to now + one period instead
                // of overflowing the Instant.
                // `period` is 1e9/pps with pps >= 1: at most 1e9 ns, so
                // the u128->u64 narrowing cannot truncate.
                let period_u = u128::from(u64::try_from(period.as_nanos()).unwrap_or(u64::MAX));
                let behind = (now - d).as_nanos();
                let skipped = 1 + behind / period_u;
                let next = d + std::time::Duration::from_nanos(
                    u64::try_from(skipped * period_u).unwrap_or(u64::MAX),
                );
                let shot = if next > now { now + period } else { next };
                self.next_shot = Some(shot);
                Some(shot.saturating_duration_since(now))
            }
        }
    }
}

/// Transmits every built frame through libpcap with C's worker semantics.
pub struct LiveSink {
    tx: LiveTx,
    /// Current pps, shared with the engine: the TUI's +/- keys and the
    /// sweep/scenario orchestrator change the rate mid-run, and C's workers
    /// read `conf.pps` per frame.  The engine stores the shadow rate here
    /// every tick; `pace()` reads it per frame.
    rate: std::sync::Arc<std::sync::atomic::AtomicI32>,
    burst_count: i32,
    burst_gap_ms: i32,
    adaptive: bool,
    state: Pacing,
    /// Successful sends (C's `local_sent` flushes into the shared total).
    sent: std::sync::Arc<AtomicU64>,
}

impl LiveSink {
    /// Open the interface and derive the pacing knobs from the config.
    ///
    /// # Errors
    /// Same as [`LiveTx::open`] — the libpcap error text.
    pub fn open(cfg: &Config) -> Result<Self, String> {
        let tx = LiveTx::open(&cfg.interface)?;
        Ok(Self {
            tx,
            rate: std::sync::Arc::new(std::sync::atomic::AtomicI32::new(cfg.pps)),
            burst_count: cfg.burst_count,
            burst_gap_ms: cfg.burst_gap_ms,
            adaptive: cfg.adaptive != 0,
            state: Pacing {
                since_adaptive: 0,
                last_bcast: 0,
                burst_local: 0,
                inject_failures: 0,
                warned: false,
                next_shot: None,
            },
            sent: std::sync::Arc::new(AtomicU64::new(0)),
        })
    }

    /// The shared successful-send counter for `EngineDeps.sent_counter`.
    #[must_use]
    pub fn counter(&self) -> std::sync::Arc<AtomicU64> {
        self.sent.clone()
    }

    /// The shared rate cell the engine updates from the per-tick shadow.
    #[must_use]
    pub fn rate_cell(&self) -> std::sync::Arc<std::sync::atomic::AtomicI32> {
        std::sync::Arc::clone(&self.rate)
    }

    fn pace(&mut self) {
        let pps = self.rate.load(std::sync::atomic::Ordering::Relaxed);
        if self.burst_count == 0 && pps > 0 {
            let period = std::time::Duration::from_nanos(
                1_000_000_000_u64 / u64::try_from(pps).unwrap_or(1),
            );
            if let Some(wait) = self.state.pace_shot(std::time::Instant::now(), period) {
                std::thread::sleep(wait);
            }
        }
        // Burst mode (flood.c:855-861): after `burst_count` frames, pause.
        if self.burst_count > 0 {
            self.state.burst_local += 1;
            if self.state.burst_local >= u64::try_from(self.burst_count).unwrap_or(u64::MAX) {
                let gap_ms = u64::try_from(self.burst_gap_ms).unwrap_or(0);
                if gap_ms > 0 {
                    ffi::sleep_ns(gap_ms * 1_000_000);
                }
                self.state.burst_local = 0;
            }
        }
        // Adaptive throttle (flood.c:954-958): every 1024 frames, sleep 5 ms
        // when broadcast traffic spiked since the last check.
        if self.adaptive
            && self.state.since_adaptive > 0
            && (self.state.since_adaptive & ADAPTIVE_CHECK_MASK) == 0
        {
            let cur = BCAST_RX.load(Ordering::SeqCst);
            if cur.saturating_sub(self.state.last_bcast) > ADAPTIVE_BCAST_DELTA {
                ffi::sleep_ns(5_000_000);
            }
            self.state.last_bcast = cur;
        }
    }
}

impl FrameSink for LiveSink {
    /// Send one frame.  On failure: warn once, log an `error` event, and
    /// after `MAX_INJECT_FAILURES` consecutive failures stop the run the
    /// way C's worker exits (flood.c:846-858).
    fn emit(&mut self, frame: &[u8]) {
        if stop_requested() {
            return;
        }
        // C flood.c:749-752: workers hold in STANDBY until `is_started`,
        // then pause between frames while `is_paused` — both a 50 ms poll.
        // Only a gate that actually fired resets the shot clock below; the
        // first port reset it unconditionally, which reduced the token
        // bucket to no pacing at all — every frame took the fresh-schedule
        // branch and paced runs went out at wire speed.
        let gated = !STARTED.load(Ordering::SeqCst) || PAUSED.load(Ordering::SeqCst);
        while !STARTED.load(Ordering::SeqCst) && !stop_requested() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        while PAUSED.load(Ordering::SeqCst) && !stop_requested() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if stop_requested() {
            return;
        }
        // A standby/pause gap must not turn into a catch-up burst: the
        // schedule restarts from now.
        if gated {
            self.state.next_shot = None;
        }
        self.state.since_adaptive += 1;
        self.pace();
        if self.tx.send(frame) {
            self.state.inject_failures = 0;
            self.sent.fetch_add(1, Ordering::SeqCst);
            BYTES_TOTAL.fetch_add(u64::try_from(frame.len()).unwrap_or(0), Ordering::SeqCst);
        } else {
            self.state.inject_failures += 1;
            if !self.state.warned {
                self.state.warned = true;
                eprintln!(
                    "Worker 0: injection failed: {} — try running with sudo",
                    self.tx.last_error()
                );
                crate::engine::log_event_global(
                    "error",
                    "injection failed — try running with sudo",
                );
            }
            if self.state.inject_failures >= MAX_INJECT_FAILURES {
                eprintln!("Worker 0: {MAX_INJECT_FAILURES} consecutive inject failures, exiting");
                STOP.store(true, Ordering::SeqCst);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sniffer thread
// ---------------------------------------------------------------------------

/// Flags the sniffer thread reads once at spawn (C reads the globals).
#[derive(Debug, Clone, Copy)]
pub struct SniffFlags {
    pub learning: bool,
    pub adaptive: bool,
    pub detect: bool,
}

/// Spawn the sniffer thread (basidium.c:712-719): started when learning,
/// adaptive, or fail-open detection is requested.
///
/// # Errors
/// Propagates `std::thread::Builder::spawn` failures.
pub fn spawn_sniffer(
    interface: String,
    flags: SniffFlags,
    probe: u16,
    stop_on_failopen: bool,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("basidium-sniffer".into())
        .spawn(move || sniffer_loop(&interface, flags, probe, stop_on_failopen))?;
    Ok(())
}

fn sniffer_loop(interface: &str, flags: SniffFlags, probe: u16, stop_on_failopen: bool) {
    // C: pcap_open_live(iface, 65535, 1, 100) — wide snaplen so the IP
    // header past the Ethernet header is visible to the probe check.
    let mut errbuf = [0_i8; ffi::PCAP_ERRBUF_SIZE];
    let Ok(ciface) = std::ffi::CString::new(interface) else {
        return;
    };
    // SAFETY: same contract as LiveTx::open.
    let handle = unsafe {
        ffi::pcap_open_live(
            ciface.as_ptr(),
            65535,
            1,
            100,
            errbuf.as_mut_ptr().cast::<std::os::raw::c_char>(),
        )
    };
    if handle.is_null() {
        eprintln!(
            "Sniffer failed: {}",
            unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy()
        );
        return;
    }
    let mut scratch: Vec<u8> = Vec::with_capacity(65535);
    let bcast = [0xff_u8; 6];
    while !stop_requested() {
        let mut hdr: *mut ffi::pcap_pkthdr = std::ptr::null_mut();
        let mut data: *const u8 = std::ptr::null();
        // SAFETY: hdr/data are valid out-params for the call; the returned
        // packet memory stays valid until the next pcap call on this handle
        // (we copy before touching the handle again).
        let rc = unsafe {
            ffi::pcap_next_ex(
                handle,
                std::ptr::addr_of_mut!(hdr),
                std::ptr::addr_of_mut!(data),
            )
        };
        if rc <= 0 || hdr.is_null() || data.is_null() {
            continue;
        }
        // SAFETY: rc > 0 ⇒ hdr points at a valid header, data at caplen bytes.
        let pkt = unsafe {
            let len = usize::try_from((*hdr).caplen).unwrap_or(0);
            std::slice::from_raw_parts(data, len)
        };
        if pkt.len() < 14 {
            continue;
        }
        scratch.clear();
        scratch.extend_from_slice(pkt);
        // Learning (flood.c:270-275).
        if flags.learning {
            let src = [
                scratch[6],
                scratch[7],
                scratch[8],
                scratch[9],
                scratch[10],
                scratch[11],
            ];
            if !learned::is_learned(&src) {
                learned::learn(&src);
            }
        }
        // Fail-open detection (flood.c:277-302): an IP frame whose ip_id is
        // our probe signature came back from the wire — the switch flooded
        // our injected traffic (fail-open).  macOS BPF echoes TX locally;
        // README documents the resulting false positives there.
        if flags.detect
            && !FAIL_OPEN.load(Ordering::SeqCst)
            && u16::from_be_bytes([scratch[12], scratch[13]]) == 0x0800
            && scratch.len() >= 34
        {
            let ip_id = u16::from_be_bytes([scratch[18], scratch[19]]);
            if ip_id == probe {
                FAIL_OPEN.store(true, Ordering::SeqCst);
                crate::engine::log_event_global(
                    "FAIL_OPEN",
                    "Switch fail-open detected — injected frames echoed back",
                );
                if stop_on_failopen {
                    STOP.store(true, Ordering::SeqCst);
                }
            }
        }
        // Adaptive input (flood.c:304-306): broadcast destinations.
        if flags.adaptive && scratch[..6] == bcast {
            BCAST_RX.fetch_add(1, Ordering::SeqCst);
        }
    }
    // SAFETY: opened above, not yet closed.
    unsafe { ffi::pcap_close(handle) };
}

// ---------------------------------------------------------------------------
// PCAP replay (flood.c:978-1023 + basidium.c:770-780, 862-885)
// ---------------------------------------------------------------------------

/// The full `--pcap-replay` run: replay a capture file onto the interface
/// while the main loop samples status once per second, then assemble the
/// same plain-run outputs the engine produces.
///
/// The reader is the pure-Rust [`crate::pcapfile`] parser; injection uses
/// the live TX handle with C's replay pacing (plain usleep per frame,
/// capped at 999 999 µs; no pacing when `-r` is unset).
///
/// # Errors
/// Propagates the reader's and the TX handle's open errors.
pub fn run_replay(cfg: &Config) -> Result<crate::engine::EngineOutput, String> {
    let start_time = crate::engine::unix_now();
    let mut reader =
        crate::pcapfile::Reader::open(&cfg.pcap_replay_file).map_err(|e| e.to_string())?;
    let mut tx = LiveTx::open(&cfg.interface)?;
    let mode = cfg.mode.to_string();
    let mut out = crate::engine::EngineOutput::default();
    crate::engine::log_event_global("START", "Stress test started");

    if cfg.ndjson == 0 {
        out.print(&format!("Replaying: {}\n", cfg.pcap_replay_file));
    }

    let mut total: u64 = 0;
    let mut last_total: u64 = 0;
    let mut peak: u64 = 0;
    let mut warned = false;
    let mut window = std::time::Instant::now();
    for rec in &mut reader {
        if stop_requested()
            || (cfg.count > 0 && total >= u64::try_from(cfg.count).unwrap_or(u64::MAX))
        {
            break;
        }
        // C's replay loop breaks on pcap_next_ex <= 0 (flood.c:993): a
        // corrupt record ends the replay gracefully — what was read so far
        // still counts and the run finishes normally.
        let Ok(rec) = rec else { break };
        if cfg.pps > 0 {
            let us = 1_000_000_u64 / u64::try_from(cfg.pps).unwrap_or(1);
            ffi::sleep_ns(us.min(999_999) * 1_000);
        }
        if tx.send(&rec.data) {
            total += 1;
            BYTES_TOTAL.fetch_add(u64::try_from(rec.data.len()).unwrap_or(0), Ordering::SeqCst);
        } else if !warned {
            // C warns once (flood.c:1005-1011) and keeps replaying.
            warned = true;
            eprintln!("pcap replay: pcap_inject failed: {}", tx.last_error());
        }
        if window.elapsed().as_secs() >= 1 {
            let delta = total - last_total;
            if delta > peak {
                peak = delta;
            }
            let failopen = u32::from(fail_open_detected());
            out.print(&crate::engine::status_line(
                cfg,
                total,
                delta,
                &mode,
                crate::engine::unix_now(),
                failopen,
            ));
            last_total = total;
            window = std::time::Instant::now();
        }
    }
    let _ = reader; // final parse errors past the loop are not C-fatal either

    if cfg.ndjson == 0 {
        out.print("\n");
    }
    crate::engine::log_event_global("STOP", "Stress test finished");
    crate::engine::drain_global_events(&mut out.events);
    if cfg.ndjson == 0 {
        out.print(&format!("Done. Total sent: {total}  Peak PPS: {peak}\n"));
    }

    // Session report (basidium.c:888): `--report` (even bare) or any
    // orchestrator.  Replay never runs the orchestrators (the sweep would
    // fight the replay's pacing), so the report is the plain shape.
    if cfg.report_path_set
        || cfg.sweep_enabled != 0
        || cfg.nccl != 0
        || !cfg.scenario_file.is_empty()
    {
        out.report = Some(crate::report::ReportData {
            generated: format!("{}Z", crate::engine::utc_iso(crate::engine::unix_now())),
            interface: cfg.interface.clone(),
            mode: mode.clone(),
            threads: cfg.threads,
            vlan: (cfg.vlan_id > 0).then_some(crate::report::VlanSettings {
                vlan_id: cfg.vlan_id,
                vlan_pcp: cfg.vlan_pcp,
            }),
            pfc: (mode == "pfc").then_some(crate::report::PfcSettings {
                priority: cfg.pfc_priority,
                quanta: cfg.pfc_quanta,
            }),
            pps_target: cfg.pps,
            packet_size: if cfg.packet_size > 0 {
                cfg.packet_size
            } else {
                60
            },
            duration_s: i64::try_from(crate::engine::unix_now().saturating_sub(start_time))
                .unwrap_or(i64::MAX),
            total_packets: total,
            peak_pps: peak,
            sweep: None,
            scenario: None,
            nccl: None,
            nic_stats: None, // sysfs sampling is Linux-only; C reports none on error too
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::Pacing;

    fn pacing() -> Pacing {
        Pacing {
            since_adaptive: 0,
            last_bcast: 0,
            burst_local: 0,
            inject_failures: 0,
            warned: false,
            next_shot: None,
        }
    }

    /// Without a gate, the schedule must HOLD across frames: the second
    /// frame waits out the remainder of the period instead of going out
    /// immediately.  (The first port reset the schedule on every emit,
    /// which disabled pacing entirely — paced runs went out at wire speed.)
    #[test]
    fn pace_holds_schedule_across_frames_without_gate() {
        let mut p = pacing();
        let period = std::time::Duration::from_millis(100);
        let t0 = std::time::Instant::now();
        assert_eq!(p.pace_shot(t0, period), None); // frame 1: immediate
        let t1 = t0 + std::time::Duration::from_millis(10);
        let wait = p.pace_shot(t1, period).expect("second frame must pace");
        assert!(wait >= std::time::Duration::from_millis(80));
        assert!(wait <= std::time::Duration::from_millis(91));
    }

    /// A gate (standby/pause) resets the schedule: the next frame is
    /// immediate and the one after paces from there — no catch-up burst.
    #[test]
    fn pace_gate_reset_restarts_schedule_without_burst() {
        let mut p = pacing();
        let period = std::time::Duration::from_millis(100);
        let t0 = std::time::Instant::now();
        assert_eq!(p.pace_shot(t0, period), None);
        let t1 = t0 + std::time::Duration::from_millis(500);
        p.next_shot = None; // what emit() does when the gate fired
        assert_eq!(p.pace_shot(t1, period), None);
        let t2 = t1 + std::time::Duration::from_millis(10);
        let wait = p.pace_shot(t2, period).expect("paced after gate");
        assert!(wait >= std::time::Duration::from_millis(80));
    }

    /// Behind the schedule with no gate (scheduler stall): the resumed
    /// shot is within one period of now — the bucket absorbs the jitter
    /// instead of shifting every later frame, and never overflows.
    #[test]
    fn pace_catchup_when_behind_without_gate() {
        let mut p = pacing();
        let t0 = std::time::Instant::now();
        for period_ns in [1_000_000_000_u64, 1_000_000, 1_000, 1] {
            let period = std::time::Duration::from_nanos(period_ns);
            p.next_shot = None;
            assert_eq!(p.pace_shot(t0, period), None);
            for behind_ns in [0_u64, 2_500_000, 60_000_000_000, u64::MAX / 2] {
                let t1 = t0
                    .checked_sub(std::time::Duration::from_nanos(behind_ns))
                    .unwrap();
                // Re-anchor: schedule from t1, then fall behind.
                p.next_shot = None;
                assert_eq!(p.pace_shot(t1, period), None);
                let late = t1 + 3 * period + period / 2;
                let wait = p
                    .pace_shot(late, period)
                    .expect("behind schedule still bounds");
                assert!(
                    wait <= period,
                    "period {period_ns} behind {behind_ns}: {wait:?}"
                );
            }
        }
    }
}

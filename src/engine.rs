//! The offline engine: the sweep/TCO/plain-run orchestrators from
//! `sweep_thread_func` (flood.c:1027-1157), `tco_thread_func`
//! (tco.c:122-246), and the CLI status loop (basidium.c:803-859), plus the
//! event log (`log_event`, flood.c:78-95) — expressed as clock- and
//! runner-injected functions so every decision branch is testable without
//! threads, an interface, or a GPU.
//!
//! PARITY MODEL: C runs workers, the orchestrator, and the status loop as
//! concurrent 1-second loops sharing atomics.  The offline engine
//! interleaves them deterministically inside one loop per tick: the pacer
//! emits the tick's frames (idealized: exactly the configured PPS, or the
//! whole remaining budget at once when PPS is 0 — C's unpaced worker
//! saturates within the observer's first second all the same), then the
//! tick's status line, then orchestrator bookkeeping.  Anything
//! wall-clock dependent (`pps_achieved`, `duration_s`, `peak_pps`) is
//! idealized; the golden report contract masks exactly those fields
//! (tests/golden/generate.py `VOLATILE_*`), so the structure stays pinned
//! while the jitter is not.  Status lines stop once C's main loop would
//! have broken out (count reached / duration elapsed) while orchestrator
//! holds continue, matching C.
//!
//! Live injection (raw socket/pcap TX), the sniffer, and the TUI are the
//! Phase 3b/4 surfaces and are not here.

use crate::config::Config;
use crate::nccl::{NcclRun, best_bus_bw};
use crate::report::{
    NcclReport, NicDelta, ReportData, ScenarioReport, ScenarioStep, SweepReport, SweepStep,
};
use crate::tco::Scenario;

/// C `MAX_SWEEP_STEPS` (flood.h): the sweep loop's hard step cap.
pub const MAX_SWEEP_STEPS: i32 = 128;

/// Cap on one unpaced tick (PPS 0, no `-n` budget): a stand-in for
/// machine-speed TX.  C's unpaced worker is bounded only by the
/// orchestrator ending the run; the value only surfaces in fields the
/// golden contract masks.
const UNPACED_TICK_CAP: u64 = 10_000_000;

/// One 1-second tick.  Real runs sleep; tests freeze time and count ticks.
pub trait Clock {
    /// Advance one second (C `sleep(1)`).
    fn tick(&mut self);
    /// C `time(NULL)`.
    fn now(&self) -> u64;
}

/// Production clock.
#[derive(Debug, Default)]
pub struct RealClock;

impl Clock for RealClock {
    fn tick(&mut self) {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    fn now(&self) -> u64 {
        unix_now()
    }
}

/// C `time(NULL)`.
#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Live-run clock: `now` is wall time; `tick` sleeps only the remainder of
/// the current 1-second window.  The live sink does the per-frame pacing,
/// and C's main loop does `sleep(1)` then sample (basidium.c:839) — this
/// keeps the same cadence no matter how long a tick's sends take.
#[derive(Debug)]
pub struct WallClock {
    epoch: std::time::Instant,
}

impl WallClock {
    /// Anchor the 1-second windows at construction.
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: std::time::Instant::now(),
        }
    }
}

impl Default for WallClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for WallClock {
    fn tick(&mut self) {
        let elapsed = self.epoch.elapsed();
        let target = std::time::Duration::from_secs(elapsed.as_secs() + 1);
        let rest = target.saturating_sub(elapsed);
        if !rest.is_zero() {
            std::thread::sleep(rest);
        }
    }

    fn now(&self) -> u64 {
        unix_now()
    }
}

/// Background NCCL runner — C `nccl_launch()` and the status poll split
/// into two calls so the orchestrator can hold the measurement window
/// between them.  `poll` returns the completed run exactly once.
pub trait NcclRunner {
    /// C `nccl_launch() == 0`: a run started.  `false` = busy or spawn
    /// failure (C logs "NCCL launch failed (busy or error)").
    fn start(&mut self) -> bool;
    /// Non-blocking status check: `Some` when the started run finished.
    fn poll(&mut self) -> Option<NcclRun>;
    /// C `nccl.baseline_bus_bw`.
    fn baseline(&self) -> f64;
    /// C `nccl_set_baseline()`: best busbw of the finished run.
    fn set_baseline_from_last(&mut self);
    /// C `nccl.result_count` of the last finished run (report `"runs"`).
    fn last_result_count(&self) -> usize;
    /// C `nccl.last_bus_bw` (representative: LAST parsed row).
    fn last_busbw(&self) -> Option<f64>;
    /// C `nccl.last_alg_bw`.
    fn last_algbw(&self) -> Option<f64>;
}

/// Production runner: `run_nccl` on a worker thread, result delivered by
/// channel (the detached pthread of nccl.c:200-213, made joinable so a
/// dropped runner reaps its thread).
#[derive(Debug)]
pub struct SubprocessNccl {
    binary: String,
    args: String,
    baseline: f64,
    last: Option<NcclRun>,
    pending: Option<std::sync::mpsc::Receiver<NcclRun>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl SubprocessNccl {
    #[must_use]
    pub fn new(binary: &str, args: &str) -> Self {
        Self {
            binary: binary.to_string(),
            args: args.to_string(),
            baseline: 0.0,
            last: None,
            pending: None,
            worker: None,
        }
    }
}

impl NcclRunner for SubprocessNccl {
    fn start(&mut self) -> bool {
        if self.pending.is_some() {
            return false; // C: already RUNNING
        }
        let binary = self.binary.clone();
        let args = self.args.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.worker = Some(std::thread::spawn(move || {
            let _ = tx.send(crate::nccl::run_nccl(&binary, &args));
        }));
        self.pending = Some(rx);
        true
    }

    fn poll(&mut self) -> Option<NcclRun> {
        // Non-blocking: try_recv mirrors C's status test; taking `pending`
        // marks the slot free so a fresh launch can start.
        let rx = self.pending.take()?;
        if let Ok(run) = rx.try_recv() {
            self.last = Some(run.clone());
            return Some(run);
        }
        // Still running: put the channel back for the next poll.
        self.pending = Some(rx);
        None
    }

    fn baseline(&self) -> f64 {
        self.baseline
    }

    fn set_baseline_from_last(&mut self) {
        if let Some(run) = &self.last {
            let best = best_bus_bw(&run.results);
            if best > 0.0 {
                self.baseline = best;
            }
        }
    }

    fn last_result_count(&self) -> usize {
        self.last.as_ref().map_or(0, |r| r.results.len())
    }

    fn last_busbw(&self) -> Option<f64> {
        self.last.as_ref().and_then(NcclRun::last).map(|r| r.bus_bw)
    }

    fn last_algbw(&self) -> Option<f64> {
        self.last.as_ref().and_then(NcclRun::last).map(|r| r.alg_bw)
    }
}

impl Drop for SubprocessNccl {
    fn drop(&mut self) {
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

/// NIC counter sampler — C `nic_stats_read(conf.interface, …)`.
pub trait NicSampler {
    /// `None` = unavailable (what dry-run's non-interface name yields).
    fn read(&mut self, interface: &str) -> Option<crate::nic_stats::NicStats>;
}

/// Production sampler (Linux sysfs).
#[derive(Debug, Default)]
pub struct SysfsNic;

impl NicSampler for SysfsNic {
    fn read(&mut self, interface: &str) -> Option<crate::nic_stats::NicStats> {
        crate::nic_stats::read_linux(interface, crate::nic_stats::SYS_NET_ROOT)
    }
}

/// The dry-run transmitter: a per-tick frame budget shared the way C's
/// worker threads share `total_sent`.
#[derive(Debug)]
pub struct TxPacer {
    pub total_sent: u64,
    count: Option<u64>,
}

impl TxPacer {
    #[must_use]
    pub fn new(count: i32) -> Self {
        Self {
            total_sent: 0,
            count: (count > 0).then(|| u64::try_from(count).unwrap_or(u64::MAX)),
        }
    }

    /// Frames emitted during one 1-second tick at the given rate.
    fn tick(&mut self, pps: i32) -> u64 {
        let want = if pps <= 0 {
            UNPACED_TICK_CAP
        } else {
            u64::try_from(pps).unwrap_or(UNPACED_TICK_CAP)
        };
        let sent = match self.count {
            Some(budget) => want.min(budget.saturating_sub(self.total_sent)),
            None => want,
        };
        self.total_sent += sent;
        sent
    }

    /// Budget still open (C `total_sent < conf.count`, always true at 0).
    fn budget_open(&self) -> bool {
        self.count.is_none_or(|c| self.total_sent < c)
    }
}

/// An event for the `-l` log (C `log_event`): type + message + the tick's
/// timestamp.  The offline engine collects them and the caller writes the
/// file afterwards; the C thread appends during the run.
#[derive(Debug, Clone, PartialEq)]
pub struct LogEvent {
    pub ts: u64,
    pub kind: String,
    pub msg: String,
}

impl LogEvent {
    /// One JSON line exactly as flood.c:87-91 emits it — UTC instead of
    /// localtime (documented divergence; the suite only JSON-parses the
    /// stream).  Escaping per `log_write_json_str` (flood.c:64-76).
    #[must_use]
    pub fn to_line(&self) -> String {
        let mut s = String::with_capacity(96);
        s.push_str("{\"timestamp\": \"");
        s.push_str(&utc_iso(self.ts));
        s.push_str("\", \"type\": ");
        push_json_str(&mut s, &self.kind);
        s.push_str(", \"message\": ");
        push_json_str(&mut s, &self.msg);
        s.push('}');
        s
    }
}

/// `log_write_json_str` (flood.c:64-76).
fn push_json_str(out: &mut String, s: &str) {
    use std::fmt::Write as _;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// UTC `%Y-%m-%dT%H:%M:%S` from a Unix timestamp (Howard Hinnant's
/// `civil_from_days`).  Used for `-l` timestamps; the report's `generated`
/// is C `localtime` with a literal `Z` (report.c:56-58) — a wart the Rust
/// port does not reproduce: it stamps true UTC.
#[must_use]
pub fn utc_iso(ts: u64) -> String {
    let (y, mo, d, h, mi, sec) = utc_parts(ts);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{sec:02}")
}

/// `(year, month, day, hour, minute, second)` for a Unix timestamp in UTC
/// (Howard Hinnant's civil-from-days algorithm).
#[must_use]
pub fn utc_parts(ts: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = i64::try_from(ts / 86_400).unwrap_or(0);
    let secs = ts % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    if mo <= 2 {
        y += 1;
    }
    (
        y,
        u32::try_from(mo).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
        u32::try_from(secs / 3_600).unwrap_or(0),
        u32::try_from((secs / 60) % 60).unwrap_or(0),
        u32::try_from(secs % 60).unwrap_or(0),
    )
}

/// Per-run mutable state mirroring C's shared globals.
#[derive(Debug)]
struct RunState {
    /// `mode_to_string(conf.mode)` as of the last step change (NDJSON and
    /// the report read the CURRENT mode, which a scenario mutates).
    current_mode: &'static str,
    /// `conf.pps` as of the last step change (report `pps_target`).
    current_pps: i32,
    peak_pps: u64,
}

/// Everything one offline run produces.
#[derive(Debug, Default)]
pub struct EngineOutput {
    /// Exact bytes C would print to stdout (banners, progress, NDJSON,
    /// "Done." line, "Report written to:" note is added by the caller).
    pub stdout: Vec<u8>,
    /// `-l` events in emission order.
    pub events: Vec<LogEvent>,
    /// The session report payload; `None` when C would not write one
    /// (`report_path` unset AND no sweep/nccl/scenario).
    pub report: Option<ReportData>,
    /// Exit code: 0 success, 2 stop-on-degradation.  Fail-open detection
    /// is a live-mode feature and cannot fire offline.
    pub exit_code: i32,
    pub degradation_detected: bool,
    pub total_sent: u64,
    pub peak_pps: u64,
}

impl EngineOutput {
    /// Append exact output bytes (also used by the live replay path).
    pub fn print(&mut self, s: &str) {
        self.stdout.extend_from_slice(s.as_bytes());
    }
}

/// Wiring for one run.
/// Destination for actually-built frames (C's `pcap_dump` path).  The
/// offline engine otherwise only counts frames; building is invisible
/// outside `--pcap-out`, so it only happens when a sink is attached.
pub trait FrameSink {
    fn emit(&mut self, frame: &[u8]);
}

/// libpcap-format file writer (the `--pcap-out` target).  Record headers
/// use the wall clock; the golden contract pins frame bytes only.
pub struct PcapSink<W: std::io::Write> {
    inner: W,
    header_written: bool,
}

impl<W: std::io::Write> PcapSink<W> {
    #[must_use]
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            header_written: false,
        }
    }
}

impl<W: std::io::Write> FrameSink for PcapSink<W> {
    // The casts are the pcap record-header format: u32 timestamps and
    // lengths (unix seconds fit until 2106; frames are <= MAX_PACKET_SIZE).
    #[allow(clippy::cast_possible_truncation)]
    fn emit(&mut self, frame: &[u8]) {
        if !self.header_written {
            self.header_written = true;
            let mut gh = [0_u8; 24];
            gh[..4].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE magic
            gh[4..6].copy_from_slice(&2_u16.to_le_bytes());
            gh[6..8].copy_from_slice(&4_u16.to_le_bytes());
            gh[16..20].copy_from_slice(&65_535_u32.to_le_bytes()); // snaplen
            gh[20..24].copy_from_slice(&1_u32.to_le_bytes()); // DLT_EN10MB
            let _ = self.inner.write_all(&gh);
        }
        let mut rec = [0_u8; 16];
        rec[..4].copy_from_slice(&(unix_now() as u32).to_le_bytes());
        rec[8..12].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        rec[12..16].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        let _ = self.inner.write_all(&rec);
        let _ = self.inner.write_all(frame);
    }
}

/// C's worker entropy seed (getrandom): 8 bytes from /dev/urandom, falling
/// back to the wall clock when it cannot be read.
#[must_use]
pub fn entropy_seed() -> u64 {
    use std::io::Read as _;
    let mut buf = [0_u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
    {
        u64::from_le_bytes(buf)
    } else {
        unix_now() ^ u64::from(std::process::id()).rotate_left(32)
    }
}

pub struct EngineDeps<'a> {
    pub clock: &'a mut dyn Clock,
    pub nccl: Option<&'a mut dyn NcclRunner>,
    pub nic: Option<&'a mut dyn NicSampler>,
    /// C global `start_time` (basidium.c:709, set at startup).
    pub start_time: u64,
    /// Frame sink for `--pcap-out` runs.  `None` counts frames without
    /// building them — byte-identical for every pinned output, because C
    /// builds its dry-run frames into /dev/null.  Owned (boxed) so callers
    /// can hand over a live or file sink without borrow gymnastics.
    pub sink: Option<Box<dyn FrameSink + 'a>>,
    /// Worker RNG stream for frame construction (created on first use).
    pub rng: Option<crate::rng::RngState>,
    /// `--seed` (or OS entropy) driving `rng`.
    pub seed: u64,
    /// Probe signature so builders' `packet_size` detection matches C.
    pub probe: u16,
    /// Live runs: the main loop consults the shared `is_running` latch
    /// (C flood.c:214) — SIGINT/SIGTERM and `--stop-on-failopen` set it,
    /// and a `true` read stops the loop exactly like C's `is_running == 0`.
    /// `false` for offline/test runs (nothing can set it).
    pub live_stop: bool,
    /// Live runs: frames ACTUALLY sent (C's `total_sent` is the workers'
    /// successful-inject sum, not the pacer's ideal).  The main loop
    /// reconciles `tx.total_sent` from this after each emit batch, so a
    /// dead interface keeps the total at 0 and a `-c` budget never fills —
    /// exactly like C's warn-and-return worker.  `None` offline.
    pub sent_counter: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// Live runs: the shared rate cell (`LiveSink::rate_cell`) the engine
    /// stores the current shadow pps into each frame, so TUI +/- and
    /// orchestrator step rates take effect per frame like C's shared
    /// `conf.pps`.  `None` offline (the offline pacer is engine-local).
    pub rate_cell: Option<std::sync::Arc<std::sync::atomic::AtomicI32>>,
    /// True when the sink sends to a live interface: selects the per-frame
    /// emission loop (C's worker structure) over the offline window loop,
    /// which would serialize the per-frame token bucket with the main
    /// loop's 1-second status sleep and halve the rate.
    pub live: bool,
    /// TUI mode: the shared live-mutation cell (C's global `conf` mutated
    /// by the TUI loop while workers read it per frame).  `None` offline.
    pub tui_cell: Option<&'a std::sync::Mutex<TuiLive>>,
}

/// Live TUI mutations (C's shared `conf` between the TUI loop and the
/// workers).  The TUI thread writes; `run_plain`/`run_step_inner` read per
/// tick, so keys and the engine share the same last-writer-wins semantics
/// C gets from globals.  NCCL keys are requests: the TUI sets `*_req`, the
/// engine drives its `NcclRunner` and answers through the `*_ack` fields.
#[derive(Debug, Clone, Default)]
// C-parity: this mirrors C's flat `conf`/nccl globals the TUI reads and
// writes; a nested grouping would be a different shape than the port.
#[allow(clippy::struct_field_names)]
#[allow(clippy::struct_excessive_bools)]
pub struct TuiLive {
    pub pps: i32,
    pub stealth: i32,
    pub stealth_oui: [u8; 3],
    pub vlan_id: i32,
    /// Current mode as an index into `modes::MODES` (C: `conf.mode` was a
    /// small int shared with the workers; `Config::mode` is the `&'static
    /// str` form — an index keeps the per-frame cell copy allocation-free).
    /// The orchestrator publishes the step mode here at step entry; the
    /// TUI never writes it.
    pub mode: u8,
    pub nccl_launch_req: bool,
    pub nccl_baseline_req: bool,
    /// Set by the engine after acting on a launch request.
    pub nccl_launch_ack: Option<bool>,
    /// Set by the engine after acting on a baseline request.
    pub nccl_baseline_ack: bool,
    /// True while the launched NCCL run has not finished yet.
    pub nccl_running: bool,
    pub nccl_last_busbw: Option<f64>,
    pub nccl_baseline: f64,
    // Sweep/scenario step display (C: the TUI reads the TCO thread's
    // globals).  The orchestrator sets index/total at step entry,
    // `run_step_inner` sets mode/pps and counts the hold down per tick.
    pub sweep_step: i32,
    pub sweep_total: i32,
    pub step_mode: String,
    pub step_remaining_s: i64,
}

/// Per-frame light apply for the live loop: copy the five worker-visible
/// fields (C's workers read `conf.pps/mode/stealth/oui/vlan` per frame)
/// and publish the rate into the sink's shared cell.  No NCCL service and
/// no runner poll here — those are the per-second full apply's job
/// (waitpid/WNOHANG per frame would eat the frame budget).
fn apply_tui_cell_light(
    cell: Option<&std::sync::Mutex<TuiLive>>,
    shadow: &mut Config,
    rate_cell: Option<&std::sync::Arc<std::sync::atomic::AtomicI32>>,
) {
    if let Some(rate) = rate_cell {
        rate.store(shadow.pps, std::sync::atomic::Ordering::Relaxed);
    }
    let Some(cell) = cell else {
        return;
    };
    let t = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    shadow.pps = t.pps;
    shadow.stealth = t.stealth;
    shadow.stealth_oui = t.stealth_oui;
    shadow.vlan_id = t.vlan_id;
    shadow.mode = crate::modes::MODES[usize::from(t.mode.min(7))];
    if let Some(rate) = rate_cell {
        rate.store(shadow.pps, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Apply the TUI cell to a per-tick config shadow and service NCCL keys
/// (C: the TUI calls `nccl_launch`/`nccl_set_baseline` on the shared
/// global; here the single-threaded runner is owned by the engine).
fn apply_tui_cell<R: NcclRunner + ?Sized>(
    cell: Option<&std::sync::Mutex<TuiLive>>,
    cfg: &mut Config,
    mut nccl: Option<&mut R>,
) {
    let Some(cell) = cell else {
        return;
    };
    let mut t = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cfg.pps = t.pps;
    cfg.stealth = t.stealth;
    cfg.stealth_oui = t.stealth_oui;
    cfg.vlan_id = t.vlan_id;
    cfg.mode = crate::modes::MODES[usize::from(t.mode.min(7))];
    // C: the TUI calls nccl_launch/nccl_set_baseline on the shared global;
    // here the runner is engine-owned, so requests round-trip via the cell.
    if t.nccl_launch_req {
        t.nccl_launch_req = false;
        if let Some(n) = nccl.as_mut() {
            let ok = n.start();
            t.nccl_running = ok;
            t.nccl_launch_ack = Some(ok);
        }
    }
    if t.nccl_baseline_req {
        t.nccl_baseline_req = false;
        if let Some(n) = nccl.as_mut() {
            n.set_baseline_from_last();
            t.nccl_baseline_ack = true;
        }
    }
    if let Some(n) = nccl.as_mut() {
        if let Some(done) = n.poll() {
            t.nccl_running = false;
            t.nccl_last_busbw = done.last().map(|r| r.bus_bw);
        }
        t.nccl_baseline = n.baseline();
    }
}

/// Cross-thread event queue for the live layer (C's `log_event` appends from
/// any thread; the engine drains the queue into its own event list at run
/// end so `-l` files see sniffer/worker events too).
static GLOBAL_EVENTS: std::sync::Mutex<Vec<LogEvent>> = std::sync::Mutex::new(Vec::new());

/// Append an event from outside the engine (live sink, sniffer).  The
/// timestamp is taken here, not by the caller.
pub fn log_event_global(kind: &str, msg: &str) {
    if let Ok(mut q) = GLOBAL_EVENTS.lock() {
        q.push(LogEvent {
            ts: unix_now(),
            kind: kind.to_string(),
            msg: msg.to_string(),
        });
    }
}

/// Drain the global queue (order-preserving) into the caller's list.
pub fn drain_global_events(out: &mut Vec<LogEvent>) {
    if let Ok(mut q) = GLOBAL_EVENTS.lock() {
        out.append(&mut q);
    }
}

impl EngineDeps<'_> {
    /// Build and sink `delta` frames (the `--pcap-out` path; C builds each
    /// frame right before sending it).  Called once per tick, after the
    /// pacer's delta is known.  `tx` is reconciled from the live send
    /// counter when one is attached.
    fn emit_frames_tick(&mut self, cfg: &Config, delta: u64, tx: &mut TxPacer) {
        if self.sink.is_some() && delta > 0 {
            let mut rng = self
                .rng
                .take()
                .unwrap_or_else(|| crate::rng::init_seed(self.seed, 0));
            let frames = crate::builders::emit_frames_with(
                cfg,
                &mut rng,
                self.probe,
                usize::try_from(delta).unwrap_or(0),
            );
            self.rng = Some(rng);
            if let Some(sink) = self.sink.as_mut() {
                for f in frames {
                    sink.emit(&f);
                }
            }
        }
        // C's total_sent is the workers' successful-inject sum.  Reconcile
        // so budgets/status/report reflect reality, not the ideal pacer.
        if let Some(counter) = self.sent_counter.as_ref() {
            tx.total_sent = counter.load(std::sync::atomic::Ordering::SeqCst);
        }
        // Publish for the TUI dashboard (C's shared total_sent global).
        crate::live::publish_total(tx.total_sent);
    }
}

/// What the orchestrators hand back for report assembly.
#[derive(Debug, Default)]
struct OrchResult {
    degraded: bool,
    sweep: Option<SweepReport>,
    scenario: Option<ScenarioReport>,
    nccl: Option<NcclReport>,
}

/// The top-level offline run: banners, orchestrator dispatch, status
/// stream, "Done." summary, report payload, exit code.
pub fn run_offline(cfg: &Config, deps: &mut EngineDeps) -> EngineOutput {
    let mut out = EngineOutput::default();
    let mut events: Vec<LogEvent> = Vec::new();
    // START (basidium.c:710) is the first event C logs.
    events.push(LogEvent {
        ts: deps.start_time,
        kind: "START".to_string(),
        msg: "Stress test started".to_string(),
    });
    let mut tx = TxPacer::new(cfg.count);
    let mut state = RunState {
        current_mode: cfg.mode,
        current_pps: cfg.pps,
        peak_pps: 0,
    };

    // Startup banners (basidium.c:674-683, 686-695, 750-768) — never under
    // --ndjson.  Dry-run and pcap-out are mutually exclusive upstream.
    if cfg.dry_run != 0 && cfg.ndjson == 0 {
        out.print("Dry-run mode: building packets, no injection\n");
    }
    if !cfg.pcap_out_file.is_empty() && cfg.dry_run == 0 && cfg.ndjson == 0 {
        out.print(&format!(
            "PCAP output mode: writing to {}\n",
            cfg.pcap_out_file
        ));
    }
    if cfg.sweep_enabled != 0 && cfg.scenario_file.is_empty() && cfg.ndjson == 0 {
        out.print(&format!(
            "Sweep: {}\u{2192}{} pps, step {}, hold {}s{}\n",
            cfg.sweep_start,
            cfg.sweep_end,
            cfg.sweep_step,
            cfg.sweep_hold,
            if cfg.nccl != 0 {
                " [NCCL correlation active]"
            } else {
                ""
            }
        ));
    }
    if !cfg.scenario_file.is_empty() && cfg.ndjson == 0 {
        out.print(&tco_banner(cfg));
    }

    // Worker startup lines (basidium.c:783-786): one per thread, after the
    // banners and before the main loop.  (The engine models threads as
    // virtual workers; the fixtures run -t 1, so thread 0's line is the
    // pinned one.)
    if cfg.verbose != 0 && cfg.ndjson == 0 {
        for i in 0..cfg.threads {
            out.print(&format!("[thread {i}] starting\n"));
        }
    }

    let orch = if cfg.sweep_enabled != 0 {
        run_sweep(cfg, deps, &mut tx, &mut state, &mut out, &mut events)
    } else if !cfg.scenario_file.is_empty() {
        // Parsed by the caller; an empty step list is C's "no steps"
        // immediate return (tco.c:143-144).
        let scenario = scenario_for(cfg);
        run_tco(
            cfg,
            &scenario,
            deps,
            &mut tx,
            &mut state,
            &mut out,
            &mut events,
        )
    } else {
        run_plain(cfg, deps, &mut tx, &mut state, &mut out);
        OrchResult::default()
    };

    // Main-loop tail (basidium.c:845-858): newline after the \r progress
    // line and the summary — skipped under --ndjson.
    if cfg.ndjson == 0 {
        out.print("\n");
        out.print(&format!(
            "Done. Total sent: {}  Peak PPS: {}\n",
            tx.total_sent, state.peak_pps
        ));
    }

    out.degradation_detected = orch.degraded;
    // Exit contract (basidium.c:899-910): degradation → 2.  Fail-open is a
    // live-mode feature and cannot fire offline.
    out.exit_code = if orch.degraded { 2 } else { 0 };
    out.total_sent = tx.total_sent;
    out.peak_pps = state.peak_pps;

    // Report payload (basidium.c:887-892): report_path or any orchestrator
    // flag produces one.
    if cfg.report_path_set
        || cfg.sweep_enabled != 0
        || cfg.nccl != 0
        || !cfg.scenario_file.is_empty()
    {
        out.report = Some(build_report(cfg, deps, &state, &tx, &orch));
    }

    // STOP (basidium.c:881) is logged even after a degradation halt.
    events.push(LogEvent {
        ts: deps.clock.now(),
        kind: "STOP".to_string(),
        msg: "Stress test finished".to_string(),
    });
    out.events = events;
    out
}

/// The TCO startup banner (basidium.c:765-768).
fn tco_banner(cfg: &Config) -> String {
    let scenario = scenario_for(cfg);
    let nccl_note = if cfg.nccl != 0 {
        " [NCCL correlation active]"
    } else {
        ""
    };
    format!(
        "TCO scenario: {} ({} steps){nccl_note}\n",
        scenario.name,
        scenario.steps.len()
    )
}

/// The parsed scenario for this run.  The engine keeps the file path in
/// `Config` and re-parses so the orchestrators stay pure functions of
/// `Config` (C parses once in main and passes the array around).
fn scenario_for(cfg: &Config) -> Scenario {
    match crate::tco::load(&cfg.scenario_file) {
        Ok(s) => s,
        // Unreachable in wired flow (main.rs validates first); an
        // empty scenario degrades to a no-op run rather than panicking.
        Err(_) => Scenario {
            name: String::new(),
            steps: Vec::new(),
        },
    }
}

/// The plain-run status loop (basidium.c:803-859 with no orchestrator):
/// ticks until the count budget or the session duration closes the run.
fn run_plain(
    cfg: &Config,
    deps: &mut EngineDeps,
    tx: &mut TxPacer,
    state: &mut RunState,
    out: &mut EngineOutput,
) {
    let mut last_total = 0_u64;
    // Live runs take C's worker structure: frames pace per frame inside
    // the sink's token bucket while this loop only samples status once per
    // second.  Emitting a window's frames and THEN sleeping the status
    // second would serialize the two sleeps and halve the rate — the
    // offline window loop below stays as pinned by the golden fixtures.
    if deps.live {
        let mut shadow = cfg.clone();
        let mut last_sec = deps.clock.now();
        loop {
            // Per-frame guards: stop latch and count budget (C flood.c:790
            // and the worker's `total_sent < conf.count` check).  Duration
            // is a per-second main-loop check in C — folded below.
            if crate::live::stop_requested() {
                break;
            }
            if cfg.count > 0 && !tx.budget_open() {
                break;
            }
            apply_tui_cell_light(deps.tui_cell, &mut shadow, deps.rate_cell.as_ref());
            deps.emit_frames_tick(&shadow, 1, tx);
            let now = deps.clock.now();
            if now == last_sec {
                continue;
            }
            last_sec = now;
            // Second boundary: full cell apply (services NCCL keys),
            // duration check, status line.
            apply_tui_cell(deps.tui_cell, &mut shadow, deps.nccl.as_deref_mut());
            if cfg.session_duration > 0
                && deps.clock.now().saturating_sub(deps.start_time)
                    >= u64::try_from(cfg.session_duration).unwrap_or(u64::MAX)
            {
                break;
            }
            let shown = tx.total_sent - last_total;
            last_total = tx.total_sent;
            if shown > state.peak_pps {
                state.peak_pps = shown;
            }
            emit_status(cfg, deps, state, tx, out, shown);
        }
        return;
    }
    loop {
        // C's loop-top guards (basidium.c:807-818): count, duration.
        if !main_loop_continues(cfg, deps, tx) {
            break;
        }
        // TUI mode: apply the shared cell to a per-tick shadow (C's
        // workers read conf per frame; keys mutate it concurrently).
        let mut shadow = cfg.clone();
        apply_tui_cell(deps.tui_cell, &mut shadow, deps.nccl.as_deref_mut());
        let delta = tx.tick(shadow.pps);
        deps.emit_frames_tick(&shadow, delta, tx);
        // Live runs report the real per-tick sends (0 when the interface
        // is dead), not the pacer's ideal.
        let shown = tx.total_sent - last_total;
        last_total = tx.total_sent;
        if shown > state.peak_pps {
            state.peak_pps = shown;
        }
        deps.clock.tick();
        emit_status(cfg, deps, state, tx, out, shown);
    }
}

/// C's main-loop break conditions: count budget and session duration.
fn main_loop_continues(cfg: &Config, deps: &EngineDeps, tx: &TxPacer) -> bool {
    // C flood.c:790: the worker and main loops both run `while (is_running)`.
    // The latch is GLOBAL — C's install_signals() runs before any branch, so
    // SIGINT/SIGTERM stop offline runs too.  (The first port gated this on
    // deps.live_stop, which made dry-runs un-Ctrl-C-able; the ported signal
    // suite caught it.)
    if crate::live::stop_requested() {
        return false;
    }
    if cfg.count > 0 && !tx.budget_open() {
        return false;
    }
    if cfg.session_duration > 0
        && deps.clock.now().saturating_sub(deps.start_time)
            >= u64::try_from(cfg.session_duration).unwrap_or(u64::MAX)
    {
        return false;
    }
    true
}

/// One status emission (basidium.c:823-838): NDJSON or a \r progress
/// line, carrying the CURRENT total, this tick's delta, and the current
/// mode.
fn emit_status(
    cfg: &Config,
    deps: &EngineDeps,
    state: &RunState,
    tx: &TxPacer,
    out: &mut EngineOutput,
    delta: u64,
) {
    // C prints `(int)fail_open_detected`; offline runs have no sniffer, so
    // the field is pinned at 0 exactly as the fixtures capture it.
    let failopen = u32::from(deps.live_stop && crate::live::fail_open_detected());
    out.print(&status_line(
        cfg,
        tx.total_sent,
        delta,
        state.current_mode,
        deps.clock.now(),
        failopen,
    ));
}

/// The status-line body, shared by the offline main loop and the live
/// replay loop (basidium.c:844-854).
#[must_use]
pub fn status_line(
    cfg: &Config,
    total: u64,
    delta: u64,
    mode: &str,
    now: u64,
    failopen: u32,
) -> String {
    if cfg.ndjson != 0 {
        format!(
            "{{\"ts\": {now}, \"total\": {total}, \"pps\": {delta}, \
             \"mode\": \"{mode}\", \"failopen\": {failopen}}}\n"
        )
    } else if cfg.verbose != 0 {
        format!("\r[Total: {total} | PPS: {delta}]   ")
    } else {
        format!("\r[Total: {total}]   ")
    }
}

/// Which orchestrator a step belongs to — only the event labels differ.
#[derive(Debug, Clone, Copy, PartialEq)]
enum StepFlavor {
    Sweep,
    Tco,
}

impl StepFlavor {
    fn nccl_started(self) -> &'static str {
        match self {
            Self::Sweep => "SWEEP_NCCL",
            Self::Tco => "TCO_NCCL",
        }
    }
    fn nccl_failed(self) -> &'static str {
        self.nccl_started()
    }
    fn stop(self) -> &'static str {
        match self {
            Self::Sweep => "SWEEP_STOP",
            Self::Tco => "TCO_STOP",
        }
    }
}

/// One completed step's measurements (shared by both orchestrators).
#[derive(Debug)]
struct StepRow {
    pps_achieved: u64,
    nccl_busbw: Option<f64>,
    nic_delta: Option<NicDelta>,
}

/// The shared per-step internals (flood.c:1048-1130 ≈ tco.c:155-218):
/// launch, NIC snapshot, hold, NIC delta, NCCL wait, baseline, and the
/// degradation gate.  Returns the row plus whether the gate fired.
#[allow(clippy::too_many_arguments)]
// C-parity: this is C's flood.c:1048-1130 step body as one unit; splitting
// it would break the line-for-line trace against the oracle.
#[allow(clippy::too_many_lines)]
fn run_step_inner(
    cfg: &Config,
    deps: &mut EngineDeps,
    tx: &mut TxPacer,
    state: &mut RunState,
    out: &mut EngineOutput,
    events: &mut Vec<LogEvent>,
    flavor: StepFlavor,
    pps: i32,
    hold_s: i32,
    want_nccl: bool,
) -> (StepRow, bool) {
    // Launch at the start of the hold (flood.c:1051-1061, tco.c:149-155).
    let mut launched = false;
    if want_nccl {
        if let Some(nccl) = deps.nccl.as_deref_mut() {
            if nccl.start() {
                launched = true;
                log_event(
                    deps,
                    events,
                    flavor.nccl_started(),
                    match flavor {
                        StepFlavor::Sweep => "NCCL test launched for sweep step",
                        StepFlavor::Tco => "NCCL test launched",
                    },
                );
            } else {
                log_event(
                    deps,
                    events,
                    flavor.nccl_failed(),
                    "NCCL launch failed (busy or error)",
                );
            }
        }
    }

    // Snapshot NIC stats at step start (flood.c:1063-1065).
    let nic_before = deps.nic.as_deref_mut().and_then(|n| n.read(&cfg.interface));

    // Hold at this PPS level — the measurement window (flood.c:1067-1073,
    // tco.c:157-162).  Sends and status lines interleave per tick; the
    // status lines stop once C's main loop would have broken out.
    //
    // TUI mode: publish the step rate into the shared cell, then read the
    // rate (and OUI/VLAN keys) back per tick — C mutates one global
    // `conf.pps` from both the sweep thread and the TUI, last writer wins.
    if let Some(cell) = deps.tui_cell {
        let mut t = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.pps = pps;
        // Publish the step mode too (C: the sweep thread wrote conf.mode;
        // the workers read it per frame).
        let mode_idx = crate::modes::MODES
            .iter()
            .position(|m| *m == cfg.mode)
            .unwrap_or(0);
        t.mode = u8::try_from(mode_idx).unwrap_or(0);
        t.step_mode = cfg.mode.to_string();
        t.step_remaining_s = i64::from(hold_s);
    }
    let sent_start = tx.total_sent;
    let mut last_total = sent_start;
    if deps.live {
        // Live hold: per-frame emission with the token bucket pacing inside
        // the sink; the hold counts elapsed seconds on wall-clock flips.
        // The offline window loop would serialize the two sleeps and halve
        // the step rate (see run_plain's live branch).
        let mut shadow = cfg.clone();
        shadow.pps = pps; // the step rate, then the TUI cell may override
        let mut last_sec = deps.clock.now();
        let mut sec_left = i64::from(hold_s.max(0));
        loop {
            if sec_left <= 0
                || crate::live::stop_requested()
                || (cfg.count > 0 && !tx.budget_open())
            {
                break;
            }
            apply_tui_cell_light(deps.tui_cell, &mut shadow, deps.rate_cell.as_ref());
            deps.emit_frames_tick(&shadow, 1, tx);
            let now = deps.clock.now();
            if now == last_sec {
                continue;
            }
            last_sec = now;
            sec_left -= 1;
            apply_tui_cell(deps.tui_cell, &mut shadow, deps.nccl.as_deref_mut());
            if let Some(cell) = deps.tui_cell {
                cell.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .step_remaining_s -= 1;
            }
            let shown = tx.total_sent - last_total;
            last_total = tx.total_sent;
            if shown > state.peak_pps {
                state.peak_pps = shown;
            }
            if main_loop_continues(cfg, deps, tx) {
                emit_status(cfg, deps, state, tx, out, shown);
            }
        }
    } else {
        for _ in 0..hold_s.max(0) {
            let mut shadow = cfg.clone();
            shadow.pps = pps; // the step rate, then the TUI cell may override
            apply_tui_cell(deps.tui_cell, &mut shadow, deps.nccl.as_deref_mut());
            if let Some(cell) = deps.tui_cell {
                cell.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .step_remaining_s -= 1;
            }
            let delta = tx.tick(shadow.pps);
            deps.emit_frames_tick(&shadow, delta, tx);
            let shown = tx.total_sent - last_total;
            last_total = tx.total_sent;
            if shown > state.peak_pps {
                state.peak_pps = shown;
            }
            deps.clock.tick();
            if main_loop_continues(cfg, deps, tx) {
                emit_status(cfg, deps, state, tx, out, shown);
            }
        }
    }
    let sent_end = tx.total_sent;
    let achieved = if hold_s > 0 {
        (sent_end - sent_start) / u64::try_from(hold_s).unwrap_or(1)
    } else {
        0
    };

    // NIC delta (flood.c:1080-1092) — C's unsigned wraparound subtraction.
    let nic_delta = nic_before.and_then(|before| {
        deps.nic
            .as_deref_mut()
            .and_then(|n| n.read(&cfg.interface))
            .map(|after| NicDelta {
                tx_packets: after.tx_packets.wrapping_sub(before.tx_packets),
                tx_bytes: after.tx_bytes.wrapping_sub(before.tx_bytes),
                tx_dropped: after.tx_dropped.wrapping_sub(before.tx_dropped),
                tx_errors: after.tx_errors.wrapping_sub(before.tx_errors),
            })
    });

    // Wait for the NCCL run (flood.c:1094-1111, tco.c:175-190): poll up to
    // 300 one-second ticks, then read the representative (last) result.
    let mut nccl_busbw = None;
    if launched {
        for _ in 0..300 {
            let done = deps.nccl.as_deref_mut().is_none_or(|n| n.poll().is_some());
            if done {
                break;
            }
            deps.clock.tick();
        }
        if let Some(nccl) = deps.nccl.as_deref_mut() {
            // poll() already delivered the run inside the loop above;
            // ask the runner for its last state directly.
            if let Some(bw) = nccl.last_busbw() {
                nccl_busbw = Some(bw);
            }
            if nccl.baseline() <= 0.0 {
                nccl.set_baseline_from_last();
            }
        }
    }

    // Degradation gate — only over a valid measurement with a baseline
    // (flood.c:1117-1128, tco.c:210-221).
    let mut degraded = false;
    if let (Some(nccl), Some(bw)) = (deps.nccl.as_deref_mut(), nccl_busbw) {
        if cfg.stop_on_degradation_pct < 0.0 && nccl.baseline() > 0.0 {
            let delta = (bw - nccl.baseline()) / nccl.baseline() * 100.0;
            if delta <= cfg.stop_on_degradation_pct {
                log_event(
                    deps,
                    events,
                    flavor.stop(),
                    "stop-on-degradation threshold reached",
                );
                degraded = true;
            }
        }
    }

    (
        StepRow {
            pps_achieved: achieved,
            nccl_busbw,
            nic_delta,
        },
        degraded,
    )
}

/// C `log_event` (flood.c:78-95), captured instead of written: the caller
/// flushes `events` to the `-l` file after the run.
fn log_event(deps: &EngineDeps, events: &mut Vec<LogEvent>, kind: &str, msg: &str) {
    events.push(LogEvent {
        ts: deps.clock.now(),
        kind: kind.to_string(),
        msg: msg.to_string(),
    });
}

/// `sweep_thread_func` (flood.c:1027-1157).
#[allow(clippy::too_many_arguments)]
fn run_sweep(
    cfg: &Config,
    deps: &mut EngineDeps,
    tx: &mut TxPacer,
    state: &mut RunState,
    out: &mut EngineOutput,
    events: &mut Vec<LogEvent>,
) -> OrchResult {
    let total_planned =
        ((cfg.sweep_end - cfg.sweep_start) / cfg.sweep_step + 1).clamp(1, MAX_SWEEP_STEPS);
    let mut pps = cfg.sweep_start;
    let mut step: i32 = 0;
    let mut rows: Vec<SweepStep> = Vec::new();
    let mut degraded = false;

    // for (pps = start; pps <= end && is_running && step < MAX; …)
    while pps <= cfg.sweep_end && !degraded && step < MAX_SWEEP_STEPS {
        state.current_mode = cfg.mode;
        state.current_pps = pps;
        if let Some(cell) = deps.tui_cell {
            let mut t = cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            t.sweep_step = step + 1;
            t.sweep_total = total_planned;
        }

        let (row, step_degraded) = run_step_inner(
            cfg,
            deps,
            tx,
            state,
            out,
            events,
            StepFlavor::Sweep,
            pps,
            cfg.sweep_hold,
            cfg.nccl != 0,
        );

        // SWEEP_STEP (flood.c:1132-1146): the nccl segment prints whenever
        // the measurement is valid — delta 0.0 without a baseline, unlike
        // TCO which drops the segment entirely.
        let nccl_part = match row.nccl_busbw {
            Some(bw) => {
                let baseline = deps.nccl.as_ref().map_or(0.0, |n| n.baseline());
                let delta = if baseline > 0.0 {
                    (bw - baseline) / baseline * 100.0
                } else {
                    0.0
                };
                format!(" nccl={bw:.1} GB/s ({delta:+.1}%)")
            }
            None => String::new(),
        };
        log_event(
            deps,
            events,
            "SWEEP_STEP",
            &format!(
                "step {}/{total_planned} pps={pps} achieved={}{nccl_part}",
                step + 1,
                row.pps_achieved
            ),
        );

        rows.push(SweepStep {
            pps_target: pps,
            pps_achieved: row.pps_achieved,
            nccl_busbw: row.nccl_busbw,
            nic_delta: row.nic_delta,
        });
        if step_degraded {
            degraded = true;
        }
        pps += cfg.sweep_step;
        step += 1;
    }

    // SWEEP_DONE — logged even when halted early (C falls through).
    log_event(deps, events, "SWEEP_DONE", "Rate sweep completed");

    let steps_done = i32::try_from(rows.len()).unwrap_or(i32::MAX);
    OrchResult {
        degraded,
        sweep: Some(SweepReport {
            start: cfg.sweep_start,
            end: cfg.sweep_end,
            step: cfg.sweep_step,
            hold_s: cfg.sweep_hold,
            nccl_baseline_busbw: deps
                .nccl
                .as_deref()
                .and_then(|n| (n.baseline() > 0.0).then(|| n.baseline())),
            halted_early: steps_done < total_planned,
            steps_planned: total_planned,
            steps: rows,
        }),
        scenario: None,
        nccl: nccl_report(cfg, deps),
    }
}

/// `tco_thread_func` (tco.c:122-246).
#[allow(clippy::too_many_arguments)]
fn run_tco(
    cfg: &Config,
    scenario: &Scenario,
    deps: &mut EngineDeps,
    tx: &mut TxPacer,
    state: &mut RunState,
    out: &mut EngineOutput,
    events: &mut Vec<LogEvent>,
) -> OrchResult {
    log_event(deps, events, "TCO_START", "Scenario started");

    let planned = scenario.steps.len();
    let mut rows: Vec<ScenarioStep> = Vec::new();
    let mut degraded = false;

    for (i, step) in scenario.steps.iter().enumerate() {
        if degraded {
            break; // is_running cleared: no further steps
        }
        state.current_mode = step.mode;
        state.current_pps = step.pps;

        // TCO_STEP (tco.c:138-145): the +nccl note follows the STEP's
        // request, unconditionally on conf.nccl.
        let nccl_note = if step.run_nccl { " +nccl" } else { "" };
        log_event(
            deps,
            events,
            "TCO_STEP",
            &format!(
                "step {}/{} mode={} pps={} dur={}s{nccl_note}",
                i + 1,
                planned,
                step.mode,
                step.pps,
                step.duration_s
            ),
        );

        if let Some(cell) = deps.tui_cell {
            let mut t = cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            t.sweep_step = i32::try_from(i).unwrap_or(i32::MAX) + 1;
            t.sweep_total = i32::try_from(planned).unwrap_or(i32::MAX);
        }

        let (row, step_degraded) = run_step_inner(
            cfg,
            deps,
            tx,
            state,
            out,
            events,
            StepFlavor::Tco,
            step.pps,
            step.duration_s,
            step.run_nccl && cfg.nccl != 0,
        );

        // TCO_STEP_DONE (tco.c:225-236): the nccl segment prints only when
        // this step measured AND a baseline exists — asymmetry with sweep.
        let nccl_part = match row.nccl_busbw {
            Some(bw) => {
                let baseline = deps.nccl.as_ref().map_or(0.0, |n| n.baseline());
                if baseline > 0.0 {
                    let delta = (bw - baseline) / baseline * 100.0;
                    format!("  nccl={bw:.1} GB/s ({delta:+.1}%)")
                } else {
                    String::new()
                }
            }
            None => String::new(),
        };
        log_event(
            deps,
            events,
            "TCO_STEP_DONE",
            &format!("step {} done: {} pps{nccl_part}", i + 1, row.pps_achieved),
        );

        rows.push(ScenarioStep {
            mode: step.mode.to_string(),
            pps_target: step.pps,
            duration_s: step.duration_s,
            pps_achieved: row.pps_achieved,
            nccl_busbw: row.nccl_busbw,
            nic_delta: row.nic_delta,
        });
        if step_degraded {
            degraded = true; // loop breaks after this step's bookkeeping
        }
    }

    log_event(deps, events, "TCO_DONE", "Scenario completed");

    let steps_done = rows.len();
    OrchResult {
        degraded,
        sweep: None,
        scenario: Some(ScenarioReport {
            name: scenario.name.clone(),
            file: cfg.scenario_file.clone(),
            nccl_baseline_busbw: deps
                .nccl
                .as_deref()
                .and_then(|n| (n.baseline() > 0.0).then(|| n.baseline())),
            halted_early: steps_done < planned,
            steps_planned: i32::try_from(planned).unwrap_or(i32::MAX),
            steps: rows,
        }),
        nccl: nccl_report(cfg, deps),
    }
}

/// The report's `nccl` object (report.c:194-215): present iff `--nccl`;
/// bw fields only when the last run parsed results.
fn nccl_report(cfg: &Config, deps: &EngineDeps) -> Option<NcclReport> {
    if cfg.nccl == 0 {
        return None;
    }
    let nccl = deps.nccl.as_deref()?;
    Some(NcclReport {
        binary: cfg.nccl_binary.clone(),
        last_busbw_gbps: nccl.last_busbw(),
        last_algbw_gbps: nccl.last_algbw(),
        baseline_busbw_gbps: (nccl.baseline() > 0.0).then(|| nccl.baseline()),
        runs: i32::try_from(nccl.last_result_count()).unwrap_or(i32::MAX),
    })
}

/// C `write_report`'s payload (report.c:56-190) assembled from engine
/// state: the CURRENT mode/pps, masked-field placeholders the caller's
/// renderer fills, and the orchestrator blocks.
fn build_report(
    cfg: &Config,
    deps: &EngineDeps,
    state: &RunState,
    tx: &TxPacer,
    orch: &OrchResult,
) -> ReportData {
    ReportData {
        generated: format!("{}Z", utc_iso(deps.clock.now())),
        interface: cfg.interface.clone(),
        mode: state.current_mode.to_string(),
        threads: cfg.threads,
        vlan: if cfg.vlan_id > 0 {
            Some(crate::report::VlanSettings {
                vlan_id: cfg.vlan_id,
                vlan_pcp: cfg.vlan_pcp,
            })
        } else {
            None
        },
        pfc: if state.current_mode == "pfc" {
            Some(crate::report::PfcSettings {
                priority: cfg.pfc_priority,
                quanta: cfg.pfc_quanta,
            })
        } else {
            None
        },
        pps_target: state.current_pps,
        packet_size: if cfg.packet_size > 0 {
            cfg.packet_size
        } else {
            60
        },
        duration_s: i64::try_from(deps.clock.now().saturating_sub(deps.start_time))
            .unwrap_or(i64::MAX),
        total_packets: tx.total_sent,
        peak_pps: state.peak_pps,
        sweep: orch.sweep.clone(),
        scenario: orch.scenario.clone(),
        nccl: orch.nccl.clone(),
        nic_stats: None, // offline: no interface to sample
    }
}

#[cfg(test)]
#[allow(clippy::float_cmp)] // every literal is exactly representable
mod tests {
    use super::*;
    use crate::nccl::NcclResult;
    use crate::nic_stats::NicStats;

    /// Frozen clock: `now` = start + ticks; `tick` counts.
    struct FrozenClock {
        start: u64,
        ticks: std::cell::Cell<u64>,
    }

    impl FrozenClock {
        fn new(start: u64) -> Self {
            Self {
                start,
                ticks: std::cell::Cell::new(0),
            }
        }
    }

    impl Clock for FrozenClock {
        fn tick(&mut self) {
            self.ticks.set(self.ticks.get() + 1);
        }
        fn now(&self) -> u64 {
            self.start + self.ticks.get()
        }
    }

    /// Scripted runner: one entry per `start()`; each entry is the parsed
    /// result set the "child" would print, plus how many polls it stays
    /// "running" (mirrors C's status lifecycle deterministically).
    struct StubNccl {
        script: Vec<Vec<NcclResult>>,
        delay_polls: usize,
        next: usize,
        running: Option<(usize, usize)>,
        baseline: f64,
        last: Option<NcclRun>,
    }

    impl StubNccl {
        fn new(script: Vec<Vec<NcclResult>>) -> Self {
            Self {
                script,
                delay_polls: 0,
                next: 0,
                running: None,
                baseline: 0.0,
                last: None,
            }
        }
        fn row(msg_size: u64, bus_bw: f64) -> NcclResult {
            NcclResult {
                msg_size,
                time_us: 1.0,
                alg_bw: 1.0,
                bus_bw,
            }
        }
    }

    impl NcclRunner for StubNccl {
        fn start(&mut self) -> bool {
            if self.running.is_some() {
                return false;
            }
            let idx = self.next.min(self.script.len().saturating_sub(1));
            self.running = Some((idx, self.delay_polls));
            self.next += 1;
            true
        }
        fn poll(&mut self) -> Option<NcclRun> {
            let (idx, delay) = self.running.as_mut()?;
            if *delay > 0 {
                *delay -= 1;
                return None;
            }
            let results = self.script[*idx].clone();
            self.last = Some(NcclRun {
                results,
                exit_code: 0,
                error: None,
            });
            self.running = None;
            self.last.clone()
        }
        fn baseline(&self) -> f64 {
            self.baseline
        }
        fn set_baseline_from_last(&mut self) {
            if let Some(run) = &self.last {
                let best = best_bus_bw(&run.results);
                if best > 0.0 {
                    self.baseline = best;
                }
            }
        }
        fn last_result_count(&self) -> usize {
            self.last.as_ref().map_or(0, |r| r.results.len())
        }
        fn last_busbw(&self) -> Option<f64> {
            self.last.as_ref().and_then(NcclRun::last).map(|r| r.bus_bw)
        }
        fn last_algbw(&self) -> Option<f64> {
            self.last.as_ref().and_then(NcclRun::last).map(|r| r.alg_bw)
        }
    }

    /// Scripted NIC: pops one read result per call.
    #[derive(Default)]
    struct StubNic {
        reads: std::collections::VecDeque<Option<NicStats>>,
    }

    fn stats(tx_packets: u64) -> NicStats {
        NicStats {
            tx_packets,
            tx_bytes: tx_packets * 60,
            tx_dropped: 0,
            tx_errors: 0,
            rx_packets: 0,
            rx_bytes: 0,
        }
    }

    impl NicSampler for StubNic {
        fn read(&mut self, _interface: &str) -> Option<NicStats> {
            self.reads.pop_front().flatten()
        }
    }

    fn cfg() -> Config {
        crate::config::default_config()
    }

    fn deps<'a>(
        clock: &'a mut FrozenClock,
        nccl: Option<&'a mut dyn NcclRunner>,
        nic: Option<&'a mut dyn NicSampler>,
    ) -> EngineDeps<'a> {
        let start = clock.start; // C: start_time = time(NULL) at startup
        EngineDeps {
            clock,
            nccl,
            nic,
            start_time: start,
            sink: None,
            rng: None,
            seed: 0,
            probe: 0,
            live_stop: false,
            sent_counter: None,
            rate_cell: None,
            live: false,
            tui_cell: None,
        }
    }

    fn out_bytes(o: &EngineOutput) -> String {
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    // --- plain runs --------------------------------------------------------

    #[test]
    fn plain_ndjson_unpaced_budget_dumps_in_one_tick() {
        // C observed behavior: `--dry-run -M arp -n 1024 --ndjson` prints
        // exactly one line — the unpaced worker sends the whole count
        // during the main loop's first second.
        let mut c = cfg();
        c.dry_run = 1;
        c.mode = "arp";
        c.count = 1024;
        c.ndjson = 1;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        assert_eq!(o.exit_code, 0);
        assert_eq!(
            out_bytes(&o),
            "{\"ts\": 1000001, \"total\": 1024, \"pps\": 1024, \
             \"mode\": \"arp\", \"failopen\": 0}\n"
        );
        assert_eq!(o.total_sent, 1024);
        assert_eq!(o.peak_pps, 1024);
        assert!(o.report.is_none()); // no report flags
    }

    #[test]
    fn plain_progress_and_done_line() {
        let mut c = cfg();
        c.dry_run = 1;
        c.count = 1024;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        assert_eq!(
            out_bytes(&o),
            "Dry-run mode: building packets, no injection\n\
             \r[Total: 1024]   \n\
             Done. Total sent: 1024  Peak PPS: 1024\n"
        );
    }

    #[test]
    fn plain_paced_budget_spans_two_ticks() {
        let mut c = cfg();
        c.dry_run = 1;
        c.mode = "mac";
        c.pps = 1000;
        c.count = 1024;
        c.ndjson = 1;
        let mut clock = FrozenClock::new(5_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        assert_eq!(
            out_bytes(&o),
            "{\"ts\": 5000001, \"total\": 1000, \"pps\": 1000, \
             \"mode\": \"mac\", \"failopen\": 0}\n\
             {\"ts\": 5000002, \"total\": 1024, \"pps\": 24, \
             \"mode\": \"mac\", \"failopen\": 0}\n"
        );
        assert_eq!(o.total_sent, 1024);
        assert_eq!(o.peak_pps, 1000); // peak, not last
    }

    #[test]
    fn session_duration_bounds_unbounded_run() {
        let mut c = cfg();
        c.dry_run = 1;
        c.session_duration = 3;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        // 3 ticks then stop (unpaced cap per tick).
        assert_eq!(o.total_sent, 3 * UNPACED_TICK_CAP);
        assert_eq!(o.peak_pps, UNPACED_TICK_CAP);
    }

    // --- sweep -------------------------------------------------------------

    #[test]
    fn sweep_two_steps_structure_and_report() {
        let mut c = cfg();
        c.dry_run = 1;
        c.mode = "mac";
        c.sweep_enabled = 1;
        c.sweep_start = 1000;
        c.sweep_end = 2000;
        c.sweep_step = 1000;
        c.sweep_hold = 1;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));

        assert_eq!(o.exit_code, 0);
        let report = o.report.clone().expect("sweep always writes a report");
        let sweep = report.sweep.expect("sweep block");
        assert_eq!(sweep.steps.len(), 2);
        assert!(!sweep.halted_early);
        assert_eq!(sweep.steps[0].pps_target, 1000);
        assert_eq!(sweep.steps[1].pps_target, 2000);
        // Idealized pacing: achieved == target.
        assert_eq!(sweep.steps[0].pps_achieved, 1000);
        assert_eq!(sweep.steps[1].pps_achieved, 2000);
        assert!(sweep.steps[0].nccl_busbw.is_none());
        assert!(report.scenario.is_none());
        assert!(report.nccl.is_none());
        // Report reflects the last step's pps as target.
        assert_eq!(report.pps_target, 2000);
        assert_eq!(report.packet_size, 60);
        assert_eq!(report.total_packets, 3000);
        // Banner + Done line.
        let text = out_bytes(&o);
        assert!(text.starts_with("Dry-run mode: building packets, no injection\n"));
        assert!(text.contains("Done. Total sent: 3000  Peak PPS: 2000\n"));
        // Events: two SWEEP_STEP without nccl segment, then SWEEP_DONE.
        let kinds: Vec<&str> = o.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["START", "SWEEP_STEP", "SWEEP_STEP", "SWEEP_DONE", "STOP"]
        );
        assert_eq!(o.events[1].msg, "step 1/2 pps=1000 achieved=1000");
        assert_eq!(o.events[2].msg, "step 2/2 pps=2000 achieved=2000");
    }

    #[test]
    fn sweep_degradation_halts_and_exits_two() {
        // 3 planned steps; step 2's busbw collapses 50% below the
        // baseline set at step 1 → gate fires, third step never runs.
        let mut c = cfg();
        c.dry_run = 1;
        c.sweep_enabled = 1;
        c.sweep_start = 1000;
        c.sweep_end = 3000;
        c.sweep_step = 1000;
        c.sweep_hold = 1;
        c.nccl = 1;
        c.stop_on_degradation_pct = -30.0;
        let script = vec![
            vec![
                StubNccl::row(8_388_608, 90.5),
                StubNccl::row(33_554_432, 100.0),
            ],
            vec![StubNccl::row(33_554_432, 50.0)],
        ];
        let mut clock = FrozenClock::new(1_000_000);
        let mut nccl = StubNccl::new(script);
        let o = run_offline(&c, &mut deps(&mut clock, Some(&mut nccl), None));

        assert!(o.degradation_detected);
        assert_eq!(o.exit_code, 2);
        let report = o.report.clone().expect("report");
        let sweep = report.sweep.expect("sweep block");
        assert_eq!(sweep.steps.len(), 2);
        assert!(sweep.halted_early); // 2 < 3 planned
        // Baseline = max of run 1 (100.0); the representative is the LAST
        // row (100.0 too — the 8 MiB row parsed first); step 2 = 50.0.
        assert_eq!(sweep.nccl_baseline_busbw, Some(100.0));
        assert_eq!(sweep.steps[0].nccl_busbw, Some(100.0));
        assert_eq!(sweep.steps[1].nccl_busbw, Some(50.0));
        let kinds: Vec<&str> = o.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "START",
                "SWEEP_NCCL",
                "SWEEP_STEP",
                "SWEEP_NCCL",
                "SWEEP_STOP",
                "SWEEP_STEP",
                "SWEEP_DONE",
                "STOP"
            ]
        );
        // SWEEP_STEP's nccl segment uses the post-set baseline.
        assert_eq!(
            o.events[2].msg,
            "step 1/3 pps=1000 achieved=1000 nccl=100.0 GB/s (+0.0%)"
        );
        assert_eq!(
            o.events[5].msg,
            "step 2/3 pps=2000 achieved=2000 nccl=50.0 GB/s (-50.0%)"
        );
        assert_eq!(o.events[4].msg, "stop-on-degradation threshold reached");
        // The nccl report block carries the LAST run's representative.
        let nccl_rep = report.nccl.expect("nccl block");
        assert_eq!(nccl_rep.last_busbw_gbps, Some(50.0));
        assert_eq!(nccl_rep.baseline_busbw_gbps, Some(100.0));
        assert_eq!(nccl_rep.runs, 1);
    }

    #[test]
    fn sweep_first_step_can_trip_when_last_below_max() {
        // Baseline = max(90.5, 100.0) = 100.0 but representative = 90.5 →
        // delta -9.5% <= -5 threshold fires on the BASELINE step itself.
        let mut c = cfg();
        c.dry_run = 1;
        c.sweep_enabled = 1;
        c.sweep_start = 1000;
        c.sweep_end = 1000;
        c.sweep_step = 1000;
        c.sweep_hold = 1;
        c.nccl = 1;
        c.stop_on_degradation_pct = -5.0;
        // Rows: 100.0 first, 90.5 last → representative 90.5, baseline max
        // 100.0 → delta -9.5% <= -5 → trips on the baseline step itself.
        let script = vec![vec![
            StubNccl::row(8_388_608, 100.0),
            StubNccl::row(33_554_432, 90.5),
        ]];
        let mut clock = FrozenClock::new(1_000_000);
        let mut nccl = StubNccl::new(script);
        let o = run_offline(&c, &mut deps(&mut clock, Some(&mut nccl), None));
        assert_eq!(o.exit_code, 2);
        let report = o.report.unwrap();
        assert_eq!(report.sweep.unwrap().steps.len(), 1); // recorded, then stop
    }

    #[test]
    fn sweep_baseline_only_set_once() {
        // Step 2 improves; the baseline stays at step 1's value.
        let mut c = cfg();
        c.dry_run = 1;
        c.sweep_enabled = 1;
        c.sweep_start = 1000;
        c.sweep_end = 2000;
        c.sweep_step = 1000;
        c.sweep_hold = 1;
        c.nccl = 1;
        c.stop_on_degradation_pct = -30.0;
        let script = vec![
            vec![StubNccl::row(8_388_608, 100.0)],
            vec![StubNccl::row(8_388_608, 120.0)],
        ];
        let mut clock = FrozenClock::new(1_000_000);
        let mut nccl = StubNccl::new(script);
        let o = run_offline(&c, &mut deps(&mut clock, Some(&mut nccl), None));
        assert_eq!(o.exit_code, 0);
        let sweep = o.report.clone().unwrap().sweep.take().unwrap();
        assert_eq!(sweep.nccl_baseline_busbw, Some(100.0));
        // +20% improvement prints in the SWEEP_STEP segment.
        assert!(o.events[4].msg.contains("nccl=120.0 GB/s (+20.0%)"));
    }

    #[test]
    fn sweep_caps_at_128_steps() {
        let mut c = cfg();
        c.dry_run = 1;
        c.sweep_enabled = 1;
        c.sweep_start = 0;
        c.sweep_end = 1000;
        c.sweep_step = 1;
        c.sweep_hold = 1;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        let sweep = o.report.clone().unwrap().sweep.take().unwrap();
        assert_eq!(sweep.steps.len(), 128);
        assert!(!sweep.halted_early); // planned capped to 128 too
        assert_eq!(sweep.steps_planned, 128);
    }

    #[test]
    fn sweep_no_nccl_flag_even_with_binary() {
        // conf.nccl off → no launch, no nccl fields, exit 0.
        let mut c = cfg();
        c.dry_run = 1;
        c.sweep_enabled = 1;
        c.sweep_start = 1000;
        c.sweep_end = 1000;
        c.sweep_step = 1000;
        c.sweep_hold = 1;
        c.nccl_binary = "/tmp/never-run".to_string();
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        assert_eq!(o.exit_code, 0);
        assert!(o.report.unwrap().nccl.is_none());
        assert!(o.events.iter().all(|e| !e.kind.starts_with("SWEEP_NCCL")));
    }

    // --- scenario (TCO) ----------------------------------------------------

    /// Scenario injection point: `scenario_for` re-parses the file, so the
    /// tests point `scenario_file` at a temp file with the two steps.
    fn write_tco(name: &str, body: &str) -> String {
        let dir = std::env::temp_dir().join("basidium-engine-tco");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn tco_steps_mode_switch_and_events() {
        let path = write_tco("two.tco", "mac 1000 1\narp 2000 1 nccl\n");
        let mut c = cfg();
        c.dry_run = 1;
        c.mode = "mac";
        c.scenario_file = path;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));

        assert_eq!(o.exit_code, 0);
        let report = o.report.clone().expect("scenario writes a report");
        let scenario = report.scenario.expect("scenario block");
        assert_eq!(scenario.name, "two"); // basename minus extension
        assert_eq!(scenario.steps.len(), 2);
        assert!(!scenario.halted_early);
        assert_eq!(scenario.steps[0].mode, "mac");
        assert_eq!(scenario.steps[1].mode, "arp");
        assert_eq!(scenario.steps[1].pps_target, 2000);
        // Idealized achieved: 1000 then 2000 (no count budget).
        assert_eq!(scenario.steps[0].pps_achieved, 1000);
        assert_eq!(scenario.steps[1].pps_achieved, 2000);
        // Report mode/pps reflect the LAST step.
        assert_eq!(report.mode, "arp");
        assert_eq!(report.pps_target, 2000);
        let kinds: Vec<&str> = o.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "START",
                "TCO_START",
                "TCO_STEP",
                "TCO_STEP_DONE",
                "TCO_STEP",
                "TCO_STEP_DONE",
                "TCO_DONE",
                "STOP"
            ]
        );
        // TCO_STEP logs +nccl unconditionally on the step's request.
        assert_eq!(o.events[4].msg, "step 2/2 mode=arp pps=2000 dur=1s +nccl");
        assert_eq!(o.events[5].msg, "step 2 done: 2000 pps");
    }

    #[test]
    fn tco_ndjson_shows_current_mode_per_tick() {
        let path = write_tco("modes.tco", "mac 1000 1\narp 2000 1\n");
        let mut c = cfg();
        c.dry_run = 1;
        c.scenario_file = path;
        c.ndjson = 1;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        let text = out_bytes(&o);
        assert!(text.contains("\"mode\": \"mac\""));
        assert!(text.contains("\"mode\": \"arp\""));
        // No banners under ndjson.
        assert!(!text.contains("TCO scenario:"));
        assert!(!text.contains("Dry-run mode:"));
    }

    #[test]
    fn tco_budget_truncates_late_steps_to_zero_rows() {
        let path = write_tco("budget.tco", "mac 1000 1\narp 2000 1\n");
        let mut c = cfg();
        c.dry_run = 1;
        c.scenario_file = path;
        c.count = 1500;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        let scenario = o.report.clone().unwrap().scenario.take().unwrap();
        assert_eq!(scenario.steps.len(), 2);
        assert_eq!(scenario.steps[0].pps_achieved, 1000);
        // 500 left in the budget: tick 1 sends 500 then nothing — over a
        // 1s hold that's 500 achieved.
        assert_eq!(scenario.steps[1].pps_achieved, 500);
        assert_eq!(o.total_sent, 1500);
    }

    #[test]
    fn tco_degradation_halts_after_current_step() {
        let path = write_tco(
            "halt.tco",
            "mac 1000 1 nccl\narp 2000 1 nccl\nstp 3000 1 nccl\n",
        );
        let mut c = cfg();
        c.dry_run = 1;
        c.scenario_file = path;
        c.nccl = 1;
        c.stop_on_degradation_pct = -20.0;
        let script = vec![
            vec![StubNccl::row(8_388_608, 100.0)],
            vec![StubNccl::row(8_388_608, 50.0)], // -50% → gate
        ];
        let mut clock = FrozenClock::new(1_000_000);
        let mut nccl = StubNccl::new(script);
        let o = run_offline(&c, &mut deps(&mut clock, Some(&mut nccl), None));
        assert_eq!(o.exit_code, 2);
        let scenario = o.report.clone().unwrap().scenario.take().unwrap();
        assert_eq!(scenario.steps.len(), 2);
        assert!(scenario.halted_early);
        let kinds: Vec<&str> = o.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "START",
                "TCO_START",
                "TCO_STEP",
                "TCO_NCCL",
                "TCO_STEP_DONE",
                "TCO_STEP",
                "TCO_NCCL",
                "TCO_STOP",
                "TCO_STEP_DONE",
                "TCO_DONE",
                "STOP"
            ]
        );
    }

    #[test]
    fn tco_step_done_drops_nccl_segment_without_baseline() {
        // nccl off: the step still runs, TCO_STEP_DONE has no segment even
        // though the run "measured" — C gates on baseline > 0 too.
        let path = write_tco("nobase.tco", "mac 1000 1 nccl\n");
        let mut c = cfg();
        c.dry_run = 1;
        c.scenario_file = path;
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, None));
        assert_eq!(o.events[3].msg, "step 1 done: 1000 pps");
        assert_eq!(o.events[4].msg, "Scenario completed");
    }

    // --- nic deltas ----------------------------------------------------------

    #[test]
    fn nic_delta_wraps_like_c_unsigned_subtraction() {
        // Before = 10 (near wrap), after = 5 → C: 5 - 10 wraps to huge.
        let path = write_tco("nic.tco", "mac 1000 1\n");
        let mut c = cfg();
        c.dry_run = 1;
        c.scenario_file = path;
        let mut nic = StubNic {
            reads: [
                Some(NicStats {
                    tx_packets: u64::MAX - 5,
                    tx_bytes: u64::MAX,
                    tx_dropped: 0,
                    tx_errors: 0,
                    rx_packets: 0,
                    rx_bytes: 0,
                }),
                Some(stats(4)),
            ]
            .into_iter()
            .collect(),
        };
        let mut clock = FrozenClock::new(1_000_000);
        let o = run_offline(&c, &mut deps(&mut clock, None, Some(&mut nic)));
        let scenario = o.report.clone().unwrap().scenario.take().unwrap();
        let delta = scenario.steps[0].nic_delta.clone().expect("nic delta");
        assert_eq!(delta.tx_packets, 10); // 4 - (2^64-6) wraps to 10
        assert_eq!(delta.tx_bytes, 241); // 240 - u64::MAX wraps to 241
    }

    // --- event log formatting ------------------------------------------------

    #[test]
    fn log_event_line_escapes_and_utc_stamp() {
        let e = LogEvent {
            ts: 1_766_500_000,
            kind: "SWEEP_STEP".to_string(),
            msg: "quote \" backslash \\ newline \n tab \t ctrl \u{1}".to_string(),
        };
        let line = e.to_line();
        assert!(line.starts_with("{\"timestamp\": \"2025-"), "ts: {line}");
        assert!(line.ends_with("\"quote \\\" backslash \\\\ newline \\n tab \\t ctrl \\u0001\"}"));
    }

    #[test]
    fn utc_iso_pins_epoch_and_leap_years() {
        assert_eq!(utc_iso(0), "1970-01-01T00:00:00");
        assert_eq!(utc_iso(86_399), "1970-01-01T23:59:59");
        assert_eq!(utc_iso(951_782_400), "2000-02-29T00:00:00"); // leap day
        assert_eq!(utc_iso(1_766_500_000), "2025-12-23T14:26:40");
        assert_eq!(utc_iso(1_798_015_259), "2026-12-23T08:40:59");
    }

    // --- subprocess runner ---------------------------------------------------

    #[test]
    fn subprocess_nccl_roundtrip_through_stub() {
        let dir = std::env::temp_dir().join("basidium-nccl-stub-engine");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("rows.sh");
        std::fs::write(
            &path,
            "#!/bin/sh\necho \"8388608 2097152 float sum 100.0 5.0 6.25 0\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut runner = SubprocessNccl::new(path.to_str().unwrap(), "");
        assert!(runner.start());
        // Poll until the worker thread delivers (real thread, brief wait).
        let mut run = None;
        for _ in 0..200 {
            if let Some(r) = runner.poll() {
                run = Some(r);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let run = run.expect("stub finished");
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].bus_bw, 6.25);
        assert_eq!(runner.last_busbw(), Some(6.25));
        runner.set_baseline_from_last();
        assert_eq!(runner.baseline(), 6.25);
        assert_eq!(runner.last_result_count(), 1);
    }
}

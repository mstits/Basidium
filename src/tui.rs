//! Phase 4 TUI (basidium.c:793-820 + tui.c): the interactive dashboard,
//! ported to pure-std ANSI — no ncurses dependency, so the migrated repo
//! builds offline (user decision, supersedes the ratatui plan).
//!
//! Fidelity contract (keys + panels + flow, not pixels — C draws through
//! ncurses and the golden harness never captures the TUI):
//! - identical hotkeys: `s`/Enter start, Space pause/resume, `+`/`=`/`-`
//!   rate ±1000, `o` OUI, `v` VLAN, `l` queue a pcap replay, `p` profiles,
//!   `?` help, `n`/`b` NCCL launch/baseline, `q` quit;
//! - standby gate: no frames until start (C `is_started`), pause holds
//!   between frames (C `is_paused`), badges STANDBY/RUNNING/PAUSED;
//! - panels: header, live stats + sparkline, configuration, optional NCCL
//!   correlation, event log, keys bar; overlays: disclaimer (every
//!   launch), first-run intro (marker file), scrollable help, profile
//!   menu, prompt popups;
//! - fail-open alert and the sweep/scenario step line as in C.
//!
//! Divergences (documented):
//! - pure-std ANSI instead of ncurses: the frame is composed into one
//!   string per 100 ms tick and written with a single `write` (C repaints
//!   per-window); no SIGWINCH — the window size is re-probed each frame;
//! - single TX thread: no per-thread breakdown row — the PPS line shows
//!   achieved vs the live target instead (the `T0` row the C dashboard
//!   used for per-thread rates re-rendered the total here);
//! - additive beyond C: the PPS line carries a live wire-rate figure
//!   (`fmt_wire_rate`, bytes x 8 from the shared inject counter);
//! - the final report reflects the config as launched; live key edits
//!   (OUI/VLAN/rate) affect the wire per tick (C: one global `conf`) but
//!   are not folded back into the exit report.

// Phase discipline (Cargo.toml): the raw-mode terminal plumbing is the
// third sanctioned `unsafe` carve-out — termios/ioctl/read FFI calls with
// no logic; typed buffers only, restored on Drop.
#![allow(unsafe_code)]

use crate::config::Config;
use crate::engine::TuiLive;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

/// Log ring depth (tui.c:61) and line cap (tui.c:62).
const LOG_LINES: usize = 256;
const LOG_LINE_MAX: usize = 256;
/// Sparkline samples (tui.c:70).
const SPARKLINE_LEN: usize = 50;
/// Intro page count (tui.c:97).
const INTRO_PAGES: usize = 4;
/// Panel geometry (tui.c:39-43).
const HEADER_H: u16 = 3;
const STATS_H: u16 = 11;
const NCCL_PANEL_H: u16 = 4;
const KEYS_H: u16 = 2;

/// SGR prefixes (C color pairs, tui.c:30-36).
const C_RESET: &str = "\x1b[0m";
const C_HEADER: &str = "\x1b[36m"; // cyan
const C_GOOD: &str = "\x1b[32m"; // green
const C_WARN: &str = "\x1b[33m"; // yellow
const C_ALERT: &str = "\x1b[31m"; // red
const C_DIM: &str = "\x1b[37m"; // white
const C_HILIGHT: &str = "\x1b[7m"; // reverse (black on cyan)
const C_BOLD: &str = "\x1b[1m";
const C_BLINK: &str = "\x1b[5m";

/// Unicode box glyphs + sparkline ramp (C uses ncurses ACS + the same
/// ramp, tui.c:71).
const GL_CORNER: char = '┌';
const GL_TEE: char = '┐';
const GL_BOTTEE: char = '└';
const GL_BCORNER: char = '┘';
const GL_HLINE: char = '─';
const GL_VLINE: char = '│';
const SPARK_CHARS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

// ---------------------------------------------------------------------------
// Terminal FFI: raw mode, window size, non-blocking stdin
// ---------------------------------------------------------------------------

/// Opaque byte buffer big enough for `struct termios` on every supported
/// target (macOS 72, Linux 60); only the four flag words at offsets 0/4/8/12
/// are ever touched.
#[repr(C)]
struct TermiosBuf {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    rest: [u8; 96],
}

#[repr(C)]
struct Winsize {
    row: u16,
    col: u16,
    x: u16,
    y: u16,
}

mod ffi {
    unsafe extern "C" {
        pub(super) fn tcgetattr(fd: i32, t: *mut super::TermiosBuf) -> i32;
        pub(super) fn tcsetattr(fd: i32, act: i32, t: *const super::TermiosBuf) -> i32;
        pub(super) fn ioctl(fd: i32, req: u64, arg: *mut super::Winsize) -> i32;
        pub(super) fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        pub(super) fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    }
    /// `TIOCGWINSZ` (macOS 0x40087468, Linux 0x5413).
    #[cfg(target_os = "macos")]
    pub(super) const TIOCGWINSZ: u64 = 0x4008_7468;
    #[cfg(not(target_os = "macos"))]
    pub(super) const TIOCGWINSZ: u64 = 0x5413;
    /// `O_NONBLOCK` (macOS/BSD 0x4, Linux 0o4000).
    #[cfg(target_os = "macos")]
    pub(super) const O_NONBLOCK: i32 = 0x0004;
    #[cfg(not(target_os = "macos"))]
    pub(super) const O_NONBLOCK: i32 = 0o4000;
    pub(super) const F_GETFL: i32 = 3;
    pub(super) const F_SETFL: i32 = 4;
    pub(super) const TCSANOW: i32 = 0;
    /// `ICANON`/`ECHO` — identical values on macOS and Linux.
    pub(super) const ICANON: u32 = 0x0002;
    pub(super) const ECHO: u32 = 0x0008;
}

/// Raw-mode handle: clears `ICANON|ECHO` and sets stdin non-blocking on
/// entry; restores both on drop (panic-safe via unwinding).
struct Terminal {
    orig: TermiosBuf,
    /// The fcntl flags stdin had on entry: `F_SETFL` writes the shared open
    /// file description, so leaving `O_NONBLOCK` set would leave the
    /// calling shell's stdin non-blocking after the TUI exits (C's tui.c
    /// restored both).
    orig_flags: i32,
}

impl Terminal {
    /// Enter raw mode; fails when stdin is not a tty (ioctl probing the
    /// window size is the tty check).
    fn enter() -> Result<Terminal, String> {
        // SAFETY: FFI plumbing with typed buffers; no aliases.
        unsafe {
            let mut orig = TermiosBuf {
                iflag: 0,
                oflag: 0,
                cflag: 0,
                lflag: 0,
                rest: [0; 96],
            };
            if ffi::tcgetattr(0, std::ptr::addr_of_mut!(orig)) != 0 {
                return Err("basidium: --tui needs a terminal (stdin is not a tty)".to_string());
            }
            let mut probe = Winsize {
                row: 0,
                col: 0,
                x: 0,
                y: 0,
            };
            if ffi::ioctl(0, ffi::TIOCGWINSZ, std::ptr::addr_of_mut!(probe)) != 0 || probe.col == 0
            {
                return Err("basidium: --tui needs a terminal (stdin is not a tty)".to_string());
            }
            let raw = TermiosBuf {
                iflag: orig.iflag,
                oflag: orig.oflag,
                cflag: orig.cflag,
                lflag: orig.lflag & !(ffi::ICANON | ffi::ECHO),
                rest: orig.rest,
            };
            if ffi::tcsetattr(0, ffi::TCSANOW, std::ptr::addr_of!(raw)) != 0 {
                return Err("basidium: --tui could not set raw mode".to_string());
            }
            let flags = ffi::fcntl(0, ffi::F_GETFL, 0);
            let _ = ffi::fcntl(0, ffi::F_SETFL, flags | ffi::O_NONBLOCK);
            Ok(Terminal {
                orig,
                orig_flags: flags,
            })
        }
    }

    /// Terminal size (rows, cols).
    fn size() -> (u16, u16) {
        // SAFETY: typed Winsize out-param.
        unsafe {
            let mut w = Winsize {
                row: 24,
                col: 80,
                x: 0,
                y: 0,
            };
            if ffi::ioctl(0, ffi::TIOCGWINSZ, std::ptr::addr_of_mut!(w)) == 0 && w.col > 0 {
                (w.row.max(4), w.col.max(20))
            } else {
                (24, 80)
            }
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // SAFETY: restoring exactly what enter() read — termios and the
        // fcntl flags (panic-safe via unwinding).
        unsafe {
            ffi::tcsetattr(0, ffi::TCSANOW, std::ptr::addr_of!(self.orig));
            if self.orig_flags >= 0 {
                let _ = ffi::fcntl(0, ffi::F_SETFL, self.orig_flags);
            }
        }
    }
}

/// Decoded key (subset: everything the TUI handles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Char(char),
    Enter,
    Esc,
    Up,
    Down,
    Left,
    Right,
    Backspace,
    PgUp,
    PgDn,
    Home,
    End,
}

/// Human wire-rate figure from a bit rate: Gb/s above 1 G, Mb/s above
/// 1 M, kb/s above 1 k, plain b/s below.  Additive beyond C (which showed
/// pps only).
fn fmt_wire_rate(bps: u64) -> String {
    const G: u64 = 1_000_000_000;
    const M: u64 = 1_000_000;
    const K: u64 = 1_000;
    // Integer hundredths avoid the u64->f64 precision cast clippy denies;
    // rates beyond 2^52 b/s cannot occur at these NICs anyway.
    if bps >= G {
        let hundredths = bps.saturating_mul(100) / G;
        format!("{}.{:02} Gb/s", hundredths / 100, hundredths % 100)
    } else if bps >= M {
        let tenths = bps.saturating_mul(10) / M;
        format!("{}.{} Mb/s", tenths / 10, tenths % 10)
    } else if bps >= K {
        format!("{} kb/s", bps / K)
    } else {
        format!("{bps} b/s")
    }
}

/// Thousands separators: `1234567` → `1,234,567`.  Screen rendering
/// only — reports and captures stay byte-exact per the golden contract.
fn fmt_thousands(mut n: u64) -> String {
    if n < 1000 {
        return format!("{n}");
    }
    let mut groups = Vec::new();
    while n >= 1000 {
        groups.push(format!("{:03}", n % 1000));
        n /= 1000;
    }
    groups.push(format!("{n}"));
    groups.reverse();
    groups.join(",")
}

/// Visible caret notation for control characters — mirrors ncurses
/// `unctrl()`: C0 → `^X`, DEL → `^?`, C1 (0x80-0x9f) → `?`.
fn unctrl(c: char) -> String {
    let n = u32::from(c);
    if c == '\u{7f}' {
        "^?".to_string()
    } else if n < 0x20 {
        let letter = char::from(b'@' + u8::try_from(n).unwrap_or(b'?'));
        format!("^{letter}")
    } else if (0x80..=0x9f).contains(&n) {
        "?".to_string()
    } else {
        c.to_string()
    }
}

/// One non-blocking stdin byte (fd 0).
fn read_byte() -> Option<u8> {
    // SAFETY: one-byte read into a stack buffer; -1/EAGAIN → None.
    unsafe {
        let mut b = 0_u8;
        let n = ffi::read(0, std::ptr::addr_of_mut!(b), 1);
        if n == 1 { Some(b) } else { None }
    }
}

/// Read one key, decoding the small ANSI subset the TUI needs
/// (arrows, PgUp/PgDn, Home/End).  A bare ESC is the Esc key.
fn read_key() -> Option<Key> {
    let b = read_byte()?;
    match b {
        b'\r' | b'\n' => Some(Key::Enter),
        0x7f | 0x08 => Some(Key::Backspace),
        0x1b => {
            // Type-ahead is usually atomic; spin briefly for the rest.
            for _ in 0..40 {
                if let Some(nb) = read_byte() {
                    if nb != b'[' && nb != b'O' {
                        return Some(Key::Esc);
                    }
                    // First CSI byte consumed; read the final byte.
                    for _ in 0..40 {
                        if let Some(f) = read_byte() {
                            return match f {
                                b'A' => Some(Key::Up),
                                b'B' => Some(Key::Down),
                                b'C' => Some(Key::Right),
                                b'D' => Some(Key::Left),
                                b'H' => Some(Key::Home),
                                b'F' => Some(Key::End),
                                b'5' => {
                                    // consume the '~'
                                    let _ = read_byte();
                                    Some(Key::PgUp)
                                }
                                b'6' => {
                                    let _ = read_byte();
                                    Some(Key::PgDn)
                                }
                                _ => Some(Key::Esc),
                            };
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    return Some(Key::Esc);
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Some(Key::Esc)
        }
        _ => multi_byte_continuation(b),
    }
}

/// Continuation bytes for multi-byte UTF-8 keys (the TUI only edits ASCII
/// prompts, but pass-through of stray bytes must not desync).
fn multi_byte_continuation(b: u8) -> Option<Key> {
    if b < 0x80 {
        return Some(Key::Char(b as char));
    }
    let extra = if b >= 0xf0 {
        3
    } else if b >= 0xe0 {
        2
    } else if b >= 0xc0 {
        1
    } else {
        return None; // stray continuation byte
    };
    let mut buf = vec![b];
    for _ in 0..extra {
        buf.push(read_byte()?);
    }
    match std::str::from_utf8(&buf) {
        Ok(s) => s.chars().next().map(Key::Char),
        Err(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Canvas: one-shot ANSI frame composition
// ---------------------------------------------------------------------------

/// Builds one full-screen frame as an escape-sequence string.
struct Canvas {
    rows: u16,
    cols: u16,
    buf: String,
}

impl Canvas {
    fn new(rows: u16, cols: u16) -> Canvas {
        Canvas {
            rows,
            cols,
            buf: String::with_capacity(16 * 1024),
        }
    }

    /// Start of frame: home cursor, clear, hide cursor.
    fn begin(&mut self) {
        self.buf.push_str("\x1b[?25l\x1b[H\x1b[2J");
    }

    /// End of frame: flush the composed string to stdout.
    fn finish(&mut self) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(self.buf.as_bytes());
        let _ = out.flush();
        self.buf.clear();
    }

    /// Move to (row, col) 1-based.
    fn at(&mut self, row: u16, col: u16) {
        let _ = write!(self.buf, "\x1b[{row};{col}H");
    }

    /// Write text at a position in a given style.
    fn put(&mut self, row: u16, col: u16, style: &str, text: &str) {
        if row > self.rows || col > self.cols {
            return;
        }
        let width = self.cols.saturating_sub(col + 1);
        // C0/C1 controls render as visible caret notation (ncurses unctrl
        // semantics) BEFORE truncation, so panel text keeps its column
        // layout.  Raw ESC/OSC bytes from profile names, NCCL summaries,
        // event-log lines, or pcap filenames must never reach the terminal:
        // ncurses sanitized them; this renderer would otherwise let a
        // loaded file re-draw the screen or hijack the cursor.
        let clean: String = text.chars().map(unctrl).collect();
        let cut: String = clean.chars().take(usize::from(width)).collect();
        self.at(row, col);
        self.buf.push_str(style);
        self.buf.push_str(&cut);
        self.buf.push_str(C_RESET);
    }

    /// Draw a box with an optional centered title.
    fn box_frame(&mut self, row: u16, col: u16, h: u16, w: u16, title: &str, style: &str) {
        if h < 2 || w < 4 || row + h > self.rows + 1 || col + w > self.cols + 1 {
            return;
        }
        // Clear the interior first (C drew overlays in fresh ncurses
        // windows, which blank their region): dashboard text beneath an
        // overlay must not bleed through it.
        let blank = " ".repeat(usize::from(w.saturating_sub(2)));
        for r in row..(row + h) {
            self.put(r, col + 1, C_RESET, &blank);
        }
        let mut top = String::new();
        top.push(GL_CORNER);
        for _ in 0..w.saturating_sub(2) {
            top.push(GL_HLINE);
        }
        top.push(GL_TEE);
        self.put(row, col, style, &top);
        let mut bottom = String::new();
        bottom.push(GL_BOTTEE);
        for _ in 0..w.saturating_sub(2) {
            bottom.push(GL_HLINE);
        }
        bottom.push(GL_BCORNER);
        self.put(row + h - 1, col, style, &bottom);
        let mut side = String::new();
        side.push(GL_VLINE);
        self.put(row + 1, col, style, &side);
        self.put(row + 1, col + w - 1, style, &side);
        for r in (row + 2)..(row + h - 1) {
            self.put(r, col, style, &side);
            self.put(r, col + w - 1, style, &side);
        }
        if !title.is_empty() {
            let t = format!(" {title} ");
            let tcol =
                col + w.saturating_sub(u16::try_from(t.chars().count()).unwrap_or(u16::MAX)) / 2;
            self.put(row, tcol, style, &t);
        }
    }

    /// Fill a row segment with a background style (for the keys bar).
    fn bar(&mut self, row: u16, text: &str) {
        if row == 0 || row > self.rows {
            return;
        }
        let width = usize::from(self.cols);
        let mut line: String = text.chars().take(width).collect();
        let pad = width.saturating_sub(line.chars().count());
        line.push_str(&" ".repeat(pad));
        self.at(row, 1);
        self.buf.push_str(C_HILIGHT);
        self.buf.push_str(&line);
        self.buf.push_str(C_RESET);
    }
}

// ---------------------------------------------------------------------------
// TUI state
// ---------------------------------------------------------------------------

/// Which modal overlay is up (C's show_* flags are mutually exclusive in
/// practice; the intro/disclaimer chain runs first at launch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Overlay {
    None,
    Disclaimer,
    Intro,
    Help,
    Profiles,
    Prompt(PromptKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptKind {
    Oui,
    Vlan,
    Pcap,
    ProfileSave,
}

// C-parity: started/paused/quit mirror C's is_started/is_paused/is_running
// globals plus the ack latch — flat like the ported globals.
#[allow(clippy::struct_excessive_bools)]
struct Tui {
    cell: Arc<Mutex<TuiLive>>,
    cfg: Config,
    /// Display copy the profile menu mutates (C: `profiles_load(&conf)`).
    log: std::collections::VecDeque<String>,
    spark: [u64; SPARKLINE_LEN],
    spark_pos: usize,
    spark_fill: usize,
    spark_max: u64,
    last_total: u64,
    last_tick: u64,
    cur_pps: u64,
    last_bytes: u64,
    cur_bps: u64,
    started: bool,
    paused: bool,
    started_at: u64,
    overlay: Overlay,
    intro_page: usize,
    help_scroll: usize,
    profile_names: Vec<String>,
    profile_cursor: usize,
    prompt: PromptKind,
    prompt_buf: String,
    /// Last NCCL ack values seen (to log state changes from the engine).
    last_launch_ack: Option<bool>,
    last_baseline_ack: bool,
    quit: bool,
}

impl Tui {
    fn log(&mut self, msg: &str) {
        let ts = crate::engine::unix_now();
        let (_, m, s) = hms_from_unix(ts);
        let line = format!("{m:02}:{s:02} {msg}");
        let line = if line.len() > LOG_LINE_MAX {
            line[..LOG_LINE_MAX].to_string()
        } else {
            line
        };
        if self.log.len() == LOG_LINES {
            self.log.pop_front();
        }
        self.log.push_back(line);
    }

    /// C `update_per_second` (tui.c:142-176): once per wall second.
    fn update_per_second(&mut self, total: u64) {
        let bytes = crate::live::bytes_total();
        let now = crate::engine::unix_now();
        if now == self.last_tick {
            return;
        }
        self.cur_pps = total.saturating_sub(self.last_total);
        self.last_total = total;
        self.cur_bps = bytes.saturating_sub(self.last_bytes).saturating_mul(8);
        self.last_bytes = bytes;
        self.last_tick = now;
        self.spark[self.spark_pos % SPARKLINE_LEN] = self.cur_pps;
        self.spark_pos = self.spark_pos.wrapping_add(1);
        if self.spark_fill < SPARKLINE_LEN {
            self.spark_fill += 1;
        }
        self.spark_max = 1;
        for v in self.spark {
            if v > self.spark_max {
                self.spark_max = v;
            }
        }
    }

    /// C `draw_sparkline` (tui.c:178-201).
    fn draw_sparkline(&self, cv: &mut Canvas, row: u16, col: u16, width: u16) {
        if width < 4 {
            return;
        }
        let w2 = usize::from(width - 2).min(SPARKLINE_LEN);
        let mut line = String::new();
        for i in 0..w2 {
            if i >= self.spark_fill {
                line.push(' ');
                continue;
            }
            // Ring index of window slot i, counting back from the write
            // position.  Reduce pos modulo the ring first: the first port
            // added a fixed fudge to absorb the underflow, which overflowed
            // (panic) in debug builds whenever pos < window width — i.e.
            // during the TUI's first half-minute.
            let pos = self.spark_pos % SPARKLINE_LEN;
            let back = w2 - i; // 1..=w2 <= SPARKLINE_LEN
            let idx = (pos + SPARKLINE_LEN - back) % SPARKLINE_LEN;
            let level = (self.spark[idx].saturating_mul(8) / self.spark_max).min(8);
            line.push(SPARK_CHARS[usize::try_from(level).unwrap_or(0)]);
        }
        cv.put(row, col, C_GOOD, &line);
    }

    /// One full frame (C `tui_draw`, tui.c:922-1221).
    fn draw(&mut self) {
        let (rows, cols) = Terminal::size();
        let mut cv = Canvas::new(rows, cols);
        cv.begin();
        match self.overlay {
            Overlay::Disclaimer => Self::draw_disclaimer(&mut cv),
            Overlay::Intro => self.draw_intro(&mut cv),
            _ => self.draw_main(&mut cv, rows, cols),
        }
        cv.finish();
    }

    #[allow(clippy::too_many_lines)]
    fn draw_main(&mut self, cv: &mut Canvas, rows: u16, cols: u16) {
        let cell = self
            .cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total = crate::live::sent_total();
        let nccl_h = if self.cfg.nccl != 0 { NCCL_PANEL_H } else { 0 };
        let log_h = rows
            .saturating_sub(HEADER_H + STATS_H + nccl_h + KEYS_H)
            .max(3);
        let stats_w = cols / 2;
        let nccl_top = HEADER_H + STATS_H;

        // ---- header ----
        let (status, status_c) = if self.paused {
            ("PAUSED", C_WARN)
        } else if self.started {
            ("RUNNING", C_GOOD)
        } else {
            // Ready, not failing: dim rather than warn-color.
            ("STANDBY", C_DIM)
        };
        let iface = if self.cfg.interface.is_empty() {
            "?"
        } else {
            &self.cfg.interface
        };
        let hdr = format!(
            "Basidium v{}  iface: {:<10} mode: {:<16}",
            crate::version(),
            iface,
            self.cfg.mode
        );
        cv.put(1, 2, &format!("{C_HEADER}{C_BOLD}"), &hdr);
        let badge = format!("[{status}]");
        cv.put(1, cols.saturating_sub(12), status_c, &badge);
        if crate::live::fail_open_detected() {
            cv.put(
                1,
                cols.saturating_sub(28),
                &format!("{C_ALERT}{C_BOLD}{C_BLINK}"),
                "[!FAIL-OPEN DETECTED!]",
            );
        }

        // ---- stats panel ----
        cv.box_frame(HEADER_H + 1, 1, STATS_H, stats_w, "LIVE STATS", C_DIM);
        let (uh, um, us) = if self.started {
            hms_from_unix(crate::engine::unix_now().saturating_sub(self.started_at))
        } else {
            (0, 0, 0)
        };
        // The hero number leads the panel: achieved vs the live target
        // (the +/- keys edit the shared cell).  The old per-thread `T0`
        // row re-rendered the same total under a thread label — the live
        // layer is single-TX-thread, so the target line replaces it.
        let target = cell.pps;
        let target_txt = match u64::try_from(target) {
            Ok(0) | Err(_) => "unlimited".to_string(),
            Ok(t) => format!("{:>10}", fmt_thousands(t)),
        };
        cv.put(
            HEADER_H + 2,
            3,
            &format!("{C_GOOD}{C_BOLD}"),
            &format!(
                "PPS {:>12} / {}  ({})",
                fmt_thousands(self.cur_pps),
                target_txt,
                fmt_wire_rate(self.cur_bps)
            ),
        );
        cv.put(
            HEADER_H + 3,
            3,
            C_DIM,
            &format!("Total:  {:>12}", fmt_thousands(total)),
        );
        cv.put(
            HEADER_H + 4,
            3,
            C_DIM,
            &format!("Uptime: {uh:>6}:{um:02}:{us:02}"),
        );
        if self.cfg.session_duration > 0 && self.started {
            let rem = i64::from(self.cfg.session_duration)
                - i64::try_from(crate::engine::unix_now().saturating_sub(self.started_at))
                    .unwrap_or(0);
            let rem = rem.max(0);
            let (th, tm, ts) = hms_from_u64(u64::try_from(rem.max(0)).unwrap_or(0));
            let color = if rem < 30 {
                C_ALERT
            } else if rem < 60 {
                C_WARN
            } else {
                C_DIM
            };
            cv.put(
                HEADER_H + 5,
                3,
                color,
                &format!("Timer:  {th:>6}:{tm:02}:{ts:02}"),
            );
        } else {
            cv.put(
                HEADER_H + 5,
                3,
                C_DIM,
                &format!("Bcast RX: {:>12}", fmt_thousands(crate::live::bcast_rx())),
            );
        }
        cv.put(HEADER_H + 7, 3, C_DIM, "pps");
        self.draw_sparkline(cv, HEADER_H + 7, 8, stats_w.saturating_sub(9));
        // NIC stats (nic_stats.c — Linux sysfs; macOS shows n/a like C).
        match crate::nic_stats::read_linux(&self.cfg.interface, "/sys") {
            Some(_) => {
                // Delta needs a previous sample; C shows the delta since
                // the last read.  Keep a simple one-second delta here.
                cv.put(
                    HEADER_H + STATS_H - 1,
                    3,
                    C_GOOD,
                    &format!("NIC active on {}", self.cfg.interface),
                );
            }
            None => {
                cv.put(
                    HEADER_H + STATS_H - 1,
                    3,
                    &format!("{C_WARN}\x1b[2m"),
                    "NIC stats: n/a",
                );
            }
        }

        // ---- config panel ----
        let cfg_x = stats_w + 1;
        let cfg_w = cols.saturating_sub(stats_w);
        cv.box_frame(HEADER_H + 1, cfg_x, STATS_H, cfg_w, "CONFIGURATION", C_DIM);
        let mut crow = HEADER_H + 2;
        cv.put(
            crow,
            cfg_x + 2,
            C_DIM,
            &format!("Mode:    {}", self.cfg.mode),
        );
        crow += 1;
        if self.cfg.sweep_enabled != 0 {
            cv.put(
                crow,
                cfg_x + 2,
                C_WARN,
                &format!(
                    "SWEEP  {}→{}  stp {}",
                    self.cfg.sweep_start, self.cfg.sweep_end, self.cfg.sweep_step
                ),
            );
            crow += 1;
            cv.put(
                crow,
                cfg_x + 2,
                C_WARN,
                &format!(
                    "Step {}/{} {} {}pps  {}s",
                    cell.sweep_step,
                    cell.sweep_total,
                    cell.step_mode,
                    cell.pps,
                    cell.step_remaining_s
                ),
            );
            crow += 1;
        } else if !self.cfg.scenario_file.is_empty() {
            cv.put(
                crow,
                cfg_x + 2,
                C_WARN,
                &format!(
                    "TCO Step {}/{} {} {}pps  {}s",
                    cell.sweep_step,
                    cell.sweep_total,
                    cell.step_mode,
                    cell.pps,
                    cell.step_remaining_s
                ),
            );
            crow += 1;
        } else if cell.pps > 0 {
            cv.put(
                crow,
                cfg_x + 2,
                C_DIM,
                &format!("Rate:    {} pps", cell.pps),
            );
            crow += 1;
        } else {
            cv.put(crow, cfg_x + 2, C_DIM, "Rate:    unlimited");
            crow += 1;
        }
        cv.put(
            crow,
            cfg_x + 2,
            C_DIM,
            &format!("Threads: {}", self.cfg.threads),
        );
        crow += 1;
        let oui = if cell.stealth != 0 {
            format!(
                "OUI:     {:02x}:{:02x}:{:02x}",
                cell.stealth_oui[0], cell.stealth_oui[1], cell.stealth_oui[2]
            )
        } else {
            "OUI:     random".to_string()
        };
        cv.put(crow, cfg_x + 2, C_DIM, &oui);
        crow += 1;
        cv.put(
            crow,
            cfg_x + 2,
            C_DIM,
            &format!(
                "PktSize: {} bytes",
                if self.cfg.packet_size == 0 {
                    60
                } else {
                    self.cfg.packet_size
                }
            ),
        );
        crow += 1;
        cv.put(
            crow,
            cfg_x + 2,
            C_DIM,
            &format!(
                "Learn: {:<3}  Adapt: {:<3}",
                if self.cfg.learning != 0 { "on" } else { "off" },
                if self.cfg.adaptive != 0 { "on" } else { "off" }
            ),
        );
        crow += 1;
        if self.cfg.session_duration > 0 {
            cv.put(
                crow,
                cfg_x + 2,
                C_DIM,
                &format!("Duration: {}s", self.cfg.session_duration),
            );
            crow += 1;
        }
        if crow < HEADER_H + STATS_H {
            if self.cfg.vlan_id > 0 && self.cfg.mode == "pfc" {
                cv.put(
                    crow,
                    cfg_x + 2,
                    C_DIM,
                    &format!(
                        "VLAN: n/a (PFC)  PFC pri:{} q:0x{:04x}",
                        self.cfg.pfc_priority, self.cfg.pfc_quanta
                    ),
                );
            } else if self.cfg.vlan_id > 0 {
                cv.put(
                    crow,
                    cfg_x + 2,
                    C_DIM,
                    &format!("VLAN: {}  pcp:{}", self.cfg.vlan_id, self.cfg.vlan_pcp),
                );
            } else if self.cfg.mode == "pfc" {
                cv.put(
                    crow,
                    cfg_x + 2,
                    C_DIM,
                    &format!(
                        "PFC pri:{}  quanta:0x{:04x}",
                        self.cfg.pfc_priority, self.cfg.pfc_quanta
                    ),
                );
            }
        }

        // ---- NCCL panel ----
        if self.cfg.nccl != 0 {
            cv.box_frame(
                nccl_top + 1,
                1,
                NCCL_PANEL_H,
                cols,
                "NCCL CORRELATION",
                C_DIM,
            );
            let summary = nccl_summary(&cell);
            let color = if cell.nccl_baseline > 0.0 {
                if let Some(last) = cell.nccl_last_busbw {
                    let d = (last - cell.nccl_baseline) / cell.nccl_baseline * 100.0;
                    if d < -10.0 {
                        C_ALERT
                    } else if d < -3.0 {
                        C_WARN
                    } else {
                        C_GOOD
                    }
                } else {
                    C_DIM
                }
            } else {
                C_DIM
            };
            cv.put(nccl_top + 2, 3, color, &summary);
            cv.put(
                nccl_top + 3,
                3,
                C_DIM,
                &format!("binary: {}", self.cfg.nccl_binary),
            );
        }

        // ---- log panel ----
        let log_top = nccl_top + nccl_h;
        cv.box_frame(log_top + 1, 1, log_h, cols, "EVENT LOG", C_DIM);
        let displayable = usize::from(log_h.saturating_sub(2));
        let skip = self.log.len().saturating_sub(displayable);
        for (i, line) in self.log.iter().skip(skip).enumerate() {
            cv.put(log_top + 2 + u16::try_from(i).unwrap_or(0), 3, C_DIM, line);
        }

        // ---- keys bar ----
        let keys = if !self.started {
            "[s/Enter]start  [o]ui  [v]lan  [+/-]rate  [p]rofiles  [?]help  [q]uit".to_string()
        } else if self.paused {
            if self.cfg.nccl != 0 {
                "[sp]resume  [+/-]rate  [o]ui  [v]lan  [p]rofiles  [n]ccl  [b]aseline  [l]oad-pcap  [?]help  [q]uit".to_string()
            } else {
                "[sp]resume  [+/-]rate  [o]ui  [v]lan  [p]rofiles  [l]oad-pcap  [?]help  [q]uit"
                    .to_string()
            }
        } else if self.cfg.nccl != 0 {
            "[sp]pause  [+/-]rate  [o]ui  [v]lan  [p]rofiles  [n]ccl  [b]aseline  [l]oad-pcap  [?]help  [q]uit".to_string()
        } else {
            "[sp]pause  [+/-]rate  [o]ui  [v]lan  [p]rofiles  [l]oad-pcap  [?]help  [q]uit"
                .to_string()
        };
        cv.bar(rows - KEYS_H + 1, &keys);

        drop(cell);
        // Overlays draw over the main frame.
        match self.overlay {
            Overlay::Help => self.draw_help(cv, rows, cols),
            Overlay::Profiles => self.draw_profiles(cv, rows, cols),
            Overlay::Prompt(kind) => self.draw_prompt(cv, rows, cols, kind),
            _ => {}
        }
    }

    /// Disclaimer (tui.c:339-422) — every launch, `Y` continues.
    fn draw_disclaimer(cv: &mut Canvas) {
        let (rows, cols) = Terminal::size();
        let ph = 20_u16.min(rows.saturating_sub(2));
        let pw = 62_u16.min(cols.saturating_sub(2));
        let py = (rows - ph) / 2 + 1;
        let px = (cols - pw) / 2 + 1;
        cv.box_frame(
            py,
            px,
            ph,
            pw,
            "AUTHORIZED USE ONLY",
            &format!("{C_ALERT}{C_BOLD}"),
        );
        let body = [
            "Basidium is a hardware stress and fault-injection",
            "tool intended exclusively for authorized testing.",
            "",
            "You may only run this tool if ALL of the following",
            "conditions are met:",
            "",
            "  1. The target hardware is airgapped and isolated",
            "     from any production or shared network.",
            "  2. You own the equipment or have explicit written",
            "     authorization from the owner to conduct this test.",
            "  3. You are not targeting infrastructure, devices,",
            "     or networks belonging to any other party.",
            "  4. You accept full legal and ethical responsibility",
            "     for all traffic generated by this session.",
            "",
            "Unauthorized use may violate computer fraud and",
            "abuse laws. Misuse is your sole responsibility.",
        ];
        for (i, line) in body.iter().enumerate() {
            cv.put(py + 2 + u16::try_from(i).unwrap_or(0), px + 3, C_DIM, line);
        }
        cv.put(
            py + ph - 1,
            px + 3,
            &format!("{C_WARN}{C_BOLD}"),
            "Press Y to accept and continue, any other key to exit.",
        );
    }

    /// First-run intro (tui.c:433-585).
    fn draw_intro(&self, cv: &mut Canvas) {
        let (rows, cols) = Terminal::size();
        let ph = 22_u16.min(rows.saturating_sub(2));
        let pw = 66_u16.min(cols.saturating_sub(2));
        let py = (rows - ph) / 2 + 1;
        let px = (cols - pw) / 2 + 1;
        cv.box_frame(py, px, ph, pw, "", C_DIM);
        let pg = format!(" {} / {} ", self.intro_page + 1, INTRO_PAGES);
        cv.put(
            py,
            px + pw.saturating_sub(u16::try_from(pg.len()).unwrap_or(u16::MAX)) / 2,
            &format!("{C_BOLD}{C_HEADER}"),
            &pg,
        );
        let pages: [&[&str]; INTRO_PAGES] = [
            &[
                "Welcome to Basidium",
                "",
                "Basidium is a Layer-2 hardware stress and",
                "evaluation tool for authorized lab testing.",
                "",
                "TUI LAYOUT",
                "   Top bar    Version, interface, mode, status",
                "   Left pane  Live PPS, packet total, sparkline",
                "   Right pane Active configuration summary",
                "   Log panel  Timestamped event stream",
                "   Keys bar   Available hotkeys for current state",
            ],
            &[
                "Starting a Session",
                "",
                "Basidium launches in STANDBY — no frames are",
                "sent until you explicitly start the session.",
                "",
                "KEY          ACTION",
                "   s / Enter    Begin injecting frames",
                "   Space        Pause or resume mid-session",
                "   q            Quit (stops all worker threads)",
                "",
                "The status badge (top-right) shows:",
                "   STANDBY  RUNNING  PAUSED",
            ],
            &[
                "Live Tuning",
                "",
                "Most settings can be changed while the",
                "session is running — no restart needed.",
                "",
                "KEY          ACTION",
                "   + / =        Rate +1000 pps",
                "   -            Rate -1000 pps  (0 = unlimited)",
                "   o            Set source OUI  (blank = random)",
                "   v            Set VLAN ID     (0 = untagged)",
                "   l            Load a .pcap file for replay",
                "",
                "All changes take effect on the next frame burst.",
            ],
            &[
                "Profiles & Advanced Features",
                "",
                "PROFILES  [p]",
                "   Save the current config as a named profile",
                "   and reload it in any future session.",
                "   Profiles are stored in ~/.basidium/",
                "",
                "ADVANCED FLAGS (pass at launch)",
                "   --sweep start:end:step[:hold_s]",
                "      Automated PPS ramp — pair with --report",
                "   --detect    Fail-open detection & alerting",
                "",
                "Press ? at any time for the full key reference.",
            ],
        ];
        for (i, line) in pages[self.intro_page].iter().enumerate() {
            cv.put(py + 2 + u16::try_from(i).unwrap_or(0), px + 3, C_DIM, line);
        }
        let footer = if self.intro_page + 1 < INTRO_PAGES {
            "[Right/Tab] next   [Left] back   [Enter/Esc] skip tour"
        } else {
            "[Left] back   [Enter/Esc] get started"
        };
        cv.put(py + ph - 1, px + 3, C_DIM, footer);
    }

    /// Help overlay (tui.c:587-806): the full key reference, scrollable.
    fn draw_help(&self, cv: &mut Canvas, rows: u16, cols: u16) {
        let ph = rows.saturating_sub(4).max(10);
        let pw = cols.saturating_sub(6).max(30);
        let py = 3;
        let px = 4;
        cv.box_frame(py, px, ph, pw, "Basidium  Help", C_DIM);
        let usable = usize::from(ph.saturating_sub(4));
        let skip = self.help_scroll.min(HELP_LINES.len().saturating_sub(1));
        for (i, line) in HELP_LINES.iter().skip(skip).take(usable).enumerate() {
            cv.put(py + 2 + u16::try_from(i).unwrap_or(0), px + 3, C_DIM, line);
        }
        let pct = 100_u64.saturating_mul(u64::try_from(skip + usable).unwrap_or(0))
            / u64::try_from(HELP_LINES.len()).unwrap_or(1);
        cv.put(
            py + ph - 1,
            px + 3,
            C_DIM,
            &format!("[Up/Dn/PgUp/PgDn/Home/End] scroll  [?/Esc] close  {pct}%"),
        );
    }

    /// Profile menu (tui.c:807-920).
    fn draw_profiles(&self, cv: &mut Canvas, rows: u16, cols: u16) {
        let ph = (u16::try_from(self.profile_names.len()).unwrap_or(u16::MAX) + 7)
            .clamp(9, rows.saturating_sub(2));
        let pw = 44_u16.min(cols.saturating_sub(2));
        let py = (rows - ph) / 2 + 1;
        let px = (cols - pw) / 2 + 1;
        cv.box_frame(py, px, ph, pw, "profiles", &format!("{C_BOLD}{C_HEADER}"));
        if self.profile_names.is_empty() {
            cv.put(py + 3, px + 3, C_DIM, "(no saved profiles)");
        } else {
            let usable = usize::from(ph.saturating_sub(5));
            let start = if self.profile_cursor >= usable {
                self.profile_cursor - usable + 1
            } else {
                0
            };
            for (i, idx) in (start..self.profile_names.len()).take(usable).enumerate() {
                let style = if idx == self.profile_cursor {
                    &format!("{C_HILIGHT}{C_BOLD}")
                } else {
                    C_DIM
                };
                let marker = if idx == self.profile_cursor { ">" } else { " " };
                cv.put(
                    py + 3 + u16::try_from(i).unwrap_or(0),
                    px + 3,
                    style,
                    &format!(" {marker} {} ", self.profile_names[idx]),
                );
            }
        }
        cv.put(
            py + ph - 1,
            px + 3,
            C_DIM,
            "Enter=load  s=save current  Esc=close",
        );
    }

    /// Prompt popup (tui.c:230-261).
    fn draw_prompt(&self, cv: &mut Canvas, rows: u16, cols: u16, kind: PromptKind) {
        let label = match kind {
            PromptKind::Oui => "OUI (xx:xx:xx, blank=random)",
            PromptKind::Vlan => "VLAN ID (0=untagged, 1-4094)",
            PromptKind::Pcap => "PCAP file to replay",
            PromptKind::ProfileSave => "Profile name",
        };
        let pw = (u16::try_from(label.len()).unwrap_or(u16::MAX) + 40).min(cols.saturating_sub(4));
        let py = (rows - 3) / 2 + 1;
        let px = (cols - pw) / 2 + 1;
        cv.box_frame(py, px, 3, pw, "", C_HILIGHT);
        cv.put(
            py + 1,
            px + 2,
            C_HILIGHT,
            &format!("{label}: {}", self.prompt_buf),
        );
    }

    /// Handle one key; `true` = quit (C `tui_input` returns 1).
    #[allow(clippy::too_many_lines)]
    fn handle_key(&mut self, k: Key) -> bool {
        match self.overlay {
            Overlay::Disclaimer => {
                if matches!(k, Key::Char('Y' | 'y')) {
                    mark_file(".disclaimer_accepted");
                    self.overlay = if intro_marker_missing() {
                        self.intro_page = 0;
                        Overlay::Intro
                    } else {
                        Overlay::None
                    };
                } else {
                    // C: any other key exits ("Aborted: authorization not
                    // confirmed.").
                    println!("Aborted: authorization not confirmed.");
                    self.quit = true;
                }
                return self.quit;
            }
            Overlay::Intro => {
                match k {
                    Key::Esc | Key::Enter => {
                        mark_file(".tui_intro_seen");
                        self.overlay = Overlay::None;
                    }
                    Key::Char(' ' | '\t') | Key::Right => {
                        if self.intro_page + 1 < INTRO_PAGES {
                            self.intro_page += 1;
                        } else {
                            mark_file(".tui_intro_seen");
                            self.overlay = Overlay::None;
                        }
                    }
                    Key::Left => {
                        self.intro_page = self.intro_page.saturating_sub(1);
                    }
                    _ => {}
                }
                return false;
            }
            Overlay::Help => {
                match k {
                    Key::Esc | Key::Char('?' | 'q' | 'Q') => {
                        self.overlay = Overlay::None;
                    }
                    Key::Up | Key::Char('k') => {
                        self.help_scroll = self.help_scroll.saturating_sub(3);
                    }
                    Key::Down | Key::Char('j') => {
                        self.help_scroll += 3;
                    }
                    Key::PgDn => self.help_scroll += 20,
                    Key::PgUp => self.help_scroll = self.help_scroll.saturating_sub(20),
                    Key::Home => self.help_scroll = 0,
                    Key::End => self.help_scroll = HELP_LINES.len(),
                    _ => {}
                }
                return false;
            }
            Overlay::Profiles => {
                match k {
                    Key::Esc | Key::Char('q' | 'Q') => self.overlay = Overlay::None,
                    Key::Up | Key::Char('k') => {
                        self.profile_cursor = self.profile_cursor.saturating_sub(1);
                    }
                    Key::Down | Key::Char('j') => {
                        if self.profile_cursor + 1 < self.profile_names.len() {
                            self.profile_cursor += 1;
                        }
                    }
                    Key::Char('s' | 'S') => {
                        self.overlay = Overlay::Prompt(PromptKind::ProfileSave);
                        self.prompt = PromptKind::ProfileSave;
                        self.prompt_buf.clear();
                    }
                    Key::Enter if self.profile_cursor < self.profile_names.len() => {
                        let name = self.profile_names[self.profile_cursor].clone();
                        self.load_profile(&name);
                    }
                    _ => {}
                }
                return false;
            }
            Overlay::Prompt(kind) => {
                match k {
                    Key::Esc => self.overlay = Overlay::None,
                    Key::Enter => {
                        let val = std::mem::take(&mut self.prompt_buf);
                        self.overlay = Overlay::None;
                        self.submit_prompt(kind, &val);
                    }
                    Key::Backspace => {
                        self.prompt_buf.pop();
                    }
                    Key::Char(c)
                        if (c.is_ascii_graphic() || c == ' ') && self.prompt_buf.len() < 64 =>
                    {
                        self.prompt_buf.push(c);
                    }
                    _ => {}
                }
                return false;
            }
            Overlay::None => {}
        }

        // Main-mode keys (C tui_input:1223-1338).
        match k {
            Key::Char('q' | 'Q') => {
                crate::live::STOP.store(true, Ordering::SeqCst);
                true
            }
            Key::Char('?') => {
                self.help_scroll = 0;
                self.overlay = Overlay::Help;
                false
            }
            Key::Char('p' | 'P') => {
                self.profile_names = list_profile_names();
                self.profile_cursor = 0;
                self.overlay = Overlay::Profiles;
                false
            }
            Key::Enter | Key::Char('s' | 'S') => {
                if !self.started {
                    self.started = true;
                    self.started_at = crate::engine::unix_now();
                    crate::live::mark_started();
                    self.log(&format!("Started — injecting on {}", self.cfg.interface));
                }
                false
            }
            Key::Char(' ') => {
                if self.started {
                    self.paused = !self.paused;
                    crate::live::PAUSED.store(self.paused, Ordering::SeqCst);
                    if self.paused {
                        self.log("Paused");
                    } else {
                        self.log("Resumed");
                    }
                }
                false
            }
            Key::Char('+' | '=') => {
                let mut c = self
                    .cell
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                c.pps = if c.pps <= 0 {
                    1000
                } else {
                    c.pps.saturating_add(1000)
                };
                let v = c.pps;
                drop(c);
                self.log(&format!("Rate: {v} pps"));
                false
            }
            Key::Char('-') => {
                let mut c = self
                    .cell
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                c.pps = if c.pps <= 1000 { 0 } else { c.pps - 1000 };
                let v = c.pps;
                drop(c);
                if v == 0 {
                    self.log("Rate: unlimited");
                } else {
                    self.log(&format!("Rate: {v} pps"));
                }
                false
            }
            Key::Char('o' | 'O') => {
                self.overlay = Overlay::Prompt(PromptKind::Oui);
                self.prompt = PromptKind::Oui;
                self.prompt_buf.clear();
                false
            }
            Key::Char('v' | 'V') => {
                self.overlay = Overlay::Prompt(PromptKind::Vlan);
                self.prompt = PromptKind::Vlan;
                self.prompt_buf.clear();
                false
            }
            Key::Char('l' | 'L') => {
                self.overlay = Overlay::Prompt(PromptKind::Pcap);
                self.prompt = PromptKind::Pcap;
                self.prompt_buf.clear();
                false
            }
            Key::Char('n' | 'N') => {
                if self.cfg.nccl == 0 {
                    self.log("NCCL not enabled — relaunch with --nccl");
                } else {
                    self.cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .nccl_launch_req = true;
                }
                false
            }
            Key::Char('b' | 'B') => {
                if self.cfg.nccl != 0 {
                    self.cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .nccl_baseline_req = true;
                }
                false
            }
            _ => false,
        }
    }

    /// Prompt submit (C's per-key prompt handlers, tui.c:1273-1328).
    fn submit_prompt(&mut self, kind: PromptKind, val: &str) {
        match kind {
            PromptKind::Oui => {
                if val.is_empty() {
                    self.cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .stealth = 0;
                    self.cfg.stealth = 0;
                    self.log("OUI: random");
                } else {
                    let parts: Vec<Option<u32>> = val
                        .split(':')
                        .map(|p| u32::from_str_radix(p, 16).ok())
                        .collect();
                    if parts.len() == 3 && parts.iter().all(Option::is_some) {
                        let a = u8::try_from(parts[0].unwrap_or(0) & 0xff).unwrap_or(0);
                        let b = u8::try_from(parts[1].unwrap_or(0) & 0xff).unwrap_or(0);
                        let c = u8::try_from(parts[2].unwrap_or(0) & 0xff).unwrap_or(0);
                        let mut cell = self
                            .cell
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        cell.stealth = 1;
                        cell.stealth_oui = [a, b, c];
                        drop(cell);
                        self.cfg.stealth = 1;
                        self.cfg.stealth_oui = [a, b, c];
                        self.log(&format!("OUI: {a:02x}:{b:02x}:{c:02x}"));
                    } else {
                        self.log("Invalid OUI — expected xx:xx:xx");
                    }
                }
            }
            PromptKind::Vlan => {
                if !val.is_empty() {
                    match val.parse::<i32>() {
                        Ok(vid) if (0..=4094).contains(&vid) => {
                            self.cell
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .vlan_id = vid;
                            self.cfg.vlan_id = vid;
                            if vid == 0 {
                                self.log("VLAN: untagged");
                            } else {
                                self.log(&format!("VLAN: {vid}"));
                            }
                        }
                        Ok(vid) => self.log(&format!("Invalid VLAN ID {vid}")),
                        Err(_) => self.log("Invalid VLAN ID"),
                    }
                }
            }
            PromptKind::Pcap => {
                if !val.is_empty() {
                    self.cfg.pcap_replay_file = val.to_string();
                    self.log(&format!("PCAP queued: {val} (restart to apply)"));
                }
            }
            PromptKind::ProfileSave => {
                if !val.is_empty() {
                    self.save_profile(val);
                }
            }
        }
    }

    /// Profile menu: Enter (C tui.c:855-862).
    fn load_profile(&mut self, name: &str) {
        let Some(dir) = crate::profiles::profiles_dir() else {
            self.log("No profile directory available");
            return;
        };
        let mut cfg = self.cfg.clone();
        match crate::profiles::load(&mut cfg, name, &dir) {
            Ok(()) => {
                self.cfg = cfg;
                {
                    let mut c = self
                        .cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    c.pps = self.cfg.pps;
                    c.stealth = self.cfg.stealth;
                    c.stealth_oui = self.cfg.stealth_oui;
                    c.vlan_id = self.cfg.vlan_id;
                }
                self.log(&format!("Profile loaded: {name}"));
            }
            Err(diags) => {
                let msg = diags
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                self.log(&format!("Profile load failed: {msg}"));
            }
        }
    }

    /// Profile menu: `s` (C tui.c:864-880).
    fn save_profile(&mut self, name: &str) {
        if !crate::profiles::profile_name_safe(name) {
            self.log("Invalid profile name");
            return;
        }
        let Some(dir) = crate::profiles::profiles_dir() else {
            self.log("No profile directory available");
            return;
        };
        let body = crate::profiles::render_profile_save(name, &self.cfg);
        let path = dir.join(format!("{name}.tco"));
        match std::fs::write(&path, body) {
            Ok(()) => {
                self.log(&format!("Profile saved: {name}"));
                self.profile_names = list_profile_names();
            }
            Err(e) => {
                self.log(&format!("Failed to save profile: {name} ({e})"));
            }
        }
    }

    /// Engine acks → log lines (C logs synchronously in the key handler;
    /// the request round-trip makes these one-tick-late log lines).
    fn pump_nccl_acks(&mut self) {
        let (launch_ack, baseline_ack, baseline) = {
            let c = self
                .cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (c.nccl_launch_ack, c.nccl_baseline_ack, c.nccl_baseline)
        };
        if launch_ack != self.last_launch_ack {
            if launch_ack == Some(true) {
                self.log(&format!("NCCL test launched: {}", self.cfg.nccl_binary));
            } else if launch_ack == Some(false) {
                self.log("NCCL: already running or launch failed");
            }
            self.last_launch_ack = launch_ack;
        }
        if baseline_ack && !self.last_baseline_ack {
            self.log(&format!("NCCL baseline: {baseline:.1} GB/s busbw"));
        }
        self.last_baseline_ack = baseline_ack;
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn hms_from_unix(t: u64) -> (u64, u64, u64) {
    hms_from_u64(t)
}

fn hms_from_u64(t: u64) -> (u64, u64, u64) {
    (t / 3600, (t / 60) % 60, t % 60)
}

/// C `nccl_get_summary` (tui.c:1162-1175).
fn nccl_summary(cell: &TuiLive) -> String {
    if cell.nccl_running {
        "running".to_string()
    } else if let Some(bw) = cell.nccl_last_busbw {
        if cell.nccl_baseline > 0.0 {
            let d = (bw - cell.nccl_baseline) / cell.nccl_baseline * 100.0;
            format!("{bw:.1} GB/s  delta: {d:+.1}%")
        } else {
            format!("{bw:.1} GB/s")
        }
    } else {
        "no results yet".to_string()
    }
}

/// Write a marker file next to the profiles (C `intro_mark_seen` and the
/// disclaimer acceptance, tui.c:289-306, 423-431).
fn mark_file(name: &str) {
    if let Some(dir) = crate::profiles::profiles_dir() {
        let _ = std::fs::write(dir.join(name), "1\n");
    }
}

/// Is the first-run intro marker missing?
fn intro_marker_missing() -> bool {
    crate::profiles::profiles_dir().is_none_or(|d| !d.join(".tui_intro_seen").exists())
}

/// C `profiles_list` (tui.c:812): saved profile names.
fn list_profile_names() -> Vec<String> {
    crate::profiles::profiles_dir().map_or_else(Vec::new, |d| crate::profiles::list_profiles(&d))
}

/// The full help text (tui.c:587-806).
static HELP_LINES: &[&str] = &[
    "TUI HOTKEYS",
    "SESSION CONTROL",
    "  s / Enter    Start injecting",
    "  Space        Pause / resume",
    "  q            Quit",
    "LIVE TUNING",
    "  + / =        Rate +1000 pps",
    "  -            Rate -1000 pps  (0 = unlimited)",
    "  o            Set source OUI  (blank = random)",
    "  v            Set VLAN ID     (0 = untagged)",
    "  l            Load .pcap file for replay",
    "PROFILES",
    "  p            Open profile menu",
    "  (in menu)    Up/Down select, Enter load, S save, Esc close",
    "NCCL",
    "  n            Launch NCCL test",
    "  b            Set NCCL baseline from last result",
    "---------- CLI OPTIONS ----------",
    "FLOOD MODES  (-M flag)",
    "  mac    Standard MAC flood — fills CAM tables (default)",
    "  arp    Gratuitous ARP broadcast flood",
    "  dhcp   DHCP Discover starvation flood",
    "  pfc    802.1Qbb PFC PAUSE flood (RoCE/RDMA fabric testing)",
    "  nd     IPv6 Neighbor Discovery flood (ICMPv6 NS)",
    "  lldp   LLDP frame flood (stresses switch CPU / LLDP table)",
    "  stp    STP TCN BPDU flood (forces periodic MAC table flush)",
    "  igmp   IGMPv2 Membership Report flood",
    "VLAN & PFC",
    "  -V <id>              802.1Q VLAN tag (1-4094)",
    "  --vlan-pcp <0-7>     802.1p priority bits (default: 0)",
    "  --vlan-range <end>   Cycle VLAN IDs from -V to end",
    "  --qinq <outer-vid>   802.1ad QinQ outer tag",
    "  --pfc-priority <0-7> Priority class to pause (default: 3)",
    "  --pfc-quanta <val>   Pause quanta 0-65535 (default: 65535)",
    "INTERFACE & PERFORMANCE",
    "  -i <iface>   Network interface (required)",
    "  -t <num>     Worker threads (default: 1, max: 16)",
    "  -r <pps>     Rate limit in pps (0 = unlimited)",
    "  -J <bytes>   Frame size 60-9216 bytes",
    "  -n <count>   Stop after N packets",
    "STEALTH & TARGETING",
    "  -S <oui>     Stealth OUI prefix (e.g. 00:11:22)",
    "  -T <cidr>    Target IP subnet (e.g. 10.0.0.0/24)",
    "  -L           Learning mode — sniff real MACs, skip them",
    "  -A           Adaptive mode — throttle when bcast RX spikes",
    "  -U           Allow multicast source MACs",
    "  -R           Randomize DHCP client MAC independently",
    "OUTPUT & LOGGING",
    "  -v              Verbose per-thread startup and live PPS",
    "  -l <file>       JSON event log file",
    "  --report [file] Write JSON session report on exit",
    "                  Default: basidium-<timestamp>.json",
    "RATE SWEEP",
    "  --sweep start:end:step[:hold_s]",
    "          Ramp rate from start to end pps in steps",
    "          hold_s = seconds per step (default: 10)",
    "  With --nccl: auto-measures NCCL busbw per step",
    "  Tip: pair --sweep with --report for benchmark JSON",
    "TCO (TARGETED CONGESTION ORCHESTRATION)",
    "  --scenario <file.tco>",
    "          Run multi-step, multi-mode congestion pattern",
    "          File format: mode  pps  duration_s  [nccl]",
    "          Mutually exclusive with --sweep",
    "NETWORK I/O",
    "  --pcap-out <file>     Write packets to .pcap",
    "  --pcap-replay <file>  Replay .pcap frames onto interface",
    "PROFILES & SESSIONS",
    "  --profile <name>   Load named profile from ~/.basidium/",
    "  --duration <time>  Auto-stop (e.g. 30, 5m, 2h)",
    "BURST & ADVANCED",
    "  --burst count:gap_ms   Send burst then pause gap_ms ms",
    "  --detect               Fail-open detection and alerting",
    "  --payload pattern      zeros ff dead incr (default: zeros)",
    "MACHINE-READABLE OUTPUT",
    "  --ndjson           One JSON status object per second on stdout",
    "  --csv <file>       Emit sweep/scenario steps as CSV",
    "  --report-compact   Single-line JSON report",
    "STOP CONDITIONS (FAIL-FAST GATES)",
    "  --stop-on-failopen        Halt on first fail-open (exit 2)",
    "  --stop-on-degradation N   Halt when NCCL busbw drops -N% (exit 2)",
    "REGRESSION DETECTION",
    "  --diff a.json b.json      Compare two reports (exit 2 on breach)",
    "  --diff-threshold-pps N    pps regression threshold (default -10)",
    "  --diff-threshold-busbw N  busbw regression threshold (default -10)",
    "  --seed N                  Deterministic RNG + probe signature",
    "DIAGNOSTICS",
    "  --selftest      Run built-in validation suite (builders + parsers)",
    "  --validate <f>  Validate a .tco scenario file and exit",
    "  --print-config  Print effective merged config and exit",
    "  --list-modes    Print supported flood modes and exit",
    "  --list-profiles Print saved profile names and exit",
    "  --version       Print version (--version --json for JSON)",
    "  --dry-run       Build & count packets without injecting",
];

// ---------------------------------------------------------------------------
// Public entry (basidium.c:793-820)
// ---------------------------------------------------------------------------

/// Run the TUI over `engine` (the worker thread running the engine) and
/// return its output.  Quitting sets the live STOP latch so the engine's
/// main loop breaks exactly like C's `is_running = 0`.
pub fn run(
    cfg: &Config,
    cell: Arc<Mutex<TuiLive>>,
    engine: std::thread::JoinHandle<crate::engine::EngineOutput>,
) -> crate::engine::EngineOutput {
    // `_term` still runs its Drop (termios restore) at function exit.
    #[allow(unused_variables)]
    let term = match Terminal::enter() {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("{msg}");
            crate::live::STOP.store(true, Ordering::SeqCst);
            return join_engine(engine);
        }
    };

    // tui_init (tui.c:264-323): the three log lines.
    let mut t = Tui {
        cell,
        cfg: cfg.clone(),
        log: std::collections::VecDeque::new(),
        spark: [0; SPARKLINE_LEN],
        spark_pos: 0,
        spark_fill: 0,
        spark_max: 1,
        last_total: 0,
        last_tick: 0,
        cur_pps: 0,
        last_bytes: 0,
        cur_bps: 0,
        started: false,
        paused: false,
        started_at: 0,
        overlay: Overlay::Disclaimer,
        intro_page: 0,
        help_scroll: 0,
        profile_names: Vec::new(),
        profile_cursor: 0,
        prompt: PromptKind::Oui,
        prompt_buf: String::new(),
        last_launch_ack: None,
        last_baseline_ack: false,
        quit: false,
    };
    t.log(&format!(
        "Ready — iface: {}  mode: {}  threads: {}",
        if cfg.interface.is_empty() {
            "?"
        } else {
            &cfg.interface
        },
        cfg.mode,
        cfg.threads
    ));
    if cfg.session_duration > 0 {
        t.log(&format!("Session timer: {} seconds", cfg.session_duration));
    }
    t.log("Press [s] or Enter to begin injecting");
    // basidium.c:798: the started banner.
    t.log(&format!(
        "Started {} on {} ({} thread{})",
        cfg.mode,
        if cfg.interface.is_empty() {
            "?"
        } else {
            &cfg.interface
        },
        cfg.threads,
        if cfg.threads == 1 { "" } else { "s" }
    ));
    if intro_marker_missing() {
        t.intro_page = 0;
        t.overlay = Overlay::Intro;
    }

    // The main loop (basidium.c:800-818): 100 ms tick, key poll, draw.
    while !t.quit {
        if engine.is_finished() || crate::live::stop_requested() {
            break;
        }
        if let Some(k) = read_key() {
            if t.handle_key(k) {
                break;
            }
        }
        t.update_per_second(crate::live::sent_total());
        t.pump_nccl_acks();
        t.draw();
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // tui_cleanup (tui.c:325-337): the Terminal's Drop restores termios;
    // leaving the alt screen before the borrow ends keeps the console clean.
    print!("\x1b[?1049l\x1b[?25h");
    let _ = std::io::stdout().flush();
    drop(t);

    crate::live::STOP.store(true, Ordering::SeqCst);
    join_engine(engine)
}

/// Join the engine thread, tolerating panics (the terminal is already
/// restored by the time this runs in the normal path).
fn join_engine(
    engine: std::thread::JoinHandle<crate::engine::EngineOutput>,
) -> crate::engine::EngineOutput {
    if let Ok(out) = engine.join() {
        return out;
    }
    eprintln!("basidium: engine thread panicked");
    crate::engine::EngineOutput::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    /// Headless `Tui`: identical field list to `run()`'s initializer — no
    /// terminal required.  `reset_live_state()` clears the shared latches
    /// so tests are order-independent.
    fn tui() -> Tui {
        crate::live::reset_live_state();
        let cfg = crate::config::default_config();
        Tui {
            cell: Arc::new(std::sync::Mutex::new(crate::engine::TuiLive {
                pps: cfg.pps,
                stealth: cfg.stealth,
                stealth_oui: cfg.stealth_oui,
                vlan_id: cfg.vlan_id,
                mode: crate::modes::MODES
                    .iter()
                    .position(|m| *m == cfg.mode)
                    .and_then(|i| u8::try_from(i).ok())
                    .unwrap_or(0),
                ..crate::engine::TuiLive::default()
            })),
            cfg,
            log: std::collections::VecDeque::new(),
            spark: [0; SPARKLINE_LEN],
            spark_pos: 0,
            spark_fill: 0,
            spark_max: 1,
            last_total: 0,
            last_bytes: 0,
            cur_bps: 0,
            last_tick: 0,
            cur_pps: 0,
            started: false,
            paused: false,
            started_at: 0,
            overlay: Overlay::None,
            intro_page: 0,
            help_scroll: 0,
            profile_names: Vec::new(),
            profile_cursor: 0,
            prompt: PromptKind::Oui,
            prompt_buf: String::new(),
            last_launch_ack: None,
            last_baseline_ack: false,
            quit: false,
        }
    }

    /// `q` quits and raises the global stop latch (C `tui_input`).
    #[test]
    fn key_q_stops_and_quits() {
        let mut t = tui();
        assert!(t.handle_key(Key::Char('q'))); // the return IS the quit signal
        assert!(crate::live::stop_requested());
    }

    /// `+`/`-` step the shared rate by 1000 with C's clamp: `+` from 0 jumps
    /// to 1000 (unlimited -> paced), `-` at or below 1000 lands on 0.
    #[test]
    fn plus_minus_step_the_shared_rate() {
        let mut t = tui();
        t.handle_key(Key::Char('+'));
        assert_eq!(t.cell.lock().unwrap().pps, 1000);
        t.handle_key(Key::Char('+'));
        t.handle_key(Key::Char('+'));
        assert_eq!(t.cell.lock().unwrap().pps, 3000);
        t.handle_key(Key::Char('-'));
        assert_eq!(t.cell.lock().unwrap().pps, 2000);
        t.handle_key(Key::Char('-'));
        t.handle_key(Key::Char('-'));
        assert_eq!(t.cell.lock().unwrap().pps, 0);
    }

    /// Space pauses only a started session; the pause is visible to
    /// the sink through the global latch.
    #[test]
    fn space_pauses_only_after_start() {
        let mut t = tui();
        t.handle_key(Key::Char(' '));
        assert!(!crate::live::paused());
        t.handle_key(Key::Char('s'));
        assert!(crate::live::STARTED.load(Ordering::SeqCst));
        t.handle_key(Key::Char(' '));
        assert!(crate::live::paused());
        t.handle_key(Key::Char(' '));
        assert!(!crate::live::paused());
    }

    /// `s`/Enter start the session exactly once.
    #[test]
    fn start_is_idempotent() {
        let mut t = tui();
        let logs_after_start = {
            t.handle_key(Key::Enter);
            t.log.len()
        };
        t.handle_key(Key::Char('s'));
        assert_eq!(t.log.len(), logs_after_start);
    }

    /// `?` opens the help overlay; Esc closes it back to the dashboard.
    #[test]
    fn help_overlay_open_close() {
        let mut t = tui();
        t.handle_key(Key::Char('?'));
        assert_eq!(t.overlay, Overlay::Help);
        t.handle_key(Key::Esc);
        assert_eq!(t.overlay, Overlay::None);
    }

    /// The OUI prompt round-trips: `o` opens it, typing fills the buffer,
    /// Enter applies the parsed triple to the shared cell.
    #[test]
    fn oui_prompt_applies_to_cell() {
        let mut t = tui();
        t.handle_key(Key::Char('o'));
        assert_eq!(t.overlay, Overlay::Prompt(PromptKind::Oui));
        for c in "00:11:22".chars() {
            t.handle_key(Key::Char(c));
        }
        assert_eq!(t.prompt_buf, "00:11:22");
        t.handle_key(Key::Enter);
        assert_eq!(t.overlay, Overlay::None);
        assert_eq!(t.cell.lock().unwrap().stealth_oui, [0x00, 0x11, 0x22]);
    }

    /// `update_per_second`: deltas drive `cur_pps` and the sparkline ring.
    #[test]
    fn per_second_samples_feed_pps_and_spark() {
        let mut t = tui();
        t.last_tick = crate::engine::unix_now() - 1; // force the first tick
        t.update_per_second(1000);
        assert_eq!(t.cur_pps, 1000);
        assert_eq!(t.spark_fill, 1);
        assert_eq!(t.spark_max, 1000);
        t.update_per_second(1000); // same second: ignored
        assert_eq!(t.cur_pps, 1000);
        t.last_tick -= 1;
        t.update_per_second(3000);
        assert_eq!(t.cur_pps, 2000);
        assert_eq!(t.spark_fill, 2);
        assert_eq!(t.spark_max, 2000);
    }

    /// The wire-rate figure: unit boundaries and zero.
    #[test]
    fn wire_rate_format() {
        assert_eq!(fmt_wire_rate(0), "0 b/s");
        assert_eq!(fmt_wire_rate(999), "999 b/s");
        assert_eq!(fmt_wire_rate(1_000), "1 kb/s");
        assert_eq!(fmt_wire_rate(1_500_000), "1.5 Mb/s");
        assert_eq!(fmt_wire_rate(1_000_000_000), "1.00 Gb/s");
        assert_eq!(fmt_wire_rate(12_345_678_901), "12.34 Gb/s"); // floor
    }

    /// `update_per_second` derives the bit rate from the shared byte
    /// counter: 1000 frames of 60 B in one second = 480 kb/s.
    #[test]
    fn wire_rate_from_byte_counter() {
        let mut t = tui();
        t.last_tick = crate::engine::unix_now() - 1;
        t.last_total = 0;
        t.update_per_second(0);
        assert_eq!(t.cur_bps, 0);
        t.last_tick -= 1;
        // Pretend 60_000 bytes landed this second (1000 x 60 B frames).
        crate::live::debug_add_bytes(60_000);
        t.update_per_second(1000);
        assert_eq!(t.cur_bps, 60_000 * 8);
    }

    /// `put` renders controls as visible caret notation and truncates to
    /// the panel width — raw ESC bytes must never reach the terminal.
    #[test]
    fn put_sanitizes_and_truncates() {
        let mut cv = Canvas::new(6, 20);
        cv.put(1, 1, C_RESET, "a\u{1b}[2Jb");
        let rendered = cv.buf.clone();
        assert!(rendered.contains("^["), "{rendered:?}"); // caret notation
        // The raw OSC/CSI sequence must NOT survive as control bytes.
        assert!(!rendered.contains("\u{1b}[2J"), "{rendered:?}");
        cv.put(3, 1, C_RESET, &"x".repeat(100));
        let rendered = cv.buf.clone();
        assert!(rendered.matches('x').count() <= 19);
    }

    /// Thousands separators at the unit boundaries.
    #[test]
    fn thousands_separators() {
        assert_eq!(fmt_thousands(0), "0");
        assert_eq!(fmt_thousands(999), "999");
        assert_eq!(fmt_thousands(1_000), "1,000");
        assert_eq!(fmt_thousands(247_311), "247,311");
        assert_eq!(fmt_thousands(1_234_567), "1,234,567");
        assert_eq!(fmt_thousands(u64::MAX), "18,446,744,073,709,551,615");
    }

    /// The sparkline renders the ramp for filled samples and blanks the
    /// rest of the window.  C parity note: the window anchors on the ring
    /// (newest at the right); C renders nothing until the ring covers the
    /// window, and the port matches after the ring-index fix.
    #[test]
    fn sparkline_renders_ramp() {
        let mut t = tui();
        let now = crate::engine::unix_now();
        let mut total = 0_u64;
        for i in 0..(SPARKLINE_LEN as u64) {
            t.last_tick = now + i + 1; // never equal to the real second
            total += if i % 2 == 0 { 1000 } else { 500 };
            t.update_per_second(total);
        }
        let mut cv = Canvas::new(3, 60);
        t.draw_sparkline(&mut cv, 1, 1, 50);
        let rendered = cv.buf.clone();
        assert!(rendered.contains('█'), "{rendered:?}"); // the 1000-pps slots
        assert!(rendered.contains('▄'), "{rendered:?}"); // the 500-pps slots
    }
}

#[cfg(test)]
mod render_dump {
    //! Throwaway: render representative frames to /tmp for design review.
    use super::*;
    use std::sync::Mutex;

    /// Design-review harness: renders representative frames to /tmp.
    /// Ignored by default — run with `cargo test --lib render_dump \
    /// -- --ignored --nocapture` when reviewing UI changes.
    #[test]
    #[ignore = "design-review harness; run explicitly with --ignored"]
    fn dump_frames() {
        crate::live::reset_live_state();
        let cfg = crate::config::default_config();
        let cell = Arc::new(Mutex::new(crate::engine::TuiLive {
            pps: 250_000,
            ..crate::engine::TuiLive::default()
        }));
        let mut t = Tui {
            cell: Arc::clone(&cell),
            cfg,
            log: std::collections::VecDeque::new(),
            spark: [0; SPARKLINE_LEN],
            spark_pos: 0,
            spark_fill: 0,
            spark_max: 1,
            last_total: 0,
            last_bytes: 0,
            cur_bps: 0,
            last_tick: 0,
            cur_pps: 0,
            started: false,
            paused: false,
            started_at: 0,
            overlay: Overlay::None,
            intro_page: 0,
            help_scroll: 0,
            profile_names: Vec::new(),
            profile_cursor: 0,
            prompt: PromptKind::Oui,
            prompt_buf: String::new(),
            last_launch_ack: None,
            last_baseline_ack: false,
            quit: false,
        };
        // realistic run: filled spark, some pps history, event lines
        let now = crate::engine::unix_now();
        let mut total = 0_u64;
        for i in 0..(SPARKLINE_LEN as u64) {
            t.last_tick = now + i + 1;
            total += 243_000 + (i * 3_700) % 21_000;
            t.update_per_second(total);
        }
        for line in [
            "info  | launching mode tcp-syn on eth0",
            "info  | NCCL ring busbw 187.4 GB/s (last probe)",
            "warn  | fail-open: send backlog, stepping down",
            "info  | sniffer learned 12 source MACs",
            "error | Worker 0: injection failed: permission denied",
        ] {
            t.log(line);
        }
        // State A: running
        t.started = true;
        t.cur_pps = 247_311;
        t.cur_bps = 247_311 * 8 * 60; // 60 B frames
        t.started_at = crate::engine::unix_now() - 42;
        crate::live::STARTED.store(true, Ordering::SeqCst);
        let cv = t.render_frame_for_dump(24, 100);
        strip_to("/tmp/tui_a_running.txt", cv.buf.as_bytes());
        // State B: paused
        t.paused = true;
        crate::live::PAUSED.store(true, Ordering::SeqCst);
        let cv = t.render_frame_for_dump(24, 100);
        strip_to("/tmp/tui_b_paused.txt", cv.buf.as_bytes());
        t.paused = false;
        crate::live::PAUSED.store(false, Ordering::SeqCst);
        // State C: help
        t.handle_key(Key::Char('?'));
        let cv = t.render_frame_for_dump(24, 100);
        strip_to("/tmp/tui_c_help.txt", cv.buf.as_bytes());
        // State D: narrow terminal (80x24 baseline)
        t.overlay = Overlay::None;
        let cv = t.render_frame_for_dump(24, 80);
        strip_to("/tmp/tui_d_80col.txt", cv.buf.as_bytes());
    }

    impl Tui {
        fn render_frame_for_dump(&mut self, rows: u16, cols: u16) -> Canvas {
            let mut cv = Canvas::new(rows, cols);
            self.draw_main(&mut cv, rows, cols);
            if self.overlay == Overlay::Help {
                self.draw_help(&mut cv, rows, cols);
            }
            cv
        }
    }

    fn strip_to(path: &str, buf: &[u8]) {
        // Decode cursor-position escapes into a grid so the dump shows the
        // real layout (the canvas addresses rows, it never prints \n).
        let text = String::from_utf8_lossy(buf).into_owned();
        let mut grid: Vec<Vec<char>> = vec![vec![' '; 120]; 40];
        let (mut r, mut c) = (0_u16, 0_u16);
        let mut idx = 0;
        let bytes = text.as_bytes();
        while idx < bytes.len() {
            if bytes[idx] == 0x1b {
                // \x1b[<row>;<col>H  or  \x1b[<style>m
                let mut j = idx + 2; // skip ESC [
                let mut params = String::new();
                while j < bytes.len() && bytes[j].is_ascii_digit()
                    || j < bytes.len() && bytes[j] == b';'
                {
                    params.push(bytes[j] as char);
                    j += 1;
                }
                let final_byte = if j < bytes.len() { bytes[j] } else { b'H' };
                if final_byte == b'H' {
                    let mut it = params.split(';');
                    if let Some(rs) = it.next() {
                        if let Ok(rr) = rs.parse::<u16>() {
                            r = rr.saturating_sub(1);
                        }
                    }
                    if let Some(cs) = it.next() {
                        if let Ok(cc) = cs.parse::<u16>() {
                            c = cc.saturating_sub(1);
                        }
                    }
                }
                idx = j + 1;
            } else {
                let ch = text[idx..].chars().next().unwrap_or(' ');
                if usize::from(r) < grid.len() && usize::from(c) < 119 {
                    grid[usize::from(r)][usize::from(c)] = ch;
                    c += u16::try_from(ch.len_utf8()).unwrap_or(1);
                }
                idx += ch.len_utf8();
            }
        }
        let out: String = grid
            .into_iter()
            .map(|row| row.into_iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(path, out).unwrap();
    }
}

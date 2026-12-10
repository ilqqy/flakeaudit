//! Interactive terminal user interface (TUI) for flakeaudit.
//!
//! Launches an alternate-screen Ratatui interface with drag-and-drop / paste
//! flake input, automatic local flake detection, interactive host selection,
//! live per-option evaluation progress, filterable results inspection, and
//! one-key export to Markdown or JSON.

use std::io::{self, Stdout, Write};
use std::panic;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, window_size, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use serde_json::Value;

use crate::cli::EXIT_OK;
use crate::config::Profile;
use crate::model::Severity;

pub mod app;
pub mod logo;
mod ui;

use app::App;
use logo::{
    base64_encode, kitty_apply_placement, kitty_delete_logo, kitty_transmit_logo,
    supports_kitty_graphics, LogoPlacement,
};

const IDLE_TICK_RATE: Duration = Duration::from_millis(80);

/// Runs the interactive TUI and restores the terminal before returning.
pub fn run_tui(
    initial_flake: Option<String>,
    initial_host: Option<String>,
    fail_on: Severity,
    profile: Profile,
    profile_explicit: bool,
    cli_ignore: Vec<String>,
) -> Result<u8> {
    // Detect monitor refresh rate before entering raw mode so the startup
    // animation paces cleanly at native display Hz (e.g. 60/144/240Hz).
    let intro_frame_dur = detect_frame_duration();

    let mut guard = TerminalGuard::enter()?;
    let mut app = App::with_config(
        initial_flake,
        initial_host,
        fail_on,
        profile,
        profile_explicit,
        cli_ignore,
    );

    if supports_kitty_graphics() && kitty_transmit_logo(&mut io::stdout()).is_ok() {
        app.kitty_graphics = true;
        app.cell_size_px = detect_cell_size_px();
    }

    // Start the intro clock right after image upload so frame 0 is never skipped.
    app.intro_started_at = Instant::now();

    let mut last_placement: Option<LogoPlacement> = None;
    let mut next_tick = Instant::now();
    while !app.should_quit {
        // DEC Mode 2026 (Synchronized Output): batch the Ratatui cell diff and
        // Kitty sprite placement into a single compositor VSync frame so the
        // animation never tears or flashes when swapping sprites.
        let _ = io::stdout().write_all(b"\x1b[?2026h");
        let draw_res = guard
            .terminal
            .draw(|frame| ui::draw(frame, &mut app))
            .context("could not draw the terminal frame");
        if draw_res.is_ok() && app.kitty_graphics && app.logo_placement != last_placement {
            let _ = kitty_apply_placement(&mut io::stdout(), last_placement, app.logo_placement);
            last_placement = app.logo_placement;
        }
        if let Some(text) = app.pending_osc52.take() {
            let encoded = base64_encode(text.as_bytes());
            let _ = write!(io::stdout(), "\x1b]52;c;{encoded}\x07");
        }
        let _ = io::stdout().write_all(b"\x1b[?2026l");
        let _ = io::stdout().flush();
        draw_res?;

        let frame_rate = if app.intro_active() {
            intro_frame_dur
        } else {
            IDLE_TICK_RATE
        };
        let now = Instant::now();
        if next_tick <= now {
            next_tick = now + frame_rate;
        }
        loop {
            let remaining = next_tick.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if event::poll(remaining).context("could not poll terminal events")? {
                match event::read().context("could not read terminal event")? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => app.handle_key(key),
                    Event::Paste(text) => app.handle_paste(&text),
                    Event::Mouse(mouse) => app.handle_mouse(mouse),
                    Event::Resize(_, _) if app.kitty_graphics => {
                        app.cell_size_px = detect_cell_size_px();
                        last_placement = None;
                    }
                    _ => {}
                }
                break;
            }
        }

        let after_wait = Instant::now();
        if after_wait >= next_tick {
            app.on_tick();
            next_tick += frame_rate;
            if next_tick < after_wait {
                next_tick = after_wait + frame_rate;
            }
        } else {
            app.drain_worker_events();
        }
    }

    app.cancel_active_job();
    Ok(EXIT_OK)
}

/// Detects the active monitor's refresh rate (Hyprland, Sway, X11/xrandr) and
/// converts it to a per-frame duration, clamped to `30..=360 Hz`.
fn detect_frame_duration() -> Duration {
    let hz = detect_hyprland_hz()
        .or_else(detect_sway_hz)
        .or_else(detect_xrandr_hz)
        .unwrap_or(60.0)
        .clamp(30.0, 360.0);
    Duration::from_secs_f64(1.0 / hz)
}

fn detect_hyprland_hz() -> Option<f64> {
    std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE")?;
    let out = Command::new("hyprctl")
        .args(["monitors", "-j"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let monitors: Value = serde_json::from_slice(&out.stdout).ok()?;
    let list = monitors.as_array()?;
    let focused = list
        .iter()
        .find(|m| m.get("focused").and_then(Value::as_bool) == Some(true))
        .or_else(|| list.first())?;
    focused.get("refreshRate").and_then(Value::as_f64)
}

fn detect_sway_hz() -> Option<f64> {
    std::env::var_os("SWAYSOCK")?;
    let out = Command::new("swaymsg")
        .args(["-t", "get_outputs"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let outputs: Value = serde_json::from_slice(&out.stdout).ok()?;
    let list = outputs.as_array()?;
    let active = list
        .iter()
        .find(|o| o.get("focused").and_then(Value::as_bool) == Some(true))
        .or_else(|| {
            list.iter()
                .find(|o| o.get("active").and_then(Value::as_bool) == Some(true))
        })?;
    let mhz = active
        .get("current_mode")
        .and_then(|m| m.get("refresh"))
        .and_then(Value::as_f64)?;
    Some(mhz / 1000.0)
}

fn detect_xrandr_hz() -> Option<f64> {
    std::env::var_os("DISPLAY")?;
    let out = Command::new("xrandr").arg("--current").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for token in stdout.split_whitespace() {
        if let Some(num) = token.strip_suffix('*').or_else(|| token.strip_suffix("*+")) {
            if let Ok(hz) = num.parse::<f64>() {
                if hz >= 24.0 {
                    return Some(hz);
                }
            }
        }
    }
    None
}

fn detect_cell_size_px() -> (f64, f64) {
    if let Ok(ws) = window_size() {
        if ws.width > 0 && ws.height > 0 && ws.columns > 0 && ws.rows > 0 {
            return (
                f64::from(ws.width) / f64::from(ws.columns),
                f64::from(ws.height) / f64::from(ws.rows),
            );
        }
    }
    (10.0, 20.0)
}

/// Owns the raw-mode alternate-screen terminal and guarantees restoration on
/// normal exit, error return, or panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        install_panic_hook();
        enable_raw_mode().context("could not enable terminal raw mode")?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(
            stdout,
            EnterAlternateScreen,
            EnableMouseCapture,
            EnableBracketedPaste
        ) {
            let _ = disable_raw_mode();
            return Err(error).context("could not enter alternate screen");
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(terminal) => terminal,
            Err(error) => {
                restore_terminal();
                return Err(error).context("could not initialise terminal backend");
            }
        };
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.terminal.show_cursor();
        restore_terminal();
    }
}

fn restore_terminal() {
    if supports_kitty_graphics() {
        let _ = kitty_delete_logo(&mut io::stdout());
    }
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        DisableBracketedPaste,
        DisableMouseCapture,
        LeaveAlternateScreen
    );
}

fn install_panic_hook() {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous(info);
    }));
}

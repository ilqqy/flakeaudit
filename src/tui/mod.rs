//! Interactive terminal user interface (TUI) for flakeaudit.
//!
//! Launches an alternate-screen Ratatui interface with drag-and-drop / paste
//! flake input, automatic local flake detection, interactive host selection,
//! live per-option evaluation progress, filterable results inspection, and
//! one-key export to Markdown or JSON.

use std::io::{self, Stdout};
use std::panic;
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

use crate::cli::EXIT_OK;
use crate::model::Severity;

pub mod app;
pub mod logo;
mod ui;

use app::App;
use logo::{
    kitty_apply_placement, kitty_delete_logo, kitty_transmit_logo, supports_kitty_graphics,
    LogoPlacement,
};

const TICK_RATE: Duration = Duration::from_millis(80);
const INTRO_TICK_RATE: Duration = Duration::from_millis(25);

/// Runs the interactive TUI and restores the terminal before returning.
pub fn run_tui(
    initial_flake: Option<String>,
    initial_host: Option<String>,
    fail_on: Severity,
) -> Result<u8> {
    let mut guard = TerminalGuard::enter()?;
    let mut app = App::new(initial_flake, initial_host, fail_on);

    if supports_kitty_graphics() && kitty_transmit_logo(&mut io::stdout()).is_ok() {
        app.kitty_graphics = true;
        app.cell_size_px = detect_cell_size_px();
    }

    let mut last_placement: Option<LogoPlacement> = None;
    let mut last_tick = Instant::now();
    while !app.should_quit {
        guard
            .terminal
            .draw(|frame| ui::draw(frame, &mut app))
            .context("could not draw the terminal frame")?;

        if app.kitty_graphics && app.logo_placement != last_placement {
            let _ = kitty_apply_placement(&mut io::stdout(), last_placement, app.logo_placement);
            last_placement = app.logo_placement;
        }

        let frame_rate = if app.intro_active() {
            INTRO_TICK_RATE
        } else {
            TICK_RATE
        };
        let timeout = frame_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout).context("could not poll terminal events")? {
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
        }

        if last_tick.elapsed() >= frame_rate {
            app.on_tick();
            last_tick = Instant::now();
        } else {
            app.drain_worker_events();
        }
    }

    app.cancel_active_job();
    Ok(EXIT_OK)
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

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
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::cli::EXIT_OK;
use crate::model::Severity;

pub mod app;
pub mod logo;
mod ui;

use app::App;

const TICK_RATE: Duration = Duration::from_millis(80);

/// Runs the interactive TUI and restores the terminal before returning.
pub fn run_tui(
    initial_flake: Option<String>,
    initial_host: Option<String>,
    fail_on: Severity,
) -> Result<u8> {
    let mut guard = TerminalGuard::enter()?;
    let mut app = App::new(initial_flake, initial_host, fail_on);

    let mut last_tick = Instant::now();
    while !app.should_quit {
        guard
            .terminal
            .draw(|frame| ui::draw(frame, &mut app))
            .context("could not draw the terminal frame")?;

        let timeout = TICK_RATE.saturating_sub(last_tick.elapsed());
        if event::poll(timeout).context("could not poll terminal events")? {
            match event::read().context("could not read terminal event")? {
                Event::Key(key) if key.kind == KeyEventKind::Press => app.handle_key(key),
                Event::Paste(text) => app.handle_paste(&text),
                Event::Mouse(mouse) => app.handle_mouse(mouse),
                Event::Resize(_, _) => {}
                _ => {}
            }
        }

        if last_tick.elapsed() >= TICK_RATE {
            app.on_tick();
            last_tick = Instant::now();
        } else {
            app.drain_worker_events();
        }
    }

    app.cancel_active_job();
    Ok(EXIT_OK)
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

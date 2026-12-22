//! Interactive TUI state machine: setup, live audit progress, results browser,
//! export modal, and background worker orchestration.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::widgets::ListState;

use crate::config::{select_rules, unknown_ignores_warning, AuditConfig, Profile};
use crate::loader::{list_hosts, LoadError, Loader};
use crate::model::{Finding, Outcome, Severity};
use crate::report::{
    count, display_order, outcome_message, render_json, render_markdown, render_nix_module,
    render_sarif, security_score, Counts, Report, SecurityScore,
};
use crate::rules::all_rules;
use crate::runner::{audit_with_progress, unchecked, AuditProgress};

use super::logo::{LogoPlacement, Theme};

/// Which main screen is currently displayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// Flake path input + host selector.
    Setup,
    /// Live `nix eval` progress screen.
    Auditing,
    /// Two-pane findings dashboard.
    Results,
    /// Multi-host overview table after auditing every host in a flake.
    AllHosts,
}

/// Which widget on the Setup screen has keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupFocus {
    FlakeInput,
    HostList,
}

/// Outcome filter in the Results view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Fail,
    Error,
    Pass,
    NotApplicable,
}

impl Filter {
    pub const ALL: [Filter; 5] = [
        Filter::All,
        Filter::Fail,
        Filter::Error,
        Filter::Pass,
        Filter::NotApplicable,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Filter::All => "All",
            Filter::Fail => "Fail",
            Filter::Error => "Error",
            Filter::Pass => "Pass",
            Filter::NotApplicable => "N/A",
        }
    }

    pub fn matches(self, outcome: &Outcome) -> bool {
        match self {
            Filter::All => true,
            Filter::Fail => matches!(outcome, Outcome::Fail(_)),
            Filter::Error => matches!(outcome, Outcome::Error(_)),
            Filter::Pass => matches!(outcome, Outcome::Pass),
            Filter::NotApplicable => matches!(outcome, Outcome::NotApplicable(_)),
        }
    }

    pub fn next(self) -> Filter {
        match self {
            Filter::All => Filter::Fail,
            Filter::Fail => Filter::Error,
            Filter::Error => Filter::Pass,
            Filter::Pass => Filter::NotApplicable,
            Filter::NotApplicable => Filter::All,
        }
    }

    pub fn prev(self) -> Filter {
        match self {
            Filter::All => Filter::NotApplicable,
            Filter::Fail => Filter::All,
            Filter::Error => Filter::Fail,
            Filter::Pass => Filter::Error,
            Filter::NotApplicable => Filter::Pass,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Markdown,
    Json,
    Nix,
    Sarif,
}

impl ExportFormat {
    pub const ALL: [ExportFormat; 4] = [
        ExportFormat::Markdown,
        ExportFormat::Json,
        ExportFormat::Nix,
        ExportFormat::Sarif,
    ];

    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Markdown => "md",
            ExportFormat::Json => "json",
            ExportFormat::Nix => "nix",
            ExportFormat::Sarif => "sarif",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ExportFormat::Markdown => "Markdown",
            ExportFormat::Json => "JSON",
            ExportFormat::Nix => "Nix",
            ExportFormat::Sarif => "SARIF",
        }
    }

    pub fn toggle(self) -> ExportFormat {
        match self {
            ExportFormat::Markdown => ExportFormat::Json,
            ExportFormat::Json => ExportFormat::Nix,
            ExportFormat::Nix => ExportFormat::Sarif,
            ExportFormat::Sarif => ExportFormat::Markdown,
        }
    }
}

/// Modal state for exporting a report to disk.
#[derive(Debug, Clone)]
pub struct ExportModal {
    pub format: ExportFormat,
    pub path: String,
    pub cursor: usize,
    pub error: Option<String>,
}

impl ExportModal {
    pub fn new(host: &str) -> Self {
        let format = ExportFormat::Markdown;
        let path = default_export_path(host, format);
        let cursor = path.chars().count();
        Self {
            format,
            path,
            cursor,
            error: None,
        }
    }

    pub fn toggle_format(&mut self, host: &str) {
        let old_default = default_export_path(host, self.format);
        self.format = self.format.toggle();
        if self.path == old_default || self.path.is_empty() {
            self.path = default_export_path(host, self.format);
            self.cursor = self.path.chars().count();
        } else if let Some(stem) = ExportFormat::ALL.iter().find_map(|format| {
            self.path
                .strip_suffix(format.extension())?
                .strip_suffix('.')
        }) {
            self.path = format!("{stem}.{}", self.format.extension());
            self.cursor = self.path.chars().count();
        }
        self.error = None;
    }
}

fn default_export_path(host: &str, format: ExportFormat) -> String {
    let safe_host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let name = if safe_host.is_empty() {
        "host".to_string()
    } else {
        safe_host
    };
    format!("flakeaudit-{name}.{}", format.extension())
}

/// Clickable areas recorded on the last frame for mouse support.
#[derive(Debug, Default, Clone)]
pub struct LayoutAreas {
    pub flake_input: Rect,
    pub preset_chips: Vec<(Rect, String)>,
    pub host_list: Rect,
    pub all_hosts_list: Rect,
    pub filter_tabs: Vec<(Rect, Filter)>,
    pub findings_list: Rect,
    pub details_pane: Rect,
}

/// Messages sent from background Nix worker threads back to the UI thread.
#[derive(Debug)]
pub enum WorkerEvent {
    HostsLoaded {
        job_id: u64,
        flake: String,
        result: Result<Vec<String>, LoadError>,
    },
    AuditProgress {
        job_id: u64,
        progress: AuditProgress,
    },
    AuditFinished {
        job_id: u64,
        flake: String,
        host: String,
        findings: Vec<Finding>,
    },
    AllHostsFinished {
        job_id: u64,
        flake: String,
        reports: Vec<Report>,
    },
}

/// Transient toast banner shown at the bottom of the screen.
#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub is_error: bool,
    pub created_at: Instant,
}

/// Complete state of the interactive TUI.
pub struct App {
    pub screen: Screen,
    pub should_quit: bool,

    // Setup state
    pub setup_focus: SetupFocus,
    pub flake_input: String,
    pub flake_cursor: usize,
    pub presets: Vec<String>,
    pub loaded_flake: Option<String>,
    pub hosts: Vec<String>,
    pub host_state: ListState,
    pub loading_hosts: bool,
    pub setup_error: Option<String>,
    pub pending_host: Option<String>,
    pub auto_audit_single_host: bool,

    // Auditing state
    pub active_flake: String,
    pub active_host: String,
    pub progress_option: String,
    pub progress_completed: usize,
    pub progress_total: usize,
    pub audit_started_at: Option<Instant>,

    // Results state
    pub fail_on: Severity,
    pub profile: Profile,
    pub profile_explicit: bool,
    pub cli_ignore: Vec<String>,
    pub findings: Vec<Finding>,
    pub all_host_reports: Vec<Report>,
    pub all_hosts_state: ListState,
    pub filter: Filter,
    pub search_query: String,
    pub search_active: bool,
    pub finding_state: ListState,
    pub detail_scroll: u16,

    // Overlays & feedback
    pub show_help: bool,
    pub export_modal: Option<ExportModal>,
    pub toast: Option<Toast>,
    pub pending_osc52: Option<String>,

    // Animation & layout
    pub tick: u64,
    pub intro_started_at: Instant,
    pub intro_done: bool,
    pub theme: Theme,
    pub kitty_graphics: bool,
    pub cell_size_px: (f64, f64),
    pub logo_placement: Option<LogoPlacement>,
    pub areas: LayoutAreas,

    // Background worker coordination
    worker_tx: Sender<WorkerEvent>,
    worker_rx: Receiver<WorkerEvent>,
    next_job_id: u64,
    active_job_id: u64,
    cancel_flag: Arc<AtomicBool>,
}

impl App {
    pub fn new(
        initial_flake: Option<String>,
        initial_host: Option<String>,
        fail_on: Severity,
    ) -> Self {
        Self::with_config(
            initial_flake,
            initial_host,
            fail_on,
            Profile::Server,
            false,
            Vec::new(),
        )
    }

    pub fn with_config(
        initial_flake: Option<String>,
        initial_host: Option<String>,
        fail_on: Severity,
        profile: Profile,
        profile_explicit: bool,
        cli_ignore: Vec<String>,
    ) -> Self {
        let (worker_tx, worker_rx) = mpsc::channel();
        let presets = detect_local_flakes();
        let default_flake = initial_flake
            .clone()
            .or_else(|| presets.first().cloned())
            .unwrap_or_default();
        let flake_cursor = default_flake.chars().count();

        let mut app = Self {
            screen: Screen::Setup,
            should_quit: false,
            setup_focus: SetupFocus::FlakeInput,
            flake_input: default_flake,
            flake_cursor,
            presets,
            loaded_flake: None,
            hosts: Vec::new(),
            host_state: ListState::default(),
            loading_hosts: false,
            setup_error: None,
            pending_host: initial_host.clone(),
            auto_audit_single_host: true,
            active_flake: String::new(),
            active_host: String::new(),
            progress_option: String::new(),
            progress_completed: 0,
            progress_total: 0,
            audit_started_at: None,
            fail_on,
            profile,
            profile_explicit,
            cli_ignore,
            findings: Vec::new(),
            all_host_reports: Vec::new(),
            all_hosts_state: ListState::default(),
            filter: Filter::All,
            search_query: String::new(),
            search_active: false,
            finding_state: ListState::default(),
            detail_scroll: 0,
            show_help: false,
            export_modal: None,
            toast: None,
            pending_osc52: None,
            tick: 0,
            intro_started_at: Instant::now(),
            intro_done: initial_host.is_some(),
            theme: Theme::detect(),
            kitty_graphics: false,
            cell_size_px: (10.0, 20.0),
            logo_placement: None,
            areas: LayoutAreas::default(),
            worker_tx,
            worker_rx,
            next_job_id: 1,
            active_job_id: 0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        };

        // If the user already passed `--host` or `--flake` on the command line,
        // kick off host loading immediately so they don't even have to press Enter.
        if initial_host.is_some() || initial_flake.is_some() {
            app.auto_audit_single_host = initial_host.is_some();
            app.submit_flake_input();
        }

        app
    }

    /// Advances animations, expires old toasts, and drains worker events.
    pub fn on_tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        if !self.intro_done && self.intro_started_at.elapsed().as_secs_f64() >= 1.58 {
            self.intro_done = true;
        }
        if let Some(toast) = &self.toast {
            if toast.created_at.elapsed().as_secs() >= 4 {
                self.toast = None;
            }
        }
        self.drain_worker_events();
    }

    pub fn intro_active(&self) -> bool {
        !self.intro_done && self.screen == Screen::Setup
    }

    /// Cubic ease-out progress (`0.0..=1.0`) for the fullscreen rapier thrust.
    pub fn intro_rapier_progress(&self) -> f64 {
        if self.intro_done {
            return 1.0;
        }
        let elapsed = self.intro_started_at.elapsed().as_secs_f64();
        let t = ((elapsed - 0.06) / 0.56).clamp(0.0, 1.0);
        1.0 - (1.0 - t).powi(3)
    }

    /// Smooth ease-out progress (`0.0..=1.0`) for the trailing `flakeaudit` ASCII reveal.
    pub fn intro_ascii_progress(&self) -> f64 {
        if self.intro_done {
            return 1.0;
        }
        let elapsed = self.intro_started_at.elapsed().as_secs_f64();
        let t = ((elapsed - 0.20) / 0.72).clamp(0.0, 1.0);
        1.0 - (1.0 - t).powi(2)
    }

    /// Smooth fade-in (`0.0..=1.0`) for the outer Level 1 frame and footer.
    pub fn intro_shell_alpha(&self) -> f64 {
        if self.intro_done {
            return 1.0;
        }
        let elapsed = self.intro_started_at.elapsed().as_secs_f64();
        ((elapsed - 0.92) / 0.46).clamp(0.0, 1.0)
    }

    /// Smooth fade-in (`0.0..=1.0`) for the flake input box, presets, and hosts.
    pub fn intro_controls_alpha(&self) -> f64 {
        if self.intro_done {
            return 1.0;
        }
        let elapsed = self.intro_started_at.elapsed().as_secs_f64();
        ((elapsed - 1.04) / 0.52).clamp(0.0, 1.0)
    }

    pub fn drain_worker_events(&mut self) {
        while let Ok(event) = self.worker_rx.try_recv() {
            match event {
                WorkerEvent::HostsLoaded {
                    job_id,
                    flake,
                    result,
                } => {
                    if job_id != self.active_job_id {
                        continue;
                    }
                    self.loading_hosts = false;
                    match result {
                        Ok(hosts) => {
                            self.loaded_flake = Some(flake.clone());
                            self.hosts = hosts;
                            self.setup_error = None;
                            if self.hosts.is_empty() {
                                self.host_state.select(None);
                                self.setup_error = Some(format!(
                                    "Flake {:?} has no hosts under nixosConfigurations.",
                                    flake
                                ));
                                self.pending_host = None;
                                self.setup_focus = SetupFocus::FlakeInput;
                                continue;
                            }
                            self.host_state.select(Some(0));

                            if let Some(wanted) = self.pending_host.take() {
                                if let Some(idx) = self.hosts.iter().position(|h| h == &wanted) {
                                    self.host_state.select(Some(idx));
                                    self.start_audit(flake, wanted);
                                } else {
                                    self.setup_error = Some(format!(
                                        "Host {:?} not found in {:?}; pick one below.",
                                        wanted, flake
                                    ));
                                    self.setup_focus = SetupFocus::HostList;
                                }
                            } else if self.hosts.len() == 1 && self.auto_audit_single_host {
                                if let Some(only_host) = self.hosts.first().cloned() {
                                    self.start_audit(flake, only_host);
                                }
                            } else {
                                self.setup_focus = SetupFocus::HostList;
                            }
                        }
                        Err(error) => {
                            self.hosts.clear();
                            self.host_state.select(None);
                            self.loaded_flake = None;
                            self.pending_host = None;
                            self.setup_error = Some(error.to_string());
                            self.setup_focus = SetupFocus::FlakeInput;
                        }
                    }
                }
                WorkerEvent::AuditProgress { job_id, progress } => {
                    if job_id != self.active_job_id {
                        continue;
                    }
                    self.progress_option = progress.option_path;
                    self.progress_completed = progress.completed;
                    self.progress_total = progress.total;
                }
                WorkerEvent::AuditFinished {
                    job_id,
                    flake,
                    host,
                    findings,
                } => {
                    if job_id != self.active_job_id {
                        continue;
                    }
                    self.active_flake = flake;
                    self.active_host = host;
                    self.findings = findings;
                    self.filter = Filter::All;
                    self.search_query.clear();
                    self.search_active = false;
                    self.detail_scroll = 0;
                    self.select_first_filtered();
                    self.screen = Screen::Results;
                }
                WorkerEvent::AllHostsFinished {
                    job_id,
                    flake,
                    reports,
                } => {
                    if job_id != self.active_job_id {
                        continue;
                    }
                    self.active_flake = flake;
                    self.all_host_reports = reports;
                    if self.all_host_reports.is_empty() {
                        self.all_hosts_state.select(None);
                        self.screen = Screen::Setup;
                    } else {
                        self.all_hosts_state.select(Some(0));
                        self.screen = Screen::AllHosts;
                    }
                }
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+C always quits cleanly from anywhere.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.cancel_active_job();
            self.should_quit = true;
            return;
        }

        if self.intro_active() {
            self.intro_done = true;
            if matches!(key.code, KeyCode::Esc | KeyCode::Char(' ')) {
                return;
            }
        }

        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?' | 'q') | KeyCode::Enter
            ) {
                self.show_help = false;
            }
            return;
        }

        if self.export_modal.is_some() {
            self.handle_export_key(key);
            return;
        }

        match self.screen {
            Screen::Setup => self.handle_setup_key(key),
            Screen::Auditing => self.handle_auditing_key(key),
            Screen::Results => self.handle_results_key(key),
            Screen::AllHosts => self.handle_all_hosts_key(key),
        }
    }

    /// Handles bracketed paste events (including drag-and-drop from file managers).
    pub fn handle_paste(&mut self, pasted: &str) {
        self.intro_done = true;
        if self.export_modal.is_some() {
            let cleaned = pasted.trim();
            if let Some(modal) = &mut self.export_modal {
                insert_str_at(&mut modal.path, &mut modal.cursor, cleaned);
                modal.error = None;
            }
            return;
        }

        if self.screen == Screen::Results && self.search_active {
            let cleaned = pasted.trim();
            if !cleaned.is_empty() {
                self.search_query.push_str(cleaned);
                self.detail_scroll = 0;
                self.select_first_filtered();
            }
            return;
        }

        if self.screen == Screen::Setup {
            let (normalized, extracted_host) = normalize_flake_input(pasted);
            if !normalized.is_empty() {
                self.flake_input = normalized;
                self.flake_cursor = self.flake_input.chars().count();
                self.setup_focus = SetupFocus::FlakeInput;
                self.setup_error = None;
                if let Some(host) = extracted_host {
                    self.pending_host = Some(host);
                }
                self.auto_audit_single_host = true;
                self.submit_flake_input();
            }
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        if matches!(mouse.kind, MouseEventKind::Down(_)) {
            self.intro_done = true;
        }
        if self.show_help || self.export_modal.is_some() {
            return;
        }

        let col = mouse.column;
        let row = mouse.row;

        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => match self.screen {
                Screen::Setup => {
                    if rect_contains(self.areas.flake_input, col, row) {
                        self.setup_focus = SetupFocus::FlakeInput;
                        return;
                    }
                    for (rect, preset) in self.areas.preset_chips.clone() {
                        if rect_contains(rect, col, row) {
                            self.flake_input = preset;
                            self.flake_cursor = self.flake_input.chars().count();
                            self.setup_error = None;
                            self.auto_audit_single_host = true;
                            self.submit_flake_input();
                            return;
                        }
                    }
                    if rect_contains(self.areas.host_list, col, row) && !self.hosts.is_empty() {
                        self.setup_focus = SetupFocus::HostList;
                        let idx =
                            self.host_state.offset() + usize::from(row - self.areas.host_list.y);
                        if idx < self.hosts.len() {
                            let already_selected = self.host_state.selected() == Some(idx);
                            self.host_state.select(Some(idx));
                            if already_selected {
                                self.audit_selected_host();
                            }
                        }
                    }
                }
                Screen::Results => {
                    for (rect, filter) in self.areas.filter_tabs.clone() {
                        if rect_contains(rect, col, row) {
                            self.set_filter(filter);
                            return;
                        }
                    }
                    if rect_contains(self.areas.findings_list, col, row) {
                        let idx = self.finding_state.offset()
                            + usize::from(row - self.areas.findings_list.y);
                        let count = self.filtered_findings().len();
                        if idx < count {
                            self.finding_state.select(Some(idx));
                            self.detail_scroll = 0;
                        }
                    }
                }
                Screen::AllHosts => {
                    if rect_contains(self.areas.all_hosts_list, col, row)
                        && !self.all_host_reports.is_empty()
                    {
                        let idx = self.all_hosts_state.offset()
                            + usize::from(row - self.areas.all_hosts_list.y);
                        if idx < self.all_host_reports.len() {
                            let already = self.all_hosts_state.selected() == Some(idx);
                            self.all_hosts_state.select(Some(idx));
                            if already {
                                self.open_selected_all_host_report();
                            }
                        }
                    }
                }
                Screen::Auditing => {}
            },
            MouseEventKind::ScrollDown => match self.screen {
                Screen::Setup => {
                    if rect_contains(self.areas.host_list, col, row) {
                        self.select_next_host();
                    }
                }
                Screen::Results => {
                    if rect_contains(self.areas.details_pane, col, row) {
                        self.detail_scroll = self.detail_scroll.saturating_add(3);
                    } else {
                        self.select_next_finding();
                    }
                }
                Screen::AllHosts => {
                    self.select_next_all_host();
                }
                Screen::Auditing => {}
            },
            MouseEventKind::ScrollUp => match self.screen {
                Screen::Setup => {
                    if rect_contains(self.areas.host_list, col, row) {
                        self.select_prev_host();
                    }
                }
                Screen::Results => {
                    if rect_contains(self.areas.details_pane, col, row) {
                        self.detail_scroll = self.detail_scroll.saturating_sub(3);
                    } else {
                        self.select_prev_finding();
                    }
                }
                Screen::AllHosts => {
                    self.select_prev_all_host();
                }
                Screen::Auditing => {}
            },
            _ => {}
        }
    }

    fn handle_setup_key(&mut self, key: KeyEvent) {
        // Alt+1..9 picks a detected local flake preset.
        if key.modifiers.contains(KeyModifiers::ALT) {
            if let KeyCode::Char(c) = key.code {
                if let Some(digit) = c.to_digit(10) {
                    if digit >= 1 {
                        let idx = (digit - 1) as usize;
                        if let Some(preset) = self.presets.get(idx).cloned() {
                            self.flake_input = preset;
                            self.flake_cursor = self.flake_input.chars().count();
                            self.setup_error = None;
                            self.auto_audit_single_host = true;
                            self.submit_flake_input();
                            return;
                        }
                    }
                }
            }
        }

        match self.setup_focus {
            SetupFocus::FlakeInput => match key.code {
                KeyCode::Esc => {
                    if !self.findings.is_empty() {
                        self.screen = Screen::Results;
                    } else {
                        self.cancel_active_job();
                        self.should_quit = true;
                    }
                }
                KeyCode::Enter => {
                    self.auto_audit_single_host = true;
                    self.submit_flake_input();
                }
                KeyCode::Tab | KeyCode::Down => {
                    if !self.hosts.is_empty() {
                        self.setup_focus = SetupFocus::HostList;
                    }
                }
                KeyCode::Left => {
                    self.flake_cursor = self.flake_cursor.saturating_sub(1);
                }
                KeyCode::Right => {
                    let len = self.flake_input.chars().count();
                    if self.flake_cursor < len {
                        self.flake_cursor += 1;
                    }
                }
                KeyCode::Home => {
                    self.flake_cursor = 0;
                }
                KeyCode::End => {
                    self.flake_cursor = self.flake_input.chars().count();
                }
                KeyCode::Backspace => {
                    if self.flake_cursor > 0 {
                        remove_char_before(&mut self.flake_input, &mut self.flake_cursor);
                        self.setup_error = None;
                    }
                }
                KeyCode::Delete => {
                    remove_char_at(&mut self.flake_input, self.flake_cursor);
                    self.setup_error = None;
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.flake_input.clear();
                    self.flake_cursor = 0;
                    self.setup_error = None;
                }
                KeyCode::Char('?') if self.flake_input.is_empty() => {
                    self.show_help = true;
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    insert_char_at(&mut self.flake_input, &mut self.flake_cursor, c);
                    self.setup_error = None;
                }
                _ => {}
            },
            SetupFocus::HostList => match key.code {
                KeyCode::Char('q') => {
                    self.cancel_active_job();
                    self.should_quit = true;
                }
                KeyCode::Esc => {
                    if !self.findings.is_empty() {
                        self.screen = Screen::Results;
                    } else {
                        self.setup_focus = SetupFocus::FlakeInput;
                    }
                }
                KeyCode::Tab | KeyCode::Char('f') => {
                    self.setup_focus = SetupFocus::FlakeInput;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if self.host_state.selected() == Some(0) {
                        self.setup_focus = SetupFocus::FlakeInput;
                    } else {
                        self.select_prev_host();
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.select_next_host();
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    if !self.hosts.is_empty() {
                        self.host_state.select(Some(0));
                    }
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if !self.hosts.is_empty() {
                        self.host_state.select(Some(self.hosts.len() - 1));
                    }
                }
                KeyCode::Enter => {
                    self.audit_selected_host();
                }
                KeyCode::Char('a') => {
                    self.start_audit_all_hosts();
                }
                KeyCode::Char('r') => {
                    self.auto_audit_single_host = false;
                    self.submit_flake_input();
                }
                KeyCode::Char('?') => {
                    self.show_help = true;
                }
                _ => {}
            },
        }
    }

    fn handle_auditing_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => {
                self.cancel_active_job();
                self.should_quit = true;
            }
            KeyCode::Esc => {
                self.cancel_active_job();
                if !self.findings.is_empty() {
                    self.screen = Screen::Results;
                } else {
                    self.screen = Screen::Setup;
                    self.setup_focus = if self.hosts.is_empty() {
                        SetupFocus::FlakeInput
                    } else {
                        SetupFocus::HostList
                    };
                }
                self.set_toast("Audit cancelled", false);
            }
            _ => {}
        }
    }

    fn handle_results_key(&mut self, key: KeyEvent) {
        if self.search_active {
            match key.code {
                KeyCode::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                    self.detail_scroll = 0;
                    self.select_first_filtered();
                }
                KeyCode::Enter => {
                    self.search_active = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.detail_scroll = 0;
                    self.select_first_filtered();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.search_query.clear();
                    self.detail_scroll = 0;
                    self.select_first_filtered();
                }
                KeyCode::Down => self.select_next_finding(),
                KeyCode::Up => self.select_prev_finding(),
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.search_query.push(c);
                    self.detail_scroll = 0;
                    self.select_first_filtered();
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
            }
            KeyCode::Char('?') => {
                self.show_help = true;
            }
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Char('y') => {
                self.copy_selected_fix();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.select_next_finding();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.select_prev_finding();
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.select_first_filtered();
                self.detail_scroll = 0;
            }
            KeyCode::End | KeyCode::Char('G') => {
                let len = self.filtered_findings().len();
                if len > 0 {
                    self.finding_state.select(Some(len - 1));
                    self.detail_scroll = 0;
                }
            }
            KeyCode::PageDown | KeyCode::Char('J') => {
                self.detail_scroll = self.detail_scroll.saturating_add(4);
            }
            KeyCode::PageUp | KeyCode::Char('K') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(4);
            }
            KeyCode::Char('1') => self.set_filter(Filter::All),
            KeyCode::Char('2') => self.set_filter(Filter::Fail),
            KeyCode::Char('3') => self.set_filter(Filter::Error),
            KeyCode::Char('4') => self.set_filter(Filter::Pass),
            KeyCode::Char('5') => self.set_filter(Filter::NotApplicable),
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.set_filter(self.filter.next());
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.set_filter(self.filter.prev());
            }
            KeyCode::Char('s') => {
                self.fail_on = next_severity(self.fail_on);
                self.set_toast(
                    format!(
                        "Failure threshold set to --fail-on {}",
                        self.fail_on.as_str()
                    ),
                    false,
                );
            }
            KeyCode::Char('p') => {
                self.profile = self.profile.toggle();
                self.profile_explicit = true;
                let flake = self.active_flake.clone();
                let host = self.active_host.clone();
                self.set_toast(
                    format!("Switched to {} profile", self.profile.as_str()),
                    false,
                );
                self.start_audit(flake, host);
            }
            KeyCode::Char('r') => {
                let flake = self.active_flake.clone();
                let host = self.active_host.clone();
                self.start_audit(flake, host);
            }
            KeyCode::Char('a') => {
                if !self.all_host_reports.is_empty() {
                    self.screen = Screen::AllHosts;
                } else {
                    self.start_audit_all_hosts();
                }
            }
            KeyCode::Char('h') => {
                if !self.all_host_reports.is_empty() {
                    self.screen = Screen::AllHosts;
                } else {
                    self.screen = Screen::Setup;
                    self.setup_focus = if self.hosts.is_empty() {
                        SetupFocus::FlakeInput
                    } else {
                        SetupFocus::HostList
                    };
                }
            }
            KeyCode::Esc if !self.search_query.is_empty() => {
                self.search_query.clear();
                self.detail_scroll = 0;
                self.select_first_filtered();
            }
            KeyCode::Char('f') | KeyCode::Esc => {
                self.screen = Screen::Setup;
                self.setup_focus = SetupFocus::FlakeInput;
            }
            KeyCode::Char('e') => {
                self.export_modal = Some(ExportModal::new(&self.active_host));
            }
            _ => {}
        }
    }

    fn handle_all_hosts_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Down | KeyCode::Char('j') => self.select_next_all_host(),
            KeyCode::Up | KeyCode::Char('k') => self.select_prev_all_host(),
            KeyCode::Home | KeyCode::Char('g') => {
                if !self.all_host_reports.is_empty() {
                    self.all_hosts_state.select(Some(0));
                }
            }
            KeyCode::End | KeyCode::Char('G') => {
                if !self.all_host_reports.is_empty() {
                    self.all_hosts_state
                        .select(Some(self.all_host_reports.len() - 1));
                }
            }
            KeyCode::Enter => self.open_selected_all_host_report(),
            KeyCode::Char('s') => {
                self.fail_on = next_severity(self.fail_on);
                self.set_toast(
                    format!(
                        "Failure threshold set to --fail-on {}",
                        self.fail_on.as_str()
                    ),
                    false,
                );
            }
            KeyCode::Char('p') => {
                self.profile = self.profile.toggle();
                self.profile_explicit = true;
                self.set_toast(
                    format!("Switched to {} profile", self.profile.as_str()),
                    false,
                );
                self.start_audit_all_hosts();
            }
            KeyCode::Char('r') => self.start_audit_all_hosts(),
            KeyCode::Char('f') | KeyCode::Esc => {
                self.screen = Screen::Setup;
                self.setup_focus = SetupFocus::FlakeInput;
            }
            _ => {}
        }
    }

    fn open_selected_all_host_report(&mut self) {
        let Some(idx) = self.all_hosts_state.selected() else {
            return;
        };
        let Some(report) = self.all_host_reports.get(idx).cloned() else {
            return;
        };
        self.active_flake = report.flake;
        self.active_host = report.host;
        self.findings = report.findings;
        self.filter = Filter::All;
        self.search_query.clear();
        self.search_active = false;
        self.detail_scroll = 0;
        self.select_first_filtered();
        self.screen = Screen::Results;
    }

    fn select_next_all_host(&mut self) {
        if self.all_host_reports.is_empty() {
            return;
        }
        let next = match self.all_hosts_state.selected() {
            Some(i) if i + 1 < self.all_host_reports.len() => i + 1,
            Some(i) => i,
            None => 0,
        };
        self.all_hosts_state.select(Some(next));
    }

    fn select_prev_all_host(&mut self) {
        if self.all_host_reports.is_empty() {
            return;
        }
        let prev = match self.all_hosts_state.selected() {
            Some(i) => i.saturating_sub(1),
            None => 0,
        };
        self.all_hosts_state.select(Some(prev));
    }

    pub fn copy_selected_fix(&mut self) {
        let Some((id, fix)) = self
            .selected_finding()
            .map(|f| (f.rule.id.clone(), f.rule.fix.clone()))
        else {
            return;
        };
        if !copy_to_system_clipboard(&fix) {
            self.pending_osc52 = Some(fix);
        }
        self.set_toast(format!("Copied fix for {id} to clipboard"), false);
    }

    fn handle_export_key(&mut self, key: KeyEvent) {
        let Some(modal) = &mut self.export_modal else {
            return;
        };
        match key.code {
            KeyCode::Esc => {
                self.export_modal = None;
            }
            KeyCode::Tab | KeyCode::Left | KeyCode::Right
                if key.code == KeyCode::Tab || key.modifiers.contains(KeyModifiers::ALT) =>
            {
                let host = self.active_host.clone();
                modal.toggle_format(&host);
            }
            KeyCode::Left => {
                modal.cursor = modal.cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                let len = modal.path.chars().count();
                if modal.cursor < len {
                    modal.cursor += 1;
                }
            }
            KeyCode::Home => modal.cursor = 0,
            KeyCode::End => modal.cursor = modal.path.chars().count(),
            KeyCode::Backspace => {
                if modal.cursor > 0 {
                    remove_char_before(&mut modal.path, &mut modal.cursor);
                    modal.error = None;
                }
            }
            KeyCode::Delete => {
                remove_char_at(&mut modal.path, modal.cursor);
                modal.error = None;
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                modal.path.clear();
                modal.cursor = 0;
                modal.error = None;
            }
            KeyCode::Enter => {
                let path = modal.path.trim().to_string();
                let format = modal.format;
                if path.is_empty() {
                    modal.error = Some("Output file path cannot be empty.".to_string());
                    return;
                }
                let report = Report {
                    flake: self.active_flake.clone(),
                    host: self.active_host.clone(),
                    findings: self.findings.clone(),
                };
                let content = match format {
                    ExportFormat::Markdown => render_markdown(&report),
                    ExportFormat::Json => render_json(&report),
                    ExportFormat::Nix => render_nix_module(&report),
                    ExportFormat::Sarif => render_sarif(&report),
                };
                match fs::write(&path, content) {
                    Ok(()) => {
                        self.export_modal = None;
                        self.set_toast(format!("Saved {} report to {path}", format.label()), false);
                    }
                    Err(err) => {
                        if let Some(m) = &mut self.export_modal {
                            m.error = Some(format!("Could not write file: {err}"));
                        }
                    }
                }
            }
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                insert_char_at(&mut modal.path, &mut modal.cursor, c);
                modal.error = None;
            }
            _ => {}
        }
    }

    pub fn submit_flake_input(&mut self) {
        let (normalized, extracted_host) = normalize_flake_input(&self.flake_input);
        self.flake_input = normalized.clone();
        self.flake_cursor = self.flake_input.chars().count();
        if let Some(host) = extracted_host {
            self.pending_host = Some(host);
        }

        if normalized.is_empty() {
            self.setup_error = Some(
                "Enter a flake path (e.g. . or /etc/nixos) or reference (e.g. github:owner/repo)."
                    .to_string(),
            );
            return;
        }

        // Start background `list_hosts` job.
        let job_id = self.start_new_job();
        self.loading_hosts = true;
        self.setup_error = None;
        self.hosts.clear();
        self.host_state.select(None);

        let tx = self.worker_tx.clone();
        thread::spawn(move || {
            let result = list_hosts(&normalized);
            let _ = tx.send(WorkerEvent::HostsLoaded {
                job_id,
                flake: normalized,
                result,
            });
        });
    }

    fn audit_selected_host(&mut self) {
        let Some(flake) = self.loaded_flake.clone() else {
            return;
        };
        let Some(idx) = self.host_state.selected() else {
            return;
        };
        let Some(host) = self.hosts.get(idx).cloned() else {
            return;
        };
        self.all_host_reports.clear();
        self.start_audit(flake, host);
    }

    pub fn start_audit_all_hosts(&mut self) {
        let flake = self
            .loaded_flake
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.active_flake.clone());
        if flake.is_empty() || self.hosts.is_empty() {
            return;
        }
        let mut hosts = self.hosts.clone();
        hosts.sort();

        let file_cfg = match AuditConfig::load_for_flake(&flake) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.set_toast(format!("Config warning: {err}"), true);
                None
            }
        };
        if !self.profile_explicit {
            if let Some(p) = file_cfg.as_ref().and_then(|c| c.profile) {
                self.profile = p;
            }
        }
        let active_profile = self.profile;
        let mut ignored = file_cfg.map(|c| c.ignore).unwrap_or_default();
        ignored.extend(self.cli_ignore.iter().cloned());
        if let Some(warning) = unknown_ignores_warning(&all_rules(), &ignored) {
            self.set_toast(format!("Config warning: {warning}"), true);
        }

        let job_id = self.start_new_job();
        let cancel = Arc::clone(&self.cancel_flag);
        self.active_flake = flake.clone();
        self.active_host = format!("{} hosts", hosts.len());
        self.progress_option = "starting multi-host audit...".to_string();
        self.progress_completed = 0;
        self.progress_total = hosts.len();
        self.audit_started_at = Some(Instant::now());
        self.screen = Screen::Auditing;

        let tx = self.worker_tx.clone();
        thread::spawn(move || {
            let rules = select_rules(all_rules(), active_profile, &ignored);
            let total_hosts = hosts.len();
            let mut reports = Vec::with_capacity(total_hosts);
            for (idx, host) in hosts.into_iter().enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let loader = match Loader::new(&flake, &host) {
                    Ok(loader) => loader,
                    // Show the host as unchecked instead of leaving it out.
                    Err(error) => {
                        reports.push(Report {
                            flake: flake.clone(),
                            host,
                            findings: unchecked(&rules, &error),
                        });
                        continue;
                    }
                };
                let host_label = host.clone();
                let findings = audit_with_progress(&loader, &rules, |progress| {
                    if cancel.load(Ordering::Relaxed) {
                        return false;
                    }
                    let _ = tx.send(WorkerEvent::AuditProgress {
                        job_id,
                        progress: AuditProgress {
                            option_path: format!(
                                "[{}/{}] {}: {}",
                                idx + 1,
                                total_hosts,
                                host_label,
                                progress.option_path
                            ),
                            completed: idx,
                            total: total_hosts,
                        },
                    });
                    true
                });
                reports.push(Report {
                    flake: flake.clone(),
                    host,
                    findings,
                });
            }
            if !cancel.load(Ordering::Relaxed) {
                let _ = tx.send(WorkerEvent::AllHostsFinished {
                    job_id,
                    flake,
                    reports,
                });
            }
        });
    }

    fn start_audit(&mut self, flake: String, host: String) {
        let loader = match Loader::new(&flake, &host) {
            Ok(loader) => loader,
            Err(error) => {
                self.setup_error = Some(error.to_string());
                self.screen = Screen::Setup;
                return;
            }
        };

        let file_cfg = match AuditConfig::load_for_flake(&flake) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.set_toast(format!("Config warning: {err}"), true);
                None
            }
        };
        if !self.profile_explicit {
            if let Some(p) = file_cfg.as_ref().and_then(|c| c.profile) {
                self.profile = p;
            }
        }
        let active_profile = self.profile;
        let mut ignored = file_cfg.map(|c| c.ignore).unwrap_or_default();
        ignored.extend(self.cli_ignore.iter().cloned());
        if let Some(warning) = unknown_ignores_warning(&all_rules(), &ignored) {
            self.set_toast(format!("Config warning: {warning}"), true);
        }

        let job_id = self.start_new_job();
        let cancel = Arc::clone(&self.cancel_flag);
        self.active_flake = flake.clone();
        self.active_host = host.clone();
        self.progress_option = "starting evaluation...".to_string();
        self.progress_completed = 0;
        self.progress_total = 0;
        self.audit_started_at = Some(Instant::now());
        self.screen = Screen::Auditing;

        let tx = self.worker_tx.clone();
        thread::spawn(move || {
            let rules = select_rules(all_rules(), active_profile, &ignored);
            let findings = audit_with_progress(&loader, &rules, |progress| {
                if cancel.load(Ordering::Relaxed) {
                    return false;
                }
                let _ = tx.send(WorkerEvent::AuditProgress { job_id, progress });
                true
            });
            if !cancel.load(Ordering::Relaxed) {
                let _ = tx.send(WorkerEvent::AuditFinished {
                    job_id,
                    flake,
                    host,
                    findings,
                });
            }
        });
    }

    fn start_new_job(&mut self) -> u64 {
        self.cancel_active_job();
        let job_id = self.next_job_id;
        self.next_job_id = self.next_job_id.wrapping_add(1);
        self.active_job_id = job_id;
        self.cancel_flag = Arc::new(AtomicBool::new(false));
        job_id
    }

    pub fn cancel_active_job(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.loading_hosts = false;
    }

    pub fn counts(&self) -> Counts {
        count(&self.findings)
    }

    pub fn score(&self) -> SecurityScore {
        security_score(&self.findings)
    }

    pub fn filtered_findings(&self) -> Vec<&Finding> {
        let query = self.search_query.trim().to_ascii_lowercase();
        display_order(&self.findings)
            .into_iter()
            .filter(|finding| self.filter.matches(&finding.outcome))
            .filter(|finding| {
                if query.is_empty() {
                    return true;
                }
                let msg = outcome_message(&finding.outcome).unwrap_or("");
                finding.rule.id.to_ascii_lowercase().contains(&query)
                    || finding.rule.title.to_ascii_lowercase().contains(&query)
                    || finding
                        .rule
                        .option_path
                        .to_ascii_lowercase()
                        .contains(&query)
                    || finding.rule.rationale.to_ascii_lowercase().contains(&query)
                    || msg.to_ascii_lowercase().contains(&query)
            })
            .collect()
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        let filtered = self.filtered_findings();
        let idx = self.finding_state.selected()?;
        filtered.get(idx).copied()
    }

    fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
        self.detail_scroll = 0;
        self.select_first_filtered();
    }

    fn select_first_filtered(&mut self) {
        if self.filtered_findings().is_empty() {
            self.finding_state.select(None);
        } else {
            self.finding_state.select(Some(0));
        }
    }

    fn select_next_host(&mut self) {
        if self.hosts.is_empty() {
            return;
        }
        let next = match self.host_state.selected() {
            Some(i) if i + 1 < self.hosts.len() => i + 1,
            Some(i) => i,
            None => 0,
        };
        self.host_state.select(Some(next));
    }

    fn select_prev_host(&mut self) {
        if self.hosts.is_empty() {
            return;
        }
        let prev = match self.host_state.selected() {
            Some(i) => i.saturating_sub(1),
            None => 0,
        };
        self.host_state.select(Some(prev));
    }

    fn select_next_finding(&mut self) {
        let len = self.filtered_findings().len();
        if len == 0 {
            return;
        }
        let next = match self.finding_state.selected() {
            Some(i) if i + 1 < len => i + 1,
            Some(i) => i,
            None => 0,
        };
        self.finding_state.select(Some(next));
        self.detail_scroll = 0;
    }

    fn select_prev_finding(&mut self) {
        let len = self.filtered_findings().len();
        if len == 0 {
            return;
        }
        let prev = match self.finding_state.selected() {
            Some(i) => i.saturating_sub(1),
            None => 0,
        };
        self.finding_state.select(Some(prev));
        self.detail_scroll = 0;
    }

    fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            is_error,
            created_at: Instant::now(),
        });
    }
}

fn copy_to_system_clipboard(text: &str) -> bool {
    let candidates: &[(&str, &[&str])] = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ]
    } else if cfg!(target_os = "macos") {
        &[("pbcopy", &[])]
    } else {
        &[
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
            ("wl-copy", &[]),
        ]
    };

    for (cmd, args) in candidates {
        let Ok(mut child) = Command::new(cmd)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(text.as_bytes()).is_err() {
                let _ = child.kill();
                continue;
            }
        }
        if let Ok(status) = child.wait() {
            if status.success() {
                return true;
            }
        }
    }
    false
}

fn next_severity(severity: Severity) -> Severity {
    match severity {
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High => Severity::Critical,
        Severity::Critical => Severity::Low,
    }
}

/// Cleans up a user-typed, pasted, or drag-and-dropped flake input.
///
/// - Trims whitespace and surrounding single/double quotes (added by terminals
///   on drag-and-drop).
/// - Strips `file://` URI prefix.
/// - Splits an optional `#host` suffix (e.g. `github:owner/repo#web01`) so the
///   user can paste full installables without an error.
/// - Expands a leading `~` to `$HOME`.
/// - If the path points directly at `flake.nix`, strips the filename to keep
///   the containing flake directory.
pub fn normalize_flake_input(raw: &str) -> (String, Option<String>) {
    let mut text = raw.trim();

    if (text.starts_with('\'') && text.ends_with('\'') && text.len() >= 2)
        || (text.starts_with('"') && text.ends_with('"') && text.len() >= 2)
    {
        text = &text[1..text.len() - 1];
        text = text.trim();
    }

    if let Some(rest) = text.strip_prefix("file://") {
        text = rest;
    }

    let (flake_part, host_part) = match text.split_once('#') {
        Some((flake, host)) => {
            let host = host.trim().trim_start_matches('.');
            let host = host.strip_prefix("nixosConfigurations.").unwrap_or(host);
            let extracted = if host.is_empty() {
                None
            } else {
                Some(host.to_string())
            };
            (flake.trim(), extracted)
        }
        None => (text, None),
    };

    let mut flake = if flake_part == "~" {
        std::env::var("HOME").unwrap_or_else(|_| "~".to_string())
    } else if let Some(rest) = flake_part.strip_prefix("~/") {
        match std::env::var("HOME") {
            Ok(home) => format!("{home}/{rest}"),
            Err(_) => flake_part.to_string(),
        }
    } else {
        flake_part.to_string()
    };

    if flake == "flake.nix" {
        flake = ".".to_string();
    } else if let Some(dir) = flake.strip_suffix("/flake.nix") {
        flake = if dir.is_empty() {
            "/".to_string()
        } else {
            dir.to_string()
        };
    }

    if flake.len() > 1 && flake.ends_with('/') && !flake.contains("://") {
        while flake.len() > 1 && flake.ends_with('/') {
            flake.pop();
        }
    }

    (flake, host_part)
}

/// Checks common local NixOS flake paths so the user can pick one with a click
/// or `Alt+1..4`.
pub fn detect_local_flakes() -> Vec<String> {
    let mut found = Vec::new();
    let mut candidates = vec![".".to_string(), "/etc/nixos".to_string()];
    if let Ok(home) = std::env::var("HOME") {
        for sub in ["nixos", ".config/nixos", "nix-config", "dotfiles"] {
            candidates.push(format!("{home}/{sub}"));
        }
    }
    for candidate in candidates {
        if Path::new(&candidate).join("flake.nix").is_file() && !found.contains(&candidate) {
            found.push(candidate);
        }
    }
    found
}

fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

fn byte_index_for_char(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

fn insert_char_at(s: &mut String, cursor: &mut usize, c: char) {
    let byte_idx = byte_index_for_char(s, *cursor);
    s.insert(byte_idx, c);
    *cursor += 1;
}

fn insert_str_at(s: &mut String, cursor: &mut usize, text: &str) {
    let byte_idx = byte_index_for_char(s, *cursor);
    s.insert_str(byte_idx, text);
    *cursor += text.chars().count();
}

fn remove_char_before(s: &mut String, cursor: &mut usize) {
    if *cursor == 0 {
        return;
    }
    let start = byte_index_for_char(s, *cursor - 1);
    let end = byte_index_for_char(s, *cursor);
    s.replace_range(start..end, "");
    *cursor -= 1;
}

fn remove_char_at(s: &mut String, cursor: usize) {
    let len = s.chars().count();
    if cursor >= len {
        return;
    }
    let start = byte_index_for_char(s, cursor);
    let end = byte_index_for_char(s, cursor + 1);
    s.replace_range(start..end, "");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_quotes_file_uri_and_flake_nix() {
        assert_eq!(
            normalize_flake_input("  '/etc/nixos/flake.nix' \n"),
            ("/etc/nixos".to_string(), None)
        );
        assert_eq!(
            normalize_flake_input("\"file:///etc/nixos/\""),
            ("/etc/nixos".to_string(), None)
        );
        assert_eq!(normalize_flake_input("flake.nix"), (".".to_string(), None));
        assert_eq!(normalize_flake_input("/flake.nix"), ("/".to_string(), None));
    }

    #[test]
    fn normalize_extracts_host_from_installable() {
        assert_eq!(
            normalize_flake_input("github:owner/repo#web01"),
            ("github:owner/repo".to_string(), Some("web01".to_string()))
        );
        assert_eq!(
            normalize_flake_input("/etc/nixos#.nixosConfigurations.laptop"),
            ("/etc/nixos".to_string(), Some("laptop".to_string()))
        );
    }

    #[test]
    fn filter_cycles_and_matches_expected_outcomes() {
        assert!(Filter::Fail.matches(&Outcome::Fail("x".to_string())));
        assert!(!Filter::Fail.matches(&Outcome::Pass));
        assert!(Filter::All.matches(&Outcome::Error("x".to_string())));
        assert_eq!(Filter::All.next().prev(), Filter::All);
        assert_eq!(Filter::NotApplicable.next(), Filter::All);
    }

    #[test]
    fn export_modal_updates_extension_when_toggling_format() {
        let mut modal = ExportModal::new("web01");
        assert_eq!(modal.path, "flakeaudit-web01.md");
        modal.toggle_format("web01");
        assert_eq!(modal.path, "flakeaudit-web01.json");
        modal.toggle_format("web01");
        assert_eq!(modal.path, "flakeaudit-web01.nix");
        modal.toggle_format("web01");
        assert_eq!(modal.path, "flakeaudit-web01.sarif");
        modal.toggle_format("web01");
        assert_eq!(modal.path, "flakeaudit-web01.md");
    }

    #[test]
    fn export_modal_updates_a_custom_path_for_every_format() {
        let mut modal = ExportModal::new("web01");
        modal.path = "reports/today.md".to_string();
        for expected in ["json", "nix", "sarif", "md"] {
            modal.toggle_format("web01");
            assert_eq!(modal.path, format!("reports/today.{expected}"));
        }
    }

    #[test]
    fn search_filters_findings_across_id_title_and_option_path() {
        let mut app = App::new(None, None, Severity::Low);
        let rules = all_rules();
        app.findings = rules
            .into_iter()
            .map(|rule| Finding {
                rule,
                outcome: Outcome::Pass,
            })
            .collect();

        app.search_query = "openssh".to_string();
        let ssh_matches = app.filtered_findings();
        assert!(!ssh_matches.is_empty());
        assert!(ssh_matches.iter().all(|f| f.rule.id.starts_with("SSH-")));

        app.search_query = "NIX-001".to_string();
        assert_eq!(app.filtered_findings().len(), 1);
    }
}

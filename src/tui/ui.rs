//! Ratatui rendering for all TUI screens and modals.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, Gauge, List, ListItem, Padding, Paragraph, Wrap,
};
use ratatui::Frame;

use crate::cli::{exit_code, EXIT_FAILED, EXIT_OK, EXIT_UNCHECKED};
use crate::model::{Finding, Outcome, Severity};
use crate::report::{outcome_message, sanitize};

use super::app::{App, ExportModal, Filter, Screen, SetupFocus};
use super::logo::{
    header_brand_spans, hero_logo_lines, ACCENT, BG, BORDER, CRITICAL, ERROR, FAIL, HIGH, LOW,
    MEDIUM, MUTED, NA, PASS, SURFACE, SURFACE_ALT, TEXT,
};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    // Paint full background in exact logo dark slate (#12151C).
    frame.render_widget(Block::default().style(Style::default().bg(BG)), area);

    app.areas.preset_chips.clear();
    app.areas.filter_tabs.clear();
    app.areas.flake_input = Rect::default();
    app.areas.host_list = Rect::default();
    app.areas.findings_list = Rect::default();
    app.areas.details_pane = Rect::default();

    match app.screen {
        Screen::Setup => draw_setup(frame, app, area),
        Screen::Auditing => draw_auditing(frame, app, area),
        Screen::Results => draw_results(frame, app, area),
    }

    if let Some(modal) = app.export_modal.clone() {
        draw_export_modal(frame, &modal, area);
    } else if app.show_help {
        draw_help_modal(frame, area);
    }
}

fn draw_setup(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1)])
        .split(area);

    let main = chunks[0];
    let footer = chunks[1];

    let compact_logo = main.height < 30;
    let logo_lines = hero_logo_lines(compact_logo, BG);
    let logo_height = u16::try_from(logo_lines.len()).unwrap_or(11);

    let card_width = main.width.saturating_sub(4).min(78);
    let has_presets = !app.presets.is_empty();
    let has_error = app.setup_error.is_some();
    let has_hosts = !app.hosts.is_empty() || app.loading_hosts;

    let presets_height = if has_presets { 2 } else { 0 };
    let error_height = if has_error { 3 } else { 0 };
    let hosts_height = if has_hosts {
        let count = u16::try_from(app.hosts.len()).unwrap_or(6);
        count.clamp(4, 10) + 2
    } else {
        0
    };

    let content_height = logo_height
        + 2 // subtitle + gap
        + 3 // flake input box
        + presets_height
        + error_height
        + hosts_height;

    let top_pad = main.height.saturating_sub(content_height) / 3;
    let centered_col = Rect {
        x: main.x + main.width.saturating_sub(card_width) / 2,
        y: main.y + top_pad,
        width: card_width,
        height: main.height.saturating_sub(top_pad),
    };

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(logo_height),
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(presets_height),
            Constraint::Length(error_height),
            Constraint::Min(hosts_height),
        ])
        .split(centered_col);

    // 1. Hero SVG logo
    let logo_widget = Paragraph::new(logo_lines)
        .alignment(Alignment::Center)
        .style(Style::default().bg(BG));
    frame.render_widget(logo_widget, sections[0]);

    // 2. Subtitle
    let subtitle = Paragraph::new(Line::from(Span::styled(
        "Read-only NixOS flake security audit",
        Style::default().fg(MUTED).bg(BG),
    )))
    .alignment(Alignment::Center);
    frame.render_widget(subtitle, sections[1]);

    // 3. Flake input box
    let input_focused =
        app.setup_focus == SetupFocus::FlakeInput && !app.show_help && app.export_modal.is_none();
    let border_color = if input_focused { ACCENT } else { BORDER };
    let input_block = Block::default()
        .title(Line::from(vec![
            Span::styled(
                " Flake ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "(path, URL, or drop folder/flake.nix) ",
                Style::default().fg(MUTED),
            ),
        ]))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(SURFACE));

    let inner_input = input_block.inner(sections[2]);
    let display_input = if app.flake_input.is_empty() {
        Line::from(Span::styled(
            "e.g. .  or  /etc/nixos  or  github:owner/repo",
            Style::default().fg(MUTED),
        ))
    } else {
        Line::from(Span::styled(
            sanitize(&app.flake_input),
            Style::default().fg(TEXT),
        ))
    };

    // Horizontal scroll if the typed path is wider than the box.
    let inner_width = usize::from(inner_input.width.max(1));
    let scroll_x = app
        .flake_cursor
        .saturating_sub(inner_width.saturating_sub(1));
    let scroll_x_u16 = u16::try_from(scroll_x).unwrap_or(0);

    let input_paragraph = Paragraph::new(display_input)
        .block(input_block)
        .scroll((0, scroll_x_u16));
    frame.render_widget(input_paragraph, sections[2]);
    app.areas.flake_input = sections[2];

    if input_focused && inner_input.width > 0 && inner_input.height > 0 {
        let cursor_offset = u16::try_from(app.flake_cursor.saturating_sub(scroll_x)).unwrap_or(0);
        let cursor_x = inner_input
            .x
            .saturating_add(cursor_offset.min(inner_input.width.saturating_sub(1)));
        frame.set_cursor_position((cursor_x, inner_input.y));
    }

    // 4. Detected local flake presets
    if has_presets && sections[3].height > 0 {
        let mut x_pos = sections[3].x;
        let y_pos = sections[3].y;
        let label = "Detected: ";
        let label_w = u16::try_from(label.len()).unwrap_or(10);
        frame.render_widget(
            Paragraph::new(Span::styled(label, Style::default().fg(MUTED).bg(BG))),
            Rect::new(x_pos, y_pos, label_w.min(sections[3].width), 1),
        );
        x_pos = x_pos.saturating_add(label_w);

        for (i, preset) in app.presets.iter().enumerate() {
            let chip_text = format!(" [Alt+{}] {} ", i + 1, sanitize(preset));
            let chip_w = u16::try_from(chip_text.chars().count()).unwrap_or(0);
            if x_pos.saturating_add(chip_w) > sections[3].x.saturating_add(sections[3].width) {
                break;
            }
            let chip_rect = Rect::new(x_pos, y_pos, chip_w, 1);
            let is_current = app.flake_input == *preset;
            let style = if is_current {
                Style::default()
                    .fg(BG)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(ACCENT).bg(SURFACE)
            };
            frame.render_widget(Paragraph::new(Span::styled(chip_text, style)), chip_rect);
            app.areas.preset_chips.push((chip_rect, preset.clone()));
            x_pos = x_pos.saturating_add(chip_w).saturating_add(1);
        }
    }

    // 5. Error banner
    if let Some(error) = &app.setup_error {
        let err_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(FAIL))
            .style(Style::default().bg(SURFACE));
        let err_text = Paragraph::new(Line::from(vec![
            Span::styled(
                " Error: ",
                Style::default().fg(FAIL).add_modifier(Modifier::BOLD),
            ),
            Span::styled(sanitize(error), Style::default().fg(TEXT)),
        ]))
        .block(err_block)
        .wrap(Wrap { trim: true });
        frame.render_widget(err_text, sections[4]);
    }

    // 6. Hosts list (or loading spinner)
    if has_hosts && sections[5].height >= 3 {
        let host_area = Rect {
            height: sections[5].height.min(hosts_height.max(4)),
            ..sections[5]
        };
        let list_focused = app.setup_focus == SetupFocus::HostList;
        let host_border = if list_focused { ACCENT } else { BORDER };

        if app.loading_hosts {
            let spinner = spinner_frame(app.tick);
            let loading_block = Block::default()
                .title(Span::styled(
                    " Loading nixosConfigurations ",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(ACCENT))
                .style(Style::default().bg(SURFACE));
            let loading = Paragraph::new(Line::from(vec![
                Span::styled(format!(" {spinner} "), Style::default().fg(ACCENT)),
                Span::styled(
                    format!("Evaluating hosts in {}...", sanitize(&app.flake_input)),
                    Style::default().fg(TEXT),
                ),
            ]))
            .block(loading_block);
            frame.render_widget(loading, host_area);
        } else {
            let flake_label = app
                .loaded_flake
                .as_deref()
                .map(sanitize)
                .unwrap_or_default();
            let title = format!(
                " Hosts in {flake_label} ({}) — Enter to audit ",
                app.hosts.len()
            );
            let items: Vec<ListItem> = app
                .hosts
                .iter()
                .map(|host| {
                    ListItem::new(Line::from(vec![
                        Span::styled("  ▸ ", Style::default().fg(ACCENT)),
                        Span::styled(sanitize(host), Style::default().fg(TEXT)),
                    ]))
                })
                .collect();

            let list = List::new(items)
                .block(
                    Block::default()
                        .title(Span::styled(
                            title,
                            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                        ))
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(host_border))
                        .style(Style::default().bg(SURFACE)),
                )
                .highlight_style(
                    Style::default()
                        .bg(SURFACE_ALT)
                        .fg(ACCENT)
                        .add_modifier(Modifier::BOLD),
                );
            frame.render_stateful_widget(list, host_area, &mut app.host_state);
            app.areas.host_list = host_area;
        }
    }

    // Footer bar
    let hints = match app.setup_focus {
        SetupFocus::FlakeInput => vec![
            ("Enter", "load hosts"),
            ("Tab/↓", "hosts"),
            ("Ctrl+U", "clear"),
            (
                "Esc",
                if app.findings.is_empty() {
                    "quit"
                } else {
                    "back"
                },
            ),
        ],
        SetupFocus::HostList => vec![
            ("↑/↓", "select host"),
            ("Enter", "audit"),
            ("Tab/f", "edit flake"),
            ("r", "reload"),
            ("q", "quit"),
        ],
    };
    draw_footer(frame, app, footer, &hints);
}

fn draw_auditing(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(frame, app, chunks[0]);

    let body = chunks[1];
    let card_w = body.width.saturating_sub(4).min(68);
    let show_logo = body.height >= 20;
    let logo_lines = if show_logo {
        hero_logo_lines(true, BG)
    } else {
        Vec::new()
    };
    let logo_h = u16::try_from(logo_lines.len()).unwrap_or(0);
    let card_h = 9u16;
    let total_h = logo_h + if show_logo { 1 } else { 0 } + card_h;
    let top = body.y + body.height.saturating_sub(total_h) / 2;

    if show_logo {
        let logo_rect = Rect {
            x: body.x + body.width.saturating_sub(card_w) / 2,
            y: top,
            width: card_w,
            height: logo_h,
        };
        frame.render_widget(
            Paragraph::new(logo_lines).alignment(Alignment::Center),
            logo_rect,
        );
    }

    let card_rect = Rect {
        x: body.x + body.width.saturating_sub(card_w) / 2,
        y: top + logo_h + if show_logo { 1 } else { 0 },
        width: card_w,
        height: card_h.min(body.height),
    };

    let block = Block::default()
        .title(Span::styled(
            format!(" Auditing {} ", sanitize(&app.active_host)),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .style(Style::default().bg(SURFACE))
        .padding(Padding::horizontal(1));
    let inner = block.inner(card_rect);
    frame.render_widget(block, card_rect);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Min(1),
        ])
        .split(inner);

    let spinner = spinner_frame(app.tick);
    let elapsed = app
        .audit_started_at
        .map_or(0, |started| started.elapsed().as_secs());
    let status_line = Line::from(vec![
        Span::styled(format!("{spinner} "), Style::default().fg(ACCENT)),
        Span::styled("Evaluating ", Style::default().fg(MUTED)),
        Span::styled(
            sanitize(&app.progress_option),
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(status_line), rows[0]);

    let ratio = if app.progress_total > 0 {
        (app.progress_completed as f64 / app.progress_total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let progress_label = if app.progress_total > 0 {
        format!(
            "{} / {} options ({}s)",
            app.progress_completed, app.progress_total, elapsed
        )
    } else {
        format!("starting... ({elapsed}s)")
    };
    let gauge = Gauge::default()
        .gauge_style(Style::default().fg(ACCENT).bg(SURFACE_ALT))
        .ratio(ratio)
        .label(Span::styled(
            progress_label,
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, rows[2]);

    let sub = Paragraph::new(Line::from(Span::styled(
        format!(
            "Flake: {}  (read-only, --no-write-lock-file)",
            sanitize(&app.active_flake)
        ),
        Style::default().fg(MUTED),
    )));
    frame.render_widget(sub, rows[3]);

    draw_footer(frame, app, chunks[2], &[("Esc", "cancel"), ("q", "quit")]);
}

fn draw_results(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(frame, app, chunks[0]);
    draw_filter_bar(frame, app, chunks[1]);

    // Responsive split: side-by-side on wide terminals, stacked on narrow ones.
    let panes = if chunks[2].width >= 88 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
            .split(chunks[2])
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(chunks[2])
    };

    draw_findings_list(frame, app, panes[0]);
    draw_finding_details(frame, app, panes[1]);

    draw_footer(
        frame,
        app,
        chunks[3],
        &[
            ("↑/↓", "select"),
            ("1-5", "filter"),
            ("J/K", "scroll"),
            ("r", "re-run"),
            ("h", "host"),
            ("f", "flake"),
            ("e", "export"),
            ("?", "help"),
            ("q", "quit"),
        ],
    );
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let mut left_spans = vec![Span::styled(" ", Style::default().bg(SURFACE))];
    left_spans.extend(header_brand_spans(SURFACE));
    left_spans.push(Span::styled(
        "  │  ",
        Style::default().fg(BORDER).bg(SURFACE),
    ));
    left_spans.push(Span::styled(
        "host: ",
        Style::default().fg(MUTED).bg(SURFACE),
    ));
    left_spans.push(Span::styled(
        sanitize(&app.active_host),
        Style::default()
            .fg(TEXT)
            .bg(SURFACE)
            .add_modifier(Modifier::BOLD),
    ));
    left_spans.push(Span::styled(
        "  flake: ",
        Style::default().fg(MUTED).bg(SURFACE),
    ));
    left_spans.push(Span::styled(
        sanitize(&app.active_flake),
        Style::default().fg(ACCENT).bg(SURFACE),
    ));

    let right_badge = if app.screen == Screen::Results {
        match exit_code(&app.findings, app.fail_on) {
            EXIT_OK => Some((" PASS ", BG, PASS)),
            EXIT_FAILED => Some((" FAIL ", BG, FAIL)),
            EXIT_UNCHECKED => Some((" UNCHECKED ", BG, ERROR)),
            _ => None,
        }
    } else {
        None
    };

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(1), Constraint::Length(14)])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(left_spans)).style(Style::default().bg(SURFACE)),
        cols[0],
    );

    if let Some((label, fg, bg)) = right_badge {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                label,
                Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
            )))
            .alignment(Alignment::Right)
            .style(Style::default().bg(SURFACE)),
            cols[1],
        );
    } else {
        frame.render_widget(
            Block::default().style(Style::default().bg(SURFACE)),
            cols[1],
        );
    }
}

fn draw_filter_bar(frame: &mut Frame, app: &mut App, area: Rect) {
    let counts = app.counts();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut x = inner.x.saturating_add(1);
    let max_x = inner.x.saturating_add(inner.width);

    for (idx, filter) in Filter::ALL.into_iter().enumerate() {
        let n = match filter {
            Filter::All => app.findings.len(),
            Filter::Fail => counts.fail,
            Filter::Error => counts.error,
            Filter::Pass => counts.pass,
            Filter::NotApplicable => counts.not_applicable,
        };
        let label = format!(" [{}] {} {} ", idx + 1, filter.label(), n);
        let width = u16::try_from(label.chars().count()).unwrap_or(0);
        if x.saturating_add(width) > max_x {
            break;
        }
        let accent = match filter {
            Filter::All => ACCENT,
            Filter::Fail => FAIL,
            Filter::Error => ERROR,
            Filter::Pass => PASS,
            Filter::NotApplicable => NA,
        };
        let style = if app.filter == filter {
            Style::default()
                .fg(BG)
                .bg(accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(accent).bg(SURFACE_ALT)
        };
        let tab_rect = Rect::new(x, inner.y, width, 1);
        frame.render_widget(Paragraph::new(Span::styled(label, style)), tab_rect);
        app.areas.filter_tabs.push((tab_rect, filter));
        x = x.saturating_add(width).saturating_add(1);
    }

    // Right-aligned threshold pill.
    let threshold_text = format!("[s] fail-on: {} ", app.fail_on.as_str());
    let tw = u16::try_from(threshold_text.chars().count()).unwrap_or(0);
    if max_x.saturating_sub(x) >= tw.saturating_add(1) {
        let rect = Rect::new(max_x.saturating_sub(tw), inner.y, tw, 1);
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("[s] fail-on: ", Style::default().fg(MUTED).bg(SURFACE)),
                Span::styled(
                    format!("{} ", app.fail_on.as_str()),
                    Style::default()
                        .fg(severity_color(app.fail_on))
                        .bg(SURFACE)
                        .add_modifier(Modifier::BOLD),
                ),
            ])),
            rect,
        );
    }
}

fn draw_findings_list(frame: &mut Frame, app: &mut App, area: Rect) {
    let filtered = app.filtered_findings();
    let title = format!(" Findings ({}/{}) ", filtered.len(), app.findings.len());
    let block = Block::default()
        .title(Span::styled(
            title,
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .style(Style::default().bg(SURFACE));

    if filtered.is_empty() {
        let empty = Paragraph::new(Line::from(Span::styled(
            "  No findings match the current filter.",
            Style::default().fg(MUTED),
        )))
        .block(block);
        frame.render_widget(empty, area);
        app.areas.findings_list = area;
        return;
    }

    let items: Vec<ListItem> = filtered
        .iter()
        .map(|finding| finding_list_item(finding))
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(SURFACE_ALT)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(list, area, &mut app.finding_state);
    app.areas.findings_list = area;
}

fn finding_list_item(finding: &Finding) -> ListItem<'static> {
    let (badge, badge_color) = outcome_badge(&finding.outcome);
    let sev_tag = severity_short(finding.rule.severity);
    let sev_color = severity_color(finding.rule.severity);

    ListItem::new(Line::from(vec![
        Span::styled(
            format!("{badge:<5} "),
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("{sev_tag:<4} "), Style::default().fg(sev_color)),
        Span::styled(
            format!("{:<10} ", finding.rule.id),
            Style::default().fg(ACCENT),
        ),
        Span::styled(finding.rule.title.clone(), Style::default().fg(TEXT)),
    ]))
}

fn draw_finding_details(frame: &mut Frame, app: &mut App, area: Rect) {
    let block = Block::default()
        .title(Span::styled(
            " Details ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(SURFACE))
        .padding(Padding::uniform(1));

    let Some(finding) = app.selected_finding() else {
        let placeholder = Paragraph::new(Line::from(Span::styled(
            "Select a finding on the left to inspect its rationale and NixOS fix.",
            Style::default().fg(MUTED),
        )))
        .block(block)
        .wrap(Wrap { trim: true });
        frame.render_widget(placeholder, area);
        app.areas.details_pane = area;
        return;
    };

    let (badge, badge_color) = outcome_badge(&finding.outcome);
    let sev_color = severity_color(finding.rule.severity);

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} ", badge),
                Style::default()
                    .fg(BG)
                    .bg(badge_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", finding.rule.severity.as_str().to_uppercase()),
                Style::default()
                    .fg(BG)
                    .bg(sev_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                finding.rule.id.clone(),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            finding.rule.title.clone(),
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("Option:     ", Style::default().fg(MUTED)),
            Span::styled(
                finding.rule.option_path.clone(),
                Style::default().fg(ACCENT),
            ),
        ]),
    ];

    if let Some(cond) = &finding.rule.applies_if {
        lines.push(Line::from(vec![
            Span::styled("Applies if: ", Style::default().fg(MUTED)),
            Span::styled(cond.clone(), Style::default().fg(TEXT)),
        ]));
    }

    if let Some(msg) = outcome_message(&finding.outcome) {
        let heading = match finding.outcome {
            Outcome::Fail(_) => "Found",
            Outcome::Error(_) => "Error",
            Outcome::NotApplicable(_) => "Reason",
            Outcome::Pass => "",
        };
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            heading.to_string(),
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            sanitize(msg),
            Style::default().fg(TEXT),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Why it matters",
        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        finding.rule.rationale.clone(),
        Style::default().fg(TEXT),
    )));

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "NixOS configuration fix",
        Style::default().fg(PASS).add_modifier(Modifier::BOLD),
    )));
    for fix_line in finding.rule.fix.lines() {
        let style = if fix_line.trim_start().starts_with('#') {
            Style::default().fg(MUTED).bg(SURFACE_ALT)
        } else {
            Style::default().fg(PASS).bg(SURFACE_ALT)
        };
        lines.push(Line::from(Span::styled(format!("  {fix_line}  "), style)));
    }

    let detail = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));

    frame.render_widget(detail, area);
    app.areas.details_pane = area;
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect, hints: &[(&str, &str)]) {
    if let Some(toast) = &app.toast {
        let color = if toast.is_error { FAIL } else { PASS };
        let line = Line::from(vec![
            Span::styled(
                " ● ",
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(sanitize(&toast.message), Style::default().fg(TEXT)),
        ]);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(SURFACE)),
            area,
        );
        return;
    }

    let mut spans = vec![Span::styled(" ", Style::default().bg(SURFACE))];
    for (idx, (key, label)) in hints.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("  ", Style::default().bg(SURFACE)));
        }
        spans.push(Span::styled(
            format!(" {key} "),
            Style::default()
                .fg(BG)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {label}"),
            Style::default().fg(MUTED).bg(SURFACE),
        ));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(SURFACE)),
        area,
    );
}

fn draw_export_modal(frame: &mut Frame, modal: &ExportModal, area: Rect) {
    let popup = centered_rect(64, 11, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            " Export Report ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .style(Style::default().bg(SURFACE))
        .padding(Padding::horizontal(1));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(2),
            Constraint::Min(1),
        ])
        .split(inner);

    let fmt_line = Line::from(vec![
        Span::styled("Format: ", Style::default().fg(MUTED)),
        Span::styled(
            format!(" {} ", modal.format.label()),
            Style::default()
                .fg(BG)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "  (Tab to toggle Markdown / JSON)",
            Style::default().fg(MUTED),
        ),
    ]);
    frame.render_widget(Paragraph::new(fmt_line), rows[0]);

    let path_block = Block::default()
        .title(Span::styled(" Output file ", Style::default().fg(MUTED)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .style(Style::default().bg(SURFACE_ALT));
    let path_inner = path_block.inner(rows[1]);
    frame.render_widget(
        Paragraph::new(Span::styled(
            sanitize(&modal.path),
            Style::default().fg(TEXT),
        ))
        .block(path_block),
        rows[1],
    );

    if path_inner.width > 0 && path_inner.height > 0 {
        let offset = u16::try_from(modal.cursor).unwrap_or(0);
        let cx = path_inner
            .x
            .saturating_add(offset.min(path_inner.width.saturating_sub(1)));
        frame.set_cursor_position((cx, path_inner.y));
    }

    if let Some(err) = &modal.error {
        frame.render_widget(
            Paragraph::new(Span::styled(sanitize(err), Style::default().fg(FAIL))),
            rows[2],
        );
    }

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                "Enter",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" save   ", Style::default().fg(MUTED)),
            Span::styled(
                "Tab",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" format   ", Style::default().fg(MUTED)),
            Span::styled(
                "Esc",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" cancel", Style::default().fg(MUTED)),
        ])),
        rows[3],
    );
}

fn draw_help_modal(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(64, 18, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            " Keyboard Shortcuts ",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .style(Style::default().bg(SURFACE))
        .padding(Padding::uniform(1));

    let entries = [
        (
            "Drop / Paste",
            "Drop a folder or flake.nix into the terminal",
        ),
        ("Alt+1..9", "Select a detected local flake"),
        ("Enter", "Load hosts / start auditing selected host"),
        ("↑/↓ or j/k", "Move selection in lists"),
        ("J/K or PgUp/Dn", "Scroll the details inspector"),
        ("1..5 or Tab", "Filter by All / Fail / Error / Pass / N/A"),
        ("s", "Cycle --fail-on severity threshold"),
        ("r", "Re-run the audit on the current host"),
        ("h", "Switch host in the current flake"),
        ("f", "Change flake path / reference"),
        ("e", "Export report to Markdown or JSON file"),
        ("? / Esc / q", "Toggle help / go back / quit"),
    ];

    let lines: Vec<Line<'static>> = entries
        .into_iter()
        .map(|(k, desc)| {
            Line::from(vec![
                Span::styled(
                    format!("{k:<16}"),
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled(desc.to_string(), Style::default().fg(TEXT)),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

fn centered_rect(max_w: u16, max_h: u16, area: Rect) -> Rect {
    let width = area.width.saturating_sub(4).min(max_w);
    let height = area.height.saturating_sub(2).min(max_h);
    Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    }
}

fn spinner_frame(tick: u64) -> &'static str {
    let idx = usize::try_from(tick % (SPINNER.len() as u64)).unwrap_or(0);
    SPINNER.get(idx).copied().unwrap_or("⠋")
}

fn outcome_badge(outcome: &Outcome) -> (&'static str, Color) {
    match outcome {
        Outcome::Fail(_) => ("FAIL", FAIL),
        Outcome::Error(_) => ("ERROR", ERROR),
        Outcome::Pass => ("PASS", PASS),
        Outcome::NotApplicable(_) => ("N/A", NA),
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical => CRITICAL,
        Severity::High => HIGH,
        Severity::Medium => MEDIUM,
        Severity::Low => LOW,
    }
}

fn severity_short(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED",
        Severity::Low => "LOW",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::sample_report;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render_to_string(app: &mut App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn setup_screen_renders_logo_and_input_without_panicking() {
        let mut app = App::new(None, None, Severity::Low);
        let wide = render_to_string(&mut app, 100, 34);
        assert!(wide.contains("flakeaudit"));
        assert!(wide.contains("Flake"));

        // Also test a very small terminal to guarantee no layout overflow.
        let tiny = render_to_string(&mut app, 40, 14);
        assert!(tiny.contains("Flake"));
    }

    #[test]
    fn auditing_and_results_and_modals_render_cleanly() {
        let report = sample_report();
        let mut app = App::new(None, None, Severity::Low);
        app.active_flake = report.flake;
        app.active_host = report.host;
        app.findings = report.findings;
        app.finding_state.select(Some(0));

        app.screen = Screen::Auditing;
        app.progress_option = "services.openssh.enable".to_string();
        app.progress_completed = 3;
        app.progress_total = 16;
        let auditing = render_to_string(&mut app, 100, 30);
        assert!(auditing.contains("Auditing example-host"));
        assert!(auditing.contains("3 / 16 options"));

        app.screen = Screen::Results;
        let results_wide = render_to_string(&mut app, 120, 32);
        assert!(results_wide.contains("EX-005"));
        assert!(results_wide.contains("Why it matters"));
        assert!(results_wide.contains("NixOS configuration fix"));

        // Narrow stacked layout
        let results_narrow = render_to_string(&mut app, 70, 28);
        assert!(results_narrow.contains("EX-005"));

        app.export_modal = Some(ExportModal::new("example-host"));
        let export = render_to_string(&mut app, 100, 30);
        assert!(export.contains("Export Report"));
        assert!(export.contains("flakeaudit-example-host.md"));

        app.export_modal = None;
        app.show_help = true;
        let help = render_to_string(&mut app, 100, 30);
        assert!(help.contains("Keyboard Shortcuts"));
    }
}

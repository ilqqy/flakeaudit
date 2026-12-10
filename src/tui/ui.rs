//! Monospace Design TUI renderer for flakeaudit.
//!
//! Follows the Monospace Design TUI standard:
//! - Single-line Level 1 frame (`┌─┐│└┘`) with proper internal junctions (`├ ┤ ┬ ┴`).
//! - Native terminal canvas (`Color::Reset`) with restrained brand & semantic color (§5).
//! - Four typographic roles: Display/Title (Bold), Body (Normal), Label (Dim), Focus (Reversed) (§7).
//! - Status always pairs a symbol (`✗`, `⚠`, `✓`, `·`) with color (§5.3).
//! - Level 4 modals use double-line borders (`╔═╗║╚╝`), 2×1 drop shadow, and dimmed scrim (§6).
//! - Consistent 1-line footer key strip (`Key action   Key action`) (§1.4).

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::line as box_line;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, LineGauge, List, ListItem, Paragraph, Wrap,
};
use ratatui::Frame;

use crate::cli::{exit_code, EXIT_FAILED, EXIT_OK, EXIT_UNCHECKED};
use crate::model::{Finding, Outcome, Severity};
use crate::report::{count, outcome_message, sanitize, security_score};

use super::app::{App, ExportModal, Filter, Screen, SetupFocus};
use super::logo::{
    ascii_wordmark_lines, fallback_rapier_line, kitty_banner_geometry, LogoPlacement, Theme,
    LOGO_WIDTH_PX,
};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    if area.width < 12 || area.height < 6 {
        return;
    }

    app.areas.preset_chips.clear();
    app.areas.filter_tabs.clear();
    app.areas.flake_input = Rect::default();
    app.areas.host_list = Rect::default();
    app.areas.all_hosts_list = Rect::default();
    app.areas.findings_list = Rect::default();
    app.areas.details_pane = Rect::default();
    app.logo_placement = None;

    match app.screen {
        Screen::Setup => draw_setup(frame, app, area),
        Screen::Auditing => draw_auditing(frame, app, area),
        Screen::Results => draw_results(frame, app, area),
        Screen::AllHosts => draw_all_hosts(frame, app, area),
    }

    if let Some(modal) = app.export_modal.clone() {
        app.logo_placement = None;
        draw_export_modal(frame, &modal, app.theme, area);
    } else if app.show_help {
        app.logo_placement = None;
        draw_help_modal(frame, app.theme, area);
    }
}

/// Draws the outer Level 1 single-line frame (`┌── title ──┐`) with an optional
/// right-aligned status indicator, and returns `(body_inner, footer_inner)`.
fn draw_shell(
    frame: &mut Frame,
    theme: Theme,
    area: Rect,
    left_title: Line<'static>,
    right_title: Option<Line<'static>>,
) -> (Rect, Rect) {
    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(theme.border_style())
        .title_top(left_title);
    if let Some(right) = right_title {
        block = block.title_top(right.alignment(Alignment::Right));
    }

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 3 {
        return (inner, Rect::default());
    }

    let footer_sep_y = inner.y + inner.height - 2;
    let footer_y = inner.y + inner.height - 1;
    draw_h_divider(frame, area, footer_sep_y, theme);

    let body = Rect::new(inner.x, inner.y, inner.width, inner.height - 2);
    let footer = Rect::new(inner.x, footer_y, inner.width, 1);
    (body, footer)
}

fn draw_hero_logo(
    frame: &mut Frame,
    app: &mut App,
    area: Rect,
    max_cols: u16,
    max_rows: u16,
    animate: bool,
) {
    let theme = app.theme;
    let thrust = if animate {
        app.intro_rapier_progress()
    } else {
        1.0
    };
    if app.kitty_graphics && area.height >= 2 {
        let (used_cols, used_rows, x_offset_px, y_offset_px) = kitty_banner_geometry(
            area.width.min(max_cols),
            area.height.min(max_rows),
            app.cell_size_px.0,
            app.cell_size_px.1,
        );
        let mark_x = area.x + area.width.saturating_sub(used_cols) / 2;
        if animate && thrust < 0.999 {
            let src_w = (f64::from(LOGO_WIDTH_PX) * thrust).round() as u32;
            app.logo_placement = Some(LogoPlacement::Thrust {
                x: mark_x,
                y: area.y,
                rows: used_rows,
                x_offset_px,
                y_offset_px,
                src_w: src_w.min(LOGO_WIDTH_PX),
            });
        } else {
            app.logo_placement = Some(LogoPlacement::Static {
                x: mark_x,
                y: area.y,
                rows: used_rows,
                x_offset_px,
                y_offset_px,
            });
        }
    } else {
        frame.render_widget(
            Paragraph::new(fallback_rapier_line(theme, thrust)).alignment(Alignment::Center),
            area,
        );
    }
}

fn brand_title(theme: Theme, suffix: Option<String>) -> Line<'static> {
    let mut spans = vec![
        Span::styled("── ", theme.border_style()),
        Span::styled(
            "flake",
            Style::default()
                .fg(theme.primary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "audit",
            Style::default()
                .fg(theme.brand_white)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(extra) = suffix {
        spans.push(Span::styled(" ── ", theme.border_style()));
        spans.push(Span::styled(extra, Style::default().fg(theme.text)));
    }
    spans.push(Span::raw(" "));
    Line::from(spans)
}

fn draw_setup(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    let shell_alpha = app.intro_shell_alpha();
    let controls_alpha = app.intro_controls_alpha();

    let (body, footer) = if shell_alpha > 0.001 {
        let shell_theme = theme.faded(shell_alpha);
        draw_shell(
            frame,
            shell_theme,
            area,
            brand_title(shell_theme, None),
            None,
        )
    } else {
        let inner = Rect::new(
            area.x.saturating_add(1),
            area.y.saturating_add(1),
            area.width.saturating_sub(2),
            area.height.saturating_sub(2),
        );
        if inner.height < 3 {
            (inner, Rect::default())
        } else {
            (
                Rect::new(inner.x, inner.y, inner.width, inner.height - 2),
                Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1),
            )
        }
    };

    let col_w = body.width.saturating_sub(4).min(64);
    let banner_max_cols = col_w;
    let max_logo_rows: u16 = if body.height < 24 { 4 } else { 6 };
    let show_ascii = body.height >= 16 && col_w >= 39;
    let ascii_h: u16 = if show_ascii { 3 } else { 0 };
    let logo_h = if app.kitty_graphics {
        let (_, used_rows, _, _) = kitty_banner_geometry(
            banner_max_cols,
            max_logo_rows,
            app.cell_size_px.0,
            app.cell_size_px.1,
        );
        used_rows
    } else {
        1
    };
    let has_presets = !app.presets.is_empty();
    let has_error = app.setup_error.is_some();
    let has_hosts = !app.hosts.is_empty() || app.loading_hosts;

    let presets_h = if has_presets { 1 } else { 0 };
    let error_h = if has_error { 2 } else { 0 };
    let hosts_h = if app.loading_hosts {
        2
    } else if !app.hosts.is_empty() {
        let count = u16::try_from(app.hosts.len()).unwrap_or(6);
        count.clamp(1, 8) + 2
    } else {
        0
    };

    let content_h = ascii_h + logo_h + 1 + 3 + presets_h + error_h + hosts_h;
    let top_pad = body.height.saturating_sub(content_h) / 3;
    let col = Rect {
        x: body.x + body.width.saturating_sub(col_w) / 2,
        y: body.y + top_pad,
        width: col_w,
        height: body.height.saturating_sub(top_pad),
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(ascii_h), // blue-white `flakeaudit` ASCII art
            Constraint::Length(logo_h),  // piercing rapier + hexagon
            Constraint::Length(1),       // clean 1-row breathing space below logo
            Constraint::Length(3),       // crisp Mono Level 1 input box
            Constraint::Length(presets_h),
            Constraint::Length(error_h),
            Constraint::Min(hosts_h),
        ])
        .split(col);

    // 1. Blue-white `flakeaudit` ASCII art emerging smoothly above the rapier
    if show_ascii {
        let ascii_lines = ascii_wordmark_lines(theme, app.intro_ascii_progress());
        frame.render_widget(
            Paragraph::new(ascii_lines).alignment(Alignment::Center),
            rows[0],
        );
    }

    // 2. Hero rapier + hexagon logo anchored right at its top resting slot
    //    (zero vertical movement so the UI fades in smoothly beneath it).
    draw_hero_logo(frame, app, rows[1], banner_max_cols, max_logo_rows, true);

    // 3..6. Setup controls smoothly fade in beneath the settling logo
    if controls_alpha > 0.001 {
        let ctrl_theme = theme.faded(controls_alpha);

        // 3. Level 1 single-line flake input panel (anchors cleanly over transparent terminals)
        let input_focused = app.setup_focus == SetupFocus::FlakeInput
            && !app.show_help
            && app.export_modal.is_none();
        let input_border_style = if input_focused {
            Style::default().fg(ctrl_theme.primary)
        } else {
            ctrl_theme.border_style()
        };
        let input_title = Line::from(vec![
            Span::styled("─ ", input_border_style),
            Span::styled(
                "flake",
                if input_focused {
                    Style::default()
                        .fg(ctrl_theme.primary)
                        .add_modifier(Modifier::BOLD)
                } else {
                    ctrl_theme.label_style()
                },
            ),
            Span::raw(" "),
        ]);
        let input_right_title = Line::from(vec![
            Span::raw(" "),
            Span::styled("read-only", Style::default().fg(ctrl_theme.muted)),
            Span::styled(" ─", input_border_style),
        ]);
        let input_block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(input_border_style)
            .title_top(input_title)
            .title_top(input_right_title.alignment(Alignment::Right));
        let inner = input_block.inner(rows[3]);
        frame.render_widget(input_block, rows[3]);

        let prompt_w: u16 = 3; // " ▸ "
        let field_w = inner.width.saturating_sub(prompt_w.saturating_add(1));
        let field_rect = Rect::new(inner.x.saturating_add(prompt_w), inner.y, field_w, 1);

        if inner.height > 0 && inner.width >= prompt_w {
            frame.render_widget(
                Paragraph::new(Span::styled(
                    if input_focused { " ▸ " } else { "   " },
                    Style::default().fg(ctrl_theme.primary),
                )),
                Rect::new(inner.x, inner.y, prompt_w, 1),
            );

            let display_input = if app.flake_input.is_empty() {
                Line::from(Span::styled(
                    "drop folder/flake.nix or type path / github:owner/repo",
                    Style::default().fg(ctrl_theme.muted),
                ))
            } else {
                Line::from(Span::styled(
                    sanitize(&app.flake_input),
                    Style::default().fg(ctrl_theme.text),
                ))
            };

            let field_w_usize = usize::from(field_w.max(1));
            let scroll_x = app
                .flake_cursor
                .saturating_sub(field_w_usize.saturating_sub(1));
            let scroll_x_u16 = u16::try_from(scroll_x).unwrap_or(0);
            frame.render_widget(
                Paragraph::new(display_input).scroll((0, scroll_x_u16)),
                field_rect,
            );

            if input_focused && field_w > 0 && controls_alpha >= 0.92 {
                let offset = u16::try_from(app.flake_cursor.saturating_sub(scroll_x)).unwrap_or(0);
                let cx = field_rect
                    .x
                    .saturating_add(offset.min(field_w.saturating_sub(1)));
                frame.set_cursor_position((cx, field_rect.y));
            }
        }
        app.areas.flake_input = rows[3];

        // 4. Detected local flakes (only shown when local flakes actually exist)
        if has_presets && rows[4].height > 0 {
            let mut x = rows[4].x.saturating_add(1);
            let y = rows[4].y;
            let max_x = rows[4].x.saturating_add(rows[4].width);

            let label = "local  ";
            let lw = u16::try_from(label.len()).unwrap_or(7);
            frame.render_widget(
                Paragraph::new(Span::styled(label, ctrl_theme.label_style())),
                Rect::new(x, y, lw.min(rows[4].width), 1),
            );
            x = x.saturating_add(lw);

            for (i, preset) in app.presets.iter().enumerate() {
                let chip = format!("[{}] {}", i + 1, sanitize(preset));
                let cw = u16::try_from(chip.chars().count()).unwrap_or(0);
                if x.saturating_add(cw) > max_x {
                    break;
                }
                let chip_rect = Rect::new(x, y, cw, 1);
                let is_current = app.flake_input == *preset;
                let style = if is_current {
                    Style::default()
                        .fg(ctrl_theme.primary)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(ctrl_theme.muted)
                };
                frame.render_widget(Paragraph::new(Span::styled(chip, style)), chip_rect);
                app.areas.preset_chips.push((chip_rect, preset.clone()));
                x = x.saturating_add(cw).saturating_add(3);
            }
        }

        // 5. Inline error message (§5.3: symbol + text + red)
        if let Some(error) = &app.setup_error {
            let err = Paragraph::new(Line::from(vec![
                Span::styled("✗ ", Style::default().fg(ctrl_theme.error)),
                Span::styled(sanitize(error), Style::default().fg(ctrl_theme.error)),
            ]))
            .wrap(Wrap { trim: true });
            frame.render_widget(err, rows[5]);
        }

        // 6. Hosts list (clean borderless section with reverse-video selection §7.2)
        if has_hosts && rows[6].height >= 2 {
            if app.loading_hosts {
                let spinner = spinner_frame(app.tick);
                frame.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled(
                            format!("{spinner} "),
                            Style::default().fg(ctrl_theme.primary),
                        ),
                        Span::styled(
                            format!(
                                "loading nixosConfigurations from {}...",
                                sanitize(&app.flake_input)
                            ),
                            ctrl_theme.label_style(),
                        ),
                    ])),
                    Rect::new(rows[6].x, rows[6].y.saturating_add(1), rows[6].width, 1),
                );
            } else {
                let list_focused = app.setup_focus == SetupFocus::HostList;
                let flake_label = app
                    .loaded_flake
                    .as_deref()
                    .map(sanitize)
                    .unwrap_or_default();

                let header_y = rows[6].y.saturating_add(1);
                let header = Line::from(vec![
                    Span::styled(
                        format!("hosts ({})", app.hosts.len()),
                        if list_focused {
                            Style::default()
                                .fg(ctrl_theme.primary)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            ctrl_theme.title_style()
                        },
                    ),
                    Span::styled(format!("  {flake_label}"), ctrl_theme.label_style()),
                ]);
                frame.render_widget(
                    Paragraph::new(header),
                    Rect::new(rows[6].x, header_y, rows[6].width, 1),
                );

                let list_y = header_y.saturating_add(1);
                let list_h = rows[6]
                    .y
                    .saturating_add(rows[6].height)
                    .saturating_sub(list_y);
                if list_h > 0 {
                    let list_rect = Rect::new(rows[6].x, list_y, rows[6].width, list_h);
                    let items: Vec<ListItem> = app
                        .hosts
                        .iter()
                        .map(|h| {
                            ListItem::new(Line::from(Span::styled(
                                format!("  {}", sanitize(h)),
                                Style::default().fg(ctrl_theme.text),
                            )))
                        })
                        .collect();

                    let hl_style = if list_focused {
                        Style::default()
                            .fg(ctrl_theme.primary)
                            .add_modifier(Modifier::REVERSED)
                    } else {
                        Style::default()
                            .fg(ctrl_theme.text)
                            .add_modifier(Modifier::BOLD)
                    };

                    let list = List::new(items)
                        .highlight_style(hl_style)
                        .highlight_symbol("▸");
                    frame.render_stateful_widget(list, list_rect, &mut app.host_state);
                    app.areas.host_list = list_rect;
                }
            }
        }
    }

    if shell_alpha > 0.001 {
        let hints = match app.setup_focus {
            SetupFocus::FlakeInput => vec![
                ("Enter", "load"),
                ("Tab", "hosts"),
                ("Alt+1..9", "local"),
                ("Ctrl+U", "clear"),
                ("?", "help"),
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
                ("↑/↓", "select"),
                ("Enter", "audit"),
                ("a", "audit all"),
                ("f", "flake"),
                ("r", "reload"),
                ("?", "help"),
                ("q", "quit"),
            ],
        };
        draw_footer_with_theme(frame, app, theme.faded(shell_alpha), footer, &hints);
    }
}

fn draw_auditing(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    let subtitle = format!(
        "{} ({})",
        sanitize(&app.active_host),
        sanitize(&app.active_flake)
    );
    let (body, footer) = draw_shell(frame, theme, area, brand_title(theme, Some(subtitle)), None);

    let col_w = body.width.saturating_sub(6).min(56);
    let banner_max_cols = col_w.saturating_sub(6).clamp(24, 48);
    let show_logo = body.height >= 14;
    let max_logo_rows: u16 = 5;
    let logo_h = if !show_logo {
        0
    } else if app.kitty_graphics {
        let (_, used_rows, _, _) = kitty_banner_geometry(
            banner_max_cols,
            max_logo_rows,
            app.cell_size_px.0,
            app.cell_size_px.1,
        );
        used_rows
    } else {
        2
    };
    let block_h = logo_h + if show_logo { 1 } else { 0 } + 5;
    let top = body.y + body.height.saturating_sub(block_h) / 2;
    let x = body.x + body.width.saturating_sub(col_w) / 2;

    if show_logo {
        draw_hero_logo(
            frame,
            app,
            Rect::new(x, top, col_w, logo_h),
            banner_max_cols,
            max_logo_rows,
            false,
        );
    }

    let progress_y = top + logo_h + if show_logo { 1 } else { 0 };
    let spinner = spinner_frame(app.tick);
    let elapsed = app
        .audit_started_at
        .map_or(0, |started| started.elapsed().as_secs());

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!("{spinner} "), Style::default().fg(theme.primary)),
            Span::styled("evaluating ", theme.label_style()),
            Span::styled(sanitize(&app.progress_option), theme.title_style()),
        ])),
        Rect::new(x, progress_y, col_w, 1),
    );

    let ratio = if app.progress_total > 0 {
        (app.progress_completed as f64 / app.progress_total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let label = if app.progress_total > 0 {
        format!(
            " {}/{}  {}s",
            app.progress_completed, app.progress_total, elapsed
        )
    } else {
        format!(" {elapsed}s")
    };
    let gauge = LineGauge::default()
        .filled_style(Style::default().fg(theme.primary))
        .unfilled_style(theme.border_style())
        .line_set(box_line::THICK)
        .ratio(ratio)
        .label(Span::styled(label, theme.label_style()));
    frame.render_widget(gauge, Rect::new(x, progress_y.saturating_add(2), col_w, 1));

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "read-only · --no-write-lock-file",
            theme.label_style(),
        )))
        .alignment(Alignment::Center),
        Rect::new(x, progress_y.saturating_add(4), col_w, 1),
    );

    draw_footer(frame, app, footer, &[("Esc", "cancel"), ("q", "quit")]);
}

fn draw_results(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    let subtitle = format!(
        "{} ({})",
        sanitize(&app.active_host),
        sanitize(&app.active_flake)
    );
    let score = app.score();
    let score_color = match score.grade {
        "A+" | "A" => theme.ok,
        "B" => theme.primary,
        "C" => theme.warn,
        _ => theme.error,
    };
    let verdict_span = match exit_code(&app.findings, app.fail_on) {
        EXIT_OK => Some(Span::styled(
            format!("✓ PASS ({})", app.fail_on.as_str()),
            Style::default().fg(theme.ok).add_modifier(Modifier::BOLD),
        )),
        EXIT_FAILED => Some(Span::styled(
            format!("✗ FAIL ({})", app.fail_on.as_str()),
            Style::default()
                .fg(theme.error)
                .add_modifier(Modifier::BOLD),
        )),
        EXIT_UNCHECKED => Some(Span::styled(
            format!("⚠ UNCHECKED ({})", app.fail_on.as_str()),
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        )),
        _ => None,
    };
    let verdict = verdict_span.map(|v| {
        Line::from(vec![
            Span::raw(" "),
            Span::styled(
                format!("{} {}%", score.grade, score.score),
                Style::default()
                    .fg(score_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · ", theme.label_style()),
            v,
            Span::styled(" ──", theme.border_style()),
        ])
    });

    let (body, footer) = draw_shell(
        frame,
        theme,
        area,
        brand_title(theme, Some(subtitle)),
        verdict,
    );
    if body.height < 4 {
        return;
    }

    // Top 1-row filter/summary strip + 1-row divider (`├───┤`).
    let filter_row = Rect::new(body.x, body.y, body.width, 1);
    let div_y = body.y.saturating_add(1);
    draw_filter_strip(frame, app, filter_row);
    draw_h_divider(frame, area, div_y, theme);

    let panes_area = Rect::new(
        body.x,
        body.y.saturating_add(2),
        body.width,
        body.height.saturating_sub(2),
    );

    // Responsive split (§1.6): side-by-side at >= 88 cols, stacked below.
    if panes_area.width >= 88 {
        let left_w = (panes_area.width * 48 / 100).max(38);
        let sep_x = panes_area.x.saturating_add(left_w);
        let right_x = sep_x.saturating_add(1);
        let right_w = panes_area
            .x
            .saturating_add(panes_area.width)
            .saturating_sub(right_x);

        let left_rect = Rect::new(panes_area.x, panes_area.y, left_w, panes_area.height);
        let right_rect = Rect::new(right_x, panes_area.y, right_w, panes_area.height);

        draw_findings_table(frame, app, left_rect);
        draw_v_divider(frame, sep_x, div_y, area.y + area.height - 3, theme);
        draw_finding_details(frame, app, right_rect);
    } else {
        let top_h = (panes_area.height / 2).max(4);
        let mid_y = panes_area.y.saturating_add(top_h);
        let top_rect = Rect::new(panes_area.x, panes_area.y, panes_area.width, top_h);
        let bot_rect = Rect::new(
            panes_area.x,
            mid_y.saturating_add(1),
            panes_area.width,
            panes_area.height.saturating_sub(top_h + 1),
        );

        draw_findings_table(frame, app, top_rect);
        draw_h_divider(frame, area, mid_y, theme);
        draw_finding_details(frame, app, bot_rect);
    }

    let hints: &[(&str, &str)] = if app.search_active {
        &[
            ("Enter", "apply"),
            ("Ctrl+U", "clear"),
            ("↑/↓", "move"),
            ("Esc", "cancel"),
        ]
    } else {
        &[
            ("↑/↓", "move"),
            ("/", "search"),
            ("y", "copy fix"),
            ("p", "profile"),
            ("1-5", "filter"),
            ("J/K", "scroll"),
            ("s", "threshold"),
            ("r", "rerun"),
            ("e", "export"),
            ("?", "help"),
            ("q", "quit"),
        ]
    };
    draw_footer(frame, app, footer, hints);
}

fn draw_all_hosts(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    let subtitle = format!(
        "{} ({} hosts)",
        sanitize(&app.active_flake),
        app.all_host_reports.len()
    );
    let profile_tag = Line::from(vec![
        Span::raw(" "),
        Span::styled(
            format!(
                "{} · fail-on: {}",
                app.profile.as_str(),
                app.fail_on.as_str()
            ),
            Style::default().fg(theme.primary),
        ),
        Span::styled(" ──", theme.border_style()),
    ]);
    let (body, footer) = draw_shell(
        frame,
        theme,
        area,
        brand_title(theme, Some(subtitle)),
        Some(profile_tag),
    );
    if body.height < 4 {
        return;
    }

    let header_y = body.y;
    let div_y = body.y.saturating_add(1);
    let list_area = Rect::new(
        body.x,
        body.y.saturating_add(2),
        body.width,
        body.height.saturating_sub(2),
    );

    let host_col_w = usize::from(body.width).saturating_sub(42).clamp(12, 28);
    let header_text = format!(
        "  {:<host_col_w$}  {:<8}  {:>4}  {:>4}  {:>4}  {:>4}  STATUS",
        "HOST", "SCORE", "FAIL", "ERR", "PASS", "N/A"
    );
    frame.render_widget(
        Paragraph::new(Span::styled(header_text, theme.label_style())),
        Rect::new(body.x, header_y, body.width, 1),
    );
    draw_h_divider(frame, area, div_y, theme);

    let items: Vec<ListItem> = app
        .all_host_reports
        .iter()
        .map(|report| {
            let counts = count(&report.findings);
            let score = security_score(&report.findings);
            let score_color = match score.grade {
                "A+" | "A" => theme.ok,
                "B" => theme.primary,
                "C" => theme.warn,
                _ => theme.error,
            };
            let (status_sym, status_txt, status_col) =
                match exit_code(&report.findings, app.fail_on) {
                    EXIT_OK => ("✓", "PASS", theme.ok),
                    EXIT_FAILED => ("✗", "FAIL", theme.error),
                    EXIT_UNCHECKED => ("⚠", "UNCHECKED", theme.warn),
                    _ => ("✗", "ERR", theme.error),
                };
            let host_name = truncate_ellipsis(&sanitize(&report.host), host_col_w);
            let score_str = format!("{} {}%", score.grade, score.score);
            ListItem::new(Line::from(vec![
                Span::raw(" "),
                Span::styled(
                    format!("{host_name:<host_col_w$}"),
                    Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    format!("{score_str:<8}"),
                    Style::default()
                        .fg(score_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    format!("{:>4}", counts.fail),
                    if counts.fail > 0 {
                        Style::default().fg(theme.error)
                    } else {
                        theme.label_style()
                    },
                ),
                Span::raw("  "),
                Span::styled(
                    format!("{:>4}", counts.error),
                    if counts.error > 0 {
                        Style::default().fg(theme.warn)
                    } else {
                        theme.label_style()
                    },
                ),
                Span::raw("  "),
                Span::styled(format!("{:>4}", counts.pass), Style::default().fg(theme.ok)),
                Span::raw("  "),
                Span::styled(format!("{:>4}", counts.not_applicable), theme.label_style()),
                Span::raw("  "),
                Span::styled(
                    format!("{status_sym} {status_txt}"),
                    Style::default().fg(status_col).add_modifier(Modifier::BOLD),
                ),
            ]))
        })
        .collect();

    let list = List::new(items)
        .highlight_style(
            Style::default()
                .fg(theme.primary)
                .add_modifier(Modifier::REVERSED),
        )
        .highlight_symbol("▸");
    frame.render_stateful_widget(list, list_area, &mut app.all_hosts_state);
    app.areas.all_hosts_list = list_area;

    draw_footer(
        frame,
        app,
        footer,
        &[
            ("↑/↓", "move"),
            ("Enter", "inspect"),
            ("p", "profile"),
            ("s", "threshold"),
            ("r", "rerun all"),
            ("f", "flake"),
            ("?", "help"),
            ("q", "quit"),
        ],
    );
}

fn draw_filter_strip(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    let counts = app.counts();
    let mut x = area.x.saturating_add(1);
    let max_x = area.x.saturating_add(area.width);

    for filter in Filter::ALL {
        let (sym, n, color) = match filter {
            Filter::All => ("", app.findings.len(), theme.primary),
            Filter::Fail => ("✗ ", counts.fail, theme.error),
            Filter::Error => ("⚠ ", counts.error, theme.warn),
            Filter::Pass => ("✓ ", counts.pass, theme.ok),
            Filter::NotApplicable => ("· ", counts.not_applicable, theme.muted),
        };
        let active = app.filter == filter;
        let label = if active {
            format!("[{sym}{} {n}]", filter.label())
        } else {
            format!(" {sym}{} {n} ", filter.label())
        };
        let w = u16::try_from(label.chars().count()).unwrap_or(0);
        if x.saturating_add(w) > max_x {
            break;
        }
        let style = if active {
            Style::default().fg(color).add_modifier(Modifier::BOLD)
        } else if n == 0 && filter != Filter::All {
            theme.label_style()
        } else {
            Style::default().fg(color)
        };
        let rect = Rect::new(x, area.y, w, 1);
        frame.render_widget(Paragraph::new(Span::styled(label, style)), rect);
        app.areas.filter_tabs.push((rect, filter));
        x = x.saturating_add(w).saturating_add(1);
    }

    if app.search_active || !app.search_query.is_empty() {
        let clean_q = sanitize(&app.search_query);
        let avail = max_x.saturating_sub(x).saturating_sub(1);
        if avail >= 4 {
            let max_chars = usize::from(avail.saturating_sub(2));
            let shown: String = clean_q
                .chars()
                .rev()
                .take(max_chars)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let text_w = u16::try_from(shown.chars().count()).unwrap_or(0);
            let box_w = text_w.saturating_add(2).min(avail);
            let sx = max_x.saturating_sub(box_w).saturating_sub(1);
            let slash_style = if app.search_active {
                Style::default()
                    .fg(theme.primary)
                    .add_modifier(Modifier::BOLD)
            } else {
                theme.label_style()
            };
            let q_style = if app.search_active {
                Style::default().fg(theme.text)
            } else {
                Style::default().fg(theme.primary)
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled("/", slash_style),
                    Span::styled(shown, q_style),
                ])),
                Rect::new(sx, area.y, box_w, 1),
            );
            if app.search_active && !app.show_help && app.export_modal.is_none() {
                let cx = sx.saturating_add(1).saturating_add(text_w);
                if cx < max_x {
                    frame.set_cursor_position((cx, area.y));
                }
            }
        }
    } else {
        let profile_name = app.profile.as_str();
        let meta = format!("{profile_name} · fail-on: {} ", app.fail_on.as_str());
        let mw = u16::try_from(meta.chars().count()).unwrap_or(0);
        if max_x.saturating_sub(x) > mw {
            let rect = Rect::new(max_x.saturating_sub(mw), area.y, mw, 1);
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(profile_name, Style::default().fg(theme.primary)),
                    Span::styled(" · fail-on: ", theme.label_style()),
                    Span::styled(
                        format!("{} ", app.fail_on.as_str()),
                        Style::default()
                            .fg(severity_color(app.fail_on, theme))
                            .add_modifier(Modifier::BOLD),
                    ),
                ])),
                rect,
            );
        } else {
            let threshold = format!("fail-on: {} ", app.fail_on.as_str());
            let tw = u16::try_from(threshold.chars().count()).unwrap_or(0);
            if max_x.saturating_sub(x) > tw {
                let rect = Rect::new(max_x.saturating_sub(tw), area.y, tw, 1);
                frame.render_widget(
                    Paragraph::new(Line::from(vec![
                        Span::styled("fail-on: ", theme.label_style()),
                        Span::styled(
                            format!("{} ", app.fail_on.as_str()),
                            Style::default()
                                .fg(severity_color(app.fail_on, theme))
                                .add_modifier(Modifier::BOLD),
                        ),
                    ])),
                    rect,
                );
            }
        }
    }
}

fn draw_findings_table(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    if area.height < 2 {
        return;
    }

    // Column header + quiet hairline separator (matching Mono table archetype).
    let header_line = Line::from(vec![
        Span::styled("  ST  ", theme.label_style()),
        Span::styled("SEV   ", theme.label_style()),
        Span::styled("RULE        ", theme.label_style()),
        Span::styled("TITLE", theme.label_style()),
    ]);
    frame.render_widget(
        Paragraph::new(header_line),
        Rect::new(area.x, area.y, area.width, 1),
    );
    let rule = "─".repeat(usize::from(area.width));
    frame.render_widget(
        Paragraph::new(Span::styled(rule, theme.border_style())),
        Rect::new(area.x, area.y.saturating_add(1), area.width, 1),
    );

    let list_rect = Rect::new(
        area.x,
        area.y.saturating_add(2),
        area.width,
        area.height.saturating_sub(2),
    );
    app.areas.findings_list = list_rect;

    let filtered = app.filtered_findings();
    if filtered.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "  no findings match this filter",
                theme.label_style(),
            ))),
            list_rect,
        );
        return;
    }

    let title_budget = usize::from(list_rect.width).saturating_sub(25);
    let items: Vec<ListItem> = filtered
        .iter()
        .map(|finding| finding_row(finding, theme, title_budget))
        .collect();

    let list = List::new(items)
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▸");
    frame.render_stateful_widget(list, list_rect, &mut app.finding_state);
}

fn finding_row(finding: &Finding, theme: Theme, title_budget: usize) -> ListItem<'static> {
    let (sym, color) = outcome_symbol(&finding.outcome, theme);
    let sev = severity_short(finding.rule.severity);
    let sev_color = severity_color(finding.rule.severity, theme);
    let title = truncate_ellipsis(&finding.rule.title, title_budget);

    ListItem::new(Line::from(vec![
        Span::raw(" "),
        Span::styled(format!("{sym}   "), Style::default().fg(color)),
        Span::styled(format!("{sev:<5} "), Style::default().fg(sev_color)),
        Span::styled(
            format!("{:<11} ", finding.rule.id),
            Style::default().fg(theme.primary),
        ),
        Span::styled(title, Style::default().fg(theme.text)),
    ]))
}

fn draw_finding_details(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    app.areas.details_pane = area;

    // 1-col left/right breathing room inside the detail pane (§1.2 spacing).
    let inner = Rect::new(
        area.x.saturating_add(2),
        area.y,
        area.width.saturating_sub(3),
        area.height,
    );
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(finding) = app.selected_finding() else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "select a finding to inspect",
                theme.label_style(),
            )),
            inner,
        );
        return;
    };

    let (sym, status_color) = outcome_symbol(&finding.outcome, theme);
    let status_word = match finding.outcome {
        Outcome::Fail(_) => "FAIL",
        Outcome::Error(_) => "ERROR",
        Outcome::Pass => "PASS",
        Outcome::NotApplicable(_) => "N/A",
    };
    let sev_color = severity_color(finding.rule.severity, theme);

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(vec![
            Span::styled(
                format!("{sym} {status_word}"),
                Style::default()
                    .fg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · ", theme.label_style()),
            Span::styled(
                finding.rule.severity.as_str().to_string(),
                Style::default().fg(sev_color),
            ),
            Span::styled(" · ", theme.label_style()),
            Span::styled(
                finding.rule.id.clone(),
                Style::default()
                    .fg(theme.primary)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            finding.rule.title.clone(),
            theme.title_style(),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("option  ", theme.label_style()),
            Span::styled(
                finding.rule.option_path.clone(),
                Style::default().fg(theme.primary),
            ),
        ]),
    ];

    if let Some(cond) = &finding.rule.applies_if {
        lines.push(Line::from(vec![
            Span::styled("when    ", theme.label_style()),
            Span::styled(cond.clone(), Style::default().fg(theme.text)),
        ]));
    }

    if let Some(msg) = outcome_message(&finding.outcome) {
        let heading = match finding.outcome {
            Outcome::Fail(_) => "found",
            Outcome::Error(_) => "error",
            Outcome::NotApplicable(_) => "reason",
            Outcome::Pass => "",
        };
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            heading.to_string(),
            Style::default()
                .fg(status_color)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            sanitize(msg),
            Style::default().fg(theme.text),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("why", theme.label_style())));
    lines.push(Line::from(Span::styled(
        finding.rule.rationale.clone(),
        Style::default().fg(theme.text),
    )));

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("fix", theme.label_style())));
    for fix_line in finding.rule.fix.lines() {
        let code_style = if fix_line.trim_start().starts_with('#') {
            theme.label_style()
        } else {
            Style::default().fg(theme.ok)
        };
        lines.push(Line::from(vec![
            Span::styled("│ ", Style::default().fg(theme.ok)),
            Span::styled(fix_line.to_string(), code_style),
        ]));
    }

    let detail = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(detail, inner);
}

/// Mono §1.4 footer key strip: bold key + dim label, 2+ spaces apart, zero pills.
fn draw_footer(frame: &mut Frame, app: &App, area: Rect, hints: &[(&str, &str)]) {
    draw_footer_with_theme(frame, app, app.theme, area, hints);
}

fn draw_footer_with_theme(
    frame: &mut Frame,
    app: &App,
    theme: Theme,
    area: Rect,
    hints: &[(&str, &str)],
) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    if let Some(toast) = &app.toast {
        let (sym, color) = if toast.is_error {
            ("✗", theme.error)
        } else {
            ("✓", theme.ok)
        };
        let line = Line::from(vec![
            Span::raw(" "),
            Span::styled(format!("{sym} "), Style::default().fg(color)),
            Span::styled(sanitize(&toast.message), Style::default().fg(theme.text)),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    // Reserve space for the final hint (always quit/cancel) so it is never
    // clipped off the right edge on narrower terminals.
    let budget = usize::from(area.width).saturating_sub(2); // 1-col left/right padding
    let hint_width = |(k, l): (&str, &str)| k.chars().count() + 1 + l.chars().count();
    let sep = 2usize;

    let mut chosen: Vec<(&str, &str)> = Vec::new();
    if let Some((&last, rest)) = hints.split_last() {
        let last_w = hint_width(last);
        let mut used = 0usize;
        for &hint in rest {
            let w = hint_width(hint);
            let with_last = if chosen.is_empty() {
                w + sep + last_w
            } else {
                used + sep + w + sep + last_w
            };
            if with_last <= budget {
                used = if chosen.is_empty() { w } else { used + sep + w };
                chosen.push(hint);
            }
        }
        if chosen.is_empty() {
            if last_w <= budget {
                chosen.push(last);
            }
        } else {
            chosen.push(last);
        }
    }

    let mut spans = vec![Span::raw(" ")];
    for (idx, (key, label)) in chosen.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(
            (*key).to_string(),
            Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(format!(" {label}"), theme.label_style()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Level 4 modal (§6.1 double border, §6.4 2×1 shadow, §6.5 dimmed scrim).
fn draw_export_modal(frame: &mut Frame, modal: &ExportModal, theme: Theme, area: Rect) {
    let popup = centered_rect(66, 10, area);
    render_scrim(frame, popup);
    frame.render_widget(Clear, popup);
    render_shadow(frame, popup, area);

    let block = Block::default()
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled("Export Report", theme.title_style()),
            Span::raw(" "),
        ]))
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(theme.primary));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let pad = Rect::new(
        inner.x.saturating_add(2),
        inner.y.saturating_add(1),
        inner.width.saturating_sub(4),
        inner.height.saturating_sub(2),
    );
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(pad);

    let mut fmt_spans = vec![Span::styled("format  ", theme.label_style())];
    for (idx, fmt) in super::app::ExportFormat::ALL.iter().enumerate() {
        if idx > 0 {
            fmt_spans.push(Span::raw(" "));
        }
        let active = modal.format == *fmt;
        let style = if active {
            Style::default()
                .fg(theme.primary)
                .add_modifier(Modifier::BOLD)
        } else {
            theme.label_style()
        };
        let text = if active {
            format!("[{}]", fmt.label())
        } else {
            format!(" {} ", fmt.label())
        };
        fmt_spans.push(Span::styled(text, style));
    }
    fmt_spans.push(Span::styled("  Tab", theme.label_style()));
    frame.render_widget(Paragraph::new(Line::from(fmt_spans)), rows[0]);

    let file_prefix = "file    ▸ ";
    let pw = u16::try_from(file_prefix.chars().count()).unwrap_or(10);
    let input_rect = Rect::new(
        rows[1].x.saturating_add(pw),
        rows[1].y,
        rows[1].width.saturating_sub(pw),
        1,
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("file    ", theme.label_style()),
            Span::styled("▸ ", Style::default().fg(theme.primary)),
        ])),
        Rect::new(rows[1].x, rows[1].y, pw.min(rows[1].width), 1),
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            sanitize(&modal.path),
            Style::default().fg(theme.text),
        )),
        input_rect,
    );
    let rule = "─".repeat(usize::from(rows[1].width));
    frame.render_widget(
        Paragraph::new(Span::styled(rule, Style::default().fg(theme.primary))),
        Rect::new(rows[1].x, rows[1].y.saturating_add(1), rows[1].width, 1),
    );

    if input_rect.width > 0 {
        let offset = u16::try_from(modal.cursor).unwrap_or(0);
        let cx = input_rect
            .x
            .saturating_add(offset.min(input_rect.width.saturating_sub(1)));
        frame.set_cursor_position((cx, input_rect.y));
    }

    if let Some(err) = &modal.error {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("✗ ", Style::default().fg(theme.error)),
                Span::styled(sanitize(err), Style::default().fg(theme.error)),
            ])),
            rows[2],
        );
    }

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Enter", theme.title_style()),
            Span::styled(" save   ", theme.label_style()),
            Span::styled("Tab", theme.title_style()),
            Span::styled(" format   ", theme.label_style()),
            Span::styled("Esc", theme.title_style()),
            Span::styled(" cancel", theme.label_style()),
        ])),
        rows[3],
    );
}

fn draw_help_modal(frame: &mut Frame, theme: Theme, area: Rect) {
    let popup = centered_rect(64, 21, area);
    render_scrim(frame, popup);
    frame.render_widget(Clear, popup);
    render_shadow(frame, popup, area);

    let block = Block::default()
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled("Keyboard Shortcuts", theme.title_style()),
            Span::raw(" "),
        ]))
        .title_alignment(Alignment::Center)
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(theme.primary));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let entries = [
        (
            "Drop / Paste",
            "Drop a folder or flake.nix into the terminal",
        ),
        ("Alt+1..9", "Pick a detected local flake"),
        ("Enter", "Load hosts / audit selected host"),
        ("a", "Audit every host in the flake"),
        ("↑/↓  j/k", "Move selection"),
        ("J/K  PgUp/Dn", "Scroll details"),
        ("/", "Live search rules / options"),
        ("y", "Copy NixOS fix snippet to clipboard"),
        ("1..5  Tab", "Filter All / Fail / Error / Pass / N/A"),
        ("p", "Toggle server / desktop rule profile"),
        ("s", "Cycle --fail-on severity threshold"),
        ("r", "Re-run audit on current host"),
        ("h  /  f", "Switch host / change flake"),
        ("e", "Export report to Markdown or JSON"),
        ("?  Esc  q", "Help / back / quit"),
    ];

    let lines: Vec<Line<'static>> = entries
        .into_iter()
        .map(|(k, desc)| {
            Line::from(vec![
                Span::styled(format!("{k:<15}"), theme.title_style()),
                Span::styled(desc.to_string(), theme.label_style()),
            ])
        })
        .collect();

    let pad = Rect::new(
        inner.x.saturating_add(2),
        inner.y.saturating_add(1),
        inner.width.saturating_sub(4),
        inner.height.saturating_sub(2),
    );
    frame.render_widget(Paragraph::new(lines), pad);
}

/// Draws a horizontal single-line divider connecting cleanly (`├` and `┤`) into
/// the outer shell border.
fn draw_h_divider(frame: &mut Frame, outer: Rect, y: u16, theme: Theme) {
    let buf = frame.buffer_mut();
    let style = theme.border_style();
    let left_x = outer.x;
    let right_x = outer.x + outer.width.saturating_sub(1);
    for x in left_x..=right_x {
        if let Some(cell) = buf.cell_mut((x, y)) {
            let sym = if x == left_x {
                "├"
            } else if x == right_x {
                "┤"
            } else {
                "─"
            };
            cell.set_symbol(sym).set_style(style);
        }
    }
}

/// Draws a vertical single-line divider with clean `┬` and `┴` junctions.
fn draw_v_divider(frame: &mut Frame, x: u16, top_y: u16, bottom_y: u16, theme: Theme) {
    let buf = frame.buffer_mut();
    let style = theme.border_style();
    for y in top_y..=bottom_y {
        if let Some(cell) = buf.cell_mut((x, y)) {
            let sym = if y == top_y {
                "┬"
            } else if y == bottom_y {
                "┴"
            } else {
                "│"
            };
            cell.set_symbol(sym).set_style(style);
        }
    }
}

/// Mono §6.5 scrim: dims all cells outside a Level 4 modal while preserving
/// their underlying characters.
fn render_scrim(frame: &mut Frame, modal_area: Rect) {
    let scrim = Style::default().add_modifier(Modifier::DIM);
    let buf = frame.buffer_mut();
    let area = buf.area;
    for y in area.y..area.y + area.height {
        for x in area.x..area.x + area.width {
            if !modal_area.contains((x, y).into()) {
                if let Some(cell) = buf.cell_mut((x, y)) {
                    cell.set_style(scrim);
                }
            }
        }
    }
}

/// Mono §6.4 drop shadow: 2-column × 1-row offset below and to the right.
fn render_shadow(frame: &mut Frame, modal_area: Rect, bounds: Rect) {
    let shadow_style = Style::default()
        .fg(Color::DarkGray)
        .add_modifier(Modifier::DIM);
    let buf = frame.buffer_mut();
    let max_x = bounds.x + bounds.width;
    let max_y = bounds.y + bounds.height;

    let right_x = modal_area.x + modal_area.width;
    for dy in 1..=modal_area.height {
        let y = modal_area.y + dy;
        if y >= max_y {
            break;
        }
        for dx in 0..2 {
            let x = right_x + dx;
            if x < max_x {
                if let Some(cell) = buf.cell_mut((x, y)) {
                    cell.set_symbol("░").set_style(shadow_style);
                }
            }
        }
    }

    let bottom_y = modal_area.y + modal_area.height;
    if bottom_y < max_y {
        for dx in 2..modal_area.width {
            let x = modal_area.x + dx;
            if x < max_x {
                if let Some(cell) = buf.cell_mut((x, bottom_y)) {
                    cell.set_symbol("░").set_style(shadow_style);
                }
            }
        }
    }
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

fn outcome_symbol(outcome: &Outcome, theme: Theme) -> (&'static str, Color) {
    match outcome {
        Outcome::Fail(_) => ("✗", theme.error),
        Outcome::Error(_) => ("⚠", theme.warn),
        Outcome::Pass => ("✓", theme.ok),
        Outcome::NotApplicable(_) => ("·", theme.muted),
    }
}

fn severity_color(severity: Severity, theme: Theme) -> Color {
    match severity {
        Severity::Critical => theme.error,
        Severity::High => theme.warn,
        Severity::Medium => theme.info,
        Severity::Low => theme.muted,
    }
}

fn severity_short(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "crit",
        Severity::High => "high",
        Severity::Medium => "med",
        Severity::Low => "low",
    }
}

fn truncate_ellipsis(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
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
    fn setup_screen_renders_mono_frame_logo_and_input() {
        let mut app = App::new(None, None, Severity::Low);

        // Initial frame plays the clean fullscreen splash without UI chrome.
        let splash = render_to_string(&mut app, 100, 32);
        assert!(!splash.contains("┌──"));
        assert!(!splash.contains("read-only"));

        // Settled Setup screen renders the full Mono frame, wordmark, and input.
        app.intro_done = true;
        let wide = render_to_string(&mut app, 100, 32);
        assert!(wide.contains("┌──"));
        assert!(wide.contains("flakeaudit"));
        assert!(wide.contains("flake"));
        assert!(wide.contains("├──"));

        // Minimum viable 80x24 (§1.5) and compact 40x14 must not panic.
        let min_viable = render_to_string(&mut app, 80, 24);
        assert!(min_viable.contains("flake"));
        let tiny = render_to_string(&mut app, 40, 14);
        assert!(tiny.contains("flake"));
    }

    #[test]
    fn auditing_results_and_level4_modals_render_cleanly() {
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
        assert!(auditing.contains("evaluating"));
        assert!(auditing.contains("3/16"));

        app.screen = Screen::Results;
        let results_wide = render_to_string(&mut app, 120, 32);
        assert!(results_wide.contains("┬"));
        assert!(results_wide.contains("┴"));
        assert!(results_wide.contains("EX-005"));
        assert!(results_wide.contains("why"));
        assert!(results_wide.contains("fix"));

        let results_narrow = render_to_string(&mut app, 76, 28);
        assert!(results_narrow.contains("EX-005"));
        assert!(results_narrow.contains("q quit"));

        let results_98 = render_to_string(&mut app, 98, 28);
        assert!(results_98.contains("q quit"));

        app.export_modal = Some(ExportModal::new("example-host"));
        let export = render_to_string(&mut app, 100, 30);
        assert!(export.contains("╔"));
        assert!(export.contains("Export Report"));
        assert!(export.contains("░"));

        app.export_modal = None;
        app.show_help = true;
        let help = render_to_string(&mut app, 100, 30);
        assert!(help.contains("╔"));
        assert!(help.contains("Keyboard Shortcuts"));
    }
}

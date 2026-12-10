//! Monospace Design TUI theme, color-capability detection (§5.6), smooth
//! blue-white `flakeaudit` ASCII art, and Kitty Graphics Protocol rendering
//! for the animated rapier-and-hexagon logo.

use std::io::{self, Write};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// Embedded transparent PNGs (`960×165`, same coordinate space for pixel-exact
/// alignment between the animated layers and the resting composited mark).
const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");
const HEX_PNG: &[u8] = include_bytes!("../../assets/hex.png");
const RAPIER_PNG: &[u8] = include_bytes!("../../assets/rapier.png");

pub const LOGO_WIDTH_PX: u32 = 960;
pub const LOGO_HEIGHT_PX: u32 = 165;

/// Kitty image IDs (each uses placement `p=1`).
const KITTY_LOGO_ID: u32 = 4242;
const KITTY_HEX_ID: u32 = 4243;
const KITTY_RAPIER_ID: u32 = 4244;
const KITTY_PLACEMENT_ID: u32 = 1;

/// 3-line Mono box-drawing ASCII art for `flakeaudit` (37 chars wide).
/// Columns `0..ASCII_SPLIT` are `flake` (brand blue); `ASCII_SPLIT..` are `audit` (off-white).
const ASCII_ART: [&str; 3] = [
    "┏━╸ ╻   ┏━┓ ╻┏╸ ┏━╸ ┏━┓ ╻ ╻ ╺┳┓ ╻ ╺┳╸",
    "┣╸  ┃   ┣━┫ ┣┻┓ ┣╸  ┣━┫ ┃ ┃  ┃┃ ┃  ┃ ",
    "╹   ┗━╸ ╹ ╹ ╹ ╹ ┗━╸ ╹ ╹ ┗━┛ ╺┻┛ ╹  ╹ ",
];
const ASCII_WIDTH: usize = 37;
const ASCII_SPLIT: usize = 20;

/// Detected terminal color tier (Monospace Design TUI §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorCapability {
    TrueColor,
    Color256,
    Color16,
    Monochrome,
}

impl ColorCapability {
    pub fn detect() -> Self {
        if std::env::var_os("NO_COLOR").is_some() {
            return Self::Monochrome;
        }
        if let Ok(term) = std::env::var("TERM") {
            if term == "dumb" {
                return Self::Monochrome;
            }
        }
        if let Ok(ct) = std::env::var("COLORTERM") {
            let lower = ct.to_ascii_lowercase();
            if lower.contains("truecolor") || lower.contains("24bit") {
                return Self::TrueColor;
            }
        }
        if let Ok(term) = std::env::var("TERM") {
            if term.contains("256color") {
                return Self::Color256;
            }
        }
        Self::Color16
    }
}

/// Semantic color tokens (Monospace Design TUI §5.1 & §5.2).
///
/// Uses `Color::Reset` for the canvas so the TUI blends seamlessly with the
/// user's own terminal background rather than painting opaque boxes.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub primary: Color,
    pub brand_white: Color,
    pub border: Color,
    pub text: Color,
    pub muted: Color,
    pub ok: Color,
    pub error: Color,
    pub warn: Color,
    pub info: Color,
}

impl Theme {
    pub fn for_capability(cap: ColorCapability) -> Self {
        match cap {
            ColorCapability::TrueColor => Self {
                primary: Color::Rgb(0x7E, 0xBA, 0xE4),     // brand blue #7EBAE4
                brand_white: Color::Rgb(0xE5, 0xE9, 0xF0), // brand off-white #E5E9F0
                border: Color::Rgb(0x3B, 0x42, 0x52),      // quiet hairline
                text: Color::Reset,
                muted: Color::Rgb(0x7C, 0x86, 0x9A),
                ok: Color::Rgb(0xA3, 0xBE, 0x8C),
                error: Color::Rgb(0xE0, 0x6C, 0x75),
                warn: Color::Rgb(0xEB, 0xCB, 0x8B),
                info: Color::Rgb(0xC6, 0x78, 0xDD),
            },
            ColorCapability::Color256 => Self {
                primary: Color::Indexed(110),
                brand_white: Color::Indexed(254),
                border: Color::Indexed(238),
                text: Color::Reset,
                muted: Color::Indexed(244),
                ok: Color::Indexed(108),
                error: Color::Indexed(167),
                warn: Color::Indexed(179),
                info: Color::Indexed(176),
            },
            ColorCapability::Color16 => Self {
                primary: Color::Cyan,
                brand_white: Color::White,
                border: Color::DarkGray,
                text: Color::Reset,
                muted: Color::DarkGray,
                ok: Color::Green,
                error: Color::Red,
                warn: Color::Yellow,
                info: Color::Magenta,
            },
            ColorCapability::Monochrome => Self {
                primary: Color::Reset,
                brand_white: Color::Reset,
                border: Color::Reset,
                text: Color::Reset,
                muted: Color::Reset,
                ok: Color::Reset,
                error: Color::Reset,
                warn: Color::Reset,
                info: Color::Reset,
            },
        }
    }

    pub fn detect() -> Self {
        Self::for_capability(ColorCapability::detect())
    }

    pub fn border_style(self) -> Style {
        Style::default().fg(self.border)
    }

    pub fn title_style(self) -> Style {
        Style::default().fg(self.text).add_modifier(Modifier::BOLD)
    }

    pub fn label_style(self) -> Style {
        Style::default().fg(self.muted).add_modifier(Modifier::DIM)
    }
}

/// Renders the 3-line blue-white `flakeaudit` ASCII art with a smooth
/// left-to-right reveal (`progress` in `0.0..=1.0`, `1.0` = fully revealed).
pub fn ascii_wordmark_lines(theme: Theme, progress: f64) -> Vec<Line<'static>> {
    let p = progress.clamp(0.0, 1.0);
    let fully_done = p >= 0.999;
    let head = p * (ASCII_WIDTH as f64 + 6.0);

    let mut lines = Vec::with_capacity(ASCII_ART.len());
    for row in ASCII_ART {
        let mut spans = Vec::with_capacity(ASCII_WIDTH);
        for (col, ch) in row.chars().enumerate() {
            let is_flake = col < ASCII_SPLIT;
            let full_color = if is_flake {
                theme.primary
            } else {
                theme.brand_white
            };

            if ch == ' ' {
                spans.push(Span::raw(" "));
                continue;
            }

            if fully_done {
                spans.push(Span::styled(
                    ch.to_string(),
                    Style::default().fg(full_color).add_modifier(Modifier::BOLD),
                ));
                continue;
            }

            let dist = head - col as f64;
            if dist <= 0.0 {
                spans.push(Span::raw(" "));
            } else if dist < 2.0 {
                spans.push(Span::styled(
                    ch.to_string(),
                    Style::default()
                        .fg(theme.border)
                        .add_modifier(Modifier::DIM),
                ));
            } else if dist < 4.5 {
                spans.push(Span::styled(
                    ch.to_string(),
                    Style::default().fg(full_color),
                ));
            } else {
                spans.push(Span::styled(
                    ch.to_string(),
                    Style::default().fg(full_color).add_modifier(Modifier::BOLD),
                ));
            }
        }
        lines.push(Line::from(spans));
    }
    lines
}

/// Minimalist non-Kitty rapier+hexagon underline shown below the ASCII art when
/// Kitty Graphics Protocol is unavailable, animated by `thrust` (`0.0..=1.0`).
pub fn fallback_rapier_line(theme: Theme, thrust: f64) -> Line<'static> {
    let total_blade = 28usize;
    let shown = ((total_blade as f64) * thrust.clamp(0.0, 1.0)).round() as usize;
    let pad = total_blade.saturating_sub(shown);
    let blade = "━".repeat(shown.saturating_sub(2));
    let hilt = if shown >= 2 { "═╋" } else { "" };
    let tip = if shown >= total_blade { "━" } else { " " };
    let left_gap = " ".repeat(pad);

    Line::from(vec![
        Span::raw(left_gap),
        Span::styled(
            format!("{hilt}{blade}"),
            Style::default().fg(theme.brand_white),
        ),
        Span::styled(
            "⬡",
            Style::default()
                .fg(theme.primary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(tip.to_string(), Style::default().fg(theme.brand_white)),
    ])
}

/// Desired Kitty Graphics state for the current frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoPlacement {
    /// Resting composited `logo.png` (interlocked rapier + hexagon).
    Static {
        x: u16,
        y: u16,
        cols: Option<u16>,
        rows: Option<u16>,
        x_offset_px: u16,
    },
    /// Animated intro: stationary hexagon (`z=0`) + thrusting rapier (`z=1`)
    /// cropped to its leading `rapier_cols` columns (`1..=full_cols`).
    Thrust {
        x: u16,
        y: u16,
        full_cols: u16,
        rapier_cols: u16,
        x_offset_px: u16,
        hex_cols: Option<u16>,
        hex_rows: Option<u16>,
    },
}

/// Returns `true` when the terminal is known to support the Kitty Graphics
/// Protocol directly (and is not wrapped in tmux/screen).
pub fn supports_kitty_graphics() -> bool {
    if std::env::var_os("TMUX").is_some() || std::env::var_os("STY").is_some() {
        return false;
    }
    if let Ok(term) = std::env::var("TERM") {
        if term == "dumb" {
            return false;
        }
        if term == "xterm-kitty" || term == "xterm-ghostty" {
            return true;
        }
    }
    if std::env::var_os("KITTY_WINDOW_ID").is_some() {
        return true;
    }
    if let Ok(program) = std::env::var("TERM_PROGRAM") {
        let lower = program.to_ascii_lowercase();
        if lower == "ghostty" || lower == "wezterm" {
            return true;
        }
    }
    false
}

/// Fits the embedded banner PNG inside `max_cols × max_rows` while keeping
/// its exact `LOGO_WIDTH_PX : LOGO_HEIGHT_PX` aspect ratio.
///
/// Returns `(used_cols, used_rows, x_offset_px, cols_param, rows_param)`.
pub fn kitty_banner_geometry(
    max_cols: u16,
    max_rows: u16,
    cell_w_px: f64,
    cell_h_px: f64,
) -> (u16, u16, u16, Option<u16>, Option<u16>) {
    let max_cols = max_cols.max(1);
    let max_rows = max_rows.max(1);
    let aspect = f64::from(LOGO_WIDTH_PX) / f64::from(LOGO_HEIGHT_PX);
    let max_w_px = f64::from(max_cols) * cell_w_px;
    let max_h_px = f64::from(max_rows) * cell_h_px;

    if max_w_px / max_h_px >= aspect {
        let target_w_px = max_h_px * aspect;
        let used_cols = (target_w_px / cell_w_px).ceil().max(1.0) as u16;
        let container_w_px = f64::from(used_cols) * cell_w_px;
        let x_off = ((container_w_px - target_w_px) / 2.0).max(0.0).round() as u16;
        (used_cols, max_rows, x_off, None, Some(max_rows))
    } else {
        let target_h_px = max_w_px / aspect;
        let used_rows = (target_h_px / cell_h_px).ceil().max(1.0) as u16;
        (max_cols, used_rows, 0, Some(max_cols), None)
    }
}

/// Transmits the composited logo plus the separate hexagon and rapier sprites
/// to Kitty once at startup (without displaying them yet).
pub fn kitty_transmit_logo(out: &mut impl Write) -> io::Result<()> {
    transmit_png(out, KITTY_LOGO_ID, LOGO_PNG)?;
    transmit_png(out, KITTY_HEX_ID, HEX_PNG)?;
    transmit_png(out, KITTY_RAPIER_ID, RAPIER_PNG)?;
    out.flush()
}

fn transmit_png(out: &mut impl Write, image_id: u32, png: &[u8]) -> io::Result<()> {
    let encoded = base64_encode(png);
    const CHUNK_SIZE: usize = 4096;
    let bytes = encoded.as_bytes();
    let total_chunks = bytes.len().div_ceil(CHUNK_SIZE);

    for (idx, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
        let more = if idx + 1 < total_chunks { 1 } else { 0 };
        let payload = std::str::from_utf8(chunk).unwrap_or("");
        if idx == 0 {
            write!(
                out,
                "\x1b_Ga=t,f=100,i={image_id},q=2,m={more};{payload}\x1b\\"
            )?;
        } else {
            write!(out, "\x1b_Gm={more};{payload}\x1b\\")?;
        }
    }
    Ok(())
}

/// Applies the desired Kitty Graphics placement (or hides all sprites if `None`),
/// preserving the terminal's current cursor position.
pub fn kitty_apply_placement(
    out: &mut impl Write,
    prev: Option<LogoPlacement>,
    next: Option<LogoPlacement>,
) -> io::Result<()> {
    match next {
        None => kitty_hide_all(out),
        Some(LogoPlacement::Static {
            x,
            y,
            cols,
            rows,
            x_offset_px,
        }) => {
            if matches!(prev, Some(LogoPlacement::Thrust { .. })) {
                hide_sprite(out, KITTY_HEX_ID)?;
                hide_sprite(out, KITTY_RAPIER_ID)?;
            }
            place_sprite(out, KITTY_LOGO_ID, x, y, cols, rows, x_offset_px, None, 0)?;
            out.flush()
        }
        Some(LogoPlacement::Thrust {
            x,
            y,
            full_cols,
            rapier_cols,
            x_offset_px,
            hex_cols,
            hex_rows,
        }) => {
            if matches!(prev, Some(LogoPlacement::Static { .. })) {
                hide_sprite(out, KITTY_LOGO_ID)?;
            }
            // Place stationary hexagon only when entering Thrust or when its rect moved.
            let hex_unchanged = matches!(
                prev,
                Some(LogoPlacement::Thrust {
                    x: px,
                    y: py,
                    x_offset_px: pxo,
                    hex_cols: phc,
                    hex_rows: phr,
                    ..
                }) if px == x && py == y && pxo == x_offset_px && phc == hex_cols && phr == hex_rows
            );
            if !hex_unchanged {
                place_sprite(
                    out,
                    KITTY_HEX_ID,
                    x,
                    y,
                    hex_cols,
                    hex_rows,
                    x_offset_px,
                    None,
                    0,
                )?;
            }
            if rapier_cols == 0 {
                hide_sprite(out, KITTY_RAPIER_ID)?;
            } else {
                let full_c = u32::from(full_cols.max(1));
                let cur_c = u32::from(rapier_cols.min(full_cols));
                let src_w = ((LOGO_WIDTH_PX * cur_c + full_c / 2) / full_c).clamp(1, LOGO_WIDTH_PX);
                let src_x = LOGO_WIDTH_PX - src_w;
                let (r_cols, r_rows) = if hex_rows.is_some() {
                    (None, hex_rows)
                } else {
                    (Some(rapier_cols), None)
                };
                place_sprite(
                    out,
                    KITTY_RAPIER_ID,
                    x,
                    y,
                    r_cols,
                    r_rows,
                    x_offset_px,
                    Some((src_x, src_w)),
                    1,
                )?;
            }
            out.flush()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn place_sprite(
    out: &mut impl Write,
    image_id: u32,
    x: u16,
    y: u16,
    cols: Option<u16>,
    rows: Option<u16>,
    x_offset_px: u16,
    src_crop: Option<(u32, u32)>,
    z_index: i32,
) -> io::Result<()> {
    let row_1 = y.saturating_add(1);
    let col_1 = x.saturating_add(1);
    write!(
        out,
        "\x1b7\x1b[{row_1};{col_1}H\x1b_Ga=p,i={image_id},p={KITTY_PLACEMENT_ID}"
    )?;
    if let Some((src_x, src_w)) = src_crop {
        write!(out, ",x={src_x},y=0,w={src_w},h={LOGO_HEIGHT_PX}")?;
    }
    if let Some(c) = cols {
        write!(out, ",c={c}")?;
    }
    if let Some(r) = rows {
        write!(out, ",r={r}")?;
    }
    if x_offset_px > 0 {
        write!(out, ",X={x_offset_px}")?;
    }
    if z_index != 0 {
        write!(out, ",z={z_index}")?;
    }
    write!(out, ",C=1,q=2\x1b\\\x1b8")
}

fn hide_sprite(out: &mut impl Write, image_id: u32) -> io::Result<()> {
    write!(
        out,
        "\x1b_Ga=d,d=i,i={image_id},p={KITTY_PLACEMENT_ID},q=2\x1b\\"
    )
}

/// Hides all logo placements while keeping the images cached in Kitty.
pub fn kitty_hide_all(out: &mut impl Write) -> io::Result<()> {
    hide_sprite(out, KITTY_LOGO_ID)?;
    hide_sprite(out, KITTY_HEX_ID)?;
    hide_sprite(out, KITTY_RAPIER_ID)?;
    out.flush()
}

/// Deletes all placements and cached image data from Kitty on exit.
pub fn kitty_delete_logo(out: &mut impl Write) -> io::Result<()> {
    for id in [KITTY_LOGO_ID, KITTY_HEX_ID, KITTY_RAPIER_ID] {
        write!(out, "\x1b_Ga=d,d=I,i={id},q=2\x1b\\")?;
    }
    out.flush()
}

/// Minimal RFC 4648 base64 encoder (avoids adding an extra crate dependency).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_sprites_are_valid_pngs() {
        for png in [LOGO_PNG, HEX_PNG, RAPIER_PNG] {
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
            assert!(png.len() > 1000);
        }
    }

    #[test]
    fn ascii_wordmark_reveals_smoothly_in_blue_and_white() {
        let theme = Theme::for_capability(ColorCapability::TrueColor);
        let hidden = ascii_wordmark_lines(theme, 0.0);
        assert_eq!(hidden.len(), 3);
        let hidden_text: String = hidden[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(hidden_text.trim().is_empty());

        let full = ascii_wordmark_lines(theme, 1.0);
        let mut saw_blue = false;
        let mut saw_white = false;
        for span in &full[0].spans {
            if span.style.fg == Some(theme.primary) {
                saw_blue = true;
            }
            if span.style.fg == Some(theme.brand_white) {
                saw_white = true;
            }
        }
        assert!(saw_blue);
        assert!(saw_white);
    }

    #[test]
    fn monochrome_theme_uses_only_reset_colors() {
        let theme = Theme::for_capability(ColorCapability::Monochrome);
        assert_eq!(theme.primary, Color::Reset);
        assert_eq!(theme.error, Color::Reset);
        assert_eq!(theme.ok, Color::Reset);
    }

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn kitty_banner_geometry_respects_bounds_and_aspect_ratio() {
        let (cols, rows, x_off, c_param, r_param) = kitty_banner_geometry(60, 10, 9.0, 17.0);
        assert_eq!(cols, 60);
        assert_eq!(rows, 6);
        assert_eq!(x_off, 0);
        assert_eq!(c_param, Some(60));
        assert_eq!(r_param, None);

        let (cols, rows, _, c_param, r_param) = kitty_banner_geometry(120, 3, 9.0, 17.0);
        assert_eq!(rows, 3);
        assert!(cols <= 35);
        assert_eq!(c_param, None);
        assert_eq!(r_param, Some(3));
    }

    #[test]
    fn kitty_apply_placement_emits_thrust_and_static_transitions() {
        let mut buf = Vec::new();
        let thrust = LogoPlacement::Thrust {
            x: 10,
            y: 3,
            full_cols: 60,
            rapier_cols: 30,
            x_offset_px: 0,
            hex_cols: Some(60),
            hex_rows: None,
        };
        kitty_apply_placement(&mut buf, None, Some(thrust)).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("i=4243"));
        assert!(text.contains("i=4244"));
        assert!(text.contains("x=480,y=0,w=480,h=165"));
        assert!(text.contains("c=30"));
        assert!(text.contains("z=1"));

        let mut buf2 = Vec::new();
        let settled = LogoPlacement::Static {
            x: 10,
            y: 3,
            cols: Some(60),
            rows: None,
            x_offset_px: 0,
        };
        kitty_apply_placement(&mut buf2, Some(thrust), Some(settled)).unwrap();
        let text2 = String::from_utf8(buf2).unwrap();
        assert!(text2.contains("a=d,d=i,i=4243"));
        assert!(text2.contains("a=d,d=i,i=4244"));
        assert!(text2.contains("a=p,i=4242,p=1,c=60,C=1,q=2"));
    }
}

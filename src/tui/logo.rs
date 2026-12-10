//! Monospace Design TUI theme, color-capability detection (§5.6), and
//! embedded PNG logo rendering via the Kitty Graphics Protocol (with a clean
//! minimalist text fallback for non-Kitty terminals).

use std::io::{self, Write};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// Embedded transparent PNG logo (`assets/logo.png`, 960×207).
const LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");
pub const LOGO_WIDTH_PX: u32 = 960;
pub const LOGO_HEIGHT_PX: u32 = 207;

/// Image and placement IDs reserved for the flakeaudit logo in the Kitty
/// Graphics Protocol.
const KITTY_IMAGE_ID: u32 = 4242;
const KITTY_PLACEMENT_ID: u32 = 1;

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

/// Screen-space placement for the Kitty-protocol logo.
///
/// Only one of `cols` or `rows` is set so Kitty preserves the exact native
/// PNG aspect ratio with zero distortion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoPlacement {
    pub x: u16,
    pub y: u16,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub x_offset_px: u16,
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
        // Height-limited: fix `r = max_rows` and compute centered columns.
        let target_w_px = max_h_px * aspect;
        let used_cols = (target_w_px / cell_w_px).ceil().max(1.0) as u16;
        let container_w_px = f64::from(used_cols) * cell_w_px;
        let x_off = ((container_w_px - target_w_px) / 2.0).max(0.0).round() as u16;
        (used_cols, max_rows, x_off, None, Some(max_rows))
    } else {
        // Width-limited: fix `c = max_cols` and compute needed rows.
        let target_h_px = max_w_px / aspect;
        let used_rows = (target_h_px / cell_h_px).ceil().max(1.0) as u16;
        (max_cols, used_rows, 0, Some(max_cols), None)
    }
}

/// Transmits `assets/logo.png` (`f=100`, native PNG) to Kitty once without
/// displaying it yet.
pub fn kitty_transmit_logo(out: &mut impl Write) -> io::Result<()> {
    let encoded = base64_encode(LOGO_PNG);
    const CHUNK_SIZE: usize = 4096;
    let bytes = encoded.as_bytes();
    let total_chunks = bytes.len().div_ceil(CHUNK_SIZE);

    for (idx, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
        let more = if idx + 1 < total_chunks { 1 } else { 0 };
        let payload = std::str::from_utf8(chunk).unwrap_or("");
        if idx == 0 {
            write!(
                out,
                "\x1b_Ga=t,f=100,i={KITTY_IMAGE_ID},q=2,m={more};{payload}\x1b\\"
            )?;
        } else {
            write!(out, "\x1b_Gm={more};{payload}\x1b\\")?;
        }
    }
    out.flush()
}

/// Places (or atomically moves/resizes) the cached logo at `placement`,
/// preserving the terminal's current cursor position.
pub fn kitty_place_logo(out: &mut impl Write, placement: LogoPlacement) -> io::Result<()> {
    let row_1 = placement.y.saturating_add(1);
    let col_1 = placement.x.saturating_add(1);
    write!(
        out,
        "\x1b7\x1b[{row_1};{col_1}H\x1b_Ga=p,i={KITTY_IMAGE_ID},p={KITTY_PLACEMENT_ID}"
    )?;
    if let Some(cols) = placement.cols {
        write!(out, ",c={cols}")?;
    }
    if let Some(rows) = placement.rows {
        write!(out, ",r={rows}")?;
    }
    if placement.x_offset_px > 0 {
        write!(out, ",X={}", placement.x_offset_px)?;
    }
    write!(out, ",C=1,q=2\x1b\\\x1b8")?;
    out.flush()
}

/// Hides the active logo placement while keeping the image cached in Kitty.
pub fn kitty_hide_logo(out: &mut impl Write) -> io::Result<()> {
    write!(
        out,
        "\x1b_Ga=d,d=i,i={KITTY_IMAGE_ID},p={KITTY_PLACEMENT_ID},q=2\x1b\\"
    )?;
    out.flush()
}

/// Deletes both the placement and cached image data from Kitty on exit.
pub fn kitty_delete_logo(out: &mut impl Write) -> io::Result<()> {
    write!(out, "\x1b_Ga=d,d=I,i={KITTY_IMAGE_ID},q=2\x1b\\")?;
    out.flush()
}

/// Minimalist text fallback for terminals without Kitty Graphics Protocol.
pub fn fallback_logo_lines(theme: Theme) -> Vec<Line<'static>> {
    vec![
        Line::from(vec![
            Span::styled(
                "f l a k e ",
                Style::default()
                    .fg(theme.primary)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "a u d i t",
                Style::default()
                    .fg(theme.brand_white)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "═╋━━━━━━━━━━━━━━━━━━━━━━",
                Style::default().fg(theme.brand_white),
            ),
            Span::styled(
                "⬡",
                Style::default()
                    .fg(theme.primary)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("━", Style::default().fg(theme.brand_white)),
        ]),
    ]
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
    fn embedded_logo_is_a_valid_png() {
        assert!(LOGO_PNG.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(LOGO_PNG.len() > 1000);
    }

    #[test]
    fn fallback_logo_contains_wordmark() {
        let theme = Theme::for_capability(ColorCapability::TrueColor);
        let lines = fallback_logo_lines(theme);
        let first: String = lines[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(first, "f l a k e a u d i t");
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
        // Width-limited: 60 cols x 9px = 540px wide -> ~116px tall -> 7 rows at 17px/row.
        let (cols, rows, x_off, c_param, r_param) = kitty_banner_geometry(60, 10, 9.0, 17.0);
        assert_eq!(cols, 60);
        assert_eq!(rows, 7);
        assert_eq!(x_off, 0);
        assert_eq!(c_param, Some(60));
        assert_eq!(r_param, None);

        // Height-limited: 120 cols x 4 rows -> 4 * 17 = 68px tall -> ~315px wide -> 36 cols.
        let (cols, rows, _, c_param, r_param) = kitty_banner_geometry(120, 4, 9.0, 17.0);
        assert_eq!(rows, 4);
        assert!(cols <= 40);
        assert_eq!(c_param, None);
        assert_eq!(r_param, Some(4));
    }

    #[test]
    fn kitty_place_emits_quiet_escape_with_single_dimension() {
        let mut buf = Vec::new();
        kitty_place_logo(
            &mut buf,
            LogoPlacement {
                x: 10,
                y: 3,
                cols: Some(60),
                rows: None,
                x_offset_px: 0,
            },
        )
        .unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("\x1b[4;11H"));
        assert!(text.contains("a=p,i=4242,p=1,c=60,C=1,q=2"));
    }
}

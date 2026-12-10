//! Monospace Design TUI theme, color-capability detection (§5.6), and exact
//! rasterizer for the flakeaudit SVG logo.
//!
//! Renders the geometric mark (blue left wing `#7EBAE4`, off-white center bar
//! and right wing `#E5E9F0`) on the terminal's native canvas (`Color::Reset`)
//! using Unicode half-blocks (`▀`, `▄`, `█`).

use std::io::{self, Write};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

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
                primary: Color::Rgb(0x7E, 0xBA, 0xE4),     // exact SVG #7EBAE4
                brand_white: Color::Rgb(0xE5, 0xE9, 0xF0), // exact SVG #E5E9F0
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

// Rounded hexagon mark coordinates (viewBox 0 0 256 256, centered at 128, 112).
// Tight bounding box: x in [60, 196] (width 136), y in [40, 184] (height 144),
// ratio 0.944 for a balanced, softly rounded silhouette.
const MARK_X0: f64 = 60.0;
const MARK_X1: f64 = 196.0;
const MARK_Y0: f64 = 40.0;
const MARK_Y1: f64 = 184.0;

type Point = (f64, f64);
type Segment = (Point, Point);

const STROKE_RADIUS: f64 = 6.2;
const BAR_SEGMENT: Segment = ((128.0, 48.0), (128.0, 176.0));

/// Pixel dimensions of the high-DPI RGBA logo uploaded to Kitty-compatible
/// terminals (exact 2× scale of the 136×144 mark bounding box).
pub const RGBA_WIDTH: u32 = 272;
pub const RGBA_HEIGHT: u32 = 288;

/// Image and placement IDs reserved for the flakeaudit logo in the Kitty
/// Graphics Protocol.
const KITTY_IMAGE_ID: u32 = 4242;
const KITTY_PLACEMENT_ID: u32 = 1;

/// Screen-space placement for the Kitty-protocol logo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoPlacement {
    pub x: u16,
    pub y: u16,
    pub rows: u16,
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

/// Computes the exact column width and sub-cell horizontal pixel offset for
/// placing the `RGBA_WIDTH × RGBA_HEIGHT` logo at `rows` terminal rows while
/// preserving its exact 112:148 aspect ratio.
pub fn kitty_logo_geometry(rows: u16, cell_w_px: f64, cell_h_px: f64) -> (u16, u16) {
    let target_h_px = f64::from(rows) * cell_h_px;
    let target_w_px = target_h_px * (f64::from(RGBA_WIDTH) / f64::from(RGBA_HEIGHT));
    let cols_f = (target_w_px / cell_w_px).ceil().max(1.0);
    let cols = cols_f as u16;
    let container_w_px = f64::from(cols) * cell_w_px;
    let x_off = ((container_w_px - target_w_px) / 2.0).max(0.0).round() as u16;
    (cols, x_off)
}

/// Renders the rounded mark into a smooth, analytically anti-aliased RGBA
/// buffer (`width × height`) with a fully transparent background.
pub fn rasterize_rgba(width: u32, height: u32) -> Vec<u8> {
    let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
    let w_f = f64::from(width);
    let h_f = f64::from(height);
    let span_x = MARK_X1 - MARK_X0;
    let span_y = MARK_Y1 - MARK_Y0;
    let aa = (span_x / w_f).max(span_y / h_f) * 1.1;

    let left_segs = wing_segments(-1.0);
    let right_segs = wing_segments(1.0);

    // Exact SVG colors (#7EBAE4 and #E5E9F0).
    const ACCENT_RGB: (f64, f64, f64) = (0x7E as f64, 0xBA as f64, 0xE4 as f64);
    const WHITE_RGB: (f64, f64, f64) = (0xE5 as f64, 0xE9 as f64, 0xF0 as f64);

    for py in 0..height {
        let y = MARK_Y0 + (f64::from(py) + 0.5) / h_f * span_y;
        for px in 0..width {
            let x = MARK_X0 + (f64::from(px) + 0.5) / w_f * span_x;
            let d_bar = sd_segment(x, y, BAR_SEGMENT.0, BAR_SEGMENT.1) - STROKE_RADIUS;
            let d_left = sd_polyline(x, y, &left_segs) - STROKE_RADIUS;
            let d_right = sd_polyline(x, y, &right_segs) - STROKE_RADIUS;

            let a_left = (0.5 - d_left / aa).clamp(0.0, 1.0);
            let a_white = (0.5 - d_bar.min(d_right) / aa).clamp(0.0, 1.0);
            let alpha = a_left.max(a_white);
            if alpha <= 0.0 {
                continue;
            }
            let total = a_left + a_white;
            let r = ((a_left * ACCENT_RGB.0 + a_white * WHITE_RGB.0) / total).round() as u8;
            let g = ((a_left * ACCENT_RGB.1 + a_white * WHITE_RGB.1) / total).round() as u8;
            let b = ((a_left * ACCENT_RGB.2 + a_white * WHITE_RGB.2) / total).round() as u8;
            let a = (alpha * 255.0).round() as u8;

            let idx = ((py as usize) * (width as usize) + (px as usize)) * 4;
            pixels[idx] = r;
            pixels[idx + 1] = g;
            pixels[idx + 2] = b;
            pixels[idx + 3] = a;
        }
    }

    pixels
}

/// Transmits the anti-aliased RGBA logo to Kitty once (without displaying it yet).
pub fn kitty_transmit_logo(out: &mut impl Write) -> io::Result<()> {
    let rgba = rasterize_rgba(RGBA_WIDTH, RGBA_HEIGHT);
    let encoded = base64_encode(&rgba);
    const CHUNK_SIZE: usize = 4096;
    let bytes = encoded.as_bytes();
    let total_chunks = bytes.len().div_ceil(CHUNK_SIZE);

    for (idx, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
        let more = if idx + 1 < total_chunks { 1 } else { 0 };
        let payload = std::str::from_utf8(chunk).unwrap_or("");
        if idx == 0 {
            write!(
                out,
                "\x1b_Ga=t,f=32,s={RGBA_WIDTH},v={RGBA_HEIGHT},i={KITTY_IMAGE_ID},q=2,m={more};{payload}\x1b\\"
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
        "\x1b7\x1b[{row_1};{col_1}H\x1b_Ga=p,i={KITTY_IMAGE_ID},p={KITTY_PLACEMENT_ID},r={},X={},C=1,q=2\x1b\\\x1b8",
        placement.rows, placement.x_offset_px
    )?;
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

/// Returns the wordmark line (`flakeaudit`) shown beneath the mark.
pub fn wordmark_line(theme: Theme) -> Line<'static> {
    Line::from(vec![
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
    ])
}

/// Returns the hero logo (mark + `flakeaudit` wordmark) on the native terminal canvas.
pub fn hero_logo_lines(compact: bool, theme: Theme) -> Vec<Line<'static>> {
    let (cols, rows) = if compact { (13, 6) } else { (17, 8) };
    let mut lines = rasterize_mark(cols, rows, theme);
    lines.push(Line::from(""));
    lines.push(wordmark_line(theme));
    lines
}

/// Rasterizes the vector mark into `cols` x `rows` terminal cells using
/// half-blocks (`cols` x `2 * rows` pixel grid).
pub fn rasterize_mark(cols: usize, rows: usize, theme: Theme) -> Vec<Line<'static>> {
    let px_w = cols as f64;
    let px_h = (rows * 2) as f64;
    let left_segs = wing_segments(-1.0);
    let right_segs = wing_segments(1.0);
    let mut lines = Vec::with_capacity(rows);

    for row in 0..rows {
        let mut spans = Vec::with_capacity(cols);
        for col in 0..cols {
            let top = sample_pixel(col, row * 2, px_w, px_h, theme, &left_segs, &right_segs);
            let bot = sample_pixel(col, row * 2 + 1, px_w, px_h, theme, &left_segs, &right_segs);

            let span = match (top, bot) {
                (None, None) => Span::raw(" "),
                (Some(t), Some(b)) if t == b => Span::styled("█", Style::default().fg(t)),
                (Some(t), Some(b)) => Span::styled("▀", Style::default().fg(t).bg(b)),
                (Some(t), None) => Span::styled("▀", Style::default().fg(t)),
                (None, Some(b)) => Span::styled("▄", Style::default().fg(b)),
            };
            spans.push(span);
        }
        lines.push(Line::from(spans));
    }

    lines
}

fn sample_pixel(
    px: usize,
    py: usize,
    px_w: f64,
    px_h: f64,
    theme: Theme,
    left_segs: &[Segment],
    right_segs: &[Segment],
) -> Option<Color> {
    let mut accent_hits = 0u8;
    let mut white_hits = 0u8;

    for sy in [0.25, 0.75] {
        for sx in [0.25, 0.75] {
            let u = (px as f64 + sx) / px_w;
            let v = (py as f64 + sy) / px_h;
            let x = MARK_X0 + u * (MARK_X1 - MARK_X0);
            let y = MARK_Y0 + v * (MARK_Y1 - MARK_Y0);
            if sd_segment(x, y, BAR_SEGMENT.0, BAR_SEGMENT.1) <= STROKE_RADIUS
                || sd_polyline(x, y, right_segs) <= STROKE_RADIUS
            {
                white_hits += 1;
            } else if sd_polyline(x, y, left_segs) <= STROKE_RADIUS {
                accent_hits += 1;
            }
        }
    }

    if accent_hits + white_hits < 2 {
        None
    } else if accent_hits >= white_hits {
        Some(theme.primary)
    } else {
        Some(theme.brand_white)
    }
}

/// Builds the smooth rounded-corner polyline for either wing (`sign = -1.0`
/// for left, `sign = 1.0` for right).
fn wing_segments(sign: f64) -> Vec<Segment> {
    let cx = 128.0;
    let p0 = (cx + sign * 18.0, 56.0);
    let p1 = (cx + sign * 58.0, 79.0);
    let p2 = (cx + sign * 58.0, 145.0);
    let p3 = (cx + sign * 18.0, 168.0);

    let q1a = lerp_point(p1, p0, 0.28);
    let q1b = lerp_point(p1, p2, 0.22);
    let q2a = lerp_point(p2, p1, 0.22);
    let q2b = lerp_point(p2, p3, 0.28);

    let mut pts = Vec::with_capacity(24);
    pts.push(p0);
    push_quad_bezier(&mut pts, q1a, p1, q1b, 10);
    push_quad_bezier(&mut pts, q2a, p2, q2b, 10);
    pts.push(p3);

    pts.windows(2).map(|w| (w[0], w[1])).collect()
}

fn lerp_point(a: (f64, f64), b: (f64, f64), t: f64) -> (f64, f64) {
    (a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t)
}

fn push_quad_bezier(
    out: &mut Vec<(f64, f64)>,
    p0: (f64, f64),
    p1: (f64, f64),
    p2: (f64, f64),
    steps: usize,
) {
    for i in 0..=steps {
        let t = i as f64 / steps as f64;
        let u = 1.0 - t;
        let x = u * u * p0.0 + 2.0 * u * t * p1.0 + t * t * p2.0;
        let y = u * u * p0.1 + 2.0 * u * t * p1.1 + t * t * p2.1;
        out.push((x, y));
    }
}

fn sd_segment(px: f64, py: f64, a: (f64, f64), b: (f64, f64)) -> f64 {
    let pax = px - a.0;
    let pay = py - a.1;
    let bax = b.0 - a.0;
    let bay = b.1 - a.1;
    let denom = bax * bax + bay * bay;
    let h = if denom > 0.0 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (pax - bax * h).hypot(pay - bay * h)
}

fn sd_polyline(px: f64, py: f64, segs: &[Segment]) -> f64 {
    let mut best = f64::INFINITY;
    for &(a, b) in segs {
        best = best.min(sd_segment(px, py, a, b));
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rasterized_mark_uses_both_brand_colors_and_is_symmetric() {
        let theme = Theme::for_capability(ColorCapability::TrueColor);
        let lines = rasterize_mark(19, 9, theme);
        assert_eq!(lines.len(), 9);
        let mut saw_accent = false;
        let mut saw_white = false;
        for line in &lines {
            assert_eq!(line.spans.len(), 19);
            for span in &line.spans {
                if span.style.fg == Some(theme.primary) || span.style.bg == Some(theme.primary) {
                    saw_accent = true;
                }
                if span.style.fg == Some(theme.brand_white)
                    || span.style.bg == Some(theme.brand_white)
                {
                    saw_white = true;
                }
            }
            for i in 0..9 {
                let left = line.spans[i].content.as_ref();
                let right = line.spans[18 - i].content.as_ref();
                assert_eq!(left, right, "asymmetry at col {i}");
            }
        }
        assert!(saw_accent);
        assert!(saw_white);
    }

    #[test]
    fn hero_logo_includes_wordmark() {
        let theme = Theme::for_capability(ColorCapability::TrueColor);
        let lines = hero_logo_lines(false, theme);
        let last: String = lines
            .last()
            .unwrap()
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert_eq!(last, "flakeaudit");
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
    fn rgba_logo_has_transparent_corners_and_both_brand_colors() {
        let rgba = rasterize_rgba(68, 72);
        assert_eq!(rgba.len(), 68 * 72 * 4);
        // Top-left corner is outside the hexagon -> fully transparent.
        assert_eq!(&rgba[0..4], &[0, 0, 0, 0]);
        // Center pixel is on the vertical bar -> opaque off-white #E5E9F0.
        let center = (36 * 68 + 34) * 4;
        assert_eq!(&rgba[center..center + 4], &[0xE5, 0xE9, 0xF0, 255]);
        // Left vertical edge of left wing -> opaque blue #7EBAE4.
        let left_wing = (36 * 68 + 5) * 4;
        assert_eq!(&rgba[left_wing..left_wing + 4], &[0x7E, 0xBA, 0xE4, 255]);
    }

    #[test]
    fn kitty_transmit_and_place_emit_valid_quiet_escapes() {
        let mut buf = Vec::new();
        kitty_place_logo(
            &mut buf,
            LogoPlacement {
                x: 10,
                y: 3,
                rows: 9,
                x_offset_px: 4,
            },
        )
        .unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("\x1b[4;11H"));
        assert!(text.contains("a=p,i=4242,p=1,r=9,X=4,C=1,q=2"));
    }
}

//! Monospace Design TUI theme, color-capability detection (§5.6), and exact
//! rasterizer for the flakeaudit SVG logo.
//!
//! Renders the geometric mark (blue left wing `#7EBAE4`, off-white center bar
//! and right wing `#E5E9F0`) on the terminal's native canvas (`Color::Reset`)
//! using Unicode half-blocks (`▀`, `▄`, `█`).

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

// Exact SVG coordinates from assets/logo.svg (viewBox 0 0 256 256):
const LEFT_WING: &[(f64, f64)] = &[
    (114.0, 48.0),
    (72.0, 72.0),
    (72.0, 152.0),
    (114.0, 176.0),
    (114.0, 162.0),
    (84.0, 145.0),
    (84.0, 79.0),
    (114.0, 62.0),
];

const RIGHT_WING: &[(f64, f64)] = &[
    (142.0, 48.0),
    (184.0, 72.0),
    (184.0, 152.0),
    (142.0, 176.0),
    (142.0, 162.0),
    (172.0, 145.0),
    (172.0, 79.0),
    (142.0, 62.0),
];

const BAR_X0: f64 = 122.0;
const BAR_X1: f64 = 134.0;
const BAR_Y0: f64 = 38.0;
const BAR_Y1: f64 = 186.0;

const MARK_X0: f64 = 72.0;
const MARK_X1: f64 = 184.0;
const MARK_Y0: f64 = 38.0;
const MARK_Y1: f64 = 186.0;

/// Returns the hero logo (mark + `flakeaudit` wordmark) on the native terminal canvas.
pub fn hero_logo_lines(compact: bool, theme: Theme) -> Vec<Line<'static>> {
    let (cols, rows) = if compact { (13, 6) } else { (19, 9) };
    let mut lines = rasterize_mark(cols, rows, theme);
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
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
    ]));
    lines
}

/// Rasterizes the vector mark into `cols` x `rows` terminal cells using
/// half-blocks (`cols` x `2 * rows` pixel grid).
pub fn rasterize_mark(cols: usize, rows: usize, theme: Theme) -> Vec<Line<'static>> {
    let px_w = cols as f64;
    let px_h = (rows * 2) as f64;
    let mut lines = Vec::with_capacity(rows);

    for row in 0..rows {
        let mut spans = Vec::with_capacity(cols);
        for col in 0..cols {
            let top = sample_pixel(col, row * 2, px_w, px_h, theme);
            let bot = sample_pixel(col, row * 2 + 1, px_w, px_h, theme);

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

fn sample_pixel(px: usize, py: usize, px_w: f64, px_h: f64, theme: Theme) -> Option<Color> {
    let mut accent_hits = 0u8;
    let mut white_hits = 0u8;

    for sy in [0.25, 0.75] {
        for sx in [0.25, 0.75] {
            let u = (px as f64 + sx) / px_w;
            let v = (py as f64 + sy) / px_h;
            let x = MARK_X0 + u * (MARK_X1 - MARK_X0);
            let y = MARK_Y0 + v * (MARK_Y1 - MARK_Y0);
            match sample_svg_point(x, y) {
                Some(true) => accent_hits += 1,
                Some(false) => white_hits += 1,
                None => {}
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

/// Returns `Some(true)` for left wing (`#7EBAE4`), `Some(false)` for bar/right wing (`#E5E9F0`).
fn sample_svg_point(x: f64, y: f64) -> Option<bool> {
    if (BAR_X0..=BAR_X1).contains(&x) && (BAR_Y0..=BAR_Y1).contains(&y) {
        return Some(false);
    }
    if point_in_polygon(x, y, LEFT_WING) {
        return Some(true);
    }
    if point_in_polygon(x, y, RIGHT_WING) {
        return Some(false);
    }
    None
}

fn point_in_polygon(x: f64, y: f64, polygon: &[(f64, f64)]) -> bool {
    let mut inside = false;
    let mut prev = match polygon.last() {
        Some(&point) => point,
        None => return false,
    };
    for &(cx, cy) in polygon {
        let (px, py) = prev;
        let crosses_y = (cy > y) != (py > y);
        if crosses_y {
            let intersect_x = (px - cx) * (y - cy) / (py - cy) + cx;
            if x < intersect_x {
                inside = !inside;
            }
        }
        prev = (cx, cy);
    }
    inside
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
}

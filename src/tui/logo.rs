//! Brand theme and rasterizer for the flakeaudit SVG logo.
//!
//! Renders the exact geometric mark (blue left wing `#7EBAE4`, white center
//! bar and right wing `#E5E9F0` on dark slate `#12151C`) using Unicode
//! half-block characters (`▀`, `▄`, `█`) so it stays crisp in any terminal
//! without image-protocol dependencies.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// Brand colors taken directly from the SVG logo, paired with matching Nord
/// semantic accents.
pub const BG: Color = Color::Rgb(0x12, 0x15, 0x1C);
pub const SURFACE: Color = Color::Rgb(0x19, 0x1E, 0x29);
pub const SURFACE_ALT: Color = Color::Rgb(0x20, 0x26, 0x34);
pub const BORDER: Color = Color::Rgb(0x2E, 0x36, 0x48);
pub const ACCENT: Color = Color::Rgb(0x7E, 0xBA, 0xE4);
pub const TEXT: Color = Color::Rgb(0xE5, 0xE9, 0xF0);
pub const MUTED: Color = Color::Rgb(0x7E, 0x88, 0x9C);

pub const PASS: Color = Color::Rgb(0xA3, 0xBE, 0x8C);
pub const FAIL: Color = Color::Rgb(0xE0, 0x6C, 0x75);
pub const CRITICAL: Color = Color::Rgb(0xF2, 0x5C, 0x66);
pub const HIGH: Color = Color::Rgb(0xE0, 0x8A, 0x5E);
pub const MEDIUM: Color = Color::Rgb(0xEB, 0xCB, 0x8B);
pub const LOW: Color = ACCENT;
pub const ERROR: Color = Color::Rgb(0xC6, 0x78, 0xDD);
pub const NA: Color = Color::Rgb(0x6C, 0x76, 0x8C);

// Exact SVG coordinates from the logo (viewBox 0 0 256 256):
// Left wing (#7EBAE4):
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

// Right wing (#E5E9F0):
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

// Center bar (#E5E9F0): x in [122, 134], y in [38, 186]
const BAR_X0: f64 = 122.0;
const BAR_X1: f64 = 134.0;
const BAR_Y0: f64 = 38.0;
const BAR_Y1: f64 = 186.0;

// Tight bounding box of the mark (width 112, height 148).
const MARK_X0: f64 = 72.0;
const MARK_X1: f64 = 184.0;
const MARK_Y0: f64 = 38.0;
const MARK_Y1: f64 = 186.0;

/// Returns the hero logo (mark + `flakeaudit` wordmark) for the start screen.
///
/// `compact` produces a smaller mark when the terminal is short.
pub fn hero_logo_lines(compact: bool, bg: Color) -> Vec<Line<'static>> {
    let (cols, rows) = if compact { (13, 6) } else { (19, 9) };
    let mut lines = rasterize_mark(cols, rows, bg);
    lines.push(Line::from(Span::styled("", Style::default().bg(bg))));
    lines.push(Line::from(vec![
        Span::styled(
            "flake",
            Style::default()
                .fg(ACCENT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "audit",
            Style::default()
                .fg(TEXT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    lines
}

/// Compact inline logo spans for the top header bar.
pub fn header_brand_spans(bg: Color) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            "⟨",
            Style::default()
                .fg(ACCENT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "┃",
            Style::default()
                .fg(TEXT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "⟩",
            Style::default()
                .fg(TEXT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" ", Style::default().bg(bg)),
        Span::styled(
            "flake",
            Style::default()
                .fg(ACCENT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "audit",
            Style::default()
                .fg(TEXT)
                .bg(bg)
                .add_modifier(Modifier::BOLD),
        ),
    ]
}

/// Rasterizes the vector mark into `cols` x `rows` terminal cells using
/// half-blocks (`cols` x `2 * rows` pixel grid).
pub fn rasterize_mark(cols: usize, rows: usize, bg: Color) -> Vec<Line<'static>> {
    let px_w = cols as f64;
    let px_h = (rows * 2) as f64;
    let mut lines = Vec::with_capacity(rows);

    for row in 0..rows {
        let mut spans = Vec::with_capacity(cols);
        for col in 0..cols {
            let top = sample_pixel(col, row * 2, px_w, px_h);
            let bot = sample_pixel(col, row * 2 + 1, px_w, px_h);

            let span = match (top, bot) {
                (None, None) => Span::styled(" ", Style::default().bg(bg)),
                (Some(t), Some(b)) if t == b => Span::styled("█", Style::default().fg(t).bg(bg)),
                (Some(t), Some(b)) => Span::styled("▀", Style::default().fg(t).bg(b)),
                (Some(t), None) => Span::styled("▀", Style::default().fg(t).bg(bg)),
                (None, Some(b)) => Span::styled("▄", Style::default().fg(b).bg(bg)),
            };
            spans.push(span);
        }
        lines.push(Line::from(spans));
    }

    lines
}

/// Samples a pixel with 2x2 supersampling against the exact SVG polygons so
/// diagonal hex edges stay balanced and symmetrical.
fn sample_pixel(px: usize, py: usize, px_w: f64, px_h: f64) -> Option<Color> {
    let mut accent_hits = 0u8;
    let mut text_hits = 0u8;

    for sy in [0.25, 0.75] {
        for sx in [0.25, 0.75] {
            let u = (px as f64 + sx) / px_w;
            let v = (py as f64 + sy) / px_h;
            let x = MARK_X0 + u * (MARK_X1 - MARK_X0);
            let y = MARK_Y0 + v * (MARK_Y1 - MARK_Y0);
            if let Some(color) = sample_svg_point(x, y) {
                if color == ACCENT {
                    accent_hits += 1;
                } else {
                    text_hits += 1;
                }
            }
        }
    }

    if accent_hits + text_hits < 2 {
        None
    } else if accent_hits >= text_hits {
        Some(ACCENT)
    } else {
        Some(TEXT)
    }
}

fn sample_svg_point(x: f64, y: f64) -> Option<Color> {
    if (BAR_X0..=BAR_X1).contains(&x) && (BAR_Y0..=BAR_Y1).contains(&y) {
        return Some(TEXT);
    }
    if point_in_polygon(x, y, LEFT_WING) {
        return Some(ACCENT);
    }
    if point_in_polygon(x, y, RIGHT_WING) {
        return Some(TEXT);
    }
    None
}

/// Ray-casting point-in-polygon test.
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
        let lines = rasterize_mark(19, 9, BG);
        assert_eq!(lines.len(), 9);
        let mut saw_accent = false;
        let mut saw_text = false;
        for line in &lines {
            assert_eq!(line.spans.len(), 19);
            for span in &line.spans {
                if span.style.fg == Some(ACCENT) || span.style.bg == Some(ACCENT) {
                    saw_accent = true;
                }
                if span.style.fg == Some(TEXT) || span.style.bg == Some(TEXT) {
                    saw_text = true;
                }
            }
            // Horizontal symmetry of glyph shapes (left wing mirrors right wing).
            for i in 0..9 {
                let left = line.spans[i].content.as_ref();
                let right = line.spans[18 - i].content.as_ref();
                assert_eq!(left, right, "asymmetry at col {i}");
            }
        }
        assert!(saw_accent, "logo should contain accent blue (#7EBAE4)");
        assert!(saw_text, "logo should contain text off-white (#E5E9F0)");
    }

    #[test]
    fn hero_logo_includes_wordmark() {
        let lines = hero_logo_lines(false, BG);
        let last: String = lines
            .last()
            .unwrap()
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert_eq!(last, "flakeaudit");
    }
}

use std::env;

use console::Term;
use unicode_width::UnicodeWidthStr;

pub const PRODUCT_NAME: &str = "Televity";
pub const PRODUCT_SUBTITLE: &str = "Official Antigravity CLI × Telegram · VPS Control";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const ANSI_RESET: &str = "\x1b[0m";

/// Terminal color capability level with automatic graceful degradation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorCapability {
    TrueColor,
    Ansi256,
    Basic16,
    NoColor,
}

impl ColorCapability {
    /// Detect terminal color capability from environment variables and TTY state.
    pub fn detect() -> Self {
        let is_tty = Term::stdout().is_term();
        Self::detect_from(
            is_tty,
            env::var("NO_COLOR").ok().as_deref(),
            env::var("CLICOLOR_FORCE").ok().as_deref(),
            env::var("COLORTERM").ok().as_deref(),
            env::var("TERM").ok().as_deref(),
            env::var("WT_SESSION").ok().as_deref(),
        )
    }

    pub fn detect_from(
        is_tty: bool,
        no_color: Option<&str>,
        force_color: Option<&str>,
        colorterm: Option<&str>,
        term: Option<&str>,
        wt_session: Option<&str>,
    ) -> Self {
        if no_color.is_some_and(|v| !v.is_empty()) {
            return Self::NoColor;
        }
        let forced = force_color.is_some_and(|v| !v.is_empty() && v != "0");
        if !is_tty && !forced {
            return Self::NoColor;
        }

        if wt_session.is_some_and(|v| !v.is_empty()) {
            return Self::TrueColor;
        }
        if let Some(ct) = colorterm {
            let lower = ct.to_ascii_lowercase();
            if lower.contains("truecolor") || lower.contains("24bit") {
                return Self::TrueColor;
            }
        }
        if let Some(t) = term {
            let lower = t.to_ascii_lowercase();
            if lower == "dumb" {
                return Self::NoColor;
            }
            if lower.contains("direct") || lower.contains("truecolor") || lower.contains("kitty") {
                return Self::TrueColor;
            }
            if lower.contains("256color")
                || lower.contains("xterm")
                || lower.contains("tmux")
                || lower.contains("screen")
            {
                return Self::Ansi256;
            }
        }
        Self::Basic16
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::TrueColor => "True Color (24-bit RGB)",
            Self::Ansi256 => "256-color ANSI",
            Self::Basic16 => "16-color ANSI",
            Self::NoColor => "Monochrome (no ANSI)",
        }
    }
}

/// Detect current terminal column width (falls back to 80 when non-TTY).
pub fn detect_terminal_width() -> usize {
    let (_rows, cols) = Term::stdout().size();
    if cols == 0 {
        80
    } else {
        usize::from(cols)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

const TG_LIGHT: Rgb = Rgb(55, 184, 247); // #37B8F7 bright Telegram wing
const ACCENT_CYAN: Rgb = Rgb(56, 189, 248);
const ACCENT_MINT: Rgb = Rgb(52, 211, 153);
const ACCENT_AMBER: Rgb = Rgb(251, 191, 36);
const ACCENT_RED: Rgb = Rgb(248, 113, 113);
const TEXT_BRIGHT: Rgb = Rgb(241, 245, 249);
const TEXT_MUTED: Rgb = Rgb(148, 163, 184);
const BORDER_COLOR: Rgb = Rgb(71, 85, 105);

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    let clamped = t.clamp(0.0, 1.0);
    (f32::from(a) + (f32::from(b) - f32::from(a)) * clamped).round() as u8
}

fn lerp_rgb(c1: Rgb, c2: Rgb, t: f32) -> Rgb {
    Rgb(
        lerp_u8(c1.0, c2.0, t),
        lerp_u8(c1.1, c2.1, t),
        lerp_u8(c1.2, c2.2, t),
    )
}

fn rgb_to_ansi256(c: Rgb) -> u8 {
    let r = (u16::from(c.0) * 5 / 255) as u8;
    let g = (u16::from(c.1) * 5 / 255) as u8;
    let b = (u16::from(c.2) * 5 / 255) as u8;
    16 + 36 * r + 6 * g + b
}

fn rgb_to_basic16_fg(c: Rgb) -> &'static str {
    // Map RGB to clean readable dark-background 16-color ANSI codes
    if c.0 > 200 && c.1 > 200 && c.2 > 200 {
        "\x1b[97m" // bright white
    } else if c.0 > 190 && c.1 < 120 && c.2 < 120 {
        "\x1b[91m" // bright red / coral
    } else if c.0 > 190 && c.1 >= 120 && c.2 < 100 {
        "\x1b[93m" // bright yellow / warm orange
    } else if c.1 > 165 && c.2 < 165 {
        "\x1b[92m" // bright green
    } else if c.0 > 110 && c.2 > 140 && c.1 < 130 {
        "\x1b[95m" // bright magenta / purple
    } else if c.2 > 165 && c.1 > 150 {
        "\x1b[96m" // bright cyan
    } else if c.2 > 150 {
        "\x1b[94m" // bright blue
    } else if c.2 > 100 {
        "\x1b[34m" // deep blue (fold shadow)
    } else {
        "\x1b[90m" // muted gray
    }
}

fn rgb_to_basic16_bg(c: Rgb) -> &'static str {
    if c.0 > 200 && c.1 > 200 && c.2 > 200 {
        "\x1b[107m"
    } else if c.0 > 190 && c.1 < 120 && c.2 < 120 {
        "\x1b[101m"
    } else if c.0 > 190 && c.1 >= 120 && c.2 < 100 {
        "\x1b[103m"
    } else if c.1 > 165 && c.2 < 165 {
        "\x1b[102m"
    } else if c.0 > 110 && c.2 > 140 && c.1 < 130 {
        "\x1b[105m"
    } else if c.2 > 165 && c.1 > 150 {
        "\x1b[106m"
    } else if c.2 > 150 {
        "\x1b[104m"
    } else if c.2 > 100 {
        "\x1b[44m"
    } else {
        "\x1b[100m"
    }
}

fn fg_code(c: Rgb, cap: ColorCapability) -> String {
    match cap {
        ColorCapability::TrueColor => format!("\x1b[38;2;{};{};{}m", c.0, c.1, c.2),
        ColorCapability::Ansi256 => format!("\x1b[38;5;{}m", rgb_to_ansi256(c)),
        ColorCapability::Basic16 => rgb_to_basic16_fg(c).to_string(),
        ColorCapability::NoColor => String::new(),
    }
}

fn bg_code(c: Rgb, cap: ColorCapability) -> String {
    match cap {
        ColorCapability::TrueColor => format!("\x1b[48;2;{};{};{}m", c.0, c.1, c.2),
        ColorCapability::Ansi256 => format!("\x1b[48;5;{}m", rgb_to_ansi256(c)),
        ColorCapability::Basic16 => rgb_to_basic16_bg(c).to_string(),
        ColorCapability::NoColor => String::new(),
    }
}

fn paint(text: &str, c: Rgb, bold: bool, cap: ColorCapability) -> String {
    if cap == ColorCapability::NoColor {
        return text.to_string();
    }
    let weight = if bold { "\x1b[1m" } else { "" };
    format!("{weight}{}{text}{ANSI_RESET}", fg_code(c, cap))
}

/// Strip ANSI CSI escape sequences so visible display width can be computed accurately.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Return exact terminal column width of a string (ignoring ANSI escapes).
pub fn visible_width(s: &str) -> usize {
    UnicodeWidthStr::width(strip_ansi(s).as_str())
}

fn center_to_width(styled: &str, target_width: usize) -> String {
    let vw = visible_width(styled);
    if vw >= target_width {
        styled.to_string()
    } else {
        let total = target_width - vw;
        let left = total / 2;
        let right = total - left;
        format!("{}{styled}{}", " ".repeat(left), " ".repeat(right))
    }
}

const TG_MASK: &[&str] = &[
    "................LL",
    ".............LLLLL",
    "..........LLLLLLLL",
    ".......LLLLLLHLLLL",
    "....LLLLLLLLHddLLL",
    ".LLLLLLLLLLHdddMLL",
    "LLLLLLLLLLHdddMMLL",
    "..LLLLLLLHdddMMMLL",
    ".....LLLLdddMMMMML",
    ".......LdddsMMMMML",
    ".......ddss.MMMMMM",
    ".......dds..MMMMMM",
    "........s....MMMMM",
    "..............MMMM",
    "................MM",
    "..................",
];

/// Compact Telegram paper plane for narrow terminals (12x10 -> 5 rows).
const TG_COMPACT_MASK: &[&str] = &[
    "..........LL",
    ".......LLLLL",
    "....LLLLHddL",
    ".LLLLLLddMML",
    "...LLLddMMML",
    ".....ddsMMMM",
    ".....ds.MMMM",
    ".........MMM",
    "...........M",
    "............",
];

const WORDMARK: [&str; 8] = [
    "█████╗ █████╗ ██╗    █████╗ ██╗  ██╗ ██╗ █████╗ ██╗  ██╗",
    "╚═██═╝ ██═══╝ ██║    ██═══╝ ██║  ██║ ██║ ╚═██═╝ ██║  ██║",
    "  ██║  ██║    ██║    ██║    ██║  ██║ ██║   ██║  ╚██╗██═╝",
    "  ██║  ████╗  ██║    ████╗  ╚██╗██═╝ ██║   ██║   ╚███═╝ ",
    "  ██║  ██══╝  ██║    ██══╝   ██║██║  ██║   ██║    ╚██║  ",
    "  ██║  ██║    ██║    ██║     ╚███═╝  ██║   ██║     ██║  ",
    "  ██║  █████╗ █████╗ █████╗   ╚█═╝   ██║   ██║     ██║  ",
    "  ╚═╝  ╚════╝ ╚════╝ ╚════╝    ╚╝    ╚═╝   ╚═╝     ╚═╝  ",
];

const SMALL_WORDMARK: [&str; 5] = [
    "███ ███ █   ███ █ █ █ ███ █ █",
    " █  █   █   █   █ █ █  █  █ █",
    " █  ██  █   ██  █ █ █  █  ▀█▀",
    " █  █   █   █   ▐ ▌ █  █   █ ",
    " █  ███ ███ ███  ▀  █  █   █ ",
];

const AGY_2D_COLOR_ANCHORS: &[(f32, f32, Rgb)] = &[
    (0.36, 0.04, Rgb(226, 177, 49)),  // Apex left: warm yellow-gold
    (0.50, 0.04, Rgb(244, 142, 46)),  // Apex center: warm orange
    (0.66, 0.08, Rgb(242, 92, 58)),   // Apex right: coral red-orange
    (0.24, 0.24, Rgb(164, 194, 68)),  // Upper-left: yellow -> green
    (0.16, 0.46, Rgb(118, 194, 88)),  // Mid-left: fresh green
    (0.12, 0.72, Rgb(86, 188, 184)),  // Lower-left: green -> cyan
    (0.10, 0.96, Rgb(100, 182, 246)), // Bottom-left foot: bright sky blue
    (0.78, 0.24, Rgb(228, 82, 86)),   // Upper-right: red -> warm rose
    (0.86, 0.48, Rgb(148, 92, 168)),  // Mid-right: red/purple
    (0.88, 0.74, Rgb(78, 125, 235)),  // Lower-right: indigo -> blue
    (0.90, 0.96, Rgb(58, 133, 251)),  // Bottom-right foot: bright Google blue
];

fn agy_gradient_pixel(x: usize, y: usize, w: usize, h: usize) -> Rgb {
    let u = x as f32 / (w.saturating_sub(1).max(1) as f32);
    let v = y as f32 / (h.saturating_sub(1).max(1) as f32);

    let mut r_sum = 0.0_f32;
    let mut g_sum = 0.0_f32;
    let mut b_sum = 0.0_f32;
    let mut w_sum = 0.0_f32;

    for &(au, av, anchor) in AGY_2D_COLOR_ANCHORS {
        let du = u - au;
        let dv = v - av;
        let denom = du * du + dv * dv + 0.035;
        let weight = 1.0 / (denom * denom);
        r_sum += f32::from(anchor.0) * weight;
        g_sum += f32::from(anchor.1) * weight;
        b_sum += f32::from(anchor.2) * weight;
        w_sum += weight;
    }

    Rgb(
        (r_sum / w_sum).clamp(0.0, 255.0).round() as u8,
        (g_sum / w_sum).clamp(0.0, 255.0).round() as u8,
        (b_sum / w_sum).clamp(0.0, 255.0).round() as u8,
    )
}

fn plane_color(ch: char, x: usize, y: usize, w: usize, h: usize) -> Option<Rgb> {
    let ink = agy_gradient_pixel(x, y, w, h);
    match ch {
        'L' => Some(ink),
        'H' => Some(lerp_rgb(ink, TEXT_BRIGHT, 0.45)),
        'M' => Some(lerp_rgb(ink, Rgb(0, 0, 0), 0.15)),
        'd' | 's' => Some(lerp_rgb(ink, Rgb(0, 0, 0), 0.38)),
        _ => None,
    }
}

fn render_tg_emblem(mask: &[&str], cap: ColorCapability) -> Vec<String> {
    let h = mask.len();
    let w = mask.first().map_or(0, |r| r.len());
    let mut rows = Vec::with_capacity(h.div_ceil(2));

    for y in (0..h).step_by(2) {
        let top_chars: Vec<char> = mask[y].chars().collect();
        let bot_chars: Vec<char> = mask
            .get(y + 1)
            .map(|r| r.chars().collect())
            .unwrap_or_else(|| vec!['.'; w]);
        let mut line = String::new();

        for x in 0..w {
            let tc = top_chars.get(x).copied().unwrap_or('.');
            let bc = bot_chars.get(x).copied().unwrap_or('.');
            let t_col = plane_color(tc, x, y, w, h);
            let b_col = plane_color(bc, x, y + 1, w, h);

            if cap == ColorCapability::NoColor {
                let ch = match (t_col.is_some(), b_col.is_some()) {
                    (false, false) => ' ',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (true, true) => {
                        let t_dark = matches!(tc, 'd' | 's');
                        let b_dark = matches!(bc, 'd' | 's');
                        if t_dark && b_dark {
                            '▒'
                        } else if t_dark || b_dark {
                            '▓'
                        } else {
                            '█'
                        }
                    }
                };
                line.push(ch);
                continue;
            }

            match (t_col, b_col) {
                (None, None) => line.push(' '),
                (Some(ct), None) => {
                    line.push_str(&fg_code(ct, cap));
                    line.push('▀');
                    line.push_str(ANSI_RESET);
                }
                (None, Some(cb)) => {
                    line.push_str(&fg_code(cb, cap));
                    line.push('▄');
                    line.push_str(ANSI_RESET);
                }
                (Some(ct), Some(cb)) => {
                    if ct == cb {
                        line.push_str(&fg_code(ct, cap));
                        line.push('█');
                        line.push_str(ANSI_RESET);
                    } else {
                        line.push_str(&fg_code(ct, cap));
                        line.push_str(&bg_code(cb, cap));
                        line.push('▀');
                        line.push_str(ANSI_RESET);
                    }
                }
            }
        }
        rows.push(line);
    }

    rows
}

pub fn render_banner(term_width: usize, cap: ColorCapability) -> String {
    // Bound padding for command-line preview widths. The wizard column is at most 94 cells.
    let width = term_width.min(256);
    let large_width = UnicodeWidthStr::width(WORDMARK[0]);
    let small_width = UnicodeWidthStr::width(SMALL_WORDMARK[0]);
    let gap = 2;
    let (rows, mask): (&[&str], &[&str]) = if width >= TG_MASK[0].len() + gap + large_width {
        (&WORDMARK, TG_MASK)
    } else if width >= TG_COMPACT_MASK[0].len() + gap + small_width {
        (&SMALL_WORDMARK, TG_COMPACT_MASK)
    } else if width >= TG_COMPACT_MASK[0].len() + gap + 8 {
        (&["TELEVITY"], TG_COMPACT_MASK)
    } else {
        let label = if width >= 8 {
            "TELEVITY"
        } else if width > 0 {
            "T"
        } else {
            ""
        };
        return center_to_width(&paint(label, TEXT_BRIGHT, true, cap), width);
    };
    let plane = render_tg_emblem(mask, cap);
    let top = (plane.len() - rows.len()) / 2;
    let text_width = UnicodeWidthStr::width(rows[0]);
    plane
        .into_iter()
        .enumerate()
        .map(|(i, logo)| {
            let letters = i.checked_sub(top).and_then(|j| rows.get(j)).map_or_else(
                || " ".repeat(text_width),
                |row| paint(row, TEXT_BRIGHT, true, cap),
            );
            center_to_width(&format!("{logo}  {letters}"), width)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------
// Reusable CLI UI Formatting Helpers for Setup Wizard & Doctor
// ---------------------------------------------------------------------------

pub fn style_section(title: &str, cap: ColorCapability) -> String {
    let rule = paint(&"─".repeat(48), BORDER_COLOR, false, cap);
    let heading = paint(title, ACCENT_CYAN, true, cap);
    format!("\n{heading}\n{rule}")
}

pub fn style_ok(label: &str, detail: &str, cap: ColorCapability) -> String {
    format!(
        "  {} {} {}",
        paint("✓", ACCENT_MINT, true, cap),
        paint(label, TEXT_BRIGHT, false, cap),
        paint(detail, TEXT_MUTED, false, cap)
    )
}

pub fn style_warn(label: &str, detail: &str, cap: ColorCapability) -> String {
    format!(
        "  {} {} {}",
        paint("!", ACCENT_AMBER, true, cap),
        paint(label, ACCENT_AMBER, true, cap),
        paint(detail, TEXT_MUTED, false, cap)
    )
}

pub fn style_err(label: &str, detail: &str, cap: ColorCapability) -> String {
    format!(
        "  {} {} {}",
        paint("✗", ACCENT_RED, true, cap),
        paint(label, ACCENT_RED, true, cap),
        paint(detail, TEXT_MUTED, false, cap)
    )
}

pub fn style_info(label: &str, detail: &str, cap: ColorCapability) -> String {
    format!(
        "  {} {} {}",
        paint("•", TG_LIGHT, true, cap),
        paint(label, TEXT_BRIGHT, false, cap),
        paint(detail, TEXT_MUTED, false, cap)
    )
}

pub fn style_hint(text: &str, cap: ColorCapability) -> String {
    format!("    {}", paint(text, TEXT_MUTED, false, cap))
}

pub fn style_highlight(text: &str, cap: ColorCapability) -> String {
    paint(text, TG_LIGHT, true, cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_geometry_is_independent_of_color_depth() {
        assert_eq!(TG_MASK.len(), WORDMARK.len() * 2);
        assert_eq!(TG_COMPACT_MASK.len(), SMALL_WORDMARK.len() * 2);
        assert!(TG_MASK.iter().all(|r| r.len() == TG_MASK[0].len()));
        for rows in [&WORDMARK[..], &SMALL_WORDMARK[..]] {
            assert!(rows
                .iter()
                .all(|r| UnicodeWidthStr::width(*r) == UnicodeWidthStr::width(rows[0])));
        }
        for width in 1..=120 {
            let plain = render_banner(width, ColorCapability::NoColor);
            assert!(!plain.contains('\x1b'));
            assert!(plain.lines().all(|row| visible_width(row) == width));
            for cap in [
                ColorCapability::TrueColor,
                ColorCapability::Ansi256,
                ColorCapability::Basic16,
            ] {
                let colored = render_banner(width, cap);
                // Split-color cells use a foreground/background half block for two solid pixels.
                assert!(colored.lines().all(|row| visible_width(row) == width));
                assert_eq!(colored.lines().count(), plain.lines().count());
            }
        }
    }
    #[test]
    fn color_capability_detection_respects_no_color_and_truecolor() {
        assert_eq!(
            ColorCapability::detect_from(
                true,
                Some("1"),
                None,
                Some("truecolor"),
                Some("xterm-256color"),
                None
            ),
            ColorCapability::NoColor
        );
        assert_eq!(
            ColorCapability::detect_from(
                true,
                None,
                None,
                Some("truecolor"),
                Some("xterm-256color"),
                None
            ),
            ColorCapability::TrueColor
        );
        assert_eq!(
            ColorCapability::detect_from(true, None, None, None, Some("xterm-256color"), None),
            ColorCapability::Ansi256
        );
        assert_eq!(
            ColorCapability::detect_from(true, None, None, None, Some("linux"), None),
            ColorCapability::Basic16
        );
        assert_eq!(
            ColorCapability::detect_from(
                false,
                None,
                None,
                Some("truecolor"),
                Some("xterm-256color"),
                None
            ),
            ColorCapability::NoColor
        );
    }
}

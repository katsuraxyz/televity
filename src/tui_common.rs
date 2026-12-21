use std::io::{self, IsTerminal, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::agy::AgyModelInfo;
use crate::branding::{render_banner, ColorCapability};

static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Color palette that cleanly adapts to TrueColor, ANSI-256, Basic16, and `NO_COLOR`.
#[derive(Debug, Clone, Copy)]
pub struct TuiTheme {
    pub cap: ColorCapability,
    pub accent: Color,
    pub telegram: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub muted: Color,
    pub highlight_bg: Color,
    pub border: Color,
}

impl TuiTheme {
    pub fn detect() -> Self {
        Self::for_capability(ColorCapability::detect())
    }

    pub fn for_capability(cap: ColorCapability) -> Self {
        match cap {
            ColorCapability::NoColor => Self {
                cap,
                accent: Color::Reset,
                telegram: Color::Reset,
                ok: Color::Reset,
                warn: Color::Reset,
                err: Color::Reset,
                muted: Color::Reset,
                highlight_bg: Color::Reset,
                border: Color::Reset,
            },
            ColorCapability::TrueColor => Self {
                cap,
                accent: Color::Rgb(66, 133, 244),
                telegram: Color::Rgb(42, 171, 238),
                ok: Color::Rgb(52, 168, 83),
                warn: Color::Rgb(251, 188, 5),
                err: Color::Rgb(234, 67, 53),
                muted: Color::Rgb(150, 158, 170),
                highlight_bg: Color::Rgb(35, 52, 74),
                border: Color::Rgb(78, 92, 114),
            },
            ColorCapability::Ansi256 | ColorCapability::Basic16 => Self {
                cap,
                accent: Color::Blue,
                telegram: Color::Cyan,
                ok: Color::Green,
                warn: Color::Yellow,
                err: Color::Red,
                muted: Color::DarkGray,
                highlight_bg: Color::DarkGray,
                border: Color::Gray,
            },
        }
    }

    pub fn selected_style(&self) -> Style {
        if self.cap == ColorCapability::NoColor {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(self.highlight_bg)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn title_style(&self) -> Style {
        Style::default()
            .fg(self.telegram)
            .add_modifier(Modifier::BOLD)
    }

    pub fn muted_style(&self) -> Style {
        Style::default().fg(self.muted)
    }

    pub fn ok_style(&self) -> Style {
        Style::default().fg(self.ok).add_modifier(Modifier::BOLD)
    }

    pub fn warn_style(&self) -> Style {
        Style::default().fg(self.warn).add_modifier(Modifier::BOLD)
    }

    pub fn err_style(&self) -> Style {
        Style::default().fg(self.err).add_modifier(Modifier::BOLD)
    }
}

/// RAII terminal guard for Ratatui + Crossterm.
/// Ensures raw mode, alternate screen, and cursor visibility are ALWAYS restored on exit,
/// cancel, error, or panic.
pub struct TuiTerminal {
    pub terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TuiTerminal {
    pub fn enter() -> io::Result<Self> {
        if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
            return Err(io::Error::other(
                "interactive terminal (TTY) is required for TUI mode",
            ));
        }

        install_panic_restore_hook();
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, Hide, EnableMouseCapture)?;
        TUI_ACTIVE.store(true, Ordering::SeqCst);

        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok(Self { terminal })
    }
}

impl Drop for TuiTerminal {
    fn drop(&mut self) {
        restore_tui_terminal();
    }
}

pub fn restore_tui_terminal() {
    if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, DisableMouseCapture, Show, LeaveAlternateScreen);
    }
}

fn install_panic_restore_hook() {
    static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
    if !HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_tui_terminal();
            prev(info);
        }));
    }
}

/// Render the Televity plane and wordmark into Ratatui `Line`s,
/// preserving every RGB half-block gradient pixel while honoring `NO_COLOR`.
pub fn render_branding_banner_lines(width: usize, cap: ColorCapability) -> Vec<Line<'static>> {
    let raw = render_banner(width, cap);
    ansi_to_ratatui_lines(&raw)
}

/// Parse ANSI SGR escape codes (`\x1b[...m` including 24-bit RGB `38;2;r;g;b` / `48;2;r;g;b`,
/// 256-color `38;5;n` / `48;5;n`, basic 16 colors, bold, dim, reset) into Ratatui `Line`s.
pub fn ansi_to_ratatui_lines(input: &str) -> Vec<Line<'static>> {
    input.lines().map(parse_ansi_line).collect()
}

fn parse_ansi_line(line: &str) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut style = Style::default();
    let mut cur_text = String::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            if !cur_text.is_empty() {
                spans.push(Span::styled(std::mem::take(&mut cur_text), style));
            }
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'm' && !bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'm' {
                let codes_str = &line[start..j];
                apply_sgr_codes(codes_str, &mut style);
                i = j + 1;
                continue;
            }
            i = (j + 1).min(bytes.len());
            continue;
        }
        let ch = line[i..].chars().next().unwrap();
        cur_text.push(ch);
        i += ch.len_utf8();
    }

    if !cur_text.is_empty() {
        spans.push(Span::styled(cur_text, style));
    }

    Line::from(spans)
}

fn apply_sgr_codes(codes_str: &str, style: &mut Style) {
    if codes_str.is_empty() {
        *style = Style::default();
        return;
    }
    let nums: Vec<u16> = codes_str
        .split(';')
        .filter_map(|p| p.parse::<u16>().ok())
        .collect();
    let mut idx = 0usize;
    while idx < nums.len() {
        match nums[idx] {
            0 => *style = Style::default(),
            1 => *style = style.add_modifier(Modifier::BOLD),
            2 => *style = style.add_modifier(Modifier::DIM),
            3 => *style = style.add_modifier(Modifier::ITALIC),
            22 => {
                *style = style
                    .remove_modifier(Modifier::BOLD)
                    .remove_modifier(Modifier::DIM);
            }
            39 => *style = style.fg(Color::Reset),
            49 => *style = style.bg(Color::Reset),
            30..=37 => *style = style.fg(basic_ansi_color(nums[idx] - 30, false)),
            90..=97 => *style = style.fg(basic_ansi_color(nums[idx] - 90, true)),
            40..=47 => *style = style.bg(basic_ansi_color(nums[idx] - 40, false)),
            100..=107 => *style = style.bg(basic_ansi_color(nums[idx] - 100, true)),
            38 if idx + 4 < nums.len() && nums[idx + 1] == 2 => {
                *style = style.fg(Color::Rgb(
                    nums[idx + 2] as u8,
                    nums[idx + 3] as u8,
                    nums[idx + 4] as u8,
                ));
                idx += 4;
            }
            48 if idx + 4 < nums.len() && nums[idx + 1] == 2 => {
                *style = style.bg(Color::Rgb(
                    nums[idx + 2] as u8,
                    nums[idx + 3] as u8,
                    nums[idx + 4] as u8,
                ));
                idx += 4;
            }
            38 if idx + 2 < nums.len() && nums[idx + 1] == 5 => {
                *style = style.fg(Color::Indexed(nums[idx + 2] as u8));
                idx += 2;
            }
            48 if idx + 2 < nums.len() && nums[idx + 1] == 5 => {
                *style = style.bg(Color::Indexed(nums[idx + 2] as u8));
                idx += 2;
            }
            _ => {}
        }
        idx += 1;
    }
}

fn basic_ansi_color(code: u16, bright: bool) -> Color {
    match (code, bright) {
        (0, false) => Color::Black,
        (1, false) => Color::Red,
        (2, false) => Color::Green,
        (3, false) => Color::Yellow,
        (4, false) => Color::Blue,
        (5, false) => Color::Magenta,
        (6, false) => Color::Cyan,
        (7, false) => Color::Gray,
        (0, true) => Color::DarkGray,
        (1, true) => Color::LightRed,
        (2, true) => Color::LightGreen,
        (3, true) => Color::LightYellow,
        (4, true) => Color::LightBlue,
        (5, true) => Color::LightMagenta,
        (6, true) => Color::LightCyan,
        _ => Color::White,
    }
}

/// Mask a secret token while typing in a TUI input field (never renders the raw secret).
pub fn mask_secret_input(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    if let Some((prefix, secret)) = value.split_once(':') {
        if prefix.bytes().all(|b| b.is_ascii_digit()) && !prefix.is_empty() {
            return format!("{prefix}:{}", "•".repeat(secret.chars().count().min(32)));
        }
    }
    "•".repeat(value.chars().count().min(36))
}

/// Render a clean top progress gauge for multi-step wizards (`Step X of Y — Title`).
pub fn render_step_progress(
    frame: &mut Frame<'_>,
    area: Rect,
    step_index: usize,
    total_steps: usize,
    step_title: &str,
    theme: &TuiTheme,
) {
    let ratio = ((step_index.min(total_steps)) as f64 / total_steps.max(1) as f64).clamp(0.0, 1.0);
    let label = format!("Step {step_index} of {total_steps} — {step_title}");
    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.border))
                .title(Span::styled(" Progress ", theme.title_style())),
        )
        .gauge_style(
            Style::default()
                .fg(theme.telegram)
                .add_modifier(Modifier::BOLD),
        )
        .ratio(ratio)
        .label(label);
    frame.render_widget(gauge, area);
}

/// Check whether a mouse coordinate `(col, row)` falls inside a rectangle.
pub fn rect_contains(area: Rect, col: u16, row: u16) -> bool {
    col >= area.x
        && col < area.x.saturating_add(area.width)
        && row >= area.y
        && row < area.y.saturating_add(area.height)
}

/// Constrain content horizontally to a comfortable reading width on wide terminals
/// while using full width on compact terminals.
pub fn content_column(area: Rect, max_width: u16) -> Rect {
    if area.width <= max_width {
        return area;
    }
    let pad = (area.width - max_width) / 2;
    Rect {
        x: area.x.saturating_add(pad),
        y: area.y,
        width: max_width,
        height: area.height,
    }
}

/// Render a minimal single-line native CLI footer showing error, status, or concise key hints
/// (no detached desktop button bar).
pub fn render_cli_hint_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    error_message: Option<&str>,
    status_message: Option<&str>,
    hint_line: &str,
    theme: &TuiTheme,
) {
    let line = if let Some(err) = error_message {
        Line::from(Span::styled(format!(" ✗ {err}"), theme.err_style()))
    } else if let Some(ok) = status_message {
        Line::from(Span::styled(format!(" {ok}"), theme.ok_style()))
    } else {
        Line::from(Span::styled(format!(" {hint_line}"), theme.muted_style()))
    };
    frame.render_widget(Paragraph::new(line), area);
}

/// Reusable, scrollable, searchable AI model picker shared across Quick Setup,
/// Advanced Setup, and Settings Manager.
#[derive(Debug, Clone)]
pub struct ModelPickerState {
    pub models: Vec<AgyModelInfo>,
    pub selected_id: String,
    pub current_configured_id: Option<String>,
    pub recommended_id: Option<String>,
    pub search_query: String,
    pub search_active: bool,
    pub cursor: usize,
    pub scroll_offset: usize,
    pub viewport_rows: usize,
}

impl ModelPickerState {
    pub fn new(
        models: Vec<AgyModelInfo>,
        current_configured_id: Option<String>,
        recommended_id: Option<String>,
    ) -> Self {
        let initial_selected = current_configured_id
            .clone()
            .filter(|id| !id.trim().is_empty())
            .or_else(|| recommended_id.clone())
            .or_else(|| models.first().map(|m| m.id.clone()))
            .unwrap_or_default();
        let mut picker = Self {
            models,
            selected_id: initial_selected.clone(),
            current_configured_id,
            recommended_id,
            search_query: String::new(),
            search_active: false,
            cursor: 0,
            scroll_offset: 0,
            viewport_rows: 6,
        };
        picker.sync_cursor_to_selected();
        picker
    }

    /// Create a new model picker without pre-selecting any model (used on Fresh Installation).
    pub fn new_unselected(models: Vec<AgyModelInfo>, recommended_id: Option<String>) -> Self {
        Self {
            models,
            selected_id: String::new(),
            current_configured_id: None,
            recommended_id,
            search_query: String::new(),
            search_active: false,
            cursor: 0,
            scroll_offset: 0,
            viewport_rows: 6,
        }
    }

    /// Replace available CLI models while optionally leaving `selected_id` empty (Fresh Install).
    pub fn set_models_with_auto_select(
        &mut self,
        models: Vec<AgyModelInfo>,
        auto_select_first: bool,
    ) {
        self.models = models;
        if self.recommended_id.is_none() {
            self.recommended_id = self.models.first().map(|m| m.id.clone());
        }
        if auto_select_first && self.selected_id.is_empty() && !self.models.is_empty() {
            self.selected_id = self.models[0].id.clone();
        }
        self.clamp_viewport();
        self.sync_cursor_to_selected();
    }

    /// Replace available CLI models while preserving user's selected model if still present.
    pub fn set_models(&mut self, models: Vec<AgyModelInfo>) {
        self.set_models_with_auto_select(models, true);
    }

    pub fn clear_selection(&mut self) {
        self.selected_id.clear();
        self.current_configured_id = None;
        self.cursor = 0;
        self.scroll_offset = 0;
    }

    pub fn set_selected_id(&mut self, id: &str) {
        self.selected_id = id.to_string();
        self.sync_cursor_to_selected();
    }

    pub fn sync_cursor_to_selected(&mut self) {
        let filtered = self.filtered_indices();
        if let Some(pos) = filtered
            .iter()
            .position(|&idx| self.models[idx].id == self.selected_id)
        {
            self.cursor = pos;
            self.ensure_cursor_visible();
        } else {
            self.clamp_viewport();
        }
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return (0..self.models.len()).collect();
        }
        self.models
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                m.id.to_ascii_lowercase().contains(&q)
                    || m.display_name.to_ascii_lowercase().contains(&q)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    pub fn move_up(&mut self) -> bool {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.ensure_cursor_visible();
            true
        } else {
            false
        }
    }

    pub fn move_down(&mut self) -> bool {
        let len = self.filtered_indices().len();
        if len > 0 && self.cursor + 1 < len {
            self.cursor += 1;
            self.ensure_cursor_visible();
            true
        } else {
            false
        }
    }

    pub fn page_up(&mut self) {
        let step = self.viewport_rows.max(1);
        self.cursor = self.cursor.saturating_sub(step);
        self.ensure_cursor_visible();
    }

    pub fn page_down(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            return;
        }
        let step = self.viewport_rows.max(1);
        self.cursor = (self.cursor + step).min(len - 1);
        self.ensure_cursor_visible();
    }

    pub fn select_focused(&mut self) -> Option<String> {
        let filtered = self.filtered_indices();
        let &model_idx = filtered.get(self.cursor)?;
        let id = self.models[model_idx].id.clone();
        self.selected_id = id.clone();
        Some(id)
    }

    pub fn select_filtered_row(&mut self, filtered_pos: usize) -> Option<String> {
        let filtered = self.filtered_indices();
        if filtered_pos < filtered.len() {
            self.cursor = filtered_pos;
            self.ensure_cursor_visible();
            return self.select_focused();
        }
        None
    }

    pub fn push_search_char(&mut self, ch: char) {
        self.search_query.push(ch);
        self.cursor = 0;
        self.scroll_offset = 0;
        self.clamp_viewport();
    }

    pub fn pop_search_char(&mut self) {
        self.search_query.pop();
        self.cursor = 0;
        self.scroll_offset = 0;
        self.clamp_viewport();
    }

    pub fn clear_search(&mut self) {
        self.search_query.clear();
        self.search_active = false;
        self.sync_cursor_to_selected();
    }

    /// Validate that the currently selected model actually exists in the discovered model list.
    pub fn is_selected_valid(&self) -> bool {
        if self.selected_id.trim().is_empty() {
            return false;
        }
        if self.models.is_empty() {
            return true;
        }
        self.models.iter().any(|m| m.id == self.selected_id)
    }

    pub fn total_count(&self) -> usize {
        self.models.len()
    }

    pub fn visible_slice(&self) -> (Vec<(usize, &AgyModelInfo)>, usize) {
        let filtered = self.filtered_indices();
        let total_filtered = filtered.len();
        let max_rows = self.viewport_rows.max(1);
        let start = self
            .scroll_offset
            .min(total_filtered.saturating_sub(max_rows));
        let end = (start + max_rows).min(total_filtered);
        let rows = filtered[start..end]
            .iter()
            .enumerate()
            .map(|(offset, &model_idx)| (start + offset, &self.models[model_idx]))
            .collect();
        (rows, total_filtered)
    }

    fn clamp_viewport(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.cursor = 0;
            self.scroll_offset = 0;
        } else {
            if self.cursor >= len {
                self.cursor = len - 1;
            }
            self.ensure_cursor_visible();
        }
    }

    fn ensure_cursor_visible(&mut self) {
        let max_rows = self.viewport_rows.max(1);
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        } else if self.cursor >= self.scroll_offset + max_rows {
            self.scroll_offset = self.cursor + 1 - max_rows;
        }
    }
}

/// Interactive hitboxes returned when rendering `ModelPickerState`.
#[derive(Debug, Clone, Default)]
pub struct ModelPickerHitboxes {
    pub search_area: Option<Rect>,
    pub list_area: Option<Rect>,
    /// `(filtered_index, row_rect)` for each currently visible model row.
    pub row_areas: Vec<(usize, Rect)>,
}

/// Render the reusable scrollable + searchable model picker widget.
pub fn render_model_picker(
    frame: &mut Frame<'_>,
    area: Rect,
    picker: &ModelPickerState,
    focused_on_search: bool,
    focused_on_list: bool,
    theme: &TuiTheme,
) -> ModelPickerHitboxes {
    let mut hitboxes = ModelPickerHitboxes::default();
    if area.height < 4 {
        return hitboxes;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // Header
            Constraint::Length(1), // Search box
            Constraint::Min(2),    // Scrollable list
            Constraint::Length(1), // Footer summary
        ])
        .split(area);

    let header_title = "Select Default AI Model (discovered from Antigravity CLI):";
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(header_title, theme.title_style()))),
        chunks[0],
    );

    // Search row
    let search_prefix = if focused_on_search || picker.search_active {
        "❯ Search models: "
    } else {
        "  Search models: "
    };
    let search_value = if picker.search_active {
        format!("{}_", picker.search_query)
    } else if picker.search_query.is_empty() {
        "(type to filter, press Enter or /)".to_string()
    } else {
        picker.search_query.clone()
    };
    let search_style = if focused_on_search || picker.search_active {
        theme.selected_style()
    } else if picker.search_query.is_empty() {
        theme.muted_style()
    } else {
        Style::default()
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(search_prefix, search_style),
            Span::styled(search_value, search_style),
        ])),
        chunks[1],
    );
    hitboxes.search_area = Some(chunks[1]);

    // Scrollable list area
    let list_height = chunks[2].height as usize;
    let mut view_picker = picker.clone();
    view_picker.viewport_rows = list_height.max(1);
    view_picker.ensure_cursor_visible();
    let (rows, total_filtered) = view_picker.visible_slice();
    hitboxes.list_area = Some(chunks[2]);

    let mut list_lines: Vec<Line<'static>> = Vec::new();
    if rows.is_empty() {
        list_lines.push(Line::from(Span::styled(
            "  No models match the current search filter. Press Esc to clear search.",
            theme.warn_style(),
        )));
    } else {
        for (row_offset, (filtered_idx, model)) in rows.iter().enumerate() {
            let is_selected = model.id == picker.selected_id;
            let is_cursor = focused_on_list && *filtered_idx == picker.cursor;
            let prefix = if is_cursor { "❯ " } else { "  " };
            let radio = if is_selected { "●" } else { "○" };

            let mut badges = String::new();
            if picker.current_configured_id.as_deref() == Some(model.id.as_str()) {
                badges.push_str("  [Current]");
            }
            if picker.recommended_id.as_deref() == Some(model.id.as_str()) {
                badges.push_str("  [Recommended]");
            }

            let label = if !model.display_name.is_empty() && model.display_name != model.id {
                format!(
                    "{prefix}{radio} {} — {}{badges}",
                    model.id, model.display_name
                )
            } else {
                format!("{prefix}{radio} {}{badges}", model.id)
            };

            let style = if is_cursor {
                theme.selected_style()
            } else if is_selected {
                theme.ok_style()
            } else {
                Style::default()
            };
            list_lines.push(Line::from(Span::styled(label, style)));
            hitboxes.row_areas.push((
                *filtered_idx,
                Rect {
                    x: chunks[2].x,
                    y: chunks[2].y.saturating_add(row_offset as u16),
                    width: chunks[2].width,
                    height: 1,
                },
            ));
        }
    }
    frame.render_widget(Paragraph::new(list_lines), chunks[2]);

    // Summary line with explicit scroll position indicator
    let shown = rows.len();
    let total = picker.total_count();
    let start_pos = if shown == 0 {
        0
    } else {
        view_picker.scroll_offset + 1
    };
    let end_pos = view_picker.scroll_offset + shown;
    let scroll_badge = if total_filtered > shown {
        let up = if view_picker.scroll_offset > 0 {
            "↑"
        } else {
            " "
        };
        let dn = if end_pos < total_filtered { "↓" } else { " " };
        format!(" [{up}{dn} {start_pos}-{end_pos}/{total_filtered}]")
    } else {
        String::new()
    };
    let summary = if picker.search_query.trim().is_empty() {
        format!(
            "Showing {shown} of {total} available models{scroll_badge}  (↑/↓ or wheel scroll · Enter/Click select)"
        )
    } else {
        format!(
            "Showing {shown} of {total_filtered} matching models ({total} total){scroll_badge} for \"{}\"",
            picker.search_query.trim()
        )
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(summary, theme.muted_style()))),
        chunks[3],
    );

    hitboxes
}

/// Option entry for reusable scrollable dropdown / modal selectors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorOption {
    pub value: String,
    pub label: String,
    pub description: String,
}

impl SelectorOption {
    pub fn new(
        value: impl Into<String>,
        label: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            value: value.into(),
            label: label.into(),
            description: description.into(),
        }
    }
}

/// Reusable scrollable modal / dropdown selector state.
/// Supports keyboard navigation, mouse click/wheel, saved-value indicator,
/// Enter to confirm, and Esc to close without mutating the underlying selection.
#[derive(Debug, Clone)]
pub struct SelectorModalState {
    pub title: String,
    pub options: Vec<SelectorOption>,
    pub saved_value: String,
    pub cursor: usize,
    pub scroll_offset: usize,
    pub viewport_rows: usize,
}

impl SelectorModalState {
    pub fn open(
        title: impl Into<String>,
        options: Vec<SelectorOption>,
        saved_value: impl Into<String>,
    ) -> Self {
        let saved = saved_value.into();
        let initial_cursor = options.iter().position(|o| o.value == saved).unwrap_or(0);
        let mut st = Self {
            title: title.into(),
            options,
            saved_value: saved,
            cursor: initial_cursor,
            scroll_offset: 0,
            viewport_rows: 8,
        };
        st.ensure_cursor_visible();
        st
    }

    pub fn move_up(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            self.ensure_cursor_visible();
        }
    }

    pub fn move_down(&mut self) {
        if !self.options.is_empty() && self.cursor + 1 < self.options.len() {
            self.cursor += 1;
            self.ensure_cursor_visible();
        }
    }

    pub fn page_up(&mut self) {
        let step = self.viewport_rows.max(1);
        self.cursor = self.cursor.saturating_sub(step);
        self.ensure_cursor_visible();
    }

    pub fn page_down(&mut self) {
        if self.options.is_empty() {
            return;
        }
        let step = self.viewport_rows.max(1);
        self.cursor = (self.cursor + step).min(self.options.len() - 1);
        self.ensure_cursor_visible();
    }

    pub fn confirm_focused(&self) -> Option<String> {
        self.options.get(self.cursor).map(|o| o.value.clone())
    }

    pub fn select_index(&mut self, idx: usize) -> Option<String> {
        if idx < self.options.len() {
            self.cursor = idx;
            self.ensure_cursor_visible();
            return Some(self.options[idx].value.clone());
        }
        None
    }

    fn ensure_cursor_visible(&mut self) {
        let max_rows = self.viewport_rows.max(1);
        if self.cursor < self.scroll_offset {
            self.scroll_offset = self.cursor;
        } else if self.cursor >= self.scroll_offset + max_rows {
            self.scroll_offset = self.cursor + 1 - max_rows;
        }
    }
}

/// Interactive row hitboxes for `render_selector_modal`.
#[derive(Debug, Clone, Default)]
pub struct SelectorModalHitboxes {
    pub modal_area: Rect,
    pub row_areas: Vec<(usize, Rect)>,
}

/// Render a centered scrollable modal selector showing all options, active highlight,
/// saved-value `[Current]` badge, item count, and scroll position.
pub fn render_selector_modal(
    frame: &mut Frame<'_>,
    modal: &SelectorModalState,
    theme: &TuiTheme,
) -> SelectorModalHitboxes {
    let area = centered_rect(72, 64, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.telegram))
        .title(Span::styled(
            format!(" {} ", modal.title),
            theme.title_style(),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut hitboxes = SelectorModalHitboxes {
        modal_area: area,
        row_areas: Vec::new(),
    };
    if inner.height < 3 {
        return hitboxes;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(1)])
        .split(inner);

    let max_rows = chunks[0].height as usize;
    let mut view = modal.clone();
    view.viewport_rows = max_rows.max(1);
    view.ensure_cursor_visible();
    let total = view.options.len();
    let start = view.scroll_offset.min(total.saturating_sub(max_rows));
    let end = (start + max_rows).min(total);

    let mut lines: Vec<Line<'static>> = Vec::new();
    for (row_offset, idx) in (start..end).enumerate() {
        let opt = &view.options[idx];
        let is_saved = opt.value == view.saved_value;
        let is_focused = idx == view.cursor;
        let prefix = if is_focused { "❯ " } else { "  " };
        let radio = if is_saved { "●" } else { "○" };
        let badge = if is_saved { "  [Current]" } else { "" };
        let text = if opt.description.is_empty() {
            format!("{prefix}{radio} {}{badge}", opt.label)
        } else {
            format!("{prefix}{radio} {} — {}{badge}", opt.label, opt.description)
        };
        let style = if is_focused {
            theme.selected_style()
        } else if is_saved {
            theme.ok_style()
        } else {
            Style::default()
        };
        lines.push(Line::from(Span::styled(text, style)));
        hitboxes.row_areas.push((
            idx,
            Rect {
                x: chunks[0].x,
                y: chunks[0].y.saturating_add(row_offset as u16),
                width: chunks[0].width,
                height: 1,
            },
        ));
    }
    frame.render_widget(Paragraph::new(lines), chunks[0]);

    let shown = end.saturating_sub(start);
    let pos_text = if shown > 0 {
        format!("Showing {shown} of {total} (items {}-{end})", start + 1)
    } else {
        "No options".to_string()
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!("{pos_text}  |  ↑/↓ scroll · Enter/Click select · Esc cancel"),
            theme.muted_style(),
        ))),
        chunks[1],
    );

    hitboxes
}

/// Standard protected service presets rendered as visible checkboxes.
pub const PROTECTED_SERVICE_PRESETS: &[(&str, &str)] = &[
    ("sshd", "Protect OpenSSH remote access"),
    ("docker", "Protect Docker engine"),
    ("nginx", "Protect Nginx web server"),
    ("ufw", "Protect UFW firewall service"),
];

/// Toggle a service name inside a comma-separated `PROTECTED_SERVICES` value.
pub fn toggle_csv_item(current: Option<&str>, item: &str) -> String {
    let mut items: Vec<String> = current
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if let Some(pos) = items.iter().position(|x| x.eq_ignore_ascii_case(item)) {
        items.remove(pos);
    } else {
        items.push(item.to_string());
    }
    items.join(",")
}

/// Check whether a comma-separated list contains `item` (case-insensitive).
pub fn csv_contains(current: Option<&str>, item: &str) -> bool {
    current
        .unwrap_or("")
        .split(',')
        .any(|s| s.trim().eq_ignore_ascii_case(item))
}

/// Standard visible Log Level options mapped to clean `RUST_LOG` expressions.
pub const LOG_LEVEL_OPTIONS: &[(&str, &str, &str)] = &[
    ("error", "Error", "Errors only (quietest)"),
    ("warn", "Warn", "Warnings and errors"),
    ("info", "Info", "Standard operational logs (recommended)"),
    ("debug", "Debug", "Detailed diagnostic logs"),
    ("trace", "Trace", "Verbose trace logs (troubleshooting)"),
];

/// Extract the active log level key (`error`|`warn`|`info`|`debug`|`trace`) from a `RUST_LOG` string.
pub fn parse_log_level(rust_log: Option<&str>) -> &'static str {
    let raw = rust_log
        .unwrap_or("televity=info,teloxide=warn")
        .to_ascii_lowercase();
    for (key, _, _) in LOG_LEVEL_OPTIONS {
        if raw.contains(&format!("televity={key}")) || raw.trim() == *key {
            return key;
        }
    }
    "info"
}

/// Build a canonical `RUST_LOG` string for a chosen log level.
pub fn format_rust_log_for_level(level: &str) -> String {
    match level {
        "error" => "televity=error,teloxide=error".to_string(),
        "warn" => "televity=warn,teloxide=warn".to_string(),
        "debug" => "televity=debug,teloxide=info".to_string(),
        "trace" => "televity=trace,teloxide=debug".to_string(),
        _ => "televity=info,teloxide=warn".to_string(),
    }
}

/// Standard visible Backup Policy options.
pub const BACKUP_POLICY_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "auto",
        "Automatic before every change",
        "Create verified SHA-256 snapshot before applying edits (recommended)",
    ),
    (
        "daily",
        "Automatic + daily retention",
        "Pre-change snapshot plus daily verified backups",
    ),
    (
        "manual",
        "Manual snapshots only",
        "Create backups only when explicitly requested",
    ),
];

/// Standard visible Permission / Approval Mode options.
pub const APPROVAL_POLICY_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "balanced",
        "Balanced (Recommended)",
        "Routine operations run automatically; sensitive actions request Telegram approval",
    ),
    (
        "strict",
        "Strict",
        "All bridge-checked mutating operations require explicit Telegram approval",
    ),
    (
        "custom",
        "Custom Rules",
        "Configure Automatically Allowed, Require Approval, and Blocked Actions",
    ),
    (
        "yolo",
        "YOLO — No Approval",
        "Run Antigravity without routine tool approval prompts. Terminal sandbox is disabled.",
    ),
];

/// Standard visible Approval Timeout options (seconds).
pub const APPROVAL_TTL_OPTIONS: &[(&str, &str)] = &[
    ("60", "60 seconds — Short approval window"),
    ("120", "120 seconds — Recommended default"),
    ("300", "300 seconds — Extended 5-minute window"),
    ("600", "600 seconds — Long 10-minute window"),
];

/// Standard visible Systemd Restart Policy options.
pub const RESTART_POLICY_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "on-failure",
        "on-failure",
        "Restart automatically on crash (recommended)",
    ),
    ("always", "always", "Always keep the service running"),
    ("no", "no", "Do not restart automatically"),
];

/// Standard visible Systemd Memory Limit options.
pub const MEMORY_LIMIT_OPTIONS: &[(&str, &str)] = &[
    ("512M", "512M — Compact VPS footprint"),
    ("1G", "1G — Recommended default"),
    ("2G", "2G — Heavy multi-task workloads"),
    ("4G", "4G — High-memory server"),
];

/// Standard visible Max Concurrent Tasks options.
pub const CONCURRENCY_OPTIONS: &[(&str, &str)] = &[
    ("1", "1 task — Sequential execution (lowest RAM)"),
    ("2", "2 tasks — Recommended default"),
    ("4", "4 tasks — Parallel topic handling"),
    ("8", "8 tasks — High-concurrency server"),
];

/// Standard visible Service User options.
pub const SERVICE_USER_OPTIONS: &[(&str, &str)] = &[
    ("root", "root — Personal Root VPS Administrator mode"),
    ("televity", "televity — Dedicated non-root service account"),
];

/// Standard visible Working Directory Policy options.
pub const WORKDIR_POLICY_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "workspace_only",
        "Workspace Only",
        "Restrict operations strictly to Default Workspace",
    ),
    (
        "workspace_and_roots",
        "Workspace + Allowed Roots",
        "Allow switching within configured project roots (recommended)",
    ),
    (
        "unrestricted_vps",
        "Full VPS Access",
        "Allow working in any non-secret VPS directory",
    ),
];

/// Standard visible CLI Task Timeout options (seconds).
pub const CLI_TIMEOUT_OPTIONS: &[(&str, &str)] = &[
    (
        "0",
        "Unlimited — No fixed task timeout (recommended for long tasks)",
    ),
    ("600", "600 seconds — 10 min limit"),
    ("1800", "1800 seconds — 30 min limit"),
    ("3600", "3600 seconds — 60 min limit"),
];

/// Standard visible Session History Retention options.
pub const SESSION_RETENTION_OPTIONS: &[(&str, &str, &str)] = &[
    (
        "keep_all",
        "Keep All History",
        "Preserve active and archived session history indefinitely (recommended)",
    ),
    ("90d", "90 Days", "Retain archived sessions for 90 days"),
    ("30d", "30 Days", "Retain archived sessions for 30 days"),
];

/// Standard visible Backup Retention options.
pub const BACKUP_RETENTION_OPTIONS: &[(&str, &str)] = &[
    ("5", "Keep last 5 snapshots"),
    ("10", "Keep last 10 snapshots (recommended)"),
    ("30", "Keep last 30 snapshots"),
    ("unlimited", "Keep all snapshots"),
];

/// Render a clean, compact 1-line CLI header (used on wizard steps and Settings Manager
/// so only Welcome Screen and Installation Complete display the large ASCII banner).
pub fn render_compact_header(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    badge: Option<&str>,
    theme: &TuiTheme,
) {
    if area.height == 0 {
        return;
    }
    let mut spans = vec![
        Span::styled("◆ Televity", theme.title_style()),
        Span::styled(format!("  •  {title}"), Style::default()),
    ];
    if let Some(b) = badge {
        if !b.is_empty() {
            spans.push(Span::styled(format!("  {b}"), theme.warn_style()));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Count how many visual rows a single `Line` occupies when word-wrapped (`Wrap { trim: false }`)
/// inside `inner_width` columns (conservative upper bound matching Ratatui's word wrapper).
fn wrapped_line_rows(line: &Line<'_>, inner_width: usize) -> usize {
    let max_w = inner_width.max(1);
    let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
    if text.is_empty() {
        return 1;
    }
    let mut rows: usize = 1;
    let mut col: usize = 0;
    let mut pending_wrap = false;
    let mut chars = text.chars().peekable();
    while chars.peek().is_some() {
        let is_ws = chars.peek().is_some_and(|c| c.is_whitespace());
        let mut token_len: usize = 0;
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() != is_ws {
                break;
            }
            chars.next();
            token_len += 1;
        }
        if is_ws {
            if col + token_len <= max_w {
                col += token_len;
            } else {
                pending_wrap = true;
                col = 0;
            }
        } else {
            if pending_wrap {
                rows += 1;
                pending_wrap = false;
            }
            if col == 0 {
                if token_len <= max_w {
                    col = token_len;
                } else {
                    rows += (token_len - 1) / max_w;
                    col = ((token_len - 1) % max_w) + 1;
                }
            } else if col + token_len <= max_w {
                col += token_len;
            } else {
                rows += 1;
                if token_len <= max_w {
                    col = token_len;
                } else {
                    rows += (token_len - 1) / max_w;
                    col = ((token_len - 1) % max_w) + 1;
                }
            }
        }
    }
    rows
}

/// Compute exact wrapped visual line positions for `Paragraph::wrap(Wrap { trim: false })`
/// so scrolling and mouse hitboxes ALWAYS keep focused items (like `Continue →`) visible even
/// when long option descriptions wrap across multiple visual rows on 80x24 terminals.
pub fn compute_wrapped_layout(
    lines: &[Line<'_>],
    inner_width: u16,
    focused_logical_line: Option<usize>,
) -> (usize, Option<usize>, Vec<usize>) {
    let w = (inner_width as usize).max(1);
    let mut visual_offsets = Vec::with_capacity(lines.len());
    let mut cur_y: usize = 0;
    for line in lines {
        visual_offsets.push(cur_y);
        cur_y = cur_y.saturating_add(wrapped_line_rows(line, w));
    }
    let focused_visual = focused_logical_line.and_then(|idx| visual_offsets.get(idx).copied());
    (cur_y, focused_visual, visual_offsets)
}

/// Compute vertical scroll offset so the highlighted row stays comfortably visible
/// inside small terminal viewports (never silently hides focused options).
pub fn compute_scroll_offset(
    focused_line: Option<usize>,
    total_lines: usize,
    viewport_height: usize,
) -> u16 {
    if viewport_height == 0 || total_lines <= viewport_height {
        return 0;
    }
    let Some(focus) = focused_line else {
        return 0;
    };
    let half = viewport_height / 2;
    let desired = focus.saturating_sub(half);
    let max_scroll = total_lines.saturating_sub(viewport_height);
    desired.min(max_scroll) as u16
}

/// Render a centered contextual help modal overlay (`?` key).
pub fn render_help_modal(
    frame: &mut Frame<'_>,
    title: &str,
    body_lines: &[&str],
    theme: &TuiTheme,
) {
    let area = centered_rect(72, 62, frame.area());
    frame.render_widget(Clear, area);
    let lines: Vec<Line<'static>> = body_lines
        .iter()
        .map(|l| Line::from((*l).to_string()))
        .collect();
    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme.accent))
                .title(Span::styled(format!(" {title} "), theme.title_style())),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, area);
}

/// Render a wide, scrollable guide modal designed so copyable commands and URLs
/// are never truncated or split mid-line (even on 80x24 terminals).
pub fn render_scrollable_guide_modal(
    frame: &mut Frame<'_>,
    title: &str,
    lines: Vec<Line<'static>>,
    scroll_offset: usize,
    notice: Option<&str>,
    footer_hint: &str,
    theme: &TuiTheme,
) {
    let full = frame.area();
    let target_w = full.width.saturating_sub(4).min(88).max(full.width.min(76));
    let target_h = full
        .height
        .saturating_sub(2)
        .min(28)
        .max(full.height.min(12));
    let x = full
        .x
        .saturating_add(full.width.saturating_sub(target_w) / 2);
    let y = full
        .y
        .saturating_add(full.height.saturating_sub(target_h) / 2);
    let area = Rect {
        x,
        y,
        width: target_w.min(full.width),
        height: target_h.min(full.height),
    };

    frame.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent))
        .title(Span::styled(format!(" {title} "), theme.title_style()));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let notice_h: u16 = if notice.is_some() { 1 } else { 0 };
    let footer_h: u16 = if inner.height >= 4 { 2 } else { 1 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(1),
            Constraint::Length(notice_h),
            Constraint::Length(footer_h),
        ])
        .split(inner);

    let total_lines = lines.len();
    let viewport_h = chunks[0].height as usize;
    let max_scroll = total_lines.saturating_sub(viewport_h);
    let clamped_scroll = scroll_offset.min(max_scroll);

    frame.render_widget(
        Paragraph::new(lines).scroll((clamped_scroll as u16, 0)),
        chunks[0],
    );

    if let Some(msg) = notice {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(" {msg}"),
                theme.ok_style(),
            ))),
            chunks[1],
        );
    }

    let scroll_badge = if total_lines > viewport_h && viewport_h > 0 {
        let start = clamped_scroll + 1;
        let end = (clamped_scroll + viewport_h).min(total_lines);
        let up = if clamped_scroll > 0 { "↑" } else { " " };
        let dn = if clamped_scroll < max_scroll {
            "↓"
        } else {
            " "
        };
        format!("[{up}{dn} {start}-{end}/{total_lines}]  ")
    } else {
        String::new()
    };

    let mut footer_lines = Vec::new();
    if footer_h >= 2 {
        let sep = "─".repeat(chunks[2].width as usize);
        footer_lines.push(Line::from(Span::styled(
            sep,
            Style::default().fg(theme.border),
        )));
    }
    footer_lines.push(Line::from(Span::styled(
        format!(" {scroll_badge}{footer_hint}"),
        theme.muted_style(),
    )));
    frame.render_widget(Paragraph::new(footer_lines), chunks[2]);
}

pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_truecolor_branding_banner_without_raw_escapes() {
        let lines = render_branding_banner_lines(80, ColorCapability::TrueColor);
        assert!(!lines.is_empty());
        for line in &lines {
            for span in &line.spans {
                assert!(
                    !span.content.contains('\x1b'),
                    "raw ANSI escape leaked into ratatui span"
                );
            }
        }
    }

    #[test]
    fn no_color_mode_banner_has_zero_color_styles() {
        let lines = render_branding_banner_lines(80, ColorCapability::NoColor);
        assert!(!lines.is_empty());
        let theme = TuiTheme::for_capability(ColorCapability::NoColor);
        assert_eq!(theme.accent, Color::Reset);
        assert_eq!(theme.telegram, Color::Reset);
    }

    #[test]
    fn mask_secret_input_never_exposes_secret_half() {
        let masked = mask_secret_input("123456789:SUPER_SECRET_BOTFATHER_TOKEN");
        assert!(masked.starts_with("123456789:"));
        assert!(!masked.contains("SUPER_SECRET"));
        assert!(masked.contains('•'));
    }
}

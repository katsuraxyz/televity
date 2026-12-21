//! Centralized Markdown-to-Telegram HTML renderer, HTML-safe multipart chunker,
//! and clean plain-text fallback.
//!
//! Designed strictly for the official Telegram Bot API HTML subset:
//! `<b>`, `<i>`, `<s>`, `<code>`, `<pre>`, `<blockquote>`, `<a href="...">`.
//!
//! Safety guarantees:
//! - Escapes `&`, `<`, `>` in all text and code nodes (and `"` inside attributes).
//! - Preserves snake_case identifiers (`televity`, `user_id`, etc.) without
//!   falsely turning internal underscores into `<i>` tags.
//! - Splits long messages at Markdown block / line / UTF-16 code-unit boundaries so every
//!   emitted chunk is a self-contained, strictly balanced HTML document (re-opening/closing
//!   fenced code blocks and blockquotes across chunks without ever cutting tags or emojis).
//! - Produces a clean plain-text fallback (free of raw Markdown syntax clutter) when Telegram
//!   rejects HTML entities.

use crate::formatting::TELEGRAM_SAFE_CHUNK_CHARS;

/// A single ready-to-send Telegram message chunk containing both Telegram-compatible HTML
/// and a clean plain-text fallback (never raw Markdown full of backticks/asterisks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedTelegramChunk {
    pub html: String,
    pub plain_fallback: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MdBlock {
    CodeBlock { lang: Option<String>, code: String },
    Heading(String),
    Blockquote(Vec<String>),
    BulletList(Vec<(usize, String)>),
    OrderedList(Vec<(usize, String, String)>),
    Rule,
    Paragraph(Vec<String>),
}

/// Render Markdown into a single Telegram-compatible HTML string (for short text / captions).
pub fn render_markdown_to_telegram_html(markdown: &str) -> String {
    let trimmed = markdown.trim();
    if trimmed.is_empty() {
        return escape_html("(Antigravity returned an empty response.)");
    }
    let blocks = parse_blocks(trimmed);
    blocks
        .iter()
        .map(render_block_html)
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Convert Markdown into clean, readable plain text with raw Markdown symbols stripped
/// (used ONLY as fallback if Telegram rejects `parse_mode=HTML`).
pub fn markdown_to_clean_plain_text(markdown: &str) -> String {
    let trimmed = markdown.trim();
    if trimmed.is_empty() {
        return "(Antigravity returned an empty response.)".to_string();
    }
    let blocks = parse_blocks(trimmed);
    blocks
        .iter()
        .map(render_block_plain)
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Render Markdown into one or more Telegram-safe chunks, each strictly within `max_utf16_units`
/// (Telegram's hard limit is 4096 UTF-16 code units), with balanced HTML tags, preserved
/// code blocks across splits, UTF-8/emoji safety, and paired clean plain-text fallbacks.
pub fn render_markdown_to_telegram_chunks(
    markdown: &str,
    max_utf16_units: usize,
) -> Vec<RenderedTelegramChunk> {
    let trimmed = markdown.trim();
    if trimmed.is_empty() {
        let placeholder = "(Antigravity returned an empty response.)";
        return vec![RenderedTelegramChunk {
            html: escape_html(placeholder),
            plain_fallback: placeholder.to_string(),
        }];
    }

    // Enforce safe headroom below Telegram's 4096 UTF-16 code-unit limit so `[Part X/Y]` fits.
    let chunk_budget = max_utf16_units.clamp(128, TELEGRAM_SAFE_CHUNK_CHARS);
    let blocks = parse_blocks(trimmed);

    // First expand any single block whose rendered HTML exceeds `chunk_budget` into smaller
    // self-contained blocks (e.g., splitting a huge code block cleanly with proper fences).
    let mut atomic_blocks: Vec<MdBlock> = Vec::new();
    for block in blocks {
        split_oversized_block(block, chunk_budget, &mut atomic_blocks);
    }

    // Greedily pack atomic blocks into chunks without exceeding `chunk_budget` UTF-16 units.
    let mut raw_chunks: Vec<(String, String)> = Vec::new();
    let mut cur_html = String::new();
    let mut cur_plain = String::new();

    for block in atomic_blocks {
        let b_html = render_block_html(&block);
        let b_plain = render_block_plain(&block);

        if cur_html.is_empty() {
            cur_html = b_html;
            cur_plain = b_plain;
            continue;
        }

        let sep_units = 2; // "\n\n"
        if utf16_len(&cur_html) + sep_units + utf16_len(&b_html) <= chunk_budget
            && utf16_len(&cur_plain) + sep_units + utf16_len(&b_plain) <= chunk_budget
        {
            cur_html.push_str("\n\n");
            cur_html.push_str(&b_html);
            cur_plain.push_str("\n\n");
            cur_plain.push_str(&b_plain);
        } else {
            raw_chunks.push((
                std::mem::take(&mut cur_html),
                std::mem::take(&mut cur_plain),
            ));
            cur_html = b_html;
            cur_plain = b_plain;
        }
    }

    if !cur_html.is_empty() {
        raw_chunks.push((cur_html, cur_plain));
    }

    if raw_chunks.len() <= 1 {
        return raw_chunks
            .into_iter()
            .map(|(html, plain_fallback)| RenderedTelegramChunk {
                html,
                plain_fallback,
            })
            .collect();
    }

    let total = raw_chunks.len();
    raw_chunks
        .into_iter()
        .enumerate()
        .map(|(i, (html, plain))| RenderedTelegramChunk {
            html: format!("<b>[Part {}/{}]</b>\n{}", i + 1, total, html),
            plain_fallback: format!("[Part {}/{}]\n{}", i + 1, total, plain),
        })
        .collect()
}

/// Escape text for Telegram HTML text nodes (`&`, `<`, `>`).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape text for Telegram HTML attribute values (e.g. `href="..."`, `class="..."`).
fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Verify that all Telegram HTML tags in `html` are strictly balanced and properly nested.
pub fn verify_balanced_telegram_html(html: &str) -> bool {
    let mut stack: Vec<&str> = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = html[i..].find('>') else {
                return false;
            };
            let tag_content = &html[i + 1..i + rel_end];
            if let Some(closing) = tag_content.strip_prefix('/') {
                let name = closing.trim();
                match stack.pop() {
                    Some(open) if open == name => {}
                    _ => return false,
                }
            } else {
                let name = tag_content.split_whitespace().next().unwrap_or("").trim();
                if !matches!(
                    name,
                    "b" | "i" | "s" | "u" | "code" | "pre" | "blockquote" | "a"
                ) {
                    return false;
                }
                stack.push(name);
            }
            i += rel_end + 1;
        } else {
            let ch_len = html[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
        }
    }

    stack.is_empty()
}

fn parse_blocks(markdown: &str) -> Vec<MdBlock> {
    let normalized = markdown.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // 1. Fenced code block (``` or ~~~)
        if let Some((fence_char, fence_len, lang)) = parse_fence_open(trimmed) {
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() {
                if is_fence_close(lines[i].trim(), fence_char, fence_len) {
                    i += 1;
                    break;
                }
                code_lines.push(lines[i]);
                i += 1;
            }
            blocks.push(MdBlock::CodeBlock {
                lang,
                code: code_lines.join("\n"),
            });
            continue;
        }

        // 2. Horizontal rule (---, ***, ___)
        if is_horizontal_rule(trimmed) {
            blocks.push(MdBlock::Rule);
            i += 1;
            continue;
        }

        // 3. ATX Heading (# .. ######)
        if let Some(heading_text) = parse_heading(trimmed) {
            blocks.push(MdBlock::Heading(heading_text.to_string()));
            i += 1;
            continue;
        }

        // 4. Blockquote (> ...)
        if trimmed.starts_with('>') {
            let mut quote_lines = Vec::new();
            while i < lines.len() {
                let qtrim = lines[i].trim();
                if let Some(rest) = qtrim.strip_prefix('>') {
                    quote_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(MdBlock::Blockquote(quote_lines));
            continue;
        }

        // 5. Unordered bullet list (- item / * item / + item)
        if parse_bullet_item(line).is_some() {
            let mut items = Vec::new();
            while i < lines.len() {
                if let Some((indent, content)) = parse_bullet_item(lines[i]) {
                    items.push((indent, content.to_string()));
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(MdBlock::BulletList(items));
            continue;
        }

        // 6. Ordered numbered list (1. item / 2) item)
        if parse_ordered_item(line).is_some() {
            let mut items = Vec::new();
            while i < lines.len() {
                if let Some((indent, num, content)) = parse_ordered_item(lines[i]) {
                    items.push((indent, num.to_string(), content.to_string()));
                    i += 1;
                } else {
                    break;
                }
            }
            blocks.push(MdBlock::OrderedList(items));
            continue;
        }

        // 7. Paragraph (consecutive non-empty, non-block-start lines)
        let mut para_lines = Vec::new();
        while i < lines.len() {
            let cur = lines[i];
            let ctrim = cur.trim();
            if ctrim.is_empty()
                || parse_fence_open(ctrim).is_some()
                || is_horizontal_rule(ctrim)
                || parse_heading(ctrim).is_some()
                || ctrim.starts_with('>')
                || parse_bullet_item(cur).is_some()
                || parse_ordered_item(cur).is_some()
            {
                break;
            }
            para_lines.push(cur.to_string());
            i += 1;
        }
        if !para_lines.is_empty() {
            blocks.push(MdBlock::Paragraph(para_lines));
        }
    }

    blocks
}

fn parse_fence_open(trimmed: &str) -> Option<(char, usize, Option<String>)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let fence_len = trimmed.chars().take_while(|&c| c == first).count();
    if fence_len < 3 {
        return None;
    }
    let info = trimmed[fence_len..].trim();
    // An inline code span like ```foo``` on a single line is NOT a fenced block opener.
    if first == '`' && info.contains('`') {
        return None;
    }
    let lang = info
        .split_whitespace()
        .next()
        .map(sanitize_code_lang)
        .filter(|s| !s.is_empty());
    Some((first, fence_len, lang))
}

fn is_fence_close(trimmed: &str, fence_char: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn sanitize_code_lang(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '#' | '.'))
        .take(24)
        .collect()
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 3 {
        return false;
    }
    let first = compact.chars().next().unwrap_or(' ');
    matches!(first, '-' | '*' | '_') && compact.chars().all(|c| c == first)
}

fn parse_heading(trimmed: &str) -> Option<&str> {
    let hashes = trimmed.chars().take_while(|&c| c == '#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        None
    } else {
        Some(title)
    }
}

fn parse_bullet_item(line: &str) -> Option<(usize, &str)> {
    let leading_spaces = line.chars().take_while(|&c| c == ' ').count();
    let rest = &line[leading_spaces..];
    for prefix in ["- ", "* ", "+ "] {
        if let Some(content) = rest.strip_prefix(prefix) {
            return Some((leading_spaces / 2, content.trim_end()));
        }
    }
    None
}

fn parse_ordered_item(line: &str) -> Option<(usize, &str, &str)> {
    let leading_spaces = line.chars().take_while(|&c| c == ' ').count();
    let rest = &line[leading_spaces..];
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits > 4 {
        return None;
    }
    let after_digits = &rest[digits..];
    let content = after_digits
        .strip_prefix(". ")
        .or_else(|| after_digits.strip_prefix(") "))?;
    Some((leading_spaces / 2, &rest[..digits], content.trim_end()))
}

fn render_block_html(block: &MdBlock) -> String {
    match block {
        MdBlock::CodeBlock { lang, code } => {
            let escaped = escape_html(code);
            match lang.as_deref() {
                Some(l) if !l.is_empty() => format!(
                    "<pre><code class=\"language-{}\">{}</code></pre>",
                    escape_html_attr(l),
                    escaped
                ),
                _ => format!("<pre><code>{}</code></pre>", escaped),
            }
        }
        MdBlock::Heading(title) => {
            let inner = render_inline_recursive(
                title,
                0,
                true,
                InlineCtx {
                    in_bold: true,
                    in_italic: false,
                    in_strike: false,
                },
            );
            format!("<b>{inner}</b>")
        }
        MdBlock::Blockquote(lines) => {
            let inner = lines
                .iter()
                .map(|l| render_inline_html(l))
                .collect::<Vec<_>>()
                .join("\n");
            format!("<blockquote>{inner}</blockquote>")
        }
        MdBlock::BulletList(items) => items
            .iter()
            .map(|(depth, text)| {
                let indent = "  ".repeat((*depth).min(4));
                format!("{indent}• {}", render_inline_html(text))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        MdBlock::OrderedList(items) => items
            .iter()
            .map(|(depth, num, text)| {
                let indent = "  ".repeat((*depth).min(4));
                format!("{indent}{num}. {}", render_inline_html(text))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        MdBlock::Rule => "──────────".to_string(),
        MdBlock::Paragraph(lines) => lines
            .iter()
            .map(|l| render_inline_html(l))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn render_block_plain(block: &MdBlock) -> String {
    match block {
        MdBlock::CodeBlock { code, .. } => code.clone(),
        MdBlock::Heading(title) => render_inline_plain(title),
        MdBlock::Blockquote(lines) => lines
            .iter()
            .map(|l| format!("| {}", render_inline_plain(l)))
            .collect::<Vec<_>>()
            .join("\n"),
        MdBlock::BulletList(items) => items
            .iter()
            .map(|(depth, text)| {
                let indent = "  ".repeat((*depth).min(4));
                format!("{indent}• {}", render_inline_plain(text))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        MdBlock::OrderedList(items) => items
            .iter()
            .map(|(depth, num, text)| {
                let indent = "  ".repeat((*depth).min(4));
                format!("{indent}{num}. {}", render_inline_plain(text))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        MdBlock::Rule => "──────────".to_string(),
        MdBlock::Paragraph(lines) => lines
            .iter()
            .map(|l| render_inline_plain(l))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Split an oversized Markdown block into smaller valid `MdBlock` pieces so every rendered
/// chunk stays safely within `budget` UTF-16 code units with balanced HTML tags.
fn split_oversized_block(block: MdBlock, budget: usize, out: &mut Vec<MdBlock>) {
    let html = render_block_html(&block);
    let plain = render_block_plain(&block);
    if utf16_len(&html) <= budget && utf16_len(&plain) <= budget {
        out.push(block);
        return;
    }

    match block {
        MdBlock::CodeBlock { lang, code } => {
            // Reserve overhead for `<pre><code class="language-..."></code></pre>`.
            let overhead = 64usize;
            let max_code_units = budget.saturating_sub(overhead).max(64);
            let mut cur_lines: Vec<String> = Vec::new();
            let mut cur_units = 0usize;

            for line in code.lines() {
                let escaped_line = escape_html(line);
                let line_units = utf16_len(&escaped_line);
                if line_units > max_code_units {
                    if !cur_lines.is_empty() {
                        out.push(MdBlock::CodeBlock {
                            lang: lang.clone(),
                            code: std::mem::take(&mut cur_lines).join("\n"),
                        });
                        cur_units = 0;
                    }
                    for piece in split_raw_text_for_escaped_budget(line, max_code_units) {
                        out.push(MdBlock::CodeBlock {
                            lang: lang.clone(),
                            code: piece,
                        });
                    }
                    continue;
                }

                let extra = if cur_lines.is_empty() {
                    line_units
                } else {
                    1 + line_units
                };
                if cur_units + extra > max_code_units && !cur_lines.is_empty() {
                    out.push(MdBlock::CodeBlock {
                        lang: lang.clone(),
                        code: std::mem::take(&mut cur_lines).join("\n"),
                    });
                    cur_units = line_units;
                    cur_lines.push(line.to_string());
                } else {
                    cur_units += extra;
                    cur_lines.push(line.to_string());
                }
            }
            if !cur_lines.is_empty() {
                out.push(MdBlock::CodeBlock {
                    lang,
                    code: cur_lines.join("\n"),
                });
            }
        }
        MdBlock::Blockquote(lines) => {
            let max_inner = budget.saturating_sub(40).max(64);
            let mut acc: Vec<String> = Vec::new();
            for line in lines {
                let pieces = split_inline_markdown_line(&line, max_inner);
                for p in pieces {
                    acc.push(p);
                    let candidate = MdBlock::Blockquote(acc.clone());
                    if utf16_len(&render_block_html(&candidate)) > budget && acc.len() > 1 {
                        let last = acc.pop().unwrap();
                        out.push(MdBlock::Blockquote(std::mem::take(&mut acc)));
                        acc.push(last);
                    }
                }
            }
            if !acc.is_empty() {
                out.push(MdBlock::Blockquote(acc));
            }
        }
        MdBlock::BulletList(items) => {
            let max_inner = budget.saturating_sub(24).max(64);
            let mut acc: Vec<(usize, String)> = Vec::new();
            for (depth, item) in items {
                for piece in split_inline_markdown_line(&item, max_inner) {
                    acc.push((depth, piece));
                    let candidate = MdBlock::BulletList(acc.clone());
                    if utf16_len(&render_block_html(&candidate)) > budget && acc.len() > 1 {
                        let last = acc.pop().unwrap();
                        out.push(MdBlock::BulletList(std::mem::take(&mut acc)));
                        acc.push(last);
                    }
                }
            }
            if !acc.is_empty() {
                out.push(MdBlock::BulletList(acc));
            }
        }
        MdBlock::OrderedList(items) => {
            let max_inner = budget.saturating_sub(24).max(64);
            let mut acc: Vec<(usize, String, String)> = Vec::new();
            for (depth, num, item) in items {
                for piece in split_inline_markdown_line(&item, max_inner) {
                    acc.push((depth, num.clone(), piece));
                    let candidate = MdBlock::OrderedList(acc.clone());
                    if utf16_len(&render_block_html(&candidate)) > budget && acc.len() > 1 {
                        let last = acc.pop().unwrap();
                        out.push(MdBlock::OrderedList(std::mem::take(&mut acc)));
                        acc.push(last);
                    }
                }
            }
            if !acc.is_empty() {
                out.push(MdBlock::OrderedList(acc));
            }
        }
        MdBlock::Heading(title) => {
            let max_inner = budget.saturating_sub(16).max(64);
            for piece in split_inline_markdown_line(&title, max_inner) {
                out.push(MdBlock::Heading(piece));
            }
        }
        MdBlock::Paragraph(lines) => {
            let max_inner = budget.saturating_sub(16).max(64);
            let mut acc: Vec<String> = Vec::new();
            for line in lines {
                for piece in split_inline_markdown_line(&line, max_inner) {
                    acc.push(piece);
                    let candidate = MdBlock::Paragraph(acc.clone());
                    if utf16_len(&render_block_html(&candidate)) > budget && acc.len() > 1 {
                        let last = acc.pop().unwrap();
                        out.push(MdBlock::Paragraph(std::mem::take(&mut acc)));
                        acc.push(last);
                    }
                }
            }
            if !acc.is_empty() {
                out.push(MdBlock::Paragraph(acc));
            }
        }
        MdBlock::Rule => out.push(MdBlock::Rule),
    }
}

/// Split a single very long line so its HTML-escaped representation stays within `max_escaped_utf16`
/// without ever splitting inside a UTF-8 character or surrogate-pair emoji.
fn split_raw_text_for_escaped_budget(line: &str, max_escaped_utf16: usize) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = line;
    while !rest.is_empty() {
        let mut units = 0usize;
        let mut cut = 0usize;
        for (idx, ch) in rest.char_indices() {
            let ch_units = escaped_char_utf16_len(ch);
            if units + ch_units > max_escaped_utf16 && cut > 0 {
                break;
            }
            units += ch_units;
            cut = idx + ch.len_utf8();
        }
        if cut == 0 {
            cut = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        parts.push(rest[..cut].to_string());
        rest = &rest[cut..];
    }
    parts
}

/// Split a long inline Markdown line on word/UTF-16 boundaries so its rendered HTML stays
/// safely under `max_html_utf16` while never panicking on multibyte Unicode or emojis.
fn split_inline_markdown_line(line: &str, max_html_utf16: usize) -> Vec<String> {
    if utf16_len(&render_inline_html(line)) <= max_html_utf16 {
        return vec![line.to_string()];
    }

    let mut parts = Vec::new();
    let mut rest = line.trim();
    // Conservative raw slice target accounts for HTML escaping & inline tag expansion.
    let raw_target = (max_html_utf16 * 3 / 4).max(48);

    while !rest.is_empty() {
        if utf16_len(&render_inline_html(rest)) <= max_html_utf16 {
            parts.push(rest.to_string());
            break;
        }
        let mut byte_limit = nth_utf16_boundary_byte_idx(rest, raw_target);
        // Shrink if rendered HTML still exceeds budget (e.g. heavy `<` / `&` escaping).
        while byte_limit > 0 && utf16_len(&render_inline_html(&rest[..byte_limit])) > max_html_utf16
        {
            let next_units = (utf16_len(&rest[..byte_limit]) * 3 / 4).max(16);
            let next_limit = nth_utf16_boundary_byte_idx(rest, next_units);
            if next_limit >= byte_limit {
                break;
            }
            byte_limit = next_limit;
        }

        let window = &rest[..byte_limit];
        let mut split_at = window
            .rfind(' ')
            .filter(|&pos| pos >= byte_limit / 2)
            .unwrap_or(byte_limit);
        if split_at == 0 || !rest.is_char_boundary(split_at) {
            split_at = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }

        let chunk = rest[..split_at].trim_end();
        if !chunk.is_empty() {
            parts.push(chunk.to_string());
        }
        rest = rest[split_at..].trim_start();
    }

    if parts.is_empty() {
        parts.push(String::new());
    }
    parts
}

fn escaped_char_utf16_len(ch: char) -> usize {
    match ch {
        '&' => 5,       // "&amp;"
        '<' | '>' => 4, // "&lt;" / "&gt;"
        _ => ch.len_utf16(),
    }
}

fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

fn nth_utf16_boundary_byte_idx(s: &str, max_utf16: usize) -> usize {
    let mut units = 0usize;
    let mut last_valid = 0usize;
    for (idx, ch) in s.char_indices() {
        let ch_units = ch.len_utf16();
        if units + ch_units > max_utf16 {
            return if last_valid > 0 {
                last_valid
            } else {
                idx + ch.len_utf8()
            };
        }
        units += ch_units;
        last_valid = idx + ch.len_utf8();
    }
    s.len()
}

#[derive(Debug, Clone, Copy, Default)]
struct InlineCtx {
    in_bold: bool,
    in_italic: bool,
    in_strike: bool,
}

/// Render inline Markdown into Telegram HTML, supporting nested bold, italic, strikethrough,
/// inline code, links, and strict HTML entity escaping.
pub fn render_inline_html(input: &str) -> String {
    render_inline_recursive(input, 0, true, InlineCtx::default())
}

/// Render inline Markdown into clean plain text (stripping formatting markers cleanly).
pub fn render_inline_plain(input: &str) -> String {
    render_inline_recursive(input, 0, false, InlineCtx::default())
}

fn render_inline_recursive(input: &str, depth: usize, as_html: bool, ctx: InlineCtx) -> String {
    // Guard against pathological deeply nested markers.
    if depth >= 8 {
        return if as_html {
            escape_html(input)
        } else {
            input.to_string()
        };
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 16);
    let mut i = 0usize;

    while i < len {
        // 1. Backslash escape of Markdown punctuation (\*, \_, \`, \[, \], \\)
        if bytes[i] == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if matches!(
                next,
                b'\\' | b'`' | b'*' | b'_' | b'~' | b'[' | b']' | b'(' | b')' | b'#' | b'>'
            ) {
                let s = &input[i + 1..i + 2];
                if as_html {
                    out.push_str(&escape_html(s));
                } else {
                    out.push_str(s);
                }
                i += 2;
                continue;
            }
        }

        // 2. Inline code (`...` or ``...``)
        if bytes[i] == b'`' {
            let tick_count = input[i..].bytes().take_while(|&b| b == b'`').count();
            let delim = &input[i..i + tick_count];
            let content_start = i + tick_count;
            if let Some(rel_end) = input[content_start..].find(delim) {
                let raw_code = &input[content_start..content_start + rel_end];
                if as_html {
                    out.push_str("<code>");
                    out.push_str(&escape_html(raw_code));
                    out.push_str("</code>");
                } else {
                    out.push_str(raw_code);
                }
                i = content_start + rel_end + tick_count;
                continue;
            }
        }

        // 3. Markdown link: [label](url)
        if bytes[i] == b'[' {
            if let Some((label, url, next_i)) = parse_markdown_link(input, i) {
                if is_safe_link_url(url) {
                    let rendered_label = render_inline_recursive(label, depth + 1, as_html, ctx);
                    if as_html {
                        out.push_str("<a href=\"");
                        out.push_str(&escape_html_attr(url));
                        out.push_str("\">");
                        out.push_str(&rendered_label);
                        out.push_str("</a>");
                    } else if rendered_label == url {
                        out.push_str(url);
                    } else {
                        out.push_str(&rendered_label);
                        out.push_str(" (");
                        out.push_str(url);
                        out.push(')');
                    }
                    i = next_i;
                    continue;
                } else if is_file_link_url(url) {
                    // Never emit `<a href="file://...">` — Telegram rejects/blocks it.
                    // Render the label cleanly as escaped inline code instead of raw Markdown.
                    if as_html {
                        out.push_str("<code>");
                        out.push_str(&escape_html(label));
                        out.push_str("</code>");
                    } else {
                        out.push_str(label);
                    }
                    i = next_i;
                    continue;
                }
            }
        }

        // 4. Bold + Italic (***text*** or ___text___)
        if input[i..].starts_with("***") {
            if let Some(end) = find_closing_delimiter(input, i + 3, "***", false) {
                let inner = &input[i + 3..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_bold: true,
                        in_italic: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html {
                        if !ctx.in_bold {
                            out.push_str("<b>");
                        }
                        if !ctx.in_italic {
                            out.push_str("<i>");
                        }
                        out.push_str(&rendered);
                        if !ctx.in_italic {
                            out.push_str("</i>");
                        }
                        if !ctx.in_bold {
                            out.push_str("</b>");
                        }
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 3;
                    continue;
                }
            }
        }
        if input[i..].starts_with("___") && is_underscore_opener_boundary(input, i) {
            if let Some(end) = find_closing_delimiter(input, i + 3, "___", true) {
                let inner = &input[i + 3..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_bold: true,
                        in_italic: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html {
                        if !ctx.in_bold {
                            out.push_str("<b>");
                        }
                        if !ctx.in_italic {
                            out.push_str("<i>");
                        }
                        out.push_str(&rendered);
                        if !ctx.in_italic {
                            out.push_str("</i>");
                        }
                        if !ctx.in_bold {
                            out.push_str("</b>");
                        }
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 3;
                    continue;
                }
            }
        }

        // 5. Bold (**text** or __text__)
        if input[i..].starts_with("**") {
            if let Some(end) = find_closing_delimiter(input, i + 2, "**", false) {
                let inner = &input[i + 2..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_bold: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html && !ctx.in_bold {
                        out.push_str("<b>");
                        out.push_str(&rendered);
                        out.push_str("</b>");
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 2;
                    continue;
                }
            }
        }
        if input[i..].starts_with("__") && is_underscore_opener_boundary(input, i) {
            if let Some(end) = find_closing_delimiter(input, i + 2, "__", true) {
                let inner = &input[i + 2..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_bold: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html && !ctx.in_bold {
                        out.push_str("<b>");
                        out.push_str(&rendered);
                        out.push_str("</b>");
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 2;
                    continue;
                }
            }
        }

        // 6. Strikethrough (~~text~~)
        if input[i..].starts_with("~~") {
            if let Some(end) = find_closing_delimiter(input, i + 2, "~~", false) {
                let inner = &input[i + 2..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_strike: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html && !ctx.in_strike {
                        out.push_str("<s>");
                        out.push_str(&rendered);
                        out.push_str("</s>");
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 2;
                    continue;
                }
            }
        }

        // 7. Italic (*text* or _text_) — never breaks snake_case identifiers
        if bytes[i] == b'*'
            && !input[i..].starts_with("**")
            && i + 1 < len
            && !bytes[i + 1].is_ascii_whitespace()
        {
            if let Some(end) = find_single_emphasis_close(input, i + 1, b'*', false) {
                let inner = &input[i + 1..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_italic: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html && !ctx.in_italic {
                        out.push_str("<i>");
                        out.push_str(&rendered);
                        out.push_str("</i>");
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 1;
                    continue;
                }
            }
        }
        if bytes[i] == b'_'
            && !input[i..].starts_with("__")
            && is_underscore_opener_boundary(input, i)
            && i + 1 < len
            && !bytes[i + 1].is_ascii_whitespace()
        {
            if let Some(end) = find_single_emphasis_close(input, i + 1, b'_', true) {
                let inner = &input[i + 1..end];
                if !inner.trim().is_empty() {
                    let next_ctx = InlineCtx {
                        in_italic: true,
                        ..ctx
                    };
                    let rendered = render_inline_recursive(inner, depth + 1, as_html, next_ctx);
                    if as_html && !ctx.in_italic {
                        out.push_str("<i>");
                        out.push_str(&rendered);
                        out.push_str("</i>");
                    } else {
                        out.push_str(&rendered);
                    }
                    i = end + 1;
                    continue;
                }
            }
        }

        // 8. Normal UTF-8 character (with HTML escaping when rendering HTML)
        let ch = input[i..].chars().next().unwrap();
        if as_html {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                _ => out.push(ch),
            }
        } else {
            out.push(ch);
        }
        i += ch.len_utf8();
    }

    out
}

fn is_underscore_opener_boundary(input: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = input[..idx].chars().next_back().unwrap_or(' ');
    !prev.is_ascii_alphanumeric()
}

fn is_underscore_closer_boundary(input: &str, after_idx: usize) -> bool {
    if after_idx >= input.len() {
        return true;
    }
    let next = input[after_idx..].chars().next().unwrap_or(' ');
    !next.is_ascii_alphanumeric()
}

/// Find closing multi-char delimiter (`**`, `__`, `***`, `___`, `~~`), skipping over inline code spans.
fn find_closing_delimiter(
    input: &str,
    start: usize,
    delim: &str,
    require_word_boundary: bool,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let dlen = delim.len();
    let mut i = start;
    while i + dlen <= bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let ticks = input[i..].bytes().take_while(|&b| b == b'`').count();
            let tick_delim = &input[i..i + ticks];
            if let Some(rel) = input[i + ticks..].find(tick_delim) {
                i = i + ticks + rel + ticks;
                continue;
            }
        }
        if input[i..].starts_with(delim) && i > start {
            let prev_ws = input[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
            let boundary_ok =
                !require_word_boundary || is_underscore_closer_boundary(input, i + dlen);
            if !prev_ws && boundary_ok {
                return Some(i);
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    None
}

/// Find closing single `*` or `_`, skipping inline code spans and doubled `**`/`__`.
fn find_single_emphasis_close(
    input: &str,
    start: usize,
    marker: u8,
    require_word_boundary: bool,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let ticks = input[i..].bytes().take_while(|&b| b == b'`').count();
            let tick_delim = &input[i..i + ticks];
            if let Some(rel) = input[i + ticks..].find(tick_delim) {
                i = i + ticks + rel + ticks;
                continue;
            }
        }
        if bytes[i] == marker {
            // Skip doubled markers (`**` / `__`) when searching for a single emphasis closer.
            if i + 1 < bytes.len() && bytes[i + 1] == marker {
                i += 2;
                continue;
            }
            let prev_ws = input[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
            let boundary_ok = !require_word_boundary || is_underscore_closer_boundary(input, i + 1);
            if i > start && !prev_ws && boundary_ok {
                return Some(i);
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    None
}

/// Parse `[label](url)` starting at `start` (where `bytes[start] == b'['`), supporting
/// nested inline code / brackets inside `label` and balanced parentheses inside `url`.
fn parse_markdown_link(input: &str, start: usize) -> Option<(&str, &str, usize)> {
    let bytes = input.as_bytes();
    let mut i = start + 1;
    let mut bracket_depth = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let ticks = input[i..].bytes().take_while(|&b| b == b'`').count();
            let tick_delim = &input[i..i + ticks];
            if let Some(rel) = input[i + ticks..].find(tick_delim) {
                i = i + ticks + rel + ticks;
                continue;
            }
        }
        if bytes[i] == b'[' {
            bracket_depth += 1;
        } else if bytes[i] == b']' {
            bracket_depth -= 1;
            if bracket_depth == 0 {
                break;
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }
    if bracket_depth != 0 || i + 1 >= bytes.len() || bytes[i + 1] != b'(' {
        return None;
    }

    let label = &input[start + 1..i];
    if label.trim().is_empty() {
        return None;
    }

    let url_start = i + 2;
    let mut j = url_start;
    let mut paren_depth = 1usize;
    while j < bytes.len() {
        if bytes[j] == b'(' {
            paren_depth += 1;
        } else if bytes[j] == b')' {
            paren_depth -= 1;
            if paren_depth == 0 {
                break;
            }
        } else if bytes[j].is_ascii_whitespace() {
            return None;
        }
        let ch_len = input[j..].chars().next().map_or(1, char::len_utf8);
        j += ch_len;
    }
    if paren_depth != 0 {
        return None;
    }

    let url = input[url_start..j].trim();
    if url.is_empty() {
        return None;
    }
    Some((label, url, j + 1))
}

fn is_safe_link_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("tg://")
        || lower.starts_with("mailto:")
}

fn is_file_link_url(url: &str) -> bool {
    url.to_ascii_lowercase().starts_with("file://")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_inline_code_and_fenced_code_blocks_without_literal_backticks() {
        let md = "Hasil `id -u`:\n\n```text\n0\n```";
        let html = render_markdown_to_telegram_html(md);
        assert_eq!(
            html,
            "Hasil <code>id -u</code>:\n\n<pre><code class=\"language-text\">0</code></pre>"
        );
        assert!(verify_balanced_telegram_html(&html));
        assert!(!html.contains("```"));

        let unlabeled = "```\necho ok\n```";
        let html2 = render_markdown_to_telegram_html(unlabeled);
        assert_eq!(html2, "<pre><code>echo ok</code></pre>");
        assert!(verify_balanced_telegram_html(&html2));
    }

    #[test]
    fn renders_headings_lists_blockquotes_links_and_nested_formatting() {
        let md = "# Ringkasan Audit\n\n\
                  ## Detail\n\n\
                  Teks **tebal dengan *miring* dan `kode`** serta ***tebal miring*** dan ~~coret~~.\n\n\
                  - Item pertama dengan [**link tebal**](https://antigravity.google/docs)\n\
                  - Item kedua `snake_case_var` dan televity_bridge\n\n\
                  1. Langkah satu\n\
                  2. Langkah dua\n\n\
                  > Kutipan penting dengan **bold** dan `cmd`";

        let html = render_markdown_to_telegram_html(md);
        assert!(verify_balanced_telegram_html(&html));
        assert!(html.contains("<b>Ringkasan Audit</b>"));
        assert!(html.contains("<b>Detail</b>"));
        assert!(html.contains("<b>tebal dengan <i>miring</i> dan <code>kode</code></b>"));
        assert!(html.contains("<b><i>tebal miring</i></b>"));
        assert!(html.contains("<s>coret</s>"));
        assert!(html.contains("• Item pertama dengan <a href=\"https://antigravity.google/docs\"><b>link tebal</b></a>"));
        // Snake_case identifiers must NEVER be mangled into <i>
        assert!(html.contains("televity_bridge"));
        assert!(!html.contains("televity<i>bridge</i>"));
        assert!(html.contains("1. Langkah satu\n2. Langkah dua"));
        assert!(html.contains(
            "<blockquote>Kutipan penting dengan <b>bold</b> dan <code>cmd</code></blockquote>"
        ));
    }

    #[test]
    fn escapes_html_special_characters_safely_in_text_and_code() {
        let md = "Bandingkan `a < b && c > d` dan <script>alert(\"x\")</script> & Vec<String>.\n\n\
                  ```rust\nfn f(x: Vec<String>) -> bool { x.len() > 0 && x[0] < \"z\" }\n```";
        let html = render_markdown_to_telegram_html(md);
        assert!(verify_balanced_telegram_html(&html));
        assert!(html.contains("<code>a &lt; b &amp;&amp; c &gt; d</code>"));
        assert!(html.contains("&lt;script&gt;alert(\"x\")&lt;/script&gt; &amp; Vec&lt;String&gt;"));
        assert!(html.contains("&lt;String&gt;) -&gt; bool { x.len() &gt; 0 &amp;&amp;"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn handles_emojis_utf8_and_splits_long_code_blocks_with_balanced_html() {
        let code_lines = (0..180)
            .map(|i| format!("line_{i}: 🦈 — 你好 日本語 <tag_{i}> & ok"))
            .collect::<Vec<_>>()
            .join("\n");
        let md = format!("# Laporan 🦈\n\n```bash\n{code_lines}\n```\n\nSelesai 🚀.");

        let chunks = render_markdown_to_telegram_chunks(&md, 900);
        assert!(
            chunks.len() >= 3,
            "expected multipart chunks, got {}",
            chunks.len()
        );

        for chunk in &chunks {
            assert!(
                verify_balanced_telegram_html(&chunk.html),
                "unbalanced HTML in chunk: {}",
                chunk.html
            );
            assert!(
                utf16_len(&chunk.html) <= 4096,
                "chunk exceeded Telegram 4096 UTF-16 limit"
            );
            assert!(chunk.html.starts_with("<b>[Part "));
            assert!(chunk.plain_fallback.starts_with("[Part "));
            assert!(!chunk.plain_fallback.contains("```"));
        }
    }

    #[test]
    fn plain_text_fallback_strips_raw_markdown_symbols_cleanly() {
        let md = "## Status\n\nHasil `id -u`:\n\n```text\n0\n```\n\nLihat [**docs**](https://example.com) dan *catatan*.";
        let plain = markdown_to_clean_plain_text(md);
        assert!(!plain.contains("```"));
        assert!(!plain.contains("**"));
        assert!(!plain.contains("`id -u`"));
        assert!(plain.contains("Status"));
        assert!(plain.contains("Hasil id -u:"));
        assert!(plain.contains("0"));
        assert!(plain.contains("docs (https://example.com)"));
        assert!(plain.contains("catatan"));
    }

    #[test]
    fn renders_file_links_as_escaped_inline_code_without_href() {
        let md = "Wrote [yolo_marker.txt](file:///tmp/televity-smoke/yolo_marker.txt) and \
                  [a<b&c>\"d\".txt](FILE:///var/tmp/x). \
                  Bad [js](javascript:alert(1)) stays non-link.";
        let html = render_markdown_to_telegram_html(md);
        assert!(verify_balanced_telegram_html(&html));
        assert!(html.contains("<code>yolo_marker.txt</code>"));
        assert!(html.contains("<code>a&lt;b&amp;c&gt;\"d\".txt</code>"));
        assert!(!html.to_ascii_lowercase().contains("href=\"file://"));
        assert!(!html.to_ascii_lowercase().contains("href=\"javascript:"));
        assert!(!html.contains("[yolo_marker.txt]("));

        let plain = markdown_to_clean_plain_text(md);
        assert!(plain.contains("Wrote yolo_marker.txt and a<b&c>\"d\".txt."));
        assert!(!plain.contains("file:///"));
        assert!(!plain.contains("[yolo_marker.txt]("));
    }

    #[test]
    fn suppresses_redundant_nested_tags_and_handles_nested_code_in_bold() {
        let md = "## **Ringkasan Audit**\n\n**Hasil `id -u` dengan *catatan* penting**";
        let html = render_markdown_to_telegram_html(md);
        assert!(verify_balanced_telegram_html(&html));
        assert!(html.contains("<b>Ringkasan Audit</b>"));
        assert!(!html.contains("<b><b>"));
        assert!(html.contains("<b>Hasil <code>id -u</code> dengan <i>catatan</i> penting</b>"));
    }
}

//! Deterministic CLI, build, test, and log output compactor (`prometheus-kit compact`).

use crate::budget::{self, KeepPolicy};
use crate::check::Counts;
use crate::kit_util::{approx_tokens, clip_end, strip_ansi_and_cr, write_spillover_log};
use crate::logs::{is_count_summary_line, is_failing_line, parse_log};
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

pub const DEFAULT_COMPACT_MAX_TOKENS: usize = 1500;
pub const DEFAULT_COMPACT_TAIL_LINES: usize = 25;
const MAX_LINE_CHARS: usize = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactMode {
    Auto,
    Build,
    Test,
    Log,
    Generic,
}

impl CompactMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(CompactMode::Auto),
            "build" => Some(CompactMode::Build),
            "test" => Some(CompactMode::Test),
            "log" => Some(CompactMode::Log),
            "generic" => Some(CompactMode::Generic),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CompactMode::Auto => "auto",
            CompactMode::Build => "build",
            CompactMode::Test => "test",
            CompactMode::Log => "log",
            CompactMode::Generic => "generic",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompactOptions {
    pub mode: CompactMode,
    pub max_tokens: usize,
    pub tail_lines: usize,
    pub save_log: Option<PathBuf>,
    pub allow_spillover: bool,
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            mode: CompactMode::Auto,
            max_tokens: DEFAULT_COMPACT_MAX_TOKENS,
            tail_lines: DEFAULT_COMPACT_TAIL_LINES,
            save_log: None,
            allow_spillover: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiagnosticGroup {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub count: usize,
    pub locations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompactResult {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_counts: Option<Counts>,
    pub diagnostics: Vec<DiagnosticGroup>,
    pub failing_lines: Vec<String>,
    pub lines: Vec<String>,
    pub raw_lines: usize,
    pub raw_tokens: usize,
    pub out_tokens: usize,
    pub saved_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    pub truncated: bool,
    pub omitted_items: usize,
    /// Byte length of the raw input this result was compacted from; metrics-only.
    #[serde(skip)]
    pub raw_bytes: usize,
    /// Already-compact sanitized input that is cheaper to pass through than
    /// the generated text rendering; metrics-only, never part of JSON.
    #[serde(skip)]
    pub shorter_text: Option<String>,
}

/// Run an external command, compact its combined stdout + stderr, and preserve its exit code.
pub fn compact_command(
    command: &[String],
    opts: &CompactOptions,
) -> Result<(CompactResult, i32), String> {
    if command.is_empty() {
        return Err("compact: expected a command after `--`".to_owned());
    }
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", command[0]))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let status = child.wait().map_err(|e| format!("{}: {e}", command[0]))?;
    let exit_code = status.code().unwrap_or(1);

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    let mut combined = String::from_utf8_lossy(&out_bytes).into_owned();
    if !err_bytes.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&err_bytes));
    }

    let mut result = compact_text(&combined, Some(exit_code), opts);
    // Raw is the child's actual stdout+stderr byte counts, before lossy
    // UTF-8 conversion or the inserted separator newline.
    result.raw_bytes = out_bytes.len() + err_bytes.len();
    Ok((result, exit_code))
}

/// Run `command` exactly once, capturing merged stdout+stderr bytes in write
/// order plus the exit status. Unlike [`compact_command`] the raw `Vec<u8>`
/// keeps CR, ANSI escapes, and invalid UTF-8 untouched — `compact
/// --keep-log` persists it as the guaranteed full log. Unix signal deaths
/// report `128 + signal`; other platforms fall back to 1. A mid-capture pipe
/// read error is returned alongside the partial bytes and status in the
/// third tuple element so the caller can emit what arrived without claiming
/// a complete log.
pub fn capture_command_log(
    command: &[String],
) -> std::io::Result<(Vec<u8>, i32, Option<std::io::Error>)> {
    use std::io::Read;
    if command.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty command",
        ));
    }
    // One pipe shared by both streams preserves interleaved write order.
    let (mut reader, writer) = std::io::pipe()?;
    let stdout = writer.try_clone()?;
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdout(stdout)
        .stderr(writer)
        .spawn()?;
    // The builder's writer copies close with it after spawn; only the
    // child's fds remain, so EOF arrives when the child exits.

    let mut raw = Vec::new();
    let read_error = reader.read_to_end(&mut raw).err();
    // Drop our end so a blocked writer sees EPIPE instead of deadlocking the
    // reap below; bytes already read and the exit status stay authoritative.
    drop(reader);
    let status = child.wait()?;
    #[cfg(unix)]
    let code = {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
    };
    #[cfg(not(unix))]
    let code = status.code().unwrap_or(1);
    Ok((raw, code, read_error))
}

struct Regexes {
    msbuild: Regex,
    msbuild_tool: Regex,
    rustc: Regex,
    rust_loc: Regex,
    tsc_dash: Regex,
    generic_diag: Regex,
    py_frame: Regex,
    py_exc: Regex,
    dotnet_framework: Regex,
    js_framework: Regex,
    rust_framework: Regex,
}

fn regexes() -> &'static Regexes {
    static RE: OnceLock<Regexes> = OnceLock::new();
    RE.get_or_init(|| Regexes {
        msbuild: Regex::new(
            r"^\s*(.+?)\((\d+)(?:,\d+)?\):\s*(error|fatal error|warning)\s+([A-Za-z]{1,8}\d+):\s*(.+?)(?:\s+\[[^\]]+\])?\s*$",
        )
        .unwrap(),
        msbuild_tool: Regex::new(
            r"^\s*(?:MSBUILD|CSC|VBC)\s*:\s*(error|warning)\s+([A-Za-z0-9]+):\s*(.+?)\s*$",
        )
        .unwrap(),
        rustc: Regex::new(
            r"^\s*(error|warning)(?:\[([A-Za-z0-9]+)\])?:\s*(.+?)\s*$",
        )
        .unwrap(),
        rust_loc: Regex::new(r"^\s*-->\s*(.+?:\d+:\d+)\s*$").unwrap(),
        tsc_dash: Regex::new(
            r"^\s*(.+?):(\d+):\d+\s*-\s*(error|warning)\s+(TS\d+):\s*(.+?)\s*$",
        )
        .unwrap(),
        generic_diag: Regex::new(
            r"^\s*([^\s:][^:]*):(\d+)(?::\d+)?:\s*(error|fatal error|warning):\s*(.+?)\s*$",
        )
        .unwrap(),
        py_frame: Regex::new(r#"^\s*File "([^"]+)", line (\d+)(?:, in (.+))?\s*$"#).unwrap(),
        py_exc: Regex::new(
            r"^\s*([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure|Exit))\s*:\s*(.+?)\s*$",
        )
        .unwrap(),
        dotnet_framework: Regex::new(
            r"^\s*at\s+(?:System|Microsoft|Xunit|NUnit|Moq|Internal)\.",
        )
        .unwrap(),
        js_framework: Regex::new(
            r"^\s*at\s+.*(?:node_modules|node:internal|\(internal/)",
        )
        .unwrap(),
        rust_framework: Regex::new(
            r"^\s*\d+:\s*(?:std|core|alloc|tokio|backtrace)::",
        )
        .unwrap(),
    })
}

fn is_boilerplate_noise(trimmed: &str, mode: CompactMode) -> bool {
    if matches!(mode, CompactMode::Generic) {
        return false;
    }
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("error") || lower.contains("warning") || lower.contains("failed") {
        return false;
    }
    // MSBuild / dotnet restore / build project copy chatter
    if trimmed.starts_with("Determining projects to restore")
        || trimmed.starts_with("All projects are up-to-date for restore")
        || trimmed.starts_with("Restored ")
        || trimmed.starts_with("MSBuild version ")
        || (trimmed.contains(" -> ") && (trimmed.ends_with(".dll") || trimmed.ends_with(".exe")))
    {
        return true;
    }
    // Cargo progress noise
    if trimmed.starts_with("Compiling ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Downloaded ")
        || trimmed.starts_with("Updating crates.io index")
        || trimmed.starts_with("Locking ")
        || trimmed.starts_with("Fresh ")
        || trimmed.starts_with("Checking ")
    {
        return true;
    }
    // npm / pip download progress noise
    if trimmed.starts_with("npm http fetch ") || trimmed.starts_with("Collecting ") {
        return true;
    }
    false
}

fn is_framework_frame(line: &str) -> bool {
    let re = regexes();
    if re.dotnet_framework.is_match(line)
        || re.js_framework.is_match(line)
        || re.rust_framework.is_match(line)
    {
        return true;
    }
    if let Some(cap) = re.py_frame.captures(line) {
        let file = &cap[1];
        return file.contains("site-packages")
            || file.contains("/lib/python")
            || file.contains("importlib");
    }
    false
}

fn fold_frames_and_repeats(lines: &[String]) -> Vec<String> {
    // 1. Fold runs of >= 3 framework stack frames
    let mut folded_frames = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        if is_framework_frame(&lines[i]) {
            let start = i;
            while i < lines.len() && is_framework_frame(&lines[i]) {
                i += 1;
            }
            let count = i - start;
            if count >= 3 {
                folded_frames.push(lines[start].clone());
                folded_frames.push(format!("... ({} framework frames collapsed)", count - 1));
            } else {
                for line in &lines[start..i] {
                    folded_frames.push(line.clone());
                }
            }
        } else {
            folded_frames.push(lines[i].clone());
            i += 1;
        }
    }

    // 2. Fold consecutive identical non-empty lines
    let mut out: Vec<String> = Vec::with_capacity(folded_frames.len());
    let mut idx = 0usize;
    while idx < folded_frames.len() {
        let cur = &folded_frames[idx];
        let mut run = 1usize;
        while idx + run < folded_frames.len() && folded_frames[idx + run] == *cur {
            run += 1;
        }
        if run > 1 && !cur.trim().is_empty() {
            out.push(format!("{cur} (x{run})"));
        } else {
            for item in &folded_frames[idx..idx + run] {
                out.push(item.clone());
            }
        }
        idx += run;
    }
    out
}

fn push_diag(
    groups: &mut Vec<DiagnosticGroup>,
    index: &mut HashMap<(String, String, String), usize>,
    severity: &str,
    code: &str,
    message: &str,
    location: Option<String>,
) {
    let sev = if severity.contains("error") {
        "error".to_owned()
    } else {
        "warning".to_owned()
    };
    let key = (sev.clone(), code.to_owned(), message.to_owned());
    if let Some(&slot) = index.get(&key) {
        let g = &mut groups[slot];
        g.count += 1;
        if let Some(loc) = location {
            if !g.locations.iter().any(|x| x == &loc) && g.locations.len() < 12 {
                g.locations.push(loc);
            }
        }
    } else {
        let slot = groups.len();
        index.insert(key, slot);
        let mut locations = Vec::new();
        if let Some(loc) = location {
            locations.push(loc);
        }
        groups.push(DiagnosticGroup {
            severity: sev,
            code: code.to_owned(),
            message: message.to_owned(),
            count: 1,
            locations,
        });
    }
}

fn extract_diagnostics(
    lines: &[&str],
    mode: CompactMode,
) -> (Vec<DiagnosticGroup>, HashSet<usize>) {
    let mut groups = Vec::new();
    let mut index = HashMap::new();
    let mut diag_lines = HashSet::new();
    if matches!(mode, CompactMode::Generic) {
        return (groups, diag_lines);
    }

    let re = regexes();
    let mut last_py_loc: Option<String> = None;
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if let Some(cap) = re.msbuild.captures(line) {
            let loc = format!("{}:{}", cap[1].trim(), &cap[2]);
            push_diag(&mut groups, &mut index, &cap[3], &cap[4], &cap[5], Some(loc));
            diag_lines.insert(i);
            i += 1;
            continue;
        }
        if let Some(cap) = re.tsc_dash.captures(line) {
            let loc = format!("{}:{}", cap[1].trim(), &cap[2]);
            push_diag(&mut groups, &mut index, &cap[3], &cap[4], &cap[5], Some(loc));
            diag_lines.insert(i);
            i += 1;
            continue;
        }
        if let Some(cap) = re.msbuild_tool.captures(line) {
            push_diag(&mut groups, &mut index, &cap[1], &cap[2], &cap[3], None);
            diag_lines.insert(i);
            i += 1;
            continue;
        }
        if let Some(cap) = re.rustc.captures(line) {
            let msg = &cap[3];
            // Skip rustc summary totals (`could not compile ... due to 2 previous errors`, `generated 3 warnings`)
            if !msg.starts_with("could not compile ") && !msg.contains(" generated ") {
                let code = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                let mut loc = None;
                if let Some(next_line) = lines.get(i + 1) {
                    if let Some(lcap) = re.rust_loc.captures(next_line) {
                        loc = Some(lcap[1].to_owned());
                        diag_lines.insert(i + 1);
                    }
                }
                push_diag(&mut groups, &mut index, &cap[1], code, msg, loc);
                diag_lines.insert(i);
            }
            i += 1;
            continue;
        }
        if let Some(cap) = re.generic_diag.captures(line) {
            let loc = format!("{}:{}", cap[1].trim(), &cap[2]);
            push_diag(&mut groups, &mut index, &cap[3], "", &cap[4], Some(loc));
            diag_lines.insert(i);
            i += 1;
            continue;
        }
        if let Some(cap) = re.py_frame.captures(line) {
            last_py_loc = Some(format!("{}:{}", &cap[1], &cap[2]));
        } else if let Some(cap) = re.py_exc.captures(trimmed) {
            push_diag(
                &mut groups,
                &mut index,
                "error",
                &cap[1],
                &cap[2],
                last_py_loc.take(),
            );
            diag_lines.insert(i);
        }

        i += 1;
    }

    // Prioritize errors ahead of warnings, preserving relative order within each severity.
    groups.sort_by_key(|g| if g.severity == "error" { 0u8 } else { 1u8 });
    (groups, diag_lines)
}

pub fn format_diagnostic(g: &DiagnosticGroup) -> String {
    let sev = if g.count > 1 {
        format!("[{} x{}]", g.severity, g.count)
    } else {
        format!("[{}]", g.severity)
    };
    let head = if g.code.is_empty() {
        format!("{sev} {}", g.message)
    } else {
        format!("{sev} {}: {}", g.code, g.message)
    };
    let line = if g.locations.is_empty() {
        head
    } else {
        let shown: Vec<&str> = g.locations.iter().take(4).map(String::as_str).collect();
        let extra = if g.count > shown.len() {
            format!(" (+{} more)", g.count - shown.len())
        } else {
            String::new()
        };
        format!("{head} — {}{extra}", shown.join(", "))
    };
    clip_end(&line, MAX_LINE_CHARS).0
}

/// Deduplicate whole uncut failing lines in first-seen order. Clipping happens
/// only after grouping so distinct originals that share a clipped prefix stay
/// distinct. Diagnostic source lines are already represented by their group.
fn dedup_failing_lines<'a>(
    raw_lines: &[&'a str],
    diag_line_indices: &HashSet<usize>,
    cap_unique: bool,
) -> (Vec<String>, usize) {
    let mut order: Vec<&'a str> = Vec::new();
    let mut counts: HashMap<&'a str, usize> = HashMap::new();
    for (idx, line) in raw_lines.iter().enumerate() {
        if diag_line_indices.contains(&idx) {
            continue;
        }
        let trimmed = line.trim();
        if !is_failing_line(trimmed) {
            continue;
        }
        if let Some(count) = counts.get_mut(trimmed) {
            *count += 1;
        } else {
            counts.insert(trimmed, 1);
            order.push(trimmed);
        }
    }
    let unique = order.len();
    let keep = if cap_unique { 50 } else { unique };
    let omitted = unique.saturating_sub(keep);
    (order.into_iter().take(keep).map(|line| {
        let clipped = clip_end(line, MAX_LINE_CHARS).0;
        match counts.get(line).copied().unwrap_or(1) {
            1 => clipped,
            count => format!("{clipped} (x{count})"),
        }
    }).collect(), omitted)
}


pub fn compact_text(raw: &str, exit_code: Option<i32>, opts: &CompactOptions) -> CompactResult {
    let normalized = strip_ansi_and_cr(raw);
    let raw_lines_vec: Vec<&str> = normalized.lines().collect();
    let raw_lines = raw_lines_vec.len();
    let raw_tokens = approx_tokens(raw);

    let (diagnostics, diag_line_indices) = extract_diagnostics(&raw_lines_vec, opts.mode);
    let test_mode = matches!(opts.mode, CompactMode::Auto | CompactMode::Test);
    let (test_counts, failing_lines, omitted_failing) = if test_mode {
        let parsed = parse_log(&normalized, exit_code.map(i64::from));
        let (lines, omitted) = dedup_failing_lines(
            &raw_lines_vec,
            &diag_line_indices,
            opts.max_tokens != 0,
        );
        (parsed.counts, lines, omitted)
    } else {
        (None, Vec::new(), 0)
    };

    let mut filtered_lines: Vec<String> = Vec::new();
    for (idx, &line) in raw_lines_vec.iter().enumerate() {
        if diag_line_indices.contains(&idx) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if test_mode && is_failing_line(trimmed) {
            continue;
        }
        if test_counts.is_some() && is_count_summary_line(trimmed) {
            continue;
        }
        if is_boilerplate_noise(trimmed, opts.mode) {
            continue;
        }
        filtered_lines.push(clip_end(line.trim_end(), MAX_LINE_CHARS).0);
    }

    let folded = fold_frames_and_repeats(&filtered_lines);
    let show_tail = matches!(opts.mode, CompactMode::Generic | CompactMode::Log)
        || (diagnostics.is_empty() && test_counts.is_none())
        || exit_code.unwrap_or(0) != 0;

    let selected_lines = if !show_tail || opts.tail_lines == 0 {
        Vec::new()
    } else if folded.len() <= opts.tail_lines {
        folded
    } else if matches!(opts.mode, CompactMode::Generic | CompactMode::Log) && opts.tail_lines > 8 {
        let head_n = 5.min(opts.tail_lines / 3);
        let tail_n = opts.tail_lines - head_n;
        let omitted = folded.len() - head_n - tail_n;
        let mut picked = Vec::with_capacity(opts.tail_lines + 1);
        picked.extend(folded[..head_n].iter().cloned());
        picked.push(format!("... ({omitted} intermediate lines omitted)"));
        picked.extend(folded[folded.len() - tail_n..].iter().cloned());
        picked
    } else {
        let omitted = folded.len() - opts.tail_lines;
        let mut picked = Vec::with_capacity(opts.tail_lines + 1);
        picked.push(format!("... ({omitted} earlier lines omitted)"));
        picked.extend(folded[folded.len() - opts.tail_lines..].iter().cloned());
        picked
    };

    let mut result = CompactResult {
        mode: opts.mode.as_str().to_owned(),
        exit_code,
        test_counts,
        diagnostics,
        failing_lines,
        lines: selected_lines,
        raw_lines,
        raw_tokens,
        out_tokens: 0,
        saved_pct: 0.0,
        log_path: None,
        truncated: false,
        omitted_items: 0,
        raw_bytes: raw.len(),
        shorter_text: None,
    };
    if omitted_failing > 0 {
        result.truncated = true;
        result.omitted_items += omitted_failing;
    }

    let preview_text = render_compact_text_inner(&result);
    let use_shorter_text = normalized.len() < preview_text.len()
        && opts.save_log.is_none()
        && opts.tail_lines == DEFAULT_COMPACT_TAIL_LINES
        && matches!(exit_code, None | Some(0))
        && !result.truncated
        && !raw.chars().any(|ch| ch.is_control() && !ch.is_whitespace());
    let out_tok_est = approx_tokens(&preview_text);
    let need_spillover = opts.save_log.is_some()
        || (opts.allow_spillover
            && (exit_code.unwrap_or(0) != 0 || raw_tokens > out_tok_est.saturating_add(150)));
    if need_spillover {
        if let Some(path) = write_spillover_log(opts.save_log.as_deref(), "compact", &normalized) {
            result.log_path = Some(path.to_string_lossy().to_string());
        }
    }
    if use_shorter_text {
        result.shorter_text = Some(normalized);
    }

    // The stored result stays untrimmed; both renders apply the tail
    // Keep policy through the budget module, measured per format.
    let final_text = render_compact_text(&result, opts.max_tokens);
    result.out_tokens = approx_tokens(&final_text);
    result.saved_pct = if raw_tokens > 0 {
        ((1.0 - (result.out_tokens as f64 / raw_tokens as f64)) * 100.0).max(-999.9)
    } else {
        0.0
    };
    result
}

/// `compact`'s Keep policy is **tail**, by the rule its text output has
/// always followed: the oldest lines are dropped first, then failing
/// lines from the end, then diagnostics from the end — but at least one
/// diagnostic is always kept, its locations and message trimmed last.
/// One give-up, shared by the text and `--json` trims so both formats
/// keep the same parts of the same input.
fn compact_trim_step(res: &mut CompactResult) -> bool {
    if !res.lines.is_empty() {
        res.lines.remove(0);
        res.truncated = true;
        res.omitted_items += 1;
        return true;
    }
    if !res.failing_lines.is_empty() {
        res.failing_lines.pop();
        res.truncated = true;
        res.omitted_items += 1;
        return true;
    }
    if res.diagnostics.len() > 1 {
        res.diagnostics.pop();
        res.truncated = true;
        res.omitted_items += 1;
        return true;
    }
    if let Some(first) = res.diagnostics.first_mut() {
        if first.locations.len() > 1 {
            first.locations.pop();
            res.truncated = true;
            return true;
        }
        if first.message.chars().count() > 40 {
            let clipped = clip_end(&first.message, 40).0;
            if clipped.len() >= first.message.len() {
                return false;
            }
            first.message = clipped;
            res.truncated = true;
            return true;
        }
    }
    false
}

/// The `compact` truncation notice for a (possibly trimmed) result,
/// without its trailing newline. Wording is unchanged.
fn compact_notice(res: &CompactResult) -> String {
    format!(
        "... (+{} omitted lines/diagnostics; see full log or --max-tokens)",
        res.omitted_items
    )
}

fn render_compact_text_inner(res: &CompactResult) -> String {
    let mut out = String::new();
    let mut head_parts = Vec::new();
    if let Some(c) = res.test_counts {
        let clean_pass = c.passed > 0
            && c.passed == c.total
            && c.failed == 0
            && c.skipped == 0
            && res.diagnostics.is_empty()
            && res.failing_lines.is_empty();
        let pure_failure = c.failed > 0
            && c.failed == c.total
            && c.passed == 0
            && c.skipped == 0;
        if clean_pass {
            head_parts.push(format!("{} passed", c.passed));
        } else if pure_failure {
            head_parts.push(format!("{} failed", c.failed));
        } else {
            head_parts.push(format!(
                "passed {} failed {} skipped {} total {}",
                c.passed, c.failed, c.skipped, c.total
            ));
        }
    }
    if let Some(code) = res.exit_code {
        let evidence_header = res.test_counts.is_some()
            || !res.diagnostics.is_empty()
            || !res.failing_lines.is_empty();
        if code != 0 || evidence_header {
            head_parts.push(format!("exit {code}"));
        }
    }
    if !head_parts.is_empty() {
        out.push_str(&head_parts.join(" | "));
        out.push('\n');
    }

    for g in &res.diagnostics {
        out.push_str(&format_diagnostic(g));
        out.push('\n');
    }
    for f in &res.failing_lines {
        out.push_str(f);
        out.push('\n');
    }
    for l in &res.lines {
        out.push_str(l);
        out.push('\n');
    }
    if res.truncated && res.omitted_items > 0 {
        out.push_str(&compact_notice(res));
        out.push('\n');
    }
    out
}

fn render_compact_text_content(res: &CompactResult, max_tokens: usize) -> String {
    if let Some(shorter) = &res.shorter_text {
        let unlimited_or_fits = match budget::tokens_to_bytes(max_tokens) {
            None => true,
            Some(budget) => shorter.len() <= budget,
        };
        if unlimited_or_fits {
            return shorter.clone();
        }
    }
    let Some(budget) = budget::tokens_to_bytes(max_tokens) else {
        return render_compact_text_inner(res);
    };
    let mut trimmed = res.clone();
    budget::trim_structured(
        &mut trimmed,
        max_tokens,
        render_compact_text_inner,
        compact_trim_step,
    );
    let rendered = render_compact_text_inner(&trimmed);
    if rendered.len() <= budget {
        return rendered;
    }
    let notice = if trimmed.truncated && trimmed.omitted_items > 0 {
        compact_notice(&trimmed)
    } else {
        "... (truncated; see full log or --max-tokens)".to_owned()
    };
    budget::finish_text(rendered, max_tokens, KeepPolicy::Tail, &notice)
}

pub fn render_compact_text(res: &CompactResult, max_tokens: usize) -> String {
    let Some(path) = &res.log_path else {
        return render_compact_text_content(res, max_tokens);
    };
    let pointer = format!("log: {path}\n");
    if max_tokens == 0 {
        return format!("{pointer}{}", render_compact_text_content(res, 0));
    }
    let reserved = budget::tokens_for_bytes(pointer.len());
    if max_tokens <= reserved {
        // The recovery pointer is mandatory evidence; at a tiny budget it is
        // the one line allowed to exceed the nominal byte cap.
        return pointer;
    }
    let body_tokens = max_tokens - reserved;
    format!(
        "{pointer}{}",
        render_compact_text_content(res, body_tokens)
    )
}

pub fn render_compact_json(res: &CompactResult, max_tokens: usize) -> String {
    if max_tokens == 0 {
        return serde_json::to_string(res).unwrap_or_else(|_| "{}".to_owned());
    }
    // Same tail policy as text, measured against the JSON document;
    // the smallest valid document wins over the budget.
    let mut trimmed = res.clone();
    budget::trim_structured(
        &mut trimmed,
        max_tokens,
        |s| serde_json::to_string(s).unwrap_or_else(|_| "{}".to_owned()),
        compact_trim_step,
    );
    serde_json::to_string(&trimmed).unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_msbuild_and_rustc_diagnostics_and_folds_stacktraces() {
        let raw = "\
  Determining projects to restore...\n\
  All projects are up-to-date for restore.\n\
  Core -> /tmp/Core.dll\n\
src/A.cs(12,5): error CS0103: The name 'Foo' does not exist in the current context [/tmp/App.csproj]\n\
src/B.cs(44,9): error CS0103: The name 'Foo' does not exist in the current context [/tmp/App.csproj]\n\
src/C.cs(7,1): warning CS0168: Unused variable 'x' [/tmp/App.csproj]\n\
   at App.Service.Run() in /src/Service.cs:line 10\n\
   at System.Threading.Tasks.Task.Execute()\n\
   at System.Runtime.CompilerServices.TaskAwaiter.GetResult()\n\
   at Microsoft.AspNetCore.Mvc.Controller.Invoke()\n\
   at Xunit.Sdk.TestInvoker.Invoke()\n\
";
        let opts = CompactOptions {
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(raw, Some(1), &opts);
        assert_eq!(res.diagnostics.len(), 2);
        assert_eq!(res.diagnostics[0].severity, "error");
        assert_eq!(res.diagnostics[0].code, "CS0103");
        assert_eq!(res.diagnostics[0].count, 2);
        assert_eq!(res.diagnostics[0].locations, vec!["src/A.cs:12", "src/B.cs:44"]);
        assert_eq!(res.diagnostics[1].severity, "warning");
        assert!(res
            .lines
            .iter()
            .any(|l| l.contains("framework frames collapsed")));
        assert!(!res
            .lines
            .iter()
            .any(|l| l.contains("Determining projects to restore")));
    }

    #[test]
    fn parses_test_summary_and_enforces_json_budget() {
        let mut raw = String::from("running 40 tests\n");
        for i in 0..80 {
            raw.push_str(&format!("src/f{i}.rs:10:5: error: unexpected token number {i}\n"));
        }
        raw.push_str("test result: FAILED. 38 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n");
        let opts = CompactOptions {
            max_tokens: 120,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(&raw, Some(1), &opts);
        assert_eq!(res.test_counts.unwrap().failed, 2);
        let txt = render_compact_text(&res, opts.max_tokens);
        assert!(txt.len() <= 120 * 4);
        let json = render_compact_json(&res, opts.max_tokens);
        assert!(json.len() <= 120 * 4);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["truncated"], serde_json::Value::Bool(true));
    }

    fn generic_lines_result() -> CompactResult {
        let raw: String = (1..=12).map(|i| format!("line-{i:02}\n")).collect();
        let opts = CompactOptions {
            mode: CompactMode::Generic,
            max_tokens: 0,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        compact_text(&raw, None, &opts)
    }

    // Exact-output budget-edge tests (#101).
    #[test]
    fn compact_text_budget_edge_exact_fit_one_token_less_and_below_notice() {
        let res = generic_lines_result();
        assert_eq!(res.lines.len(), 12);
        let full = render_compact_text(&res, 0);
        assert_eq!(
            full,
            "line-01\nline-02\nline-03\nline-04\nline-05\nline-06\nline-07\nline-08\n\
             line-09\nline-10\nline-11\nline-12\n"
        );
        let exact = full.len().div_ceil(4);
        assert_eq!(render_compact_text(&res, exact), full);
        // One token less: the tail survives — the oldest lines are
        // dropped first, the cut lands on a line end, and the compact
        // notice survives.
        let less = render_compact_text(&res, exact - 1);
        assert_eq!(
            less,
            "line-10\nline-11\nline-12\n\
             ... (+9 omitted lines/diagnostics; see full log or --max-tokens)\n"
        );
        assert!(less.len() <= (exact - 1) * 4);
        // Budget smaller than the notice: the notice alone.
        assert_eq!(
            render_compact_text(&res, 5),
            "... (+12 omitted lines/diagnostics; see full log or --max-tokens)\n"
        );
    }

    #[test]
    fn compact_json_budget_edge_exact_fit_one_token_less_and_below_smallest_valid() {
        let res = generic_lines_result();
        let full = render_compact_json(&res, 0);
        let exact = full.len().div_ceil(4);
        assert_eq!(render_compact_json(&res, exact), full);
        // One token less, measured against the JSON size: only the
        // oldest line is given up — the same tail rule as text.
        let less = render_compact_json(&res, exact - 1);
        let parsed: serde_json::Value = serde_json::from_str(&less).unwrap();
        assert!(less.len() <= (exact - 1) * 4);
        assert_eq!(parsed["truncated"], serde_json::Value::Bool(true));
        assert_eq!(parsed["omitted_items"], serde_json::Value::from(1));
        let lines: Vec<&str> = parsed["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap())
            .collect();
        assert_eq!(lines.len(), 11);
        assert_eq!(lines[0], "line-02");
        assert_eq!(lines[10], "line-12");
        // Below the smallest valid document: validity wins.
        let tiny = render_compact_json(&res, 1);
        let parsed: serde_json::Value = serde_json::from_str(&tiny).unwrap();
        assert_eq!(parsed["lines"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["truncated"], serde_json::Value::Bool(true));
        assert!(tiny.len() > 4);
    }

    #[test]
    fn compact_text_and_json_keep_the_same_parts_at_the_same_budget() {
        // Long lines: one line costs more than the JSON overhead, so a
        // budget exists where both formats give up exactly the oldest
        // line and keep the same remaining parts.
        let raw: String = (1..=10)
            .map(|i| format!("line-{i:02} {}\n", "x".repeat(190)))
            .collect();
        let opts = CompactOptions {
            mode: CompactMode::Generic,
            max_tokens: 0,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(&raw, None, &opts);
        assert_eq!(res.lines.len(), 10);
        let text = render_compact_text(&res, 496);
        let json = render_compact_json(&res, 496);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let json_lines: Vec<String> = parsed["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            json_lines.len(),
            9,
            "json drops exactly the oldest line: {json_lines:?}"
        );
        assert!(!json_lines.iter().any(|l| l.starts_with("line-01")));
        for line in &json_lines {
            assert!(text.contains(line), "text keeps the same line: {line}");
        }
        assert!(!text.contains("line-01"), "text drops the oldest line too");
        assert!(text.contains("omitted lines/diagnostics"));
    }

    #[test]
    fn compact_keeps_at_least_one_diagnostic_in_both_formats() {
        let mut raw = String::new();
        for i in 0..6 {
            raw.push_str(&format!(
                "src/f{i}.rs:10:5: error: problem number {i} with a fairly long explanation text\n"
            ));
        }
        let opts = CompactOptions {
            mode: CompactMode::Build,
            max_tokens: 0,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(&raw, Some(1), &opts);
        assert_eq!(res.diagnostics.len(), 6);
        let text = render_compact_text(&res, 100);
        let json = render_compact_json(&res, 100);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let diags = parsed["diagnostics"].as_array().unwrap();
        assert_eq!(
            diags.len(),
            1,
            "json keeps exactly one diagnostic: {diags:?}"
        );
        assert!(
            diags[0]["message"]
                .as_str()
                .unwrap()
                .contains("problem number 0"),
            "the first diagnostic group survives in json"
        );
        assert!(
            text.contains("problem number 0"),
            "the same first diagnostic survives in text: {text}"
        );
        assert!(
            !text.contains("problem number 5"),
            "later diagnostics are given up in text"
        );
    }

    #[test]
    fn compact_text_exact_budget_keeps_diagnostic_without_footer() {
        let raw = "src/main.rs:10:5: error: type mismatch on return value\n";
        let opts = CompactOptions {
            mode: CompactMode::Build,
            max_tokens: 0,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(raw, Some(1), &opts);
        assert_eq!(res.diagnostics.len(), 1);
        let full = render_compact_text(&res, 0);
        let tight_tokens = full.len().div_ceil(4);
        let out = render_compact_text(&res, tight_tokens);
        assert!(out.len() <= tight_tokens * 4, "over budget: {out:?}");
        assert!(out.contains("type mismatch on return value"), "{out}");
    }

    #[test]
    fn compact_text_tight_budget_preserves_log_pointer() {
        let mut res = generic_lines_result();
        res.log_path = Some("/tmp/compact-full.log".to_owned());
        let pointer = "log: /tmp/compact-full.log\n";
        assert_eq!(render_compact_text(&res, 1), pointer);
        assert_eq!(render_compact_text(&res, 5), pointer);
        let wide = render_compact_text(&res, 100);
        assert!(wide.starts_with(pointer), "{wide}");
        assert!(wide.contains("line-12"), "{wide}");
        assert!(!wide.contains("raw:"), "no savings footer: {wide}");
    }

    #[test]
    fn compact_text_ultra_tight_budget_emits_notice_instead_of_dropping_diagnostic_silently() {
        let raw = "src/main.rs:10:5: error: type mismatch on return value\n";
        let opts = CompactOptions {
            mode: CompactMode::Build,
            max_tokens: 0,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(raw, Some(1), &opts);
        // Budget too small even for the diagnostic line alone.
        let out = render_compact_text(&res, 5);
        assert!(
            out.contains("truncated; see full log or --max-tokens"),
            "must emit truncation notice: {out}"
        );
    }

    #[test]
    fn compact_text_clean_pytest_pass_is_terse_and_not_duplicated() {
        let opts = CompactOptions {
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text("1 passed in 0.05s\n", Some(0), &opts);
        assert_eq!(render_compact_text(&res, 0), "1 passed | exit 0\n");
    }

    #[test]
    fn compact_text_dedupes_whole_failing_lines_and_removes_tail_duplicates() {
        let failure = "FAILED tests/test_cart.py::test_price - AssertionError: 120 != 100";
        let raw = format!("{failure}\n{failure}\n{failure}\n{failure}\n{failure}\n1 failed in 0.03s\n");
        let opts = CompactOptions {
            mode: CompactMode::Test,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(&raw, Some(1), &opts);
        assert_eq!(res.failing_lines.len(), 1, "{:?}", res.failing_lines);
        assert!(res.failing_lines[0].ends_with("(x5)"), "{:?}", res.failing_lines);
        assert!(res.lines.is_empty(), "tail must not duplicate failures: {:?}", res.lines);
        let out = render_compact_text(&res, 0);
        assert_eq!(out.matches("AssertionError: 120 != 100").count(), 1, "{out}");
        assert!(out.contains("exit 1"), "{out}");
    }

    #[test]
    fn compact_text_does_not_merge_distinct_failures_sharing_a_clipped_prefix() {
        let a = format!("FAILED tests/test_cart.py::test_price - {}-a", "a".repeat(300));
        let b = format!("FAILED tests/test_cart.py::test_price - {}-b", "a".repeat(300));
        let raw = format!("{a}\n{b}\n1 failed in 0.03s\n");
        let opts = CompactOptions {
            mode: CompactMode::Test,
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let res = compact_text(&raw, Some(1), &opts);
        assert_eq!(res.failing_lines.len(), 2, "{:?}", res.failing_lines);
        assert!(!res.failing_lines.iter().any(|line| line.contains("(x2)")));
    }

    #[test]
    fn compact_command_preserves_exit_code() {
        let cmd = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "echo ok_line; echo err_line >&2; exit 7".to_owned(),
        ];
        let opts = CompactOptions {
            allow_spillover: false,
            ..CompactOptions::default()
        };
        let (res, code) = compact_command(&cmd, &opts).unwrap();
        assert_eq!(code, 7);
        assert_eq!(res.exit_code, Some(7));
        assert!(res.lines.iter().any(|l| l.contains("ok_line")));
        assert!(res.lines.iter().any(|l| l.contains("err_line")));
    }
}

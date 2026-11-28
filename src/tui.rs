use crate::theme::BtopTheme;
use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Cell, Clear, Gauge, Paragraph, Row, Table, Wrap},
    Frame, Terminal,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RECENT_CAP: usize = 1000;

pub const KIND_LABELS: [&str; 13] = [
    "image",
    "video",
    "audio",
    "document",
    "archive",
    "font",
    "disk",
    "executable",
    "model",
    "data",
    "code",
    "note",
    "other",
];
pub const KIND_COUNT: usize = KIND_LABELS.len();

pub fn kind_index(kind: &str) -> usize {
    KIND_LABELS
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(KIND_COUNT - 1)
}

pub struct KindCounters {
    counts: [AtomicUsize; KIND_COUNT],
    bytes: [AtomicU64; KIND_COUNT],
}

impl KindCounters {
    pub fn new() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicUsize::new(0)),
            bytes: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    pub fn bump(&self, kind: &str, size: u64) {
        let i = kind_index(kind);
        self.counts[i].fetch_add(1, Ordering::Relaxed);
        self.bytes[i].fetch_add(size, Ordering::Relaxed);
    }

    pub fn get(&self, i: usize) -> (usize, u64) {
        let idx = i.min(KIND_COUNT - 1);
        (
            self.counts[idx].load(Ordering::Relaxed),
            self.bytes[idx].load(Ordering::Relaxed),
        )
    }

    fn reset(&self) {
        for c in &self.counts {
            c.store(0, Ordering::Relaxed);
        }
        for b in &self.bytes {
            b.store(0, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanSnapshot {
    pub path: String,
    pub project_name: String,
    pub size_bytes: i64,
    pub modified_ts: i64,
    pub media_origin: String,
    pub media_kind: String,
    pub media_detail: String,
    pub language_stack: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct FinalSummaryData {
    pub total_files: usize,
    pub total_links: usize,
    pub dup_pairs: usize,
    pub date_clusters: usize,
    pub total_bytes: u64,
    pub avg_size: u64,
    pub code_total: usize,
    pub note_total: usize,
    pub image_total: usize,
    pub image_camera: usize,
    pub image_screen: usize,
    pub image_other: usize,
    pub duplicate_groups: usize,
    pub duplicate_bytes: u64,
    pub media: Vec<(String, usize, u64)>,
    pub top_langs: Vec<(String, usize)>,
    pub top_projects: Vec<(String, usize)>,
    pub busy_days: Vec<(String, usize)>,
    pub largest_files: Vec<(String, i64, i64)>,
    pub db_path: String,
    pub root: String,
    pub dirs_scanned: usize,
    pub ignored_dirs: usize,
    pub walk_errors: usize,
    pub elapsed_sec: f64,
    pub bytes_hashed: u64,
}

pub struct LiveStats {
    pub stage: Mutex<String>,
    pub discovered: AtomicUsize,
    pub processed: AtomicUsize,
    pub bytes_hashed: AtomicU64,
    pub kinds: KindCounters,
    pub dirs_scanned: AtomicUsize,
    pub ignored_dirs: AtomicUsize,
    pub walk_errors: AtomicUsize,
    pub links_found: AtomicUsize,
    pub current_path: Mutex<String>,
    pub recent_items: Mutex<VecDeque<ScanSnapshot>>,
    pub all_items: Mutex<Option<Arc<Vec<ScanSnapshot>>>>,
    pub final_summary: Mutex<Option<FinalSummaryData>>,
    pub finished_elapsed_sec: Mutex<Option<f64>>,
    pub scan_start: Mutex<Option<Instant>>,
    pub last_error: Mutex<Option<String>>,
    pub scan_finished: AtomicBool,
    pub exit_requested: AtomicBool,
    pub cancel_requested: AtomicBool,
}

impl LiveStats {
    pub fn new() -> Self {
        Self {
            stage: Mutex::new("discover".to_string()),
            discovered: AtomicUsize::new(0),
            processed: AtomicUsize::new(0),
            bytes_hashed: AtomicU64::new(0),
            kinds: KindCounters::new(),
            dirs_scanned: AtomicUsize::new(0),
            ignored_dirs: AtomicUsize::new(0),
            walk_errors: AtomicUsize::new(0),
            links_found: AtomicUsize::new(0),
            current_path: Mutex::new(String::new()),
            recent_items: Mutex::new(VecDeque::with_capacity(RECENT_CAP)),
            all_items: Mutex::new(None),
            final_summary: Mutex::new(None),
            finished_elapsed_sec: Mutex::new(None),
            scan_start: Mutex::new(None),
            last_error: Mutex::new(None),
            scan_finished: AtomicBool::new(false),
            exit_requested: AtomicBool::new(false),
            cancel_requested: AtomicBool::new(false),
        }
    }

    pub fn reset_for_scan(&self) {
        if let Ok(mut g) = self.stage.lock() {
            *g = "discover".to_string();
        }
        self.discovered.store(0, Ordering::Relaxed);
        self.processed.store(0, Ordering::Relaxed);
        self.bytes_hashed.store(0, Ordering::Relaxed);
        self.kinds.reset();
        self.dirs_scanned.store(0, Ordering::Relaxed);
        self.ignored_dirs.store(0, Ordering::Relaxed);
        self.walk_errors.store(0, Ordering::Relaxed);
        self.links_found.store(0, Ordering::Relaxed);
        if let Ok(mut g) = self.current_path.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.recent_items.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.all_items.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.final_summary.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.finished_elapsed_sec.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.scan_start.lock() {
            *g = Some(Instant::now());
        }
        if let Ok(mut g) = self.last_error.lock() {
            *g = None;
        }
        self.cancel_requested.store(false, Ordering::Relaxed);
        self.scan_finished.store(false, Ordering::Relaxed);
    }

    pub fn set_stage(&self, s: &str) {
        if let Ok(mut g) = self.stage.lock() {
            *g = s.to_string();
        }
    }

    pub fn set_current(&self, p: &str) {
        if let Ok(mut g) = self.current_path.lock() {
            *g = p.to_string();
        }
    }

    pub fn push_snapshot(&self, snap: ScanSnapshot) {
        if let Ok(mut g) = self.recent_items.lock() {
            if g.len() >= RECENT_CAP {
                g.pop_front();
            }
            g.push_back(snap);
        }
    }

    pub fn set_all_items(&self, items: Arc<Vec<ScanSnapshot>>) {
        if let Ok(mut g) = self.all_items.lock() {
            *g = Some(items);
        }
    }

    pub fn set_final_summary(&self, summary: FinalSummaryData) {
        if let Ok(mut g) = self.final_summary.lock() {
            *g = Some(summary);
        }
    }

    pub fn cancel_scan(&self) {
        self.cancel_requested.store(true, Ordering::Relaxed);
    }

    pub fn elapsed_sec(&self) -> f64 {
        if self.scan_finished.load(Ordering::Relaxed) {
            if let Ok(g) = self.finished_elapsed_sec.lock() {
                if let Some(v) = *g {
                    return v;
                }
            }
        }
        self.scan_start
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0)
            .max(0.001)
    }
}

pub fn format_utc_day(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", year, m, d)
}

fn format_ts(ts: i64) -> String {
    let day = format_utc_day(ts);
    let secs = ts.rem_euclid(86_400);
    format!("{} {:02}:{:02}", day, secs / 3600, (secs % 3600) / 60)
}

#[allow(clippy::too_many_arguments)]
pub fn build_final_summary(
    items: &[ScanSnapshot],
    total_links: usize,
    dup_pairs: usize,
    date_clusters: usize,
    db_path: &str,
    root: &str,
    elapsed_sec: f64,
    bytes_hashed: u64,
    ignored_dirs: usize,
    walk_errors: usize,
    dirs_scanned: usize,
) -> FinalSummaryData {
    let mut img_total = 0usize;
    let mut img_camera = 0usize;
    let mut img_screen = 0usize;
    let mut img_other = 0usize;
    let mut code_total = 0usize;
    let mut note_total = 0usize;
    let mut total_bytes: u64 = 0;

    let mut lang_counts: HashMap<String, usize> = HashMap::new();
    let mut project_counts: HashMap<String, usize> = HashMap::new();
    let mut day_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut media_counts: HashMap<String, (usize, u64)> = HashMap::new();
    let mut hash_sizes: HashMap<&str, Vec<i64>> = HashMap::new();

    for r in items {
        let size = r.size_bytes.max(0) as u64;
        total_bytes = total_bytes.saturating_add(size);
        *project_counts.entry(r.project_name.clone()).or_insert(0) += 1;
        *day_counts.entry(format_utc_day(r.modified_ts)).or_insert(0) += 1;

        let entry = media_counts.entry(r.media_kind.clone()).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(size);

        if r.media_kind == "image" {
            img_total += 1;
            match r.media_origin.as_str() {
                "camera" => img_camera += 1,
                "screen" => img_screen += 1,
                _ => img_other += 1,
            }
        }
        if r.media_kind == "code" || r.media_origin == "code" {
            code_total += 1;
            *lang_counts.entry(r.language_stack.clone()).or_insert(0) += 1;
        } else if r.media_kind == "note" || r.media_origin == "note" {
            note_total += 1;
        }
        if r.size_bytes > 0 {
            hash_sizes
                .entry(r.sha256.as_str())
                .or_default()
                .push(r.size_bytes);
        }
    }

    let mut duplicate_groups = 0usize;
    let mut duplicate_bytes = 0u64;
    for sizes in hash_sizes.values() {
        if sizes.len() > 1 {
            duplicate_groups += 1;
            let sum: i64 = sizes.iter().sum();
            let max = *sizes.iter().max().unwrap_or(&0);
            duplicate_bytes = duplicate_bytes.saturating_add((sum - max).max(0) as u64);
        }
    }

    let mut media: Vec<(String, usize, u64)> = media_counts
        .into_iter()
        .map(|(k, (c, b))| (k, c, b))
        .collect();
    media.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));

    let mut top_langs: Vec<(String, usize)> = lang_counts.into_iter().collect();
    top_langs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut top_projects: Vec<(String, usize)> = project_counts.into_iter().collect();
    top_projects.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut busy_days: Vec<(String, usize)> = day_counts.into_iter().collect();
    busy_days.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut by_size: Vec<&ScanSnapshot> = items.iter().collect();
    by_size.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let largest_files: Vec<(String, i64, i64)> = by_size
        .into_iter()
        .take(8)
        .map(|r| (r.path.clone(), r.size_bytes, r.modified_ts))
        .collect();

    let avg_size = if !items.is_empty() {
        total_bytes / items.len() as u64
    } else {
        0
    };

    FinalSummaryData {
        total_files: items.len(),
        total_links,
        dup_pairs,
        date_clusters,
        total_bytes,
        avg_size,
        code_total,
        note_total,
        image_total: img_total,
        image_camera: img_camera,
        image_screen: img_screen,
        image_other: img_other,
        duplicate_groups,
        duplicate_bytes,
        media,
        top_langs,
        top_projects,
        busy_days,
        largest_files,
        db_path: db_path.to_string(),
        root: root.to_string(),
        dirs_scanned,
        ignored_dirs,
        walk_errors,
        elapsed_sec,
        bytes_hashed,
    }
}

pub fn truncate_display(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return ".".repeat(max_chars);
    }
    let keep = max_chars - 3;
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("...{}", tail)
}

pub fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let bf = b as f64;
    if bf >= TB {
        format!("{:.2}TB", bf / TB)
    } else if bf >= GB {
        format!("{:.2}GB", bf / GB)
    } else if bf >= MB {
        format!("{:.1}MB", bf / MB)
    } else if bf >= KB {
        format!("{:.0}KB", bf / KB)
    } else {
        format!("{}B", b)
    }
}

pub fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    let bytes = s.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

fn clip_pad(s: &str, width: usize) -> String {
    let mut out: String = s.chars().take(width).collect();
    let len = out.chars().count();
    if len < width {
        out.push_str(&" ".repeat(width - len));
    }
    out
}

fn pad_to(s: &str, width: usize) -> String {
    let mut out: String = s.chars().take(width).collect();
    let len = out.chars().count();
    if len < width {
        out.push_str(&" ".repeat(width - len));
    }
    out
}

fn bar(count: usize, max: usize, width: usize) -> String {
    if width == 0 || max == 0 {
        return String::new();
    }
    let filled = ((count as f64 / max as f64) * width as f64).round() as usize;
    "█".repeat(filled.clamp(0, width))
}

#[derive(Clone, Copy)]
struct Palette {
    main: Color,
    dim: Color,
    title: Color,
    accent: Color,
    good: Color,
    warn: Color,
    bad: Color,
    graph: Color,
    border_a: Color,
    border_b: Color,
    border_c: Color,
    field_bg: Color,
    field_fg: Color,
    cached: Color,
    bg: Color,
    meter_bg: Color,
}

fn parse_ansi_color(s: &str) -> Option<Color> {
    for part in s.split("\x1b[") {
        let Some(end) = part.find('m') else {
            continue;
        };
        let nums: Vec<&str> = part[..end].split(';').collect();
        let mut i = 0;
        while i < nums.len() {
            if (nums[i] == "38" || nums[i] == "48") && i + 1 < nums.len() {
                if nums[i + 1] == "2" && i + 4 < nums.len() {
                    if let (Ok(r), Ok(g), Ok(b)) = (
                        nums[i + 2].parse::<u8>(),
                        nums[i + 3].parse::<u8>(),
                        nums[i + 4].parse::<u8>(),
                    ) {
                        return Some(Color::Rgb(r, g, b));
                    }
                } else if nums[i + 1] == "5" && i + 2 < nums.len() {
                    if let Ok(n) = nums[i + 2].parse::<u8>() {
                        return Some(Color::Indexed(n));
                    }
                }
            }
            i += 1;
        }
        for n in nums.iter().rev() {
            if let Ok(v) = n.parse::<u8>() {
                match v {
                    30..=37 => return Some(Color::Indexed(v - 30)),
                    90..=97 => return Some(Color::Indexed(v - 90 + 8)),
                    40..=47 => return Some(Color::Indexed(v - 40)),
                    100..=107 => return Some(Color::Indexed(v - 100 + 8)),
                    _ => {}
                }
            }
        }
    }
    None
}

impl Palette {
    fn from_theme(theme: &BtopTheme) -> Self {
        let c = |key: &str, fallback: Color| {
            parse_ansi_color(theme.c(key)).unwrap_or(fallback)
        };
        Self {
            main: c("main_fg", Color::Gray),
            dim: c("inactive_fg", Color::DarkGray),
            title: c("title", Color::White),
            accent: c("proc_misc", Color::Green),
            good: c("proc_misc", Color::Green),
            warn: c("available_mid", Color::Yellow),
            bad: c("hi_fg", Color::Red),
            graph: c("graph_text", Color::Gray),
            border_a: c("cpu_box", Color::Green),
            border_b: c("mem_box", Color::Yellow),
            border_c: c("net_box", Color::Magenta),
            field_bg: c("selected_bg", Color::Blue),
            field_fg: c("selected_fg", Color::White),
            cached: c("cached_mid", Color::Cyan),
            bg: c("main_bg", Color::Reset),
            meter_bg: c("meter_bg", Color::DarkGray),
        }
    }

    fn style_main(&self) -> Style {
        Style::default().fg(self.main)
    }
    fn style_dim(&self) -> Style {
        Style::default().fg(self.dim)
    }
    fn style_title(&self) -> Style {
        Style::default()
            .fg(self.title)
            .add_modifier(Modifier::BOLD)
    }
    fn style_accent(&self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }
    fn style_good(&self) -> Style {
        Style::default().fg(self.good)
    }
    fn style_warn(&self) -> Style {
        Style::default().fg(self.warn)
    }
    fn style_bad(&self) -> Style {
        Style::default().fg(self.bad)
    }
    fn style_graph(&self) -> Style {
        Style::default().fg(self.graph)
    }
    fn style_cached(&self) -> Style {
        Style::default().fg(self.cached)
    }
    fn style_field(&self) -> Style {
        Style::default().fg(self.field_fg).bg(self.field_bg)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RowKind {
    Header,
    Normal,
    Dim,
}

struct SummaryRow {
    kind: RowKind,
    text: String,
}

fn summary_rows(s: &FinalSummaryData, inner_w: usize) -> Vec<SummaryRow> {
    let mut rows: Vec<SummaryRow> = Vec::new();
    let col = inner_w.saturating_sub(4).max(10);

    rows.push(SummaryRow {
        kind: RowKind::Header,
        text: "OVERVIEW".to_string(),
    });
    rows.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!(
            "  files {:<11} code {:<11} notes {:<9} images {}",
            format_count(s.total_files),
            format_count(s.code_total),
            format_count(s.note_total),
            format_count(s.image_total),
        ),
    });
    rows.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!(
            "  links {:<11} dupes {:<10} clusters {:<7} dirs {}",
            format_count(s.total_links),
            format_count(s.dup_pairs),
            format_count(s.date_clusters),
            format_count(s.dirs_scanned),
        ),
    });
    let rate = if s.elapsed_sec > 0.0 {
        s.total_files as f64 / s.elapsed_sec
    } else {
        0.0
    };
    rows.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!(
            "  size {:<12} avg {:<11} dup groups {:<5} wasted {}",
            format_bytes(s.total_bytes),
            format_bytes(s.avg_size),
            format_count(s.duplicate_groups),
            format_bytes(s.duplicate_bytes),
        ),
    });
    rows.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!(
            "  elapsed {:.1}s    throughput {}/s    hashed {}",
            s.elapsed_sec,
            format_count(rate.round() as usize),
            format_bytes(s.bytes_hashed),
        ),
    });
    rows.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!(
            "  media camera {}   screen {}   other {}",
            s.image_camera, s.image_screen, s.image_other
        ),
    });
    rows.push(SummaryRow {
        kind: RowKind::Dim,
        text: String::new(),
    });

    let half = (col / 2).max(16);
    let bar_w = half.saturating_sub(24).clamp(0, 14);
    let max_lang = s.top_langs.iter().map(|(_, c)| *c).max().unwrap_or(1);

    let mut left: Vec<SummaryRow> = vec![SummaryRow {
        kind: RowKind::Header,
        text: "TOP LANGUAGES".to_string(),
    }];
    if s.top_langs.is_empty() {
        left.push(SummaryRow {
            kind: RowKind::Dim,
            text: "  (none detected)".to_string(),
        });
    } else {
        for (name, c) in s.top_langs.iter().take(8) {
            left.push(SummaryRow {
                kind: RowKind::Normal,
                text: format!("  {:<12} {:>6}  {}", name, c, bar(*c, max_lang, bar_w)),
            });
        }
    }

    let max_proj = s.top_projects.iter().map(|(_, c)| *c).max().unwrap_or(1);
    let mut right: Vec<SummaryRow> = vec![SummaryRow {
        kind: RowKind::Header,
        text: "TOP PROJECTS".to_string(),
    }];
    if s.top_projects.is_empty() {
        right.push(SummaryRow {
            kind: RowKind::Dim,
            text: "  (none detected)".to_string(),
        });
    } else {
        for (name, c) in s.top_projects.iter().take(8) {
            right.push(SummaryRow {
                kind: RowKind::Normal,
                text: format!(
                    "  {:<16} {:>6}  {}",
                    clip_pad(name, 16),
                    c,
                    bar(*c, max_proj, bar_w)
                ),
            });
        }
    }
    merge_columns(&mut rows, left, right, half);

    rows.push(SummaryRow {
        kind: RowKind::Dim,
        text: String::new(),
    });

    let max_media = s.media.iter().map(|(_, _, b)| *b).max().unwrap_or(1);
    let mut left: Vec<SummaryRow> = vec![SummaryRow {
        kind: RowKind::Header,
        text: "MEDIA BREAKDOWN".to_string(),
    }];
    if s.media.is_empty() {
        left.push(SummaryRow {
            kind: RowKind::Dim,
            text: "  (none detected)".to_string(),
        });
    } else {
        for (kind, count, bytes) in s.media.iter().take(12) {
            left.push(SummaryRow {
                kind: RowKind::Normal,
                text: format!(
                    "  {:<9} {:>7} {:>9}  {}",
                    kind,
                    format_count(*count),
                    format_bytes(*bytes),
                    bar(*bytes as usize, max_media as usize, bar_w)
                ),
            });
        }
    }

    let path_w = half.saturating_sub(14).max(8);
    let mut right: Vec<SummaryRow> = vec![SummaryRow {
        kind: RowKind::Header,
        text: "SCAN DETAILS".to_string(),
    }];
    right.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!("  root      {}", truncate_display(&s.root, path_w)),
    });
    right.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!("  dirs      {}", format_count(s.dirs_scanned)),
    });
    right.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!("  ignored   {}", format_count(s.ignored_dirs)),
    });
    right.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!("  errors    {}", format_count(s.walk_errors)),
    });
    right.push(SummaryRow {
        kind: RowKind::Normal,
        text: format!("  database  {}", truncate_display(&s.db_path, path_w)),
    });
    merge_columns(&mut rows, left, right, half);

    rows.push(SummaryRow {
        kind: RowKind::Dim,
        text: String::new(),
    });

    let mut left: Vec<SummaryRow> = vec![SummaryRow {
        kind: RowKind::Header,
        text: "BUSIEST DAYS".to_string(),
    }];
    if s.busy_days.is_empty() {
        left.push(SummaryRow {
            kind: RowKind::Dim,
            text: "  (none)".to_string(),
        });
    } else {
        for (d, c) in s.busy_days.iter().take(6) {
            left.push(SummaryRow {
                kind: RowKind::Normal,
                text: format!("  {}  {:>8} files", d, c),
            });
        }
    }

    let mut right: Vec<SummaryRow> = vec![SummaryRow {
        kind: RowKind::Header,
        text: "LARGEST FILES".to_string(),
    }];
    if s.largest_files.is_empty() {
        right.push(SummaryRow {
            kind: RowKind::Dim,
            text: "  (none)".to_string(),
        });
    } else {
        let path_w = half.saturating_sub(14).max(8);
        for (path, size, _mtime) in s.largest_files.iter().take(6) {
            right.push(SummaryRow {
                kind: RowKind::Normal,
                text: format!(
                    "  {:>9}  {}",
                    format_bytes((*size).max(0) as u64),
                    truncate_display(path, path_w)
                ),
            });
        }
    }
    merge_columns(&mut rows, left, right, half);

    rows.push(SummaryRow {
        kind: RowKind::Dim,
        text: String::new(),
    });
    rows.push(SummaryRow {
        kind: RowKind::Dim,
        text: "  query     filescan find <kw> [--stack <lang> | --kind <type>]  |  filescan project <name>  |  filescan dupes"
            .to_string(),
    });

    rows
}

fn merge_columns(
    rows: &mut Vec<SummaryRow>,
    left: Vec<SummaryRow>,
    right: Vec<SummaryRow>,
    left_w: usize,
) {
    let n = left.len().max(right.len());
    for i in 0..n {
        let l = left.get(i);
        let r = right.get(i);
        let ltext = l
            .map(|x| clip_pad(&x.text, left_w))
            .unwrap_or_else(|| " ".repeat(left_w));
        let rtext = r.map(|x| x.text.as_str()).unwrap_or("");
        let kind = match (l.map(|x| x.kind), r.map(|x| x.kind)) {
            (Some(RowKind::Header), _) => RowKind::Header,
            (_, Some(RowKind::Header)) => RowKind::Header,
            (Some(RowKind::Dim), _) | (_, Some(RowKind::Dim)) => RowKind::Dim,
            _ => RowKind::Normal,
        };
        rows.push(SummaryRow {
            kind,
            text: format!("{}  {}", ltext, rtext),
        });
    }
}

fn input_window(input: &str, cursor: usize, width: usize) -> (String, usize) {
    let chars: Vec<char> = input.chars().collect();
    let n = chars.len();
    let cursor = cursor.min(n);
    let width = width.max(1);
    let start = if cursor < width {
        0
    } else {
        cursor - width + 1
    };
    let end = (start + width).min(n);
    let disp: String = chars[start..end].iter().collect();
    (disp, cursor - start)
}

fn expand_path(raw: &str) -> PathBuf {
    let s = raw.trim();
    if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(s)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    Files,
    Summary,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortMode {
    ModifiedDesc,
    SizeDesc,
    NameAsc,
    ProjectAsc,
}

impl SortMode {
    fn next(self) -> Self {
        match self {
            SortMode::ModifiedDesc => SortMode::SizeDesc,
            SortMode::SizeDesc => SortMode::NameAsc,
            SortMode::NameAsc => SortMode::ProjectAsc,
            SortMode::ProjectAsc => SortMode::ModifiedDesc,
        }
    }

    fn label(self) -> &'static str {
        match self {
            SortMode::ModifiedDesc => "date",
            SortMode::SizeDesc => "size",
            SortMode::NameAsc => "name",
            SortMode::ProjectAsc => "project",
        }
    }
}

struct App {
    input: String,
    cursor: usize,
    editing_path: bool,
    search: String,
    search_cursor: usize,
    search_active: bool,
    kind_filter: Option<usize>,
    stack_filter: Option<String>,
    project_filter: Option<String>,
    sort: SortMode,
    view: ViewMode,
    scroll: usize,
    summary_scroll: usize,
    scan_active: bool,
    finish_handled: bool,
    notice: Option<String>,
    rate_hist: VecDeque<u64>,
    last_processed: usize,
    items: Option<Arc<Vec<ScanSnapshot>>>,
    filtered: Vec<usize>,
    stacks: Vec<String>,
    projects: Vec<String>,
    kinds_present: Vec<usize>,
    filter_dirty: bool,
    show_help: bool,
}

impl App {
    fn new(default_path: String) -> Self {
        let cursor = default_path.chars().count();
        Self {
            input: default_path,
            cursor,
            editing_path: true,
            search: String::new(),
            search_cursor: 0,
            search_active: false,
            kind_filter: None,
            stack_filter: None,
            project_filter: None,
            sort: SortMode::ModifiedDesc,
            view: ViewMode::Files,
            scroll: 0,
            summary_scroll: 0,
            scan_active: false,
            finish_handled: false,
            notice: None,
            rate_hist: VecDeque::with_capacity(64),
            last_processed: 0,
            items: None,
            filtered: Vec::new(),
            stacks: Vec::new(),
            projects: Vec::new(),
            kinds_present: Vec::new(),
            filter_dirty: true,
            show_help: false,
        }
    }

    fn load_items(&mut self, items: Arc<Vec<ScanSnapshot>>) {
        let mut stacks = BTreeSet::new();
        let mut projects = BTreeSet::new();
        let mut kinds = BTreeSet::new();
        for it in items.iter() {
            if !it.language_stack.is_empty() && it.language_stack != "none" {
                stacks.insert(it.language_stack.clone());
            }
            if !it.project_name.is_empty() {
                projects.insert(it.project_name.clone());
            }
            kinds.insert(kind_index(&it.media_kind));
        }
        self.stacks = stacks.into_iter().collect();
        self.projects = projects.into_iter().collect();
        self.kinds_present = kinds.into_iter().collect();
        self.items = Some(items);
        self.filter_dirty = true;
    }

    fn ensure_filtered(&mut self) {
        if !self.filter_dirty {
            return;
        }
        let Some(items) = self.items.clone() else {
            return;
        };
        let q = self.search.trim().to_lowercase();
        let kind = self.kind_filter;
        let stack = self.stack_filter.clone();
        let project = self.project_filter.clone();
        let mut idx: Vec<usize> = items
            .iter()
            .enumerate()
            .filter_map(|(i, it)| {
                if !q.is_empty() {
                    let hay = format!(
                        "{} {} {} {} {}",
                        it.path,
                        it.project_name,
                        it.language_stack,
                        it.media_kind,
                        it.media_detail
                    );
                    if !hay.to_lowercase().contains(&q) {
                        return None;
                    }
                }
                if let Some(k) = kind {
                    if kind_index(&it.media_kind) != k {
                        return None;
                    }
                }
                if let Some(s) = &stack {
                    if &it.language_stack != s {
                        return None;
                    }
                }
                if let Some(p) = &project {
                    if &it.project_name != p {
                        return None;
                    }
                }
                Some(i)
            })
            .collect();
        match self.sort {
            SortMode::ModifiedDesc => {
                idx.sort_by(|&a, &b| items[b].modified_ts.cmp(&items[a].modified_ts))
            }
            SortMode::SizeDesc => {
                idx.sort_by(|&a, &b| items[b].size_bytes.cmp(&items[a].size_bytes))
            }
            SortMode::NameAsc => idx.sort_by(|&a, &b| items[a].path.cmp(&items[b].path)),
            SortMode::ProjectAsc => idx.sort_by(|&a, &b| {
                items[a]
                    .project_name
                    .cmp(&items[b].project_name)
                    .then(items[b].modified_ts.cmp(&items[a].modified_ts))
            }),
        }
        self.filtered = idx;
        self.filter_dirty = false;
        self.scroll = 0;
    }

    fn refresh_live_facets(&mut self, stats: &LiveStats) {
        if self.items.is_some() {
            return;
        }
        let Ok(list) = stats.recent_items.lock() else {
            return;
        };
        let mut stacks = BTreeSet::new();
        let mut projects = BTreeSet::new();
        let mut kinds = BTreeSet::new();
        for it in list.iter() {
            if !it.language_stack.is_empty() && it.language_stack != "none" {
                stacks.insert(it.language_stack.clone());
            }
            if !it.project_name.is_empty() {
                projects.insert(it.project_name.clone());
            }
            kinds.insert(kind_index(&it.media_kind));
        }
        self.stacks = stacks.into_iter().collect();
        self.projects = projects.into_iter().collect();
        self.kinds_present = kinds.into_iter().collect();
    }

    fn cycle_kind(&mut self) {
        if self.kinds_present.is_empty() {
            self.kind_filter = None;
            return;
        }
        let next = match self.kind_filter {
            None => Some(self.kinds_present[0]),
            Some(cur) => match self.kinds_present.iter().position(|&k| k == cur) {
                Some(i) if i + 1 < self.kinds_present.len() => Some(self.kinds_present[i + 1]),
                _ => None,
            },
        };
        self.kind_filter = next;
        self.filter_dirty = true;
        self.scroll = 0;
    }

    fn cycle_stack(&mut self) {
        if self.stacks.is_empty() {
            self.stack_filter = None;
            return;
        }
        let next = match self.stack_filter.as_ref() {
            None => Some(self.stacks[0].clone()),
            Some(cur) => match self.stacks.iter().position(|s| s == cur) {
                Some(i) if i + 1 < self.stacks.len() => Some(self.stacks[i + 1].clone()),
                _ => None,
            },
        };
        self.stack_filter = next;
        self.filter_dirty = true;
        self.scroll = 0;
    }

    fn cycle_project(&mut self) {
        if self.projects.is_empty() {
            self.project_filter = None;
            return;
        }
        let next = match self.project_filter.as_ref() {
            None => Some(self.projects[0].clone()),
            Some(cur) => match self.projects.iter().position(|p| p == cur) {
                Some(i) if i + 1 < self.projects.len() => Some(self.projects[i + 1].clone()),
                _ => None,
            },
        };
        self.project_filter = next;
        self.filter_dirty = true;
        self.scroll = 0;
    }

    fn cycle_sort(&mut self) {
        self.sort = self.sort.next();
        self.filter_dirty = true;
        self.scroll = 0;
    }

    fn clear_filters(&mut self) {
        self.search.clear();
        self.search_cursor = 0;
        self.kind_filter = None;
        self.stack_filter = None;
        self.project_filter = None;
        self.filter_dirty = true;
        self.scroll = 0;
    }

    fn has_filters(&self) -> bool {
        !self.search.is_empty()
            || self.kind_filter.is_some()
            || self.stack_filter.is_some()
            || self.project_filter.is_some()
    }
}

fn matches_item(it: &ScanSnapshot, app: &App, q: &str) -> bool {
    if !q.is_empty() {
        let hay = format!(
            "{} {} {} {} {}",
            it.path, it.project_name, it.language_stack, it.media_kind, it.media_detail
        );
        if !hay.to_lowercase().contains(q) {
            return false;
        }
    }
    if let Some(k) = app.kind_filter {
        if kind_index(&it.media_kind) != k {
            return false;
        }
    }
    if let Some(s) = &app.stack_filter {
        if &it.language_stack != s {
            return false;
        }
    }
    if let Some(p) = &app.project_filter {
        if &it.project_name != p {
            return false;
        }
    }
    true
}

fn live_filtered(stats: &LiveStats, app: &App) -> Vec<ScanSnapshot> {
    let Ok(list) = stats.recent_items.lock() else {
        return Vec::new();
    };
    let q = app.search.trim().to_lowercase();
    let mut items: Vec<ScanSnapshot> = list
        .iter()
        .filter(|it| matches_item(it, app, &q))
        .cloned()
        .collect();
    match app.sort {
        SortMode::ModifiedDesc => items.sort_by_key(|a| std::cmp::Reverse(a.modified_ts)),
        SortMode::SizeDesc => items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes)),
        SortMode::NameAsc => items.sort_by(|a, b| a.path.cmp(&b.path)),
        SortMode::ProjectAsc => items.sort_by(|a, b| {
            a.project_name
                .cmp(&b.project_name)
                .then(b.modified_ts.cmp(&a.modified_ts))
        }),
    }
    items
}

fn insert_char(s: &mut String, cursor: &mut usize, ch: char) {
    let mut chars: Vec<char> = s.chars().collect();
    let at = (*cursor).min(chars.len());
    chars.insert(at, ch);
    *s = chars.into_iter().collect();
    *cursor = at + 1;
}

fn backspace_char(s: &mut String, cursor: &mut usize) {
    if *cursor == 0 {
        return;
    }
    let mut chars: Vec<char> = s.chars().collect();
    let at = (*cursor).min(chars.len());
    if at > 0 {
        chars.remove(at - 1);
        *s = chars.into_iter().collect();
        *cursor = at - 1;
    }
}

fn delete_char(s: &mut String, cursor: &mut usize) {
    let mut chars: Vec<char> = s.chars().collect();
    let at = (*cursor).min(chars.len());
    if at < chars.len() {
        chars.remove(at);
        *s = chars.into_iter().collect();
    }
}

fn start_scan(app: &mut App, stats: &LiveStats, tx: &Sender<PathBuf>, raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        app.notice = Some("path is empty".to_string());
        return false;
    }
    let expanded = expand_path(trimmed);
    if !expanded.is_dir() {
        app.notice = Some(format!("not a directory: {}", trimmed));
        return false;
    }
    app.input = expanded.to_string_lossy().into_owned();
    app.cursor = app.input.chars().count();
    app.notice = None;
    stats.reset_for_scan();
    if tx.send(expanded).is_err() {
        app.notice = Some("scanner stopped".to_string());
        return false;
    }
    app.scan_active = true;
    app.editing_path = false;
    app.search_active = false;
    app.finish_handled = false;
    app.items = None;
    app.filtered.clear();
    app.scroll = 0;
    app.summary_scroll = 0;
    app.last_processed = 0;
    app.rate_hist.clear();
    app.view = ViewMode::Files;
    true
}

fn handle_key(
    app: &mut App,
    stats: &LiveStats,
    tx: &Sender<PathBuf>,
    key: KeyEvent,
) -> bool {
    if key.kind != KeyEventKind::Press {
        return false;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }

    if app.show_help {
        if matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
        ) {
            app.show_help = false;
        }
        return false;
    }

    if app.editing_path {
        match key.code {
            KeyCode::Esc => app.editing_path = false,
            KeyCode::Enter => {
                let s = app.input.clone();
                start_scan(app, stats, tx, &s);
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.input.clear();
                app.cursor = 0;
                app.notice = None;
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                insert_char(&mut app.input, &mut app.cursor, ch);
                app.notice = None;
            }
            KeyCode::Backspace => {
                backspace_char(&mut app.input, &mut app.cursor);
                app.notice = None;
            }
            KeyCode::Delete => {
                delete_char(&mut app.input, &mut app.cursor);
                app.notice = None;
            }
            KeyCode::Left => app.cursor = app.cursor.saturating_sub(1),
            KeyCode::Right => {
                let n = app.input.chars().count();
                app.cursor = (app.cursor + 1).min(n);
            }
            KeyCode::Home => app.cursor = 0,
            KeyCode::End => app.cursor = app.input.chars().count(),
            _ => {}
        }
        return false;
    }

    if app.search_active {
        match key.code {
            KeyCode::Esc => {
                app.search.clear();
                app.search_cursor = 0;
                app.search_active = false;
                app.filter_dirty = true;
                app.scroll = 0;
            }
            KeyCode::Enter => app.search_active = false,
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.search.clear();
                app.search_cursor = 0;
                app.filter_dirty = true;
                app.scroll = 0;
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                insert_char(&mut app.search, &mut app.search_cursor, ch);
                app.filter_dirty = true;
                app.scroll = 0;
            }
            KeyCode::Backspace => {
                backspace_char(&mut app.search, &mut app.search_cursor);
                app.filter_dirty = true;
                app.scroll = 0;
            }
            KeyCode::Delete => {
                delete_char(&mut app.search, &mut app.search_cursor);
                app.filter_dirty = true;
                app.scroll = 0;
            }
            KeyCode::Left => app.search_cursor = app.search_cursor.saturating_sub(1),
            KeyCode::Right => {
                let n = app.search.chars().count();
                app.search_cursor = (app.search_cursor + 1).min(n);
            }
            KeyCode::Home => app.search_cursor = 0,
            KeyCode::End => app.search_cursor = app.search.chars().count(),
            _ => {}
        }
        return false;
    }

    let live = app.scan_active && !stats.scan_finished.load(Ordering::Relaxed);
    if live {
        match key.code {
            KeyCode::Esc => {
                stats.cancel_scan();
                app.notice = Some("cancelling…".to_string());
            }
            KeyCode::Char('q') => return true,
            KeyCode::Down => app.scroll = app.scroll.saturating_add(1),
            KeyCode::Up => app.scroll = app.scroll.saturating_sub(1),
            KeyCode::PageDown => app.scroll = app.scroll.saturating_add(10),
            KeyCode::PageUp => app.scroll = app.scroll.saturating_sub(10),
            KeyCode::Home => app.scroll = 0,
            KeyCode::End => app.scroll = usize::MAX / 2,
            _ => {}
        }
        return false;
    }

    match key.code {
        KeyCode::Esc => {
            if app.has_filters() {
                app.clear_filters();
            } else {
                return true;
            }
        }
        KeyCode::Char('q') => return true,
        KeyCode::Char('e') | KeyCode::Char('i') | KeyCode::Enter => {
            app.editing_path = true;
            app.cursor = app.input.chars().count();
            app.notice = None;
        }
        KeyCode::Char('/') => {
            app.search_active = true;
            app.search_cursor = app.search.chars().count();
        }
        KeyCode::Char('r') => {
            let s = app.input.clone();
            start_scan(app, stats, tx, &s);
        }
        KeyCode::Char('k') => {
            app.refresh_live_facets(stats);
            app.cycle_kind();
        }
        KeyCode::Char('l') => {
            app.refresh_live_facets(stats);
            app.cycle_stack();
        }
        KeyCode::Char('p') => {
            app.refresh_live_facets(stats);
            app.cycle_project();
        }
        KeyCode::Char('s') => app.cycle_sort(),
        KeyCode::Char('c') => app.clear_filters(),
        KeyCode::Char('?') => app.show_help = true,
        KeyCode::Tab => {
            app.view = if app.view == ViewMode::Files {
                ViewMode::Summary
            } else {
                ViewMode::Files
            };
            app.scroll = 0;
            app.summary_scroll = 0;
        }
        KeyCode::Down => {
            if app.view == ViewMode::Summary {
                app.summary_scroll = app.summary_scroll.saturating_add(1);
            } else {
                app.scroll = app.scroll.saturating_add(1);
            }
        }
        KeyCode::Up => {
            if app.view == ViewMode::Summary {
                app.summary_scroll = app.summary_scroll.saturating_sub(1);
            } else {
                app.scroll = app.scroll.saturating_sub(1);
            }
        }
        KeyCode::PageDown => {
            if app.view == ViewMode::Summary {
                app.summary_scroll = app.summary_scroll.saturating_add(10);
            } else {
                app.scroll = app.scroll.saturating_add(10);
            }
        }
        KeyCode::PageUp => {
            if app.view == ViewMode::Summary {
                app.summary_scroll = app.summary_scroll.saturating_sub(10);
            } else {
                app.scroll = app.scroll.saturating_sub(10);
            }
        }
        KeyCode::Home => {
            if app.view == ViewMode::Summary {
                app.summary_scroll = 0;
            } else {
                app.scroll = 0;
            }
        }
        KeyCode::End => {
            if app.view == ViewMode::Summary {
                app.summary_scroll = usize::MAX / 2;
            } else {
                app.scroll = usize::MAX / 2;
            }
        }
        _ => {}
    }
    false
}

fn status_line(app: &App, stats: &LiveStats, pal: &Palette) -> (String, Style) {
    let finished = app.scan_active && stats.scan_finished.load(Ordering::Relaxed);
    let stage = stats.stage.lock().map(|g| g.clone()).unwrap_or_default();
    if let Some(n) = &app.notice {
        return (format!("  {}", n), pal.style_bad());
    }
    if let Some(e) = stats.last_error.lock().ok().and_then(|g| g.clone()) {
        return (format!("  scan error: {}", e), pal.style_bad());
    }
    if stage == "cancelled" {
        return ("  scan cancelled".to_string(), pal.style_warn());
    }
    if finished {
        let sum = stats.final_summary.lock().ok().and_then(|g| g.clone());
        if let Some(s) = sum {
            return (
                format!(
                    "  Scanned {} files in {:.1}s — e edit · r rescan · / search",
                    format_count(s.total_files),
                    s.elapsed_sec
                ),
                pal.style_dim(),
            );
        }
        return ("  Scan complete".to_string(), pal.style_dim());
    }
    if app.scan_active {
        let p = stats.processed.load(Ordering::Relaxed);
        let d = stats.discovered.load(Ordering::Relaxed);
        return (
            format!(
                "  scanning … {} / {} files  ·  Esc cancel",
                format_count(p),
                format_count(d)
            ),
            pal.style_dim(),
        );
    }
    (
        "  Ready. Type a folder path and press Enter. Detects projects, code stacks, duplicates and media."
            .to_string(),
        pal.style_dim(),
    )
}

fn header_hint(app: &App, stats: &LiveStats) -> String {
    let finished = app.scan_active && stats.scan_finished.load(Ordering::Relaxed);
    if app.editing_path {
        " Enter scan · Esc cancel · Ctrl+U clear ".to_string()
    } else if app.search_active {
        " type to filter · Enter apply · Esc clear ".to_string()
    } else if app.scan_active && !finished {
        " Esc cancel · ↑/↓ scroll ".to_string()
    } else if finished {
        " e path · r rescan · / search · ? help ".to_string()
    } else {
        " Enter scan · / search · ? help ".to_string()
    }
}

fn draw_header(f: &mut Frame, area: Rect, app: &App, stats: &LiveStats, pal: &Palette) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border_a))
        .title(Span::styled(" filescan · linux file indexer ", pal.style_title()))
        .title_bottom(
            Line::from(Span::styled(header_hint(app, stats), pal.style_dim()))
                .alignment(Alignment::Right),
        );
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let label = "path ";
    let value_w = (inner.width as usize).saturating_sub(label.len()).max(1);
    let (disp, cur_col) = input_window(&app.input, app.cursor, value_w);
    let editing = app.editing_path;
    let mut spans = vec![Span::styled(label, pal.style_graph())];
    if app.input.is_empty() {
        let placeholder = "(type a folder, e.g. /home/user)";
        let text = if editing {
            pad_to(placeholder, value_w)
        } else {
            placeholder.to_string()
        };
        spans.push(Span::styled(
            text,
            if editing {
                pal.style_field()
            } else {
                pal.style_dim()
            },
        ));
    } else {
        let text = if editing {
            pad_to(&disp, value_w)
        } else {
            disp
        };
        spans.push(Span::styled(
            text,
            if editing {
                pal.style_field()
            } else {
                pal.style_main()
            },
        ));
    }
    let path_rect = Rect {
        x: inner.x,
        y: inner.y,
        width: inner.width,
        height: 1,
    };
    f.render_widget(Paragraph::new(Line::from(spans)), path_rect);

    if editing {
        let x = inner.x + label.len() as u16 + cur_col as u16;
        let x = x.min(inner.x + inner.width.saturating_sub(1));
        f.set_cursor_position((x, inner.y));
    }

    if inner.height >= 2 {
        let (msg, style) = status_line(app, stats, pal);
        let status_rect = Rect {
            x: inner.x,
            y: inner.y + 1,
            width: inner.width,
            height: 1,
        };
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                truncate_display(&msg, inner.width as usize),
                style,
            ))),
            status_rect,
        );
    }
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App, stats: &LiveStats, pal: &Palette) {
    let finished = app.scan_active && stats.scan_finished.load(Ordering::Relaxed);
    let hint = if app.editing_path {
        "Enter scan  ·  Esc cancel  ·  Ctrl+U clear"
    } else if app.search_active {
        "type to filter  ·  Enter apply  ·  Esc clear  ·  Ctrl+U clear"
    } else if app.scan_active && !finished {
        "Esc cancel  ·  ↑/↓ scroll  ·  PgUp/PgDn  ·  q quit"
    } else if finished {
        "q quit  ·  e path  ·  r rescan  ·  / search  ·  k kind  ·  l lang  ·  p project  ·  s sort  ·  Tab view  ·  ? help"
    } else {
        "Enter scan  ·  / search  ·  ? help  ·  q quit"
    };
    let line = Line::from(Span::styled(
        truncate_display(hint, area.width as usize),
        pal.style_dim(),
    ));
    f.render_widget(Paragraph::new(line), area);
}

fn draw(f: &mut Frame, app: &mut App, stats: &LiveStats, pal: &Palette) {
    let area = f.area();
    if pal.bg != Color::Reset {
        f.render_widget(Block::default().style(Style::default().bg(pal.bg)), area);
    }
    let header_h = if area.height >= 16 { 4 } else { 3 };
    let chunks = Layout::vertical([
        Constraint::Length(header_h),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .split(area);
    draw_header(f, chunks[0], app, stats, pal);
    draw_body(f, chunks[1], app, stats, pal);
    draw_footer(f, chunks[2], app, stats, pal);
    if app.show_help {
        draw_help(f, area, pal);
    }
}

fn draw_body(f: &mut Frame, area: Rect, app: &mut App, stats: &LiveStats, pal: &Palette) {
    let finished = app.scan_active && stats.scan_finished.load(Ordering::Relaxed);
    let mut panels_h = 0u16;
    if area.height >= 12 {
        panels_h = if area.height >= 20 {
            if finished {
                8
            } else {
                10
            }
        } else {
            7
        };
        panels_h = panels_h.min(area.height.saturating_sub(5));
    }
    let chunks = Layout::vertical([
        Constraint::Length(panels_h),
        Constraint::Min(4),
    ])
    .split(area);
    if panels_h >= 3 {
        draw_panels(f, chunks[0], app, stats, pal, finished);
    }
    draw_results(f, chunks[1], app, stats, pal, finished);
}

fn draw_panels(
    f: &mut Frame,
    area: Rect,
    app: &App,
    stats: &LiveStats,
    pal: &Palette,
    finished: bool,
) {
    if area.width >= 110 {
        let cols = Layout::horizontal([
            Constraint::Percentage(34),
            Constraint::Percentage(32),
            Constraint::Min(20),
        ])
        .split(area);
        draw_progress(f, cols[0], stats, pal, finished);
        draw_glance(f, cols[1], app, stats, pal, finished);
        draw_media(f, cols[2], stats, pal);
    } else if area.width >= 80 {
        let cols = Layout::horizontal([Constraint::Percentage(55), Constraint::Min(20)]).split(area);
        draw_progress(f, cols[0], stats, pal, finished);
        draw_glance(f, cols[1], app, stats, pal, finished);
    } else {
        draw_progress(f, area, stats, pal, finished);
    }
}

fn draw_progress(f: &mut Frame, area: Rect, stats: &LiveStats, pal: &Palette, finished: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border_b))
        .title(Span::styled(" progress ", pal.style_title()));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let processed = stats.processed.load(Ordering::Relaxed);
    let discovered = stats.discovered.load(Ordering::Relaxed);
    let bytes = stats.bytes_hashed.load(Ordering::Relaxed);
    let links = stats.links_found.load(Ordering::Relaxed);
    let dirs_scanned = stats.dirs_scanned.load(Ordering::Relaxed);
    let ignored_dirs = stats.ignored_dirs.load(Ordering::Relaxed);
    let walk_errors = stats.walk_errors.load(Ordering::Relaxed);
    let elapsed = stats.elapsed_sec();
    let pct = if finished {
        100.0
    } else if discovered > 0 {
        ((processed as f64 / discovered as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let fps = processed as f64 / elapsed.max(0.001);
    let bps = bytes as f64 / elapsed.max(0.001);
    let stage = stats.stage.lock().map(|g| g.clone()).unwrap_or_default();
    let current = stats
        .current_path
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let dupes = stats
        .final_summary
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| format_count(s.dup_pairs)))
        .unwrap_or_else(|| "—".to_string());

    let gauge_rect = Rect {
        x: inner.x,
        y: inner.y,
        width: inner.width,
        height: 1,
    };
    let color = if finished { pal.good } else { pal.accent };
    let gauge = Gauge::default()
        .style(Style::default().bg(pal.meter_bg))
        .gauge_style(Style::default().fg(color).bg(color))
        .ratio((pct / 100.0).clamp(0.0, 1.0))
        .label(Span::styled(
            format!("{:>5.1}%", pct),
            Style::default()
                .fg(pal.title)
                .add_modifier(Modifier::BOLD),
        ));
    f.render_widget(gauge, gauge_rect);

    if inner.height < 2 {
        return;
    }
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled("stage   ", pal.style_graph()),
        Span::styled(stage, pal.style_accent()),
    ]));
    lines.push(Line::from(vec![
        Span::styled("files   ", pal.style_graph()),
        Span::styled(
            format!(
                "{} / {}",
                format_count(processed),
                format_count(discovered)
            ),
            pal.style_main(),
        ),
        Span::styled(
            format!("   {}/s", format_count(fps.round() as usize)),
            pal.style_dim(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("read    ", pal.style_graph()),
        Span::styled(format_bytes(bytes), pal.style_main()),
        Span::styled(
            format!("   {}/s", format_bytes(bps as u64)),
            pal.style_dim(),
        ),
    ]));
    let eta = if finished || processed == 0 || discovered == 0 {
        "—".to_string()
    } else {
        let remaining = discovered.saturating_sub(processed) as f64;
        format!("{:.0}s", remaining / fps.max(0.001))
    };
    lines.push(Line::from(vec![
        Span::styled("elapsed ", pal.style_graph()),
        Span::styled(format!("{:.1}s", elapsed), pal.style_main()),
        Span::styled(format!("   eta {}", eta), pal.style_dim()),
    ]));
    let cur = if current.is_empty() {
        "—".to_string()
    } else {
        truncate_display(&current, inner.width.saturating_sub(10) as usize)
    };
    lines.push(Line::from(vec![
        Span::styled("current ", pal.style_graph()),
        Span::styled(cur, pal.style_dim()),
    ]));
    let mut tail = format!(
        "links {}   dupes {}   dirs {}",
        format_count(links),
        dupes,
        format_count(dirs_scanned)
    );
    if ignored_dirs > 0 {
        tail.push_str(&format!("   ignored {}", format_count(ignored_dirs)));
    }
    if walk_errors > 0 {
        tail.push_str(&format!("   err {}", format_count(walk_errors)));
    }
    lines.push(Line::from(Span::styled(tail, pal.style_main())));

    let stats_rect = Rect {
        x: inner.x,
        y: inner.y + 1,
        width: inner.width,
        height: inner.height - 1,
    };
    f.render_widget(Paragraph::new(Text::from(lines)), stats_rect);
}

fn draw_glance(
    f: &mut Frame,
    area: Rect,
    app: &App,
    stats: &LiveStats,
    pal: &Palette,
    finished: bool,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border_c))
        .title(Span::styled(" at a glance ", pal.style_title()));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let kc = |name: &str| stats.kinds.get(kind_index(name)).0;
    let processed = stats.processed.load(Ordering::Relaxed);
    let links = stats.links_found.load(Ordering::Relaxed);
    let dupes = stats
        .final_summary
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| format_count(s.dup_pairs)))
        .unwrap_or_else(|| "—".to_string());
    let status = if stats.last_error.lock().ok().and_then(|g| g.clone()).is_some() {
        ("error", pal.style_bad())
    } else if finished {
        ("complete", pal.style_good())
    } else if app.scan_active {
        ("scanning", pal.style_accent())
    } else {
        ("ready", pal.style_graph())
    };

    let rows: [(&str, usize, Style); 14] = [
        ("files", processed, pal.style_main()),
        ("code", kc("code"), pal.style_accent()),
        ("images", kc("image"), pal.style_cached()),
        ("video", kc("video"), pal.style_warn()),
        ("audio", kc("audio"), pal.style_good()),
        ("docs", kc("document"), pal.style_main()),
        ("archive", kc("archive"), pal.style_main()),
        ("fonts", kc("font"), pal.style_main()),
        ("disks", kc("disk"), pal.style_main()),
        ("exec", kc("executable"), pal.style_main()),
        ("model", kc("model"), pal.style_main()),
        ("data", kc("data"), pal.style_main()),
        ("notes", kc("note"), pal.style_cached()),
        ("other", kc("other"), pal.style_main()),
    ];

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled("status ", pal.style_graph()),
        Span::styled(status.0, status.1),
    ]));

    let width = inner.width as usize;
    if width < 30 {
        for (label, value, style) in rows.iter() {
            lines.push(Line::from(vec![
                Span::styled(format!("{:<8}", label), pal.style_graph()),
                Span::styled(format_count(*value), *style),
            ]));
        }
        lines.push(Line::from(vec![
            Span::styled("links   ", pal.style_graph()),
            Span::styled(format_count(links), pal.style_main()),
            Span::styled("   dupes ", pal.style_graph()),
            Span::styled(dupes, pal.style_main()),
        ]));
    } else {
        let col = (width / 2).max(10);
        for pair in rows.chunks(2) {
            let mut spans: Vec<Span> = Vec::new();
            let (l, lv, ls) = pair[0];
            let ltext = format!("{} ", l);
            let used = ltext.chars().count() + format_count(lv).chars().count();
            spans.push(Span::styled(ltext, pal.style_graph()));
            spans.push(Span::styled(format_count(lv), ls));
            if used < col {
                spans.push(Span::raw(" ".repeat(col - used)));
            }
            if let Some((r, rv, rs)) = pair.get(1) {
                spans.push(Span::styled(format!("{} ", r), pal.style_graph()));
                spans.push(Span::styled(format_count(*rv), *rs));
            }
            lines.push(Line::from(spans));
        }
        lines.push(Line::from(vec![
            Span::styled("links ", pal.style_graph()),
            Span::styled(format_count(links), pal.style_main()),
            Span::styled("   dupes ", pal.style_graph()),
            Span::styled(dupes, pal.style_main()),
        ]));
    }

    f.render_widget(Paragraph::new(Text::from(lines)), inner);
}

fn draw_media(f: &mut Frame, area: Rect, stats: &LiveStats, pal: &Palette) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border_b))
        .title(Span::styled(" media ", pal.style_title()))
        .title_bottom(
            Line::from(Span::styled(" count · size ", pal.style_dim())).alignment(Alignment::Right),
        );
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let mut list: Vec<(usize, usize, u64)> = (0..KIND_COUNT)
        .map(|i| {
            let (c, b) = stats.kinds.get(i);
            (i, c, b)
        })
        .filter(|(_, c, _)| *c > 0)
        .collect();
    list.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));

    if list.is_empty() {
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "waiting for files …",
                pal.style_dim(),
            ))),
            inner,
        );
        return;
    }

    let max_bytes = list.iter().map(|(_, _, b)| *b).max().unwrap_or(1).max(1);
    let bar_w = (inner.width as usize).saturating_sub(32).clamp(0, 18);
    let mut lines: Vec<Line> = Vec::new();
    for (idx, count, bytes) in list.iter() {
        let mut spans = vec![
            Span::styled(format!("{:<10}", KIND_LABELS[*idx]), pal.style_graph()),
            Span::styled(format!("{:>7}", format_count(*count)), pal.style_main()),
            Span::styled(format!("{:>9}", format_bytes(*bytes)), pal.style_main()),
        ];
        if bar_w > 0 {
            spans.push(Span::raw(" "));
            spans.push(Span::styled(
                bar(*bytes as usize, max_bytes as usize, bar_w),
                pal.style_cached(),
            ));
        }
        lines.push(Line::from(spans));
    }
    f.render_widget(Paragraph::new(Text::from(lines)), inner);
}

fn draw_results(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    stats: &LiveStats,
    pal: &Palette,
    finished: bool,
) {
    app.ensure_filtered();
    let title = if app.search_active || app.has_filters() {
        " search results ".to_string()
    } else if finished {
        " files ".to_string()
    } else if app.scan_active {
        " live results ".to_string()
    } else {
        " results ".to_string()
    };
    let footer = " ↑/↓ scroll · / search · k kind · l lang · p project · s sort · Tab view · ? help ";
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border_a))
        .title(Span::styled(title, pal.style_title()))
        .title_bottom(
            Line::from(Span::styled(footer, pal.style_dim())).alignment(Alignment::Right),
        );
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).split(inner);
    draw_filter_bar(f, chunks[0], app, stats, pal);
    let content = chunks[1];
    if content.height == 0 {
        return;
    }
    if app.view == ViewMode::Summary {
        draw_summary(f, content, app, stats, pal);
    } else {
        draw_files(f, content, app, stats, pal);
    }
}

fn draw_filter_bar(f: &mut Frame, area: Rect, app: &App, stats: &LiveStats, pal: &Palette) {
    let mut spans: Vec<Span> = Vec::new();
    let mut search_cursor_col: Option<usize> = None;
    let search_label = "search ";
    if app.search_active || !app.search.is_empty() {
        spans.push(Span::styled(search_label, pal.style_graph()));
        let avail = (area.width as usize)
            .saturating_sub(search_label.len() + 1)
            .max(1);
        let (disp, cur_col) = input_window(&app.search, app.search_cursor, avail);
        let text = if app.search_active {
            pad_to(&disp, avail)
        } else {
            disp
        };
        spans.push(Span::styled(
            text,
            if app.search_active {
                pal.style_field()
            } else {
                pal.style_main()
            },
        ));
        spans.push(Span::raw(" "));
        if app.search_active {
            search_cursor_col = Some(cur_col);
        }
    } else {
        spans.push(Span::styled("search /  ", pal.style_dim()));
    }

    let kind = match app.kind_filter {
        Some(k) => format!("kind:{} ", KIND_LABELS[k]),
        None => "kind:all ".to_string(),
    };
    spans.push(Span::styled(
        kind,
        if app.kind_filter.is_some() {
            pal.style_accent()
        } else {
            pal.style_dim()
        },
    ));
    let stack = match &app.stack_filter {
        Some(s) => format!("lang:{} ", s),
        None => "lang:all ".to_string(),
    };
    spans.push(Span::styled(
        stack,
        if app.stack_filter.is_some() {
            pal.style_accent()
        } else {
            pal.style_dim()
        },
    ));
    let project = match &app.project_filter {
        Some(p) => format!("project:{} ", p),
        None => "project:all ".to_string(),
    };
    spans.push(Span::styled(
        project,
        if app.project_filter.is_some() {
            pal.style_accent()
        } else {
            pal.style_dim()
        },
    ));
    spans.push(Span::styled(
        format!("sort:{} ", app.sort.label()),
        pal.style_graph(),
    ));
    let count = if app.items.is_some() {
        app.filtered.len()
    } else {
        stats.recent_items.lock().map(|g| g.len()).unwrap_or(0)
    };
    spans.push(Span::styled(
        format!("{} files", format_count(count)),
        pal.style_dim(),
    ));

    f.render_widget(Paragraph::new(Line::from(spans)), area);
    if let Some(col) = search_cursor_col {
        let x = area.x + search_label.len() as u16 + col as u16;
        let x = x.min(area.x + area.width.saturating_sub(1));
        f.set_cursor_position((x, area.y));
    }
}

fn kind_style(kind: &str, pal: &Palette) -> Style {
    match kind {
        "code" => pal.style_accent(),
        "note" => pal.style_cached(),
        "image" => pal.style_cached(),
        "video" | "audio" => pal.style_warn(),
        "executable" | "disk" => pal.style_good(),
        _ => pal.style_graph(),
    }
}

fn draw_files(f: &mut Frame, area: Rect, app: &mut App, stats: &LiveStats, pal: &Palette) {
    let owned_items: Option<Arc<Vec<ScanSnapshot>>> = app.items.clone();
    let live_items: Vec<ScanSnapshot>;
    let refs: Vec<&ScanSnapshot>;
    if let Some(items) = owned_items.as_ref() {
        refs = app
            .filtered
            .iter()
            .filter_map(|&i| items.get(i))
            .collect();
    } else {
        live_items = live_filtered(stats, app);
        refs = live_items.iter().collect();
    }

    let total = refs.len();
    let visible = area.height.saturating_sub(1) as usize;
    if visible == 0 {
        return;
    }
    let max_offset = total.saturating_sub(visible);
    if app.scroll > max_offset {
        app.scroll = max_offset;
    }
    let offset = app.scroll;

    if total == 0 {
        let msg = if app.items.is_none() && !app.scan_active {
            "Enter a folder path and press Enter to scan.\n\n/ search   ·   ? help"
        } else if app.has_filters() {
            "No files match the current filters.\n\nc clear filters"
        } else if app.scan_active {
            "Scanning… waiting for files."
        } else {
            "No files indexed."
        };
        let popup = centered_rect(80, 40, area);
        f.render_widget(
            Paragraph::new(msg)
                .alignment(Alignment::Center)
                .style(pal.style_dim())
                .wrap(Wrap { trim: true }),
            popup,
        );
        return;
    }

    let w = area.width as usize;
    let (widths, show_detail, show_project, show_size, show_modified) = if w >= 100 {
        (
            vec![
                Constraint::Length(9),
                Constraint::Length(13),
                Constraint::Length(15),
                Constraint::Length(9),
                Constraint::Length(16),
                Constraint::Min(10),
            ],
            true,
            true,
            true,
            true,
        )
    } else if w >= 74 {
        (
            vec![
                Constraint::Length(9),
                Constraint::Length(15),
                Constraint::Length(9),
                Constraint::Min(10),
            ],
            false,
            true,
            true,
            false,
        )
    } else if w >= 50 {
        (
            vec![
                Constraint::Length(8),
                Constraint::Length(9),
                Constraint::Min(8),
            ],
            false,
            false,
            true,
            false,
        )
    } else {
        (
            vec![Constraint::Length(6), Constraint::Min(6)],
            false,
            false,
            false,
            false,
        )
    };

    let mut header_cells: Vec<Cell> = vec![Cell::from(Span::styled("KIND", pal.style_graph()))];
    if show_detail {
        header_cells.push(Cell::from(Span::styled("DETAIL", pal.style_graph())));
    }
    if show_project {
        header_cells.push(Cell::from(Span::styled("PROJECT", pal.style_graph())));
    }
    if show_size {
        header_cells.push(Cell::from(
            Line::from(Span::styled("SIZE", pal.style_graph())).alignment(Alignment::Right),
        ));
    }
    if show_modified {
        header_cells.push(Cell::from(Span::styled("MODIFIED", pal.style_graph())));
    }
    header_cells.push(Cell::from(Span::styled("PATH", pal.style_graph())));
    let header = Row::new(header_cells).style(Style::default().add_modifier(Modifier::BOLD));

    let mut rows: Vec<Row> = Vec::with_capacity(visible);
    for it in refs.iter().skip(offset).take(visible) {
        let detail = if !it.language_stack.is_empty() && it.language_stack != "none" {
            it.language_stack.as_str()
        } else if !it.media_detail.is_empty() {
            it.media_detail.as_str()
        } else {
            it.media_kind.as_str()
        };
        let mut cells: Vec<Cell> = vec![Cell::from(Span::styled(
            it.media_kind.clone(),
            kind_style(&it.media_kind, pal),
        ))];
        if show_detail {
            cells.push(Cell::from(Span::styled(
                detail.to_string(),
                pal.style_graph(),
            )));
        }
        if show_project {
            cells.push(Cell::from(Span::styled(
                it.project_name.clone(),
                pal.style_main(),
            )));
        }
        if show_size {
            cells.push(Cell::from(
                Line::from(Span::styled(
                    format_bytes(it.size_bytes.max(0) as u64),
                    pal.style_main(),
                ))
                .alignment(Alignment::Right),
            ));
        }
        if show_modified {
            cells.push(Cell::from(Span::styled(
                format_ts(it.modified_ts),
                pal.style_graph(),
            )));
        }
        cells.push(Cell::from(Span::styled(
            it.path.clone(),
            pal.style_main(),
        )));
        rows.push(Row::new(cells));
    }

    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1);
    f.render_widget(table, area);
}

fn draw_summary(f: &mut Frame, area: Rect, app: &mut App, stats: &LiveStats, pal: &Palette) {
    let sum = stats.final_summary.lock().ok().and_then(|g| g.clone());
    let Some(sum) = sum else {
        f.render_widget(
            Paragraph::new("No summary yet. Run a scan first.")
                .alignment(Alignment::Center)
                .style(pal.style_dim()),
            area,
        );
        return;
    };
    let rows = summary_rows(&sum, area.width as usize);
    let total = rows.len();
    let h = area.height as usize;
    let max_offset = total.saturating_sub(h);
    if app.summary_scroll > max_offset {
        app.summary_scroll = max_offset;
    }
    let lines: Vec<Line> = rows
        .iter()
        .skip(app.summary_scroll)
        .take(h)
        .map(|r| {
            let style = match r.kind {
                RowKind::Header => pal.style_accent(),
                RowKind::Normal => pal.style_main(),
                RowKind::Dim => pal.style_dim(),
            };
            Line::from(Span::styled(r.text.clone(), style))
        })
        .collect();
    f.render_widget(Paragraph::new(Text::from(lines)), area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(r);
    let h = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(v[1]);
    h[1]
}

fn draw_help(f: &mut Frame, area: Rect, pal: &Palette) {
    let popup = centered_rect(70, 80, area);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.border_c))
        .title(Span::styled(" help ", pal.style_title()));
    let lines = vec![
        Line::from(Span::styled("NAVIGATION", pal.style_accent())),
        Line::from("  ↑/↓, PgUp/PgDn, Home/End   scroll"),
        Line::from("  Tab                         switch files / summary"),
        Line::from("  q, Esc                      quit (Esc clears filters first)"),
        Line::from("  Ctrl+C                      quit immediately"),
        Line::from(""),
        Line::from(Span::styled("SCANNING", pal.style_accent())),
        Line::from("  e, i, Enter                 edit folder path"),
        Line::from("  Enter (in path)             start scan"),
        Line::from("  r                           rescan current folder"),
        Line::from("  Esc (while scanning)        cancel scan"),
        Line::from(""),
        Line::from(Span::styled("SEARCH & FILTERS", pal.style_accent())),
        Line::from("  /                           search files live"),
        Line::from("  k                           cycle media kind filter"),
        Line::from("  l                           cycle language filter"),
        Line::from("  p                           cycle project filter"),
        Line::from("  s                           cycle sort order"),
        Line::from("  c                           clear all filters"),
        Line::from(""),
        Line::from(Span::styled("CLI", pal.style_accent())),
        Line::from("  filescan scan [--root PATH]"),
        Line::from("  filescan find <kw> [--stack X] [--kind Y]"),
        Line::from("  filescan project <name>"),
        Line::from("  filescan dupes"),
    ];
    f.render_widget(
        Paragraph::new(Text::from(lines))
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

pub fn run_btop_tui_loop(
    theme: Arc<BtopTheme>,
    stats: Arc<LiveStats>,
    default_path: String,
    path_tx: Sender<PathBuf>,
    refresh_ms: u64,
    _rounded: bool,
) -> Result<()> {
    let pal = Palette::from_theme(&theme);
    let mut out = io::stdout();
    terminal::enable_raw_mode()?;
    execute!(out, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(default_path);
    let poll_dur = Duration::from_millis(refresh_ms.max(50));

    let result = (|| -> Result<()> {
        loop {
            if stats.exit_requested.load(Ordering::Relaxed) {
                break;
            }

            let finished = app.scan_active && stats.scan_finished.load(Ordering::Relaxed);
            if finished && !app.finish_handled {
                app.finish_handled = true;
                let stage = stats.stage.lock().map(|g| g.clone()).unwrap_or_default();
                if stage == "cancelled" {
                    app.notice = Some("scan cancelled".to_string());
                    app.scan_active = false;
                } else {
                    if let Some(items) = stats.all_items.lock().ok().and_then(|g| g.clone()) {
                        app.load_items(items);
                    }
                    app.notice = None;
                }
                app.scroll = 0;
                app.summary_scroll = 0;
            }

            let live = app.scan_active && !stats.scan_finished.load(Ordering::Relaxed);
            if live {
                let processed = stats.processed.load(Ordering::Relaxed);
                let delta = processed.saturating_sub(app.last_processed) as u64;
                app.last_processed = processed;
                app.rate_hist.push_back(delta);
                while app.rate_hist.len() > 64 {
                    app.rate_hist.pop_front();
                }
            }

            terminal.draw(|f| draw(f, &mut app, &stats, &pal))?;

            if live {
                if event::poll(poll_dur)? {
                    if let Event::Key(key) = event::read()? {
                        if handle_key(&mut app, &stats, &path_tx, key) {
                            break;
                        }
                    }
                }
            } else if let Event::Key(key) = event::read()? {
                if handle_key(&mut app, &stats, &path_tx, key) {
                    break;
                }
            }
        }
        Ok(())
    })();

    terminal::disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    let _ = io::stdout().flush();
    result
}

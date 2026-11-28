mod config;
mod theme;
mod tui;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::ScanConfig;
use mime_guess::from_path;
use rayon::prelude::*;
use regex::Regex;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Instant;
use theme::{BtopTheme, ThemeMode};
use tui::{
    build_final_summary, format_bytes, format_count, run_btop_tui_loop, LiveStats, ScanSnapshot,
};
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[command(
    name = "filescan",
    version,
    about = "Read-only file, code stack, media, and relationship analyzer for Linux"
)]
struct Args {
    /// Root folder to scan (defaults to $HOME)
    #[arg(long)]
    root: Option<PathBuf>,

    /// Path to SQLite database output (defaults to ~/Projects/FileScan/filescan.sqlite)
    #[arg(long)]
    db: Option<PathBuf>,

    /// Path to JSON config file (defaults to ~/Projects/FileScan/filescan.config.json)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Time window in seconds for date/session clustering (default: 15 min)
    #[arg(long, default_value_t = 900)]
    window_sec: i64,

    /// Status refresh interval in milliseconds
    #[arg(long, default_value_t = 100)]
    refresh_ms: u64,

    /// Use rounded corners (btop rounded_corners = true)
    #[arg(long, default_value_t = true)]
    rounded: bool,

    /// Use TTY 16-color theme mode instead of Default hex/256 theme
    #[arg(long, default_value_t = false)]
    tty: bool,

    /// Downscale 24-bit colors to 256-color palette (btop lowcolor)
    #[arg(long, default_value_t = false)]
    lowcolor: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a folder without the TUI and print a summary
    Scan {
        /// Folder to scan (defaults to --root or $HOME)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Print only the file count
        #[arg(long, default_value_t = false)]
        quiet: bool,
    },
    /// Search indexed files by name, path, or text preview
    Find {
        query: String,
        #[arg(long)]
        stack: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show duplicate files (identical SHA-256)
    Dupes {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show files belonging to a project name
    Project {
        name: String,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
}

#[derive(Debug, Clone)]
struct FileRecord {
    path: String,
    parent_dir: String,
    project_name: String,
    name: String,
    ext: String,
    mime_type: String,
    size_bytes: i64,
    created_ts: Option<i64>,
    modified_ts: i64,
    sha256: String,
    media_origin: String,
    media_kind: String,
    media_detail: String,
    language_stack: String,
    origin_reason: String,
    width: Option<i64>,
    height: Option<i64>,
    duration_sec: Option<f64>,
    encoder_tool: Option<String>,
    text_preview: Option<String>,
}

#[derive(Debug, Clone)]
struct LinkRecord {
    source_path: String,
    target_ref: String,
    link_kind: String,
}

#[cfg(target_os = "linux")]
fn linux_statx_file(path: &Path) -> Option<(bool, i64, Option<i64>, i64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let mask = libc::STATX_TYPE | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_BTIME;

    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            mask,
            &mut stx,
        )
    };

    if rc != 0 {
        return None;
    }

    let is_reg = (stx.stx_mode as u32 & libc::S_IFMT) == libc::S_IFREG;
    let size = stx.stx_size as i64;
    let mtime = stx.stx_mtime.tv_sec as i64;
    let btime = if (stx.stx_mask & libc::STATX_BTIME) != 0 && stx.stx_btime.tv_sec > 0 {
        Some(stx.stx_btime.tv_sec as i64)
    } else {
        None
    };

    Some((is_reg, size, btime, mtime))
}

#[cfg(not(target_os = "linux"))]
fn linux_statx_file(path: &Path) -> Option<(bool, i64, Option<i64>, i64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    let created = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)?;
    Some((meta.is_file(), meta.len() as i64, created, modified))
}

#[cfg(target_os = "linux")]
fn advise_sequential(file: &File, len: i64) {
    let fd = file.as_raw_fd();
    unsafe {
        libc::posix_fadvise(fd, 0, len, libc::POSIX_FADV_SEQUENTIAL);
    }
}

#[cfg(target_os = "linux")]
fn advise_dont_need(file: &File, len: i64) {
    let fd = file.as_raw_fd();
    unsafe {
        libc::posix_fadvise(fd, 0, len, libc::POSIX_FADV_DONTNEED);
    }
}

#[cfg(not(target_os = "linux"))]
fn advise_sequential(_file: &File, _len: i64) {}

#[cfg(not(target_os = "linux"))]
fn advise_dont_need(_file: &File, _len: i64) {}

fn hash_file_sha256(path: &Path, size_bytes: i64, stats: &LiveStats) -> Result<String> {
    let file = File::open(path)?;
    advise_sequential(&file, size_bytes);

    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        stats.bytes_hashed.fetch_add(n as u64, Ordering::Relaxed);
    }

    if size_bytes >= 4 * 1024 * 1024 {
        advise_dont_need(reader.get_ref(), size_bytes);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn probe_video(path: &Path) -> (Option<i64>, Option<i64>, Option<f64>, Option<String>) {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "quiet",
            "-show_entries",
            "stream=width,height,duration:format=duration:format_tags=encoder,handler_name",
            "-of",
            "default=nw=1",
        ])
        .arg(path)
        .output();

    let Ok(output) = out else {
        return (None, None, None, None);
    };
    if !output.status.success() {
        return (None, None, None, None);
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let mut width = None;
    let mut height = None;
    let mut duration = None;
    let mut encoder = None;

    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "width" if width.is_none() => width = v.trim().parse().ok(),
                "height" if height.is_none() => height = v.trim().parse().ok(),
                "duration" if duration.is_none() => duration = v.trim().parse().ok(),
                "tag:encoder" | "tag:handler_name" if encoder.is_none() => {
                    let clean = v.trim();
                    if !clean.is_empty() {
                        encoder = Some(clean.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    (width, height, duration, encoder)
}

#[allow(clippy::too_many_arguments)]
fn classify_file(
    cfg: &ScanConfig,
    path: &Path,
    name_lower: &str,
    ext: &str,
    mime: &str,
    width: Option<i64>,
    height: Option<i64>,
    encoder: &Option<String>,
    text_sample: Option<&str>,
) -> (String, String, String) {
    if matches!(ext, "md" | "markdown" | "mdx" | "rst" | "org") {
        return (
            "note".to_string(),
            "markdown".to_string(),
            "markdown/notes document".to_string(),
        );
    }

    if let Some(stack) = cfg.detect_dev_stack(path, name_lower, ext, text_sample) {
        return (
            "code".to_string(),
            stack.clone(),
            format!("developer file ({})", stack),
        );
    }

    let enc_lower = encoder.as_deref().unwrap_or("").to_lowercase();

    if mime.starts_with("video/") {
        if name_lower.contains("screen")
            || name_lower.contains("recording")
            || name_lower.contains("obs")
            || enc_lower.contains("obs")
            || enc_lower.contains("lavf")
            || enc_lower.contains("x264")
        {
            return (
                "screen".to_string(),
                "none".to_string(),
                "screen video naming/encoder".to_string(),
            );
        }
        if name_lower.starts_with("vid_")
            || name_lower.starts_with("pxl_")
            || name_lower.starts_with("img_")
            || name_lower.starts_with("mov_")
            || enc_lower.contains("camera")
        {
            return (
                "camera".to_string(),
                "none".to_string(),
                "camera video naming/metadata".to_string(),
            );
        }
        return (
            "other".to_string(),
            "none".to_string(),
            "video file".to_string(),
        );
    }

    if mime.starts_with("image/") {
        let is_screen_res = matches!(
            (width, height),
            (Some(1920), Some(1080))
                | (Some(1080), Some(1920))
                | (Some(2560), Some(1440))
                | (Some(3840), Some(2160))
                | (Some(1366), Some(768))
                | (Some(1280), Some(720))
        );
        if name_lower.contains("screenshot")
            || name_lower.contains("screen")
            || name_lower.starts_with("snip")
            || (ext == "png" && is_screen_res)
        {
            return (
                "screen".to_string(),
                "none".to_string(),
                "screenshot/screen image".to_string(),
            );
        }
        if matches!(ext, "jpg" | "jpeg" | "heic" | "dng" | "raw")
            && (name_lower.starts_with("img_")
                || name_lower.starts_with("pxl_")
                || name_lower.starts_with("dsc")
                || name_lower.starts_with("mvimg"))
        {
            return (
                "camera".to_string(),
                "none".to_string(),
                "camera photo pattern".to_string(),
            );
        }
        return (
            "other".to_string(),
            "none".to_string(),
            "image file".to_string(),
        );
    }

    if matches!(ext, "pdf" | "txt" | "csv" | "doc" | "docx" | "rtf") {
        return (
            "document".to_string(),
            "none".to_string(),
            "document/text file".to_string(),
        );
    }

    (
        "other".to_string(),
        "none".to_string(),
        "general file".to_string(),
    )
}

fn classify_media(ext: &str, mime: &str) -> (&'static str, String) {
    let detail = if !ext.is_empty() {
        ext.to_string()
    } else {
        mime.split('/').nth(1).unwrap_or(mime).to_string()
    };

    if mime.starts_with("image/") {
        return ("image", detail);
    }
    if mime.starts_with("video/") {
        return ("video", detail);
    }
    if mime.starts_with("audio/") {
        return ("audio", detail);
    }
    if mime.starts_with("font/") || mime.contains("font") {
        return ("font", detail);
    }
    if mime.contains("iso9660") || mime.contains("diskimage") || mime.contains("raw-disk") {
        return ("disk", detail);
    }
    if mime.contains("executable")
        || mime.contains("sharedlib")
        || mime.contains("pie-executable")
        || mime.contains("x-object")
    {
        return ("executable", detail);
    }
    if mime == "application/pdf"
        || mime.contains("msword")
        || mime.contains("wordprocessingml")
        || mime.contains("spreadsheetml")
        || mime.contains("presentationml")
        || mime.contains("opendocument")
        || mime.contains("epub")
        || mime.contains("rtf")
    {
        return ("document", detail);
    }
    if mime.contains("zip")
        || mime.contains("tar")
        || mime.contains("compressed")
        || mime.contains("7z")
        || mime.contains("rar")
        || mime.contains("x-deb")
        || mime.contains("x-rpm")
    {
        return ("archive", detail);
    }

    match ext {
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "apng" | "gif" | "bmp" | "tif" | "tiff"
        | "webp" | "svg" | "ico" | "cur" | "heic" | "heif" | "avif" | "jxl" | "jp2" | "j2k"
        | "psd" | "psb" | "xcf" | "dds" | "icns" | "wbmp" | "xpm" | "pcx" | "raw" | "cr2"
        | "cr3" | "crw" | "nef" | "arw" | "dng" | "orf" | "rw2" | "raf" | "pef" | "srw" | "sr2"
        | "3fr" | "erf" | "mef" | "mos" | "mrw" | "x3f" | "rwl" | "iiq" | "k25" | "kdc" | "dcs"
        | "pgm" | "ppm" | "pbm" | "tga" | "exr" | "hdr" | "fits" | "dpx" | "cin" => {
            ("image", detail)
        }
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "wmv" | "flv" | "m4v" | "mpg" | "mpeg" | "3gp"
        | "3g2" | "ts" | "m2ts" | "mts" | "ogv" | "vob" | "rmvb" | "rm" | "asf" | "mxf"
        | "divx" | "f4v" | "ivf" | "yuv" => ("video", detail),
        "mp3" | "flac" | "wav" | "ogg" | "oga" | "opus" | "m4a" | "aac" | "wma" | "aiff"
        | "aif" | "aifc" | "alac" | "amr" | "mid" | "midi" | "ape" | "wv" | "mpc" | "caf"
        | "au" | "snd" | "mka" | "ra" | "ac3" | "dts" | "m4b" | "m4p" => ("audio", detail),
        "pdf" | "doc" | "docx" | "odt" | "rtf" | "txt" | "log" | "md" | "markdown" | "mdx"
        | "org" | "rst" | "epub" | "mobi" | "azw3" | "fb2" | "djvu" | "ppt" | "pptx" | "odp"
        | "xls" | "xlsx" | "ods" | "odg" | "vsd" | "vsdx" | "pages" | "numbers" | "key" | "one"
        | "msg" | "eml" | "chm" | "xps" | "oxps" => ("document", detail),
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "txz" | "7z" | "rar" | "zst"
        | "lz" | "lz4" | "lzma" | "cab" | "deb" | "rpm" | "apk" | "jar" | "war" | "ear"
        | "cpio" | "ar" | "z" | "lzh" | "lha" | "ace" | "sit" | "sitx" => ("archive", detail),
        "ttf" | "otf" | "woff" | "woff2" | "eot" | "ttc" | "otc" | "pfb" | "pfm" | "fnt"
        | "fon" => ("font", detail),
        "iso" | "img" | "dmg" | "vhd" | "vhdx" | "vmdk" | "qcow2" | "vdi" | "sparseimage"
        | "vcd" | "nrg" | "mdf" | "bwi" | "b5i" | "toast" => ("disk", detail),
        "exe" | "dll" | "so" | "dylib" | "bin" | "appimage" | "elf" | "o" | "a" | "lib"
        | "class" | "pyc" | "pyo" | "wasm" | "msi" | "msp" | "com" | "scr" | "sys" | "ko"
        | "rlib" | "dSYM" => ("executable", detail),
        "obj" | "stl" | "fbx" | "blend" | "gltf" | "glb" | "dae" | "3ds" | "ply" | "step"
        | "stp" | "iges" | "igs" | "skp" | "usd" | "usdz" | "abc" | "3mf" | "amf" | "lwo"
        | "lws" | "ma" | "mb" | "c4d" | "max" | "x3d" | "wrl" | "vrm" => ("model", detail),
        "csv" | "tsv" | "parquet" | "avro" | "orc" | "sqlite" | "sqlite3" | "db" | "db3"
        | "dat" | "jsonl" | "ndjson" | "arrow" | "feather" | "h5" | "hdf5" | "npy" | "npz"
        | "pkl" | "pickle" | "pb" | "safetensors" | "ckpt" | "onnx" | "tflite" | "pt" | "pth"
        | "gguf" | "ggml" | "msgpack" | "bson" | "rdata" | "rds" | "dta" | "sav" | "mdb"
        | "accdb" => ("data", detail),
        _ => ("other", detail),
    }
}

fn parse_markdown_links(source_path: &str, content: &str) -> Vec<LinkRecord> {
    let embed_re = Regex::new(r"!\[\[([^\]]+)\]\]").unwrap();
    let wiki_re = Regex::new(r"(?:^|[^!])\[\[([^\]]+)\]\]").unwrap();
    let mut links = Vec::new();

    for cap in embed_re.captures_iter(content) {
        if let Some(m) = cap.get(1) {
            let target = m.as_str().split('|').next().unwrap_or("").trim();
            if !target.is_empty() {
                links.push(LinkRecord {
                    source_path: source_path.to_string(),
                    target_ref: target.to_string(),
                    link_kind: "embed".to_string(),
                });
            }
        }
    }

    for cap in wiki_re.captures_iter(content) {
        if let Some(m) = cap.get(1) {
            let target = m.as_str().split('|').next().unwrap_or("").trim();
            if !target.is_empty() {
                links.push(LinkRecord {
                    source_path: source_path.to_string(),
                    target_ref: target.to_string(),
                    link_kind: "wikilink".to_string(),
                });
            }
        }
    }

    links
}

fn process_path(
    cfg: &ScanConfig,
    code_exts: &HashSet<String>,
    path: &Path,
    scan_root: &Path,
    stats: &LiveStats,
) -> Option<(FileRecord, Vec<LinkRecord>)> {
    let (is_reg, size_bytes, created_ts, modified_ts) = linux_statx_file(path)?;
    if !is_reg {
        return None;
    }

    let path_str = path.to_string_lossy().to_string();
    stats.set_current(&path_str);

    let parent_dir = path
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let project_name = cfg.detect_project_root(path, scan_root);

    let name = path.file_name()?.to_string_lossy().to_string();
    let name_lower = name.to_lowercase();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    let mime_type = from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_string();

    let sha256 = hash_file_sha256(path, size_bytes, stats).ok()?;

    let (width, height, duration_sec, encoder_tool) = if mime_type.starts_with("video/") {
        probe_video(path)
    } else {
        (None, None, None, None)
    };

    let mut text_sample: Option<String> = None;
    let mut links = Vec::new();

    if size_bytes < 1_500_000
        && (matches!(ext.as_str(), "md" | "markdown" | "mdx") || code_exts.contains(&ext))
    {
        if let Ok(content) = fs::read_to_string(path) {
            if matches!(ext.as_str(), "md" | "markdown" | "mdx") {
                links = parse_markdown_links(&path_str, &content);
                stats.links_found.fetch_add(links.len(), Ordering::Relaxed);
            }
            let sample: String = content.chars().take(600).collect();
            text_sample = Some(sample);
        }
    }

    let (media_origin, language_stack, origin_reason) = classify_file(
        cfg,
        path,
        &name_lower,
        &ext,
        &mime_type,
        width,
        height,
        &encoder_tool,
        text_sample.as_deref(),
    );

    let (media_kind, media_detail) = match media_origin.as_str() {
        "code" => ("code", language_stack.clone()),
        "note" => (
            "note",
            if ext.is_empty() {
                "markdown".to_string()
            } else {
                ext.clone()
            },
        ),
        _ => {
            let (kind, detail) = classify_media(&ext, &mime_type);
            (kind, detail)
        }
    };

    stats.kinds.bump(media_kind, size_bytes.max(0) as u64);

    stats.push_snapshot(ScanSnapshot {
        path: path_str.clone(),
        project_name: project_name.clone(),
        size_bytes,
        modified_ts,
        media_origin: media_origin.clone(),
        media_kind: media_kind.to_string(),
        media_detail: media_detail.clone(),
        language_stack: language_stack.clone(),
        sha256: sha256.clone(),
    });

    let text_preview = text_sample.map(|s| s.chars().take(240).collect());
    stats.processed.fetch_add(1, Ordering::Relaxed);

    Some((
        FileRecord {
            path: path_str,
            parent_dir,
            project_name,
            name,
            ext,
            mime_type,
            size_bytes,
            created_ts,
            modified_ts,
            sha256,
            media_origin,
            media_kind: media_kind.to_string(),
            media_detail,
            language_stack,
            origin_reason,
            width,
            height,
            duration_sec,
            encoder_tool,
            text_preview,
        },
        links,
    ))
}

fn run_subcommand(
    db_path: &Path,
    cmd: Commands,
    cfg: Arc<ScanConfig>,
    code_exts: Arc<HashSet<String>>,
    window_sec: i64,
    default_root: PathBuf,
) -> Result<()> {
    if let Commands::Scan { root, quiet } = cmd {
        let scan_root = root.unwrap_or(default_root);
        let stats = Arc::new(LiveStats::new());
        stats.reset_for_scan();
        let start = Instant::now();
        execute_scan_worker(
            cfg,
            code_exts,
            scan_root,
            db_path.to_path_buf(),
            window_sec,
            start,
            Arc::clone(&stats),
        )?;
        let summary = stats.final_summary.lock().ok().and_then(|g| g.clone());
        if quiet {
            if let Some(s) = &summary {
                println!("{}", s.total_files);
            }
            return Ok(());
        }
        if let Some(s) = summary {
            println!(
                "Scanned {} files in {:.1}s",
                format_count(s.total_files),
                s.elapsed_sec
            );
            println!("  root      {}", s.root);
            println!("  database  {}", s.db_path);
            println!(
                "  size      {}  avg {}",
                format_bytes(s.total_bytes),
                format_bytes(s.avg_size)
            );
            println!(
                "  code      {}  notes {}  images {}",
                format_count(s.code_total),
                format_count(s.note_total),
                format_count(s.image_total)
            );
            println!(
                "  links     {}  dupes {}  clusters {}",
                format_count(s.total_links),
                format_count(s.dup_pairs),
                format_count(s.date_clusters)
            );
            println!(
                "  dirs      {}  ignored {}  errors {}",
                format_count(s.dirs_scanned),
                format_count(s.ignored_dirs),
                format_count(s.walk_errors)
            );
            if !s.top_langs.is_empty() {
                let langs: Vec<String> = s
                    .top_langs
                    .iter()
                    .take(8)
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect();
                println!("  languages {}", langs.join("  "));
            }
            if !s.top_projects.is_empty() {
                let projs: Vec<String> = s
                    .top_projects
                    .iter()
                    .take(8)
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect();
                println!("  projects  {}", projs.join("  "));
            }
        } else {
            println!("Scan finished.");
        }
        return Ok(());
    }

    let conn = Connection::open(db_path)?;
    match cmd {
        Commands::Scan { .. } => unreachable!(),
        Commands::Find {
            query,
            stack,
            kind,
            limit,
        } => {
            let pattern = format!("%{}%", query);
            let mut stmt = conn.prepare(
                "SELECT path, project_name, language_stack, datetime(modified_ts, 'unixepoch', 'localtime')
                 FROM files
                 WHERE (name LIKE ?1 OR path LIKE ?1 OR text_preview LIKE ?1)
                   AND (?2 IS NULL OR language_stack = ?2)
                   AND (?3 IS NULL OR media_kind = ?3)
                 ORDER BY modified_ts DESC
                 LIMIT ?4",
            )?;
            let rows = stmt.query_map(params![pattern, stack, kind, limit as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            for r in rows {
                let (p, proj, lang, dt) = r?;
                println!("[{} | {} | {}] {}", proj, lang, dt, p);
            }
        }
        Commands::Project { name, limit } => {
            let mut stmt = conn.prepare(
                "SELECT language_stack, COUNT(*)
                 FROM files
                 WHERE project_name = ?1
                 GROUP BY language_stack
                 ORDER BY COUNT(*) DESC",
            )?;
            let stacks: Vec<(String, i64)> = stmt
                .query_map(params![name], |row| Ok((row.get(0)?, row.get(1)?)))?
                .filter_map(Result::ok)
                .collect();

            if stacks.is_empty() {
                println!("No files indexed for project '{}'", name);
                return Ok(());
            }

            let summary: Vec<String> = stacks.iter().map(|(k, v)| format!("{}={}", k, v)).collect();
            println!("project '{}' -> {}", name, summary.join("  "));

            let mut fstmt = conn.prepare(
                "SELECT path, language_stack, datetime(modified_ts, 'unixepoch', 'localtime')
                 FROM files
                 WHERE project_name = ?1
                 ORDER BY modified_ts DESC
                 LIMIT ?2",
            )?;
            let rows = fstmt.query_map(params![name, limit as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for r in rows {
                let (p, lang, dt) = r?;
                println!("  [{} | {}] {}", lang, dt, p);
            }
        }
        Commands::Dupes { limit } => {
            let mut stmt = conn.prepare(
                "SELECT file_a, file_b, detail
                 FROM relationships
                 WHERE rel_type = 'duplicate_hash'
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut count = 0;
            for r in rows {
                let (a, b, det) = r?;
                count += 1;
                println!("{} ({})\n  -> {}\n", a, det, b);
            }
            if count == 0 {
                println!("No duplicate files found.");
            }
        }
    }
    Ok(())
}

fn execute_scan_worker(
    cfg: Arc<ScanConfig>,
    code_exts: Arc<HashSet<String>>,
    root: PathBuf,
    db_path: PathBuf,
    window_sec: i64,
    start_time: Instant,
    stats: Arc<LiveStats>,
) -> Result<()> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let excluded = cfg.ignore_set();
    let mut candidate_paths: Vec<PathBuf> = Vec::new();

    let walker = WalkDir::new(&root).follow_links(false).into_iter();
    for entry in walker.filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        if e.file_type().is_dir() {
            let fname = e.file_name().to_string_lossy();
            if excluded.contains(fname.as_ref()) {
                stats.ignored_dirs.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        true
    }) {
        if stats.exit_requested.load(Ordering::Relaxed)
            || stats.cancel_requested.load(Ordering::Relaxed)
        {
            return Ok(());
        }
        match entry {
            Ok(ent) => {
                if ent.file_type().is_file() {
                    let p = ent.into_path();
                    stats.set_current(&p.to_string_lossy());
                    candidate_paths.push(p);
                    stats.discovered.fetch_add(1, Ordering::Relaxed);
                } else if ent.file_type().is_dir() && ent.depth() > 0 {
                    stats.dirs_scanned.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(_) => {
                stats.walk_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    stats.set_stage("scan+hash");

    let (tx, rx) = mpsc::channel();
    candidate_paths.par_iter().for_each(|p| {
        if stats.exit_requested.load(Ordering::Relaxed)
            || stats.cancel_requested.load(Ordering::Relaxed)
        {
            return;
        }
        let cfg_ref = Arc::clone(&cfg);
        let exts_ref = Arc::clone(&code_exts);
        if let Some(item) = process_path(&cfg_ref, &exts_ref, p, &root, &stats) {
            let _ = tx.send(item);
        }
    });
    drop(tx);

    let mut records: Vec<FileRecord> = Vec::new();
    let mut all_links: Vec<LinkRecord> = Vec::new();
    for (rec, mut lks) in rx {
        records.push(rec);
        all_links.append(&mut lks);
    }

    if stats.cancel_requested.load(Ordering::Relaxed) {
        return Ok(());
    }

    stats.set_stage("sqlite");
    stats.set_current(&db_path.to_string_lossy());

    let mut conn = Connection::open(&db_path)?;
    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(files)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();
    let has_required_cols = cols.iter().any(|c| c == "language_stack")
        && cols.iter().any(|c| c == "media_kind")
        && cols.iter().any(|c| c == "media_detail");

    if !has_required_cols {
        conn.execute_batch(
            "DROP TABLE IF EXISTS files; DROP TABLE IF EXISTS links; DROP TABLE IF EXISTS relationships;",
        )?;
    }

    conn.execute_batch(include_str!("../schema.sql"))?;

    let tx = conn.transaction()?;
    tx.execute("DELETE FROM files", [])?;
    tx.execute("DELETE FROM links", [])?;
    tx.execute("DELETE FROM relationships", [])?;

    {
        let mut stmt = tx.prepare(
            "INSERT INTO files (
                path, parent_dir, project_name, name, ext, mime_type, size_bytes,
                created_ts, modified_ts, sha256, media_origin, media_kind, media_detail,
                language_stack, origin_reason, width, height, duration_sec, encoder_tool,
                text_preview
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )?;

        for r in &records {
            stmt.execute(params![
                r.path,
                r.parent_dir,
                r.project_name,
                r.name,
                r.ext,
                r.mime_type,
                r.size_bytes,
                r.created_ts,
                r.modified_ts,
                r.sha256,
                r.media_origin,
                r.media_kind,
                r.media_detail,
                r.language_stack,
                r.origin_reason,
                r.width,
                r.height,
                r.duration_sec,
                r.encoder_tool,
                r.text_preview,
            ])?;
        }
    }

    {
        let mut lstmt = tx.prepare(
            "INSERT INTO links (source_path, target_ref, link_kind) VALUES (?1, ?2, ?3)",
        )?;
        for l in &all_links {
            lstmt.execute(params![l.source_path, l.target_ref, l.link_kind])?;
        }
    }

    stats.set_stage("relations");

    let mut by_hash: HashMap<&str, Vec<&FileRecord>> = HashMap::new();
    for r in &records {
        by_hash.entry(r.sha256.as_str()).or_default().push(r);
    }

    let mut time_order: Vec<usize> = (0..records.len()).collect();
    time_order.sort_by_key(|&i| records[i].modified_ts);

    let mut dup_pairs = 0usize;
    let mut date_clusters = 0usize;

    {
        let mut rstmt = tx.prepare(
            "INSERT INTO relationships (file_a, file_b, rel_type, score, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;

        let max_dup_pairs: usize = 50_000;
        let max_date_pairs: usize = 20_000;

        'dup: for (hash, group) in &by_hash {
            if group.len() > 1 {
                for i in 0..group.len() {
                    for j in (i + 1)..group.len() {
                        if dup_pairs >= max_dup_pairs {
                            break 'dup;
                        }
                        dup_pairs += 1;
                        rstmt.execute(params![
                            group[i].path,
                            group[j].path,
                            "duplicate_hash",
                            1.0,
                            format!("Identical SHA-256: {}", &hash[..12]),
                        ])?;
                    }
                }
            }
        }

        'date: for a in 0..time_order.len() {
            for b in (a + 1)..time_order.len() {
                let i = time_order[a];
                let j = time_order[b];
                let dt = records[j].modified_ts - records[i].modified_ts;
                if dt > window_sec {
                    break;
                }
                if records[i].path != records[j].path {
                    if date_clusters >= max_date_pairs {
                        break 'date;
                    }
                    date_clusters += 1;
                    rstmt.execute(params![
                        records[i].path,
                        records[j].path,
                        "date_cluster",
                        0.7,
                        format!("Modified {}s apart", dt),
                    ])?;
                }
            }
        }
    }

    tx.commit()?;

    let snapshots: Vec<ScanSnapshot> = records
        .iter()
        .map(|r| ScanSnapshot {
            path: r.path.clone(),
            project_name: r.project_name.clone(),
            size_bytes: r.size_bytes,
            modified_ts: r.modified_ts,
            media_origin: r.media_origin.clone(),
            media_kind: r.media_kind.clone(),
            media_detail: r.media_detail.clone(),
            language_stack: r.language_stack.clone(),
            sha256: r.sha256.clone(),
        })
        .collect();
    let snapshots = Arc::new(snapshots);

    let db_str = db_path.to_string_lossy().to_string();
    let root_str = root.to_string_lossy().to_string();
    let total_elapsed = start_time.elapsed().as_secs_f64().max(0.05);
    let summary = build_final_summary(
        &snapshots[..],
        all_links.len(),
        dup_pairs,
        date_clusters,
        &db_str,
        &root_str,
        total_elapsed,
        stats.bytes_hashed.load(Ordering::Relaxed),
        stats.ignored_dirs.load(Ordering::Relaxed),
        stats.walk_errors.load(Ordering::Relaxed),
        stats.dirs_scanned.load(Ordering::Relaxed),
    );

    stats.set_final_summary(summary);
    stats.set_all_items(snapshots);

    stats.set_stage("done");
    stats.scan_finished.store(true, Ordering::Relaxed);
    if let Ok(mut g) = stats.finished_elapsed_sec.lock() {
        *g = Some(total_elapsed);
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let home = PathBuf::from(std::env::var("HOME")?);
    let db_path = args
        .db
        .unwrap_or_else(|| home.join("Projects/FileScan/filescan.sqlite"));
    let cfg_path = args
        .config
        .unwrap_or_else(|| home.join("Projects/FileScan/filescan.config.json"));

    let cfg = Arc::new(ScanConfig::load_or_default(&cfg_path)?);
    let code_exts = Arc::new(cfg.code_extensions_set());

    let default_root = args.root.unwrap_or_else(|| home.clone());

    if let Some(cmd) = args.command {
        return run_subcommand(
            &db_path,
            cmd,
            Arc::clone(&cfg),
            Arc::clone(&code_exts),
            args.window_sec,
            default_root,
        );
    }

    let mode = if args.tty {
        ThemeMode::Tty
    } else {
        ThemeMode::Default
    };
    let theme = Arc::new(BtopTheme::new(mode, args.lowcolor, true));

    let stats = Arc::new(LiveStats::new());

    let (path_tx, path_rx) = mpsc::channel::<PathBuf>();
    let controller = {
        let cfg = Arc::clone(&cfg);
        let code_exts = Arc::clone(&code_exts);
        let stats = Arc::clone(&stats);
        let db_path = db_path.clone();
        let window_sec = args.window_sec;
        thread::spawn(move || {
            while let Ok(root) = path_rx.recv() {
                if stats.exit_requested.load(Ordering::Relaxed) {
                    break;
                }
                let start = stats
                    .scan_start
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .unwrap_or_else(Instant::now);
                let result = execute_scan_worker(
                    Arc::clone(&cfg),
                    Arc::clone(&code_exts),
                    root,
                    db_path.clone(),
                    window_sec,
                    start,
                    Arc::clone(&stats),
                );
                if stats.exit_requested.load(Ordering::Relaxed) {
                    break;
                }
                if stats.cancel_requested.load(Ordering::Relaxed) {
                    stats.cancel_requested.store(false, Ordering::Relaxed);
                    if !stats.scan_finished.load(Ordering::Relaxed) {
                        stats.set_stage("cancelled");
                        if let Ok(mut g) = stats.finished_elapsed_sec.lock() {
                            if g.is_none() {
                                *g = Some(start.elapsed().as_secs_f64().max(0.05));
                            }
                        }
                        stats.scan_finished.store(true, Ordering::Relaxed);
                    }
                    continue;
                }
                if let Err(e) = result {
                    if let Ok(mut g) = stats.last_error.lock() {
                        *g = Some(format!("{:#}", e));
                    }
                }
                if !stats.scan_finished.load(Ordering::Relaxed) {
                    stats.set_stage("error");
                    if let Ok(mut g) = stats.finished_elapsed_sec.lock() {
                        if g.is_none() {
                            *g = Some(start.elapsed().as_secs_f64().max(0.05));
                        }
                    }
                    stats.scan_finished.store(true, Ordering::Relaxed);
                }
            }
        })
    };

    let default_path = default_root.to_string_lossy().to_string();
    run_btop_tui_loop(
        theme,
        Arc::clone(&stats),
        default_path,
        path_tx,
        args.refresh_ms,
        args.rounded,
    )?;

    stats.exit_requested.store(true, Ordering::Relaxed);
    let _ = controller.join();

    Ok(())
}

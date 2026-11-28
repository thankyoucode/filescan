PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT UNIQUE NOT NULL,
    parent_dir TEXT NOT NULL,
    project_name TEXT NOT NULL,
    name TEXT NOT NULL,
    ext TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_ts INTEGER,
    modified_ts INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    media_origin TEXT NOT NULL,
    media_kind TEXT NOT NULL,
    media_detail TEXT NOT NULL,
    language_stack TEXT NOT NULL,
    origin_reason TEXT NOT NULL,
    width INTEGER,
    height INTEGER,
    duration_sec REAL,
    encoder_tool TEXT,
    text_preview TEXT
);

CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_path TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    link_kind TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_a TEXT NOT NULL,
    file_b TEXT NOT NULL,
    rel_type TEXT NOT NULL,
    score REAL NOT NULL,
    detail TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);
CREATE INDEX IF NOT EXISTS idx_files_modified ON files(modified_ts);
CREATE INDEX IF NOT EXISTS idx_files_origin ON files(media_origin);
CREATE INDEX IF NOT EXISTS idx_files_kind ON files(media_kind);
CREATE INDEX IF NOT EXISTS idx_files_lang ON files(language_stack);
CREATE INDEX IF NOT EXISTS idx_files_project ON files(project_name);
CREATE INDEX IF NOT EXISTS idx_links_source ON links(source_path);

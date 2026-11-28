# FileScan

A read-only file, language stack, media, and relationship analyzer for Linux built in Rust.

## Overview

FileScan indexes directories into SQLite and classifies files by media type, developer stack, and relationships. It supports both an interactive terminal UI and non-interactive CLI subcommands for querying indexed files, project breakdowns, and duplicates.

### Capabilities

- **Parallel Linux File Indexing:** Uses `statx` metadata queries, `posix_fadvise` sequential/eviction hints, `rayon` worker threads, and SHA-256 content hashing.
- **Classification & Media Probing:** Identifies developer language stacks, Markdown notes, and media formats, with optional `ffprobe` extraction for video dimensions, duration, and encoder metadata.
- **Relationship & Duplicate Tracking:** Records identical SHA-256 pairs, modification time clusters, and Markdown links (`[[wikilinks]]` and `![[embeds]]`) in SQLite using `schema.sql`.
- **Interactive TUI & Subcommands:** Runs a live terminal dashboard by default or executes `scan`, `find`, `project`, and `dupes` subcommands directly.

## Requirements

- **Rust toolchain:** `rustc` and `cargo`
- **SQLite3:** System library headers/runtime supported by `rusqlite`
- **Optional:** `ffprobe` in `PATH` for video stream and metadata inspection

## Makefile Commands

Run all commands from the repository root:

```bash
# Run via Cargo (interactive TUI by default; pass subcommands/flags via ARGS)
make run
make run ARGS="scan --path ."

# Quick test run
make test-quick
make test-quick ARGS="find --query config --limit 20"

# Build release binary and install to ~/.local/bin/filescan
make install

# Remove build artifacts
make clean
```

## CLI Usage

```bash
# Launch interactive TUI
cargo run

# Scan a directory
cargo run -- scan --path /target/directory

# Search indexed files by name, path, or text preview
cargo run -- find --query "main" --limit 20

# Summarize language stacks and recent files for a project
cargo run -- project --name FileScan --limit 20

# List duplicate files sharing identical SHA-256 hashes
cargo run -- dupes --limit 50
```

## Configuration & Storage

- **Configuration:** `filescan.config.json` (or custom path via `--config`)
- **Database Schema:** `schema.sql`
- **SQLite Database:** Configured via `--db` or default database path

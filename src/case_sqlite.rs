//! SQLite WAL + FTS5 incremental out-of-core case index (`case_index.db`).
//!
//! Keeps memory usage bounded (`cache_size = -32768` ~ 32 MiB) at 1M+ rows by omitting
//! 20 KiB `hex_preview` and 256 KiB `searchable_text` blobs from the `files` table and
//! loading arbitrary file byte windows on demand via `read_entry_window`.

use crate::fs::{classify_magic_category, MagicCategory};
use crate::types::{
    ByteSectorAnchor, CarvedHit, CausalEdgeKind, EvidenceBookmark, EvidenceEdge,
    EvidenceTag, FileAnnotation, FindingCategory, FindingCounts, FindingRecord, FindingStatus,
    ForensicFileEntry, HostArtifactRecord, IocClue, IocHitRecord, IocScope, KeyValuePair,
    TimelineEvent, TimelineSource, VirtualBlockDevice, VolumeAnalysis,
};
use chrono::Utc;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, InterruptHandle, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const BATCH_COMMIT_ROWS: usize = 10_000;
const MAX_SNIPPET_BYTES: usize = 8_192;
const MAX_FTS_TEXT_BYTES: usize = 16_384;
const MAX_SEARCHABLE_TEXT_DB_BYTES: usize = 262_144;

/// Filter pill selector matching UI and MCP `seatool_list_files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FileFilterPill {
    #[default]
    All,
    HasIocs,
    Deleted,
    Hidden,
    Ads,
    SigMismatch,
    Tagged,
}

impl FileFilterPill {
    pub fn from_str_opt(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "has_iocs" | "hasiocs" | "ioc" => Self::HasIocs,
            "deleted" => Self::Deleted,
            "hidden" => Self::Hidden,
            "ads" => Self::Ads,
            "sig_mismatch" | "sigmismatch" => Self::SigMismatch,
            "tagged" => Self::Tagged,
            _ => Self::All,
        }
    }
}

/// Sort order for indexed file queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FileSortBy {
    #[default]
    Id,
    Path,
    SizeDesc,
    MtimeDesc,
    Hierarchy,
}

impl FileSortBy {
    pub fn from_str_opt(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "path" => Self::Path,
            "size_desc" | "sizedesc" => Self::SizeDesc,
            "mtime_desc" | "mtimedesc" => Self::MtimeDesc,
            "hierarchy" | "tree" => Self::Hierarchy,
            _ => Self::Id,
        }
    }
}

/// Filter + sort criteria for querying `case_index.db`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileQueryFilter {
    pub pill: FileFilterPill,
    pub partition_index: Option<usize>,
    pub parent_dir: Option<String>,
    pub extension: Option<String>,
    #[serde(default)]
    pub magic_category: Option<MagicCategory>,
    pub search_query: String,
    pub sort_by: FileSortBy,
}

/// Aggregated file counts by detected true file-header magic category (Autopsy Sort Files by Type).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagicCategoryCounts {
    pub document: usize,
    pub image: usize,
    pub archive: usize,
    pub executable: usize,
    pub database: usize,
    pub text: usize,
    pub other: usize,
}

/// Aggregated badge counts across all indexed files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFilterCounts {
    pub all: usize,
    pub has_iocs: usize,
    pub deleted: usize,
    pub hidden: usize,
    pub ads: usize,
    pub sig_mismatch: usize,
    pub tagged: usize,
}

/// Aggregated per-(partition, directory) summary used to build the ownership directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirTreeEntry {
    pub partition_index: usize,
    pub fs_kind: String,
    pub part_start_sector: u64,
    pub parent_dir: String,
    pub file_count: usize,
    pub anomaly_count: usize,
}

/// Compact projection of `files` containing only the fields rendered in virtual file-list rows
/// (avoids fetching 8 KiB `snippet`, `iocs_json`, `doc_metadata_json`, `extent_blob`, and JSON parsing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileListRow {
    pub id: usize,
    pub path: String,
    pub parent_dir: String,
    pub name: String,
    pub size: u64,
    pub mtime_utc: String,
    pub status_label: String,
    pub is_deleted: bool,
    pub is_hidden: bool,
    pub is_ads: bool,
    pub sig_mismatch: bool,
    pub ioc_count: usize,
    pub tag: EvidenceTag,
    pub fs_kind: String,
    pub part_start_sector: u64,
    pub ads_stream_name: Option<String>,
    pub partition_index: usize,
    pub recoverability_state: String,
    pub integrity_pct: u8,
    pub recycle_orig_path: Option<String>,
}

impl FileListRow {
    #[inline]
    pub fn has_iocs(&self) -> bool {
        self.ioc_count > 0
    }
}

/// Filter criteria for querying `timeline_events`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimelineQueryFilter {
    pub source: Option<TimelineSource>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub search_query: String,
    pub timestomp_only: bool,
}

/// Verified finding draft inserted into `findings_ledger` (Stage 04: 案件证据篮).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFindingDraft {
    pub case_id: String,
    pub title: String,
    pub category: FindingCategory,
    pub evidence_anchor: String,
    pub anchor_kind: String,
    pub resolved_file_id: Option<usize>,
    pub resolved_byte_offset: Option<u64>,
    pub resolved_sector: Option<u64>,
    pub anchor_sha256: Option<String>,
    pub raw_excerpt: String,
    pub reasoning: String,
    pub verification_source: String,
    pub actor: String,
}

/// Thread-safe handle to a case's incremental SQLite WAL + FTS5 database (`case_index.db`).
#[derive(Debug)]
pub struct CaseSqliteStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

fn configure_write_pragmas(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        PRAGMA page_size = 8192;
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -32768;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        ",
    )
    .map_err(|e| format!("配置 SQLite PRAGMA 失败: {e}"))
}

fn configure_read_pragmas(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -16384;
        PRAGMA mmap_size = 16777216;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        PRAGMA query_only = ON;
        ",
    )
    .map_err(|e| format!("配置只读 SQLite PRAGMA 失败: {e}"))
}

/// Opens a direct read-only SQLite connection to `case_dir/case_index.db` without acquiring
/// write locks or running schema/index DDL (ideal for persistent UI read workers).
pub fn open_read_connection_at(case_dir: &Path) -> Result<Connection, String> {
    let db_path = case_dir.join("case_index.db");
    let conn = Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("打开只读 SQLite 连接失败 ({}): {e}", db_path.display()))?;
    configure_read_pragmas(&conn)?;
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    let had_timeline_fts = conn.table_exists(None, "timeline_fts").unwrap_or(false);
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS published_meta (id INTEGER PRIMARY KEY CHECK(id=1), json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS file_identity (
            id INTEGER PRIMARY KEY, image TEXT NOT NULL, object_key TEXT NOT NULL, tag INTEGER NOT NULL,
            UNIQUE(image,object_key)
        );
        CREATE TABLE IF NOT EXISTS volume_state (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            dbr_sector INTEGER NOT NULL,
            snapshot_epoch INTEGER NOT NULL,
            volume_json TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY,
            path TEXT NOT NULL,
            parent_dir TEXT NOT NULL,
            name TEXT NOT NULL,
            extension TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime_utc TEXT NOT NULL,
            atime_utc TEXT NOT NULL,
            ctime_utc TEXT NOT NULL,
            status_label TEXT NOT NULL,
            is_deleted INTEGER NOT NULL,
            is_hidden INTEGER NOT NULL,
            is_ads INTEGER NOT NULL,
            sig_mismatch INTEGER NOT NULL,
            sig_mismatch_detail TEXT NOT NULL,
            recoverability_note TEXT NOT NULL,
            physical_location TEXT NOT NULL,
            header_hex_16 TEXT NOT NULL,
            header_magic_desc TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            snippet TEXT NOT NULL,
            has_visible_strings INTEGER NOT NULL,
            iocs_json TEXT NOT NULL,
            ioc_count INTEGER NOT NULL,
            exif_gps TEXT,
            tag INTEGER NOT NULL,
            fs_kind TEXT NOT NULL,
            part_start_sector INTEGER NOT NULL,
            mft_record_num INTEGER,
            ads_stream_name TEXT,
            first_cluster INTEGER,
            first_sector INTEGER,
            partition_index INTEGER NOT NULL,
            extent_blob BLOB NOT NULL,
            recoverability_state TEXT NOT NULL,
            integrity_pct INTEGER NOT NULL,
            timestomp_anomaly TEXT,
            recycle_orig_path TEXT,
            deleted_at_utc TEXT,
            blake3 TEXT,
            md5 TEXT,
            doc_metadata_json TEXT NOT NULL DEFAULT '[]',
            etime_utc TEXT NOT NULL DEFAULT '',
            searchable_text TEXT NOT NULL DEFAULT ''
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
            file_id UNINDEXED,
            path,
            name,
            snippet,
            ioc_text,
            tokenize='trigram',
            content='',
            contentless_delete=1
        );

        CREATE TABLE IF NOT EXISTS file_iocs (
            id INTEGER PRIMARY KEY,
            file_id INTEGER,
            category TEXT NOT NULL,
            value TEXT NOT NULL,
            value_sha256 TEXT NOT NULL,
            scope TEXT NOT NULL,
            rule_id TEXT,
            file_offset INTEGER NOT NULL,
            disk_offset INTEGER,
            validator_note TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS carved_hits (
            id INTEGER PRIMARY KEY,
            signature_kind TEXT NOT NULL,
            disk_offset INTEGER NOT NULL,
            sector INTEGER NOT NULL,
            estimated_size INTEGER NOT NULL,
            completeness TEXT NOT NULL,
            sha256 TEXT,
            blake3 TEXT,
            partition_index INTEGER,
            note TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS timeline_events (
            id INTEGER PRIMARY KEY,
            timestamp_utc TEXT NOT NULL,
            epoch_millis INTEGER NOT NULL,
            source TEXT NOT NULL,
            macb_flags TEXT NOT NULL,
            file_id INTEGER,
            partition_index INTEGER,
            path_or_subject TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT NOT NULL,
            physical_location TEXT NOT NULL,
            is_timestomp_suspect INTEGER NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS timeline_fts USING fts5(
            path_or_subject,
            event_type,
            detail,
            physical_location,
            macb_flags,
            tokenize='trigram',
            content='',
            contentless_delete=1
        );

        CREATE TABLE IF NOT EXISTS file_annotations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL,
            tag INTEGER NOT NULL,
            note TEXT NOT NULL,
            actor TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS evidence_bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER,
            carved_hit_id INTEGER,
            tag INTEGER NOT NULL,
            title TEXT NOT NULL,
            note TEXT NOT NULL,
            partition_index INTEGER,
            start_sector INTEGER NOT NULL,
            byte_offset INTEGER NOT NULL,
            byte_len INTEGER NOT NULL,
            region_sha256 TEXT NOT NULL,
            actor TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS evidence_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_node TEXT NOT NULL,
            to_node TEXT NOT NULL,
            kind TEXT NOT NULL,
            rationale TEXT NOT NULL,
            created_at_utc TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS host_artifacts (
            id INTEGER PRIMARY KEY,
            os_family TEXT NOT NULL,
            category TEXT NOT NULL,
            subject TEXT NOT NULL,
            detail TEXT NOT NULL,
            timestamp_utc TEXT,
            source_path TEXT NOT NULL,
            file_id INTEGER
        );

        CREATE TABLE IF NOT EXISTS findings_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            evidence_anchor TEXT NOT NULL,
            anchor_kind TEXT NOT NULL,
            resolved_file_id INTEGER,
            resolved_byte_offset INTEGER,
            resolved_sector INTEGER,
            anchor_sha256 TEXT,
            raw_excerpt TEXT NOT NULL,
            reasoning TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            verification_source TEXT NOT NULL DEFAULT 'storage_verified',
            actor TEXT NOT NULL,
            reviewer TEXT,
            reviewer_note TEXT NOT NULL DEFAULT '',
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| format!("初始化 case_index.db 表结构失败: {e}"))?;

    // Migrate legacy case_index.db files lacking newer columns
    let mut has_doc_meta = false;
    let mut has_md5 = false;
    let mut has_etime_utc = false;
    let mut has_searchable_text = false;
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info(files)")
            .map_err(|e| format!("检查 files 表字段失败: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| format!("读取 files 表字段失败: {e}"))?;
        for col in rows {
            let name = col.map_err(|e| e.to_string())?;
            if name == "doc_metadata_json" {
                has_doc_meta = true;
            } else if name == "md5" {
                has_md5 = true;
            } else if name == "etime_utc" {
                has_etime_utc = true;
            } else if name == "searchable_text" {
                has_searchable_text = true;
            }
        }
    }
    if !has_doc_meta {
        conn.execute(
            "ALTER TABLE files ADD COLUMN doc_metadata_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )
        .map_err(|e| format!("迁移 files.doc_metadata_json 字段失败: {e}"))?;
    }
    if !has_md5 {
        conn.execute("ALTER TABLE files ADD COLUMN md5 TEXT", [])
            .map_err(|e| format!("迁移 files.md5 字段失败: {e}"))?;
    }
    if !has_etime_utc {
        conn.execute(
            "ALTER TABLE files ADD COLUMN etime_utc TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(|e| format!("迁移 files.etime_utc 字段失败: {e}"))?;
    }
    if !has_searchable_text {
        conn.execute(
            "ALTER TABLE files ADD COLUMN searchable_text TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(|e| format!("迁移 files.searchable_text 字段失败: {e}"))?;
    }

    // Backfill timeline_fts for legacy case_index.db upgraded in-place
    if !had_timeline_fts {
        let has_tl_rows: bool = conn
            .query_row("SELECT EXISTS(SELECT 1 FROM timeline_events)", [], |r| {
                r.get(0)
            })
            .unwrap_or(false);
        if has_tl_rows {
            conn.execute(
                "INSERT INTO timeline_fts (rowid, path_or_subject, event_type, detail, physical_location, macb_flags)
                 SELECT id, path_or_subject, event_type, detail, physical_location, macb_flags
                 FROM timeline_events",
                [],
            )
            .map_err(|e| format!("回填 timeline_fts 索引失败: {e}"))?;
        }
    }

    create_secondary_indexes(conn)
}

fn create_secondary_indexes(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS idx_files_parent_dir ON files(parent_dir, id);
        CREATE INDEX IF NOT EXISTS idx_files_part_dir ON files(partition_index, parent_dir, id);
        CREATE INDEX IF NOT EXISTS idx_files_ext ON files(extension, id);
        CREATE INDEX IF NOT EXISTS idx_files_path ON files(path, id);
        CREATE INDEX IF NOT EXISTS idx_files_size_desc ON files(size DESC, id ASC);
        CREATE INDEX IF NOT EXISTS idx_files_mtime_desc ON files(mtime_utc DESC, id ASC);
        CREATE INDEX IF NOT EXISTS idx_files_hierarchy ON files(partition_index, parent_dir, name, id);
        CREATE INDEX IF NOT EXISTS idx_files_deleted ON files(id) WHERE is_deleted != 0;
        CREATE INDEX IF NOT EXISTS idx_files_hidden ON files(id) WHERE is_hidden != 0;
        CREATE INDEX IF NOT EXISTS idx_files_ads ON files(id) WHERE is_ads != 0;
        CREATE INDEX IF NOT EXISTS idx_files_sig_mismatch ON files(id) WHERE sig_mismatch != 0;
        CREATE INDEX IF NOT EXISTS idx_files_has_iocs ON files(id) WHERE ioc_count > 0;
        CREATE INDEX IF NOT EXISTS idx_files_tagged ON files(id) WHERE tag != 0;
        CREATE INDEX IF NOT EXISTS idx_file_iocs_cat ON file_iocs(category, id);
        CREATE INDEX IF NOT EXISTS idx_file_iocs_scope ON file_iocs(scope, id);
        CREATE INDEX IF NOT EXISTS idx_file_iocs_file ON file_iocs(file_id, id);
        CREATE INDEX IF NOT EXISTS idx_timeline_epoch ON timeline_events(epoch_millis, id);
        CREATE INDEX IF NOT EXISTS idx_timeline_source_epoch ON timeline_events(source, epoch_millis, id);
        CREATE INDEX IF NOT EXISTS idx_timeline_suspect_epoch ON timeline_events(epoch_millis, id) WHERE is_timestomp_suspect != 0;
        CREATE INDEX IF NOT EXISTS idx_file_annotations_file ON file_annotations(file_id, id);
        CREATE INDEX IF NOT EXISTS idx_evidence_edges_from ON evidence_edges(from_node, id);
        CREATE INDEX IF NOT EXISTS idx_evidence_edges_to ON evidence_edges(to_node, id);
        CREATE INDEX IF NOT EXISTS idx_host_artifacts_cat ON host_artifacts(os_family, category, id);
        CREATE INDEX IF NOT EXISTS idx_findings_status_id ON findings_ledger(status, id DESC);
        ",
    )
    .map_err(|e| format!("创建 case_index.db 索引失败: {e}"))
}

fn drop_bulk_indexes(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        DROP INDEX IF EXISTS idx_files_parent_dir;
        DROP INDEX IF EXISTS idx_files_part_dir;
        DROP INDEX IF EXISTS idx_files_ext;
        DROP INDEX IF EXISTS idx_files_path;
        DROP INDEX IF EXISTS idx_files_size_desc;
        DROP INDEX IF EXISTS idx_files_mtime_desc;
        DROP INDEX IF EXISTS idx_files_hierarchy;
        DROP INDEX IF EXISTS idx_files_deleted;
        DROP INDEX IF EXISTS idx_files_hidden;
        DROP INDEX IF EXISTS idx_files_ads;
        DROP INDEX IF EXISTS idx_files_sig_mismatch;
        DROP INDEX IF EXISTS idx_files_has_iocs;
        DROP INDEX IF EXISTS idx_files_tagged;
        DROP INDEX IF EXISTS idx_file_iocs_cat;
        DROP INDEX IF EXISTS idx_file_iocs_scope;
        DROP INDEX IF EXISTS idx_file_iocs_file;
        DROP INDEX IF EXISTS idx_timeline_epoch;
        DROP INDEX IF EXISTS idx_timeline_source_epoch;
        DROP INDEX IF EXISTS idx_timeline_suspect_epoch;
        ",
    )
    .map_err(|e| format!("删除批处理二级索引失败: {e}"))
}

impl CaseSqliteStore {
    /// Opens or initializes `case_index.db` inside `case_dir` with WAL + 32 MiB cache cap.
    pub fn open_or_create(case_dir: &Path) -> Result<Self, String> {
        if !case_dir.exists() {
            fs::create_dir_all(case_dir)
                .map_err(|e| format!("创建案件目录失败 ({}): {e}", case_dir.display()))?;
        }
        let db_path = case_dir.join("case_index.db");
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("打开 case_index.db 失败 ({}): {e}", db_path.display()))?;
        configure_write_pragmas(&conn)?;
        init_schema(&conn)?;
        Ok(Self {
            db_path,
            conn: Mutex::new(conn),
        })
    }

    /// Returns the filesystem path to the underlying SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Persists `CaseMeta` into the `published_meta` table using this store's configured WAL/busy_timeout connection.
    pub(crate) fn save_published_meta(&self, meta: &crate::case_store::CaseMeta) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        write_published_meta(&conn, meta)
    }

    /// Opens a dedicated read-only SQLite connection (ideal for async UI search + `get_interrupt_handle`).
    pub fn open_read_connection(&self) -> Result<Connection, String> {
        let conn = Connection::open_with_flags(
            &self.db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("打开只读 SQLite 连接失败: {e}"))?;
        configure_read_pragmas(&conn)?;
        Ok(conn)
    }

    /// Returns an interrupt handle that can cancel an in-flight query on the primary connection.
    pub fn get_interrupt_handle(&self) -> Result<InterruptHandle, String> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败（mutex poisoned）".to_string())?;
        Ok(guard.get_interrupt_handle())
    }

    /// Replaces indexed case volume, files, IOCs, carved hits, and timeline events using
    /// one immediate transaction so the rows, FTS5 index and snapshot epoch become visible together.
    pub fn replace_case_index(
        &self,
        dbr_sector: u64,
        volume: &VolumeAnalysis,
        files: &[ForensicFileEntry],
        iocs: &[IocHitRecord],
        carved: &[CarvedHit],
        timeline: &[TimelineEvent],
    ) -> Result<u64, String> {
        let case_dir = self.db_path.parent().ok_or("案件路径为空")?;
        let meta = if case_dir.join("case_meta.json").exists() {
            Some(crate::case_store::load_case_meta(case_dir)?)
        } else {
            None
        };
        self.publish_index(
            dbr_sector,
            volume,
            &mut files.to_vec(),
            &mut iocs.to_vec(),
            carved,
            &mut timeline.to_vec(),
            meta.as_ref(),
            None,
        )
    }

    pub(crate) fn publish_index(
        &self,
        dbr_sector: u64,
        volume: &VolumeAnalysis,
        files: &mut [ForensicFileEntry],
        iocs: &mut [IocHitRecord],
        carved: &[CarvedHit],
        timeline: &mut [TimelineEvent],
        previous: Option<&crate::case_store::CaseMeta>,
        published: Option<&crate::case_store::CaseMeta>,
    ) -> Result<u64, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;

        let volume_json = serde_json::to_string(volume)
            .map_err(|e| format!("序列化 VolumeAnalysis 失败: {e}"))?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let fingerprint = |m: Option<&crate::case_store::CaseMeta>| {
            m.and_then(|m| m.source_image.as_ref())
                .map(|s| s.initial_sha256.clone())
                .unwrap_or_default()
        };
        let old_image = fingerprint(previous);
        let image = fingerprint(published.or(previous));
        bind_file_identities(&tx, &old_image, &image, files, iocs, timeline)
            .map_err(|e| format!("关联文件身份失败: {e}"))?;
        let prev_epoch: i64 = tx
            .query_row(
                "SELECT snapshot_epoch FROM volume_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("读取 snapshot_epoch 失败: {e}"))?
            .unwrap_or(0);
        let next_epoch = (prev_epoch.max(0) as u64).saturating_add(1);

        tx.execute_batch(
            "
            DELETE FROM file_iocs;
            DELETE FROM carved_hits;
            DELETE FROM timeline_events;
            DELETE FROM host_artifacts;
            DELETE FROM files;
            DROP TABLE IF EXISTS files_fts;
            CREATE VIRTUAL TABLE files_fts USING fts5(
                file_id UNINDEXED,
                path,
                name,
                snippet,
                ioc_text,
                tokenize='trigram',
                content='',
                contentless_delete=1
            );
            DROP TABLE IF EXISTS timeline_fts;
            CREATE VIRTUAL TABLE timeline_fts USING fts5(
                path_or_subject,
                event_type,
                detail,
                physical_location,
                macb_flags,
                tokenize='trigram',
                content='',
                contentless_delete=1
            );
            ",
        )
        .map_err(|e| format!("清空并重建 FTS5 索引表失败: {e}"))?;

        drop_bulk_indexes(&tx)?;

        tx.execute(
            "INSERT INTO volume_state (id, dbr_sector, snapshot_epoch, volume_json, updated_at_utc)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                dbr_sector = excluded.dbr_sector,
                snapshot_epoch = excluded.snapshot_epoch,
                volume_json = excluded.volume_json,
                updated_at_utc = excluded.updated_at_utc",
            params![dbr_sector as i64, next_epoch as i64, volume_json, now_utc],
        )
        .map_err(|e| format!("写入 volume_state 失败: {e}"))?;

        // Pre-index external IOC counts & text by file_id if caller supplied explicit IocHitRecord slice.
        let mut extra_ioc_by_file: HashMap<usize, Vec<&IocHitRecord>> = HashMap::new();
        for hit in iocs.iter() {
            if let Some(fid) = hit.file_id {
                extra_ioc_by_file.entry(fid).or_default().push(hit);
            }
        }

        insert_files_chunks_on_conn(&tx, files, Some(&extra_ioc_by_file))?;

        if !iocs.is_empty() {
            insert_iocs_chunks_on_conn(&tx, iocs)?;
        } else {
            // Synthesize normalized IOC rows from each entry's `iocs` so `query_iocs` works
            // seamlessly even when populated via `save_manifest`.
            let synth = synthesize_ioc_records_from_files(files);
            if !synth.is_empty() {
                insert_iocs_chunks_on_conn(&tx, &synth)?;
            }
        }

        if !carved.is_empty() {
            insert_carved_chunks_on_conn(&tx, carved)?;
        }

        if !timeline.is_empty() {
            insert_timeline_chunks_on_conn(&tx, timeline)?;
        }

        create_secondary_indexes(&tx)?;
        let _ = tx.execute_batch(
            "
            INSERT INTO files_fts(files_fts) VALUES('optimize');
            INSERT INTO timeline_fts(timeline_fts) VALUES('optimize');
            ANALYZE;
            ",
        );
        if let Some(meta) = published {
            write_published_meta(&tx, meta)?;
        }
        tx.commit().map_err(|e| format!("提交索引快照失败: {e}"))?;
        Ok(next_epoch)
    }

    /// Inserts or updates a batch of file entries in `BEGIN IMMEDIATE` 10,000-row transactions,
    /// keeping `files_fts` synchronized for immediate substring search.
    pub fn insert_files_batch(&self, files: &[ForensicFileEntry]) -> Result<(), String> {
        if files.is_empty() {
            return Ok(());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        for batch in files.chunks(BATCH_COMMIT_ROWS) {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            insert_files_chunks_on_conn(&tx, batch, None)?;
            tx.commit().map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Counts matching files for the given `FileQueryFilter`.
    pub fn query_files_count(&self, filter: &FileQueryFilter) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        query_files_count_on_conn(&conn, filter)
    }

    /// Queries a single page of files with optional sparse keyset anchor (`anchor_after_id`).
    pub fn query_files_page(
        &self,
        filter: &FileQueryFilter,
        offset: usize,
        limit: usize,
        anchor_after_id: Option<usize>,
    ) -> Result<Vec<ForensicFileEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        query_files_page_on_conn(&conn, filter, offset, limit, anchor_after_id)
    }

    /// Keyset cursor pagination returning `(rows, has_more)` without high-`OFFSET` scan cost.
    pub fn query_files_cursor(
        &self,
        filter: &FileQueryFilter,
        after_id: Option<usize>,
        after_sort_val: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ForensicFileEntry>, bool), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        query_files_cursor_on_conn(&conn, filter, after_id, after_sort_val, limit)
    }

    /// Computes filter badge counts across all indexed files in a single scan.
    pub fn get_filter_counts(&self) -> Result<FileFilterCounts, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        conn.query_row(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN ioc_count > 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN is_deleted != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN is_hidden != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN is_ads != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN sig_mismatch != 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN tag != 0 THEN 1 ELSE 0 END), 0)
             FROM files",
            [],
            |row| {
                Ok(FileFilterCounts {
                    all: row.get::<_, i64>(0)?.max(0) as usize,
                    has_iocs: row.get::<_, i64>(1)?.max(0) as usize,
                    deleted: row.get::<_, i64>(2)?.max(0) as usize,
                    hidden: row.get::<_, i64>(3)?.max(0) as usize,
                    ads: row.get::<_, i64>(4)?.max(0) as usize,
                    sig_mismatch: row.get::<_, i64>(5)?.max(0) as usize,
                    tagged: row.get::<_, i64>(6)?.max(0) as usize,
                })
            },
        )
        .map_err(|e| format!("统计文件过滤计数失败: {e}"))
    }

    /// Returns sorted distinct `parent_dir`s and lowercase `extension`s present in `files`.
    pub fn list_distinct_dirs_and_exts(&self) -> Result<(Vec<String>, Vec<String>), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut dirs = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT DISTINCT parent_dir FROM files WHERE parent_dir != '' ORDER BY parent_dir ASC")
                .map_err(|e| format!("查询目录列表失败: {e}"))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| format!("遍历目录列表失败: {e}"))?;
            for item in rows {
                dirs.push(item.map_err(|e| format!("读取目录项失败: {e}"))?);
            }
        }
        let mut exts = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT DISTINCT extension FROM files WHERE extension != '' ORDER BY extension ASC")
                .map_err(|e| format!("查询扩展名列表失败: {e}"))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| format!("遍历扩展名列表失败: {e}"))?;
            for item in rows {
                exts.push(item.map_err(|e| format!("读取扩展名项失败: {e}"))?);
            }
        }
        Ok((dirs, exts))
    }

    /// Counts files grouped by detected true file-header magic category.
    pub fn get_magic_category_counts(&self) -> Result<MagicCategoryCounts, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare("SELECT header_magic_desc, extension, has_visible_strings, COUNT(*) FROM files GROUP BY header_magic_desc, extension, has_visible_strings")
            .map_err(|e| format!("准备文件头类型统计失败: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, i64>(3)?.max(0) as usize,
                ))
            })
            .map_err(|e| format!("执行文件头类型统计失败: {e}"))?;
        let mut out = MagicCategoryCounts::default();
        for item in rows {
            let (desc, ext, has_vis, cnt) = item.map_err(|e| format!("读取类型统计失败: {e}"))?;
            match classify_magic_category(&desc, &ext, has_vis) {
                MagicCategory::Document => out.document += cnt,
                MagicCategory::Image => out.image += cnt,
                MagicCategory::Archive => out.archive += cnt,
                MagicCategory::Executable => out.executable += cnt,
                MagicCategory::Database => out.database += cnt,
                MagicCategory::Text => out.text += cnt,
                MagicCategory::Other => out.other += cnt,
            }
        }
        Ok(out)
    }

    /// Aggregates file and anomaly counts grouped by `(partition_index, parent_dir)`.
    pub fn list_partition_dir_tree(&self) -> Result<Vec<DirTreeEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT partition_index, MIN(fs_kind), MIN(part_start_sector), parent_dir, COUNT(*),
                        COALESCE(SUM(CASE
                            WHEN is_deleted != 0
                              OR is_ads != 0
                              OR sig_mismatch != 0
                              OR ioc_count > 0
                              OR timestomp_anomaly IS NOT NULL
                              OR COALESCE(recycle_orig_path, '') != ''
                              OR (LOWER(parent_dir) LIKE '/$recycle.bin%' AND (LOWER(name) LIKE '$r%' OR LOWER(name) LIKE '$i%'))
                              OR (
                                  is_hidden != 0
                                  AND LOWER(name) NOT IN ('desktop.ini', 'thumbs.db', 'wpsettings.dat', 'indexervolumeguid', '.ds_store')
                                  AND NOT (fs_kind = 'NTFS' AND name LIKE '$%' AND LOWER(parent_dir) NOT LIKE '/$recycle.bin%')
                                  AND LOWER(parent_dir) NOT LIKE '/system volume information%'
                              )
                            THEN 1 ELSE 0 END), 0)
                 FROM files
                 GROUP BY partition_index, parent_dir
                 ORDER BY partition_index ASC, parent_dir ASC",
            )
            .map_err(|e| format!("准备分区目录树聚合查询失败: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DirTreeEntry {
                    partition_index: r.get::<_, i64>(0)?.max(0) as usize,
                    fs_kind: r.get(1)?,
                    part_start_sector: r.get::<_, i64>(2)?.max(0) as u64,
                    parent_dir: r.get(3)?,
                    file_count: r.get::<_, i64>(4)?.max(0) as usize,
                    anomaly_count: r.get::<_, i64>(5)?.max(0) as usize,
                })
            })
            .map_err(|e| format!("执行分区目录树聚合查询失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取分区目录树行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Fetches a single `ForensicFileEntry` by primary key `file_id`.
    pub fn get_file_by_id(&self, file_id: usize) -> Result<Option<ForensicFileEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let cols = file_select_cols_on_conn(&conn);
        let sql = format!("SELECT {cols} FROM files f WHERE f.id = ?1");
        conn.query_row(&sql, [file_id as i64], row_to_file_entry)
            .optional()
            .map_err(|e| format!("按 ID 查询文件失败: {e}"))
    }

    /// Updates `tag` on a file entry, returning `true` if a row existed and was updated.
    pub fn update_file_tag(&self, file_id: usize, tag: EvidenceTag) -> Result<bool, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let changed = conn
            .execute(
                "UPDATE files SET tag = ?1 WHERE id = ?2",
                params![tag.to_index(), file_id as i64],
            )
            .map_err(|e| format!("更新文件证据标记失败: {e}"))?;
        Ok(changed > 0)
    }

    /// Persists on-demand magic header, signature mismatch, EXIF GPS, and cryptographic hash
    /// results back into `files` so subsequent previews and formal exports have concrete hashes.
    pub fn update_file_inspection_batch(&self, entries: &[ForensicFileEntry]) -> Result<usize, String> {
        let candidates: Vec<&ForensicFileEntry> = entries
            .iter()
            .filter(|e| !e.sha256.is_empty() && e.sha256 != "Pending")
            .collect();
        if candidates.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启按需哈希回填事务失败: {e}"))?;
        let mut updated = 0usize;
        {
            let mut stmt = tx
                .prepare(
                    "UPDATE files
                     SET sha256 = ?1,
                         md5 = COALESCE(?2, md5),
                         blake3 = COALESCE(?3, blake3),
                         header_hex_16 = CASE WHEN ?4 != '' THEN ?4 ELSE header_hex_16 END,
                         header_magic_desc = CASE WHEN ?5 != '' THEN ?5 ELSE header_magic_desc END,
                         sig_mismatch = ?6,
                         sig_mismatch_detail = ?7,
                         status_label = ?8,
                         exif_gps = COALESCE(?9, exif_gps)
                     WHERE id = ?10",
                )
                .map_err(|e| format!("预编译哈希回填 SQL 失败: {e}"))?;
            for e in candidates {
                let changed = stmt
                    .execute(params![
                        e.sha256,
                        e.md5.as_deref(),
                        e.blake3.as_deref(),
                        e.header_hex_16,
                        e.header_magic_desc,
                        if e.sig_mismatch { 1i64 } else { 0i64 },
                        e.sig_mismatch_detail,
                        e.status_label,
                        e.exif_gps.as_deref(),
                        e.id as i64,
                    ])
                    .map_err(|err| format!("写入文件 #{} 按需哈希失败: {err}", e.id))?;
                updated += changed;
            }
        }
        tx.commit().map_err(|e| format!("提交按需哈希回填事务失败: {e}"))?;
        Ok(updated)
    }

    /// Appends an immutable investigator annotation to `file_annotations` and syncs `files.tag`.
    pub fn append_file_annotation(
        &self,
        file_id: usize,
        tag: EvidenceTag,
        note: &str,
        actor: &str,
    ) -> Result<FileAnnotation, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let clean_actor = if actor.trim().is_empty() {
            "取证员"
        } else {
            actor.trim()
        };

        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启批注追加事务失败: {e}"))?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM files WHERE id=?1)",[file_id as i64],|r|r.get::<_,bool>(0)).map_err(|e|e.to_string())? {
            return Err("文件已离开当前索引".into());
        }
        tx.execute(
            "INSERT INTO file_annotations (file_id, tag, note, actor, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![file_id as i64, tag.to_index(), note, clean_actor, now_utc],
        )
        .map_err(|e| format!("写入 file_annotations 失败: {e}"))?;
        let id = tx.last_insert_rowid().max(0) as u64;
        tx.execute(
            "UPDATE files SET tag = ?1 WHERE id = ?2",
            params![tag.to_index(), file_id as i64],
        )
        .map_err(|e| format!("同步更新 files.tag 失败: {e}"))?;
        tx.commit().map_err(|e| format!("提交批注事务失败: {e}"))?;

        Ok(FileAnnotation {
            id,
            file_id,
            tag,
            note: note.to_string(),
            actor: clean_actor.to_string(),
            created_at_utc: now_utc,
        })
    }

    /// Lists all append-only annotations attached to `file_id` in chronological order.
    pub fn list_file_annotations(&self, file_id: usize) -> Result<Vec<FileAnnotation>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, file_id, tag, note, actor, created_at_utc
                 FROM file_annotations
                 WHERE file_id = ?1
                 ORDER BY id ASC",
            )
            .map_err(|e| format!("查询文件批注失败: {e}"))?;
        let rows = stmt
            .query_map([file_id as i64], |r| {
                let tag_idx: i32 = r.get(2)?;
                Ok(FileAnnotation {
                    id: r.get::<_, i64>(0)? as u64,
                    file_id: r.get::<_, i64>(1)?.max(0) as usize,
                    tag: EvidenceTag::from_index(tag_idx.max(0) as usize),
                    note: r.get(3)?,
                    actor: r.get(4)?,
                    created_at_utc: r.get(5)?,
                })
            })
            .map_err(|e| format!("遍历文件批注失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取文件批注行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Counts normalized IOC records matching the optional category and `PublicRoutable` filter.
    pub fn count_iocs(&self, category: Option<&str>, public_only: bool) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from("SELECT COUNT(*) FROM file_iocs WHERE 1=1");
        let mut params_vec: Vec<SqlValue> = Vec::new();
        if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND category = ?");
            params_vec.push(SqlValue::Text(cat.to_string()));
        }
        if public_only {
            sql.push_str(" AND scope = 'PublicRoutable'");
        }
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 count_iocs 语句失败: {e}"))?;
        let cnt: i64 = stmt
            .query_row(params_from_iter(params_vec.iter()), |r| r.get(0))
            .map_err(|e| format!("执行 count_iocs 失败: {e}"))?;
        Ok(cnt.max(0) as usize)
    }

    /// Queries normalized IOC records filtered by optional category and `PublicRoutable` scope.
    pub fn query_iocs(
        &self,
        category: Option<&str>,
        public_only: bool,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<IocHitRecord>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from(
            "SELECT id, file_id, category, value, value_sha256, scope, rule_id, file_offset, disk_offset, validator_note
             FROM file_iocs WHERE 1=1",
        );
        let mut params_vec: Vec<SqlValue> = Vec::new();
        if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND category = ?");
            params_vec.push(SqlValue::Text(cat.to_string()));
        }
        if public_only {
            sql.push_str(" AND scope = 'PublicRoutable'");
        }
        sql.push_str(" ORDER BY id ASC LIMIT ? OFFSET ?");
        params_vec.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        params_vec.push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 query_iocs 语句失败: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(params_vec.iter()), |r| {
                let scope_str: String = r.get(5)?;
                Ok(IocHitRecord {
                    id: r.get::<_, i64>(0)? as u64,
                    file_id: r.get::<_, Option<i64>>(1)?.map(|v| v.max(0) as usize),
                    category: r.get(2)?,
                    value: r.get(3)?,
                    value_sha256: r.get(4)?,
                    scope: ioc_scope_from_str(&scope_str),
                    rule_id: r.get(6)?,
                    file_offset: r.get::<_, i64>(7)? as u64,
                    disk_offset: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                    validator_note: r.get(9)?,
                })
            })
            .map_err(|e| format!("执行 query_iocs 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取 IOC 行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Keeps the report's counts, rows and volume on one WAL snapshot.
    pub(crate) fn read_snapshot(&self) -> Result<Self, String> {
        let conn = self.open_read_connection()?;
        conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
        Ok(Self {
            db_path: self.db_path.clone(),
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn report_notable_files(
        &self,
    ) -> Result<(usize, Vec<ForensicFileEntry>, usize), String> {
        const NOTABLE: &str = "
            f.tag != 0
            OR f.is_deleted != 0
            OR f.sig_mismatch != 0
            OR f.ioc_count > 0
            OR f.exif_gps IS NOT NULL
            OR COALESCE(f.recycle_orig_path, '') != ''
            OR (f.is_ads != 0 AND LOWER(COALESCE(f.ads_stream_name, '')) != 'wofcompresseddata')
            OR (
                f.timestomp_anomaly IS NOT NULL
                AND LOWER(f.parent_dir) NOT LIKE '/windows%'
                AND LOWER(f.parent_dir) NOT LIKE '/program files%'
                AND LOWER(f.parent_dir) NOT LIKE '/programdata%'
                AND LOWER(f.parent_dir) NOT LIKE '/boot%'
                AND LOWER(f.parent_dir) NOT LIKE '/recovery%'
                AND LOWER(f.parent_dir) NOT LIKE '/system volume information%'
                AND LOWER(f.parent_dir) NOT LIKE '/users/%/appdata%'
            )
            OR (
                f.is_hidden != 0
                AND LOWER(f.name) NOT IN ('desktop.ini','thumbs.db','wpsettings.dat','indexervolumeguid','.ds_store','ntuser.dat','ntuser.ini','usrclass.dat')
                AND NOT (f.fs_kind = 'NTFS' AND f.name LIKE '$%' AND LOWER(f.parent_dir) NOT LIKE '/$recycle.bin%')
                AND LOWER(f.parent_dir) NOT LIKE '/system volume information%'
                AND LOWER(f.parent_dir) NOT LIKE '/programdata%'
                AND LOWER(f.parent_dir) NOT LIKE '/windows%'
                AND LOWER(f.parent_dir) NOT LIKE '/boot%'
                AND LOWER(f.parent_dir) NOT LIKE '/recovery%'
                AND LOWER(f.parent_dir) NOT LIKE '/program files%'
                AND LOWER(f.parent_dir) NOT LIKE '/users/%/appdata%'
                AND LOWER(f.parent_dir) NOT LIKE '/$recycle.bin%'
            )";
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        let count_sql = format!(
            "SELECT COUNT(*), (SELECT COUNT(*) FROM carved_hits) FROM files f WHERE ({NOTABLE})"
        );
        let (total, carved) = conn
            .query_row(&count_sql, [], |row| {
                Ok((row.get::<_, i64>(0)? as usize, row.get::<_, i64>(1)? as usize))
            })
            .map_err(|e| e.to_string())?;
        let cols = file_select_cols_on_conn(&conn);
        let details_sql = format!(
            "SELECT {cols} FROM files f WHERE ({NOTABLE})
             ORDER BY
                (f.tag != 0) DESC,
                (f.sig_mismatch != 0 OR f.ioc_count > 0 OR COALESCE(f.recycle_orig_path, '') != '' OR f.exif_gps IS NOT NULL) DESC,
                (f.is_deleted != 0) DESC,
                (f.is_ads != 0) DESC,
                (f.timestomp_anomaly IS NOT NULL) DESC,
                f.id ASC
             LIMIT 2000"
        );
        let mut stmt = conn.prepare(&details_sql).map_err(|e| e.to_string())?;
        let files = stmt
            .query_map([], row_to_file_entry)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        Ok((total, files, carved))
    }

    pub fn timeline_distribution(
        &self,
    ) -> Result<(usize, Vec<crate::timeline::TimelineBucket>), String> {
        self.timeline_distribution_with_bucket(60)
    }

    /// Computes timeline activity distribution & MAD bursts for an arbitrary bucket duration (in seconds).
    pub fn timeline_distribution_with_bucket(
        &self,
        bucket_secs: i64,
    ) -> Result<(usize, Vec<crate::timeline::TimelineBucket>), String> {
        let bucket_ms = bucket_secs.max(1).saturating_mul(1000);
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT CASE
                            WHEN epoch_millis > 0
                             AND NOT (macb_flags = 'A' AND detail LIKE '%date_only_atime%')
                            THEN (epoch_millis / ?1) * ?1
                        END, COUNT(*)
                 FROM timeline_events GROUP BY 1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([bucket_ms], |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, i64>(1)? as usize))
            })
            .map_err(|e| e.to_string())?;
        let mut counts = std::collections::BTreeMap::new();
        let mut total = 0;
        for row in rows {
            let (bucket, n) = row.map_err(|e| e.to_string())?;
            total += n;
            if let Some(bucket) = bucket {
                counts.insert(bucket, n);
            }
        }
        Ok((total, crate::timeline::bursts_from_counts(counts)))
    }

    /// Counts carved hits matching optional `signature_kind` and `completeness` filters.
    pub fn count_carved_hits(
        &self,
        signature_kind: Option<&str>,
        completeness: Option<&str>,
    ) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from("SELECT COUNT(*) FROM carved_hits WHERE 1=1");
        let mut pvec: Vec<SqlValue> = Vec::new();
        if let Some(sk) = signature_kind.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND UPPER(signature_kind) = UPPER(?)");
            pvec.push(SqlValue::Text(sk.to_string()));
        }
        if let Some(comp) = completeness.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND UPPER(completeness) = UPPER(?)");
            pvec.push(SqlValue::Text(comp.to_string()));
        }
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 count_carved_hits 失败: {e}"))?;
        let cnt: i64 = stmt
            .query_row(params_from_iter(pvec.iter()), |r| r.get(0))
            .map_err(|e| format!("执行 count_carved_hits 失败: {e}"))?;
        Ok(cnt.max(0) as usize)
    }

    /// Queries unallocated / slack file carving hits paginated by `offset` and `limit`.
    pub fn query_carved_hits(&self, offset: usize, limit: usize) -> Result<Vec<CarvedHit>, String> {
        self.query_carved_hits_filtered(None, None, offset, limit)
    }

    /// Queries carved hits with optional `signature_kind` and `completeness` filters.
    pub fn query_carved_hits_filtered(
        &self,
        signature_kind: Option<&str>,
        completeness: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<CarvedHit>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from(
            "SELECT id, signature_kind, disk_offset, sector, estimated_size, completeness, sha256, blake3, partition_index, note
             FROM carved_hits WHERE 1=1",
        );
        let mut pvec: Vec<SqlValue> = Vec::new();
        if let Some(sk) = signature_kind.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND UPPER(signature_kind) = UPPER(?)");
            pvec.push(SqlValue::Text(sk.to_string()));
        }
        if let Some(comp) = completeness.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND UPPER(completeness) = UPPER(?)");
            pvec.push(SqlValue::Text(comp.to_string()));
        }
        sql.push_str(" ORDER BY id ASC LIMIT ? OFFSET ?");
        pvec.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        pvec.push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 query_carved_hits_filtered 失败: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(pvec.iter()), |r| {
                Ok(CarvedHit {
                    id: r.get::<_, i64>(0)? as u64,
                    signature_kind: r.get(1)?,
                    disk_offset: r.get::<_, i64>(2)? as u64,
                    sector: r.get::<_, i64>(3)? as u64,
                    estimated_size: r.get::<_, i64>(4)? as u64,
                    completeness: r.get(5)?,
                    sha256: r.get(6)?,
                    blake3: r.get(7)?,
                    partition_index: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as usize),
                    note: r.get(9)?,
                })
            })
            .map_err(|e| format!("执行 query_carved_hits_filtered 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取 CarvedHit 行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Fetches a single `CarvedHit` by ID.
    pub fn get_carved_hit_by_id(&self, carved_hit_id: u64) -> Result<Option<CarvedHit>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        conn.query_row(
            "SELECT id, signature_kind, disk_offset, sector, estimated_size, completeness, sha256, blake3, partition_index, note
             FROM carved_hits WHERE id = ?1",
            [carved_hit_id as i64],
            |r| {
                Ok(CarvedHit {
                    id: r.get::<_, i64>(0)? as u64,
                    signature_kind: r.get(1)?,
                    disk_offset: r.get::<_, i64>(2)? as u64,
                    sector: r.get::<_, i64>(3)? as u64,
                    estimated_size: r.get::<_, i64>(4)? as u64,
                    completeness: r.get(5)?,
                    sha256: r.get(6)?,
                    blake3: r.get(7)?,
                    partition_index: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as usize),
                    note: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("按 ID 查询 CarvedHit 失败: {e}"))
    }

    /// Queries unified timeline events ordered by `epoch_millis ASC, id ASC`.
    pub fn query_timeline_events(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<TimelineEvent>, String> {
        self.query_timeline_filtered(None, None, None, "", false, offset, limit)
    }

    /// Fetches the 64-bit `epoch_millis` and UTC timestamp string for a single timeline event row.
    pub fn get_timeline_event_epoch(&self, event_id: i64) -> Result<Option<(i64, String)>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        conn.query_row(
            "SELECT epoch_millis, timestamp_utc FROM timeline_events WHERE id = ?1",
            [event_id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| format!("查询时间线事件时间戳失败: {e}"))
    }

    /// Counts timeline events matching the given filter.
    pub fn query_timeline_count(
        &self,
        source: Option<TimelineSource>,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        search_query: &str,
        timestomp_only: bool,
    ) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let filter = TimelineQueryFilter {
            source,
            start_ms,
            end_ms,
            search_query: search_query.to_string(),
            timestomp_only,
        };
        query_timeline_count_on_conn(&conn, &filter)
    }

    /// Queries unified timeline events with source, time window, keyword, and timestomp filtering.
    #[allow(clippy::too_many_arguments)]
    pub fn query_timeline_filtered(
        &self,
        source: Option<TimelineSource>,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        search_query: &str,
        timestomp_only: bool,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<TimelineEvent>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let filter = TimelineQueryFilter {
            source,
            start_ms,
            end_ms,
            search_query: search_query.to_string(),
            timestomp_only,
        };
        query_timeline_filtered_on_conn(&conn, &filter, offset, limit, None)
    }

    /// Replaces `host_artifacts` table rows with newly extracted Windows/Linux host artifacts.
    pub fn save_host_artifacts(&self, artifacts: &[HostArtifactRecord]) -> Result<(), String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启 host_artifacts 写入事务失败: {e}"))?;
        tx.execute("DELETE FROM host_artifacts", [])
            .map_err(|e| format!("清空 host_artifacts 失败: {e}"))?;
        if !artifacts.is_empty() {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO host_artifacts
                     (id, os_family, category, subject, detail, timestamp_utc, source_path, file_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(|e| format!("准备写入 host_artifacts 失败: {e}"))?;
            for (idx, item) in artifacts.iter().enumerate() {
                let row_id = (idx + 1) as i64;
                stmt.execute(params![
                    row_id,
                    item.os_family,
                    item.category,
                    item.subject,
                    item.detail,
                    item.timestamp_utc,
                    item.source_path,
                    item.file_id.map(|v| v as i64),
                ])
                .map_err(|e| format!("插入 host_artifacts 行失败: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("提交 host_artifacts 事务失败: {e}"))?;
        Ok(())
    }

    /// Counts Windows/Linux host artifacts with optional `os_family` and `category` filters.
    pub fn count_host_artifacts(
        &self,
        os_family: Option<&str>,
        category: Option<&str>,
    ) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from("SELECT COUNT(*) FROM host_artifacts WHERE 1=1");
        let mut pvec: Vec<SqlValue> = Vec::new();
        if let Some(os) = os_family.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND LOWER(os_family) = LOWER(?)");
            pvec.push(SqlValue::Text(os.to_string()));
        }
        if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND LOWER(category) = LOWER(?)");
            pvec.push(SqlValue::Text(cat.to_string()));
        }
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 count_host_artifacts 失败: {e}"))?;
        let cnt: i64 = stmt
            .query_row(params_from_iter(pvec.iter()), |r| r.get(0))
            .map_err(|e| format!("执行 count_host_artifacts 失败: {e}"))?;
        Ok(cnt.max(0) as usize)
    }

    /// Lists extracted Windows/Linux host artifacts with optional `os_family` and `category` filters.
    pub fn list_host_artifacts(
        &self,
        os_family: Option<&str>,
        category: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HostArtifactRecord>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from(
            "SELECT id, os_family, category, subject, detail, timestamp_utc, source_path, file_id
             FROM host_artifacts WHERE 1=1",
        );
        let mut pvec: Vec<SqlValue> = Vec::new();
        if let Some(os) = os_family.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND LOWER(os_family) = LOWER(?)");
            pvec.push(SqlValue::Text(os.to_string()));
        }
        if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
            sql.push_str(" AND LOWER(category) = LOWER(?)");
            pvec.push(SqlValue::Text(cat.to_string()));
        }
        sql.push_str(" ORDER BY id ASC LIMIT ? OFFSET ?");
        pvec.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        pvec.push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 list_host_artifacts 失败: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(pvec.iter()), |r| {
                Ok(HostArtifactRecord {
                    id: r.get::<_, i64>(0)? as u64,
                    os_family: r.get(1)?,
                    category: r.get(2)?,
                    subject: r.get(3)?,
                    detail: r.get(4)?,
                    timestamp_utc: r.get(5)?,
                    source_path: r.get(6)?,
                    file_id: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as usize),
                })
            })
            .map_err(|e| format!("执行 list_host_artifacts 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取 HostArtifactRecord 失败: {e}"))?);
        }
        Ok(out)
    }

    /// Lists append-only annotations across the case (or filtered by `file_id`).
    pub fn list_all_annotations(
        &self,
        file_id: Option<usize>,
        limit: usize,
    ) -> Result<Vec<FileAnnotation>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut sql = String::from(
            "SELECT id, file_id, tag, note, actor, created_at_utc
             FROM file_annotations",
        );
        let mut pvec: Vec<SqlValue> = Vec::new();
        if let Some(fid) = file_id {
            sql.push_str(" WHERE file_id = ?");
            pvec.push(SqlValue::Integer(fid as i64));
        }
        sql.push_str(" ORDER BY id ASC LIMIT ?");
        pvec.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("查询 file_annotations 失败: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(pvec.iter()), |r| {
                let tag_idx: i32 = r.get(2)?;
                Ok(FileAnnotation {
                    id: r.get::<_, i64>(0)? as u64,
                    file_id: r.get::<_, i64>(1)?.max(0) as usize,
                    tag: EvidenceTag::from_index(tag_idx.max(0) as usize),
                    note: r.get(3)?,
                    actor: r.get(4)?,
                    created_at_utc: r.get(5)?,
                })
            })
            .map_err(|e| format!("遍历 file_annotations 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取批注行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Appends deduplicated custom rule/keyword IOC hits into `file_iocs` and updates
    /// matching `files.iocs_json`, `files.ioc_count`, and `files_fts.ioc_text`.
    pub fn append_custom_iocs_and_refresh_files(
        &self,
        new_iocs: &[IocHitRecord],
    ) -> Result<usize, String> {
        if new_iocs.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启自定义线索写库事务失败: {e}"))?;

        let mut existing_keys: HashSet<(Option<usize>, String, String, u64)> = HashSet::new();
        {
            let mut stmt = tx
                .prepare("SELECT file_id, category, value, file_offset FROM file_iocs")
                .map_err(|e| format!("读取已有 IOC 去重键失败: {e}"))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?.map(|v| v.max(0) as usize),
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? as u64,
                    ))
                })
                .map_err(|e| format!("遍历已有 IOC 去重键失败: {e}"))?;
            for item in rows {
                existing_keys.insert(item.map_err(|e| e.to_string())?);
            }
        }

        let mut next_id: i64 = tx
            .query_row("SELECT COALESCE(MAX(id), 0) FROM file_iocs", [], |r| r.get(0))
            .map_err(|e| format!("查询 file_iocs 最大 ID 失败: {e}"))?;

        let mut inserted = 0usize;
        let mut touched_files: HashMap<usize, Vec<IocClue>> = HashMap::new();
        {
            let mut ins_stmt = tx
                .prepare(
                    "INSERT INTO file_iocs (
                        id, file_id, category, value, value_sha256, scope,
                        rule_id, file_offset, disk_offset, validator_note
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .map_err(|e| format!("准备插入自定义 IOC 失败: {e}"))?;

            for hit in new_iocs {
                let key = (
                    hit.file_id,
                    hit.category.clone(),
                    hit.value.clone(),
                    hit.file_offset,
                );
                if !existing_keys.insert(key) {
                    continue;
                }
                next_id += 1;
                ins_stmt
                    .execute(params![
                        next_id,
                        hit.file_id.map(|v| v as i64),
                        hit.category,
                        hit.value,
                        hit.value_sha256,
                        ioc_scope_to_str(hit.scope),
                        hit.rule_id,
                        hit.file_offset as i64,
                        hit.disk_offset.map(|v| v as i64),
                        hit.validator_note
                    ])
                    .map_err(|e| format!("插入自定义 IOC 失败: {e}"))?;
                inserted += 1;
                if let Some(fid) = hit.file_id {
                    touched_files.entry(fid).or_default().push(IocClue {
                        category: hit.category.clone(),
                        value: hit.value.clone(),
                    });
                }
            }
        }

        for (fid, clues) in touched_files {
            let Some((
                path,
                name,
                iocs_json,
                stored_snippet,
                recycle_orig,
                recov_note,
                doc_meta_json,
                searchable_text,
            )): Option<(
                String,
                String,
                String,
                String,
                Option<String>,
                String,
                String,
                String,
            )> = tx
                .query_row(
                    "SELECT path, name, iocs_json, snippet, recycle_orig_path, recoverability_note, doc_metadata_json, searchable_text
                     FROM files WHERE id = ?1",
                    [fid as i64],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| format!("查询文件 {fid} 已有 IOC 失败: {e}"))?
            else {
                continue;
            };
            let mut merged: Vec<IocClue> = serde_json::from_str(&iocs_json).unwrap_or_default();
            for clue in clues {
                if !merged
                    .iter()
                    .any(|c| c.category == clue.category && c.value == clue.value)
                {
                    merged.push(clue);
                }
            }
            let updated_json = serde_json::to_string(&merged).unwrap_or_else(|_| "[]".to_string());
            let row_hits: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM file_iocs WHERE file_id = ?1",
                    [fid as i64],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let new_count = (merged.len() as i64).max(row_hits);
            tx.execute(
                "UPDATE files SET iocs_json = ?1, ioc_count = ?2 WHERE id = ?3",
                params![updated_json, new_count, fid as i64],
            )
            .map_err(|e| format!("更新文件 {fid} IOC 计数失败: {e}"))?;

            let mut snippet_parts: Vec<String> = Vec::new();
            let base_snippet = if !searchable_text.is_empty() {
                searchable_text
            } else {
                stored_snippet
            };
            if !base_snippet.is_empty() {
                snippet_parts.push(truncate_utf8(&base_snippet, MAX_FTS_TEXT_BYTES - 1024).to_string());
            }
            if let Some(orig) = recycle_orig.filter(|s| !s.trim().is_empty()) {
                snippet_parts.push(orig);
            }
            if !recov_note.is_empty() {
                snippet_parts.push(recov_note);
            }
            let doc_meta: Vec<KeyValuePair> = serde_json::from_str(&doc_meta_json).unwrap_or_default();
            if !doc_meta.is_empty() {
                snippet_parts.push(
                    doc_meta
                        .iter()
                        .map(|kv| format!("{}: {}", kv.key, kv.value))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
            let fts_snippet = truncate_utf8(&snippet_parts.join(" "), MAX_FTS_TEXT_BYTES).to_string();
            let ioc_text = truncate_utf8(
                &merged
                    .iter()
                    .map(|c| c.value.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
                MAX_SNIPPET_BYTES,
            )
            .to_string();
            tx.execute("DELETE FROM files_fts WHERE rowid = ?1", [fid as i64])
                .map_err(|e| format!("刷新 FTS 旧索引失败 (id={fid}): {e}"))?;
            tx.execute(
                "INSERT INTO files_fts (rowid, file_id, path, name, snippet, ioc_text)
                 VALUES (?1, ?1, ?2, ?3, ?4, ?5)",
                params![fid as i64, path, name, fts_snippet, ioc_text],
            )
            .map_err(|e| format!("重建 FTS 索引失败 (id={fid}): {e}"))?;
        }

        tx.commit()
            .map_err(|e| format!("提交自定义线索写库事务失败: {e}"))?;
        Ok(inserted)
    }

    /// Loads `(dbr_sector, snapshot_epoch, VolumeAnalysis)` from `volume_state`, if present.
    pub fn load_volume_state(&self) -> Result<Option<(u64, u64, VolumeAnalysis)>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let row: Option<(i64, i64, String)> = conn
            .query_row(
                "SELECT dbr_sector, snapshot_epoch, volume_json FROM volume_state WHERE id = 1 AND dbr_sector>=0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("读取 volume_state 失败: {e}"))?;

        let Some((dbr, epoch, vol_json)) = row else {
            return Ok(None);
        };
        let volume: VolumeAnalysis = serde_json::from_str(&vol_json)
            .map_err(|e| format!("解析 volume_state.volume_json 失败: {e}"))?;
        Ok(Some((dbr as u64, epoch.max(0) as u64, volume)))
    }

    pub(crate) fn detach_source(
        &self,
        image: &str,
        meta: &crate::case_store::CaseMeta,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        bind_file_identities(&tx, image, image, &mut [], &mut [], &mut [])
            .map_err(|e| e.to_string())?;
        tx.execute_batch("DELETE FROM files_fts; DELETE FROM timeline_fts; DELETE FROM files; DELETE FROM file_iocs;
            DELETE FROM carved_hits; DELETE FROM timeline_events; DELETE FROM host_artifacts;
            INSERT INTO volume_state(id,dbr_sector,snapshot_epoch,volume_json,updated_at_utc) VALUES(1,-1,1,'{}',CURRENT_TIMESTAMP)
            ON CONFLICT(id) DO UPDATE SET dbr_sector=-1,snapshot_epoch=snapshot_epoch+1,volume_json='{}',updated_at_utc=CURRENT_TIMESTAMP;")
            .map_err(|e|e.to_string())?;
        write_published_meta(&tx, meta)?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Returns the current `snapshot_epoch` (`0` if no volume state has been stored yet).
    pub fn snapshot_epoch(&self) -> Result<u64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let epoch: Option<i64> = conn
            .query_row(
                "SELECT snapshot_epoch FROM volume_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("读取 snapshot_epoch 失败: {e}"))?;
        Ok(epoch.unwrap_or(0).max(0) as u64)
    }

    /// Atomically increments `snapshot_epoch` (invalidating older MCP pagination cursors).
    pub fn bump_snapshot_epoch(&self) -> Result<u64, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启 bump_snapshot_epoch 事务失败: {e}"))?;
        let cur: Option<i64> = tx
            .query_row(
                "SELECT snapshot_epoch FROM volume_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("读取当前 snapshot_epoch 失败: {e}"))?;
        let next = (cur.unwrap_or(0).max(0) as u64).saturating_add(1);
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        if cur.is_some() {
            tx.execute(
                "UPDATE volume_state SET snapshot_epoch = ?1, updated_at_utc = ?2 WHERE id = 1",
                params![next as i64, now_utc],
            )
            .map_err(|e| format!("递增 snapshot_epoch 失败: {e}"))?;
        } else {
            tx.execute(
                "INSERT INTO volume_state (id, dbr_sector, snapshot_epoch, volume_json, updated_at_utc)
                 VALUES (1, 0, ?1, '{}', ?2)",
                params![next as i64, now_utc],
            )
            .map_err(|e| format!("初始化 volume_state snapshot_epoch 失败: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("提交 snapshot_epoch 事务失败: {e}"))?;
        Ok(next)
    }

    /// Persists an anchored `EvidenceBookmark` into `evidence_bookmarks`.
    pub fn insert_bookmark(
        &self,
        file_id: Option<usize>,
        carved_hit_id: Option<u64>,
        tag: EvidenceTag,
        title: &str,
        note: &str,
        anchor: &ByteSectorAnchor,
        actor: &str,
    ) -> Result<EvidenceBookmark, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let clean_actor = if actor.trim().is_empty() {
            "取证员"
        } else {
            actor.trim()
        };
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启书签事务失败: {e}"))?;
        tx.execute(
            "INSERT INTO evidence_bookmarks
             (file_id, carved_hit_id, tag, title, note, partition_index, start_sector, byte_offset, byte_len, region_sha256, actor, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                file_id.map(|v| v as i64),
                carved_hit_id.map(|v| v as i64),
                tag.to_index(),
                title,
                note,
                anchor.partition_index.map(|v| v as i64),
                anchor.start_sector as i64,
                anchor.byte_offset as i64,
                anchor.byte_len as i64,
                anchor.region_sha256,
                clean_actor,
                now_utc
            ],
        )
        .map_err(|e| format!("写入 evidence_bookmarks 失败: {e}"))?;
        let id = tx.last_insert_rowid().max(0) as u64;
        tx.commit().map_err(|e| format!("提交书签事务失败: {e}"))?;

        Ok(EvidenceBookmark {
            id,
            file_id,
            carved_hit_id,
            tag,
            title: title.to_string(),
            note: note.to_string(),
            anchor: anchor.clone(),
            actor: clean_actor.to_string(),
            created_at_utc: now_utc,
        })
    }

    /// Lists all `EvidenceBookmark` rows in insertion order.
    pub fn list_bookmarks(&self) -> Result<Vec<EvidenceBookmark>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, file_id, carved_hit_id, tag, title, note, partition_index, start_sector, byte_offset, byte_len, region_sha256, actor, created_at_utc
                 FROM evidence_bookmarks ORDER BY id ASC",
            )
            .map_err(|e| format!("查询 evidence_bookmarks 失败: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let tag_idx: i32 = r.get(3)?;
                Ok(EvidenceBookmark {
                    id: r.get::<_, i64>(0)? as u64,
                    file_id: r.get::<_, Option<i64>>(1)?.map(|v| v.max(0) as usize),
                    carved_hit_id: r.get::<_, Option<i64>>(2)?.map(|v| v as u64),
                    tag: EvidenceTag::from_index(tag_idx.max(0) as usize),
                    title: r.get(4)?,
                    note: r.get(5)?,
                    anchor: ByteSectorAnchor {
                        partition_index: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as usize),
                        start_sector: r.get::<_, i64>(7)? as u64,
                        byte_offset: r.get::<_, i64>(8)? as u64,
                        byte_len: r.get::<_, i64>(9)? as u64,
                        region_sha256: r.get(10)?,
                    },
                    actor: r.get(11)?,
                    created_at_utc: r.get(12)?,
                })
            })
            .map_err(|e| format!("遍历 evidence_bookmarks 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取书签行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Persists a directed causal edge (`EvidenceEdge`) into `evidence_edges`.
    pub fn insert_edge(
        &self,
        from_node: &str,
        to_node: &str,
        kind: CausalEdgeKind,
        rationale: &str,
    ) -> Result<EvidenceEdge, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let kind_str = causal_edge_kind_to_str(kind);
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启因果边事务失败: {e}"))?;
        tx.execute(
            "INSERT INTO evidence_edges (from_node, to_node, kind, rationale, created_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![from_node, to_node, kind_str, rationale, now_utc],
        )
        .map_err(|e| format!("写入 evidence_edges 失败: {e}"))?;
        let id = tx.last_insert_rowid().max(0) as u64;
        tx.commit().map_err(|e| format!("提交因果边事务失败: {e}"))?;

        Ok(EvidenceEdge {
            id,
            from_node: from_node.to_string(),
            to_node: to_node.to_string(),
            kind,
            rationale: rationale.to_string(),
            created_at_utc: now_utc,
        })
    }

    /// Lists all `EvidenceEdge` rows in insertion order.
    pub fn list_edges(&self) -> Result<Vec<EvidenceEdge>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, from_node, to_node, kind, rationale, created_at_utc
                 FROM evidence_edges ORDER BY id ASC",
            )
            .map_err(|e| format!("查询 evidence_edges 失败: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let kind_str: String = r.get(3)?;
                Ok(EvidenceEdge {
                    id: r.get::<_, i64>(0)? as u64,
                    from_node: r.get(1)?,
                    to_node: r.get(2)?,
                    kind: causal_edge_kind_from_str(&kind_str),
                    rationale: r.get(4)?,
                    created_at_utc: r.get(5)?,
                })
            })
            .map_err(|e| format!("遍历 evidence_edges 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取因果边行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Persists a verified finding into `findings_ledger` (Stage 04: 案件证据篮).
    pub fn insert_finding(&self, draft: &NewFindingDraft) -> Result<FindingRecord, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let clean_actor = if draft.actor.trim().is_empty() {
            "mcp:seatool-mcp"
        } else {
            draft.actor.trim()
        };
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启证据篮事务失败: {e}"))?;
        tx.execute(
            "INSERT INTO findings_ledger (
                case_id, title, category, evidence_anchor, anchor_kind,
                resolved_file_id, resolved_byte_offset, resolved_sector, anchor_sha256,
                raw_excerpt, reasoning, status, verification_source, actor,
                reviewer, reviewer_note, created_at_utc, updated_at_utc
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, NULL, '', ?15, ?15)",
            params![
                draft.case_id,
                draft.title,
                draft.category.as_str(),
                draft.evidence_anchor,
                draft.anchor_kind,
                draft.resolved_file_id.map(|v| v as i64),
                draft.resolved_byte_offset.map(|v| v as i64),
                draft.resolved_sector.map(|v| v as i64),
                draft.anchor_sha256,
                draft.raw_excerpt,
                draft.reasoning,
                FindingStatus::Pending.as_str(),
                draft.verification_source,
                clean_actor,
                now_utc
            ],
        )
        .map_err(|e| format!("写入 findings_ledger 失败: {e}"))?;
        let id = tx.last_insert_rowid().max(0) as u64;
        tx.commit().map_err(|e| format!("提交证据篮事务失败: {e}"))?;

        Ok(FindingRecord {
            id,
            case_id: draft.case_id.clone(),
            title: draft.title.clone(),
            category: draft.category,
            evidence_anchor: draft.evidence_anchor.clone(),
            anchor_kind: draft.anchor_kind.clone(),
            resolved_file_id: draft.resolved_file_id,
            resolved_byte_offset: draft.resolved_byte_offset,
            resolved_sector: draft.resolved_sector,
            anchor_sha256: draft.anchor_sha256.clone(),
            raw_excerpt: draft.raw_excerpt.clone(),
            reasoning: draft.reasoning.clone(),
            status: FindingStatus::Pending,
            verification_source: draft.verification_source.clone(),
            actor: clean_actor.to_string(),
            reviewer: None,
            reviewer_note: String::new(),
            created_at_utc: now_utc.clone(),
            updated_at_utc: now_utc,
        })
    }

    /// Queries findings from `findings_ledger` ordered by `id ASC` with optional status/category filters.
    pub fn list_findings(
        &self,
        status: Option<FindingStatus>,
        category: Option<FindingCategory>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FindingRecord>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let (where_sql, mut pvec) = build_findings_where(status, category);
        let sql = format!(
            "SELECT {FINDING_SELECT_COLS} FROM findings_ledger WHERE {where_sql} ORDER BY id ASC LIMIT ? OFFSET ?"
        );
        pvec.push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
        pvec.push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 list_findings 失败: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(pvec.iter()), row_to_finding_record)
            .map_err(|e| format!("查询 findings_ledger 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取线索行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Counts findings matching optional `status` and `category` filters.
    pub fn count_matching_findings(
        &self,
        status: Option<FindingStatus>,
        category: Option<FindingCategory>,
    ) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let (where_sql, pvec) = build_findings_where(status, category);
        let sql = format!("SELECT COUNT(*) FROM findings_ledger WHERE {where_sql}");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备 count_matching_findings 失败: {e}"))?;
        let cnt: i64 = stmt
            .query_row(params_from_iter(pvec.iter()), |r| r.get(0))
            .map_err(|e| format!("执行 count_matching_findings 失败: {e}"))?;
        Ok(cnt.max(0) as usize)
    }

    /// Returns aggregated counts (`total`, `pending`, `verified`, `excluded`) across `findings_ledger`.
    pub fn get_finding_counts(&self) -> Result<FindingCounts, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare("SELECT status, COUNT(*) FROM findings_ledger GROUP BY status")
            .map_err(|e| format!("准备 get_finding_counts 失败: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| format!("执行 get_finding_counts 失败: {e}"))?;
        let mut counts = FindingCounts::default();
        for item in rows {
            let (st_str, cnt_raw) = item.map_err(|e| format!("读取线索计数失败: {e}"))?;
            let cnt = cnt_raw.max(0) as usize;
            counts.total += cnt;
            match FindingStatus::parse_str(&st_str) {
                Ok(FindingStatus::Verified) => counts.verified += cnt,
                Ok(FindingStatus::Excluded) => counts.excluded += cnt,
                _ => counts.pending += cnt,
            }
        }
        Ok(counts)
    }

    /// Fetches a single `FindingRecord` by ID.
    pub fn get_finding_by_id(&self, id: u64) -> Result<Option<FindingRecord>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let sql = format!("SELECT {FINDING_SELECT_COLS} FROM findings_ledger WHERE id = ?1");
        conn.query_row(&sql, [id as i64], row_to_finding_record)
            .optional()
            .map_err(|e| format!("按 ID 查询 FindingRecord 失败: {e}"))
    }

    /// Transitions a finding's human review status (`pending` / `verified` / `excluded`).
    pub fn update_finding_status(
        &self,
        id: u64,
        status: FindingStatus,
        reviewer: &str,
        reviewer_note: Option<&str>,
    ) -> Result<Option<FindingRecord>, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let clean_reviewer = if reviewer.trim().is_empty() {
            "investigator"
        } else {
            reviewer.trim()
        };
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("开启更新线索状态事务失败: {e}"))?;
        let updated = match reviewer_note {
            Some(note) => tx.execute(
                "UPDATE findings_ledger
                 SET status = ?1, reviewer = ?2, reviewer_note = ?3, updated_at_utc = ?4
                 WHERE id = ?5",
                params![status.as_str(), clean_reviewer, note.trim(), now_utc, id as i64],
            ),
            None => tx.execute(
                "UPDATE findings_ledger
                 SET status = ?1, reviewer = ?2, updated_at_utc = ?3
                 WHERE id = ?4",
                params![status.as_str(), clean_reviewer, now_utc, id as i64],
            ),
        }
        .map_err(|e| format!("更新 findings_ledger 状态失败: {e}"))?;
        tx.commit().map_err(|e| format!("提交更新线索状态事务失败: {e}"))?;
        if updated == 0 {
            return Ok(None);
        }
        let sql = format!("SELECT {FINDING_SELECT_COLS} FROM findings_ledger WHERE id = ?1");
        conn.query_row(&sql, [id as i64], row_to_finding_record)
            .optional()
            .map_err(|e| format!("回读更新后的 FindingRecord 失败: {e}"))
    }

    /// Resolves an evidence anchor string (e.g. `"/Users/secret.doc"`, `"file:12"`, `"#12"`,
    /// `"SECRETS.TXT"`, or a `$Recycle.Bin` original path) against indexed rows in `files`.
    pub fn find_file_by_anchor_path(
        &self,
        raw_anchor: &str,
    ) -> Result<Option<ForensicFileEntry>, String> {
        let trimmed = raw_anchor.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let stripped_prefix = trimmed
            .strip_prefix("path:")
            .or_else(|| trimmed.strip_prefix("PATH:"))
            .unwrap_or(trimmed)
            .trim();

        if let Some(fid_str) = stripped_prefix
            .strip_prefix("file:")
            .or_else(|| stripped_prefix.strip_prefix("FILE:"))
        {
            if let Ok(fid) = fid_str.trim().parse::<usize>() {
                if fid > 0 {
                    return self.get_file_by_id(fid);
                }
            }
        }

        let norm = stripped_prefix.replace('\\', "/");
        let with_slash = if norm.starts_with('/') {
            norm.clone()
        } else {
            format!("/{norm}")
        };
        let without_drive = if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
            let tail = &norm[2..];
            if tail.starts_with('/') {
                tail.to_string()
            } else {
                format!("/{tail}")
            }
        } else {
            with_slash.clone()
        };

        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let cols = file_select_cols_on_conn(&conn);
        let sql_exact = format!("SELECT {cols} FROM files f WHERE path = ?1 LIMIT 1");
        if let Some(hit) = conn
            .query_row(&sql_exact, params![with_slash], row_to_file_entry)
            .optional()
            .map_err(|e| format!("精确路径查找失败: {e}"))?
        {
            return Ok(Some(hit));
        }

        let sql_ci = format!(
            "SELECT {cols} FROM files f
             WHERE LOWER(REPLACE(path, '\\', '/')) = LOWER(?1)
                OR LOWER(REPLACE(path, '\\', '/')) = LOWER(?2)
                OR LOWER(REPLACE(IFNULL(recycle_orig_path, ''), '\\', '/')) = LOWER(?1)
                OR LOWER(REPLACE(IFNULL(recycle_orig_path, ''), '\\', '/')) = LOWER(?3)
             ORDER BY id ASC LIMIT 1"
        );
        conn.query_row(
            &sql_ci,
            params![norm, with_slash, without_drive],
            row_to_file_entry,
        )
        .optional()
        .map_err(|e| format!("按锚点路径查找索引文件失败: {e}"))
    }
}

const FINDING_SELECT_COLS: &str = "id, case_id, title, category, evidence_anchor, anchor_kind, \
    resolved_file_id, resolved_byte_offset, resolved_sector, anchor_sha256, raw_excerpt, \
    reasoning, status, verification_source, actor, reviewer, reviewer_note, created_at_utc, updated_at_utc";

fn build_findings_where(
    status: Option<FindingStatus>,
    category: Option<FindingCategory>,
) -> (String, Vec<SqlValue>) {
    let mut parts = vec!["1=1".to_string()];
    let mut pvec = Vec::new();
    if let Some(st) = status {
        parts.push("status = ?".to_string());
        pvec.push(SqlValue::Text(st.as_str().to_string()));
    }
    if let Some(cat) = category {
        parts.push("category = ?".to_string());
        pvec.push(SqlValue::Text(cat.as_str().to_string()));
    }
    (parts.join(" AND "), pvec)
}

fn row_to_finding_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<FindingRecord> {
    let cat_str: String = r.get(3)?;
    let st_str: String = r.get(12)?;
    Ok(FindingRecord {
        id: r.get::<_, i64>(0)? as u64,
        case_id: r.get(1)?,
        title: r.get(2)?,
        category: FindingCategory::parse_str(&cat_str).unwrap_or(FindingCategory::CorrelatedClue),
        evidence_anchor: r.get(4)?,
        anchor_kind: r.get(5)?,
        resolved_file_id: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as usize),
        resolved_byte_offset: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
        resolved_sector: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64),
        anchor_sha256: r.get(9)?,
        raw_excerpt: r.get(10)?,
        reasoning: r.get(11)?,
        status: FindingStatus::parse_str(&st_str).unwrap_or(FindingStatus::Pending),
        verification_source: r.get(13)?,
        actor: r.get(14)?,
        reviewer: r.get(15)?,
        reviewer_note: r.get(16)?,
        created_at_utc: r.get(17)?,
        updated_at_utc: r.get(18)?,
    })
}

/// Decodes `entry.extent_blob` via `decode_extents` and reads up to `max_len` bytes starting at
/// logical file byte `offset` in $O(\log N)$ time without allocating the full file.
pub fn read_entry_window(
    dev: &dyn VirtualBlockDevice,
    entry: &ForensicFileEntry,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        return Err(
            "该条目仅从 NTFS $I30 索引页 Slack 恢复文件名与元数据残片，无正文物理数据流可读取。"
                .to_string(),
        );
    }
    if max_len == 0 || entry.size == 0 || offset >= entry.size {
        return Ok(Vec::new());
    }
    let target_len = (entry.size - offset).min(max_len as u64) as usize;
    if !entry.extent_blob.is_empty() {
        return crate::fs_scanner::read_entry_bytes_via_device(dev, entry, offset, target_len);
    }

    if let Some(sec) = entry.first_sector {
        let sec_bytes = dev.sector_size().max(512) as u64;
        let disk_off = sec.saturating_mul(sec_bytes).saturating_add(offset);
        let mut out = vec![0u8; target_len];
        dev.read_exact_at(disk_off, &mut out)?;
        return Ok(out);
    }

    Err("文件缺少 extent_blob 与物理扇区定位信息，无法按偏移读取窗口字节。".to_string())
}

/// Counts matching files on a supplied SQLite `Connection` (usable on dedicated read connections).
pub fn query_files_count_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
) -> Result<usize, String> {
    let clauses = build_filter_clauses(conn, filter);
    let sql = format!(
        "SELECT COUNT(*) FROM files f {} WHERE {}",
        clauses.join_sql, clauses.where_sql
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备文件总数查询失败: {e}"))?;
    let cnt: i64 = stmt
        .query_row(params_from_iter(clauses.params.iter()), |r| r.get(0))
        .map_err(|e| format!("查询文件总数失败: {e}"))?;
    Ok(cnt.max(0) as usize)
}

/// Counts matching files up to `cap + 1` rows so large queries return in milliseconds
/// without scanning all matching rows. Returns `(count.min(cap), truncated_above_cap)`.
pub fn query_files_count_capped_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
    cap: usize,
) -> Result<(usize, bool), String> {
    let mut clauses = build_filter_clauses(conn, filter);
    let probe = cap.saturating_add(1);
    let sql = format!(
        "SELECT COUNT(*) FROM (SELECT 1 FROM files f {} WHERE {} LIMIT ?)",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(probe).unwrap_or(i64::MAX)));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备上限计数查询失败: {e}"))?;
    let cnt: i64 = stmt
        .query_row(params_from_iter(clauses.params.iter()), |r| r.get(0))
        .map_err(|e| format!("执行上限计数查询失败: {e}"))?;
    let n = cnt.max(0) as usize;
    if n > cap {
        Ok((cap, true))
    } else {
        Ok((n, false))
    }
}

/// Queries a page of files on a supplied SQLite `Connection` (usable on dedicated read connections).
pub fn query_files_page_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
    offset: usize,
    limit: usize,
    anchor_after_id: Option<usize>,
) -> Result<Vec<ForensicFileEntry>, String> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut clauses = build_filter_clauses(conn, filter);
    if let Some(aid) = anchor_after_id {
        append_anchor_clause(conn, filter.sort_by, aid, None, &mut clauses)?;
    }

    let order_sql = sort_order_sql(filter.sort_by);
    let cols = file_select_cols_on_conn(conn);
    let sql = format!(
        "SELECT {cols} FROM files f {} WHERE {} ORDER BY {order_sql} LIMIT ? OFFSET ?",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备分页查询语句失败: {e}"))?;
    let rows = stmt
        .query_map(params_from_iter(clauses.params.iter()), row_to_file_entry)
        .map_err(|e| format!("执行分页查询失败: {e}"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| format!("解析文件行失败: {e}"))?);
    }
    Ok(out)
}

/// Narrow 20-column projection for virtual file-list pages (omits 8 KiB `snippet`, `iocs_json`,
/// `doc_metadata_json`, `extent_blob`, and JSON deserialization).
pub fn query_file_list_rows_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
    offset: usize,
    limit: usize,
    anchor_after_id: Option<usize>,
) -> Result<Vec<FileListRow>, String> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut clauses = build_filter_clauses(conn, filter);
    if let Some(aid) = anchor_after_id {
        append_anchor_clause(conn, filter.sort_by, aid, None, &mut clauses)?;
    }

    let order_sql = sort_order_sql(filter.sort_by);
    let sql = format!(
        "SELECT {FILE_LIST_ROW_COLS} FROM files f {} WHERE {} ORDER BY {order_sql} LIMIT ? OFFSET ?",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备轻量列表分页查询失败: {e}"))?;
    let rows = stmt
        .query_map(params_from_iter(clauses.params.iter()), row_to_file_list_row)
        .map_err(|e| format!("执行轻量列表分页查询失败: {e}"))?;
    let mut out = Vec::with_capacity(limit.min(256));
    for item in rows {
        out.push(item.map_err(|e| format!("解析轻量文件行失败: {e}"))?);
    }
    Ok(out)
}

/// Fetches narrow `FileListRow` entries by explicit primary-key IDs, preserving exact caller order.
/// Used for O(1) random-access page fetches from `HotFileIndex` without `OFFSET` scanning.
pub fn query_file_list_rows_by_ids_on_conn(
    conn: &Connection,
    ids: &[u32],
) -> Result<Vec<FileListRow>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_id: HashMap<usize, FileListRow> = HashMap::with_capacity(ids.len());
    // Chunk IN-lists at <= 256 so SQLite parameter limits are never approached and query plans stay cached
    for chunk in ids.chunks(256) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT {FILE_LIST_ROW_COLS} FROM files f WHERE f.id IN ({placeholders})"
        );
        let pvals: Vec<SqlValue> = chunk
            .iter()
            .map(|&id| SqlValue::Integer(id as i64))
            .collect();
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备按 ID 批量查列表行失败: {e}"))?;
        let rows = stmt
            .query_map(params_from_iter(pvals.iter()), row_to_file_list_row)
            .map_err(|e| format!("执行按 ID 批量查列表行失败: {e}"))?;
        for item in rows {
            let row = item.map_err(|e| format!("解析批量列表行失败: {e}"))?;
            by_id.insert(row.id, row);
        }
    }
    let mut ordered = Vec::with_capacity(ids.len());
    for &id in ids {
        if let Some(row) = by_id.remove(&(id as usize)) {
            ordered.push(row);
        }
    }
    Ok(ordered)
}

/// Stage-2 body/IOC search returning unordered matching `files.id`s (merged & ordered in RAM by `HotFileIndex`).
///
/// For queries whose tokens are all `>= 3` Unicode chars, reads `rowid` directly from `files_fts`
/// with ZERO table join and ZERO `ORDER BY` temp B-tree!
pub fn query_stage2_body_match_ids_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
    max_ids: usize,
) -> Result<Vec<usize>, String> {
    let q = filter.search_query.trim();
    if q.is_empty() || max_ids == 0 {
        return Ok(Vec::new());
    }
    let mut fts_terms = Vec::new();
    let mut short_terms = Vec::new();
    for tok in q.split_whitespace() {
        if tok.chars().count() >= 3 {
            fts_terms.push(tok);
        } else if !tok.is_empty() {
            short_terms.push(tok);
        }
    }

    // Fast path: pure >= 3-char FTS5 trigram lookup directly against inverted index (no join, no sort)
    if !fts_terms.is_empty() && short_terms.is_empty() {
        let match_expr = fts_terms
            .iter()
            .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" ");
        let mut stmt = conn
            .prepare("SELECT rowid FROM files_fts WHERE files_fts MATCH ?1 LIMIT ?2")
            .map_err(|e| format!("准备 Stage-2 FTS 索引查询失败: {e}"))?;
        let rows = stmt
            .query_map(
                params![match_expr, i64::try_from(max_ids).unwrap_or(i64::MAX)],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| format!("执行 Stage-2 FTS 索引查询失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| e.to_string())?.max(0) as usize);
        }
        return Ok(out);
    }

    // Mixed or short (< 3 char) body/IOC fallback without ORDER BY temp B-tree
    let mut join_sql = String::new();
    let mut conds = Vec::new();
    let mut pvals: Vec<SqlValue> = Vec::new();

    match filter.pill {
        FileFilterPill::All => {}
        FileFilterPill::HasIocs => conds.push("f.ioc_count > 0".to_string()),
        FileFilterPill::Deleted => conds.push("f.is_deleted != 0".to_string()),
        FileFilterPill::Hidden => conds.push("f.is_hidden != 0".to_string()),
        FileFilterPill::Ads => conds.push("f.is_ads != 0".to_string()),
        FileFilterPill::SigMismatch => conds.push("f.sig_mismatch != 0".to_string()),
        FileFilterPill::Tagged => conds.push("f.tag != 0".to_string()),
    }
    if let Some(pidx) = filter.partition_index {
        conds.push("f.partition_index = ?".to_string());
        pvals.push(SqlValue::Integer(pidx as i64));
    }
    if let Some(dir) = filter
        .parent_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        conds.push("f.parent_dir = ?".to_string());
        pvals.push(SqlValue::Text(dir.to_string()));
    }
    if let Some(ext) = filter
        .extension
        .as_deref()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        conds.push("f.extension = ?".to_string());
        pvals.push(SqlValue::Text(ext));
    }
    if let Some(mcat) = filter.magic_category {
        conds.push(magic_category_sql_cond(mcat).to_string());
    }

    if !fts_terms.is_empty() {
        join_sql.push_str(" JOIN files_fts ON files_fts.rowid = f.id");
        let match_expr = fts_terms
            .iter()
            .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" ");
        conds.push("files_fts MATCH ?".to_string());
        pvals.push(SqlValue::Text(match_expr));
    }
    if !short_terms.is_empty() {
        let has_searchable = files_has_column(conn, "searchable_text");
        append_short_term_like_clauses(&short_terms, has_searchable, &mut conds, &mut pvals);
    }

    let where_sql = if conds.is_empty() {
        "1=1".to_string()
    } else {
        conds.join(" AND ")
    };
    let sql = format!("SELECT f.id FROM files f {join_sql} WHERE {where_sql} LIMIT ?");
    pvals.push(SqlValue::Integer(i64::try_from(max_ids).unwrap_or(i64::MAX)));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备 Stage-2 正文短词查询失败: {e}"))?;
    let rows = stmt
        .query_map(params_from_iter(pvals.iter()), |r| r.get::<_, i64>(0))
        .map_err(|e| format!("执行 Stage-2 正文短词查询失败: {e}"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| e.to_string())?.max(0) as usize);
    }
    Ok(out)
}

/// Fetches a single `ForensicFileEntry` by primary key `file_id` on an open read connection.
pub fn get_file_by_id_on_conn(
    conn: &Connection,
    file_id: usize,
) -> Result<Option<ForensicFileEntry>, String> {
    let cols = file_select_cols_on_conn(conn);
    let sql = format!("SELECT {cols} FROM files f WHERE f.id = ?1");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备按 ID 查询文件失败: {e}"))?;
    stmt.query_row([file_id as i64], row_to_file_entry)
        .optional()
        .map_err(|e| format!("按 ID 查询文件失败: {e}"))
}

/// Lists all append-only annotations attached to `file_id` on an open read connection.
pub fn list_file_annotations_on_conn(
    conn: &Connection,
    file_id: usize,
) -> Result<Vec<FileAnnotation>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, file_id, tag, note, actor, created_at_utc
             FROM file_annotations
             WHERE file_id = ?1
             ORDER BY id ASC",
        )
        .map_err(|e| format!("查询文件批注失败: {e}"))?;
    let rows = stmt
        .query_map([file_id as i64], |r| {
            let tag_idx: i32 = r.get(2)?;
            Ok(FileAnnotation {
                id: r.get::<_, i64>(0)? as u64,
                file_id: r.get::<_, i64>(1)?.max(0) as usize,
                tag: EvidenceTag::from_index(tag_idx.max(0) as usize),
                note: r.get(3)?,
                actor: r.get(4)?,
                created_at_utc: r.get(5)?,
            })
        })
        .map_err(|e| format!("遍历文件批注失败: {e}"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| format!("读取文件批注行失败: {e}"))?);
    }
    Ok(out)
}

fn build_timeline_filter_clauses(
    conn: &Connection,
    filter: &TimelineQueryFilter,
) -> FilterSqlClauses {
    let mut join_sql = String::new();
    let mut conds = Vec::new();
    let mut pvec: Vec<SqlValue> = Vec::new();

    if let Some(src) = filter.source {
        conds.push("t.source = ?".to_string());
        pvec.push(SqlValue::Text(timeline_source_to_str(src).to_string()));
    }
    if let Some(s_ms) = filter.start_ms {
        conds.push("t.epoch_millis >= ?".to_string());
        pvec.push(SqlValue::Integer(s_ms));
    }
    if let Some(e_ms) = filter.end_ms {
        conds.push("t.epoch_millis <= ?".to_string());
        pvec.push(SqlValue::Integer(e_ms));
    }
    if filter.timestomp_only {
        conds.push("t.is_timestomp_suspect != 0".to_string());
    }

    let q = filter.search_query.trim();
    if !q.is_empty() {
        let has_fts = conn.table_exists(None, "timeline_fts").unwrap_or(false);
        let mut fts_terms = Vec::new();
        let mut short_terms = Vec::new();
        for tok in q.split_whitespace() {
            if has_fts && tok.chars().count() >= 3 {
                fts_terms.push(tok);
            } else if !tok.is_empty() {
                short_terms.push(tok);
            }
        }
        if !fts_terms.is_empty() {
            join_sql.push_str(" JOIN timeline_fts ON timeline_fts.rowid = t.id");
            let match_expr = fts_terms
                .iter()
                .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
                .collect::<Vec<_>>()
                .join(" ");
            conds.push("timeline_fts MATCH ?".to_string());
            pvec.push(SqlValue::Text(match_expr));
        }
        for short in short_terms {
            let pat = escape_like_pattern(short);
            conds.push(
                "(t.path_or_subject LIKE ? ESCAPE '\\' OR t.event_type LIKE ? ESCAPE '\\' OR t.detail LIKE ? ESCAPE '\\' OR t.physical_location LIKE ? ESCAPE '\\' OR t.macb_flags LIKE ? ESCAPE '\\')".to_string(),
            );
            for _ in 0..5 {
                pvec.push(SqlValue::Text(pat.clone()));
            }
        }
    }

    let where_sql = if conds.is_empty() {
        "1=1".to_string()
    } else {
        conds.join(" AND ")
    };

    FilterSqlClauses {
        join_sql,
        where_sql,
        params: pvec,
    }
}

fn append_timeline_anchor_clause(
    anchor: (i64, u64),
    clauses: &mut FilterSqlClauses,
) {
    let (epoch_ms, aid) = anchor;
    clauses.params.push(SqlValue::Integer(epoch_ms));
    clauses.params.push(SqlValue::Integer(epoch_ms));
    clauses.params.push(SqlValue::Integer(aid as i64));
    let extra = "(t.epoch_millis > ? OR (t.epoch_millis = ? AND t.id > ?))";
    if clauses.where_sql == "1=1" {
        clauses.where_sql = extra.to_string();
    } else {
        clauses.where_sql = format!("({}) AND {extra}", clauses.where_sql);
    }
}

/// Counts matching timeline events up to `cap + 1` on a dedicated read connection.
pub fn query_timeline_count_capped_on_conn(
    conn: &Connection,
    filter: &TimelineQueryFilter,
    cap: usize,
) -> Result<(usize, bool), String> {
    let mut clauses = build_timeline_filter_clauses(conn, filter);
    let probe = cap.saturating_add(1);
    let sql = format!(
        "SELECT COUNT(*) FROM (SELECT 1 FROM timeline_events t {} WHERE {} LIMIT ?)",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(probe).unwrap_or(i64::MAX)));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备时间线上限计数失败: {e}"))?;
    let cnt: i64 = stmt
        .query_row(params_from_iter(clauses.params.iter()), |r| r.get(0))
        .map_err(|e| format!("执行时间线上限计数失败: {e}"))?;
    let n = cnt.max(0) as usize;
    if n > cap {
        Ok((cap, true))
    } else {
        Ok((n, false))
    }
}

/// Counts exact matching timeline events on a dedicated read connection.
pub fn query_timeline_count_on_conn(
    conn: &Connection,
    filter: &TimelineQueryFilter,
) -> Result<usize, String> {
    let clauses = build_timeline_filter_clauses(conn, filter);
    let sql = format!(
        "SELECT COUNT(*) FROM timeline_events t {} WHERE {}",
        clauses.join_sql, clauses.where_sql
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备时间线总数查询失败: {e}"))?;
    let cnt: i64 = stmt
        .query_row(params_from_iter(clauses.params.iter()), |r| r.get(0))
        .map_err(|e| format!("执行时间线总数查询失败: {e}"))?;
    Ok(cnt.max(0) as usize)
}

/// Fetches a sparse `(epoch_millis, id)` keyset anchor at `offset` after `anchor_after`.
pub fn query_timeline_anchor_on_conn(
    conn: &Connection,
    filter: &TimelineQueryFilter,
    offset: usize,
    anchor_after: Option<(i64, u64)>,
) -> Result<Option<(i64, u64)>, String> {
    let mut clauses = build_timeline_filter_clauses(conn, filter);
    if let Some(a) = anchor_after {
        append_timeline_anchor_clause(a, &mut clauses);
    }
    let sql = format!(
        "SELECT t.epoch_millis, t.id FROM timeline_events t {} WHERE {} ORDER BY t.epoch_millis ASC, t.id ASC LIMIT 1 OFFSET ?",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备时间线锚点查询失败: {e}"))?;
    let row: Option<(i64, i64)> = stmt
        .query_row(params_from_iter(clauses.params.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(|e| format!("执行时间线锚点查询失败: {e}"))?;
    Ok(row.map(|(ms, id)| (ms, id.max(0) as u64)))
}

/// Queries filtered timeline events on an open read connection using `timeline_fts` trigram index
/// for terms `>= 3` chars and optional keyset `anchor_after` `(epoch_millis, id)`.
pub fn query_timeline_filtered_on_conn(
    conn: &Connection,
    filter: &TimelineQueryFilter,
    offset: usize,
    limit: usize,
    anchor_after: Option<(i64, u64)>,
) -> Result<Vec<TimelineEvent>, String> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut clauses = build_timeline_filter_clauses(conn, filter);
    if let Some(a) = anchor_after {
        append_timeline_anchor_clause(a, &mut clauses);
    }
    let sql = format!(
        "SELECT t.id, t.timestamp_utc, t.epoch_millis, t.source, t.macb_flags, t.file_id, t.partition_index,
                t.path_or_subject, t.event_type, t.detail, t.physical_location, t.is_timestomp_suspect
         FROM timeline_events t {} WHERE {} ORDER BY t.epoch_millis ASC, t.id ASC LIMIT ? OFFSET ?",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(limit).unwrap_or(i64::MAX)));
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备 query_timeline_filtered 失败: {e}"))?;
    let rows = stmt
        .query_map(params_from_iter(clauses.params.iter()), |r| {
            let src_str: String = r.get(3)?;
            Ok(TimelineEvent {
                id: r.get::<_, i64>(0)? as u64,
                timestamp_utc: r.get(1)?,
                epoch_millis: r.get(2)?,
                source: timeline_source_from_str(&src_str),
                macb_flags: r.get(4)?,
                file_id: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as usize),
                partition_index: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as usize),
                path_or_subject: r.get(7)?,
                event_type: r.get(8)?,
                detail: r.get(9)?,
                physical_location: r.get(10)?,
                is_timestomp_suspect: r.get::<_, i64>(11)? != 0,
            })
        })
        .map_err(|e| format!("执行 query_timeline_filtered 失败: {e}"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| format!("读取 TimelineEvent 行失败: {e}"))?);
    }
    Ok(out)
}

/// Computes timeline activity distribution & MAD bursts on an open read connection.
pub fn timeline_distribution_on_conn(
    conn: &Connection,
    bucket_secs: i64,
) -> Result<(usize, Vec<crate::timeline::TimelineBucket>), String> {
    let bucket_ms = bucket_secs.max(1).saturating_mul(1000);
    let mut stmt = conn
        .prepare(
            "SELECT CASE WHEN epoch_millis>0 THEN (epoch_millis/?1)*?1 END, COUNT(*)
             FROM timeline_events GROUP BY 1",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([bucket_ms], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, i64>(1)? as usize))
        })
        .map_err(|e| e.to_string())?;
    let mut counts = std::collections::BTreeMap::new();
    let mut total = 0;
    for row in rows {
        let (bucket, n) = row.map_err(|e| e.to_string())?;
        total += n;
        if let Some(bucket) = bucket {
            counts.insert(bucket, n);
        }
    }
    Ok((total, crate::timeline::bursts_from_counts(counts)))
}

/// Keyset cursor pagination on a supplied SQLite `Connection`.
pub fn query_files_cursor_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
    after_id: Option<usize>,
    after_sort_val: Option<&str>,
    limit: usize,
) -> Result<(Vec<ForensicFileEntry>, bool), String> {
    if limit == 0 {
        return Ok((Vec::new(), false));
    }
    let mut clauses = build_filter_clauses(conn, filter);
    if let Some(aid) = after_id {
        append_anchor_clause(conn, filter.sort_by, aid, after_sort_val, &mut clauses)?;
    }

    let fetch_limit = limit.saturating_add(1);
    let order_sql = sort_order_sql(filter.sort_by);
    let cols = file_select_cols_on_conn(conn);
    let sql = format!(
        "SELECT {cols} FROM files f {} WHERE {} ORDER BY {order_sql} LIMIT ?",
        clauses.join_sql, clauses.where_sql
    );
    clauses.params.push(SqlValue::Integer(
        i64::try_from(fetch_limit).unwrap_or(i64::MAX),
    ));

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备游标查询语句失败: {e}"))?;
    let rows = stmt
        .query_map(params_from_iter(clauses.params.iter()), row_to_file_entry)
        .map_err(|e| format!("执行游标查询失败: {e}"))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| format!("解析游标文件行失败: {e}"))?);
    }
    let has_more = out.len() > limit;
    if has_more {
        out.truncate(limit);
    }
    Ok((out, has_more))
}

/// Fetches only the primary key `id` at `offset` after `anchor_after_id` for sparse keyset anchor stepping.
pub fn query_anchor_id_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
    offset: usize,
    anchor_after_id: Option<usize>,
) -> Result<Option<usize>, String> {
    let mut clauses = build_filter_clauses(conn, filter);
    if let Some(aid) = anchor_after_id {
        append_anchor_clause(conn, filter.sort_by, aid, None, &mut clauses)?;
    }
    let order_sql = sort_order_sql(filter.sort_by);
    let sql = format!(
        "SELECT f.id FROM files f {} WHERE {} ORDER BY {order_sql} LIMIT 1 OFFSET ?",
        clauses.join_sql, clauses.where_sql
    );
    clauses
        .params
        .push(SqlValue::Integer(i64::try_from(offset).unwrap_or(i64::MAX)));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备稀疏锚点查询失败: {e}"))?;
    let id_opt: Option<i64> = stmt
        .query_row(params_from_iter(clauses.params.iter()), |r| r.get(0))
        .optional()
        .map_err(|e| format!("查询稀疏锚点 ID 失败: {e}"))?;
    Ok(id_opt.map(|v| v.max(0) as usize))
}

const FILE_LIST_ROW_COLS: &str = "
    f.id, f.path, f.parent_dir, f.name, f.size, f.mtime_utc, f.status_label,
    f.is_deleted, f.is_hidden, f.is_ads, f.sig_mismatch, f.ioc_count, f.tag,
    f.fs_kind, f.part_start_sector, f.ads_stream_name, f.partition_index,
    f.recoverability_state, f.integrity_pct, f.recycle_orig_path
";

fn row_to_file_list_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileListRow> {
    let tag_idx: i32 = row.get(12)?;
    Ok(FileListRow {
        id: row.get::<_, i64>(0)?.max(0) as usize,
        path: row.get(1)?,
        parent_dir: row.get(2)?,
        name: row.get(3)?,
        size: row.get::<_, i64>(4)?.max(0) as u64,
        mtime_utc: row.get(5)?,
        status_label: row.get(6)?,
        is_deleted: row.get::<_, i64>(7)? != 0,
        is_hidden: row.get::<_, i64>(8)? != 0,
        is_ads: row.get::<_, i64>(9)? != 0,
        sig_mismatch: row.get::<_, i64>(10)? != 0,
        ioc_count: row.get::<_, i64>(11)?.max(0) as usize,
        tag: EvidenceTag::from_index(tag_idx.max(0) as usize),
        fs_kind: row.get(13)?,
        part_start_sector: row.get::<_, i64>(14)? as u64,
        ads_stream_name: row.get(15)?,
        partition_index: row.get::<_, i64>(16)?.max(0) as usize,
        recoverability_state: row.get(17)?,
        integrity_pct: row.get::<_, i64>(18)?.clamp(0, 255) as u8,
        recycle_orig_path: row.get(19)?,
    })
}

const FILE_SELECT_COLS: &str = "
    f.id, f.path, f.parent_dir, f.name, f.extension, f.size,
    f.mtime_utc, f.atime_utc, f.ctime_utc, f.status_label,
    f.is_deleted, f.is_hidden, f.is_ads, f.sig_mismatch,
    f.sig_mismatch_detail, f.recoverability_note, f.physical_location,
    f.header_hex_16, f.header_magic_desc, f.sha256, f.snippet,
    f.has_visible_strings, f.iocs_json, f.exif_gps, f.tag,
    f.fs_kind, f.part_start_sector, f.mft_record_num, f.ads_stream_name,
    f.first_cluster, f.first_sector, f.partition_index, f.extent_blob,
    f.recoverability_state, f.integrity_pct, f.timestomp_anomaly,
    f.recycle_orig_path, f.deleted_at_utc, f.blake3, f.doc_metadata_json, f.md5
";

fn files_has_column(conn: &Connection, col: &str) -> bool {
    conn.prepare("PRAGMA table_info(files)")
        .and_then(|mut stmt| {
            let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for name in rows.flatten() {
                if name == col {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .unwrap_or(false)
}

fn file_select_cols_on_conn(conn: &Connection) -> String {
    let etime_col = if files_has_column(conn, "etime_utc") {
        "f.etime_utc"
    } else {
        "'' AS etime_utc"
    };
    let searchable_col = if files_has_column(conn, "searchable_text") {
        "f.searchable_text"
    } else {
        "'' AS searchable_text"
    };
    format!("{FILE_SELECT_COLS}, {etime_col}, {searchable_col}")
}

fn append_short_term_like_clauses(
    short_terms: &[&str],
    has_searchable_text: bool,
    conds: &mut Vec<String>,
    params: &mut Vec<SqlValue>,
) {
    for short in short_terms {
        let pat = escape_like_pattern(short);
        if has_searchable_text {
            conds.push(
                "(f.path LIKE ? ESCAPE '\\' OR f.name LIKE ? ESCAPE '\\' OR f.snippet LIKE ? ESCAPE '\\' OR f.searchable_text LIKE ? ESCAPE '\\' OR f.iocs_json LIKE ? ESCAPE '\\' OR COALESCE(f.recycle_orig_path, '') LIKE ? ESCAPE '\\' OR f.recoverability_note LIKE ? ESCAPE '\\' OR f.doc_metadata_json LIKE ? ESCAPE '\\')".to_string(),
            );
            for _ in 0..8 {
                params.push(SqlValue::Text(pat.clone()));
            }
        } else {
            conds.push(
                "(f.path LIKE ? ESCAPE '\\' OR f.name LIKE ? ESCAPE '\\' OR f.snippet LIKE ? ESCAPE '\\' OR f.iocs_json LIKE ? ESCAPE '\\' OR COALESCE(f.recycle_orig_path, '') LIKE ? ESCAPE '\\' OR f.recoverability_note LIKE ? ESCAPE '\\' OR f.doc_metadata_json LIKE ? ESCAPE '\\')".to_string(),
            );
            for _ in 0..7 {
                params.push(SqlValue::Text(pat.clone()));
            }
        }
    }
}

fn row_to_file_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ForensicFileEntry> {
    let iocs_json: String = row.get(22)?;
    let iocs: Vec<IocClue> = serde_json::from_str(&iocs_json).unwrap_or_default();
    let tag_idx: i32 = row.get(24)?;
    let doc_meta_json: String = row.get(39)?;
    let doc_metadata: Vec<KeyValuePair> = serde_json::from_str(&doc_meta_json).unwrap_or_default();

    Ok(ForensicFileEntry {
        id: row.get::<_, i64>(0)?.max(0) as usize,
        path: row.get(1)?,
        parent_dir: row.get(2)?,
        name: row.get(3)?,
        extension: row.get(4)?,
        size: row.get::<_, i64>(5)?.max(0) as u64,
        mtime_utc: row.get(6)?,
        atime_utc: row.get(7)?,
        ctime_utc: row.get(8)?,
        etime_utc: row.get(41)?,
        status_label: row.get(9)?,
        is_deleted: row.get::<_, i64>(10)? != 0,
        is_hidden: row.get::<_, i64>(11)? != 0,
        is_ads: row.get::<_, i64>(12)? != 0,
        sig_mismatch: row.get::<_, i64>(13)? != 0,
        sig_mismatch_detail: row.get(14)?,
        recoverability_note: row.get(15)?,
        physical_location: row.get(16)?,
        header_hex_16: row.get(17)?,
        header_magic_desc: row.get(18)?,
        sha256: row.get(19)?,
        strings_preview: row.get(20)?,
        hex_preview: String::new(),
        has_visible_strings: row.get::<_, i64>(21)? != 0,
        searchable_text: row.get(42)?,
        iocs,
        exif_gps: row.get(23)?,
        tag: EvidenceTag::from_index(tag_idx.max(0) as usize),
        fs_kind: row.get(25)?,
        part_start_sector: row.get::<_, i64>(26)? as u64,
        mft_record_num: row.get::<_, Option<i64>>(27)?.map(|v| v as u64),
        ads_stream_name: row.get(28)?,
        first_cluster: row.get::<_, Option<i64>>(29)?.map(|v| v as u32),
        first_sector: row.get::<_, Option<i64>>(30)?.map(|v| v as u64),
        partition_index: row.get::<_, i64>(31)?.max(0) as usize,
        extent_blob: row.get(32)?,
        recoverability_state: row.get(33)?,
        integrity_pct: row.get::<_, i64>(34)?.clamp(0, 255) as u8,
        timestomp_anomaly: row.get(35)?,
        recycle_orig_path: row.get(36)?,
        deleted_at_utc: row.get(37)?,
        blake3: row.get(38)?,
        md5: row.get(40)?,
        doc_metadata,
    })
}

struct FilterSqlClauses {
    join_sql: String,
    where_sql: String,
    params: Vec<SqlValue>,
}

fn sort_order_sql(sort_by: FileSortBy) -> &'static str {
    match sort_by {
        FileSortBy::Id => "f.id ASC",
        FileSortBy::Path => "f.path ASC, f.id ASC",
        FileSortBy::SizeDesc => "f.size DESC, f.id ASC",
        FileSortBy::MtimeDesc => "f.mtime_utc DESC, f.id ASC",
        FileSortBy::Hierarchy => "f.partition_index ASC, f.parent_dir ASC, f.name ASC, f.id ASC",
    }
}

fn escape_like_pattern(term: &str) -> String {
    let mut out = String::with_capacity(term.len() + 4);
    for ch in term.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    format!("%{out}%")
}

fn magic_category_sql_cond(cat: MagicCategory) -> &'static str {
    match cat {
        MagicCategory::Image => {
            "(f.header_magic_desc LIKE '%图像%' OR f.header_magic_desc LIKE '%位图%' OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('jpg','jpeg','png','gif','bmp','webp','ico','tif','tiff','heic','svg')))"
        }
        MagicCategory::Document => {
            "(f.header_magic_desc LIKE '%OLE2%' OR f.header_magic_desc LIKE '%PDF%' OR (f.header_magic_desc LIKE '%OOXML%' AND LOWER(f.extension) IN ('docx','xlsx','pptx','odt','ods','odp')) OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('doc','docx','xls','xlsx','ppt','pptx','pdf','rtf','odt','ods','odp','wps')))"
        }
        MagicCategory::Archive => {
            "(f.header_magic_desc LIKE '%压缩%' OR (f.header_magic_desc LIKE '%OOXML%' AND LOWER(f.extension) NOT IN ('docx','xlsx','pptx','odt','ods','odp')) OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('zip','rar','7z','gz','tar','bz2','xz','cab','iso')))"
        }
        MagicCategory::Executable => {
            "(f.header_magic_desc LIKE '%可执行%' OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('exe','dll','sys','msi','scr','com','elf','so','bat','cmd')))"
        }
        MagicCategory::Database => {
            "(f.header_magic_desc LIKE '%SQLite%' OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('db','sqlite','sqlite3','mdb','accdb','edb','evtx')))"
        }
        MagicCategory::Text => {
            "((f.has_visible_strings != 0 AND (f.header_magic_desc = '' OR f.header_magic_desc LIKE '未命中%')) OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('txt','log','csv','json','xml','ini','cfg','conf','md','html','htm','js','ts','py','ps1','reg','sh','yml','yaml')))"
        }
        MagicCategory::Other => {
            "NOT (f.header_magic_desc LIKE '%图像%' OR f.header_magic_desc LIKE '%位图%' OR f.header_magic_desc LIKE '%OLE2%' OR f.header_magic_desc LIKE '%PDF%' OR f.header_magic_desc LIKE '%压缩%' OR f.header_magic_desc LIKE '%OOXML%' OR f.header_magic_desc LIKE '%可执行%' OR f.header_magic_desc LIKE '%SQLite%' OR (f.has_visible_strings != 0 AND (f.header_magic_desc = '' OR f.header_magic_desc LIKE '未命中%')) OR (f.header_magic_desc LIKE '待按需解析%' AND LOWER(f.extension) IN ('jpg','jpeg','png','gif','bmp','webp','ico','tif','tiff','heic','svg','doc','docx','xls','xlsx','ppt','pptx','pdf','rtf','odt','ods','odp','wps','zip','rar','7z','gz','tar','bz2','xz','cab','iso','exe','dll','sys','msi','scr','com','elf','so','bat','cmd','db','sqlite','sqlite3','mdb','accdb','edb','evtx','txt','log','csv','json','xml','ini','cfg','conf','md','html','htm','js','ts','py','ps1','reg','sh','yml','yaml')))"
        }
    }
}

fn build_filter_clauses(conn: &Connection, filter: &FileQueryFilter) -> FilterSqlClauses {
    let mut join_sql = String::new();
    let mut conds = Vec::new();
    let mut params = Vec::new();

    match filter.pill {
        FileFilterPill::All => {}
        FileFilterPill::HasIocs => conds.push("f.ioc_count > 0".to_string()),
        FileFilterPill::Deleted => conds.push("f.is_deleted != 0".to_string()),
        FileFilterPill::Hidden => conds.push("f.is_hidden != 0".to_string()),
        FileFilterPill::Ads => conds.push("f.is_ads != 0".to_string()),
        FileFilterPill::SigMismatch => conds.push("f.sig_mismatch != 0".to_string()),
        FileFilterPill::Tagged => conds.push("f.tag != 0".to_string()),
    }

    if let Some(pidx) = filter.partition_index {
        conds.push("f.partition_index = ?".to_string());
        params.push(SqlValue::Integer(pidx as i64));
    }

    if let Some(dir) = filter
        .parent_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        conds.push("f.parent_dir = ?".to_string());
        params.push(SqlValue::Text(dir.to_string()));
    }

    if let Some(ext) = filter
        .extension
        .as_deref()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        conds.push("f.extension = ?".to_string());
        params.push(SqlValue::Text(ext));
    }

    if let Some(mcat) = filter.magic_category {
        conds.push(magic_category_sql_cond(mcat).to_string());
    }

    let q = filter.search_query.trim();
    if !q.is_empty() {
        let mut fts_terms = Vec::new();
        let mut short_terms = Vec::new();
        for tok in q.split_whitespace() {
            if tok.chars().count() >= 3 {
                fts_terms.push(tok);
            } else if !tok.is_empty() {
                short_terms.push(tok);
            }
        }

        if !fts_terms.is_empty() {
            join_sql.push_str(" JOIN files_fts ON files_fts.rowid = f.id");
            let match_expr = fts_terms
                .iter()
                .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
                .collect::<Vec<_>>()
                .join(" ");
            conds.push("files_fts MATCH ?".to_string());
            params.push(SqlValue::Text(match_expr));
        }

        if !short_terms.is_empty() {
            let has_searchable = files_has_column(conn, "searchable_text");
            append_short_term_like_clauses(&short_terms, has_searchable, &mut conds, &mut params);
        }
    }

    let where_sql = if conds.is_empty() {
        "1=1".to_string()
    } else {
        conds.join(" AND ")
    };

    FilterSqlClauses {
        join_sql,
        where_sql,
        params,
    }
}

fn append_anchor_clause(
    conn: &Connection,
    sort_by: FileSortBy,
    after_id: usize,
    after_sort_val: Option<&str>,
    clauses: &mut FilterSqlClauses,
) -> Result<(), String> {
    let aid = after_id as i64;
    let extra = match sort_by {
        FileSortBy::Id => {
            clauses.params.push(SqlValue::Integer(aid));
            "f.id > ?".to_string()
        }
        FileSortBy::Path => {
            let val = match after_sort_val {
                Some(v) => v.to_string(),
                None => {
                    let Some(v): Option<String> = conn
                        .query_row("SELECT path FROM files WHERE id = ?1", [aid], |r| r.get(0))
                        .optional()
                        .map_err(|e| format!("读取路径游标锚点失败: {e}"))?
                    else {
                        return Ok(());
                    };
                    v
                }
            };
            clauses.params.push(SqlValue::Text(val.clone()));
            clauses.params.push(SqlValue::Text(val));
            clauses.params.push(SqlValue::Integer(aid));
            "(f.path > ? OR (f.path = ? AND f.id > ?))".to_string()
        }
        FileSortBy::SizeDesc => {
            let val: i64 = match after_sort_val {
                Some(s) => s
                    .trim()
                    .parse::<u64>()
                    .map(|u| u.min(i64::MAX as u64) as i64)
                    .map_err(|_| format!("无效的大小游标值: {s}"))?,
                None => {
                    let Some(v): Option<i64> = conn
                        .query_row("SELECT size FROM files WHERE id = ?1", [aid], |r| r.get(0))
                        .optional()
                        .map_err(|e| format!("读取大小游标锚点失败: {e}"))?
                    else {
                        return Ok(());
                    };
                    v
                }
            };
            clauses.params.push(SqlValue::Integer(val));
            clauses.params.push(SqlValue::Integer(val));
            clauses.params.push(SqlValue::Integer(aid));
            "(f.size < ? OR (f.size = ? AND f.id > ?))".to_string()
        }
        FileSortBy::MtimeDesc => {
            let val = match after_sort_val {
                Some(v) => v.to_string(),
                None => {
                    let Some(v): Option<String> = conn
                        .query_row(
                            "SELECT mtime_utc FROM files WHERE id = ?1",
                            [aid],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| format!("读取时间游标锚点失败: {e}"))?
                    else {
                        return Ok(());
                    };
                    v
                }
            };
            clauses.params.push(SqlValue::Text(val.clone()));
            clauses.params.push(SqlValue::Text(val));
            clauses.params.push(SqlValue::Integer(aid));
            "(f.mtime_utc < ? OR (f.mtime_utc = ? AND f.id > ?))".to_string()
        }
        FileSortBy::Hierarchy => {
            let Some((pidx, pdir, fname)): Option<(i64, String, String)> = conn
                .query_row(
                    "SELECT partition_index, parent_dir, name FROM files WHERE id = ?1",
                    [aid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| format!("读取层级游标锚点失败: {e}"))?
            else {
                return Ok(());
            };
            clauses.params.push(SqlValue::Integer(pidx));
            clauses.params.push(SqlValue::Integer(pidx));
            clauses.params.push(SqlValue::Text(pdir.clone()));
            clauses.params.push(SqlValue::Text(pdir));
            clauses.params.push(SqlValue::Text(fname.clone()));
            clauses.params.push(SqlValue::Text(fname));
            clauses.params.push(SqlValue::Integer(aid));
            "(f.partition_index > ? OR (f.partition_index = ? AND (f.parent_dir > ? OR (f.parent_dir = ? AND (f.name > ? OR (f.name = ? AND f.id > ?))))))".to_string()
        }
    };

    if clauses.where_sql == "1=1" {
        clauses.where_sql = extra;
    } else {
        clauses.where_sql = format!("({}) AND {extra}", clauses.where_sql);
    }
    Ok(())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn build_fts_snippet(entry: &ForensicFileEntry) -> String {
    let base = if !entry.searchable_text.is_empty() {
        entry.searchable_text.as_str()
    } else if !entry.strings_preview.is_empty() {
        entry.strings_preview.as_str()
    } else {
        ""
    };
    let mut parts = Vec::new();
    if !base.is_empty() {
        parts.push(truncate_utf8(base, MAX_FTS_TEXT_BYTES - 1024));
    }
    if let Some(orig) = entry
        .recycle_orig_path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        parts.push(orig);
    }
    if !entry.recoverability_note.is_empty() {
        parts.push(entry.recoverability_note.as_str());
    }
    let meta_str = if entry.doc_metadata.is_empty() {
        String::new()
    } else {
        entry
            .doc_metadata
            .iter()
            .map(|kv| format!("{}: {}", kv.key, kv.value))
            .collect::<Vec<_>>()
            .join(" ")
    };
    if !meta_str.is_empty() {
        parts.push(meta_str.as_str());
    }
    let combined = parts.join(" ");
    truncate_utf8(&combined, MAX_FTS_TEXT_BYTES).to_string()
}

pub(crate) fn write_published_meta(
    conn: &Connection,
    meta: &crate::case_store::CaseMeta,
) -> Result<(), String> {
    let json = serde_json::to_string(meta).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT OR REPLACE INTO published_meta(id,json) VALUES(1,?1)",
        [json],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn file_object_key(f: &ForensicFileEntry, occurrences: &mut HashMap<String, usize>) -> String {
    // Directory remnants may share all available physical locators. Distinguish
    // repeated identical records within their partition in scan order.
    let base = serde_json::json!([
        f.part_start_sector,
        f.fs_kind,
        f.path,
        f.mft_record_num,
        f.ads_stream_name,
        f.first_sector,
        f.first_cluster,
        f.size
    ])
    .to_string();
    let ordinal = occurrences.entry(base.clone()).or_default();
    *ordinal += 1;
    format!("{base}/{ordinal}")
}

fn bind_file_identities(
    conn: &Connection,
    old_image: &str,
    image: &str,
    files: &mut [ForensicFileEntry],
    iocs: &mut [IocHitRecord],
    timeline: &mut [TimelineEvent],
) -> rusqlite::Result<()> {
    let mut occurrences = HashMap::new();
    let mut seed =
        conn.prepare("INSERT INTO file_identity(id,image,object_key,tag) VALUES(?1,?2,?3,?4)")?;
    if !conn.query_row("SELECT EXISTS(SELECT 1 FROM file_identity)", [], |r| {
        r.get::<_, bool>(0)
    })? {
        let cols = file_select_cols_on_conn(conn);
        let mut old = conn.prepare(&format!("SELECT {cols} FROM files f ORDER BY f.id"))?;
        for row in old.query_map([], row_to_file_entry)? {
            let f = row?;
            seed.execute(params![
                f.id as i64,
                old_image,
                file_object_key(&f, &mut occurrences),
                f.tag.to_index()
            ])?;
        }
        occurrences.clear();
    }
    conn.execute("UPDATE file_identity SET tag=f.tag FROM files AS f WHERE file_identity.id=f.id AND file_identity.tag<>f.tag",[])?;
    let mut max_id:usize=conn.query_row("SELECT max(coalesce((SELECT max(id) FROM file_identity),0),
        coalesce((SELECT max(file_id) FROM file_annotations),0),coalesce((SELECT max(file_id) FROM evidence_bookmarks),0))",[],|r|r.get::<_,i64>(0))? as usize;
    let old_max = max_id;
    max_id = max_id.max(files.iter().map(|f| f.id).max().unwrap_or(0));
    let mut lookup =
        conn.prepare("SELECT id,tag FROM file_identity WHERE image=?1 AND object_key=?2")?;
    let mut remap = HashMap::new();
    for f in files {
        let local = f.id;
        let key = file_object_key(f, &mut occurrences);
        if let Some((id, tag)) = lookup
            .query_row(params![image, key], |r| {
                Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize))
            })
            .optional()?
        {
            f.id = id;
            f.tag = EvidenceTag::from_index(tag);
        } else {
            if local <= old_max {
                max_id += 1;
                f.id = max_id;
            }
            seed.execute(params![f.id as i64, image, key, f.tag.to_index()])?;
        }
        remap.insert(local, f.id);
    }
    for hit in iocs {
        hit.file_id = hit.file_id.and_then(|id| remap.get(&id).copied());
    }
    for ev in timeline {
        ev.file_id = ev.file_id.and_then(|id| remap.get(&id).copied());
    }
    Ok(())
}

fn insert_files_chunks_on_conn(
    conn: &Connection,
    files: &[ForensicFileEntry],
    extra_iocs: Option<&HashMap<usize, Vec<&IocHitRecord>>>,
) -> Result<(), String> {
    for chunk in files.chunks(BATCH_COMMIT_ROWS) {
        let mut file_stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO files (
                    id, path, parent_dir, name, extension, size,
                    mtime_utc, atime_utc, ctime_utc, status_label,
                    is_deleted, is_hidden, is_ads, sig_mismatch,
                    sig_mismatch_detail, recoverability_note, physical_location,
                    header_hex_16, header_magic_desc, sha256, snippet,
                    has_visible_strings, iocs_json, ioc_count, exif_gps, tag,
                    fs_kind, part_start_sector, mft_record_num, ads_stream_name,
                    first_cluster, first_sector, partition_index, extent_blob,
                    recoverability_state, integrity_pct, timestomp_anomaly,
                    recycle_orig_path, deleted_at_utc, blake3, doc_metadata_json, md5,
                    etime_utc, searchable_text
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17,
                    ?18, ?19, ?20, ?21,
                    ?22, ?23, ?24, ?25, ?26,
                    ?27, ?28, ?29, ?30,
                    ?31, ?32, ?33, ?34,
                    ?35, ?36, ?37,
                    ?38, ?39, ?40, ?41, ?42,
                    ?43, ?44
                )",
            )
            .map_err(|e| format!("准备插入 files 语句失败: {e}"))?;

        let mut fts_stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO files_fts (rowid, file_id, path, name, snippet, ioc_text)
                 VALUES (?1, ?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| format!("准备插入 files_fts 语句失败: {e}"))?;

        for entry in chunk {
            let stored_snippet = truncate_utf8(&entry.strings_preview, MAX_SNIPPET_BYTES);
            let stored_searchable =
                truncate_utf8(&entry.searchable_text, MAX_SEARCHABLE_TEXT_DB_BYTES);
            let fts_snippet = build_fts_snippet(entry);
            let iocs_json = serde_json::to_string(&entry.iocs).unwrap_or_else(|_| "[]".to_string());
            let doc_meta_json =
                serde_json::to_string(&entry.doc_metadata).unwrap_or_else(|_| "[]".to_string());
            let extra_hits = extra_iocs.and_then(|m| m.get(&entry.id));
            let extra_count = extra_hits.map(|v| v.len()).unwrap_or(0);
            let ioc_count = entry.iocs.len().max(extra_count) as i64;

            let mut ioc_text_parts: Vec<&str> =
                entry.iocs.iter().map(|c| c.value.as_str()).collect();
            if let Some(hits) = extra_hits {
                for h in hits {
                    ioc_text_parts.push(h.value.as_str());
                }
            }
            let ioc_text_joined = ioc_text_parts.join(" ");
            let ioc_text = truncate_utf8(&ioc_text_joined, MAX_SNIPPET_BYTES);

            let id_i64 = entry.id as i64;
            let size_i64 = entry.size.min(i64::MAX as u64) as i64;

            file_stmt
                .execute(params![
                    id_i64,
                    entry.path,
                    entry.parent_dir,
                    entry.name,
                    entry.extension,
                    size_i64,
                    entry.mtime_utc,
                    entry.atime_utc,
                    entry.ctime_utc,
                    entry.status_label,
                    entry.is_deleted as i64,
                    entry.is_hidden as i64,
                    entry.is_ads as i64,
                    entry.sig_mismatch as i64,
                    entry.sig_mismatch_detail,
                    entry.recoverability_note,
                    entry.physical_location,
                    entry.header_hex_16,
                    entry.header_magic_desc,
                    entry.sha256,
                    stored_snippet,
                    entry.has_visible_strings as i64,
                    iocs_json,
                    ioc_count,
                    entry.exif_gps,
                    entry.tag.to_index(),
                    entry.fs_kind,
                    entry.part_start_sector as i64,
                    entry.mft_record_num.map(|v| v as i64),
                    entry.ads_stream_name,
                    entry.first_cluster.map(|v| v as i64),
                    entry.first_sector.map(|v| v as i64),
                    entry.partition_index as i64,
                    entry.extent_blob,
                    entry.recoverability_state,
                    entry.integrity_pct as i64,
                    entry.timestomp_anomaly,
                    entry.recycle_orig_path,
                    entry.deleted_at_utc,
                    entry.blake3,
                    doc_meta_json,
                    entry.md5,
                    entry.etime_utc,
                    stored_searchable,
                ])
                .map_err(|e| format!("插入 files 记录失败 (id={}): {e}", entry.id))?;

            fts_stmt
                .execute(params![
                    id_i64,
                    entry.path,
                    entry.name,
                    fts_snippet,
                    ioc_text
                ])
                .map_err(|e| format!("插入 files_fts 记录失败 (id={}): {e}", entry.id))?;
        }
    }
    Ok(())
}

fn insert_iocs_chunks_on_conn(conn: &Connection, iocs: &[IocHitRecord]) -> Result<(), String> {
    for chunk in iocs.chunks(BATCH_COMMIT_ROWS) {
        let mut stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO file_iocs (
                    id, file_id, category, value, value_sha256, scope,
                    rule_id, file_offset, disk_offset, validator_note
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(|e| format!("准备插入 file_iocs 语句失败: {e}"))?;
        for hit in chunk {
            stmt.execute(params![
                hit.id as i64,
                hit.file_id.map(|v| v as i64),
                hit.category,
                hit.value,
                hit.value_sha256,
                ioc_scope_to_str(hit.scope),
                hit.rule_id,
                hit.file_offset as i64,
                hit.disk_offset.map(|v| v as i64),
                hit.validator_note
            ])
            .map_err(|e| format!("插入 file_iocs 失败 (id={}): {e}", hit.id))?;
        }
    }
    Ok(())
}

fn insert_carved_chunks_on_conn(conn: &Connection, carved: &[CarvedHit]) -> Result<(), String> {
    for chunk in carved.chunks(BATCH_COMMIT_ROWS) {
        let mut stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO carved_hits (
                    id, signature_kind, disk_offset, sector, estimated_size,
                    completeness, sha256, blake3, partition_index, note
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(|e| format!("准备插入 carved_hits 语句失败: {e}"))?;
        for hit in chunk {
            stmt.execute(params![
                hit.id as i64,
                hit.signature_kind,
                hit.disk_offset as i64,
                hit.sector as i64,
                hit.estimated_size as i64,
                hit.completeness,
                hit.sha256,
                hit.blake3,
                hit.partition_index.map(|v| v as i64),
                hit.note
            ])
            .map_err(|e| format!("插入 carved_hits 失败 (id={}): {e}", hit.id))?;
        }
    }
    Ok(())
}

fn insert_timeline_chunks_on_conn(
    conn: &Connection,
    timeline: &[TimelineEvent],
) -> Result<(), String> {
    for chunk in timeline.chunks(BATCH_COMMIT_ROWS) {
        let mut stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO timeline_events (
                    id, timestamp_utc, epoch_millis, source, macb_flags,
                    file_id, partition_index, path_or_subject, event_type,
                    detail, physical_location, is_timestomp_suspect
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .map_err(|e| format!("准备插入 timeline_events 语句失败: {e}"))?;
        let mut fts_stmt = conn
            .prepare(
                "INSERT OR REPLACE INTO timeline_fts (
                    rowid, path_or_subject, event_type, detail, physical_location, macb_flags
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .map_err(|e| format!("准备插入 timeline_fts 语句失败: {e}"))?;
        for ev in chunk {
            let id_i64 = ev.id as i64;
            stmt.execute(params![
                id_i64,
                ev.timestamp_utc,
                ev.epoch_millis,
                timeline_source_to_str(ev.source),
                ev.macb_flags,
                ev.file_id.map(|v| v as i64),
                ev.partition_index.map(|v| v as i64),
                ev.path_or_subject,
                ev.event_type,
                ev.detail,
                ev.physical_location,
                ev.is_timestomp_suspect as i64
            ])
            .map_err(|e| format!("插入 timeline_events 失败 (id={}): {e}", ev.id))?;
            fts_stmt
                .execute(params![
                    id_i64,
                    ev.path_or_subject,
                    ev.event_type,
                    ev.detail,
                    ev.physical_location,
                    ev.macb_flags
                ])
                .map_err(|e| format!("插入 timeline_fts 失败 (id={}): {e}", ev.id))?;
        }
    }
    Ok(())
}

fn synthesize_ioc_records_from_files(files: &[ForensicFileEntry]) -> Vec<IocHitRecord> {
    let mut out = Vec::new();
    let mut next_id = 1u64;
    for f in files {
        let text_src = if !f.searchable_text.is_empty() {
            f.searchable_text.as_str()
        } else {
            f.strings_preview.as_str()
        };
        for clue in &f.iocs {
            let val_hash = hex::encode(Sha256::digest(clue.value.as_bytes()));
            let file_offset =
                crate::locate_clue_offset_in_bytes(text_src.as_bytes(), &clue.value);
            out.push(IocHitRecord {
                id: next_id,
                file_id: Some(f.id),
                category: clue.category.clone(),
                value: clue.value.clone(),
                value_sha256: val_hash,
                scope: classify_ioc_scope(&clue.category, &clue.value),
                rule_id: None,
                file_offset,
                disk_offset: f
                    .first_sector
                    .map(|s| s.saturating_mul(512).saturating_add(file_offset)),
                validator_note: "extracted".to_string(),
            });
            next_id += 1;
        }
    }
    out
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || a == 127
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || a >= 224
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_ipv4(v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
}

fn classify_ioc_scope(category: &str, value: &str) -> IocScope {
    let cat = category.trim();
    let val = value.trim();
    if cat == "IP" {
        let host = if val.starts_with('[') {
            val.trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or(val)
        } else if val.matches(':').count() == 1 {
            val.split(':').next().unwrap_or(val)
        } else {
            val
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            let non_pub = match ip {
                IpAddr::V4(v4) => is_non_public_ipv4(v4),
                IpAddr::V6(v6) => is_non_public_ipv6(v6),
            };
            return if non_pub {
                IocScope::PrivateOrReserved
            } else {
                IocScope::PublicRoutable
            };
        }
        return IocScope::Unknown;
    }
    if cat == "URL" {
        let after_scheme = val
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(val);
        let host_port = after_scheme.split('/').next().unwrap_or(after_scheme);
        let host = host_port
            .split('@')
            .last()
            .unwrap_or(host_port)
            .split(':')
            .next()
            .unwrap_or(host_port)
            .to_ascii_lowercase();
        if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
            return IocScope::PrivateOrReserved;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let non_pub = match ip {
                IpAddr::V4(v4) => is_non_public_ipv4(v4),
                IpAddr::V6(v6) => is_non_public_ipv6(v6),
            };
            return if non_pub {
                IocScope::PrivateOrReserved
            } else {
                IocScope::PublicRoutable
            };
        }
        return if host.contains('.') {
            IocScope::PublicRoutable
        } else {
            IocScope::LocalArtifact
        };
    }
    IocScope::LocalArtifact
}

fn ioc_scope_to_str(scope: IocScope) -> &'static str {
    match scope {
        IocScope::PublicRoutable => "PublicRoutable",
        IocScope::PrivateOrReserved => "PrivateOrReserved",
        IocScope::LocalArtifact => "LocalArtifact",
        IocScope::Unknown => "Unknown",
    }
}

fn ioc_scope_from_str(s: &str) -> IocScope {
    match s {
        "PublicRoutable" => IocScope::PublicRoutable,
        "PrivateOrReserved" => IocScope::PrivateOrReserved,
        "LocalArtifact" => IocScope::LocalArtifact,
        _ => IocScope::Unknown,
    }
}

fn timeline_source_to_str(src: TimelineSource) -> &'static str {
    match src {
        TimelineSource::FilesystemMacb => "FilesystemMacb",
        TimelineSource::NtfsUsnJournal => "NtfsUsnJournal",
        TimelineSource::NtfsLogFile => "NtfsLogFile",
        TimelineSource::RecycleBin => "RecycleBin",
        TimelineSource::RegistryHive => "RegistryHive",
        TimelineSource::WindowsEvtx => "WindowsEvtx",
        TimelineSource::LinuxLog => "LinuxLog",
        TimelineSource::ExifMetadata => "ExifMetadata",
        TimelineSource::BrowserHistory => "BrowserHistory",
        TimelineSource::WindowsLnk => "WindowsLnk",
        TimelineSource::WindowsPrefetch => "WindowsPrefetch",
    }
}

fn timeline_source_from_str(s: &str) -> TimelineSource {
    match s {
        "FilesystemMacb" => TimelineSource::FilesystemMacb,
        "NtfsUsnJournal" => TimelineSource::NtfsUsnJournal,
        "NtfsLogFile" => TimelineSource::NtfsLogFile,
        "RecycleBin" => TimelineSource::RecycleBin,
        "RegistryHive" => TimelineSource::RegistryHive,
        "WindowsEvtx" => TimelineSource::WindowsEvtx,
        "LinuxLog" => TimelineSource::LinuxLog,
        "ExifMetadata" => TimelineSource::ExifMetadata,
        "BrowserHistory" => TimelineSource::BrowserHistory,
        "WindowsLnk" => TimelineSource::WindowsLnk,
        "WindowsPrefetch" => TimelineSource::WindowsPrefetch,
        _ => TimelineSource::FilesystemMacb,
    }
}

fn causal_edge_kind_to_str(kind: CausalEdgeKind) -> &'static str {
    match kind {
        CausalEdgeKind::DerivedFrom => "DerivedFrom",
        CausalEdgeKind::CarvedFrom => "CarvedFrom",
        CausalEdgeKind::Corroborates => "Corroborates",
        CausalEdgeKind::TimestompContradicts => "TimestompContradicts",
    }
}

fn causal_edge_kind_from_str(s: &str) -> CausalEdgeKind {
    match s {
        "DerivedFrom" => CausalEdgeKind::DerivedFrom,
        "CarvedFrom" => CausalEdgeKind::CarvedFrom,
        "Corroborates" => CausalEdgeKind::Corroborates,
        "TimestompContradicts" => CausalEdgeKind::TimestompContradicts,
        _ => CausalEdgeKind::Corroborates,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SPARSE_EXTENT_DISK_OFFSET;
    use crate::types::{encode_extents, ContainerInfo};
    use tempfile::TempDir;

    struct MemBlockDevice {
        data: Vec<u8>,
        info: ContainerInfo,
    }

    impl MemBlockDevice {
        fn new(data: Vec<u8>) -> Self {
            let len = data.len() as u64;
            Self {
                data,
                info: ContainerInfo {
                    format_name: "RAW (.dd)".to_string(),
                    logical_size: len,
                    logical_sector_size: 512,
                    ..Default::default()
                },
            }
        }
    }

    impl VirtualBlockDevice for MemBlockDevice {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }

        fn container_info(&self) -> &ContainerInfo {
            &self.info
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            let off = offset as usize;
            if off >= self.data.len() {
                return Ok(0);
            }
            let avail = (self.data.len() - off).min(buf.len());
            buf[..avail].copy_from_slice(&self.data[off..off + avail]);
            Ok(avail)
        }
    }

    fn dummy_volume(dbr: u64) -> VolumeAnalysis {
        VolumeAnalysis {
            container: ContainerInfo {
                format_name: "Fixed VHD".to_string(),
                logical_size: 1024 * 1024,
                logical_sector_size: 512,
                ..Default::default()
            },
            sector0_sig_wiped: false,
            empty_volume_detected: false,
            has_boot_anomaly: false,
            anomaly_message: String::new(),
            partitions: Vec::new(),
            candidate_dbrs: Vec::new(),
            active_dbr_sector: dbr,
            bpb: None,
            sector_segments: Vec::new(),
            struct_params: Vec::new(),
            tsk_status: "Pure Rust".to_string(),
        }
    }

    fn sample_entry(id: usize, name: &str, parent: &str, ext: &str, size: u64) -> ForensicFileEntry {
        ForensicFileEntry {
            id,
            path: if parent == "/" {
                format!("/{name}")
            } else {
                format!("{parent}/{name}")
            },
            parent_dir: parent.to_string(),
            name: name.to_string(),
            extension: ext.to_string(),
            size,
            mtime_utc: format!("2026-11-18 10:00:{:02}", id % 60),
            atime_utc: "2026-11-18 10:00:00".to_string(),
            ctime_utc: "2026-11-18 10:00:00".to_string(),
            status_label: "正常".to_string(),
            sha256: format!("{:064x}", id),
            hex_preview: "SHOULD_NOT_BE_STORED_IN_DB".repeat(100),
            searchable_text: "LARGE_SEARCH_BLOB_OMITTED_FROM_FILES_TABLE".repeat(200),
            ..Default::default()
        }
    }

    #[test]
    fn report_counts_full_dataset_before_limiting_display() {
        let temp = TempDir::new().unwrap();
        let case = crate::case_store::create_case(temp.path(), "report", "tester").unwrap();
        let dir = Path::new(&case.case_dir);
        let store = CaseSqliteStore::open_or_create(dir).unwrap();
        let files: Vec<_> = (1..=5002)
            .map(|id| ForensicFileEntry {
                id,
                path: format!("/file-{id}"),
                tag: if id <= 501 {
                    EvidenceTag::Notable
                } else {
                    EvidenceTag::None
                },
                exif_gps: (id == 5001).then(|| "12.3,45.6".to_owned()),
                timestomp_anomaly: (id == 5002).then(|| "timestamp mismatch".to_owned()),
                ..Default::default()
            })
            .collect();
        store.insert_files_batch(&files).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "WITH RECURSIVE n(v) AS (VALUES(1) UNION ALL SELECT v+1 FROM n WHERE v<5040)
             INSERT INTO timeline_events(id,timestamp_utc,epoch_millis,source,macb_flags,
                 path_or_subject,event_type,detail,physical_location,is_timestomp_suspect)
             SELECT v,'',60000*min(v,5001),'SI','','','','','',0 FROM n;",
            )
            .unwrap();
        let report = crate::md_reporter::generate_case_report(dir, true).unwrap();
        for expected in [
            "`/file-501`",
            "`/file-5001`",
            "`/file-5002`",
            "**5040** 条时间线事件",
            "40 条事件",
        ] {
            assert!(report.contains(expected), "missing {expected}");
        }
        store
            .conn
            .lock()
            .unwrap()
            .execute("UPDATE files SET tag=1", [])
            .unwrap();
        let report = crate::md_reporter::generate_case_report(dir, true).unwrap();
        assert!(report.contains("重点异常文件共 5002 条"));
        assert!(report.contains("省略 3002 条"));
    }

    #[test]
    fn report_notable_files_excludes_os_noise_and_prioritizes_forensic_items() {
        let temp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(temp.path()).unwrap();

        let mut win_hidden = sample_entry(1, "cache.dat", "/Windows/System32", "dat", 100);
        win_hidden.is_hidden = true;
        win_hidden.timestomp_anomaly = Some("$SI < $FN".to_string());

        let mut appdata_hidden =
            sample_entry(2, "prefs.json", "/Users/Alice/AppData/Local/App", "json", 200);
        appdata_hidden.is_hidden = true;
        appdata_hidden.timestomp_anomaly = Some("$SI < $FN".to_string());

        let mut wof_ads = sample_entry(3, "notepad.exe:WofCompressedData", "/Windows/System32", "wof", 300);
        wof_ads.is_ads = true;
        wof_ads.ads_stream_name = Some("WofCompressedData".to_string());

        let mut user_deleted = sample_entry(4, "secret.zip", "/Users/Alice/Documents", "zip", 400);
        user_deleted.is_deleted = true;

        let mut zone_ads = sample_entry(5, "payload.zip:Zone.Identifier", "/Users/Alice/Downloads", "identifier", 120);
        zone_ads.is_ads = true;
        zone_ads.ads_stream_name = Some("Zone.Identifier".to_string());

        let mut tagged_item = sample_entry(6, "evidence.txt", "/Users/Alice/Desktop", "txt", 80);
        tagged_item.tag = EvidenceTag::Notable;

        store
            .insert_files_batch(&[
                win_hidden,
                appdata_hidden,
                wof_ads,
                user_deleted,
                zone_ads,
                tagged_item,
            ])
            .unwrap();

        let (total, files, _) = store.report_notable_files().unwrap();
        assert_eq!(total, 3);
        let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/Users/Alice/Desktop/evidence.txt",
                "/Users/Alice/Documents/secret.zip",
                "/Users/Alice/Downloads/payload.zip:Zone.Identifier",
            ]
        );
    }

    #[test]
    fn pragmas_fts5_cursor_annotations_and_window_reads_work() {
        let tmp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();

        // Verify pragmas
        {
            let conn = store.conn.lock().unwrap();
            let jm: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0)).unwrap();
            let ps: i64 = conn.query_row("PRAGMA page_size;", [], |r| r.get(0)).unwrap();
            let cs: i64 = conn.query_row("PRAGMA cache_size;", [], |r| r.get(0)).unwrap();
            let fk: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0)).unwrap();
            assert_eq!(jm.to_ascii_lowercase(), "wal");
            assert_eq!(ps, 8192);
            assert_eq!(cs, -32768);
            assert_eq!(fk, 1);
        }

        let mut f1 = sample_entry(1, "三刀.txt", "/evidence", "txt", 100);
        f1.is_deleted = true;
        f1.is_hidden = true;
        f1.strings_preview = "吉丽丽 联系人 13880425021".to_string();
        f1.iocs = vec![IocClue {
            category: "IP".to_string(),
            value: "198.51.100.42".to_string(),
        }];

        let mut f2 = sample_entry(2, "cover.txt:secret.txt", "/evidence", "txt", 2500);
        f2.is_ads = true;
        f2.sig_mismatch = true;
        f2.tag = EvidenceTag::Notable;
        f2.iocs = vec![IocClue {
            category: "IP".to_string(),
            value: "192.168.56.102".to_string(),
        }];

        let mut f3 = sample_entry(3, "report.pdf", "/docs", "pdf", 5000);
        f3.strings_preview = "财务审计报告 2026".to_string();

        let carved = vec![CarvedHit {
            id: 1,
            signature_kind: "OLE2".to_string(),
            disk_offset: 65536,
            sector: 128,
            estimated_size: 4096,
            completeness: "Intact".to_string(),
            sha256: Some("aa".repeat(32)),
            blake3: None,
            partition_index: Some(0),
            note: "recovered".to_string(),
        }];
        let timeline = vec![TimelineEvent {
            id: 1,
            timestamp_utc: "2026-11-18 10:00:00".to_string(),
            epoch_millis: 1_794_996_000_000,
            source: TimelineSource::FilesystemMacb,
            macb_flags: "M...".to_string(),
            file_id: Some(1),
            partition_index: Some(0),
            path_or_subject: "/evidence/三刀.txt".to_string(),
            event_type: "MODIFIED".to_string(),
            detail: "mtime".to_string(),
            physical_location: "MFT #39".to_string(),
            is_timestomp_suspect: true,
        }];

        let epoch1 = store
            .replace_case_index(128, &dummy_volume(128), &[f1, f2, f3], &[], &carved, &timeline)
            .unwrap();
        assert_eq!(epoch1, 1);

        let counts = store.get_filter_counts().unwrap();
        assert_eq!(counts.all, 3);
        assert_eq!(counts.has_iocs, 2);
        assert_eq!(counts.deleted, 1);
        assert_eq!(counts.hidden, 1);
        assert_eq!(counts.ads, 1);
        assert_eq!(counts.sig_mismatch, 1);
        assert_eq!(counts.tagged, 1);

        let (dirs, exts) = store.list_distinct_dirs_and_exts().unwrap();
        assert_eq!(dirs, vec!["/docs", "/evidence"]);
        assert_eq!(exts, vec!["pdf", "txt"]);

        // CJK >= 3 chars (FTS5 trigram) and < 3 chars (LIKE fallback)
        let fts_cjk = store
            .query_files_page(
                &FileQueryFilter {
                    search_query: "三刀.txt".to_string(),
                    ..Default::default()
                },
                0,
                10,
                None,
            )
            .unwrap();
        assert_eq!(fts_cjk.len(), 1);
        assert_eq!(fts_cjk[0].id, 1);
        // Ensure hex_preview was omitted while searchable_text IS persisted
        assert!(fts_cjk[0].hex_preview.is_empty());
        assert!(!fts_cjk[0].searchable_text.is_empty());

        let short_cjk = store
            .query_files_page(
                &FileQueryFilter {
                    search_query: "三刀".to_string(),
                    ..Default::default()
                },
                0,
                10,
                None,
            )
            .unwrap();
        assert_eq!(short_cjk.len(), 1);
        assert_eq!(short_cjk[0].id, 1);

        // Cursor pagination sorted by SizeDesc
        let size_filter = FileQueryFilter {
            sort_by: FileSortBy::SizeDesc,
            ..Default::default()
        };
        let (p1, more1) = store.query_files_cursor(&size_filter, None, None, 2).unwrap();
        assert!(more1);
        assert_eq!(p1.iter().map(|f| f.id).collect::<Vec<_>>(), vec![3, 2]);
        let last_sz = p1[1].size.to_string();
        let (p2, more2) = store
            .query_files_cursor(&size_filter, Some(p1[1].id), Some(&last_sz), 2)
            .unwrap();
        assert!(!more2);
        assert_eq!(p2.iter().map(|f| f.id).collect::<Vec<_>>(), vec![1]);

        // Public IOC filter
        let pub_iocs = store.query_iocs(Some("IP"), true, 0, 10).unwrap();
        assert_eq!(pub_iocs.len(), 1);
        assert_eq!(pub_iocs[0].value, "198.51.100.42");

        // Append-only annotations + tag sync
        let ann = store
            .append_file_annotation(1, EvidenceTag::FollowUp, "核实三刀联系人", "investigator")
            .unwrap();
        assert_eq!(ann.file_id, 1);
        assert_eq!(store.get_file_by_id(1).unwrap().unwrap().tag, EvidenceTag::FollowUp);
        assert_eq!(store.list_file_annotations(1).unwrap().len(), 1);

        // Carved & timeline & volume & epoch
        assert_eq!(store.query_carved_hits(0, 10).unwrap().len(), 1);
        assert_eq!(store.query_timeline_events(0, 10).unwrap().len(), 1);
        assert_eq!(store.snapshot_epoch().unwrap(), 1);
        assert_eq!(store.bump_snapshot_epoch().unwrap(), 2);
        assert_eq!(store.load_volume_state().unwrap().unwrap().1, 2);

        // Interrupt handle & dedicated read connection
        let rconn = store.open_read_connection().unwrap();
        let _ih = rconn.get_interrupt_handle();
        let _primary_ih = store.get_interrupt_handle().unwrap();
        assert_eq!(query_files_count_on_conn(&rconn, &FileQueryFilter::default()).unwrap(), 3);

        // Fragmented + sparse extent_blob window read
        let mut disk = vec![0u8; 4096];
        disk[100..110].copy_from_slice(b"0123456789");
        disk[500..510].copy_from_slice(b"ABCDEFGHIJ");
        let dev = MemBlockDevice::new(disk);
        let blob = encode_extents(&[
            (0, 100, 10),
            (10, SPARSE_EXTENT_DISK_OFFSET, 5),
            (15, 500, 10),
        ]);
        let mut fragmented = sample_entry(99, "frag.bin", "/", "bin", 25);
        fragmented.extent_blob = blob;

        let win = read_entry_window(&dev, &fragmented, 5, 15).unwrap();
        assert_eq!(&win, b"56789\x00\x00\x00\x00\x00ABCDE");
    }

    #[test]
    fn batch_insert_50k_rows_keeps_search_and_anchor_fast() {
        let tmp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();

        let mut batch = Vec::with_capacity(50_000);
        for i in 1..=50_000usize {
            let mut e = sample_entry(i, &format!("doc_{i:06}.txt"), "/bulk", "txt", i as u64);
            if i == 42_123 {
                e.name = "needle_证据核心_42123.txt".to_string();
                e.path = "/bulk/needle_证据核心_42123.txt".to_string();
            }
            batch.push(e);
        }
        store.insert_files_batch(&batch).unwrap();

        let total = store.query_files_count(&FileQueryFilter::default()).unwrap();
        assert_eq!(total, 50_000);

        let page = store
            .query_files_page(&FileQueryFilter::default(), 100, 128, Some(40_000))
            .unwrap();
        assert_eq!(page.len(), 128);
        assert_eq!(page[0].id, 40_101);

        let hits = store
            .query_files_page(
                &FileQueryFilter {
                    search_query: "证据核心".to_string(),
                    ..Default::default()
                },
                0,
                10,
                None,
            )
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, 42_123);
    }

    #[test]
    fn hierarchy_sort_partition_filter_and_dir_tree_work() {
        let tmp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();

        let mut p1_root = sample_entry(1, "root_img.png", "/", "png", 1024);
        p1_root.partition_index = 1;
        p1_root.fs_kind = "FAT32".to_string();
        p1_root.part_start_sector = 128;

        let mut p1_doc = sample_entry(2, "b.doc", "/素材", "doc", 4096);
        p1_doc.partition_index = 1;
        p1_doc.fs_kind = "FAT32".to_string();
        p1_doc.part_start_sector = 128;
        p1_doc.is_hidden = true;

        let mut p1_tmp = sample_entry(5, "a.tmp", "/素材", "tmp", 4096);
        p1_tmp.partition_index = 1;
        p1_tmp.fs_kind = "FAT32".to_string();
        p1_tmp.part_start_sector = 128;
        p1_tmp.is_deleted = true;

        let mut p2_recycle = sample_entry(
            3,
            "$RFARRUB.jpg",
            "/$RECYCLE.BIN/S-1-5-21-1002",
            "jpg",
            19124,
        );
        p2_recycle.partition_index = 2;
        p2_recycle.fs_kind = "NTFS".to_string();
        p2_recycle.part_start_sector = 409728;

        let mut p2_root = sample_entry(4, "三刀.txt", "/", "txt", 268);
        p2_root.partition_index = 2;
        p2_root.fs_kind = "NTFS".to_string();
        p2_root.part_start_sector = 409728;
        p2_root.is_deleted = true;

        let mut p1_desktop = sample_entry(6, "desktop.ini", "/", "ini", 282);
        p1_desktop.partition_index = 1;
        p1_desktop.fs_kind = "FAT32".to_string();
        p1_desktop.part_start_sector = 128;
        p1_desktop.is_hidden = true;

        store
            .replace_case_index(
                128,
                &dummy_volume(128),
                &[p1_root, p1_doc, p2_recycle, p2_root, p1_tmp, p1_desktop],
                &[],
                &[],
                &[],
            )
            .unwrap();

        // Partition + directory tree aggregation
        let tree = store.list_partition_dir_tree().unwrap();
        assert_eq!(tree.len(), 4);
        assert_eq!((tree[0].partition_index, tree[0].parent_dir.as_str(), tree[0].file_count, tree[0].anomaly_count), (1, "/", 2, 0));
        assert_eq!((tree[1].partition_index, tree[1].parent_dir.as_str(), tree[1].file_count, tree[1].anomaly_count), (1, "/素材", 2, 2));
        assert_eq!((tree[2].partition_index, tree[2].parent_dir.as_str(), tree[2].file_count, tree[2].anomaly_count), (2, "/", 1, 1));
        assert_eq!((tree[3].partition_index, tree[3].parent_dir.as_str(), tree[3].file_count, tree[3].anomaly_count), (2, "/$RECYCLE.BIN/S-1-5-21-1002", 1, 1));

        // Hierarchical sort groups P1 / before P1 /素材 (a.tmp then b.doc), then P2 / before P2 /$RECYCLE.BIN
        let hier_filter = FileQueryFilter {
            sort_by: FileSortBy::Hierarchy,
            ..Default::default()
        };
        let all_hier = store.query_files_page(&hier_filter, 0, 10, None).unwrap();
        assert_eq!(
            all_hier.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec![6, 1, 5, 2, 4, 3]
        );

        // Anchor & cursor pagination under FileSortBy::Hierarchy
        let anchored = store
            .query_files_page(&hier_filter, 1, 10, Some(5))
            .unwrap();
        assert_eq!(anchored.iter().map(|f| f.id).collect::<Vec<_>>(), vec![4, 3]);
        let (c1, has_more) = store
            .query_files_cursor(&hier_filter, Some(5), None, 2)
            .unwrap();
        assert!(has_more);
        assert_eq!(c1.iter().map(|f| f.id).collect::<Vec<_>>(), vec![2, 4]);

        // Partition filter isolates partition 2 even when dir="/"
        let p2_filter = FileQueryFilter {
            partition_index: Some(2),
            parent_dir: Some("/".to_string()),
            sort_by: FileSortBy::Hierarchy,
            ..Default::default()
        };
        let p2_rows = store.query_files_page(&p2_filter, 0, 10, None).unwrap();
        assert_eq!(p2_rows.len(), 1);
        assert_eq!(p2_rows[0].id, 4);
    }

    #[test]
    fn contentless_fts5_timeline_fts_capped_count_and_rule_scan_beyond_5000() {
        use crate::rules_engine::RulesEngine;
        use crate::types::{IocHitRecord, IocScope, TimelineEvent, TimelineSource};

        let tmp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();

        // 5,200 files (> old 5,000 cap!) with target snippet at file #5,150
        let mut files = Vec::with_capacity(5_200);
        for i in 1..=5_200usize {
            let mut e = sample_entry(i, &format!("f_{i:05}.txt"), "/bulk", "txt", i as u64);
            if i == 5_150 {
                e.strings_preview = "secret_token_beyond_5k=ALPHA9988".to_string();
                e.searchable_text = e.strings_preview.clone();
            }
            files.push(e);
        }
        let mut tl_events = Vec::with_capacity(600);
        for i in 1..=600u64 {
            tl_events.push(TimelineEvent {
                id: i,
                timestamp_utc: format!("2025-05-01 00:{:02}:{:02} UTC", (i / 60) % 60, i % 60),
                epoch_millis: 1_746_057_600_000 + (i as i64) * 1000,
                source: if i % 2 == 0 {
                    TimelineSource::FilesystemMacb
                } else {
                    TimelineSource::WindowsEvtx
                },
                macb_flags: "M...".to_string(),
                file_id: Some(i as usize),
                partition_index: Some(1),
                path_or_subject: if i == 444 {
                    "/users/admin/特殊事件_powershell_exfil.ps1".to_string()
                } else {
                    format!("/bulk/event_{i}.log")
                },
                event_type: "WRITE".to_string(),
                detail: if i == 444 {
                    "检测到异常外传载荷".to_string()
                } else {
                    "routine".to_string()
                },
                physical_location: "sec#10".to_string(),
                is_timestomp_suspect: i == 444,
            });
        }
        store
            .replace_case_index(128, &dummy_volume(128), &files, &[], &[], &tl_events)
            .unwrap();

        let conn = open_read_connection_at(tmp.path()).unwrap();

        // 1. Capped count works accurately on both capped and exact cases
        let (c_cap, is_cap) =
            query_files_count_capped_on_conn(&conn, &FileQueryFilter::default(), 1_000).unwrap();
        assert_eq!((c_cap, is_cap), (1_000, true));
        let (c_exact, is_cap2) =
            query_files_count_capped_on_conn(&conn, &FileQueryFilter::default(), 10_000).unwrap();
        assert_eq!((c_exact, is_cap2), (5_200, false));

        // 2. Multi-chunk batch ID lookup (>500 IDs) preserves exact caller order
        let want_ids: Vec<u32> = (1..=650u32).rev().collect();
        let fetched_rows = query_file_list_rows_by_ids_on_conn(&conn, &want_ids).unwrap();
        assert_eq!(fetched_rows.len(), 650);
        assert_eq!(
            fetched_rows.iter().map(|r| r.id as u32).collect::<Vec<_>>(),
            want_ids
        );

        // 3. Shared parallel streaming scan_case_files_with_rules finds hit at row #5,150 in strings_preview!
        let engine = RulesEngine::new_default();
        engine
            .reload_toml(
                r#"
[[rules]]
id = "beyond_5k"
category = "KeywordHit"
pattern = "ALPHA9988"
case_insensitive = false
note = "hit beyond 5000"
"#,
            )
            .unwrap();
        let (scanned, hits) = crate::scan_case_files_with_rules(
            tmp.path(),
            &engine,
            None,
            true,
            false,
            None,
            2000,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(scanned, 5_200);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].file_id, Some(5_150));

        // 4. Contentless-delete files_fts refresh after append_custom_iocs_and_refresh_files
        let custom_hit = IocHitRecord {
            id: 0,
            file_id: Some(10),
            category: "KeywordHit".to_string(),
            value: "自定义情报标志XYZ".to_string(),
            value_sha256: "abc".to_string(),
            scope: IocScope::LocalArtifact,
            rule_id: Some("toml.test".to_string()),
            file_offset: 0,
            disk_offset: None,
            validator_note: "test".to_string(),
        };
        let persisted = store.append_custom_iocs_and_refresh_files(&[custom_hit]).unwrap();
        assert_eq!(persisted, 1);
        let fts_hits = store
            .query_files_page(
                &FileQueryFilter {
                    search_query: "自定义情报标志".to_string(),
                    ..Default::default()
                },
                0,
                10,
                None,
            )
            .unwrap();
        assert_eq!(fts_hits.len(), 1);
        assert_eq!(fts_hits[0].id, 10);

        // 5. timeline_fts accelerated >=3-char search + <3-char LIKE fallback + capped count + anchor
        let tl_fts_filter = TimelineQueryFilter {
            search_query: "powershell_exfil".to_string(),
            ..Default::default()
        };
        let tl_hits = query_timeline_filtered_on_conn(&conn, &tl_fts_filter, 0, 10, None).unwrap();
        assert_eq!(tl_hits.len(), 1);
        assert_eq!(tl_hits[0].id, 444);
        assert_eq!(query_timeline_count_on_conn(&conn, &tl_fts_filter).unwrap(), 1);

        let tl_short_filter = TimelineQueryFilter {
            search_query: "外传".to_string(),
            ..Default::default()
        };
        let tl_short = query_timeline_filtered_on_conn(&conn, &tl_short_filter, 0, 10, None).unwrap();
        assert_eq!(tl_short.len(), 1);
        assert_eq!(tl_short[0].id, 444);

        let (tl_cap, tl_is_cap) =
            query_timeline_count_capped_on_conn(&conn, &TimelineQueryFilter::default(), 200)
                .unwrap();
        assert_eq!((tl_cap, tl_is_cap), (200, true));
        let anc = query_timeline_anchor_on_conn(&conn, &TimelineQueryFilter::default(), 99, None)
            .unwrap()
            .expect("expected anchor at row 99");
        let after_anc = query_timeline_filtered_on_conn(
            &conn,
            &TimelineQueryFilter::default(),
            0,
            5,
            Some(anc),
        )
        .unwrap();
        assert_eq!(after_anc.len(), 5);
        assert_eq!(after_anc[0].id, 101);

        // 6. Contentless-delete detach_source cleanly clears both FTS tables
        drop(conn);
        let dummy_meta = crate::case_store::CaseMeta {
            case_id: "001".to_string(),
            case_seq: 1,
            case_name: "001-test".to_string(),
            target_object: "test".to_string(),
            actor: "tester".to_string(),
            created_at_utc: "2025-05-01 00:00:00 UTC".to_string(),
            case_dir: tmp.path().to_string_lossy().to_string(),
            source_image: None,
            active_dbr_sector: None,
            exported_files: Vec::new(),
        };
        store.detach_source("dummy", &dummy_meta).unwrap();
        assert_eq!(store.query_files_count(&FileQueryFilter::default()).unwrap(), 0);
        assert_eq!(
            store
                .query_timeline_filtered(None, None, None, "", false, 0, 10)
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn etime_and_searchable_text_persist_and_short_like_searches_body() {
        let tmp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();

        let mut entry = sample_entry(1, "secret_doc.doc", "/材料", "doc", 8192);
        entry.etime_utc = "2024-05-02 09:15:30".to_string();
        entry.strings_preview = "header preview only".to_string();
        entry.searchable_text = "正文深层内容：三刀加密密件清单".to_string();

        store
            .replace_case_index(128, &dummy_volume(128), &[entry], &[], &[], &[])
            .unwrap();

        let loaded = store.get_file_by_id(1).unwrap().unwrap();
        assert_eq!(loaded.etime_utc, "2024-05-02 09:15:30");
        assert_eq!(loaded.searchable_text, "正文深层内容：三刀加密密件清单");

        // Read-only connection also projects etime_utc and searchable_text
        let ro_conn = open_read_connection_at(tmp.path()).unwrap();
        let ro_rows =
            query_files_page_on_conn(&ro_conn, &FileQueryFilter::default(), 0, 10, None).unwrap();
        assert_eq!(ro_rows.len(), 1);
        assert_eq!(ro_rows[0].etime_utc, "2024-05-02 09:15:30");
        assert_eq!(ro_rows[0].searchable_text, "正文深层内容：三刀加密密件清单");

        // <3-char term present ONLY in searchable_text must match both page query & Stage 2 query
        let short_filter = FileQueryFilter {
            search_query: "密件".to_string(),
            ..Default::default()
        };
        let short_hits = store.query_files_page(&short_filter, 0, 10, None).unwrap();
        assert_eq!(short_hits.len(), 1);
        assert_eq!(short_hits[0].id, 1);

        let stage2_ids = query_stage2_body_match_ids_on_conn(&ro_conn, &short_filter, 10).unwrap();
        assert_eq!(stage2_ids, vec![1]);
    }
}

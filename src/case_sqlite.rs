//! SQLite WAL + FTS5 incremental out-of-core case index (`case_index.db`).
//!
//! Keeps memory usage bounded (`cache_size = -32768` ~ 32 MiB) at 1M+ rows by omitting
//! 20 KiB `hex_preview` and 256 KiB `searchable_text` blobs from the `files` table and
//! loading arbitrary file byte windows on demand via `read_entry_window`.

use crate::types::{
    decode_extents, ByteSectorAnchor, CarvedHit, CausalEdgeKind, EvidenceBookmark, EvidenceEdge,
    EvidenceTag, FileAnnotation, ForensicFileEntry, IocClue, IocHitRecord, IocScope,
    TimelineEvent, TimelineSource, VirtualBlockDevice, VolumeAnalysis, SPARSE_EXTENT_DISK_OFFSET,
};
use chrono::Utc;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, InterruptHandle, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const BATCH_COMMIT_ROWS: usize = 10_000;
const MAX_SNIPPET_BYTES: usize = 2048;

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
}

impl FileSortBy {
    pub fn from_str_opt(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "path" => Self::Path,
            "size_desc" | "sizedesc" => Self::SizeDesc,
            "mtime_desc" | "mtimedesc" => Self::MtimeDesc,
            _ => Self::Id,
        }
    }
}

/// Filter + sort criteria for querying `case_index.db`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileQueryFilter {
    pub pill: FileFilterPill,
    pub parent_dir: Option<String>,
    pub extension: Option<String>,
    pub search_query: String,
    pub sort_by: FileSortBy,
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
        PRAGMA cache_size = -32768;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        PRAGMA query_only = ON;
        ",
    )
    .map_err(|e| format!("配置只读 SQLite PRAGMA 失败: {e}"))
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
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
            blake3 TEXT
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
            file_id UNINDEXED,
            path,
            name,
            snippet,
            ioc_text,
            tokenize='trigram'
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
        ",
    )
    .map_err(|e| format!("初始化 case_index.db 表结构失败: {e}"))?;

    create_secondary_indexes(conn)
}

fn create_secondary_indexes(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS idx_files_parent_dir ON files(parent_dir, id);
        CREATE INDEX IF NOT EXISTS idx_files_ext ON files(extension, id);
        CREATE INDEX IF NOT EXISTS idx_files_path ON files(path, id);
        CREATE INDEX IF NOT EXISTS idx_files_size_desc ON files(size DESC, id ASC);
        CREATE INDEX IF NOT EXISTS idx_files_mtime_desc ON files(mtime_utc DESC, id ASC);
        CREATE INDEX IF NOT EXISTS idx_file_iocs_cat ON file_iocs(category, id);
        CREATE INDEX IF NOT EXISTS idx_file_iocs_scope ON file_iocs(scope, id);
        CREATE INDEX IF NOT EXISTS idx_file_iocs_file ON file_iocs(file_id, id);
        CREATE INDEX IF NOT EXISTS idx_timeline_epoch ON timeline_events(epoch_millis, id);
        CREATE INDEX IF NOT EXISTS idx_file_annotations_file ON file_annotations(file_id, id);
        CREATE INDEX IF NOT EXISTS idx_evidence_edges_from ON evidence_edges(from_node, id);
        CREATE INDEX IF NOT EXISTS idx_evidence_edges_to ON evidence_edges(to_node, id);
        ",
    )
    .map_err(|e| format!("创建 case_index.db 索引失败: {e}"))
}

fn drop_bulk_indexes(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        DROP INDEX IF EXISTS idx_files_parent_dir;
        DROP INDEX IF EXISTS idx_files_ext;
        DROP INDEX IF EXISTS idx_files_path;
        DROP INDEX IF EXISTS idx_files_size_desc;
        DROP INDEX IF EXISTS idx_files_mtime_desc;
        DROP INDEX IF EXISTS idx_file_iocs_cat;
        DROP INDEX IF EXISTS idx_file_iocs_scope;
        DROP INDEX IF EXISTS idx_file_iocs_file;
        DROP INDEX IF EXISTS idx_timeline_epoch;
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
    /// `BEGIN IMMEDIATE` batched transactions (10,000 rows/tx), rebuilding FTS5 and bumping `snapshot_epoch`.
    pub fn replace_case_index(
        &self,
        dbr_sector: u64,
        volume: &VolumeAnalysis,
        files: &[ForensicFileEntry],
        iocs: &[IocHitRecord],
        carved: &[CarvedHit],
        timeline: &[TimelineEvent],
    ) -> Result<u64, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 写锁失败".to_string())?;

        let volume_json = serde_json::to_string(volume)
            .map_err(|e| format!("序列化 VolumeAnalysis 失败: {e}"))?;
        let now_utc = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

        let new_epoch: u64 = {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| format!("开启 replace_case_index 事务失败: {e}"))?;
            let prep_res = (|| -> Result<u64, String> {
                let prev_epoch: i64 = conn
                    .query_row(
                        "SELECT snapshot_epoch FROM volume_state WHERE id = 1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| format!("读取 snapshot_epoch 失败: {e}"))?
                    .unwrap_or(0);
                let next_epoch = (prev_epoch.max(0) as u64).saturating_add(1);

                conn.execute_batch(
                    "
                    DELETE FROM file_iocs;
                    DELETE FROM carved_hits;
                    DELETE FROM timeline_events;
                    DELETE FROM files;
                    DROP TABLE IF EXISTS files_fts;
                    CREATE VIRTUAL TABLE files_fts USING fts5(
                        file_id UNINDEXED,
                        path,
                        name,
                        snippet,
                        ioc_text,
                        tokenize='trigram'
                    );
                    ",
                )
                .map_err(|e| format!("清空并重建 FTS5 索引表失败: {e}"))?;

                drop_bulk_indexes(&conn)?;

                conn.execute(
                    "INSERT INTO volume_state (id, dbr_sector, snapshot_epoch, volume_json, updated_at_utc)
                     VALUES (1, ?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET
                        dbr_sector = excluded.dbr_sector,
                        snapshot_epoch = excluded.snapshot_epoch,
                        volume_json = excluded.volume_json,
                        updated_at_utc = excluded.updated_at_utc",
                    params![
                        dbr_sector as i64,
                        next_epoch as i64,
                        volume_json,
                        now_utc
                    ],
                )
                .map_err(|e| format!("写入 volume_state 失败: {e}"))?;
                Ok(next_epoch)
            })();

            match prep_res {
                Ok(epoch) => {
                    conn.execute_batch("COMMIT;")
                        .map_err(|e| format!("提交清理事务失败: {e}"))?;
                    epoch
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(e);
                }
            }
        };

        // Pre-index external IOC counts & text by file_id if caller supplied explicit IocHitRecord slice.
        let mut extra_ioc_by_file: HashMap<usize, Vec<&IocHitRecord>> = HashMap::new();
        for hit in iocs {
            if let Some(fid) = hit.file_id {
                extra_ioc_by_file.entry(fid).or_default().push(hit);
            }
        }

        insert_files_chunks_on_conn(&mut conn, files, Some(&extra_ioc_by_file))?;

        if !iocs.is_empty() {
            insert_iocs_chunks_on_conn(&mut conn, iocs)?;
        } else {
            // Synthesize normalized IOC rows from each entry's `iocs` so `query_iocs` works
            // seamlessly even when populated via `save_manifest`.
            let synth = synthesize_ioc_records_from_files(files);
            if !synth.is_empty() {
                insert_iocs_chunks_on_conn(&mut conn, &synth)?;
            }
        }

        if !carved.is_empty() {
            insert_carved_chunks_on_conn(&mut conn, carved)?;
        }

        if !timeline.is_empty() {
            insert_timeline_chunks_on_conn(&mut conn, timeline)?;
        }

        create_secondary_indexes(&conn)?;
        Ok(new_epoch)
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
        insert_files_chunks_on_conn(&mut conn, files, None)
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

    /// Fetches a single `ForensicFileEntry` by primary key `file_id`.
    pub fn get_file_by_id(&self, file_id: usize) -> Result<Option<ForensicFileEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let sql = format!("SELECT {FILE_SELECT_COLS} FROM files f WHERE f.id = ?1");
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

    /// Queries unallocated / slack file carving hits paginated by `offset` and `limit`.
    pub fn query_carved_hits(&self, offset: usize, limit: usize) -> Result<Vec<CarvedHit>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, signature_kind, disk_offset, sector, estimated_size, completeness, sha256, blake3, partition_index, note
                 FROM carved_hits ORDER BY id ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| format!("准备 query_carved_hits 失败: {e}"))?;
        let rows = stmt
            .query_map(
                params![
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    i64::try_from(offset).unwrap_or(i64::MAX)
                ],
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
            .map_err(|e| format!("执行 query_carved_hits 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取 CarvedHit 行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Queries unified timeline events ordered by `epoch_millis ASC, id ASC`.
    pub fn query_timeline_events(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<TimelineEvent>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp_utc, epoch_millis, source, macb_flags, file_id, partition_index,
                        path_or_subject, event_type, detail, physical_location, is_timestomp_suspect
                 FROM timeline_events
                 ORDER BY epoch_millis ASC, id ASC
                 LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| format!("准备 query_timeline_events 失败: {e}"))?;
        let rows = stmt
            .query_map(
                params![
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    i64::try_from(offset).unwrap_or(i64::MAX)
                ],
                |r| {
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
                },
            )
            .map_err(|e| format!("执行 query_timeline_events 失败: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("读取 TimelineEvent 行失败: {e}"))?);
        }
        Ok(out)
    }

    /// Loads `(dbr_sector, snapshot_epoch, VolumeAnalysis)` from `volume_state`, if present.
    pub fn load_volume_state(&self) -> Result<Option<(u64, u64, VolumeAnalysis)>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "获取 SQLite 连接锁失败".to_string())?;
        let row: Option<(i64, i64, String)> = conn
            .query_row(
                "SELECT dbr_sector, snapshot_epoch, volume_json FROM volume_state WHERE id = 1",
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
}

/// Decodes `entry.extent_blob` via `decode_extents` and reads up to `max_len` bytes starting at
/// logical file byte `offset` in $O(\log N)$ time without allocating the full file.
pub fn read_entry_window(
    dev: &dyn VirtualBlockDevice,
    entry: &ForensicFileEntry,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    if max_len == 0 || entry.size == 0 || offset >= entry.size {
        return Ok(Vec::new());
    }
    let target_len = (entry.size - offset).min(max_len as u64) as usize;
    if !entry.extent_blob.is_empty() {
        let runs = decode_extents(&entry.extent_blob)?;
        let mut out = vec![0u8; target_len];
        let end = offset.saturating_add(target_len as u64);
        let mut cur = offset;
        let mut idx = runs.partition_point(|r| r.0 <= cur).saturating_sub(1);

        while cur < end && idx < runs.len() {
            let (r_log, r_disk, r_len) = runs[idx];
            let r_end = r_log.saturating_add(r_len);
            if r_end <= cur {
                idx += 1;
                continue;
            }
            if r_log > cur {
                cur = r_log.min(end);
                continue;
            }
            let in_run = cur - r_log;
            let avail = (r_end - cur).min(end - cur) as usize;
            if r_disk != SPARSE_EXTENT_DISK_OFFSET && avail > 0 {
                let dst = (cur - offset) as usize;
                let disk_off = r_disk.saturating_add(in_run);
                let _ = dev.read_at(disk_off, &mut out[dst..dst + avail])?;
            }
            cur = cur.saturating_add(avail as u64);
            if cur >= r_end {
                idx += 1;
            }
        }
        return Ok(out);
    }

    if let Some(sec) = entry.first_sector {
        let sec_bytes = dev.sector_size().max(512) as u64;
        let disk_off = sec.saturating_mul(sec_bytes).saturating_add(offset);
        let mut out = vec![0u8; target_len];
        let n = dev.read_at(disk_off, &mut out)?;
        out.truncate(n);
        return Ok(out);
    }

    Err("文件缺少 extent_blob 与物理扇区定位信息，无法按偏移读取窗口字节。".to_string())
}

/// Counts matching files on a supplied SQLite `Connection` (usable on dedicated read connections).
pub fn query_files_count_on_conn(
    conn: &Connection,
    filter: &FileQueryFilter,
) -> Result<usize, String> {
    let clauses = build_filter_clauses(filter);
    let sql = format!(
        "SELECT COUNT(*) FROM files f {} WHERE {}",
        clauses.join_sql, clauses.where_sql
    );
    let cnt: i64 = conn
        .query_row(&sql, params_from_iter(clauses.params.iter()), |r| r.get(0))
        .map_err(|e| format!("查询文件总数失败: {e}"))?;
    Ok(cnt.max(0) as usize)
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
    let mut clauses = build_filter_clauses(filter);
    if let Some(aid) = anchor_after_id {
        append_anchor_clause(conn, filter.sort_by, aid, None, &mut clauses)?;
    }

    let order_sql = sort_order_sql(filter.sort_by);
    let sql = format!(
        "SELECT {FILE_SELECT_COLS} FROM files f {} WHERE {} ORDER BY {order_sql} LIMIT ? OFFSET ?",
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
    let mut clauses = build_filter_clauses(filter);
    if let Some(aid) = after_id {
        append_anchor_clause(conn, filter.sort_by, aid, after_sort_val, &mut clauses)?;
    }

    let fetch_limit = limit.saturating_add(1);
    let order_sql = sort_order_sql(filter.sort_by);
    let sql = format!(
        "SELECT {FILE_SELECT_COLS} FROM files f {} WHERE {} ORDER BY {order_sql} LIMIT ?",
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
    let mut clauses = build_filter_clauses(filter);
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
    let id_opt: Option<i64> = conn
        .query_row(&sql, params_from_iter(clauses.params.iter()), |r| r.get(0))
        .optional()
        .map_err(|e| format!("查询稀疏锚点 ID 失败: {e}"))?;
    Ok(id_opt.map(|v| v.max(0) as usize))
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
    f.recycle_orig_path, f.deleted_at_utc, f.blake3
";

fn row_to_file_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ForensicFileEntry> {
    let iocs_json: String = row.get(22)?;
    let iocs: Vec<IocClue> = serde_json::from_str(&iocs_json).unwrap_or_default();
    let tag_idx: i32 = row.get(24)?;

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
        searchable_text: String::new(),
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

fn build_filter_clauses(filter: &FileQueryFilter) -> FilterSqlClauses {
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

        for short in short_terms {
            let pat = escape_like_pattern(short);
            conds.push(
                "(f.path LIKE ? ESCAPE '\\' OR f.name LIKE ? ESCAPE '\\' OR f.snippet LIKE ? ESCAPE '\\' OR f.iocs_json LIKE ? ESCAPE '\\')".to_string(),
            );
            params.push(SqlValue::Text(pat.clone()));
            params.push(SqlValue::Text(pat.clone()));
            params.push(SqlValue::Text(pat.clone()));
            params.push(SqlValue::Text(pat));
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

fn build_fts_snippet(entry: &ForensicFileEntry) -> &str {
    if !entry.strings_preview.is_empty() {
        truncate_utf8(&entry.strings_preview, MAX_SNIPPET_BYTES)
    } else if !entry.searchable_text.is_empty() {
        truncate_utf8(&entry.searchable_text, MAX_SNIPPET_BYTES)
    } else {
        ""
    }
}

fn insert_files_chunks_on_conn(
    conn: &mut Connection,
    files: &[ForensicFileEntry],
    extra_iocs: Option<&HashMap<usize, Vec<&IocHitRecord>>>,
) -> Result<(), String> {
    for chunk in files.chunks(BATCH_COMMIT_ROWS) {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("开启批量写入 files 事务失败: {e}"))?;

        let chunk_res = (|| -> Result<(), String> {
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
                        recycle_orig_path, deleted_at_utc, blake3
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
                        ?38, ?39, ?40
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
                let fts_snippet = build_fts_snippet(entry);
                let iocs_json = serde_json::to_string(&entry.iocs)
                    .unwrap_or_else(|_| "[]".to_string());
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
            Ok(())
        })();

        match chunk_res {
            Ok(()) => {
                conn.execute_batch("COMMIT;")
                    .map_err(|e| format!("提交批量写入 files 事务失败: {e}"))?;
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

fn insert_iocs_chunks_on_conn(conn: &mut Connection, iocs: &[IocHitRecord]) -> Result<(), String> {
    for chunk in iocs.chunks(BATCH_COMMIT_ROWS) {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("开启批量写入 file_iocs 事务失败: {e}"))?;
        let res = (|| -> Result<(), String> {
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
            Ok(())
        })();
        match res {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| format!("提交 file_iocs 事务失败: {e}"))?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

fn insert_carved_chunks_on_conn(conn: &mut Connection, carved: &[CarvedHit]) -> Result<(), String> {
    for chunk in carved.chunks(BATCH_COMMIT_ROWS) {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("开启批量写入 carved_hits 事务失败: {e}"))?;
        let res = (|| -> Result<(), String> {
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
            Ok(())
        })();
        match res {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| format!("提交 carved_hits 事务失败: {e}"))?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

fn insert_timeline_chunks_on_conn(
    conn: &mut Connection,
    timeline: &[TimelineEvent],
) -> Result<(), String> {
    for chunk in timeline.chunks(BATCH_COMMIT_ROWS) {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("开启批量写入 timeline_events 事务失败: {e}"))?;
        let res = (|| -> Result<(), String> {
            let mut stmt = conn
                .prepare(
                    "INSERT OR REPLACE INTO timeline_events (
                        id, timestamp_utc, epoch_millis, source, macb_flags,
                        file_id, partition_index, path_or_subject, event_type,
                        detail, physical_location, is_timestomp_suspect
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )
                .map_err(|e| format!("准备插入 timeline_events 语句失败: {e}"))?;
            for ev in chunk {
                stmt.execute(params![
                    ev.id as i64,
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
            }
            Ok(())
        })();
        match res {
            Ok(()) => conn
                .execute_batch("COMMIT;")
                .map_err(|e| format!("提交 timeline_events 事务失败: {e}"))?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

fn synthesize_ioc_records_from_files(files: &[ForensicFileEntry]) -> Vec<IocHitRecord> {
    let mut out = Vec::new();
    let mut next_id = 1u64;
    for f in files {
        for clue in &f.iocs {
            let val_hash = hex::encode(Sha256::digest(clue.value.as_bytes()));
            out.push(IocHitRecord {
                id: next_id,
                file_id: Some(f.id),
                category: clue.category.clone(),
                value: clue.value.clone(),
                value_sha256: val_hash,
                scope: classify_ioc_scope(&clue.category, &clue.value),
                rule_id: None,
                file_offset: 0,
                disk_offset: f.first_sector.map(|s| s.saturating_mul(512)),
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
        TimelineSource::ExifMetadata => "ExifMetadata",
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
        "ExifMetadata" => TimelineSource::ExifMetadata,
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
        // Ensure hex_preview & searchable_text were NOT persisted
        assert!(fts_cjk[0].hex_preview.is_empty());
        assert!(fts_cjk[0].searchable_text.is_empty());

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
}

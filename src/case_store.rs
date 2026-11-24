//! 案件工作区纯文本存储与物理隔离守护模块
//! 负责工作目录管理、001 三位递增建案、case_meta.json 读写、
//! SQLite WAL (`case_index.db`) 索引桥接（兼顾旧版 manifest.json 只读回退），
//! 以及加载证据源前的规范化绝对路径、原始设备、NTFS ADS 与根白名单物理隔离校验。

use crate::audit_logger::{append_log, AuditStatus};
use crate::case_sqlite::{CaseSqliteStore, FileQueryFilter};
use crate::types::{EvidenceTag, ForensicFileEntry, VolumeAnalysis};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};

fn default_mcp_port() -> u16 {
    8787
}

fn default_mcp_auto_start() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub workspace_root: String,
    #[serde(default)]
    pub last_actor: String,
    #[serde(default = "default_mcp_port")]
    pub mcp_port: u16,
    #[serde(default = "default_mcp_auto_start")]
    pub mcp_auto_start: bool,
    #[serde(default)]
    pub mcp_allow_raw_pii: bool,
    #[serde(default)]
    pub mcp_bearer_token: String,
    #[serde(default)]
    pub last_mcp_case_dir: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            workspace_root: String::new(),
            last_actor: String::new(),
            mcp_port: default_mcp_port(),
            mcp_auto_start: default_mcp_auto_start(),
            mcp_allow_raw_pii: false,
            mcp_bearer_token: String::new(),
            last_mcp_case_dir: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidencePart {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceEvidenceMeta {
    pub path: String,
    pub container_format: String,
    pub total_bytes: u64,
    #[serde(default)]
    pub parts: Vec<EvidencePart>,
    #[serde(default)]
    pub verification_error: Option<String>,
    pub initial_sha256: String,
    pub initial_md5: String,
    pub verified_sha256: Option<String>,
    pub verified_at_utc: Option<String>,
    pub verify_passed: Option<bool>,
    #[serde(default)]
    pub expected_hash: Option<String>,
    #[serde(default)]
    pub expected_hash_match: Option<bool>,
}

/// Auto-detects 32-char MD5 or 64-char SHA-256 hex digest and compares against observed source digests.
pub fn check_expected_hash(
    expected: &str,
    actual_md5: &str,
    actual_sha256: &str,
) -> Result<(&'static str, bool), String> {
    let cleaned: String = expected
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != ':')
        .collect();
    if cleaned.is_empty() {
        return Err("预期哈希值为空。".to_string());
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("预期哈希包含非十六进制字符（请输入 32 位 MD5 或 64 位 SHA-256）。".to_string());
    }
    match cleaned.len() {
        32 => Ok(("MD5", cleaned.eq_ignore_ascii_case(actual_md5))),
        64 => Ok(("SHA-256", cleaned.eq_ignore_ascii_case(actual_sha256))),
        n => Err(format!(
            "预期哈希长度为 {n} 位，无法识别为标准 32 位 MD5 或 64 位 SHA-256。"
        )),
    }
}

impl SourceEvidenceMeta {
    pub fn matches(&self, other: &Self) -> bool {
        self.path == other.path && self.initial_sha256 == other.initial_sha256
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRecord {
    pub source_path: String,
    pub export_rel_path: String,
    pub export_abs_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub exported_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseMeta {
    pub case_id: String,
    pub case_seq: u32,
    pub case_name: String,
    pub target_object: String,
    pub actor: String,
    pub created_at_utc: String,
    pub case_dir: String,
    pub source_image: Option<SourceEvidenceMeta>,
    pub active_dbr_sector: Option<u64>,
    #[serde(default)]
    pub exported_files: Vec<ExportRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestCache {
    pub dbr_sector: u64,
    pub volume: VolumeAnalysis,
    pub files: Vec<ForensicFileEntry>,
}

#[derive(Debug, Clone)]
pub struct CaseSummary {
    pub case_id: String,
    pub case_dir: PathBuf,
    pub case_name: String,
    pub target_object: String,
    pub actor: String,
    pub created_at_utc: String,
    pub is_fixed: bool,
    pub has_manifest: bool,
}

pub fn default_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.join("config.json");
        }
    }
    PathBuf::from("config.json")
}

/// 统一解析默认案件工作根目录：
/// 1. 若 `config.json` 已显式配置 `workspace_root`，则优先采用；
/// 2. 否则锚定可执行文件所在目录的 `CASES/` 子目录（回退当前目录 `CASES/`），
///    杜绝从桌面快捷方式或 AI 宿主任意 CWD 启动时 `SeaTool.exe` 与 `seatool-mcp.exe` 路径漂移分裂。
pub fn resolve_default_workspace_root(cfg: &AppConfig) -> PathBuf {
    if !cfg.workspace_root.trim().is_empty() {
        return PathBuf::from(cfg.workspace_root.trim());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.join("CASES");
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("CASES")
}

pub fn load_config(config_path: &Path) -> AppConfig {
    if let Ok(raw) = fs::read_to_string(config_path) {
        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&raw) {
            return cfg;
        }
    }
    AppConfig::default()
}

pub fn save_config(config_path: &Path, cfg: &AppConfig) -> Result<(), String> {
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
        }
    }
    let json =
        serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化 config.json 失败: {e}"))?;
    fs::write(config_path, json).map_err(|e| format!("写入 config.json 失败: {e}"))
}

fn sanitize_case_component(input: &str) -> String {
    let invalid = ['/', '\\', ':', '*', '?', '"', '<', '>', '|'];
    let cleaned: String = input
        .trim()
        .chars()
        .map(|c| if invalid.contains(&c) || c.is_control() { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim_matches('.').trim();
    if trimmed.is_empty() {
        "未命名检材".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

/// 扫描工作目录已有 `NNN-*` 前缀子文件夹，计算下一个三位递增编号（从 001 起）。
pub fn next_case_sequence(workspace_root: &Path) -> u32 {
    let Ok(entries) = fs::read_dir(workspace_root) else {
        return 1;
    };
    let mut max_seq: u32 = 0;
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let prefix: String = name_str.chars().take(3).collect();
        if prefix.len() == 3 && prefix.chars().all(|c| c.is_ascii_digit()) {
            let rest_ok = name_str
                .chars()
                .nth(3)
                .map(|c| c == '-' || c == '_')
                .unwrap_or(true);
            if rest_ok {
                if let Ok(n) = prefix.parse::<u32>() {
                    max_seq = max_seq.max(n);
                }
            }
        }
    }
    max_seq + 1
}

/// 在工作文件夹下创建独立案件隔离目录（<编号>-<取证对象简称>），
/// 初始化 exports/、reports/、case_meta.json 并写入首条 CASE_CREATE 只读审计日志。
pub fn create_case(
    workspace_root: &Path,
    target_object: &str,
    actor: &str,
) -> Result<CaseMeta, String> {
    create_case_with_code(workspace_root, None, target_object, actor)
}

/// 支持可选自定义案件编号建案；若 `custom_code` 为空则按三位递增编号（001 起）自动分配。
pub fn create_case_with_code(
    workspace_root: &Path,
    custom_code: Option<&str>,
    target_object: &str,
    actor: &str,
) -> Result<CaseMeta, String> {
    if target_object.trim().is_empty() {
        return Err("请填写取证对象名称。".to_string());
    }
    if actor.trim().is_empty() {
        return Err("请填写取证人员姓名。".to_string());
    }
    if workspace_root.as_os_str().is_empty() {
        return Err("请选择工作文件夹路径。".to_string());
    }

    fs::create_dir_all(workspace_root)
        .map_err(|e| format!("无法访问或创建工作文件夹 ({}): {e}", workspace_root.display()))?;

    let seq = next_case_sequence(workspace_root);
    let safe_obj = sanitize_case_component(target_object);
    let trimmed_code = custom_code.map(str::trim).unwrap_or("");
    let (case_id, case_name) = if trimmed_code.is_empty() {
        (format!("{seq:03}"), format!("{seq:03}-{safe_obj}"))
    } else {
        let safe_code = sanitize_case_component(trimmed_code);
        (safe_code.clone(), format!("{safe_code}-{safe_obj}"))
    };
    let case_dir = workspace_root.join(&case_name);
    if case_dir.exists() {
        return Err(format!("案件目录已存在: {}", case_dir.display()));
    }

    fs::create_dir_all(case_dir.join("exports"))
        .map_err(|e| format!("创建 exports 目录失败: {e}"))?;
    fs::create_dir_all(case_dir.join("reports"))
        .map_err(|e| format!("创建 reports 目录失败: {e}"))?;

    let canon_case_dir = normalize_existing_path(&case_dir);
    let meta = CaseMeta {
        case_id,
        case_seq: seq,
        case_name: case_name.clone(),
        target_object: target_object.trim().to_string(),
        actor: actor.trim().to_string(),
        created_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        case_dir: canon_case_dir.to_string_lossy().replace('\\', "/"),
        source_image: None,
        active_dbr_sector: None,
        exported_files: Vec::new(),
    };

    save_case_meta(&canon_case_dir, &meta)?;
    let log_target = format!("{case_name} ({})", meta.case_dir);
    append_log(
        &canon_case_dir,
        &meta.actor,
        "CASE_CREATE",
        &log_target,
        AuditStatus::Success,
    )?;

    Ok(meta)
}

pub(crate) fn lock_case(case_dir: &Path) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(case_dir.join("case_meta.lock"))
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| format!("案件写锁失败: {e}"))?;
    Ok(file)
}

pub(crate) fn write_meta_mirror(case_dir: &Path, meta: &CaseMeta) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(case_dir).map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(tmp.as_file_mut(), meta).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    tmp.persist(case_dir.join("case_meta.json"))
        .map_err(|e| format!("写入案件 JSON 副本失败: {e}"))?;
    Ok(())
}

fn save_meta_locked(case_dir: &Path, meta: &CaseMeta) -> Result<(), String> {
    let db = case_dir.join("case_index.db");
    if db.exists() {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        store.save_published_meta(meta)?;
    }
    write_meta_mirror(case_dir, meta)
}

pub fn save_case_meta(case_dir: &Path, meta: &CaseMeta) -> Result<(), String> {
    let _guard = lock_case(case_dir)?;
    save_meta_locked(case_dir, meta)
}

pub fn unload_source(case_dir: &Path, expected: &SourceEvidenceMeta) -> Result<CaseMeta, String> {
    let _guard = lock_case(case_dir)?;
    let mut meta = load_case_meta(case_dir)?;
    if !meta
        .source_image
        .as_ref()
        .is_some_and(|s| s.matches(expected))
    {
        return Err("案件绑定的镜像已改变".into());
    }
    meta.source_image = None;
    meta.active_dbr_sector = None;
    CaseSqliteStore::open_or_create(case_dir)?.detach_source(&expected.initial_sha256, &meta)?;
    write_meta_mirror(case_dir, &meta)?;
    append_log(
        case_dir,
        &meta.actor,
        "EVIDENCE_UNLOAD",
        &expected.path,
        AuditStatus::Success,
    )?;
    Ok(meta)
}

pub fn update_source_meta(
    case_dir: &Path,
    expected: &SourceEvidenceMeta,
    edit: impl FnOnce(&mut CaseMeta),
) -> Result<CaseMeta, String> {
    let _guard = lock_case(case_dir)?;
    let mut meta = load_case_meta(case_dir)?;
    if !meta
        .source_image
        .as_ref()
        .is_some_and(|src| src.matches(expected))
    {
        return Err("案件绑定的镜像已改变，旧任务结果已丢弃".into());
    }
    edit(&mut meta);
    save_meta_locked(case_dir, &meta)?;
    Ok(meta)
}

pub fn load_case_meta(case_dir: &Path) -> Result<CaseMeta, String> {
    use rusqlite::OptionalExtension;
    let db = case_dir.join("case_index.db");
    let mut stored = None;
    if db.is_file() {
        let conn = crate::case_sqlite::open_read_connection_at(case_dir)?;
        if conn
            .table_exists(None, "published_meta")
            .map_err(|e| e.to_string())?
        {
            stored = conn
                .query_row("SELECT json FROM published_meta WHERE id=1", [], |r| {
                    r.get::<_, String>(0)
                })
                .optional()
                .map_err(|e| e.to_string())?;
        }
    }
    let raw = match stored {
        Some(raw) => raw,
        None => fs::read_to_string(case_dir.join("case_meta.json"))
            .map_err(|e| format!("读取案件元数据失败: {e}"))?,
    };
    let mut meta: CaseMeta =
        serde_json::from_str(&raw).map_err(|e| format!("解析案件元数据失败: {e}"))?;
    if let Some(src) = meta.source_image.as_mut() {
        if src.parts.is_empty()
            && (src.container_format.starts_with("EWF")
                || src.container_format == "Differencing VHD")
        {
            src.verify_passed = None;
            src.verification_error = Some("旧案件缺少完整证据清单，请重新固定后复核。".into());
        }
    }
    // 始终使用当前真实目录作为规范化案件目录，避免工作区移动后路径陈旧
    meta.case_dir = normalize_existing_path(case_dir)
        .to_string_lossy()
        .replace('\\', "/");
    Ok(meta)
}

/// 将案件卷结构与文件索引写入 SQLite WAL (`case_index.db`)，禁止生成膨胀的 `manifest.json`。
pub fn save_manifest(case_dir: &Path, cache: &ManifestCache) -> Result<(), String> {
    let store = CaseSqliteStore::open_or_create(case_dir)?;
    store.replace_case_index(
        cache.dbr_sector,
        &cache.volume,
        &cache.files,
        &[],
        &[],
        &[],
    )?;
    Ok(())
}

/// 全量内存清单安全上限（超出时请使用 `CaseSqliteStore` 分页查询接口，避免超大镜像 OOM）。
pub const MAX_LEGACY_MANIFEST_ROWS: usize = 100_000;

/// 仅从旧版 `manifest.json` 读取（不回表扫描 `case_index.db`），用于无 `.db` 或 `snapshot_epoch == 0` 的迁移回退。
pub fn load_legacy_json_manifest(case_dir: &Path) -> Result<Option<ManifestCache>, String> {
    let path = case_dir.join("manifest.json");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("读取 manifest.json 失败: {e}"))?;
    let cache: ManifestCache =
        serde_json::from_str(&raw).map_err(|e| format!("解析 manifest.json 失败: {e}"))?;
    Ok(Some(cache))
}

fn load_manifest_with_cap(case_dir: &Path, max_rows: usize) -> Result<Option<ManifestCache>, String> {
    let db_path = case_dir.join("case_index.db");
    if db_path.is_file() {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        if let Some((dbr_sector, _epoch, volume)) = store.load_volume_state()? {
            let count = store.query_files_count(&FileQueryFilter::default())?;
            if count > max_rows {
                return Err(format!(
                    "案件包含 {count} 项文件，超出全量内存清单上限 ({max_rows})，请使用 CaseSqliteStore 分页接口"
                ));
            }
            let files = store.query_files_page(
                &FileQueryFilter::default(),
                0,
                max_rows.max(1),
                None,
            )?;
            return Ok(Some(ManifestCache {
                dbr_sector,
                volume,
                files,
            }));
        }
        if store.snapshot_epoch()? > 0 {
            return Ok(None);
        }
    }

    load_legacy_json_manifest(case_dir)
}

/// 优先从 `case_index.db` 读取卷结构与文件列表；若 `.db` 不存在则兼容回退读取旧版 `manifest.json`。
/// 超过 `MAX_LEGACY_MANIFEST_ROWS` 时显式报错，防止 TB 级案件全量载入内存导致 OOM。
pub fn load_manifest(case_dir: &Path) -> Result<Option<ManifestCache>, String> {
    load_manifest_with_cap(case_dir, MAX_LEGACY_MANIFEST_ROWS)
}

/// 更新指定文件 ID 的证据标记：优先更新 `case_index.db`，不存在 `.db` 时兼容更新 `manifest.json`。
pub fn update_manifest_tag(
    case_dir: &Path,
    file_id: usize,
    tag: EvidenceTag,
) -> Result<(), String> {
    let db_path = case_dir.join("case_index.db");
    if db_path.is_file() {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        if store.update_file_tag(file_id, tag)? {
            return Ok(());
        }
        if store.snapshot_epoch()? > 0 {
            return Err(format!("当前索引中找不到文件 #{file_id}"));
        }
    }

    let path = case_dir.join("manifest.json");
    if path.is_file() {
        let raw = fs::read_to_string(&path).map_err(|e| format!("读取 manifest.json 失败: {e}"))?;
        let mut cache: ManifestCache =
            serde_json::from_str(&raw).map_err(|e| format!("解析 manifest.json 失败: {e}"))?;
        if let Some(entry) = cache.files.iter_mut().find(|f| f.id == file_id) {
            entry.tag = tag;
            let json = serde_json::to_string_pretty(&cache)
                .map_err(|e| format!("序列化 manifest.json 失败: {e}"))?;
            fs::write(&path, json).map_err(|e| format!("写入 manifest.json 失败: {e}"))?;
            return Ok(());
        }
    }
    Err(format!("当前索引中找不到文件 #{file_id}"))
}

/// 将 Windows `\\?\` 前缀剥离并尽量规范化为绝对路径（存在部分通过 canonicalize 解析符号链接与 Junction）。
pub fn normalize_existing_path(path: &Path) -> PathBuf {
    let resolved = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(_) => {
            // 若目标尚未创建或不可访问，尽量规范化其存在的祖先目录再拼接剩余组件
            let abs = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(path)
            };
            let mut tail = Vec::new();
            let mut cur = abs.as_path();
            while !cur.exists() {
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                } else {
                    break;
                }
                match cur.parent() {
                    Some(p) => cur = p,
                    None => break,
                }
            }
            let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            base
        }
    };
    strip_verbatim_prefix(&resolved)
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(stripped);
    }
    path.to_path_buf()
}

fn path_components_normalized(path: &Path) -> Vec<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        let s = match comp {
            Component::Prefix(p) => p.as_os_str().to_string_lossy().to_string(),
            Component::RootDir => "/".to_string(),
            Component::CurDir => continue,
            Component::ParentDir => {
                parts.pop();
                continue;
            }
            Component::Normal(n) => n.to_string_lossy().to_string(),
        };
        if cfg!(windows) {
            parts.push(s.to_lowercase());
        } else {
            parts.push(s);
        }
    }
    parts
}

fn is_raw_windows_device_path(raw: &str) -> bool {
    let norm = raw.trim().replace('/', "\\").to_ascii_lowercase();
    if norm.starts_with(r"\\.\") {
        return true;
    }
    if let Some(rest) = norm.strip_prefix(r"\\?\") {
        if rest.starts_with("physicaldrive")
            || rest.starts_with("harddisk")
            || rest.starts_with("cdrom")
            || rest.starts_with("tape")
            || rest.starts_with("volume{")
            || rest.starts_with("globalroot")
        {
            return true;
        }
    }
    false
}

fn has_host_ads_or_invalid_colon(raw: &str) -> bool {
    let trimmed = raw.trim();
    let after_verbatim = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"//?/UNC/"))
        .or_else(|| trimmed.strip_prefix(r"\\?\"))
        .or_else(|| trimmed.strip_prefix(r"//?/"))
        .unwrap_or(trimmed);

    let bytes = after_verbatim.as_bytes();
    let start_scan = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        2
    } else {
        0
    };
    after_verbatim[start_scan..].contains(':')
}

fn split_allow_roots(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for semi_part in raw.split(';') {
        let s = semi_part.trim();
        if s.is_empty() {
            continue;
        }
        let mut start = 0usize;
        let bytes = s.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b':' {
                let seg_len = idx.saturating_sub(start);
                let is_drive_colon =
                    seg_len == 1 && bytes[start].is_ascii_alphabetic();
                if !is_drive_colon {
                    let piece = s[start..idx].trim();
                    if !piece.is_empty() {
                        out.push(piece.to_string());
                    }
                    start = idx + 1;
                }
            }
        }
        let tail = s[start..].trim();
        if !tail.is_empty() {
            out.push(tail.to_string());
        }
    }
    out
}

/// 案件与原始镜像物理隔离校验（合规红线 #3）：
/// 1. 阻断 `\\.\` / `\\?\PhysicalDrive` 等原始设备路径；
/// 2. 阻断包含宿主机 NTFS ADS 流（非盘符 `:`）的证据路径；
/// 3. 解析符号链接 / Junction (`fs::canonicalize`) 后校验不得落入案件目录或其任意子目录；
/// 4. 若设置环境变量 `SEATOOL_ALLOW_EVIDENCE_ROOTS`，校验必须落入白名单根目录内。
pub fn check_physical_isolation(case_dir: &Path, evidence_path: &Path) -> Result<(), String> {
    check_physical_isolation_with_allow_roots(case_dir, evidence_path, None)
}

/// 支持注入 `allow_roots_override`（测试/调用方显式指定白名单根，避免多测试并发修改全局环境变量）。
pub fn check_physical_isolation_with_allow_roots(
    case_dir: &Path,
    evidence_path: &Path,
    allow_roots_override: Option<&str>,
) -> Result<(), String> {
    let raw_str = evidence_path.to_string_lossy();
    if raw_str.trim().is_empty() {
        return Err("物理隔离阻断：原始证据路径为空。".to_string());
    }
    if is_raw_windows_device_path(&raw_str) {
        return Err(format!(
            "物理隔离阻断：禁止直接打开裸物理设备路径 ({})！",
            evidence_path.display()
        ));
    }
    if has_host_ads_or_invalid_colon(&raw_str) {
        return Err(format!(
            "物理隔离阻断：禁止加载含宿主机 NTFS ADS 流或非法冒号的路径 ({})！",
            evidence_path.display()
        ));
    }

    let canon_case = normalize_existing_path(case_dir);
    let canon_evidence = normalize_existing_path(evidence_path);

    let ev_norm_str = canon_evidence.to_string_lossy();
    if is_raw_windows_device_path(&ev_norm_str) || has_host_ads_or_invalid_colon(&ev_norm_str) {
        return Err(format!(
            "物理隔离阻断：规范化后的证据路径 ({}) 存在非法设备或 ADS 冒号。",
            canon_evidence.display()
        ));
    }

    let case_parts = path_components_normalized(&canon_case);
    let ev_parts = path_components_normalized(&canon_evidence);

    if !case_parts.is_empty()
        && ev_parts.len() >= case_parts.len()
        && ev_parts[..case_parts.len()] == case_parts[..]
    {
        return Err(format!(
            "物理隔离阻断：原始证据文件 ({}) 位于当前案件隔离目录 ({}) 或其子目录内，禁止加载！",
            canon_evidence.display(),
            canon_case.display()
        ));
    }

    // Dangling symlink fallback: if evidence_path itself is a symlink whose target cannot be
    // canonicalized yet points inside case_dir, block it as well.
    if let Ok(meta) = fs::symlink_metadata(evidence_path) {
        if meta.file_type().is_symlink() {
            if let Ok(link_target) = fs::read_link(evidence_path) {
                let resolved = if link_target.is_absolute() {
                    link_target
                } else {
                    evidence_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(link_target)
                };
                let target_parts = path_components_normalized(&normalize_existing_path(&resolved));
                if !case_parts.is_empty()
                    && target_parts.len() >= case_parts.len()
                    && target_parts[..case_parts.len()] == case_parts[..]
                {
                    return Err(format!(
                        "物理隔离阻断：符号链接证据路径 ({}) 指向当前案件隔离目录 ({}) 内部，禁止加载！",
                        evidence_path.display(),
                        canon_case.display()
                    ));
                }
            }
        }
    }

    let allow_roots_cfg = match allow_roots_override {
        Some(v) => Some(v.to_string()),
        None => std::env::var("SEATOOL_ALLOW_EVIDENCE_ROOTS").ok(),
    };
    if let Some(roots_env) = allow_roots_cfg {
        let trimmed = roots_env.trim();
        if !trimmed.is_empty() {
            let roots = split_allow_roots(trimmed);
            let allowed = !roots.is_empty()
                && roots.iter().any(|root| {
                    let canon_root = normalize_existing_path(Path::new(root));
                    let root_parts = path_components_normalized(&canon_root);
                    !root_parts.is_empty()
                        && ev_parts.len() >= root_parts.len()
                        && ev_parts[..root_parts.len()] == root_parts[..]
                });
            if !allowed {
                return Err(format!(
                    "物理隔离阻断：原始证据文件 ({}) 未落在 SEATOOL_ALLOW_EVIDENCE_ROOTS 允许的根目录白名单内！",
                    canon_evidence.display()
                ));
            }
        }
    }

    Ok(())
}

/// 在内存中按时间范围与关键字过滤已扫描的案件列表（避免每次输入重复遍历磁盘与打开 SQLite）。
pub fn filter_case_summaries(
    cases: &[CaseSummary],
    time_filter: &str,
    search_query: &str,
) -> Vec<CaseSummary> {
    let now = Utc::now();
    let max_age_days: Option<i64> = match time_filter {
        "近 3 天" => Some(3),
        "近 7 天" => Some(7),
        "30 天内" => Some(30),
        _ => None,
    };
    let q = search_query.trim().to_lowercase();

    cases
        .iter()
        .filter(|c| {
            if let Some(days) = max_age_days {
                if let Ok(dt) = parse_utc_str(&c.created_at_utc) {
                    if now.signed_duration_since(dt) > Duration::days(days) {
                        return false;
                    }
                }
            }
            if !q.is_empty() {
                let haystack = format!(
                    "{} {} {} {} {}",
                    c.case_id, c.case_name, c.target_object, c.actor, c.created_at_utc
                )
                .to_lowercase();
                if !haystack.contains(&q) {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect()
}

/// 列出工作文件夹下的全部已有案件，并按时间范围与检索关键字过滤。
pub fn list_cases(
    workspace_root: &Path,
    time_filter: &str,
    search_query: &str,
) -> Vec<CaseSummary> {
    let Ok(entries) = fs::read_dir(workspace_root) else {
        return Vec::new();
    };
    let now = Utc::now();
    let max_age_days: Option<i64> = match time_filter {
        "近 3 天" => Some(3),
        "近 7 天" => Some(7),
        "30 天内" => Some(30),
        _ => None,
    };
    let q = search_query.trim().to_lowercase();

    let mut list = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let dir_path = entry.path();
        if !dir_path.join("case_meta.json").is_file() {
            continue;
        }
        let Ok(meta) = load_case_meta(&dir_path) else {
            continue;
        };

        if let Some(days) = max_age_days {
            if let Ok(dt) = parse_utc_str(&meta.created_at_utc) {
                if now.signed_duration_since(dt) > Duration::days(days) {
                    continue;
                }
            }
        }

        if !q.is_empty() {
            let haystack = format!(
                "{} {} {} {} {}",
                meta.case_id,
                meta.case_name,
                meta.target_object,
                meta.actor,
                meta.created_at_utc
            )
            .to_lowercase();
            if !haystack.contains(&q) {
                continue;
            }
        }

        let has_manifest =
            dir_path.join("case_index.db").is_file() || dir_path.join("manifest.json").is_file();
        list.push((
            meta.case_seq,
            CaseSummary {
                case_id: meta.case_id,
                case_dir: dir_path,
                case_name: meta.case_name,
                target_object: meta.target_object,
                actor: meta.actor,
                created_at_utc: meta.created_at_utc,
                is_fixed: meta.source_image.is_some(),
                has_manifest,
            },
        ));
    }

    list.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.created_at_utc.cmp(&a.1.created_at_utc))
    });
    list.into_iter().map(|(_, s)| s).collect()
}

fn parse_utc_str(s: &str) -> Result<DateTime<Utc>, chrono::ParseError> {
    let trimmed = s.trim().trim_end_matches("UTC").trim();
    chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S")
        .map(|naive| naive.and_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ContainerInfo;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn physical_isolation_blocks_devices_ads_and_whitelist_mismatch() {
        let _guard = ENV_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let meta = create_case(&ws, "隔离测试", "alice").unwrap();
        let case_dir = Path::new(&meta.case_dir);

        // 1. Raw device path blocked
        assert!(check_physical_isolation(case_dir, Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(check_physical_isolation(case_dir, Path::new(r"\\?\PhysicalDrive1")).is_err());

        // 2. Host NTFS ADS path blocked
        assert!(
            check_physical_isolation(case_dir, Path::new(r"D:\auto\disk.vhd:Zone.Identifier"))
                .is_err()
        );
        assert!(check_physical_isolation(case_dir, Path::new("disk.dd:stream")).is_err());

        // 3. Inside case directory blocked
        let inside = case_dir.join("exports").join("leak.vhd");
        assert!(check_physical_isolation(case_dir, &inside).is_err());

        // 4. Outside case directory allowed when no whitelist set
        let allowed_root = tmp.path().join("EV_ROOT");
        fs::create_dir_all(&allowed_root).unwrap();
        let valid_ev = allowed_root.join("sample.vhd");
        fs::write(&valid_ev, b"test").unwrap();
        assert!(check_physical_isolation_with_allow_roots(case_dir, &valid_ev, Some("")).is_ok());

        // 5. Whitelist enforced when SEATOOL_ALLOW_EVIDENCE_ROOTS is set
        let other_root = tmp.path().join("OTHER_ROOT");
        fs::create_dir_all(&other_root).unwrap();
        let ev_env = format!("{};{}", other_root.display(), tmp.path().join("NOPE").display());
        let denied = check_physical_isolation_with_allow_roots(case_dir, &valid_ev, Some(&ev_env));
        assert!(denied.is_err());

        let allowed_env = format!("{};{}", other_root.display(), allowed_root.display());
        assert!(check_physical_isolation_with_allow_roots(case_dir, &valid_ev, Some(&allowed_env)).is_ok());
    }

    #[test]
    fn manifest_bridge_writes_sqlite_without_manifest_json_and_falls_back_to_legacy() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("WS");
        let meta = create_case(&ws, "SqliteBridge", "alice").unwrap();
        let case_dir = Path::new(&meta.case_dir);

        let vol = VolumeAnalysis {
            container: ContainerInfo {
                format_name: "RAW (.dd)".to_string(),
                logical_size: 4096,
                ..Default::default()
            },
            sector0_sig_wiped: false,
            empty_volume_detected: false,
            has_boot_anomaly: false,
            anomaly_message: String::new(),
            partitions: Vec::new(),
            candidate_dbrs: Vec::new(),
            active_dbr_sector: 0,
            bpb: None,
            sector_segments: Vec::new(),
            struct_params: Vec::new(),
            tsk_status: "Pure Rust".to_string(),
        };
        let entry = ForensicFileEntry {
            id: 1,
            path: "/secret.txt".to_string(),
            parent_dir: "/".to_string(),
            name: "secret.txt".to_string(),
            extension: "txt".to_string(),
            size: 42,
            ..Default::default()
        };

        save_manifest(
            case_dir,
            &ManifestCache {
                dbr_sector: 0,
                volume: vol.clone(),
                files: vec![entry.clone()],
            },
        )
        .unwrap();

        assert!(case_dir.join("case_index.db").is_file());
        assert!(!case_dir.join("manifest.json").exists());

        update_manifest_tag(case_dir, 1, EvidenceTag::Bookmark).unwrap();
        let loaded = load_manifest(case_dir).unwrap().unwrap();
        assert_eq!(loaded.files.len(), 1);
        assert_eq!(loaded.files[0].tag, EvidenceTag::Bookmark);

        // Verify legacy manifest.json fallback when case_index.db is absent
        let legacy_dir = tmp.path().join("LEGACY_CASE");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_cache = ManifestCache {
            dbr_sector: 63,
            volume: vol,
            files: vec![entry],
        };
        fs::write(
            legacy_dir.join("manifest.json"),
            serde_json::to_string_pretty(&legacy_cache).unwrap(),
        )
        .unwrap();
        let legacy_loaded = load_manifest(&legacy_dir).unwrap().unwrap();
        assert_eq!(legacy_loaded.dbr_sector, 63);
        assert_eq!(legacy_loaded.files[0].name, "secret.txt");

        let direct_legacy = load_legacy_json_manifest(&legacy_dir).unwrap().unwrap();
        assert_eq!(direct_legacy.files[0].name, "secret.txt");

        // Cap guard prevents loading oversized SQLite indexes into RAM via load_manifest
        let cap_err = load_manifest_with_cap(case_dir, 0).unwrap_err();
        assert!(cap_err.contains("超出全量内存清单上限"));
    }
}

//! 只读追加审计日志记录器（audit_log.jsonl）与密码学哈希链/Ed25519 验真器（v2）
//! 严格遵守合规红线：仅允许以只读追加模式（O_APPEND）逐行写入 JSONL，
//! 写入前强制获取 OS 排他文件锁（audit_log.jsonl.lock），程序内不提供任何日志修改、截断、清空或删除入口。

use crate::types::AuditChainReport;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

/// 创世前置哈希（64 位全零十六进制串）
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_LOCK_FILENAME: &str = "audit_log.jsonl.lock";
const AUDIT_KEY_FILENAME: &str = "case_audit_key.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditStatus {
    Success,
    Warn,
    Blocked,
}

impl AuditStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Warn => "WARN",
            Self::Blocked => "BLOCKED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub time: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub status: String,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub entry_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_sig: Option<String>,
}

/// 案件可选 Ed25519 审计签名密钥文件（`case_audit_key.json`）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseAuditKeyFile {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpapi_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_hex: Option<String>,
    pub created_at_utc: String,
}

#[derive(Serialize)]
struct AuditPreimage<'a> {
    seq: u64,
    time: &'a str,
    actor: &'a str,
    action: &'a str,
    target: &'a str,
    status: &'a str,
    prev_hash: &'a str,
}

/// 计算单条审计日志记录的规范化 SHA-256 链式摘要。
pub fn compute_entry_sha256(
    seq: u64,
    time: &str,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    prev_hash: &str,
) -> String {
    let preimage = AuditPreimage {
        seq,
        time,
        actor,
        action,
        target,
        status,
        prev_hash,
    };
    let encoded = serde_json::to_vec(&preimage).unwrap_or_default();
    let digest = Sha256::digest(&encoded);
    hex::encode(digest)
}

#[cfg(windows)]
mod os_lock {
    use std::fs::{File, OpenOptions};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut core::ffi::c_void,
    }

    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    pub struct AuditFileLock {
        file: File,
    }

    impl AuditFileLock {
        pub fn acquire(lock_path: &Path) -> Result<Self, String> {
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(lock_path)
                .map_err(|e| format!("打开审计锁文件失败 ({}): {e}", lock_path.display()))?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            };
            let ok = unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut ov,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "获取审计排他锁失败 ({}): {}",
                    lock_path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { file })
        }
    }

    impl Drop for AuditFileLock {
        fn drop(&mut self) {
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            };
            unsafe {
                let _ = UnlockFileEx(
                    self.file.as_raw_handle(),
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut ov,
                );
            }
        }
    }
}

#[cfg(not(windows))]
mod os_lock {
    use std::fs::OpenOptions;
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::Duration;

    pub struct AuditFileLock {
        lock_path: PathBuf,
    }

    impl AuditFileLock {
        pub fn acquire(lock_path: &Path) -> Result<Self, String> {
            for _ in 0..500 {
                match OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(lock_path)
                {
                    Ok(_) => {
                        return Ok(Self {
                            lock_path: lock_path.to_path_buf(),
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => {
                        return Err(format!("获取审计锁失败 ({}): {e}", lock_path.display()));
                    }
                }
            }
            Err(format!("等待审计锁超时 ({})", lock_path.display()))
        }
    }

    impl Drop for AuditFileLock {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

#[cfg(windows)]
mod dpapi {
    use core::ffi::c_void;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x0000_0001;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *mut DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *mut DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *mut DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *mut DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut copy = plain.to_vec();
        let mut in_blob = DataBlob {
            cb_data: copy.len().min(u32::MAX as usize) as u32,
            pb_data: copy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let descr: Vec<u16> = "SeaToolEd25519AuditKey\0".encode_utf16().collect();
        let ok = unsafe {
            CryptProtectData(
                &mut in_blob,
                descr.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        copy.fill(0);
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(format!(
                "DPAPI 保护审计签名私钥失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let protected =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(protected)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
        let mut copy = cipher.to_vec();
        let mut in_blob = DataBlob {
            cb_data: copy.len().min(u32::MAX as usize) as u32,
            pb_data: copy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &mut in_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(format!(
                "DPAPI 解密审计签名私钥失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        let plain =
            unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }
                .to_vec();
        unsafe {
            std::ptr::write_bytes(out_blob.pb_data, 0, out_blob.cb_data as usize);
            let _ = LocalFree(out_blob.pb_data as *mut c_void);
        }
        Ok(plain)
    }
}

/// 为指定案件启用可选 Ed25519 审计签名密钥（若已存在则直接读取返回）。
/// Windows 平台默认通过 DPAPI (`CryptProtectData`) 加密私钥，磁盘不再落盘明文私钥。
pub fn enable_case_audit_signing(case_dir: &Path) -> Result<CaseAuditKeyFile, String> {
    let _lock = os_lock::AuditFileLock::acquire(&case_dir.join(AUDIT_LOCK_FILENAME))?;
    let key_path = case_dir.join(AUDIT_KEY_FILENAME);
    if key_path.exists() {
        let raw = fs::read_to_string(&key_path)
            .map_err(|e| format!("读取 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
        let parsed: CaseAuditKeyFile = serde_json::from_str(&raw)
            .map_err(|e| format!("解析 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
        return Ok(parsed);
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| format!("生成 Ed25519 审计随机密钥失败: {e}"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let pub_bytes = verifying_key.to_bytes();
    let pub_hex = hex::encode(pub_bytes);
    let key_id_full = hex::encode(Sha256::digest(pub_bytes));

    #[cfg(windows)]
    let (dpapi_secret_hex, secret_key_hex) = {
        let protected = dpapi::protect(&seed)?;
        (Some(hex::encode(protected)), None)
    };
    #[cfg(not(windows))]
    let (dpapi_secret_hex, secret_key_hex) = (None, Some(hex::encode(seed)));

    seed.fill(0);

    let key_file = CaseAuditKeyFile {
        key_id: key_id_full[..16].to_string(),
        algorithm: "Ed25519".to_string(),
        public_key_hex: pub_hex,
        dpapi_secret_hex,
        secret_key_hex,
        created_at_utc: Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
    };
    let json = serde_json::to_string_pretty(&key_file)
        .map_err(|e| format!("序列化 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
    fs::write(&key_path, json).map_err(|e| format!("写入 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
    Ok(key_file)
}

fn load_case_signing_key(case_dir: &Path) -> Result<Option<SigningKey>, String> {
    let key_path = case_dir.join(AUDIT_KEY_FILENAME);
    if !key_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&key_path)
        .map_err(|e| format!("读取 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
    let key_file: CaseAuditKeyFile = serde_json::from_str(&raw)
        .map_err(|e| format!("解析 {AUDIT_KEY_FILENAME} 失败: {e}"))?;

    #[cfg(windows)]
    if let Some(dpapi_hex) = key_file.dpapi_secret_hex.as_deref() {
        let cipher = hex::decode(dpapi_hex.trim())
            .map_err(|e| format!("解码 DPAPI 密文十六进制失败: {e}"))?;
        let mut plain = dpapi::unprotect(&cipher)?;
        let seed: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| "Ed25519 私钥长度无效（期望 32 字节）".to_string())?;
        plain.fill(0);
        return Ok(Some(SigningKey::from_bytes(&seed)));
    }
    #[cfg(not(windows))]
    if key_file.dpapi_secret_hex.is_some() && key_file.secret_key_hex.is_none() {
        return Err("当前非 Windows 平台无法解密 Windows DPAPI 保护的审计签名私钥".to_string());
    }

    let Some(secret_hex) = key_file.secret_key_hex else {
        return Ok(None);
    };
    let mut secret_bytes = hex::decode(secret_hex.trim())
        .map_err(|e| format!("解码 Ed25519 私钥十六进制失败: {e}"))?;
    let seed: [u8; 32] = secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Ed25519 私钥长度无效（期望 32 字节）".to_string())?;
    secret_bytes.fill(0);
    Ok(Some(SigningKey::from_bytes(&seed)))
}

fn load_case_verifying_key(case_dir: &Path) -> Result<Option<VerifyingKey>, String> {
    let key_path = case_dir.join(AUDIT_KEY_FILENAME);
    if !key_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&key_path)
        .map_err(|e| format!("读取 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
    let key_file: CaseAuditKeyFile = serde_json::from_str(&raw)
        .map_err(|e| format!("解析 {AUDIT_KEY_FILENAME} 失败: {e}"))?;
    let pub_bytes = hex::decode(key_file.public_key_hex.trim())
        .map_err(|e| format!("解码 Ed25519 公钥十六进制失败: {e}"))?;
    let arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "Ed25519 公钥长度无效（期望 32 字节）".to_string())?;
    VerifyingKey::from_bytes(&arr)
        .map(Some)
        .map_err(|e| format!("无效的 Ed25519 公钥: {e}"))
}

fn read_tail_state_locked(log_path: &Path) -> Result<(u64, String), String> {
    if !log_path.exists() {
        return Ok((0, AUDIT_GENESIS_HASH.to_string()));
    }
    let file = File::open(log_path)
        .map_err(|e| format!("读取 audit_log.jsonl 尾部状态失败: {e}"))?;
    let reader = BufReader::new(file);
    let mut last_seq = 0u64;
    let mut last_hash = AUDIT_GENESIS_HASH.to_string();
    let mut non_empty_count = 0u64;

    for line in reader.lines() {
        let line = line.map_err(|e| format!("读取 audit_log.jsonl 行失败: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_empty_count += 1;
        if let Ok(item) = serde_json::from_str::<AuditEntry>(trimmed) {
            last_seq = item.seq;
            if !item.entry_sha256.is_empty() {
                last_hash = item.entry_sha256;
            } else {
                let prev = if item.prev_hash.is_empty() {
                    last_hash.clone()
                } else {
                    item.prev_hash.clone()
                };
                last_hash = compute_entry_sha256(
                    item.seq,
                    &item.time,
                    &item.actor,
                    &item.action,
                    &item.target,
                    &item.status,
                    &prev,
                );
            }
        } else {
            last_seq = non_empty_count;
        }
    }

    if non_empty_count == 0 {
        Ok((0, AUDIT_GENESIS_HASH.to_string()))
    } else {
        Ok((last_seq.max(non_empty_count), last_hash))
    }
}

/// 以只读追加模式（append(true)）向案件目录 audit_log.jsonl 写入单条哈希链审计事件。
/// 写入前获取 OS 排他文件锁（`audit_log.jsonl.lock`），绝不以截断或覆写方式打开日志文件。
pub fn append_log(
    case_dir: &Path,
    actor: &str,
    action: &str,
    target: &str,
    status: AuditStatus,
) -> Result<AuditEntry, String> {
    append_log_with_key(case_dir, actor, action, target, status, None)
}

/// 写入单条审计日志，支持显式传入 `SigningKey`（若为 `None` 且存在 `case_audit_key.json` 则自动签名）。
pub fn append_log_with_key(
    case_dir: &Path,
    actor: &str,
    action: &str,
    target: &str,
    status: AuditStatus,
    explicit_key: Option<&SigningKey>,
) -> Result<AuditEntry, String> {
    let _lock = os_lock::AuditFileLock::acquire(&case_dir.join(AUDIT_LOCK_FILENAME))?;
    let log_path = case_dir.join("audit_log.jsonl");

    let (tail_seq, prev_hash) = read_tail_state_locked(&log_path)?;
    let next_seq = tail_seq + 1;
    let time = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let clean_actor = if actor.trim().is_empty() {
        "取证员".to_string()
    } else {
        actor.trim().to_string()
    };
    let status_str = status.as_str().to_string();
    let entry_sha256 = compute_entry_sha256(
        next_seq,
        &time,
        &clean_actor,
        action,
        target,
        &status_str,
        &prev_hash,
    );

    let owned_key = if explicit_key.is_none() {
        load_case_signing_key(case_dir).ok().flatten()
    } else {
        None
    };
    let signer_ref = explicit_key.or(owned_key.as_ref());
    let ed25519_sig = signer_ref.map(|sk| {
        let sig: Signature = sk.sign(entry_sha256.as_bytes());
        hex::encode(sig.to_bytes())
    });

    let entry = AuditEntry {
        seq: next_seq,
        time,
        actor: clean_actor,
        action: action.to_string(),
        target: target.to_string(),
        status: status_str,
        prev_hash,
        entry_sha256,
        ed25519_sig,
    };

    let line = serde_json::to_string(&entry)
        .map_err(|e| format!("序列化审计日志失败: {e}"))?;

    // 合规红线埋点：必须使用 append(true)，禁止 truncate(true)
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("只读追加写入 audit_log.jsonl 失败: {e}"))?;

    writeln!(file, "{line}")
        .and_then(|_| file.flush())
        .map_err(|e| format!("刷新 audit_log.jsonl 失败: {e}"))?;

    Ok(entry)
}

/// 统计当前案件 audit_log.jsonl 中已记录的审计条数。
pub fn count_logs(case_dir: &Path) -> usize {
    let log_path = case_dir.join("audit_log.jsonl");
    let Ok(file) = File::open(&log_path) else {
        return 0;
    };
    let reader = BufReader::new(file);
    reader
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .count()
}

/// 读取审计日志并按序号倒序排列，供 04 报告页只读表格展示。
pub fn read_logs_desc(case_dir: &Path) -> Result<Vec<AuditEntry>, String> {
    let log_path = case_dir.join("audit_log.jsonl");
    if !log_path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(&log_path).map_err(|e| format!("读取 audit_log.jsonl 失败: {e}"))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| format!("读取审计日志行失败: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(item) = serde_json::from_str::<AuditEntry>(trimmed) {
            entries.push(item);
        }
    }
    entries.sort_by(|a, b| b.seq.cmp(&a.seq));
    Ok(entries)
}

/// 只读复制 audit_log.jsonl 到用户指定导出目标路径（绝不修改源文件）。
pub fn export_logs_jsonl(case_dir: &Path, dest_path: &Path) -> Result<(), String> {
    let log_path = case_dir.join("audit_log.jsonl");
    if !log_path.exists() {
        return Err("当前案件尚无审计日志文件。".to_string());
    }
    fs::copy(&log_path, dest_path)
        .map(|_| ())
        .map_err(|e| format!("导出审计日志失败: {e}"))
}

/// 验证 `audit_log.jsonl` 密码学哈希链与可选 Ed25519 签名：
/// 1. 严格校验 `seq == 1, 2, ...` 连续无缺口/无删行；
/// 2. 校验 `prev_hash` 从 `AUDIT_GENESIS_HASH` 逐条衔接到前一条 `entry_sha256`；
/// 3. 重算每条记录 SHA-256 并比对 `entry_sha256`；
/// 4. 若存在 `ed25519_sig`，使用 `case_audit_key.json` 公钥执行 Ed25519 严格验签。
pub fn verify_audit_chain(case_dir: &Path) -> Result<AuditChainReport, String> {
    let _lock = os_lock::AuditFileLock::acquire(&case_dir.join(AUDIT_LOCK_FILENAME))?;
    verify_audit_chain_locked(case_dir)
}

pub(crate) fn report_audit_snapshot(
    case_dir: &Path,
    verify: bool,
) -> Result<(Vec<AuditEntry>, Option<AuditChainReport>), String> {
    let _lock = os_lock::AuditFileLock::acquire(&case_dir.join(AUDIT_LOCK_FILENAME))?;
    let entries = read_logs_desc(case_dir)?;
    let chain = if verify { Some(verify_audit_chain_locked(case_dir)?) } else { None };
    Ok((entries, chain))
}

fn verify_audit_chain_locked(case_dir: &Path) -> Result<AuditChainReport, String> {
    let log_path = case_dir.join("audit_log.jsonl");
    if !log_path.exists() {
        return Ok(AuditChainReport {
            valid: false,
            total_entries: 0,
            verified_entries: 0,
            broken_at_seq: None,
            head_sha256: AUDIT_GENESIS_HASH.to_string(),
            signature_verified: None,
            detail: "审计日志缺失，无法验真。".to_string(),
        });
    }

    let file = File::open(&log_path).map_err(|e| format!("读取 audit_log.jsonl 失败: {e}"))?;
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| format!("读取审计日志行失败: {e}"))?;
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(trimmed.to_string());
        }
    }

    let total_entries = lines.len();
    if total_entries == 0 {
        return Ok(AuditChainReport {
            valid: false,
            total_entries: 0,
            verified_entries: 0,
            broken_at_seq: None,
            head_sha256: AUDIT_GENESIS_HASH.to_string(),
            signature_verified: None,
            detail: "审计日志为空，无法验真。".to_string(),
        });
    }

    let verifying_key = load_case_verifying_key(case_dir)?;
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    let mut verified_entries = 0usize;
    let mut saw_signature = false;

    for (idx, raw) in lines.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        let entry: AuditEntry = match serde_json::from_str(raw) {
            Ok(e) => e,
            Err(err) => {
                return Ok(AuditChainReport {
                    valid: false,
                    total_entries,
                    verified_entries,
                    broken_at_seq: Some(expected_seq),
                    head_sha256: expected_prev,
                    signature_verified: if saw_signature { Some(false) } else { None },
                    detail: format!("第 {expected_seq} 条审计记录 JSON 结构损坏或遭篡改: {err}"),
                });
            }
        };

        if idx == 0 && case_dir.join("case_meta.json").is_file() && entry.action != "CASE_CREATE" {
            return Ok(AuditChainReport {
                valid: false, total_entries, verified_entries: 0, broken_at_seq: Some(1),
                head_sha256: AUDIT_GENESIS_HASH.into(), signature_verified: None,
                detail: "案件审计链缺少建案首条记录。".into(),
            });
        }
        if entry.seq != expected_seq {
            return Ok(AuditChainReport {
                valid: false,
                total_entries,
                verified_entries,
                broken_at_seq: Some(expected_seq),
                head_sha256: expected_prev,
                signature_verified: if saw_signature { Some(false) } else { None },
                detail: format!(
                    "审计序号断裂：期望 seq={}，实际读到 seq={}（疑似删行或插入）。",
                    expected_seq, entry.seq
                ),
            });
        }

        if !entry.prev_hash.eq_ignore_ascii_case(&expected_prev) {
            return Ok(AuditChainReport {
                valid: false,
                total_entries,
                verified_entries,
                broken_at_seq: Some(entry.seq),
                head_sha256: expected_prev.clone(),
                signature_verified: if saw_signature { Some(false) } else { None },
                detail: format!(
                    "第 {} 条审计记录前置哈希断链：期望 {}，实际 {}。",
                    entry.seq, expected_prev, entry.prev_hash
                ),
            });
        }

        let recomputed = compute_entry_sha256(
            entry.seq,
            &entry.time,
            &entry.actor,
            &entry.action,
            &entry.target,
            &entry.status,
            &entry.prev_hash,
        );
        if entry.entry_sha256.is_empty() || !entry.entry_sha256.eq_ignore_ascii_case(&recomputed) {
            return Ok(AuditChainReport {
                valid: false,
                total_entries,
                verified_entries,
                broken_at_seq: Some(entry.seq),
                head_sha256: expected_prev,
                signature_verified: if saw_signature { Some(false) } else { None },
                detail: format!(
                    "第 {} 条审计记录 SHA-256 摘要不匹配（内容遭篡改）：记录值={}，重算值={}。",
                    entry.seq, entry.entry_sha256, recomputed
                ),
            });
        }

        if let Some(sig_hex) = &entry.ed25519_sig {
            saw_signature = true;
            let Some(vk) = &verifying_key else {
                return Ok(AuditChainReport {
                    valid: false,
                    total_entries,
                    verified_entries,
                    broken_at_seq: Some(entry.seq),
                    head_sha256: expected_prev,
                    signature_verified: Some(false),
                    detail: format!(
                        "第 {} 条审计记录包含 Ed25519 签名，但缺少 {AUDIT_KEY_FILENAME} 公钥文件。",
                        entry.seq
                    ),
                });
            };
            let sig_bytes = match hex::decode(sig_hex.trim()) {
                Ok(b) => b,
                Err(_) => {
                    return Ok(AuditChainReport {
                        valid: false,
                        total_entries,
                        verified_entries,
                        broken_at_seq: Some(entry.seq),
                        head_sha256: expected_prev,
                        signature_verified: Some(false),
                        detail: format!("第 {} 条审计记录 Ed25519 签名编码无效。", entry.seq),
                    });
                }
            };
            let sig_arr: [u8; 64] = match sig_bytes.try_into() {
                Ok(a) => a,
                Err(_) => {
                    return Ok(AuditChainReport {
                        valid: false,
                        total_entries,
                        verified_entries,
                        broken_at_seq: Some(entry.seq),
                        head_sha256: expected_prev,
                        signature_verified: Some(false),
                        detail: format!("第 {} 条审计记录 Ed25519 签名长度异常。", entry.seq),
                    });
                }
            };
            let sig = Signature::from_bytes(&sig_arr);
            if vk.verify_strict(recomputed.as_bytes(), &sig).is_err() {
                return Ok(AuditChainReport {
                    valid: false,
                    total_entries,
                    verified_entries,
                    broken_at_seq: Some(entry.seq),
                    head_sha256: expected_prev,
                    signature_verified: Some(false),
                    detail: format!("第 {} 条审计记录 Ed25519 验签失败。", entry.seq),
                });
            }
        }

        expected_prev = recomputed;
        verified_entries += 1;
    }

    Ok(AuditChainReport {
        valid: true,
        total_entries,
        verified_entries,
        broken_at_seq: None,
        head_sha256: expected_prev,
        signature_verified: if saw_signature { Some(true) } else { None },
        detail: format!(
            "审计链验真通过：共 {} 条记录，哈希链连续完整{}。",
            verified_entries,
            if saw_signature {
                "，Ed25519 签名校验通过"
            } else {
                ""
            }
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn established_case_requires_its_creation_record() {
        let tmp = TempDir::new().unwrap();
        let meta = crate::case_store::create_case(tmp.path(), "check", "review").unwrap();
        let dir = Path::new(&meta.case_dir);
        let log = dir.join("audit_log.jsonl");
        assert!(verify_audit_chain(dir).unwrap().valid);
        std::fs::rename(&log, dir.join("original.jsonl")).unwrap();
        let missing = verify_audit_chain(dir).unwrap();
        assert!(!missing.valid && missing.detail.contains("缺失"));
        std::fs::write(&log, b"").unwrap();
        let empty = verify_audit_chain(dir).unwrap();
        assert!(!empty.valid && empty.detail.contains("为空"));
        append_log(dir, "review", "READ", "test", AuditStatus::Success).unwrap();
        assert!(!verify_audit_chain(dir).unwrap().valid);
    }

    #[test]
    fn audit_chain_detects_tamper_and_deleted_line() {
        let tmp = TempDir::new().unwrap();
        let case_dir = tmp.path();

        let e1 = append_log(case_dir, "alice", "CASE_CREATE", "001-demo", AuditStatus::Success)
            .unwrap();
        let e2 = append_log(case_dir, "alice", "EVIDENCE_LOAD_RO", "img.vhd", AuditStatus::Success)
            .unwrap();
        let e3 = append_log(case_dir, "alice", "REPORT_EXPORT_MD", "rep.md", AuditStatus::Success)
            .unwrap();

        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, AUDIT_GENESIS_HASH);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_sha256);
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_hash, e2.entry_sha256);

        let report = verify_audit_chain(case_dir).unwrap();
        assert!(report.valid);
        assert_eq!(report.total_entries, 3);
        assert_eq!(report.verified_entries, 3);
        assert_eq!(report.broken_at_seq, None);
        assert_eq!(report.head_sha256, e3.entry_sha256);
        assert_eq!(report.signature_verified, None);

        // Tamper 1 byte in line 2's target field
        let log_path = case_dir.join("audit_log.jsonl");
        let original = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        let tampered_line2 = lines[1].replace("img.vhd", "img.vhe");
        let tampered = format!("{}\n{}\n{}\n", lines[0], tampered_line2, lines[2]);
        fs::write(&log_path, tampered).unwrap();

        let bad_tamper = verify_audit_chain(case_dir).unwrap();
        assert!(!bad_tamper.valid);
        assert_eq!(bad_tamper.broken_at_seq, Some(2));
        assert_eq!(bad_tamper.verified_entries, 1);

        // Delete line 2 completely
        let deleted = format!("{}\n{}\n", lines[0], lines[2]);
        fs::write(&log_path, deleted).unwrap();
        let bad_delete = verify_audit_chain(case_dir).unwrap();
        assert!(!bad_delete.valid);
        assert_eq!(bad_delete.broken_at_seq, Some(2));
    }

    #[test]
    fn audit_chain_with_ed25519_signing_and_tamper_detection() {
        let tmp = TempDir::new().unwrap();
        let case_dir = tmp.path();
        let key_info = enable_case_audit_signing(case_dir).unwrap();
        assert_eq!(key_info.algorithm, "Ed25519");

        let e1 = append_log(case_dir, "bob", "CASE_CREATE", "c1", AuditStatus::Success).unwrap();
        let e2 = append_log(case_dir, "bob", "VERIFY_HASH", "c1", AuditStatus::Success).unwrap();
        assert!(e1.ed25519_sig.is_some());
        assert!(e2.ed25519_sig.is_some());

        let rep = verify_audit_chain(case_dir).unwrap();
        assert!(rep.valid);
        assert_eq!(rep.signature_verified, Some(true));

        // Corrupt signature in entry 2
        let log_path = case_dir.join("audit_log.jsonl");
        let raw = fs::read_to_string(&log_path).unwrap();
        let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
        let mut parsed2: AuditEntry = serde_json::from_str(&lines[1]).unwrap();
        let mut bad_sig = parsed2.ed25519_sig.take().unwrap();
        let flipped = if bad_sig.starts_with('0') { "1" } else { "0" };
        bad_sig.replace_range(0..1, flipped);
        parsed2.ed25519_sig = Some(bad_sig);
        lines[1] = serde_json::to_string(&parsed2).unwrap();
        fs::write(&log_path, lines.join("\n") + "\n").unwrap();

        let bad_rep = verify_audit_chain(case_dir).unwrap();
        assert!(!bad_rep.valid);
        assert_eq!(bad_rep.broken_at_seq, Some(2));
        assert_eq!(bad_rep.signature_verified, Some(false));
    }

    #[test]
    fn concurrent_append_log_is_race_free() {
        let tmp = TempDir::new().unwrap();
        let case_dir = Arc::new(tmp.path().to_path_buf());
        let threads = 8usize;
        let per_thread = 15usize;

        let mut handles = Vec::new();
        for tid in 0..threads {
            let dir = Arc::clone(&case_dir);
            handles.push(std::thread::spawn(move || {
                for step in 0..per_thread {
                    append_log(
                        &dir,
                        &format!("worker-{tid}"),
                        "CONCURRENT_OP",
                        &format!("item-{tid}-{step}"),
                        AuditStatus::Success,
                    )
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let total = threads * per_thread;
        assert_eq!(count_logs(&case_dir), total);
        let report = verify_audit_chain(&case_dir).unwrap();
        assert!(report.valid, "chain failed: {}", report.detail);
        assert_eq!(report.total_entries, total);
        assert_eq!(report.verified_entries, total);
    }

    #[test]
    fn ed25519_signing_key_uses_dpapi_and_reads_legacy_plaintext() {
        let tmp = TempDir::new().unwrap();
        let dpapi_dir = tmp.path().join("dpapi_case");
        fs::create_dir_all(&dpapi_dir).unwrap();
        let key_info = enable_case_audit_signing(&dpapi_dir).unwrap();
        #[cfg(windows)]
        {
            assert!(key_info.dpapi_secret_hex.is_some());
            assert!(key_info.secret_key_hex.is_none());
            let raw_json = fs::read_to_string(dpapi_dir.join(AUDIT_KEY_FILENAME)).unwrap();
            assert!(!raw_json.contains("secret_key_hex"));
        }
        let e = append_log(&dpapi_dir, "alice", "CASE_CREATE", "c1", AuditStatus::Success).unwrap();
        assert!(e.ed25519_sig.is_some());
        let rep = verify_audit_chain(&dpapi_dir).unwrap();
        assert!(rep.valid);
        assert_eq!(rep.signature_verified, Some(true));

        // Verify backward compatibility with legacy plaintext secret_key_hex files
        let legacy_dir = tmp.path().join("legacy_case");
        fs::create_dir_all(&legacy_dir).unwrap();
        let seed = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let legacy_file = CaseAuditKeyFile {
            key_id: "legacykeyid00001".to_string(),
            algorithm: "Ed25519".to_string(),
            public_key_hex: pub_hex,
            dpapi_secret_hex: None,
            secret_key_hex: Some(hex::encode(seed)),
            created_at_utc: "2026-01-01 00:00:00 UTC".to_string(),
        };
        fs::write(
            legacy_dir.join(AUDIT_KEY_FILENAME),
            serde_json::to_string_pretty(&legacy_file).unwrap(),
        )
        .unwrap();
        let le = append_log(&legacy_dir, "alice", "CASE_CREATE", "c2", AuditStatus::Success).unwrap();
        assert!(le.ed25519_sig.is_some());
        let lrep = verify_audit_chain(&legacy_dir).unwrap();
        assert!(lrep.valid);
        assert_eq!(lrep.signature_verified, Some(true));
    }
}

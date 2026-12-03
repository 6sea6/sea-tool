//! 流式分块哈希固定与复核器
//! 严格遵守合规红线：采用固定 4 MB（4,194,304 B）缓冲区分块流式读取原始证据，
//! 以只读模式打开文件句柄并实时汇报字节进度，严禁一次性将整盘镜像读入内存。

use crate::types::VirtualBlockDevice;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use crate::case_store::{EvidencePart, SourceEvidenceMeta, normalize_existing_path};

/// 固定 4 MB 流式分块缓冲区大小（4,194,304 字节）
pub const STREAM_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashResult {
    pub sha256: String,
    pub md5: String,
    pub blake3: String,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverifyResult {
    pub computed_sha256: String,
    pub computed_md5: String,
    pub computed_blake3: String,
    pub total_bytes: u64,
    pub is_match: bool,
    pub baseline_established: bool,
}

/// Computes SHA-256, MD5, and BLAKE3 over an in-memory byte slice.
pub fn hash_bytes(data: &[u8]) -> HashResult {
    let sha = Sha256::digest(data);
    let md5 = Md5::digest(data);
    let b3 = blake3::hash(data);
    HashResult {
        sha256: hex::encode(sha),
        md5: hex::encode(md5),
        blake3: b3.to_hex().to_string(),
        total_bytes: data.len() as u64,
    }
}

/// 以严格只读模式打开镜像并按 4 MB 分块流式计算 SHA-256、MD5 与 BLAKE3，
/// 每读取完一个分块通过回调汇报累计字节数与文件总字节数。
pub fn stream_hash_file<F>(path: &Path, on_progress: F) -> Result<HashResult, String>
where
    F: FnMut(u64, u64),
{
    stream_hash_file_cancellable(path, None, on_progress)
}

pub fn stream_hash_file_cancellable<F>(
    path: &Path,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> Result<HashResult, String>
where
    F: FnMut(u64, u64),
{
    // 合规红线：严格只读二进制句柄打开（read(true), write(false)）
    let mut file = OpenOptions::new()
        .read(true)
        .write(false)
        .open(path)
        .map_err(|e| format!("只读打开镜像失败 ({}): {e}", path.display()))?;

    let metadata = file
        .metadata()
        .map_err(|e| format!("读取镜像文件元数据失败: {e}"))?;
    let total_bytes = metadata.len();
    if total_bytes == 0 {
        return Err("镜像文件为空（0 字节），无法执行取证固定。".to_string());
    }

    let mut buffer = vec![0u8; STREAM_CHUNK_BYTES];
    let mut sha256 = Sha256::new();
    let mut md5 = Md5::new();
    let mut b3 = blake3::Hasher::new();
    let mut processed: u64 = 0;

    on_progress(0, total_bytes);
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("任务已由取证人员取消".to_string());
        }
        let n = file
            .read(&mut buffer)
            .map_err(|e| format!("流式读取镜像数据块失败: {e}"))?;
        if n == 0 {
            break;
        }
        sha256.update(&buffer[..n]);
        md5.update(&buffer[..n]);
        b3.update(&buffer[..n]);
        processed += n as u64;
        on_progress(processed, total_bytes);
    }

    if processed != total_bytes { return Err("读取期间镜像长度发生变化".into()); }
    Ok(HashResult {
        sha256: hex::encode(sha256.finalize()),
        md5: hex::encode(md5.finalize()),
        blake3: b3.finalize().to_hex().to_string(),
        total_bytes,
    })
}

pub(crate) fn image_paths(dev: &dyn VirtualBlockDevice, input: &Path) -> Vec<PathBuf> {
    if dev.backing_paths().is_empty() {
        return vec![normalize_existing_path(input)];
    }
    dev.backing_paths()
        .iter()
        .map(|p| normalize_existing_path(p))
        .collect()
}

// The aggregate is the digest of the ordered physical byte streams. For a single
// component this is exactly the historical container digest.
#[cfg(test)]
pub(crate) fn hash_parts(
    paths: &[PathBuf],
    progress: impl FnMut(u64, u64),
) -> Result<(HashResult, Vec<EvidencePart>), String> {
    hash_parts_cancellable(paths, None, progress)
}

pub(crate) fn hash_parts_cancellable(
    paths: &[PathBuf],
    cancel: Option<&AtomicBool>,
    mut progress: impl FnMut(u64, u64),
) -> Result<(HashResult, Vec<EvidencePart>), String> {
    let sizes = paths
        .iter()
        .map(|p| {
            std::fs::metadata(p)
                .map(|m| m.len())
                .map_err(|e| format!("证据不完整：{} ({e})", p.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let total = sizes
        .iter()
        .try_fold(0u64, |a, b| a.checked_add(*b))
        .ok_or("证据过大")?;
    let (mut sha, mut md5, mut b3) = (Sha256::new(), Md5::new(), blake3::Hasher::new());
    let mut parts = Vec::new();
    let mut buf = vec![0; STREAM_CHUNK_BYTES];
    let mut done = 0;
    progress(0, total);
    for (path, size) in paths.iter().zip(sizes) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("任务已由取证人员取消".to_string());
        }
        let mut file = std::fs::File::open(path)
            .map_err(|e| format!("证据不完整：{} ({e})", path.display()))?;
        let mut part = Sha256::new();
        let start = done;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err("任务已由取证人员取消".to_string());
            }
            let n = file.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let bytes = &buf[..n];
            if paths.len() > 1 {
                part.update(bytes);
            }
            sha.update(bytes);
            md5.update(bytes);
            b3.update(bytes);
            done += n as u64;
            progress(done, total);
        }
        if done - start != size || size == 0 {
            return Err(format!("证据大小异常：{}", path.display()));
        }
        let digest = if paths.len() == 1 {
            sha.clone().finalize()
        } else {
            part.finalize()
        };
        parts.push(EvidencePart {
            path: path.clone(),
            size,
            sha256: hex::encode(digest),
        });
    }
    Ok((
        HashResult {
            sha256: hex::encode(sha.finalize()),
            md5: hex::encode(md5.finalize()),
            blake3: b3.finalize().to_hex().to_string(),
            total_bytes: done,
        },
        parts,
    ))
}

pub fn reverify_source(
    src: &SourceEvidenceMeta,
    progress: impl FnMut(u64, u64),
) -> Result<ReverifyResult, String> {
    reverify_source_cancellable(src, None, progress)
}

/// Returns true when a stored digest is unset or deferred (`""`, `"Pending"`, `"LogicalDir"`).
pub fn is_pending_hash(digest: &str) -> bool {
    let trimmed = digest.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("Pending")
        || trimmed.eq_ignore_ascii_case("LogicalDir")
}

pub fn reverify_source_cancellable(
    src: &SourceEvidenceMeta,
    cancel: Option<&AtomicBool>,
    progress: impl FnMut(u64, u64),
) -> Result<ReverifyResult, String> {
    let path = Path::new(&src.path);
    let composite =
        src.container_format.starts_with("EWF") || src.container_format == "Differencing VHD";
    if src.parts.is_empty() {
        if composite || src.kind == crate::types::EvidenceKind::CompositeDisk {
            return Err("旧案件未固定分段或父盘清单，请重新固定完整证据后复核。".into());
        }
        return reverify_file_hash_cancellable(path, &src.initial_sha256, cancel, progress);
    }
    for part in &src.parts {
        if !part.path.is_file() {
            return Err(format!("证据不完整：缺少 {}", part.path.display()));
        }
    }
    let paths = if src.kind == crate::types::EvidenceKind::CompositeDisk {
        let config = src.composite_config.as_ref().ok_or("缺少复合卷成员清单")?;
        let dev = crate::block_dev::CompositeBlockDevice::open(config)?;
        image_paths(&dev, path)
    } else if src.container_format.starts_with("EWF") {
        crate::block_dev::ewf_paged::discover_ewf_segments(path)?
            .iter()
            .map(|p| normalize_existing_path(p))
            .collect()
    } else if composite {
        let dev =
            crate::block_dev::open_image_device(path).map_err(|e| format!("证据不完整：{e}"))?;
        image_paths(dev.as_ref(), path)
    } else {
        vec![normalize_existing_path(path)]
    };
    if !paths.iter().eq(src.parts.iter().map(|p| &p.path)) {
        return Err("证据不完整或依赖清单已改变".into());
    }
    let (hash, parts) = hash_parts_cancellable(&paths, cancel, progress)?;
    let baseline_pending = is_pending_hash(&src.initial_sha256);
    let parts_match = src.parts.len() == parts.len()
        && src.parts.iter().zip(parts.iter()).all(|(expected, actual)| {
            expected.path == actual.path
                && expected.size == actual.size
                && (is_pending_hash(&expected.sha256)
                    || expected.sha256.eq_ignore_ascii_case(&actual.sha256))
        });
    let is_match = !baseline_pending && parts_match && hash.sha256.eq_ignore_ascii_case(src.initial_sha256.trim());
    Ok(ReverifyResult {
        is_match,
        baseline_established: baseline_pending && parts_match,
        computed_sha256: hash.sha256,
        computed_md5: hash.md5,
        computed_blake3: hash.blake3,
        total_bytes: hash.total_bytes,
    })
}

pub fn verify_case_source(
    case_dir: &Path,
    src: &SourceEvidenceMeta,
    progress: impl FnMut(u64, u64),
) -> Result<ReverifyResult, String> {
    verify_case_source_cancellable(case_dir, src, None, progress)
}

/// Cancellable variant of `verify_case_source`. Cancelled runs abort cleanly without overwriting prior verification state.
pub fn verify_case_source_cancellable(
    case_dir: &Path,
    src: &SourceEvidenceMeta,
    cancel: Option<&AtomicBool>,
    progress: impl FnMut(u64, u64),
) -> Result<ReverifyResult, String> {
    let result = reverify_source_cancellable(src, cancel, progress);
    if result.is_err() && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return result;
    }
    record_verification(case_dir, src, &result)?;
    result
}

pub(crate) fn record_verification(
    case_dir: &Path,
    src: &SourceEvidenceMeta,
    result: &Result<ReverifyResult, String>,
) -> Result<(), String> {
    crate::case_store::update_source_meta(case_dir, src, |meta| {
        let now_utc = chrono::Utc::now()
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string();
        let verified_sha = result.as_ref().ok().map(|r| r.computed_sha256.clone());
        let passed = result.as_ref().ok().filter(|r| !r.baseline_established).map(|r| r.is_match);
        let err_msg = result.as_ref().err().cloned();

        let matched_sid = meta
            .sources
            .iter()
            .find(|s| (!src.source_id.is_empty() && s.source_id == src.source_id) || s.matches(src))
            .map(|s| s.source_id.clone());

        let apply_to_entry = |current: &mut SourceEvidenceMeta| {
            if let Some(r) = result.as_ref().ok().filter(|r| r.is_match || r.baseline_established) {
                if is_pending_hash(&current.initial_sha256) {
                    current.initial_sha256 = r.computed_sha256.clone();
                }
                if is_pending_hash(&current.initial_md5) && !r.computed_md5.is_empty() {
                    current.initial_md5 = r.computed_md5.clone();
                }
                if current.parts.len() == 1 && is_pending_hash(&current.parts[0].sha256) {
                    current.parts[0].sha256 = r.computed_sha256.clone();
                }
            }
            current.verified_at_utc = passed.map(|_| now_utc.clone());
            current.verified_sha256 = passed.and(verified_sha.clone());
            current.verify_passed = passed;
            current.verification_error = err_msg.clone();
        };

        if let Some(ref sid) = matched_sid {
            if let Some(slot) = meta.sources.iter_mut().find(|s| &s.source_id == sid) {
                apply_to_entry(slot);
            }
            if meta.active_source_id.as_deref() == Some(sid.as_str()) {
                if let Some(ref mut legacy_slot) = meta.source_image {
                    apply_to_entry(legacy_slot);
                }
            }
        } else if let Some(ref mut current) = meta.source_image {
            apply_to_entry(current);
        }
    })?;
    Ok(())
}

/// 流式分块（4 MB）计算逻辑虚拟块设备 `[0, logical_size)` 的 SHA-256、MD5 与 BLAKE3；
/// 对稀疏零块直接跳过物理读盘并馈入静态零缓冲区。
pub fn stream_hash_device<F>(
    dev: &dyn VirtualBlockDevice,
    mut on_progress: F,
) -> Result<HashResult, String>
where
    F: FnMut(u64, u64),
{
    let total_bytes = dev.logical_size();
    if total_bytes == 0 {
        return Err("虚拟块设备逻辑大小为 0 字节，无法计算哈希。".to_string());
    }

    let mut buffer = vec![0u8; STREAM_CHUNK_BYTES];
    let zero_buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut sha256 = Sha256::new();
    let mut md5 = Md5::new();
    let mut b3 = blake3::Hasher::new();
    let mut offset: u64 = 0;

    on_progress(0, total_bytes);
    while offset < total_bytes {
        let want = ((total_bytes - offset) as usize).min(STREAM_CHUNK_BYTES);
        if dev.is_zero_range(offset, want as u64) {
            sha256.update(&zero_buf[..want]);
            md5.update(&zero_buf[..want]);
            b3.update(&zero_buf[..want]);
            offset += want as u64;
            on_progress(offset, total_bytes);
            continue;
        }
        let n = dev.read_at(offset, &mut buffer[..want])?;
        if n == 0 {
            return Err(format!(
                "流式哈希虚拟设备时提前遇到 EOF (offset={offset}/{total_bytes})"
            ));
        }
        sha256.update(&buffer[..n]);
        md5.update(&buffer[..n]);
        b3.update(&buffer[..n]);
        offset += n as u64;
        on_progress(offset, total_bytes);
    }

    Ok(HashResult {
        sha256: hex::encode(sha256.finalize()),
        md5: hex::encode(md5.finalize()),
        blake3: b3.finalize().to_hex().to_string(),
        total_bytes,
    })
}

/// 对已固定的原始镜像再次执行 4 MB 分块流式 SHA-256 复核，并与初算指纹严格比对。
pub fn reverify_file_hash<F>(
    path: &Path,
    expected_sha256: &str,
    on_progress: F,
) -> Result<ReverifyResult, String>
where
    F: FnMut(u64, u64),
{
    reverify_file_hash_cancellable(path, expected_sha256, None, on_progress)
}

pub fn reverify_file_hash_cancellable<F>(
    path: &Path,
    expected_sha256: &str,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<ReverifyResult, String>
where
    F: FnMut(u64, u64),
{
    let result = stream_hash_file_cancellable(path, cancel, on_progress)?;
    let baseline_established = is_pending_hash(expected_sha256);
    let is_match = !baseline_established && result.sha256.eq_ignore_ascii_case(expected_sha256.trim());
    Ok(ReverifyResult {
        computed_sha256: result.sha256,
        computed_md5: result.md5,
        computed_blake3: result.blake3,
        total_bytes: result.total_bytes,
        is_match,
        baseline_established,
    })
}

#[cfg(test)]
pub(crate) fn assert_compound_verification(
    dev: &dyn VirtualBlockDevice,
    entry: &Path,
    dependency: &Path,
) {
    let paths = image_paths(dev, entry);
    assert_eq!(paths.len(), 2);
    let (hash, parts) = hash_parts(&paths, |_, _| {}).unwrap();
    let mut src = SourceEvidenceMeta {
        path: entry.display().to_string(),
        container_format: dev.container_info().format_name.clone(),
        total_bytes: hash.total_bytes,
        initial_sha256: hash.sha256,
        initial_md5: hash.md5,
        parts,
        ..Default::default()
    };
    assert!(reverify_source(&src, |_, _| {}).unwrap().is_match);
    std::fs::rename(dependency, dependency.with_extension("offline")).unwrap();
    assert!(reverify_source(&src, |_, _| {})
        .unwrap_err()
        .contains("不完整"));
    src.parts.clear();
    assert!(reverify_source(&src, |_, _| {}).is_err());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::RawBlockDevice;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn stream_hash_file_and_device_match_with_blake3() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("sample.dd");
        let mut data = vec![0u8; STREAM_CHUNK_BYTES + 12345];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 31 + 5) & 0xFF) as u8;
        }
        fs::write(&p, &data).unwrap();

        let expected = hash_bytes(&data);
        let file_res = stream_hash_file(&p, |_, _| {}).unwrap();
        assert_eq!(file_res, expected);

        let dev = RawBlockDevice::open(&p).unwrap();
        let dev_res = stream_hash_device(&dev, |_, _| {}).unwrap();
        assert_eq!(dev_res, expected);

        let rev = reverify_file_hash(&p, &expected.sha256, |_, _| {}).unwrap();
        assert!(rev.is_match);
        assert_eq!(rev.computed_blake3, expected.blake3);
    }
}

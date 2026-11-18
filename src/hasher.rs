//! 流式分块哈希固定与复核器
//! 严格遵守合规红线：采用固定 4 MB（4,194,304 B）缓冲区分块流式读取原始证据，
//! 以只读模式打开文件句柄并实时汇报字节进度，严禁一次性将整盘镜像读入内存。

use crate::types::VirtualBlockDevice;
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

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
pub fn stream_hash_file<F>(path: &Path, mut on_progress: F) -> Result<HashResult, String>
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

    Ok(HashResult {
        sha256: hex::encode(sha256.finalize()),
        md5: hex::encode(md5.finalize()),
        blake3: b3.finalize().to_hex().to_string(),
        total_bytes,
    })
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
    let result = stream_hash_file(path, on_progress)?;
    let is_match = result
        .sha256
        .eq_ignore_ascii_case(expected_sha256.trim());
    Ok(ReverifyResult {
        computed_sha256: result.sha256,
        computed_md5: result.md5,
        computed_blake3: result.blake3,
        total_bytes: result.total_bytes,
        is_match,
    })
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

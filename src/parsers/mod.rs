//! Pure-Rust artifact parsers (Windows Registry Hive, EVTX, Browser, LNK, Prefetch, and Linux logs).

use chrono::DateTime;

pub mod binary_inspect;
pub mod browser_parser;
pub mod evtx_parser;
pub mod linux_artifacts;
pub mod lnk_parser;
pub mod prefetch_parser;
pub mod reg_hive;

const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const FILETIME_MAX_PLAUSIBLE_TICKS: u64 = 265_000_000_000_000_000; // ~year 2440

/// 将 Windows FILETIME（自 1601-01-01 起的 100ns 计数）转换为 `("YYYY-MM-DD HH:MM:SS", epoch_millis)`。
pub(crate) fn filetime_to_utc(ft: u64) -> Option<(String, i64)> {
    if ft < FILETIME_UNIX_EPOCH_TICKS || ft > FILETIME_MAX_PLAUSIBLE_TICKS {
        return None;
    }
    let unix_millis = ((ft - FILETIME_UNIX_EPOCH_TICKS) / 10_000) as i64;
    let dt = DateTime::from_timestamp_millis(unix_millis)?;
    Some((dt.format("%Y-%m-%d %H:%M:%S").to_string(), unix_millis))
}

/// ROT13 解码（用于 UserAssist 注册表键值还原）
pub(crate) fn rot13_decode(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            _ => c,
        })
        .collect()
}

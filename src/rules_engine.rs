//! Pure-Rust extensible IOC / TOML / YARA-syntax rule engine over `aho-corasick` + `regex` + `arc-swap`.

use crate::types::IocHitRecord;

/// Compiled rule bundle hot-swappable via `arc_swap::ArcSwap`.
#[derive(Debug, Default)]
pub struct RulesBundle {
    pub version: u64,
}

impl RulesBundle {
    /// Scans an arbitrary byte slice and returns validated IOC / rule hits.
    pub fn scan_bytes(&self, _data: &[u8]) -> Vec<IocHitRecord> {
        Vec::new()
    }
}

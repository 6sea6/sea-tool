//! Byte/sector-anchored evidence bookmarks and causal graph persistence (`EvidenceEdge`).

use crate::case_sqlite::CaseSqliteStore;
use crate::types::{
    ByteSectorAnchor, CausalEdgeKind, EvidenceBookmark, EvidenceEdge, EvidenceTag,
    VirtualBlockDevice,
};
use sha2::{Digest, Sha256};
use std::path::Path;

const ANCHOR_READ_CHUNK: usize = 64 * 1024;

/// Captures a cryptographic `ByteSectorAnchor` over `[byte_offset, byte_offset + byte_len)`
/// from a read-only `VirtualBlockDevice` using bounded 64 KiB streaming reads.
pub fn capture_sector_anchor(
    dev: &dyn VirtualBlockDevice,
    partition_index: Option<usize>,
    byte_offset: u64,
    byte_len: u64,
) -> Result<ByteSectorAnchor, String> {
    let total_size = dev.logical_size();
    let end = byte_offset
        .checked_add(byte_len)
        .ok_or_else(|| "锚点字节偏移与长度之和发生整数溢出。".to_string())?;
    if end > total_size {
        return Err(format!(
            "锚点范围 [{byte_offset}, {end}) 超出设备逻辑大小 {total_size} 字节。"
        ));
    }

    let sector_bytes = dev.sector_size().max(1) as u64;
    let start_sector = byte_offset / sector_bytes;
    let mut hasher = Sha256::new();

    if byte_len > 0 {
        let mut buf = vec![0u8; ANCHOR_READ_CHUNK.min(byte_len as usize)];
        let mut cur = byte_offset;
        while cur < end {
            let chunk_len = ((end - cur) as usize).min(buf.len());
            dev.read_exact_at(cur, &mut buf[..chunk_len])?;
            hasher.update(&buf[..chunk_len]);
            cur += chunk_len as u64;
        }
    }

    Ok(ByteSectorAnchor {
        partition_index,
        start_sector,
        byte_offset,
        byte_len,
        region_sha256: hex::encode(hasher.finalize()),
    })
}

/// Re-reads the disk region referenced by `anchor` and verifies its SHA-256 digest matches.
pub fn verify_sector_anchor(
    dev: &dyn VirtualBlockDevice,
    anchor: &ByteSectorAnchor,
) -> Result<bool, String> {
    let recomputed = capture_sector_anchor(
        dev,
        anchor.partition_index,
        anchor.byte_offset,
        anchor.byte_len,
    )?;
    Ok(recomputed
        .region_sha256
        .eq_ignore_ascii_case(&anchor.region_sha256))
}

/// In-memory view and SQLite persistence wrapper for anchored bookmarks and causal edges.
#[derive(Debug, Clone, Default)]
pub struct EvidenceGraph {
    pub bookmarks: Vec<EvidenceBookmark>,
    pub edges: Vec<EvidenceEdge>,
}

impl EvidenceGraph {
    /// Loads all anchored bookmarks and causal edges from `case_dir/case_index.db`.
    pub fn load_from_case(case_dir: &Path) -> Result<Self, String> {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        let bookmarks = store.list_bookmarks()?;
        let edges = store.list_edges()?;
        Ok(Self { bookmarks, edges })
    }

    /// Persists a new `EvidenceBookmark` into `case_dir/case_index.db`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_bookmark(
        case_dir: &Path,
        file_id: Option<usize>,
        carved_hit_id: Option<u64>,
        tag: EvidenceTag,
        title: &str,
        note: &str,
        anchor: ByteSectorAnchor,
        actor: &str,
    ) -> Result<EvidenceBookmark, String> {
        if title.trim().is_empty() {
            return Err("证据书签标题不能为空。".to_string());
        }
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        store.insert_bookmark(file_id, carved_hit_id, tag, title.trim(), note, &anchor, actor)
    }

    /// Lists all `EvidenceBookmark` entries persisted for `case_dir`.
    pub fn list_bookmarks(case_dir: &Path) -> Result<Vec<EvidenceBookmark>, String> {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        store.list_bookmarks()
    }

    /// Persists a new directed causal edge (`EvidenceEdge`) into `case_dir/case_index.db`.
    pub fn add_edge(
        case_dir: &Path,
        from_node: &str,
        to_node: &str,
        kind: CausalEdgeKind,
        rationale: &str,
    ) -> Result<EvidenceEdge, String> {
        if from_node.trim().is_empty() || to_node.trim().is_empty() {
            return Err("因果图谱边的起点与终点节点标识不能为空。".to_string());
        }
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        store.insert_edge(from_node.trim(), to_node.trim(), kind, rationale)
    }

    /// Lists all `EvidenceEdge` entries persisted for `case_dir`.
    pub fn list_edges(case_dir: &Path) -> Result<Vec<EvidenceEdge>, String> {
        let store = CaseSqliteStore::open_or_create(case_dir)?;
        store.list_edges()
    }

    /// Adds a bookmark to both SQLite storage and this in-memory `EvidenceGraph`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_bookmark(
        &mut self,
        case_dir: &Path,
        file_id: Option<usize>,
        carved_hit_id: Option<u64>,
        tag: EvidenceTag,
        title: &str,
        note: &str,
        anchor: ByteSectorAnchor,
        actor: &str,
    ) -> Result<EvidenceBookmark, String> {
        let bm = Self::add_bookmark(
            case_dir,
            file_id,
            carved_hit_id,
            tag,
            title,
            note,
            anchor,
            actor,
        )?;
        self.bookmarks.push(bm.clone());
        Ok(bm)
    }

    /// Adds a causal edge to both SQLite storage and this in-memory `EvidenceGraph`.
    pub fn record_edge(
        &mut self,
        case_dir: &Path,
        from_node: &str,
        to_node: &str,
        kind: CausalEdgeKind,
        rationale: &str,
    ) -> Result<EvidenceEdge, String> {
        let edge = Self::add_edge(case_dir, from_node, to_node, kind, rationale)?;
        self.edges.push(edge.clone());
        Ok(edge)
    }

    /// Returns all edges where `from_node == node` or `to_node == node`.
    pub fn edges_for_node(&self, node: &str) -> Vec<&EvidenceEdge> {
        self.edges
            .iter()
            .filter(|e| e.from_node == node || e.to_node == node)
            .collect()
    }

    /// Returns outgoing causal edges originating at `from_node`.
    pub fn outgoing_edges(&self, from_node: &str) -> Vec<&EvidenceEdge> {
        self.edges
            .iter()
            .filter(|e| e.from_node == from_node)
            .collect()
    }

    /// Returns incoming causal edges pointing to `to_node`.
    pub fn incoming_edges(&self, to_node: &str) -> Vec<&EvidenceEdge> {
        self.edges
            .iter()
            .filter(|e| e.to_node == to_node)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ContainerInfo;
    use tempfile::TempDir;

    struct SliceDevice {
        data: Vec<u8>,
        sector_size: u32,
        info: ContainerInfo,
    }

    impl SliceDevice {
        fn new(data: Vec<u8>, sector_size: u32) -> Self {
            let len = data.len() as u64;
            Self {
                data,
                sector_size,
                info: ContainerInfo {
                    format_name: "RAW".to_string(),
                    logical_size: len,
                    logical_sector_size: sector_size,
                    ..Default::default()
                },
            }
        }
    }

    impl VirtualBlockDevice for SliceDevice {
        fn logical_size(&self) -> u64 {
            self.data.len() as u64
        }

        fn sector_size(&self) -> u32 {
            self.sector_size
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

    #[test]
    fn anchor_capture_verify_and_graph_sqlite_persistence() {
        let tmp = TempDir::new().unwrap();
        let mut disk = vec![0u8; 4096];
        let payload = b"MFT_ANCHOR_PAYLOAD_123456";
        disk[1536..1536 + payload.len()].copy_from_slice(payload);
        let dev = SliceDevice::new(disk.clone(), 512);

        let anchor = capture_sector_anchor(&dev, Some(1), 1536, payload.len() as u64).unwrap();
        assert_eq!(anchor.partition_index, Some(1));
        assert_eq!(anchor.start_sector, 3);
        assert_eq!(anchor.byte_offset, 1536);
        assert_eq!(anchor.byte_len, payload.len() as u64);
        assert_eq!(anchor.region_sha256, hex::encode(Sha256::digest(payload)));
        assert!(verify_sector_anchor(&dev, &anchor).unwrap());

        // Out-of-bounds rejected
        assert!(capture_sector_anchor(&dev, None, 4000, 200).is_err());

        // Persist bookmarks and causal edges
        let mut graph = EvidenceGraph::default();
        let bm = graph
            .record_bookmark(
                tmp.path(),
                Some(39),
                None,
                EvidenceTag::Notable,
                "三刀名单 MFT 锚点",
                "$SI/$FN 时间戳异常",
                anchor.clone(),
                "徐海洋",
            )
            .unwrap();
        assert_eq!(bm.anchor, anchor);

        let e1 = graph
            .record_edge(
                tmp.path(),
                "file:39",
                "partition:1",
                CausalEdgeKind::DerivedFrom,
                "从 NTFS 分区 MFT #39 解析",
            )
            .unwrap();
        let e2 = graph
            .record_edge(
                tmp.path(),
                "carved:7",
                "unallocated:cluster_95",
                CausalEdgeKind::CarvedFrom,
                "未分配簇 95 雕复 OLE2 头",
            )
            .unwrap();
        let e3 = graph
            .record_edge(
                tmp.path(),
                "timeline:12",
                "file:39",
                CausalEdgeKind::TimestompContradicts,
                "$SI 晚于 $FN",
            )
            .unwrap();
        assert_eq!(e1.kind, CausalEdgeKind::DerivedFrom);
        assert_eq!(e2.kind, CausalEdgeKind::CarvedFrom);
        assert_eq!(e3.kind, CausalEdgeKind::TimestompContradicts);

        let reloaded = EvidenceGraph::load_from_case(tmp.path()).unwrap();
        assert_eq!(reloaded.bookmarks.len(), 1);
        assert_eq!(reloaded.edges.len(), 3);
        assert_eq!(reloaded.edges_for_node("file:39").len(), 2);
        assert_eq!(reloaded.outgoing_edges("file:39").len(), 1);
        assert_eq!(reloaded.incoming_edges("file:39").len(), 1);
    }
}

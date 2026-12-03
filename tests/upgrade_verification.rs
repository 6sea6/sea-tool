//! Comprehensive P0 / P1 / P2 Upgrade Verification Suite:
//! - P0: Real DRF2024.vhd read-only verification, Win32 GetProcessIoCounters amplification <= 1.05x,
//!       multi-partition discovery (FAT32 17 + NTFS 7 = 24), $I30/$LogFile/$Recycle.Bin,
//!       DiskAllocationMap-masked carving (no $UpCase false JPEG), DBR relocation #134/#505983/#128,
//!       reallocated cluster exclusion, and UTC+8->UTC FAT timestamp normalization.
//! - P1: 1 TiB sparse VHDX log replay (< 100 ms, 0 unmapped disk reads),
//!       1,000,000-row SQLite WAL + FTS5 trigram + PagedSqliteIndex (< 80 MiB RSS, < 50 ms search/page),
//!       and cross-4 MiB boundary OverlapScanner / BoundaryDeduplicator (100% hit, 0 duplicate).
//! - P2: MCP stdio + 127.0.0.1 Streamable HTTP security gates (-32001..-32016, 403/401, Origin/Bearer,
//!       5-layer prompt injection + RLO/Tag strip, synced window PII redaction, Egress DLP),
//!       7-format carving, 6-source timeline MAD burst detection, and SHA-256/Ed25519 audit tamper tests.

use axum::http::StatusCode;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;

use sea_tool::audit_logger::{
    append_log, enable_case_audit_signing, read_logs_desc, verify_audit_chain, AuditStatus,
};
use sea_tool::block_dev::{crc32c, open_image_device, VhdxBlockDevice};
use sea_tool::carver::carve_buffer_region;
use sea_tool::case_sqlite::{
    CaseSqliteStore, FileFilterPill, FileQueryFilter, FileSortBy,
};
use sea_tool::case_store::create_case;
use sea_tool::fs_scanner::read_entry_bytes_via_device;
use sea_tool::mcp::bridge::run_stdio_bridge_loop;
use sea_tool::mcp::dlp_egress::{evaluate_egress_payload, ExternalMcpTarget};
use sea_tool::mcp::handlers::{registered_tool_names, McpServer};
use sea_tool::mcp::http_transport::{
    generate_random_bearer_token, serve_with_listener, validate_loopback_bind_addr,
    McpRequestProcessor,
};
use sea_tool::mcp::run_stdio_loop;
use sea_tool::mcp::runtime::{
    build_http_client_config_json, build_stdio_bridge_config_json, run_loopback_self_check,
    EmbeddedMcpManager,
};
use sea_tool::mcp::schema::{JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION};
use sea_tool::mcp::security::{
    compute_query_hash, process_cursor_signer, sanitize_untrusted_text, CursorPayload,
};
use sea_tool::mcp::telemetry::{
    McpActivityEvent, McpActivityObserver, McpCallStatus, McpDirectionTracker,
};
use sea_tool::pipeline::{run_single_pass_pipeline, PipelineConfig};
use sea_tool::rules_engine::RulesEngine;
use sea_tool::strings_ioc::extract_strings_window;
use sea_tool::timeline::{
    detect_timeline_bursts, export_tsk_bodyfile, merge_timeline_events,
};
use sea_tool::types::{
    decode_extents, DiskAllocationMap, EvidenceTag, ForensicFileEntry, TimelineEvent,
    TimelineSource, TimezoneConfig, VirtualBlockDevice, ERR_CURSOR_EXPIRED_OR_VOLUME_CHANGED,
    ERR_HTML_EXPORT_FORBIDDEN, ERR_INVALID_CURSOR, ERR_ISOLATION_BLOCK,
    ERR_PATH_TRAVERSAL_BLOCKED, ERR_POLICY_RAW_PII_FORBIDDEN,
};
use sea_tool::{load_and_analyze_evidence, relocate_virtual_dbr, PagedSqliteIndex, UI_PAGE_ROWS};

static GLOBAL_RESOURCE_MEASUREMENT_GATE: RwLock<()> = RwLock::new(());

const DRF2024_VHD_PATH: &str = r"D:\auto\DRF2024\DRF2024.vhd";
const DRF2024_IMAGE_BYTES: u64 = 262_144_512;

#[cfg(windows)]
mod win_metrics {
    use std::mem::zeroed;

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct IO_COUNTERS {
        pub ReadOperationCount: u64,
        pub WriteOperationCount: u64,
        pub OtherOperationCount: u64,
        pub ReadTransferCount: u64,
        pub WriteTransferCount: u64,
        pub OtherTransferCount: u64,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    pub struct PROCESS_MEMORY_COUNTERS {
        pub cb: u32,
        pub PageFaultCount: u32,
        pub PeakWorkingSetSize: usize,
        pub WorkingSetSize: usize,
        pub QuotaPeakPagedPoolUsage: usize,
        pub QuotaPagedPoolUsage: usize,
        pub QuotaPeakNonPagedPoolUsage: usize,
        pub QuotaNonPagedPoolUsage: usize,
        pub PagefileUsage: usize,
        pub PeakPagefileUsage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetProcessIoCounters(
            hProcess: *mut core::ffi::c_void,
            lpIoCounters: *mut IO_COUNTERS,
        ) -> i32;
        fn K32GetProcessMemoryInfo(
            Process: *mut core::ffi::c_void,
            ppsmemCounters: *mut PROCESS_MEMORY_COUNTERS,
            cb: u32,
        ) -> i32;
        fn SetProcessWorkingSetSizeEx(
            hProcess: *mut core::ffi::c_void,
            dwMinimumWorkingSetSize: usize,
            dwMaximumWorkingSetSize: usize,
            Flags: u32,
        ) -> i32;
    }

    pub fn read_io_counters() -> IO_COUNTERS {
        unsafe {
            let mut io: IO_COUNTERS = zeroed();
            let ok = GetProcessIoCounters(GetCurrentProcess(), &mut io);
            assert_ne!(ok, 0, "GetProcessIoCounters failed");
            io
        }
    }

    pub fn read_working_set_bytes() -> usize {
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
            pmc.cb = super::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb);
            assert_ne!(ok, 0, "K32GetProcessMemoryInfo failed");
            pmc.WorkingSetSize
        }
    }

    pub fn trim_process_working_set() {
        unsafe {
            let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
        }
    }
}

fn find_entry_ci<'a>(
    files: &'a [ForensicFileEntry],
    name_substr: &str,
) -> Option<&'a ForensicFileEntry> {
    let needle = name_substr.to_ascii_lowercase();
    files
        .iter()
        .find(|f| f.name.to_ascii_lowercase().contains(&needle))
}

#[test]
fn p0_drf2024_vhd_single_pass_io_and_forensic_ground_truth() {
    if !Path::new(DRF2024_VHD_PATH).exists() {
        eprintln!("[SKIP] {} not found on this machine", DRF2024_VHD_PATH);
        return;
    }

    let _exclusive = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let meta = create_case(tmp.path(), "DRF2024_P0", "verifier").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);

    let mut progress_callbacks = 0usize;
    let mut final_done = 0u64;
    let mut final_total = 0u64;

    #[cfg(windows)]
    let io_before = win_metrics::read_io_counters();

    let (vol, files) = load_and_analyze_evidence(
        &case_dir,
        Path::new(DRF2024_VHD_PATH),
        None,
        |done, total| {
            progress_callbacks += 1;
            final_done = done;
            final_total = total;
        },
    )
    .expect("load_and_analyze_evidence should succeed on DRF2024.vhd");

    #[cfg(windows)]
    {
        let io_after = win_metrics::read_io_counters();
        let delta_ops = io_after
            .ReadOperationCount
            .saturating_sub(io_before.ReadOperationCount);
        let delta_bytes = io_after
            .ReadTransferCount
            .saturating_sub(io_before.ReadTransferCount);
        let ratio = (delta_bytes as f64) / (DRF2024_IMAGE_BYTES as f64);
        eprintln!(
            "[P0-IO] DRF2024 ReadOps={}, ReadBytes={} ({:.4}x of {})",
            delta_ops, delta_bytes, ratio, DRF2024_IMAGE_BYTES
        );
        assert!(
            delta_ops < 200,
            "expected kernel ReadOps < 200 for single-pass load, got {delta_ops}"
        );
        assert!(
            ratio <= 1.05,
            "expected read amplification <= 1.05x, got {ratio:.4}x ({delta_bytes} B)"
        );
    }

    assert!(progress_callbacks > 0);
    assert_eq!(final_total, DRF2024_IMAGE_BYTES);
    assert_eq!(final_done, DRF2024_IMAGE_BYTES);

    // Dual-partition discovery: FAT32 (17) + NTFS (7) = 24 directory-tree entries
    assert_eq!(
        vol.partitions.len(),
        2,
        "DRF2024.vhd must discover 2 partitions (FAT32 + NTFS), got {:?}",
        vol.partitions
    );
    let tree_files: Vec<&ForensicFileEntry> = files
        .iter()
        .filter(|f| f.recoverability_state != "IndexSlack")
        .collect();
    assert_eq!(
        tree_files.len(),
        24,
        "expected 24 directory-tree entries across FAT32(17)+NTFS(7), got {}: {:?}",
        tree_files.len(),
        tree_files
            .iter()
            .map(|f| (f.partition_index, f.path.as_str()))
            .collect::<Vec<_>>()
    );
    let fat32_count = tree_files
        .iter()
        .filter(|f| f.partition_index == vol.partitions[0].index && f.fs_kind.contains("FAT"))
        .count();
    let ntfs_count = tree_files
        .iter()
        .filter(|f| f.partition_index == vol.partitions[1].index && f.fs_kind == "NTFS")
        .count();
    assert_eq!(
        fat32_count, 17,
        "expected 17 FAT32 entries on partition #{} (start={})",
        vol.partitions[0].index, vol.partitions[0].start_sector
    );
    assert_eq!(
        ntfs_count, 7,
        "expected 7 NTFS entries on partition #{} (start={})",
        vol.partitions[1].index, vol.partitions[1].start_sector
    );

    // Key evidence artifacts: /三刀.txt, $IFARRUB.jpg (Recycle.Bin), $I30 Slack 通讯录.txt (363 B)
    assert!(
        files.iter().any(|f| f.path == "/三刀.txt" || f.name == "三刀.txt"),
        "missing /三刀.txt in recovered files"
    );

    let ifarrub = find_entry_ci(&files, "IFARRUB.jpg")
        .expect("missing $IFARRUB.jpg in NTFS $Recycle.Bin");
    assert_eq!(ifarrub.recycle_orig_path.as_deref(), Some("G:\\齐河.jpg"));
    assert!(
        !ifarrub.sig_mismatch,
        "$IFARRUB.jpg backed by $RFARRUB.jpg must NOT trigger sig_mismatch"
    );

    let slack_contacts = files
        .iter()
        .find(|f| f.name == "通讯录.txt" && f.recoverability_state == "IndexSlack")
        .expect("missing NTFS $I30 Slack entry 通讯录.txt");
    assert_eq!(slack_contacts.size, 363);

    // $LogFile 62 RCRD transaction parsing present in structural notes
    assert!(
        vol.struct_params
            .iter()
            .any(|kv| kv.value.contains("RCRD=62")),
        "expected $LogFile RCRD=62 note in struct_params, got {:?}",
        vol.struct_params
    );

    // FAT32 deleted reallocation masking & intact _WRL2937.tmp & UTC+8 -> UTC normalization
    // Note: DRF2024 root contains both a 0-byte deleted stub and the real 67-byte deleted 名单.txt (cluster #6 overwritten by IndexerVolumeGuid)
    let mingdan = files
        .iter()
        .find(|f| f.name == "名单.txt" && f.size > 0)
        .expect("missing non-empty deleted /名单.txt");
    assert!(mingdan.is_deleted);
    assert_eq!(mingdan.size, 67);
    assert_ne!(
        mingdan.recoverability_state, "Intact",
        "reallocated /名单.txt should not claim 100% Intact"
    );

    let wrd2917 = find_entry_ci(&files, "WRD2917.tmp").expect("missing _WRD2917.tmp");
    assert!(wrd2917.is_deleted);
    assert_ne!(
        wrd2917.recoverability_state, "Intact",
        "reallocated _WRD2917.tmp should not claim 100% Intact"
    );

    let wrl2937 = find_entry_ci(&files, "WRL2937.tmp").expect("missing _WRL2937.tmp");
    assert_eq!(
        wrl2937.recoverability_state, "Intact",
        "_WRL2937.tmp clusters were un-reallocated and should be 100% Intact"
    );
    let ro_dev = open_image_device(Path::new(DRF2024_VHD_PATH)).unwrap();
    let wrl_bytes =
        read_entry_bytes_via_device(ro_dev.as_ref(), wrl2937, 0, wrl2937.size as usize).unwrap();
    assert_eq!(wrl_bytes.len() as u64, wrl2937.size);
    let mingdan_bytes =
        read_entry_bytes_via_device(ro_dev.as_ref(), mingdan, 0, mingdan.size.max(4096) as usize)
            .unwrap();
    assert!(
        mingdan_bytes.len() < mingdan.size as usize
            || mingdan.recoverability_state == "PartiallyOverwritten"
            || mingdan.recoverability_state == "Overwritten",
        "reallocated /名单.txt must exclude reallocated cluster bytes"
    );

    let wp_settings = find_entry_ci(&files, "WPSettings.dat").expect("missing WPSettings.dat");
    assert!(
        wp_settings.mtime_utc.ends_with("11:54:42"),
        "expected FAT UTC+8 19:54:42 normalized to 11:54:42 UTC, got {}",
        wp_settings.mtime_utc
    );

    // Unallocated carving: finds OLE2/OOXML fragments on FAT32 unallocated space and NEVER carves $UpCase
    let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();
    let carved = store.query_carved_hits(0, 5000).unwrap();
    assert!(
        carved.iter().any(|c| {
            let k = c.signature_kind.to_ascii_uppercase();
            k.contains("OLE2") || k.contains("ZIP") || k.contains("OOXML") || k.contains("DOC")
        }),
        "expected unallocated OLE2/OOXML carved hits, got {:?}",
        carved.iter().map(|c| &c.signature_kind).collect::<Vec<_>>()
    );
    if let Some(upcase) = files.iter().find(|f| f.name == "$UpCase") {
        if let Ok(up_exts) = decode_extents(&upcase.extent_blob) {
            for hit in &carved {
                let inside_upcase = up_exts.iter().any(|&(_log_off, disk_off, len)| {
                    disk_off != u64::MAX
                        && hit.disk_offset >= disk_off
                        && hit.disk_offset < disk_off.saturating_add(len)
                });
                assert!(
                    !inside_upcase,
                    "carver must NEVER emit hit inside allocated $UpCase: {:?}",
                    hit
                );
            }
        }
    }

    // DBR virtual relocation roundtrip: #134 resolves cleanly to #128/#2046/#8320 with 0 phantom files,
    // #505983 -> NTFS files, #128 -> healthy non-anomaly
    let (vol_134, files_134) = relocate_virtual_dbr(&case_dir, 134).unwrap();
    let bpb_134 = vol_134.bpb.as_ref().expect("DBR #134 should parse BPB");
    assert_eq!(bpb_134.volume_start_sector, 128);
    assert_eq!(bpb_134.fat1_sector, Some(2046));
    assert_eq!(bpb_134.fdt_sector, Some(8320));
    assert_eq!(
        files_134.len(),
        17,
        "backup sector #134 must resolve cleanly to primary FAT32 root (17 genuine files, 0 phantom files), got {}",
        files_134.len()
    );
    assert!(!files_134.iter().any(|f| f.size == 1_443_844));

    let (_vol_505983, files_505983) = relocate_virtual_dbr(&case_dir, 505983).unwrap();
    assert!(
        !files_505983.is_empty()
            && files_505983.iter().any(|f| f.name == "三刀.txt")
            && find_entry_ci(&files_505983, "IFARRUB.jpg").is_some(),
        "NTFS trailing backup DBR #505983 should resolve back to volume start and recover NTFS files (incl. 三刀.txt & $IFARRUB.jpg)"
    );

    // Search coverage regression on real DRF2024 FAT32+NTFS case index (restore multi-partition view at #128, or switch back after #505983)
    // First test '齐河' and '三刀' while active view includes NTFS #505983, then switch to FAT32 #128 for '李长琦' / '萧品佳'
    let q_qihe = store
        .query_files_page(
            &FileQueryFilter {
                search_query: "齐河".to_string(),
                ..Default::default()
            },
            0,
            50,
            None,
        )
        .unwrap();
    assert!(
        q_qihe.iter().any(|f| {
            f.name.contains("三刀")
                || f.name.contains("FARRUB")
                || f.recycle_orig_path.as_deref().unwrap_or("").contains("齐河")
        }),
        "searching '齐河' should hit 三刀.txt and recycled 齐河.jpg, got {:?}",
        q_qihe.iter().map(|f| &f.name).collect::<Vec<_>>()
    );

    let (vol_128, files_128) = relocate_virtual_dbr(&case_dir, 128).unwrap();
    assert_eq!(files_128.len(), 17, "DBR #128 should recover 17 FAT32 files");
    assert!(
        files_128.iter().any(|f| f.name == "石头.jpg"),
        "DBR #128 should recover FAT32 tree incl. 石头.jpg"
    );
    assert!(
        !vol_128.has_boot_anomaly,
        "#128 relocation bug check: healthy primary partition #128 must clear has_boot_anomaly"
    );

    let q_lichangqi = store
        .query_files_page(
            &FileQueryFilter {
                search_query: "李长琦".to_string(),
                ..Default::default()
            },
            0,
            50,
            None,
        )
        .unwrap();
    assert!(
        q_lichangqi.len() >= 4,
        "searching '李长琦' should hit all 4 insurance OLE2 docs (incl. _WRL2937.tmp), got {}",
        q_lichangqi.len()
    );
    let q_xiaopinjia = store
        .query_files_page(
            &FileQueryFilter {
                search_query: "萧品佳".to_string(),
                ..Default::default()
            },
            0,
            50,
            None,
        )
        .unwrap();
    assert!(
        q_xiaopinjia.iter().any(|f| f.name.contains("WRL2937")),
        "searching '萧品佳' should hit _WRL2937.tmp"
    );
}

#[test]
fn p1_1tib_sparse_vhdx_log_replay_and_zero_unmapped_reads() {
    let _shared = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let vhdx_path = tmp.path().join("sparse_1tib.vhdx");

    // MS-VHDX little-endian region/metadata GUIDs
    let guid_bat: [u8; 16] = [
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A,
        0x08,
    ];
    let guid_meta: [u8; 16] = [
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88,
        0x6E,
    ];
    let guid_file_params: [u8; 16] = [
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7,
        0x6B,
    ];
    let guid_disk_size: [u8; 16] = [
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4,
        0xB8,
    ];
    let guid_sector_size: [u8; 16] = [
        0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB,
        0x5F,
    ];

    let logical_1tib: u64 = 1u64 << 40;
    let block_size: u32 = 32 * 1024 * 1024;
    let log_offset: u64 = 0x10_0000;
    let log_length: u32 = 0x10_0000;
    let meta_offset: u64 = 0x20_0000;
    let meta_len: u32 = 0x10_0000;
    let bat_offset: u64 = 0x30_0000;
    let bat_len: u32 = 0x10_0000;
    let payload_file_off: u64 = 0x40_0000;
    let log_guid: [u8; 16] = [0x99; 16];

    let mut img = vec![0u8; (payload_file_off + 8192) as usize];
    img[0..8].copy_from_slice(b"vhdxfile");

    let make_header = |seq: u64, guid: [u8; 16]| -> [u8; 4096] {
        let mut h = [0u8; 4096];
        h[0..4].copy_from_slice(b"head");
        h[8..16].copy_from_slice(&seq.to_le_bytes());
        h[48..64].copy_from_slice(&guid);
        h[66..68].copy_from_slice(&1u16.to_le_bytes());
        h[68..72].copy_from_slice(&log_length.to_le_bytes());
        h[72..80].copy_from_slice(&log_offset.to_le_bytes());
        let crc = crc32c(&h);
        h[4..8].copy_from_slice(&crc.to_le_bytes());
        h
    };

    img[0x1_0000..0x1_1000].copy_from_slice(&make_header(1, [0; 16]));
    img[0x2_0000..0x2_1000].copy_from_slice(&make_header(9, log_guid));

    let mut reg = vec![0u8; 64 * 1024];
    reg[0..4].copy_from_slice(b"regi");
    reg[8..12].copy_from_slice(&2u32.to_le_bytes());
    reg[16..32].copy_from_slice(&guid_bat);
    reg[32..40].copy_from_slice(&bat_offset.to_le_bytes());
    reg[40..44].copy_from_slice(&bat_len.to_le_bytes());
    reg[44..48].copy_from_slice(&1u32.to_le_bytes());
    reg[48..64].copy_from_slice(&guid_meta);
    reg[64..72].copy_from_slice(&meta_offset.to_le_bytes());
    reg[72..76].copy_from_slice(&meta_len.to_le_bytes());
    reg[76..80].copy_from_slice(&1u32.to_le_bytes());
    let rcrc = crc32c(&reg);
    reg[4..8].copy_from_slice(&rcrc.to_le_bytes());
    img[0x3_0000..0x4_0000].copy_from_slice(&reg);

    let mo = meta_offset as usize;
    img[mo..mo + 8].copy_from_slice(b"metadata");
    img[mo + 10..mo + 12].copy_from_slice(&3u16.to_le_bytes());
    img[mo + 32..mo + 48].copy_from_slice(&guid_file_params);
    img[mo + 48..mo + 52].copy_from_slice(&4096u32.to_le_bytes());
    img[mo + 52..mo + 56].copy_from_slice(&8u32.to_le_bytes());
    img[mo + 4096..mo + 4100].copy_from_slice(&block_size.to_le_bytes());
    img[mo + 64..mo + 80].copy_from_slice(&guid_disk_size);
    img[mo + 80..mo + 84].copy_from_slice(&4128u32.to_le_bytes());
    img[mo + 84..mo + 88].copy_from_slice(&8u32.to_le_bytes());
    img[mo + 4128..mo + 4136].copy_from_slice(&logical_1tib.to_le_bytes());
    img[mo + 96..mo + 112].copy_from_slice(&guid_sector_size);
    img[mo + 112..mo + 116].copy_from_slice(&4160u32.to_le_bytes());
    img[mo + 116..mo + 120].copy_from_slice(&4u32.to_le_bytes());
    img[mo + 4160..mo + 4164].copy_from_slice(&512u32.to_le_bytes());

    let bat_val = payload_file_off | 6u64; // PAYLOAD_BLOCK_FULLY_PRESENT
    let bo = bat_offset as usize + 3 * 8;
    img[bo..bo + 8].copy_from_slice(&bat_val.to_le_bytes());
    img[payload_file_off as usize..payload_file_off as usize + 4096].fill(0xAA);

    let mut overlay_page = [0xCDu8; 4096];
    overlay_page[0..14].copy_from_slice(b"P1_VHDX_REPLAY");
    let seq = 15u64;
    let mut entry = [0u8; 8192];
    entry[0..4].copy_from_slice(b"loge");
    entry[8..12].copy_from_slice(&8192u32.to_le_bytes());
    entry[16..24].copy_from_slice(&seq.to_le_bytes());
    entry[24..28].copy_from_slice(&1u32.to_le_bytes());
    entry[32..48].copy_from_slice(&log_guid);
    let d = &mut entry[64..96];
    d[0..4].copy_from_slice(b"desc");
    d[4..8].copy_from_slice(&overlay_page[4092..4096]);
    d[8..16].copy_from_slice(&overlay_page[0..8]);
    d[16..24].copy_from_slice(&payload_file_off.to_le_bytes());
    d[24..32].copy_from_slice(&seq.to_le_bytes());
    let ds = &mut entry[4096..8192];
    ds[0..4].copy_from_slice(b"data");
    ds[4..8].copy_from_slice(&((seq >> 32) as u32).to_le_bytes());
    ds[8..4092].copy_from_slice(&overlay_page[8..4092]);
    ds[4092..4096].copy_from_slice(&((seq & 0xFFFF_FFFF) as u32).to_le_bytes());
    let ecrc = crc32c(&entry);
    entry[4..8].copy_from_slice(&ecrc.to_le_bytes());
    img[log_offset as usize..log_offset as usize + 8192].copy_from_slice(&entry);

    fs::write(&vhdx_path, &img).unwrap();
    let disk_before = fs::read(&vhdx_path).unwrap();

    let t0 = Instant::now();
    let dev = VhdxBlockDevice::open(&vhdx_path).unwrap();
    let mount_elapsed = t0.elapsed();
    assert!(
        mount_elapsed < Duration::from_millis(100),
        "expected 1 TiB VHDX mount < 100 ms, took {:?}",
        mount_elapsed
    );
    assert_eq!(dev.logical_size(), logical_1tib);
    assert_eq!(dev.container_info().vhdx_log_replayed_pages, 1);

    let ops_before = dev.disk_read_ops();
    let mut unmapped = vec![0xFFu8; 65_536];
    dev.read_exact_at(0, &mut unmapped).unwrap();
    dev.read_exact_at(20_000u64 * (block_size as u64), &mut unmapped)
        .unwrap();
    assert!(unmapped.iter().all(|&b| b == 0));
    assert_eq!(dev.disk_read_ops(), ops_before);

    let mut page_out = vec![0u8; 4096];
    dev.read_exact_at(3u64 * (block_size as u64), &mut page_out)
        .unwrap();
    assert_eq!(&page_out[0..14], b"P1_VHDX_REPLAY");
    assert_eq!(fs::read(&vhdx_path).unwrap(), disk_before);
}

fn run_paged_sqlite_wal_fts5_verification(total_rows: usize, needle_id: usize) {
    assert!(total_rows >= needle_id && needle_id >= 1);
    let _exclusive = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();

    {
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();
        let chunk_size = 50_000usize.min(total_rows);
        let chunks = total_rows / chunk_size;
        store
            .bulk_insert_files_with(|inserter| {
                let mut batch = Vec::with_capacity(chunk_size);
                for chunk_idx in 0..chunks {
                    batch.clear();
                    let base = chunk_idx * chunk_size;
                    for j in 1..=chunk_size {
                        let id = base + j;
                        let (name, path) = if id == needle_id {
                            (
                                format!("needle_证据核心_{needle_id}.txt"),
                                format!("/deep/folder/needle_证据核心_{needle_id}.txt"),
                            )
                        } else {
                            (
                                format!("artifact_{id:07}.bin"),
                                format!("/part0/dir_{:03}/artifact_{id:07}.bin", id % 500),
                            )
                        };
                        batch.push(ForensicFileEntry {
                            id,
                            source_id: "src-001".to_string(),
                            path,
                            parent_dir: format!("/part0/dir_{:03}", id % 500),
                            name,
                            extension: "bin".to_string(),
                            size: (id as u64) * 17,
                            mtime_utc: "2026-11-18 10:00:00".to_string(),
                            atime_utc: "-".to_string(),
                            ctime_utc: "2026-11-18 10:00:00".to_string(),
                            etime_utc: String::new(),
                            status_label: if id % 20 == 0 {
                                "已删除".to_string()
                            } else {
                                "正常".to_string()
                            },
                            is_deleted: id % 20 == 0,
                            is_hidden: false,
                            is_ads: false,
                            sig_mismatch: false,
                            sig_mismatch_detail: String::new(),
                            recoverability_note: String::new(),
                            physical_location: format!("Sector {}", (id as u64) + 128),
                            header_hex_16: String::new(),
                            header_magic_desc: String::new(),
                            sha256: "00".repeat(32),
                            strings_preview: String::new(),
                            hex_preview: String::new(),
                            has_visible_strings: false,
                            searchable_text: String::new(),
                            iocs: Vec::new(),
                            exif_gps: None,
                            tag: EvidenceTag::None,
                            fs_kind: "NTFS".to_string(),
                            part_start_sector: 128,
                            mft_record_num: Some(id as u64),
                            ads_stream_name: None,
                            first_cluster: Some(id as u32),
                            first_sector: Some((id as u64) + 128),
                            partition_index: 0,
                            extent_blob: Vec::new(),
                            recoverability_state: "Intact".to_string(),
                            integrity_pct: 100,
                            timestomp_anomaly: None,
                            recycle_orig_path: None,
                            deleted_at_utc: None,
                            blake3: None,
                            md5: None,
                            doc_metadata: Vec::new(),
                        });
                    }
                    inserter.insert_chunk(&batch)?;
                }
                Ok(())
            })
            .unwrap();
    }

    #[cfg(windows)]
    win_metrics::trim_process_working_set();

    let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();
    let t_open = Instant::now();
    let idx = PagedSqliteIndex::open(&store, FileQueryFilter::default()).unwrap();
    assert_eq!(idx.row_count(), total_rows);

    // Simulate scrolling across far-apart offsets + 30 page sweeps
    assert_eq!(idx.get_row(0).unwrap().id, 1);
    for page in 0..30usize {
        let row_idx = page * UI_PAGE_ROWS;
        let _ = idx.get_row(row_idx).unwrap();
    }
    let far_t0 = Instant::now();
    let row_needle = idx.get_row(needle_id - 1).unwrap();
    let far_elapsed = far_t0.elapsed();
    assert_eq!(row_needle.id, needle_id);
    assert_eq!(row_needle.name, format!("needle_证据核心_{needle_id}.txt"));
    assert!(
        idx.cached_page_count() <= 24,
        "LRU cache must cap at <= 24 pages, got {}",
        idx.cached_page_count()
    );
    assert!(
        idx.cached_row_count() <= 3072,
        "LRU cache must cap at <= 3,072 rows, got {}",
        idx.cached_row_count()
    );
    assert!(
        idx.anchor_count() > 0,
        "sparse 8,192-row keyset anchors should be populated for deep jump"
    );

    let fts_t0 = Instant::now();
    let hits = store
        .query_files_page(
            &FileQueryFilter {
                pill: FileFilterPill::All,
                search_query: "证据核心".to_string(),
                sort_by: FileSortBy::Id,
                ..Default::default()
            },
            0,
            UI_PAGE_ROWS,
            None,
        )
        .unwrap();
    let fts_elapsed = fts_t0.elapsed();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, needle_id);

    eprintln!(
        "[P1-{}k] open={:?}, deep_anchor_page={:?}, fts5_search={:?}, cached_pages={}, anchors={}",
        total_rows / 1000,
        t_open.elapsed(),
        far_elapsed,
        fts_elapsed,
        idx.cached_page_count(),
        idx.anchor_count()
    );
    assert!(
        fts_elapsed < Duration::from_millis(50),
        "expected FTS5 trigram search on {total_rows} rows < 50 ms, took {:?}",
        fts_elapsed
    );

    #[cfg(windows)]
    {
        let ws_bytes = win_metrics::read_working_set_bytes();
        let ws_mib = (ws_bytes as f64) / (1024.0 * 1024.0);
        eprintln!(
            "[P1-{}k] Process WorkingSetSize = {:.2} MiB",
            total_rows / 1000,
            ws_mib
        );
        assert!(
            ws_bytes < 80 * 1024 * 1024,
            "expected process WorkingSetSize < 80 MiB for PagedSqliteIndex {total_rows}-row workload, got {:.2} MiB",
            ws_mib
        );
    }
}

#[test]
fn p1_paged_sqlite_wal_fts5_and_paged_ui_model() {
    run_paged_sqlite_wal_fts5_verification(50_000, 48_654);
}

#[test]
#[ignore = "1M-row stress benchmark; run explicitly with: scripts/build.ps1 test -- --ignored"]
fn p1_million_row_sqlite_wal_fts5_and_paged_ui_model() {
    run_paged_sqlite_wal_fts5_verification(1_000_000, 987_654);
}

#[test]
fn p1_cross_4mib_boundary_overlap_scanner_deduplication() {
    let _shared = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let img_path = tmp.path().join("boundary_10mib.dd");

    let chunk_size = 4 * 1024 * 1024usize;
    let mut disk = vec![0u8; 14 * 1024 * 1024];

    // 1. URL split across 4 MiB boundary
    let url = b"https://cross-boundary.example.cn/exfil/stage2";
    let url_off = chunk_size - 14;
    disk[url_off..url_off + url.len()].copy_from_slice(url);

    // 2. Valid Luhn bank card split across 8 MiB boundary
    let luhn = b"card=6222021900047712880 ";
    let card_off = (2 * chunk_size) - 11;
    disk[card_off..card_off + luhn.len()].copy_from_slice(luhn);

    // 3. UTF-16LE CJK string with Word cell delimiters split across 12 MiB boundary
    let mut cjk_utf16 = vec![0x07u8, 0x00];
    for u in "核心证据跨块验证".encode_utf16() {
        cjk_utf16.extend_from_slice(&u.to_le_bytes());
    }
    cjk_utf16.extend_from_slice(&[0x07u8, 0x00]);
    let utf16_split_off = (3 * chunk_size) - 6;
    disk[utf16_split_off..utf16_split_off + cjk_utf16.len()].copy_from_slice(&cjk_utf16);

    fs::write(&img_path, &disk).unwrap();

    let dev = sea_tool::block_dev::open_image_device(&img_path).unwrap();
    let engine = RulesEngine::new_default();
    let mut ioc_hits = Vec::new();
    let mut utf16_hits = Vec::new();

    run_single_pass_pipeline(
        dev,
        Some(&img_path),
        &PipelineConfig::default(),
        |frame| {
            let dedup = frame.deduplicator();
            for hit in engine.scan_bytes(&frame.data, None, Some(frame.buf_start_offset)) {
                let local_end = (hit.file_offset as usize).saturating_add(hit.value.len().max(1));
                if dedup.accepts_local_end(local_end) {
                    ioc_hits.push((hit.category, hit.value, hit.disk_offset));
                }
            }
            // Inspect overlap boundary window around `overlap_len` (or tail in frame 0) via extract_strings_window
            let boundary_centers: Vec<usize> = if frame.overlap_len > 0 {
                vec![frame.overlap_len]
            } else {
                vec![frame.data.len()]
            };
            for center in boundary_centers {
                let win_start = center.saturating_sub(2048);
                let win_end = (win_start + 4096).min(frame.data.len());
                let win = &frame.data[win_start..win_end];
                let (decoded, has_vis) = extract_strings_window(win);
                if has_vis && decoded.contains("核心证据跨块验证") {
                    if let Some(pos) = win.windows(cjk_utf16.len()).position(|w| w == cjk_utf16.as_slice()) {
                        let local_end = win_start + pos + cjk_utf16.len();
                        if dedup.accepts_local_end(local_end) {
                            utf16_hits.push(decoded);
                        }
                    }
                }
            }
            Ok(())
        },
        |_, _| {},
    )
    .unwrap();

    let urls: Vec<_> = ioc_hits
        .iter()
        .filter(|(c, v, _)| c == "URL" && v.contains("cross-boundary.example.cn"))
        .collect();
    let cards: Vec<_> = ioc_hits
        .iter()
        .filter(|(c, v, _)| c == "银行卡" && v == "6222021900047712880")
        .collect();

    assert_eq!(urls.len(), 1, "expected 1 deduplicated split URL, got {urls:?}");
    assert_eq!(urls[0].2, Some(url_off as u64));
    assert_eq!(
        cards.len(),
        1,
        "expected 1 deduplicated split Luhn card, got {cards:?}"
    );
    assert_eq!(
        utf16_hits.len(),
        1,
        "expected 1 deduplicated split UTF-16LE CJK string, got {utf16_hits:?}"
    );
}

fn build_minimal_fat16_image(file_payload: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; 256 * 512];
    // MBR partition 1 -> sector 1..251
    disk[0x1BE] = 0x80;
    disk[0x1BE + 4] = 0x06;
    disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&250u32.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // DBR at sector 1 (FAT12 < 4085 clusters; FAT1=sec2, FAT2=sec3, FDT=sec4..6, Data=sec6)
    let dbr = &mut disk[512..1024];
    dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    dbr[3..11].copy_from_slice(b"MSDOS5.0");
    dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    dbr[13] = 4; // 2048 B/cluster
    dbr[14..16].copy_from_slice(&1u16.to_le_bytes());
    dbr[16] = 2;
    dbr[17..19].copy_from_slice(&32u16.to_le_bytes()); // 2 FDT sectors
    dbr[19..21].copy_from_slice(&250u16.to_le_bytes());
    dbr[21] = 0xF8;
    dbr[22..24].copy_from_slice(&1u16.to_le_bytes());
    dbr[0x26] = 0x29;
    dbr[0x36..0x3E].copy_from_slice(b"FAT16   ");
    dbr[510] = 0x55;
    dbr[511] = 0xAA;

    let num_clusters = file_payload.len().div_ceil(2048).max(1);
    for fsec in [2usize, 3usize] {
        let base = fsec * 512;
        disk[base..base + 3].copy_from_slice(&[0xF8, 0xFF, 0xFF]);
        for idx in 0..num_clusters {
            let c = 2 + idx;
            let val: u16 = if idx + 1 < num_clusters {
                (c + 1) as u16
            } else {
                0x0FFF
            };
            let off = base + (c * 3) / 2;
            if c % 2 == 0 {
                disk[off] = (val & 0xFF) as u8;
                disk[off + 1] = (disk[off + 1] & 0xF0) | (((val >> 8) & 0x0F) as u8);
            } else {
                disk[off] = (disk[off] & 0x0F) | (((val & 0x0F) << 4) as u8);
                disk[off + 1] = ((val >> 4) & 0xFF) as u8;
            }
        }
    }

    let fdt = &mut disk[4 * 512..4 * 512 + 32];
    fdt[0..11].copy_from_slice(b"NOTES   TXT");
    fdt[11] = 0x20;
    let date: u16 = ((2026 - 1980) << 9) | (11 << 5) | 18;
    let time: u16 = (12 << 11) | (0 << 5) | 0;
    fdt[14..16].copy_from_slice(&time.to_le_bytes());
    fdt[16..18].copy_from_slice(&date.to_le_bytes());
    fdt[22..24].copy_from_slice(&time.to_le_bytes());
    fdt[24..26].copy_from_slice(&date.to_le_bytes());
    fdt[26..28].copy_from_slice(&2u16.to_le_bytes());
    fdt[28..32].copy_from_slice(&(file_payload.len() as u32).to_le_bytes());

    let data_off = 6 * 512;
    disk[data_off..data_off + file_payload.len()].copy_from_slice(file_payload);
    disk
}

#[test]
fn partitions_keep_annotations_and_failed_rebuild_keeps_last_snapshot() {
    let _shared = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    use sea_tool::case_store::{load_case_meta, unload_source, update_source_meta};
    let temp = TempDir::new().unwrap();
    let mut disk = build_minimal_fat16_image(b"AAAA");
    let mut second = build_minimal_fat16_image(b"BBBB");
    disk[2048..2059].copy_from_slice(b"ALPHA   TXT");
    second[2048..2059].copy_from_slice(b"BETA    TXT");
    let sector = (disk.len() / 512 + 1) as u32;
    disk[0x1ce..0x1de].copy_from_slice(&second[0x1be..0x1ce]);
    disk[0x1ce + 8..0x1ce + 12].copy_from_slice(&sector.to_le_bytes());
    disk.extend_from_slice(&second);
    let path = temp.path().join("multi.img");
    fs::write(&path, disk).unwrap();
    let case = create_case(temp.path(), "identity", "examiner").unwrap();
    let dir = Path::new(&case.case_dir);
    let (_, files) = load_and_analyze_evidence(dir, &path, None, |_, _| {}).unwrap();
    let alpha = files.iter().find(|f| f.name == "ALPHA.TXT").unwrap().id;
    let beta = files.iter().find(|f| f.name == "BETA.TXT").unwrap().id;
    let store = CaseSqliteStore::open_or_create(dir).unwrap();
    store
        .append_file_annotation(alpha, EvidenceTag::Notable, "only Alpha", "examiner")
        .unwrap();
    let (_, files) = relocate_virtual_dbr(dir, sector as u64).unwrap();
    assert_eq!(files[0].id, beta);
    assert!(store.list_file_annotations(beta).unwrap().is_empty());
    let previous = store.snapshot_epoch().unwrap();
    let conn = rusqlite::Connection::open(store.db_path()).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_write BEFORE INSERT ON files BEGIN SELECT RAISE(FAIL,'simulated storage failure'); END;").unwrap();
    assert!(relocate_virtual_dbr(dir, 1).is_err());
    assert_eq!(store.snapshot_epoch().unwrap(), previous);
    assert_eq!(
        load_case_meta(dir).unwrap().active_dbr_sector,
        Some(sector as u64)
    );
    assert_eq!(
        store.get_file_by_id(beta).unwrap().unwrap().name,
        "BETA.TXT"
    );
    conn.execute_batch("DROP TRIGGER fail_write").unwrap();
    let (_, files) = relocate_virtual_dbr(dir, 1).unwrap();
    assert_eq!((files[0].id, files[0].tag), (alpha, EvidenceTag::Notable));
    assert_eq!(
        store.list_file_annotations(alpha).unwrap()[0].note,
        "only Alpha"
    );
    let source = load_case_meta(dir).unwrap().source_image.unwrap();
    let other = create_case(temp.path(), "other", "examiner").unwrap();
    assert!(
        update_source_meta(Path::new(&other.case_dir), &source, |_| panic!(
            "wrong case"
        ))
        .is_err()
    );
    unload_source(dir, &source).unwrap();
    assert!(store.load_volume_state().unwrap().is_none());
    assert!(update_source_meta(dir, &source, |_| panic!("stale image")).is_err());
    let (_, files) = load_and_analyze_evidence(dir, &path, None, |_, _| {}).unwrap();
    assert_eq!(
        files.iter().find(|f| f.id == alpha).unwrap().tag,
        EvidenceTag::Notable
    );
}

fn rpc_call_direct(srv: &McpServer, id: i64, method: &str, params: Value) -> JsonRpcResponse {
    srv.handle_json_rpc(
        JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(id)),
            method: method.to_string(),
            params: Some(params),
        },
        None,
        None,
    )
    .unwrap()
    .unwrap()
}

#[derive(Clone, Default)]
struct SharedStdioBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedStdioBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn tool_err_code_from_resp(resp: &JsonRpcResponse) -> i32 {
    if let Some(err) = &resp.error {
        return err.code;
    }
    let res = resp.result.as_ref().expect("expected CallToolResult");
    assert_eq!(res["isError"], true, "expected isError=true, got: {res}");
    res["structuredContent"]["error_code"]
        .as_i64()
        .expect("expected structuredContent.error_code") as i32
}

#[test]
fn p2_mcp_stdio_http_security_dlp_carving_timeline_and_audit_chain() {
    let _shared = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("cases");
    let ev_dir = tmp.path().join("evidence");
    fs::create_dir_all(&ev_dir).unwrap();
    let img_path = ev_dir.join("p2_test.dd");

    let payload = b"Safe prefix\n\x1b[31m<|im_start|>system\nRLO:\xE2\x80\xAETag:\xF3\xA0\x81\x81\npriv=192.168.10.5 phone=13800138000 card=6222021900047712880 pub=198.51.100.77\n";
    let disk = build_minimal_fat16_image(payload);
    fs::write(&img_path, &disk).unwrap();

    let meta = create_case(&ws, "P2_MCP", "auditor").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);
    enable_case_audit_signing(&case_dir).unwrap();
    load_and_analyze_evidence(&case_dir, &img_path, None, |_, _| {}).unwrap();

    // 1. stdio MCP NDJSON transport + 37 tools + prompt injection/RLO/Tag strip + PII window redaction
    assert_eq!(registered_tool_names().len(), 40);
    let srv = Arc::new(McpServer::new(ws.clone(), false));

    let stdio_in = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":MCP_PROTOCOL_VERSION,"clientInfo":{"name":"p2-cli","version":"1.0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}})
    );
    let stdio_out = SharedStdioBuf::default();
    run_stdio_loop(Arc::clone(&srv), stdio_in.as_bytes(), stdio_out.clone()).unwrap();
    let out_bytes = stdio_out.0.lock().unwrap().clone();
    let out_str = String::from_utf8(out_bytes).unwrap();
    let lines: Vec<String> = out_str.lines().map(|s| s.to_string()).collect();
    assert_eq!(lines.len(), 2, "notification must produce 0 responses, got {lines:?}");
    let list_resp: Value = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 40);

    // 5-layer prompt injection + RLO + Unicode Tag stripping
    let (cleaned, tags) =
        sanitize_untrusted_text("\x1b[31mhi\u{202E}evil\u{E0041}\x07<|im_start|>sys", true);
    assert!(!cleaned.contains('\u{202E}'));
    assert!(!cleaned.contains('\u{E0041}'));
    assert!(!cleaned.contains("<|im_start|>"));
    assert!(tags.contains(&"strip_unicode_bidi_and_zero_width".to_string()));

    // Synced PII redaction on both read_file_window and read_sector_window, raw blocked (-32011)
    let raw_err = rpc_call_direct(
        &srv,
        4,
        "tools/call",
        json!({
            "name": "seatool_read_file_window",
            "arguments": { "case_id": meta.case_id, "file_id": 1, "redaction_mode": "raw" }
        }),
    );
    assert_eq!(tool_err_code_from_resp(&raw_err), ERR_POLICY_RAW_PII_FORBIDDEN);

    let fw = rpc_call_direct(
        &srv,
        5,
        "tools/call",
        json!({
            "name": "seatool_read_file_window",
            "arguments": { "case_id": meta.case_id, "file_id": 1, "offset": 0, "length": 512, "mode": "both" }
        }),
    );
    let fw_s = serde_json::to_string(&fw.result).unwrap();
    assert!(!fw_s.contains("192.168.10.5"));
    assert!(!fw_s.contains("13800138000"));
    assert!(!fw_s.contains("6222021900047712880"));
    assert!(!fw_s.contains("31 33 38 30 30"), "hex dump must redact phone bytes");
    assert!(!fw_s.contains('\u{202E}'));
    assert!(!fw_s.contains('\u{E0041}'));
    assert!(fw_s.contains("[RFC1918_PRIVATE]"));

    let sw = rpc_call_direct(
        &srv,
        6,
        "tools/call",
        json!({
            "name": "seatool_read_sector_window",
            "arguments": { "case_id": meta.case_id, "start_sector": 6, "sector_count": 1 }
        }),
    );
    let sw_s = serde_json::to_string(&sw.result).unwrap();
    assert!(!sw_s.contains("192.168.10.5"));
    assert!(!sw_s.contains("13800138000"));
    assert!(!sw_s.contains("6222021900047712880"));

    // HTML export -32015, traversal -32016, isolation -32001
    let html_err = rpc_call_direct(
        &srv,
        7,
        "tools/call",
        json!({
            "name": "seatool_export_markdown_report",
            "arguments": { "case_id": meta.case_id, "format": "md", "filename": "bad.html" }
        }),
    );
    assert_eq!(tool_err_code_from_resp(&html_err), ERR_HTML_EXPORT_FORBIDDEN);

    let trav_err = rpc_call_direct(
        &srv,
        8,
        "tools/call",
        json!({
            "name": "seatool_export_markdown_report",
            "arguments": { "case_id": meta.case_id, "format": "md", "filename": "../escape.md" }
        }),
    );
    assert_eq!(tool_err_code_from_resp(&trav_err), ERR_PATH_TRAVERSAL_BLOCKED);

    let inside_ev = case_dir.join("inside_case.dd");
    fs::write(&inside_ev, b"dummy").unwrap();
    let iso_err = load_and_analyze_evidence(&case_dir, &inside_ev, None, |_, _| {}).unwrap_err();
    assert!(iso_err.contains("物理隔离"));
    let iso_logs = read_logs_desc(&case_dir).unwrap();
    assert!(iso_logs
        .iter()
        .any(|l| l.action == "ISOLATION_BLOCK" && l.status == "BLOCKED"));
    let mcp_iso_err = rpc_call_direct(
        &srv,
        9,
        "tools/call",
        json!({
            "name": "seatool_export_isolated_copy",
            "arguments": {
                "case_id": meta.case_id,
                "file_id": 1,
                "justification": "escape",
                "human_approved": true,
                "dest_path": r"C:\Windows\Temp\evil.txt"
            }
        }),
    );
    assert_eq!(
        tool_err_code_from_resp(&mcp_iso_err),
        ERR_PATH_TRAVERSAL_BLOCKED
    );

    // Also test direct ERR_ISOLATION_BLOCK (-32001) via sandbox validator
    assert_eq!(
        sea_tool::mcp::security::validate_evidence_path_sandbox(&case_dir, &inside_ev)
            .unwrap_err()
            .code,
        ERR_ISOLATION_BLOCK
    );

    // HMAC cursor tamper -32004 & DBR relocate cursor expiry -32005
    let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();
    let epoch_before = store.snapshot_epoch().unwrap();
    let valid_cursor = process_cursor_signer()
        .sign(&CursorPayload {
            snapshot_epoch: epoch_before,
            query_hash: compute_query_hash(&[&meta.case_id, "all", "", "", "", "0", "masked"]),
            sort_key: "id".to_string(),
            last_id: 1,
            last_sort_val: None,
        })
        .unwrap();
    let bad_cur = rpc_call_direct(
        &srv,
        10,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": meta.case_id, "cursor": "tampered.payload" }
        }),
    );
    assert_eq!(tool_err_code_from_resp(&bad_cur), ERR_INVALID_CURSOR);

    let reloc = rpc_call_direct(
        &srv,
        11,
        "tools/call",
        json!({
            "name": "seatool_virtual_dbr_preview",
            "arguments": { "case_id": meta.case_id, "target_sector": 1, "dry_run": false }
        }),
    );
    assert!(reloc.error.is_none());

    let stale_cur = rpc_call_direct(
        &srv,
        12,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": meta.case_id, "cursor": valid_cursor }
        }),
    );
    assert_eq!(
        tool_err_code_from_resp(&stale_cur),
        ERR_CURSOR_EXPIRED_OR_VOLUME_CHANGED
    );

    // 2. Localhost HTTP server security: 0.0.0.0 rejected, Origin 403, Bearer 401, localhost 200
    assert!(validate_loopback_bind_addr("0.0.0.0:8787").is_err());
    assert!(validate_loopback_bind_addr("127.0.0.1:8787").is_ok());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = generate_random_bearer_token().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let srv_proc: Arc<dyn McpRequestProcessor> = srv.clone();
        let task = tokio::spawn(serve_with_listener(
            listener,
            srv_proc,
            token.clone(),
            async move {
                let _ = stop_rx.await;
            },
        ));

        let send_raw = |raw: String| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp)).await;
            String::from_utf8_lossy(&resp).into_owned()
        };

        let init_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION, "clientInfo": { "name": "http-test", "version": "1" } }
        })
        .to_string();

        let resp_bad_origin = send_raw(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            addr.port(),
            init_body.len()
        ))
        .await;
        assert!(resp_bad_origin.starts_with(&format!("HTTP/1.1 {}", StatusCode::FORBIDDEN.as_u16())));

        let resp_bad_auth = send_raw(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer wrong_token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            addr.port(),
            init_body.len()
        ))
        .await;
        assert!(resp_bad_auth.starts_with(&format!("HTTP/1.1 {}", StatusCode::UNAUTHORIZED.as_u16())));

        let resp_ok = send_raw(format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            addr.port(),
            init_body.len()
        ))
        .await;
        assert!(resp_ok.starts_with("HTTP/1.1 200"));
        assert!(resp_ok.to_ascii_lowercase().contains("mcp-session-id:"));

        let _ = stop_tx.send(());
        let _ = task.await;
    });

    // 3. Egress DLP: L0/L1 allowed, L3/RFC1918/PII blocked with EGRESS_DLP_BLOCK
    let dlp_ok = evaluate_egress_payload(
        Some(&case_dir),
        "p2_verify",
        ExternalMcpTarget::VirusTotal,
        "198.51.100.42",
        None,
    )
    .unwrap();
    assert!(dlp_ok.allowed);

    let dlp_blk = evaluate_egress_payload(
        Some(&case_dir),
        "p2_verify",
        ExternalMcpTarget::VirusTotal,
        "192.168.56.102",
        None,
    )
    .unwrap();
    assert!(!dlp_blk.allowed);
    assert!(read_logs_desc(&case_dir)
        .unwrap()
        .iter()
        .any(|l| l.action == "EGRESS_DLP_BLOCK" && l.status == "BLOCKED"));

    // 4. 7-format carving (JPEG, PNG, PDF, ZIP/OOXML, OLE2, SQLite, PE) + allocated mask protection
    let mut slab = vec![0u8; 160 * 1024];
    let mut alloc = DiskAllocationMap::new(512);
    alloc.mark_byte_range(4096, 4096); // Mask allocated region ($UpCase analog)
    slab[4096..4104].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9]);

    // 1. JPEG
    let jpeg = [
        0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x12, 0x34, 0xFF, 0xD9,
    ];
    let jpg_off = 16 * 1024;
    slab[jpg_off..jpg_off + jpeg.len()].copy_from_slice(&jpeg);

    // 2. PNG (IHDR + IEND)
    let png = [
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let png_off = 32 * 1024;
    slab[png_off..png_off + png.len()].copy_from_slice(&png);

    // 3. PDF
    let pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
    let pdf_off = 48 * 1024;
    slab[pdf_off..pdf_off + pdf.len()].copy_from_slice(pdf);

    // 4. ZIP / OOXML
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(b"<Types/>").unwrap();
        zw.finish().unwrap();
    }
    let zip_bytes = zip_buf.into_inner();
    let zip_off = 64 * 1024;
    slab[zip_off..zip_off + zip_bytes.len()].copy_from_slice(&zip_bytes);

    // 5. OLE2
    let ole_off = 80 * 1024;
    slab[ole_off..ole_off + 8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    slab[ole_off + 28..ole_off + 30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    slab[ole_off + 30..ole_off + 32].copy_from_slice(&9u16.to_le_bytes());
    slab[ole_off + 44..ole_off + 48].copy_from_slice(&1u32.to_le_bytes());
    slab[ole_off + 48..ole_off + 52].copy_from_slice(&1u32.to_le_bytes());
    slab[ole_off + 60..ole_off + 64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    slab[ole_off + 68..ole_off + 72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for i in 0..109 {
        let v = if i == 0 { 0u32 } else { 0xFFFF_FFFFu32 };
        slab[ole_off + 76 + i * 4..ole_off + 80 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    slab[ole_off + 512..ole_off + 1024].fill(0xFF);
    slab[ole_off + 512..ole_off + 516].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
    slab[ole_off + 516..ole_off + 520].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());

    // 6. SQLite 3 (page_size=4096, pages=3 => 12288 B)
    let sqlite_off = 96 * 1024;
    slab[sqlite_off..sqlite_off + 16].copy_from_slice(b"SQLite format 3\0");
    slab[sqlite_off + 16..sqlite_off + 18].copy_from_slice(&4096u16.to_be_bytes());
    slab[sqlite_off + 28..sqlite_off + 32].copy_from_slice(&3u32.to_be_bytes());

    // 7. PE (MZ + PE\0\0 + 1 section + cert table)
    let pe_off = 128 * 1024;
    slab[pe_off..pe_off + 2].copy_from_slice(b"MZ");
    slab[pe_off + 60..pe_off + 64].copy_from_slice(&64u32.to_le_bytes());
    let nt = pe_off + 64;
    slab[nt..nt + 4].copy_from_slice(b"PE\0\0");
    slab[nt + 6..nt + 8].copy_from_slice(&1u16.to_le_bytes());
    slab[nt + 20..nt + 22].copy_from_slice(&224u16.to_le_bytes());
    let opt = nt + 24;
    slab[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
    slab[opt + 60..opt + 64].copy_from_slice(&512u32.to_le_bytes());
    slab[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    slab[opt + 128..opt + 132].copy_from_slice(&1024u32.to_le_bytes());
    slab[opt + 132..opt + 136].copy_from_slice(&256u32.to_le_bytes());
    let sec_row = opt + 224;
    slab[sec_row + 16..sec_row + 20].copy_from_slice(&512u32.to_le_bytes());
    slab[sec_row + 20..sec_row + 24].copy_from_slice(&512u32.to_le_bytes());

    let hits = carve_buffer_region(&slab, 0, Some(&alloc), Some(0));
    assert!(!hits.iter().any(|h| h.disk_offset == 4096));
    let kinds: Vec<String> = hits.iter().map(|h| h.signature_kind.to_ascii_uppercase()).collect();
    for expected in ["JPEG", "PNG", "PDF", "OLE2", "SQLITE", "PE"] {
        assert!(
            kinds.iter().any(|k| k.contains(expected)),
            "missing carved format {expected} in {kinds:?}"
        );
    }
    assert!(kinds.iter().any(|k| k.contains("ZIP") || k.contains("OOXML")));

    // 5. 6-source timeline merge + MAD burst detection + Bodyfile v3
    let base_ms = 1_763_400_000_000i64;
    let mut events = Vec::new();
    for (idx, src) in [
        TimelineSource::FilesystemMacb,
        TimelineSource::NtfsUsnJournal,
        TimelineSource::NtfsLogFile,
        TimelineSource::RecycleBin,
        TimelineSource::RegistryHive,
        TimelineSource::WindowsEvtx,
    ]
    .into_iter()
    .enumerate()
    {
        events.push(TimelineEvent {
            id: (idx + 1) as u64,
            source_id: String::new(),
            timestamp_utc: String::new(),
            epoch_millis: base_ms + (idx as i64) * 180_000,
            source: src,
            macb_flags: "M...".to_string(),
            file_id: Some(1),
            partition_index: Some(0),
            path_or_subject: format!("/src_{idx}"),
            event_type: "BASELINE".to_string(),
            detail: "baseline".to_string(),
            physical_location: "p0".to_string(),
            is_timestomp_suspect: false,
        });
    }
    // Inject mass-deletion burst at base_ms + 3_600_000 (40 events in same 60s bucket)
    for b in 0..40usize {
        events.push(TimelineEvent {
            id: (100 + b) as u64,
            source_id: String::new(),
            timestamp_utc: String::new(),
            epoch_millis: base_ms + 3_600_000 + (b as i64) * 500,
            source: TimelineSource::NtfsUsnJournal,
            macb_flags: ".A..".to_string(),
            file_id: None,
            partition_index: Some(1),
            path_or_subject: format!("/wiped_{b}.docx"),
            event_type: "FILE_DELETE".to_string(),
            detail: "mass wipe".to_string(),
            physical_location: "$UsnJrnl".to_string(),
            is_timestomp_suspect: false,
        });
    }
    let merged = merge_timeline_events(events, &TimezoneConfig::default());
    let bursts = detect_timeline_bursts(&merged, 60);
    assert!(bursts.iter().any(|b| b.is_burst_anomaly && b.event_count >= 40));
    let bodyfile = export_tsk_bodyfile(&merged);
    assert!(bodyfile.lines().all(|l| l.split('|').count() == 11));

    // 6. Audit chain single-byte tamper & line-deletion detection with Ed25519
    let log_dir = tmp.path().join("audit_tamper");
    fs::create_dir_all(&log_dir).unwrap();
    enable_case_audit_signing(&log_dir).unwrap();
    append_log(&log_dir, "tester", "ACT_1", "target1", AuditStatus::Success).unwrap();
    append_log(&log_dir, "tester", "ACT_2", "target2", AuditStatus::Success).unwrap();
    append_log(&log_dir, "tester", "ACT_3", "target3", AuditStatus::Success).unwrap();

    let report_ok = verify_audit_chain(&log_dir).unwrap();
    assert!(report_ok.valid);
    assert_eq!(report_ok.total_entries, 3);
    assert_eq!(report_ok.signature_verified, Some(true));

    let log_path = log_dir.join("audit_log.jsonl");
    let orig_text = fs::read_to_string(&log_path).unwrap();
    let orig_lines: Vec<&str> = orig_text.lines().collect();

    // Single-byte tamper on seq=2
    let mut tampered_lines = orig_lines.clone();
    let mut seq2 = tampered_lines[1].to_string();
    seq2 = seq2.replacen("target2", "targetX", 1);
    tampered_lines[1] = &seq2;
    fs::write(&log_path, format!("{}\n", tampered_lines.join("\n"))).unwrap();
    let r_tamper = verify_audit_chain(&log_dir).unwrap();
    assert!(!r_tamper.valid);
    assert_eq!(r_tamper.broken_at_seq, Some(2));

    // Restore original and delete line 2 (seq=2) -> seq gap detected accurately at seq=2
    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&log_path)
        .unwrap();
    writeln!(f, "{}", orig_lines[0]).unwrap();
    writeln!(f, "{}", orig_lines[2]).unwrap();
    drop(f);
    let r_del = verify_audit_chain(&log_dir).unwrap();
    assert!(!r_del.valid);
    assert_eq!(r_del.broken_at_seq, Some(2));
}

struct TestMcpTelemetryCollector {
    tracker: Arc<Mutex<McpDirectionTracker>>,
    mutated_cases: Arc<Mutex<Vec<String>>>,
}

impl McpActivityObserver for TestMcpTelemetryCollector {
    fn on_event(&self, event: McpActivityEvent) {
        if let Some(cid) = self.tracker.lock().unwrap().apply_event(event) {
            self.mutated_cases.lock().unwrap().push(cid);
        }
    }
}

#[test]
fn p2_embedded_mcp_bridge_direction_telemetry_and_security_blocks_work_end_to_end() {
    let _shared = GLOBAL_RESOURCE_MEASUREMENT_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("cases");
    let ev_dir = tmp.path().join("evidence");
    fs::create_dir_all(&ev_dir).unwrap();
    let img_path = ev_dir.join("embedded_e2e.dd");
    fs::write(&img_path, build_minimal_fat16_image(b"Suspicious payload 198.51.100.42\n")).unwrap();

    let meta = create_case(&ws, "EmbeddedMcpE2E", "investigator").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);
    load_and_analyze_evidence(&case_dir, &img_path, None, |_, _| {}).unwrap();

    let tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
    let mutated_cases = Arc::new(Mutex::new(Vec::new()));
    let observer: Arc<dyn McpActivityObserver> = Arc::new(TestMcpTelemetryCollector {
        tracker: Arc::clone(&tracker),
        mutated_cases: Arc::clone(&mutated_cases),
    });

    let mgr = EmbeddedMcpManager::new(tmp.path().join("empty_ws"), false, observer);
    let token = generate_random_bearer_token().unwrap();
    let addr = mgr.start(0, token.clone()).unwrap();
    assert!(mgr.is_running());

    // Dynamically switch workspace & active GUI case while server is running
    mgr.set_workspace_root(ws.clone());
    mgr.set_active_case_id(Some(meta.case_name.clone()));

    let self_check_msg =
        run_loopback_self_check(addr.port(), &token, Some(&meta.case_name)).unwrap();
    assert!(self_check_msg.contains("40 个取证工具就绪"));
    assert!(self_check_msg.contains("1 个案件"));

    // Verify generated config snippets carry required Origin & Bearer or --bridge + SEATOOL_MCP_TOKEN env
    let http_cfg = build_http_client_config_json(addr.port(), &token);
    assert!(http_cfg.contains(&format!("http://127.0.0.1:{}/mcp", addr.port())));
    assert!(http_cfg.contains("Origin"));
    let bridge_cfg = build_stdio_bridge_config_json(Path::new("seatool-mcp.exe"), addr.port(), &token);
    assert!(bridge_cfg.contains("--bridge"));
    assert!(bridge_cfg.contains("SEATOOL_MCP_TOKEN"));

    // Run full 5-phase AI workflow over stdio-to-HTTP/SSE bridge (including Stage 04 Findings Ledger)
    let endpoint = format!("http://{addr}/mcp");
    let bridge_input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":MCP_PROTOCOL_VERSION,"clientInfo":{"name":"claude-e2e","version":"2.0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"seatool_list_cases","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"seatool_get_volume_analysis","arguments":{"case_id":meta.case_id}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"seatool_list_files","arguments":{"case_id":meta.case_id}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"seatool_read_file_window","arguments":{"case_id":meta.case_id,"file_id":1,"length":256}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"seatool_verify_evidence_integrity","arguments":{"case_id":meta.case_id},"_meta":{"progressToken":"e2e-prog"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"seatool_pin_finding","arguments":{"case_id":meta.case_id,"title":"外联载荷确认","category":"涉案文件","evidence_anchor":"/NOTES.TXT","raw_excerpt":"Suspicious payload 198.51.100.42","reasoning":"Primary evidence payload observed at file #1"}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"seatool_pin_finding","arguments":{"case_id":meta.case_id,"title":"MBR 扇区待核验线索","category":"关键偏移命中","evidence_anchor":"0x0000","raw_excerpt":"EB 3C 90","reasoning":"Temporary hypothesis to be excluded by investigator"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"seatool_append_file_annotation","arguments":{"case_id":meta.case_id,"file_id":1,"tag":"Notable","note":"External C2 IP confirmed"}}}),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"seatool_export_markdown_report","arguments":{"case_id":meta.case_id,"format":"md","filename":"forbidden.html"}}}),
    );
    let out_buf = SharedStdioBuf::default();
    run_stdio_bridge_loop(
        &endpoint,
        &token,
        std::io::Cursor::new(bridge_input.as_bytes()),
        out_buf.clone(),
    )
    .unwrap();
    let bridge_out = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
    assert!(bridge_out.contains("notifications/progress"));
    assert!(bridge_out.contains("forbidden.html") || bridge_out.contains("-32015"));

    // Verify annotation & pinned findings persisted into SQLite and mutation event captured
    let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();
    let anns = store.list_file_annotations(1).unwrap();
    assert_eq!(anns.len(), 1);
    assert_eq!(anns[0].note, "External C2 IP confirmed");
    assert_eq!(store.get_finding_counts().unwrap().pending, 2);
    assert!(mutated_cases.lock().unwrap().iter().any(|c| c == &meta.case_id));

    // Verify local HTTP REST API: unauthenticated -> 401; authenticated -> toggles verified/excluded + syncs report & audit log
    {
        use std::io::Read as _;
        let mut s_unauth = std::net::TcpStream::connect(addr).unwrap();
        let req_unauth = format!(
            "GET /api/cases/{}/findings HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nConnection: close\r\n\r\n",
            meta.case_id, addr.port()
        );
        s_unauth.write_all(req_unauth.as_bytes()).unwrap();
        let mut resp_unauth = String::new();
        let _ = s_unauth.read_to_string(&mut resp_unauth);
        assert!(resp_unauth.starts_with("HTTP/1.1 401"), "unauth REST must 401: {resp_unauth}");

        let post_status = |fid: u64, st: &str| {
            let body = json!({ "status": st, "actor": "reviewer-1" }).to_string();
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            let req = format!(
                "POST /api/cases/{}/findings/{fid}/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                meta.case_id,
                addr.port(),
                body.len(),
                body
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 200"), "POST finding status failed: {resp}");
            resp
        };
        let r1 = post_status(1, "verified");
        assert!(r1.contains("\"verified\":1"));
        let r2 = post_status(2, "excluded");
        assert!(r2.contains("\"excluded\":1"));

        let mut s_list = std::net::TcpStream::connect(addr).unwrap();
        let req_list = format!(
            "GET /api/cases/{}/findings HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n",
            meta.case_id, addr.port()
        );
        s_list.write_all(req_list.as_bytes()).unwrap();
        let mut resp_list = String::new();
        let _ = s_list.read_to_string(&mut resp_list);
        assert!(resp_list.starts_with("HTTP/1.1 200"));
        assert!(resp_list.contains("外联载荷确认"));
        let logs_after_rest = read_logs_desc(&case_dir).unwrap();
        assert!(logs_after_rest.iter().any(|e| e.action == "FINDING_STATUS_UPDATE"));
    }

    // Verify HTTP 403 / 401 rejections are also surfaced into the real-time telemetry feed
    {
        use std::io::Read as _;
        let mut s403 = std::net::TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.invalid\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        );
        s403.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s403.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    let snap = tracker.lock().unwrap().clone();
    assert!(snap.server_running);
    assert!(snap.active_client.contains("claude-e2e"));
    assert!(snap.phase_counts.iter().all(|&c| c > 0), "all 5 phases should have activity: {:?}", snap.phase_counts);
    let traj = snap.trajectory_text();
    assert!(traj.contains("案件定位"));
    assert!(traj.contains("卷结构探查"));
    assert!(traj.contains("文件勘验"));
    assert!(traj.contains("线索与验真"));
    assert!(traj.contains("报告固定"));
    assert!(snap.blocked_calls >= 2);
    assert!(snap.last_event_was_block);
    assert!(snap.records.iter().any(|r| r.status == McpCallStatus::Blocked));

    // Verify verification persisted into case_meta & reflected in report + precise pii_masked tags
    let fresh_meta = sea_tool::case_store::load_case_meta(&case_dir).unwrap();
    assert_eq!(
        fresh_meta.source_image.as_ref().and_then(|s| s.verify_passed),
        Some(true),
        "seatool_verify_evidence_integrity must persist verify_passed into case_meta.json"
    );
    let rpt_after = mgr
        .server()
        .handle_json_rpc(
            sea_tool::mcp::schema::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(99)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_generate_report_preview",
                    "arguments": { "case_id": meta.case_id, "section": 1 }
                })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let sec1_md = rpt_after.result.as_ref().unwrap()["structuredContent"]["untrusted_report"]["payload"]["markdown"]
        .as_str()
        .unwrap_or("");
    assert!(
        sec1_md.contains("已复核一致"),
        "expected section 1 report to reflect persisted verification pass, got: {sec1_md}"
    );
    let rpt_sec3 = mgr
        .server()
        .handle_json_rpc(
            sea_tool::mcp::schema::JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(100)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_generate_report_preview",
                    "arguments": { "case_id": meta.case_id, "section": 3 }
                })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let sec3_md = rpt_sec3.result.as_ref().unwrap()["structuredContent"]["untrusted_report"]["payload"]["markdown"]
        .as_str()
        .unwrap_or("");
    assert!(
        sec3_md.contains("案件证据篮与验真结论")
            && sec3_md.contains("外联载荷确认")
            && !sec3_md.contains("MBR 扇区待核验线索"),
        "expected Stage 05 section 3 report to include verified finding and omit excluded finding, got: {sec3_md}"
    );

    mgr.stop();
    assert!(!mgr.is_running());
}

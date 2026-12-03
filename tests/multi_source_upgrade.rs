//! Multi-source heterogeneous evidence upgrade verification & 10-question MCP evaluation runner:
//! 1. Composite multi-disk arrays (JBOD, RAID 0, RAID 5 healthy + 1-disk degraded XOR recovery).
//! 2. Multi-source directory discovery (mirroring Z:\ layout), batch registration, queued tiered ingest
//!    across all 5 EvidenceKinds (DiskImage, CompositeDisk, LogicalArchive ZIP/DIR, MemoryDump LiME,
//!    StandaloneArtifact APK), DevicePool heterogeneous window reads, per-source timezone calibration,
//!    cross-source IOC & SHA-256 collision detection, and single-source removal isolation.
//! 3. Legacy single-source CaseMeta & SQLite migration + scoped Markdown/CSV reporting (All/Group/Source)
//!    with strict HTML export block.
//! 4. MCP 35-tool/15-template/5-prompt schema compliance, ERR_SOURCE_NOT_FOUND (-32018) recovery hint,
//!    seatool_register_evidence_source human-approval & isolation gates, and automated read-only
//!    multi-hop solver executing all 10 QA pairs in `tests/mcp_multi_source_evaluation.xml`.

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use sea_tool::block_dev::{read_source_entry_window, CompositeBlockDevice, DevicePool};
use sea_tool::case_sqlite::{CaseSqliteStore, FileQueryFilter, TimelineQueryFilter};
use sea_tool::case_store::{
    create_case, create_case_with_code, discover_directory_sources, load_case_meta,
    register_composite_source, register_source, register_sources_batch, remove_source,
    set_source_timezone,
};
use sea_tool::ingest_queue::{IngestQueueEvent, IngestQueueManager, SourceIngestOptions};
use sea_tool::mcp::handlers::{registered_tool_names, McpServer};
use sea_tool::mcp::http_transport::McpRequestProcessor;
use sea_tool::mcp::schema::JsonRpcRequest;
use sea_tool::md_reporter::{
    export_csv_manifest, export_markdown_report, generate_case_report_with_options,
    ReportRenderOptions, ReportScope,
};
use sea_tool::rules_engine::RulesEngine;
use sea_tool::types::{
    CompositeDiskConfig, CompositeLayout, EvidenceKind, IngestTier, SourceParseStatus,
    VirtualBlockDevice, ERR_ISOLATION_BLOCK, ERR_SOURCE_NOT_FOUND,
};

const SHARED_BINARY_PAYLOAD: &[u8] =
    b"STAGE2_SHARED_BINARY_SEED_2026_VERIFIED_CROSS_SOURCE_HASH!!!"; // 60 bytes

fn rpc_call(srv: &McpServer, id: u64, method: &str, params: Value) -> Value {
    let req = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        id: Some(json!(id)),
        method: method.to_string(),
        params: Some(params),
    };
    let resp = srv
        .handle_json_rpc(req, None, None)
        .unwrap()
        .expect("JSON-RPC response expected");
    serde_json::to_value(resp).unwrap()
}

fn build_fat16_image_with_files(files: &[([u8; 11], &[u8])]) -> Vec<u8> {
    let sec_size = 512usize;
    let part_start = 64usize; // 32 KiB alignment (stripe friendly)
    let total_secs = 256u32;
    let total_bytes = (part_start + total_secs as usize) * sec_size;
    let mut disk = vec![0u8; total_bytes];

    // MBR
    disk[0x1BE] = 0x80;
    disk[0x1BE + 4] = 0x06; // FAT16
    disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&(part_start as u32).to_le_bytes());
    disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&total_secs.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // FAT16 DBR
    let spf = 1u16;
    let root_entries = 16u16; // 1 sector
    let dbr = &mut disk[part_start * sec_size..(part_start + 1) * sec_size];
    dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    dbr[3..11].copy_from_slice(b"MSDOS5.0");
    dbr[11..13].copy_from_slice(&(sec_size as u16).to_le_bytes());
    dbr[13] = 4; // 4 sectors/cluster = 2048 B
    dbr[14..16].copy_from_slice(&1u16.to_le_bytes());
    dbr[16] = 2;
    dbr[17..19].copy_from_slice(&root_entries.to_le_bytes());
    dbr[19..21].copy_from_slice(&(total_secs as u16).to_le_bytes());
    dbr[21] = 0xF8;
    dbr[22..24].copy_from_slice(&spf.to_le_bytes());
    dbr[0x26] = 0x29;
    dbr[0x36..0x3E].copy_from_slice(b"FAT16   ");
    dbr[510] = 0x55;
    dbr[511] = 0xAA;

    let fat1_off = (part_start + 1) * sec_size;
    let fat2_off = (part_start + 2) * sec_size;
    let fdt_off = (part_start + 3) * sec_size;
    let data_start_sec = part_start + 4;

    for foff in [fat1_off, fat2_off] {
        disk[foff..foff + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
    }

    let dos_date: u16 = ((2026 - 1980) << 9) | (11 << 5) | 16;
    let dos_time: u16 = (9 << 11) | (0 << 5) | 0;

    for (idx, (sfn, content)) in files.iter().enumerate() {
        let cluster = (2 + idx) as u16;
        assert!(content.len() <= 2048, "single-cluster test file expected");
        for foff in [fat1_off, fat2_off] {
            let entry_off = foff + (cluster as usize) * 2;
            disk[entry_off..entry_off + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        }
        let data_sec = data_start_sec + ((cluster as usize - 2) * 4);
        let data_off = data_sec * sec_size;
        disk[data_off..data_off + content.len()].copy_from_slice(content);

        let slot = &mut disk[fdt_off + idx * 32..fdt_off + (idx + 1) * 32];
        slot[0..11].copy_from_slice(sfn);
        slot[11] = 0x20;
        slot[14..16].copy_from_slice(&dos_time.to_le_bytes());
        slot[16..18].copy_from_slice(&dos_date.to_le_bytes());
        slot[18..20].copy_from_slice(&dos_date.to_le_bytes());
        slot[22..24].copy_from_slice(&dos_time.to_le_bytes());
        slot[24..26].copy_from_slice(&dos_date.to_le_bytes());
        slot[26..28].copy_from_slice(&cluster.to_le_bytes());
        slot[28..32].copy_from_slice(&(content.len() as u32).to_le_bytes());
    }

    disk
}

fn split_raid0_stripes(image: &[u8], stripe_size: usize) -> (Vec<u8>, Vec<u8>) {
    let mut d0 = Vec::new();
    let mut d1 = Vec::new();
    for (idx, chunk) in image.chunks(stripe_size).enumerate() {
        if idx % 2 == 0 {
            d0.extend_from_slice(chunk);
        } else {
            d1.extend_from_slice(chunk);
        }
    }
    let max_len = d0.len().max(d1.len());
    d0.resize(max_len, 0);
    d1.resize(max_len, 0);
    (d0, d1)
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zw = ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

fn build_lime_dump_bytes(ranges: &[(u64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (pstart, payload) in ranges {
        let pend = pstart.saturating_add(payload.len().saturating_sub(1) as u64);
        out.extend_from_slice(&0x4C69_4D45u32.to_le_bytes()); // "EMiL"
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&pstart.to_le_bytes());
        out.extend_from_slice(&pend.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(payload);
    }
    out
}

fn create_eval_multi_source_fixture(
    root: &Path,
) -> (PathBuf, sea_tool::case_store::CaseMeta) {
    let ws = root.join("cases");
    let ev = root.join("Z_evidence");
    let srv_dir = ev.join("决赛服务器");
    let wei_dir = ev.join("韦明辉");
    let chen_dir = ev.join("陈志鹏");
    fs::create_dir_all(&srv_dir).unwrap();
    fs::create_dir_all(&wei_dir).unwrap();
    fs::create_dir_all(&chen_dir).unwrap();

    // src-001: single FAT16 disk image (UTC+0)
    let disk1 = build_fat16_image_with_files(&[
        (
            *b"CONFIG  TXT",
            b"beacon_ip=198.51.100.77\nrelay=https://c2-relay.example.net/api\nowner=alpha_ops\n",
        ),
        (*b"PAYLOAD BIN", SHARED_BINARY_PAYLOAD),
    ]);
    let disk1_path = srv_dir.join("server_sys.img");
    fs::write(&disk1_path, &disk1).unwrap();

    // src-002: RAID 0 2-member array FAT16 disk (UTC+0)
    let disk2 = build_fat16_image_with_files(&[
        (*b"BACKUP  BIN", SHARED_BINARY_PAYLOAD),
        (
            *b"AUDIT   LOG",
            b"2026-11-16 09:00:00 operator_login=chenzhipeng relay=https://c2-relay.example.net/api\n",
        ),
    ]);
    let (r0, r1) = split_raid0_stripes(&disk2, 4096);
    let raid_p0 = srv_dir.join("raid_d0.raw");
    let raid_p1 = srv_dir.join("raid_d1.raw");
    fs::write(&raid_p0, &r0).unwrap();
    fs::write(&raid_p1, &r1).unwrap();

    // src-003: mobile logical backup ZIP (UTC+8)
    let zip_bytes = build_zip_bytes(&[
        (
            "chat/messages.txt",
            b"2026-11-16 17:15:00 Contacted peer 198.51.100.77 and ops@evil-drop.example.org via staging host\n",
        ),
        ("drop/stage2.bin", SHARED_BINARY_PAYLOAD),
        (
            "notes/vault_hint.txt",
            b"Server backup recovery passphrase: PHOENIX-DELTA-42 (do not share)\n",
        ),
    ]);
    let zip_path = wei_dir.join("Image.zip");
    fs::write(&zip_path, &zip_bytes).unwrap();

    // src-004: LiME volatile memory dump (UTC+8)
    let mut mem_r0 = b"runtime_beacon=https://c2-relay.example.net/beacon peer=198.51.100.77\n"
        .to_vec();
    mem_r0.resize(512, 0);
    let mut mem_r1 = b"decrypted_session_token=MEM_KEY_ALPHA_9941 owner=weiminghui\n".to_vec();
    mem_r1.resize(512, 0);
    let lime_bytes = build_lime_dump_bytes(&[(0x1000, &mem_r0), (0x10000, &mem_r1)]);
    let lime_path = wei_dir.join("mem.lime");
    fs::write(&lime_path, &lime_bytes).unwrap();

    // src-005: standalone APK artifact (UTC+8)
    let apk_bytes = build_zip_bytes(&[
        ("AndroidManifest.xml", b"package=com.eval.implant\n"),
        (
            "assets/config.json",
            b"{\"endpoint\":\"https://c2-relay.example.net/v2\",\"contact\":\"ops@evil-drop.example.org\",\"drop_tag\":\"CARGO-ZEBRA-19\"}\n",
        ),
    ]);
    let apk_path = chen_dir.join("implant.apk");
    fs::write(&apk_path, &apk_bytes).unwrap();

    let meta = create_case_with_code(
        &ws,
        Some("eval-multi-001"),
        "Z-Drive Heterogeneous",
        "eval_analyst",
    )
    .unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);

    let (_, s1) = register_source(
        &case_dir,
        &disk1_path,
        Some("决赛服务器"),
        Some(EvidenceKind::DiskImage),
        None,
        None,
    )
    .unwrap();
    let (_, s2) = register_composite_source(
        &case_dir,
        "RAID0-ServerData",
        Some("决赛服务器"),
        CompositeDiskConfig {
            layout: CompositeLayout::Raid0,
            stripe_size_bytes: 4096,
            data_offset_bytes: 0,
            member_paths: vec![
                raid_p0.to_string_lossy().to_string(),
                raid_p1.to_string_lossy().to_string(),
            ],
            member_source_ids: Vec::new(),
        },
    )
    .unwrap();
    let (_, s3) = register_source(
        &case_dir,
        &zip_path,
        Some("韦明辉"),
        Some(EvidenceKind::LogicalArchive),
        None,
        None,
    )
    .unwrap();
    let (_, s4) = register_source(
        &case_dir,
        &lime_path,
        Some("韦明辉"),
        Some(EvidenceKind::MemoryDump),
        None,
        None,
    )
    .unwrap();
    let (_, s5) = register_source(
        &case_dir,
        &apk_path,
        Some("陈志鹏"),
        Some(EvidenceKind::StandaloneArtifact),
        None,
        None,
    )
    .unwrap();

    assert_eq!(s1.source_id, "src-001");
    assert_eq!(s2.source_id, "src-002");
    assert_eq!(s3.source_id, "src-003");
    assert_eq!(s4.source_id, "src-004");
    assert_eq!(s5.source_id, "src-005");

    // Set deterministic timezone labels before ingestion
    set_source_timezone(&case_dir, "src-001", Some(0)).unwrap();
    set_source_timezone(&case_dir, "src-002", Some(0)).unwrap();
    set_source_timezone(&case_dir, "src-003", Some(8 * 3600)).unwrap();
    set_source_timezone(&case_dir, "src-004", Some(8 * 3600)).unwrap();
    set_source_timezone(&case_dir, "src-005", Some(8 * 3600)).unwrap();

    let (tx, rx) = mpsc::channel();
    let q = IngestQueueManager::new(case_dir.clone(), Arc::new(RulesEngine::new_default()), Some(tx));
    let opts = SourceIngestOptions {
        tier: IngestTier::L3DeepFull,
        run_rules: true,
        run_carver: false,
        compute_sha256: true,
    };
    q.enqueue_batch(vec![
        ("src-001".to_string(), opts),
        ("src-002".to_string(), opts),
        ("src-003".to_string(), opts),
        ("src-004".to_string(), opts),
        ("src-005".to_string(), opts),
    ]);

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut drained = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(IngestQueueEvent::QueueDrained) => {
                drained = true;
                break;
            }
            Ok(IngestQueueEvent::Failed { source_id, error }) => {
                panic!("source {source_id} failed during ingest: {error}");
            }
            _ => {}
        }
    }
    assert!(drained, "IngestQueueManager did not drain before timeout");

    let final_meta = load_case_meta(&case_dir).unwrap();
    (ws, final_meta)
}

#[test]
fn composite_raid0_jbod_and_raid5_degraded_read() {
    let tmp = TempDir::new().unwrap();
    let stripe = 4096usize;

    // 1. RAID 0 reconstruction matches original FAT16 disk byte-for-byte
    let orig = build_fat16_image_with_files(&[(*b"HELLO   TXT", b"raid0-content-ok")]);
    let (r0, r1) = split_raid0_stripes(&orig, stripe);
    let p0 = tmp.path().join("r0.raw");
    let p1 = tmp.path().join("r1.raw");
    fs::write(&p0, &r0).unwrap();
    fs::write(&p1, &r1).unwrap();
    let raid0 = CompositeBlockDevice::open(&CompositeDiskConfig {
        layout: CompositeLayout::Raid0,
        stripe_size_bytes: stripe as u64,
        data_offset_bytes: 0,
        member_paths: vec![p0.to_string_lossy().to_string(), p1.to_string_lossy().to_string()],
        member_source_ids: Vec::new(),
    })
    .unwrap();
    let mut recon = vec![0u8; orig.len()];
    raid0.read_exact_at(0, &mut recon).unwrap();
    assert_eq!(recon, orig);

    // 2. RAID 5 3-disk left-symmetric + 1-disk missing degraded XOR reconstruction
    let s = 1024usize;
    let d_a = vec![0x12u8; s * 2];
    let d_b = vec![0x34u8; s * 2];
    let mut p_c = vec![0u8; s * 2];
    for i in 0..p_c.len() {
        p_c[i] = d_a[i] ^ d_b[i];
    }
    let pa = tmp.path().join("r5_0.raw");
    let pb = tmp.path().join("r5_1.raw");
    let pc = tmp.path().join("r5_2.raw");
    fs::write(&pa, &d_a).unwrap();
    fs::write(&pb, &d_b).unwrap();
    fs::write(&pc, &p_c).unwrap();

    let degraded = CompositeBlockDevice::open(&CompositeDiskConfig {
        layout: CompositeLayout::Raid5LeftSymmetric,
        stripe_size_bytes: s as u64,
        data_offset_bytes: 0,
        member_paths: vec![
            pa.to_string_lossy().to_string(),
            String::new(), // missing disk #1
            pc.to_string_lossy().to_string(),
        ],
        member_source_ids: Vec::new(),
    })
    .unwrap();
    let mut block = vec![0u8; s * 2];
    degraded.read_exact_at(0, &mut block).unwrap();
    assert!(block[..s].iter().all(|&b| b == 0x12));
    assert!(block[s..].iter().all(|&b| b == 0x34));
}

#[test]
fn multi_source_discovery_batch_ingest_timezone_and_removal() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("cases");
    let zroot = tmp.path().join("Z_root");
    let grp_a = zroot.join("决赛服务器");
    let grp_b = zroot.join("韦明辉");
    fs::create_dir_all(&grp_a).unwrap();
    fs::create_dir_all(&grp_b).unwrap();

    // Multi-segment E01-like split naming + ZIP + LiME + APK + Logical subfolder
    let d1 = build_fat16_image_with_files(&[
        (*b"SRVLOG  TXT", b"peer=203.0.113.55 payload=shared"),
        (*b"DROP    BIN", SHARED_BINARY_PAYLOAD),
    ]);
    fs::write(grp_a.join("server_01.raw"), &d1).unwrap();
    fs::write(grp_b.join("Image.zip"), build_zip_bytes(&[("b.bin", SHARED_BINARY_PAYLOAD), ("m.txt", b"contact=203.0.113.55")])).unwrap();
    fs::write(grp_b.join("mem.lime"), build_lime_dump_bytes(&[(0x2000, b"hit=203.0.113.55\0")])).unwrap();
    fs::write(grp_b.join("agent.apk"), build_zip_bytes(&[("cfg.txt", b"203.0.113.55")])).unwrap();

    let cands = discover_directory_sources(&zroot).unwrap();
    assert_eq!(cands.len(), 4, "expected 4 heterogeneous sources, got {cands:?}");
    assert!(cands.iter().any(|c| c.group_name == "决赛服务器" && c.kind == EvidenceKind::DiskImage));
    assert!(cands.iter().any(|c| c.group_name == "韦明辉" && c.kind == EvidenceKind::LogicalArchive));
    assert!(cands.iter().any(|c| c.group_name == "韦明辉" && c.kind == EvidenceKind::MemoryDump));
    assert!(cands.iter().any(|c| c.group_name == "韦明辉" && c.kind == EvidenceKind::StandaloneArtifact));

    let meta = create_case(&ws, "MultiBatch", "investigator").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);
    let (meta2, registered) = register_sources_batch(&case_dir, &cands).unwrap();
    assert_eq!(registered.len(), 4);
    assert_eq!(meta2.sources.len(), 4);

    let (tx, rx) = mpsc::channel();
    let q = IngestQueueManager::new(case_dir.clone(), Arc::new(RulesEngine::new_default()), Some(tx));
    let jobs = registered
        .iter()
        .map(|s| {
            (
                s.source_id.clone(),
                SourceIngestOptions {
                    tier: IngestTier::L3DeepFull,
                    run_rules: true,
                    run_carver: false,
                    compute_sha256: true,
                },
            )
        })
        .collect();
    q.enqueue_batch(jobs);
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut drained = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(IngestQueueEvent::Failed { source_id, error }) => {
                panic!("[BATCH] Failed {source_id}: {error}");
            }
            Ok(IngestQueueEvent::QueueDrained) => {
                drained = true;
                break;
            }
            _ => {}
        }
    }
    assert!(drained);

    let fresh_meta = load_case_meta(&case_dir).unwrap();
    for s in &fresh_meta.sources {
        assert_eq!(s.parse_status, SourceParseStatus::ReadyL3, "source {} not ReadyL3", s.source_id);
    }

    // DevicePool + read_source_entry_window across heterogeneous sources
    let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();
    let pool = DevicePool::new(8);
    let all_files = store
        .query_files_page(&FileQueryFilter::default(), 0, 100, None)
        .unwrap();
    let zip_src = fresh_meta
        .sources
        .iter()
        .find(|s| s.kind == EvidenceKind::LogicalArchive)
        .unwrap();
    let zip_bin = all_files
        .iter()
        .find(|f| f.source_id == zip_src.source_id && f.name == "b.bin")
        .unwrap();
    let win = read_source_entry_window(&case_dir, &pool, zip_src, zip_bin, 0, 64).unwrap();
    assert_eq!(win, SHARED_BINARY_PAYLOAD);

    // Cross-source IOC and hash collisions
    let (ioc_cnt, ioc_cols) = store
        .query_cross_source_ioc_collisions(None, true, 3, None, 0, 20)
        .unwrap();
    assert!(ioc_cnt >= 1 && ioc_cols.iter().any(|c| c.value == "203.0.113.55"));
    let (hash_cnt, hash_cols) = store
        .query_cross_source_hash_collisions(2, 1, None, None, 0, 20)
        .unwrap();
    assert_eq!(hash_cnt, 1);
    assert_eq!(hash_cols[0].file_size, SHARED_BINARY_PAYLOAD.len() as u64);

    // Per-source timezone calibration shifts only target source timeline events
    let srv_src = fresh_meta
        .sources
        .iter()
        .find(|s| s.kind == EvidenceKind::DiskImage)
        .unwrap();
    let tl_before = store
        .query_timeline_with_filter(
            &TimelineQueryFilter {
                source_id: Some(srv_src.source_id.clone()),
                ..Default::default()
            },
            0,
            20,
        )
        .unwrap();
    assert!(!tl_before.is_empty());
    let orig_ms = tl_before[0].epoch_millis;
    set_source_timezone(&case_dir, &srv_src.source_id, Some(3600)).unwrap();
    let tl_after = store
        .query_timeline_with_filter(
            &TimelineQueryFilter {
                source_id: Some(srv_src.source_id.clone()),
                ..Default::default()
            },
            0,
            20,
        )
        .unwrap();
    // Default assumption when timezone was None was UTC+8 (28800): UTC = local - tz_offset,
    // so shifting UTC+8 -> UTC+1 increases stored UTC timestamps by (28800 - 3600) = +25200s.
    assert_eq!(tl_after[0].epoch_millis - orig_ms, (28_800 - 3600) * 1000);

    // remove_source deletes only the removed source's data
    let apk_sid = fresh_meta
        .sources
        .iter()
        .find(|s| s.kind == EvidenceKind::StandaloneArtifact)
        .unwrap()
        .source_id
        .clone();
    let after_rm = remove_source(&case_dir, &apk_sid).unwrap();
    assert_eq!(after_rm.sources.len(), 3);
    let counts_after = store.get_filter_counts_scoped(Some(&apk_sid), None).unwrap();
    assert_eq!(counts_after.all, 0);
    let counts_total = store.get_filter_counts().unwrap();
    assert!(counts_total.all >= 3);
}

#[test]
fn raw_exports_record_the_requested_source_and_report_audit_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("cases");
    let case = create_case(&ws, "raw-export", "tester").unwrap();
    let dir = PathBuf::from(&case.case_dir);
    for (name, byte) in [("one.dd", 1u8), ("two.dd", 2u8)] {
        let path = tmp.path().join(name);
        fs::write(&path, vec![byte; 8192]).unwrap();
        register_source(&dir, &path, None, None, None, None).unwrap();
    }
    assert_eq!(load_case_meta(&dir).unwrap().active_source_id.as_deref(), Some("src-001"));
    let srv = McpServer::new(ws, false);
    let call = |name, mut args: Value| {
        args["case_id"] = json!(case.case_id);
        args["source_id"] = json!("src-002");
        args["human_approved"] = json!(true);
        rpc_call(&srv, 1, "tools/call", json!({"name":name, "arguments":args}))
    };
    for (name, args, expected) in [
        ("seatool_export_raw_range", json!({"start_offset": 0, "length": 5}), 5),
        ("seatool_export_raw_image", json!({}), 8192),
    ] {
        let resp = call(name, args);
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        let record = &resp["result"]["structuredContent"];
        assert_eq!(record["source_id"], "src-002");
        assert_eq!(fs::read(record["export_abs_path"].as_str().unwrap()).unwrap(), vec![2; expected]);
    }
    let meta = load_case_meta(&dir).unwrap();
    assert_eq!(meta.exported_files.len(), 2);
    assert!(meta.exported_files.iter().all(|r| r.source_path.starts_with("[src-002] ")));
    let logs = sea_tool::audit_logger::read_logs_desc(&dir).unwrap();
    for action in ["EXPORT_RAW_RANGE", "EXPORT_RAW_IMAGE"] {
        assert!(logs.iter().any(|e| e.action == action && e.target.contains("[src-002]")));
    }
    // Simulate an unwritable audit destination inside this temporary test case.
    let log = dir.join("audit_log.jsonl");
    fs::rename(&log, dir.join("original-audit.jsonl")).unwrap();
    fs::create_dir(&log).unwrap();
    let failed = call("seatool_export_raw_range", json!({"start_offset": 1, "length": 1}));
    assert_eq!(failed["result"]["isError"], true, "{failed}");
}

#[test]
fn legacy_single_source_migration_and_scoped_markdown_reports() {
    let tmp = TempDir::new().unwrap();

    // 1. Legacy single-source CaseMeta without `sources` field normalizes transparently to src-001
    let ws = tmp.path().join("legacy_ws");
    let cdir = ws.join("legacy-001");
    fs::create_dir_all(cdir.join("reports")).unwrap();
    let legacy_json = json!({
        "case_id": "legacy-001",
        "case_seq": 1,
        "case_name": "Legacy Single Disk",
        "target_object": "Old USB",
        "actor": "legacy_user",
        "created_at_utc": "2026-11-20 00:00:00 UTC",
        "case_dir": cdir.to_string_lossy().to_string(),
        "source_image": {
            "path": tmp.path().join("ext.dd").to_string_lossy().to_string(),
            "container_format": "RAW",
            "total_bytes": 4096,
            "initial_sha256": "deadbeef",
            "initial_md5": "cafebabe"
        },
        "active_dbr_sector": 64
    });
    fs::write(cdir.join("case_meta.json"), serde_json::to_string_pretty(&legacy_json).unwrap()).unwrap();
    let migrated = load_case_meta(&cdir).unwrap();
    assert_eq!(migrated.sources.len(), 1);
    assert_eq!(migrated.active_source_id.as_deref(), Some("src-001"));
    assert_eq!(migrated.sources[0].kind, EvidenceKind::DiskImage);

    // 2. Scoped Markdown & CSV reports over multi-source case + unconditional HTML rejection
    let (_, multi_meta) = create_eval_multi_source_fixture(tmp.path());
    let multi_dir = PathBuf::from(&multi_meta.case_dir);

    let raid = multi_meta.find_source("src-002").unwrap();
    let mut physical = Vec::new();
    for member in &raid.composite_config.as_ref().unwrap().member_paths {
        physical.extend(fs::read(member).unwrap());
    }
    assert_eq!(raid.initial_sha256, sea_tool::hasher::hash_bytes(&physical).sha256);
    assert!(sea_tool::hasher::reverify_source(raid, |_, _| {}).unwrap().is_match);
    let store = CaseSqliteStore::open_or_create(&multi_dir).unwrap();
    for sid in ["src-001", "src-002"] {
        let filter = FileQueryFilter { source_id: Some(sid.into()), ..Default::default() };
        let file = store.query_files_page(&filter, 0, 1, None).unwrap().pop().unwrap();
        store.append_file_annotation(file.id, sea_tool::types::EvidenceTag::Notable,
            &format!("annotation-only-{sid}"), "tester").unwrap();
    }
    let full_md = generate_case_report_with_options(
        &multi_dir,
        false,
        ReportRenderOptions {
            concise_only: false,
            backfill_pending_hashes: false,
            scope: ReportScope::All,
        },
    )
    .unwrap();
    assert!(full_md.contains("多源异构检材清单"));
    assert!(full_md.contains("跨源关联与碰撞摘要"));
    assert!(full_md.contains("198.51.100.77"));

    let group_md = generate_case_report_with_options(
        &multi_dir,
        false,
        ReportRenderOptions {
            concise_only: false,
            backfill_pending_hashes: false,
            scope: ReportScope::Group("韦明辉".to_string()),
        },
    )
    .unwrap();
    assert!(group_md.contains("韦明辉"));
    assert!(!group_md.contains("CONFIG.TXT"));

    let src_md = generate_case_report_with_options(
        &multi_dir,
        false,
        ReportRenderOptions {
            concise_only: false,
            backfill_pending_hashes: false,
            scope: ReportScope::Source("src-002".to_string()),
        },
    )
    .unwrap();
    assert!(src_md.contains("src-002"));
    assert!(src_md.contains("AUDIT.LOG"));
    assert!(src_md.contains("annotation-only-src-002"));
    assert!(!src_md.contains("annotation-only-src-001"));

    let csv_files = CaseSqliteStore::open_or_create(&multi_dir)
        .unwrap()
        .query_files_page(&FileQueryFilter::default(), 0, 100, None)
        .unwrap();
    let csv_path = export_csv_manifest(
        &multi_dir,
        &multi_meta.case_name,
        &multi_meta.actor,
        &csv_files,
        None,
    )
    .unwrap();
    let csv_txt = fs::read_to_string(csv_path).unwrap();
    assert!(csv_txt.contains("文件路径,检材ID,分组"));

    let bad_html = multi_dir.join("reports").join("illegal.html");
    let err = export_markdown_report(
        &multi_dir,
        &multi_meta.case_name,
        &multi_meta.actor,
        &full_md,
        Some(&bad_html),
    )
    .unwrap_err();
    assert!(err.contains("HTML") || err.contains(".html") || err.contains("合规"));
}

#[test]
fn mcp_multi_source_protocol_contract_and_10q_xml_evaluation() {
    let tmp = TempDir::new().unwrap();
    let (ws, meta) = create_eval_multi_source_fixture(tmp.path());
    let case_dir = PathBuf::from(&meta.case_dir);

    assert_eq!(registered_tool_names().len(), 40);
    let srv = McpServer::new(ws.clone(), false);

    // 1. Validate MCP 2025-03-26 schema contract across all 37 tools, 15 resource templates, 5 prompts
    let tools_res = rpc_call(&srv, 1, "tools/list", json!({}));
    let tools = tools_res["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 40);
    for t in tools {
        let tname = t["name"].as_str().unwrap();
        assert!(t["outputSchema"].is_object(), "{tname} missing outputSchema");
        assert!(t["annotations"].is_object(), "{tname} missing annotations");
        assert_eq!(
            t["inputSchema"]["additionalProperties"].as_bool(),
            Some(false),
            "{tname} inputSchema must set additionalProperties=false"
        );
        if let Some(props) = t["inputSchema"]["properties"].as_object() {
            for (k, v) in props {
                let desc = v["description"].as_str().unwrap_or("").trim();
                assert!(!desc.is_empty(), "{tname}.properties.{k} missing description");
            }
        }
    }

    let tmpl_res = rpc_call(&srv, 2, "resources/templates/list", json!({}));
    let templates = tmpl_res["result"]["resourceTemplates"].as_array().unwrap();
    assert_eq!(templates.len(), 15);
    let tmpl_uris: Vec<&str> = templates
        .iter()
        .filter_map(|t| t["uriTemplate"].as_str())
        .collect();
    assert!(tmpl_uris.contains(&"forensic://case/{case_id}/sources"));
    assert!(tmpl_uris.contains(&"forensic://case/{case_id}/sources/{source_id}"));
    assert!(tmpl_uris.contains(&"forensic://case/{case_id}/correlations/iocs"));
    assert!(tmpl_uris.contains(&"forensic://case/{case_id}/correlations/hashes"));

    let prompts_res = rpc_call(&srv, 3, "prompts/list", json!({}));
    let prompts = prompts_res["result"]["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 5);
    assert!(prompts
        .iter()
        .any(|p| p["name"].as_str() == Some("forensic_multi_source_correlation")));

    // 2. Test both markdown & json response_format + structuredContent parity across new tools
    for fmt in ["markdown", "json"] {
        let ls = rpc_call(
            &srv,
            10,
            "tools/call",
            json!({
                "name": "seatool_list_sources",
                "arguments": { "case_id": meta.case_id, "response_format": fmt }
            }),
        );
        assert!(ls["result"]["structuredContent"]["sources"].as_array().unwrap().len() == 5);
        assert!(ls["result"]["content"][0]["text"].is_string());

        let sd = rpc_call(
            &srv,
            11,
            "tools/call",
            json!({
                "name": "seatool_get_source_detail",
                "arguments": { "case_id": meta.case_id, "source_id": "src-002", "response_format": fmt }
            }),
        );
        assert_eq!(sd["result"]["structuredContent"]["source"]["source_id"], "src-002");

        let ci = rpc_call(
            &srv,
            12,
            "tools/call",
            json!({
                "name": "seatool_correlate_iocs",
                "arguments": { "case_id": meta.case_id, "min_sources": 3, "response_format": fmt }
            }),
        );
        assert!(ci["result"]["structuredContent"]["total_matching"].as_u64().unwrap() >= 1);

        let ch = rpc_call(
            &srv,
            13,
            "tools/call",
            json!({
                "name": "seatool_correlate_hashes",
                "arguments": { "case_id": meta.case_id, "min_sources": 3, "response_format": fmt }
            }),
        );
        assert_eq!(ch["result"]["structuredContent"]["total_matching"], 1);
    }

    // 3. Test 4 new resource templates + 5th prompt
    for uri in [
        format!("forensic://case/{}/sources", meta.case_id),
        format!("forensic://case/{}/sources/src-003", meta.case_id),
        format!("forensic://case/{}/correlations/iocs", meta.case_id),
        format!("forensic://case/{}/correlations/hashes", meta.case_id),
    ] {
        let r = rpc_call(&srv, 20, "resources/read", json!({ "uri": uri }));
        assert!(r["result"]["contents"][0]["text"].is_string(), "resource {uri} failed: {r}");
    }
    let p5 = rpc_call(
        &srv,
        21,
        "prompts/get",
        json!({ "name": "forensic_multi_source_correlation", "arguments": { "case_id": meta.case_id } }),
    );
    assert!(!p5["result"]["messages"].as_array().unwrap().is_empty());

    // 4. ERR_SOURCE_NOT_FOUND (-32018) with actionable recovery hint
    let nf = rpc_call(
        &srv,
        30,
        "tools/call",
        json!({
            "name": "seatool_get_source_detail",
            "arguments": { "case_id": meta.case_id, "source_id": "src-999" }
        }),
    );
    assert_eq!(nf["result"]["isError"], true);
    assert_eq!(
        nf["result"]["structuredContent"]["error_code"].as_i64(),
        Some(ERR_SOURCE_NOT_FOUND as i64)
    );
    assert!(nf["result"]["structuredContent"]["recovery_hint"]
        .as_str()
        .unwrap_or("")
        .contains("seatool_list_sources"));

    // 5. seatool_register_evidence_source: requires human_approved=true and blocks physical isolation
    let ext_file = tmp.path().join("extra.txt");
    fs::write(&ext_file, b"extra_external_evidence").unwrap();
    let unapproved = rpc_call(
        &srv,
        31,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": meta.case_id,
                "path": ext_file.to_string_lossy(),
                "human_approved": false
            }
        }),
    );
    assert_eq!(unapproved["result"]["isError"], true);

    let inside_case = case_dir.join("inside_forbidden.bin");
    fs::write(&inside_case, b"inside-case-dir").unwrap();
    let iso = rpc_call(
        &srv,
        32,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": meta.case_id,
                "path": inside_case.to_string_lossy(),
                "human_approved": true
            }
        }),
    );
    assert_eq!(iso["result"]["isError"], true);
    assert_eq!(
        iso["result"]["structuredContent"]["error_code"].as_i64(),
        Some(ERR_ISOLATION_BLOCK as i64)
    );

    // 6. Execute all 10 QA pairs in tests/mcp_multi_source_evaluation.xml using ONLY read-only MCP calls
    let xml = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("mcp_multi_source_evaluation.xml"),
    )
    .unwrap();
    let qa_pairs = parse_eval_xml(&xml);
    assert_eq!(qa_pairs.len(), 10, "evaluation XML must contain exactly 10 qa_pairs");

    // Q1: Public IPv4 across >= 3 sources
    let a1 = {
        let r = rpc_call(
            &srv,
            101,
            "tools/call",
            json!({
                "name": "seatool_correlate_iocs",
                "arguments": { "case_id": meta.case_id, "category": "IP", "public_only": true, "min_sources": 3 }
            }),
        );
        r["result"]["structuredContent"]["collisions"][0]["untrusted_value"]["payload"]["value"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(a1, qa_pairs[0].1, "Q1 mismatch");

    // Q2: Basename of shared binary inside 韦明辉 logical archive
    let a2 = {
        let srcs = rpc_call(
            &srv,
            102,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "韦明辉", "kind": "logical_archive" } }),
        );
        let wei_zip_sid = srcs["result"]["structuredContent"]["sources"][0]["source_id"]
            .as_str()
            .unwrap()
            .to_string();
        let ch = rpc_call(
            &srv,
            103,
            "tools/call",
            json!({ "name": "seatool_correlate_hashes", "arguments": { "case_id": meta.case_id, "min_sources": 3 } }),
        );
        let entries = ch["result"]["structuredContent"]["collisions"][0]["files"]
            .as_array()
            .unwrap();
        let path = entries
            .iter()
            .find(|e| e["source_id"].as_str() == Some(wei_zip_sid.as_str()))
            .unwrap()["path"]
            .as_str()
            .unwrap();
        path.rsplit('/').next().unwrap().to_string()
    };
    assert_eq!(a2, qa_pairs[1].1, "Q2 mismatch");

    // Q3: source_id of standalone_artifact carrying colliding Email IOC
    let a3 = {
        let ci = rpc_call(
            &srv,
            104,
            "tools/call",
            json!({ "name": "seatool_correlate_iocs", "arguments": { "case_id": meta.case_id, "category": "Email", "min_sources": 2 } }),
        );
        let hit_sids: Vec<String> = ci["result"]["structuredContent"]["collisions"][0]["source_ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let arts = rpc_call(
            &srv,
            105,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "kind": "standalone_artifact" } }),
        );
        arts["result"]["structuredContent"]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["source_id"].as_str().map(str::to_string))
            .find(|sid| hit_sids.contains(sid))
            .unwrap()
    };
    assert_eq!(a3, qa_pairs[2].1, "Q3 mismatch");

    // Q4: Alphanumeric token after decrypted_session_token= in 韦明辉 memory_dump
    let a4 = {
        let srcs = rpc_call(
            &srv,
            106,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "韦明辉", "kind": "memory_dump" } }),
        );
        let mem_sid = srcs["result"]["structuredContent"]["sources"][0]["source_id"]
            .as_str()
            .unwrap()
            .to_string();
        let files = rpc_call(
            &srv,
            107,
            "tools/call",
            json!({ "name": "seatool_list_files", "arguments": { "case_id": meta.case_id, "source_id": mem_sid } }),
        );
        let fid = files["result"]["structuredContent"]["items"][0]["file_id"]
            .as_u64()
            .unwrap();
        let win = rpc_call(
            &srv,
            108,
            "tools/call",
            json!({ "name": "seatool_read_file_window", "arguments": { "case_id": meta.case_id, "file_id": fid, "offset": 0, "length": 2048, "mode": "both" } }),
        );
        let text = serde_json::to_string(&win["result"]["structuredContent"]).unwrap();
        let after = text.split("decrypted_session_token=").nth(1).unwrap();
        after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
    };
    assert_eq!(a4, qa_pairs[3].1, "Q4 mismatch");

    // Q5: Filesystem identifier on RAID 0 composite array in 决赛服务器
    let a5 = {
        let srcs = rpc_call(
            &srv,
            109,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "决赛服务器", "kind": "composite_disk" } }),
        );
        let comp_sid = srcs["result"]["structuredContent"]["sources"][0]["source_id"]
            .as_str()
            .unwrap()
            .to_string();
        let vol = rpc_call(
            &srv,
            110,
            "tools/call",
            json!({ "name": "seatool_get_volume_analysis", "arguments": { "case_id": meta.case_id, "source_id": comp_sid } }),
        );
        vol["result"]["structuredContent"]["filesystem_family"]
            .as_str()
            .or_else(|| {
                vol["result"]["structuredContent"]["bpb"]["fs_kind"]
                    .as_str()
            })
            .unwrap()
            .trim()
            .to_ascii_uppercase()
    };
    assert_eq!(a5, qa_pairs[4].1, "Q5 mismatch");

    // Q6: Timezone label check UTC+8 vs UTC+0
    let a6 = {
        let s1 = rpc_call(
            &srv,
            111,
            "tools/call",
            json!({ "name": "seatool_get_source_detail", "arguments": { "case_id": meta.case_id, "source_id": "src-001" } }),
        );
        let srcs = rpc_call(
            &srv,
            112,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "韦明辉", "kind": "logical_archive" } }),
        );
        let tz1 = s1["result"]["structuredContent"]["source"]["timezone_label"]
            .as_str()
            .unwrap_or("");
        let tz3 = srcs["result"]["structuredContent"]["sources"][0]["timezone_label"]
            .as_str()
            .unwrap_or("");
        if tz1 == "UTC+00:00" && tz3 == "UTC+08:00" {
            "True".to_string()
        } else {
            "False".to_string()
        }
    };
    assert_eq!(a6, qa_pairs[5].1, "Q6 mismatch");

    // Q7: Passphrase hint in /notes directory of 韦明辉 ZIP archive
    let a7 = {
        let srcs = rpc_call(
            &srv,
            113,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "韦明辉", "kind": "logical_archive" } }),
        );
        let sid = srcs["result"]["structuredContent"]["sources"][0]["source_id"]
            .as_str()
            .unwrap()
            .to_string();
        let files = rpc_call(
            &srv,
            114,
            "tools/call",
            json!({ "name": "seatool_list_files", "arguments": { "case_id": meta.case_id, "source_id": sid, "parent_dir": "/notes" } }),
        );
        let fid = files["result"]["structuredContent"]["items"][0]["file_id"]
            .as_u64()
            .unwrap();
        let win = rpc_call(
            &srv,
            115,
            "tools/call",
            json!({ "name": "seatool_read_file_window", "arguments": { "case_id": meta.case_id, "file_id": fid, "offset": 0, "length": 512, "mode": "both" } }),
        );
        let text = serde_json::to_string(&win["result"]["structuredContent"]).unwrap();
        let after = text.split("passphrase: ").nth(1).unwrap();
        after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect::<String>()
    };
    assert_eq!(a7, qa_pairs[6].1, "Q7 mismatch");

    // Q8: Suspect username following operator_login= in AUDIT.LOG inside RAID 0 source
    let a8 = {
        let srcs = rpc_call(
            &srv,
            116,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "决赛服务器", "kind": "composite_disk" } }),
        );
        let sid = srcs["result"]["structuredContent"]["sources"][0]["source_id"]
            .as_str()
            .unwrap()
            .to_string();
        let files = rpc_call(
            &srv,
            117,
            "tools/call",
            json!({ "name": "seatool_list_files", "arguments": { "case_id": meta.case_id, "source_id": sid, "search_query": "AUDIT" } }),
        );
        let fid = files["result"]["structuredContent"]["items"][0]["file_id"]
            .as_u64()
            .unwrap();
        let win = rpc_call(
            &srv,
            118,
            "tools/call",
            json!({ "name": "seatool_read_file_window", "arguments": { "case_id": meta.case_id, "file_id": fid, "offset": 0, "length": 512, "mode": "both" } }),
        );
        let text = serde_json::to_string(&win["result"]["structuredContent"]).unwrap();
        let after = text.split("operator_login=").nth(1).unwrap();
        after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
    };
    assert_eq!(a8, qa_pairs[7].1, "Q8 mismatch");

    // Q9: Exact file size in bytes of shared payload across >= 3 sources
    let a9 = {
        let ch = rpc_call(
            &srv,
            119,
            "tools/call",
            json!({ "name": "seatool_correlate_hashes", "arguments": { "case_id": meta.case_id, "min_sources": 3 } }),
        );
        ch["result"]["structuredContent"]["collisions"][0]["size"]
            .as_u64()
            .unwrap()
            .to_string()
    };
    assert_eq!(a9, qa_pairs[8].1, "Q9 mismatch");

    // Q10: Total distinct registered sources belonging to 韦明辉
    let a10 = {
        let srcs = rpc_call(
            &srv,
            120,
            "tools/call",
            json!({ "name": "seatool_list_sources", "arguments": { "case_id": meta.case_id, "group_name": "韦明辉" } }),
        );
        srcs["result"]["structuredContent"]["total_matching"]
            .as_u64()
            .unwrap()
            .to_string()
    };
    assert_eq!(a10, qa_pairs[9].1, "Q10 mismatch");
}

fn parse_eval_xml(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<qa_pair>") {
        let after_start = &rest[start + "<qa_pair>".len()..];
        let Some(end) = after_start.find("</qa_pair>") else {
            break;
        };
        let block = &after_start[..end];
        let q = extract_tag(block, "question");
        let a = extract_tag(block, "answer");
        out.push((q, a));
        rest = &after_start[end + "</qa_pair>".len()..];
    }
    out
}

fn extract_tag(block: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(s) = block.find(&open) else {
        return String::new();
    };
    let after = &block[s + open.len()..];
    let Some(e) = after.find(&close) else {
        return String::new();
    };
    after[..e].trim().to_string()
}

#[test]
fn phase3_upgrades_regression_and_contract_tests() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ev = tmp.path().join("ev");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ev).unwrap();

    // Build synthetic APK (ZIP with AndroidManifest.xml + classes.dex)
    let apk_path = ev.join("demo_app.apk");
    {
        let f = fs::File::create(&apk_path).unwrap();
        let mut zw = ZipWriter::new(f);
        let opt = SimpleFileOptions::default();
        zw.start_file("AndroidManifest.xml", opt).unwrap();
        zw.write_all(b"<manifest package=\"com.demo.forensics\"/>").unwrap();
        zw.start_file("classes.dex", opt).unwrap();
        zw.write_all(b"dex\n035\x00https://c2.example.invalid/beacon\x00198.51.100.77\x00")
            .unwrap();
        zw.finish().unwrap();
    }

    // Build synthetic wiped-MBR disk image with intact 0x1BE partition table pointing to a FAT16 BPB at LBA 64
    let wiped_disk_path = ev.join("wiped_mbr.dd");
    {
        let mut img = vec![0u8; 2048 * 512];
        // Partition 1 entry at 0x1BE: type 0x06 (FAT16), start LBA = 64, count = 1984
        img[0x1BE] = 0x80;
        img[0x1BE + 4] = 0x06;
        img[0x1BE + 8..0x1BE + 12].copy_from_slice(&64u32.to_le_bytes());
        img[0x1BE + 12..0x1BE + 16].copy_from_slice(&1984u32.to_le_bytes());
        // Intentionally leave sector 0 bytes 510..512 as 0x00 0x00 (wiped 0x55AA)
        // Put valid FAT16 DBR at LBA 64
        let dbr = 64 * 512;
        img[dbr..dbr + 3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        img[dbr + 3..dbr + 11].copy_from_slice(b"MSDOS5.0");
        img[dbr + 11..dbr + 13].copy_from_slice(&512u16.to_le_bytes());
        img[dbr + 13] = 2; // sectors/cluster
        img[dbr + 14..dbr + 16].copy_from_slice(&1u16.to_le_bytes()); // reserved
        img[dbr + 16] = 2; // num_fats
        img[dbr + 17..dbr + 19].copy_from_slice(&128u16.to_le_bytes()); // root entries
        img[dbr + 19..dbr + 21].copy_from_slice(&1984u16.to_le_bytes()); // total sectors
        img[dbr + 21] = 0xF8;
        img[dbr + 22..dbr + 24].copy_from_slice(&8u16.to_le_bytes()); // spf16
        img[dbr + 38] = 0x29;
        img[dbr + 54..dbr + 59].copy_from_slice(b"FAT16");
        img[dbr + 510] = 0x55;
        img[dbr + 511] = 0xAA;
        // FAT1 header at LBA 65
        let fat1 = 65 * 512;
        img[fat1..fat1 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        // Plant distinct markers for bounded multi-query raw search test
        let m1_off = 500 * 512;
        img[m1_off..m1_off + 12].copy_from_slice(b"ALPHA_MARKER");
        let m2_off = 1500 * 512;
        img[m2_off..m2_off + 11].copy_from_slice(b"BETA_MARKER");
        fs::write(&wiped_disk_path, &img).unwrap();
    }

    let srv = McpServer::new(ws.clone(), false);

    // Upgrade 7.1: tools/list trimmed unused $defs and repeated boilerplate (< 120 KB across 37 tools)
    let list_res = rpc_call(&srv, 1, "tools/list", json!({}));
    let tools = list_res["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 40);
    let tools_bytes = serde_json::to_vec(&list_res["result"]).unwrap().len();
    assert!(tools_bytes < 120_000, "tools/list should stay compact, got {tools_bytes} B");

    // Upgrade 1: seatool_create_case (human_approved gate + creation)
    let cc_deny = rpc_call(
        &srv,
        2,
        "tools/call",
        json!({ "name": "seatool_create_case", "arguments": { "target_object": "UpgradeTest", "human_approved": false } }),
    );
    assert_eq!(cc_deny["result"]["isError"], true);
    let cc_ok = rpc_call(
        &srv,
        3,
        "tools/call",
        json!({ "name": "seatool_create_case", "arguments": { "target_object": "UpgradeTest", "human_approved": true } }),
    );
    assert_eq!(cc_ok["result"]["isError"], false);
    let case_id = cc_ok["result"]["structuredContent"]["case_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Register APK (auto_ingest=true) and wiped_disk (auto_ingest=false)
    let reg_apk = rpc_call(
        &srv,
        4,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": { "case_id": case_id, "path": apk_path.display().to_string(), "tier": "l2_artifacts", "auto_ingest": true, "human_approved": true }
        }),
    );
    assert_eq!(reg_apk["result"]["isError"], false);
    let reg_disk = rpc_call(
        &srv,
        5,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": { "case_id": case_id, "path": wiped_disk_path.display().to_string(), "auto_ingest": false, "human_approved": true }
        }),
    );
    assert_eq!(reg_disk["result"]["isError"], false);
    let disk_sid = reg_disk["result"]["structuredContent"]["registered_sources"][0]["source_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Upgrade 2: querying un-ingested src-002 must NOT fall back to src-001
    let vol_err = rpc_call(
        &srv,
        6,
        "tools/call",
        json!({ "name": "seatool_get_volume_analysis", "arguments": { "case_id": case_id, "source_id": disk_sid } }),
    );
    assert_eq!(vol_err["result"]["isError"], true, "un-ingested source must return error, not fallback");

    // Upgrade 1 & 3: seatool_ingest_source on wiped-MBR disk recovers LBA 64 (not orphan/failed)
    let ing_disk = rpc_call(
        &srv,
        7,
        "tools/call",
        json!({
            "name": "seatool_ingest_source",
            "arguments": { "case_id": case_id, "source_id": disk_sid, "tier": "l1_fast", "human_approved": true }
        }),
    );
    assert_eq!(ing_disk["result"]["isError"], false);
    assert_eq!(ing_disk["result"]["structuredContent"]["already_ingested"], false);

    let vol_ok = rpc_call(
        &srv,
        8,
        "tools/call",
        json!({ "name": "seatool_get_volume_analysis", "arguments": { "case_id": case_id, "source_id": disk_sid } }),
    );
    assert_eq!(vol_ok["result"]["isError"], false);
    let vol_sc = &vol_ok["result"]["structuredContent"];
    assert_eq!(vol_sc["sector0_sig_wiped"], true);
    assert_eq!(vol_sc["active_dbr_sector"], 64);

    // Upgrade 3: dry-run virtual DBR preview on wiped-MBR disk succeeds quickly
    let vdbr = rpc_call(
        &srv,
        9,
        "tools/call",
        json!({ "name": "seatool_virtual_dbr_preview", "arguments": { "case_id": case_id, "source_id": disk_sid, "target_sector": 64, "dry_run": true } }),
    );
    assert_eq!(vdbr["result"]["isError"], false);

    // Upgrade 4: verify_evidence_integrity on Pending baseline establishes a baseline without claiming an independent match
    let ver1 = rpc_call(
        &srv,
        10,
        "tools/call",
        json!({ "name": "seatool_verify_evidence_integrity", "arguments": { "case_id": case_id, "source_id": disk_sid } }),
    );
    assert_eq!(ver1["result"]["isError"], false);
    assert!(ver1["result"]["structuredContent"]["image_verification"]["is_match"].is_null());
    assert_eq!(
        ver1["result"]["structuredContent"]["image_verification"]["baseline_status"],
        "established_from_pending"
    );

    let ver2 = rpc_call(&srv, 101, "tools/call", json!({
        "name": "seatool_verify_evidence_integrity",
        "arguments": { "case_id": case_id, "source_id": disk_sid }
    }));
    assert_eq!(ver2["result"]["structuredContent"]["image_verification"]["is_match"], true);

    // Upgrade 6: extracted_text on StandaloneArtifact APK extracts manifest & classes.dex strings
    let apk_files = rpc_call(
        &srv,
        11,
        "tools/call",
        json!({ "name": "seatool_list_files", "arguments": { "case_id": case_id, "source_id": "src-001" } }),
    );
    let apk_fid = apk_files["result"]["structuredContent"]["items"][0]["file_id"]
        .as_u64()
        .unwrap();
    let apk_ext = rpc_call(
        &srv,
        12,
        "tools/call",
        json!({ "name": "seatool_read_file_window", "arguments": { "case_id": case_id, "file_id": apk_fid, "mode": "extracted_text", "length": 4096 } }),
    );
    assert_eq!(apk_ext["result"]["isError"], false);
    let ext_txt = apk_ext["result"]["structuredContent"]["untrusted_window"]["payload"]["extracted_text"]
        .as_str()
        .unwrap();
    assert!(ext_txt.contains("AndroidManifest.xml"), "APK manifest missing: {ext_txt}");
    assert!(ext_txt.contains("c2.example.invalid"), "APK classes.dex string missing: {ext_txt}");

    // Upgrade 7: bounded raw search + fair multi-query + ergonomic aliases + rule budget
    let raw_p1 = rpc_call(
        &srv,
        13,
        "tools/call",
        json!({
            "name": "seatool_search_raw_bytes",
            "arguments": {
                "case_id": case_id,
                "source_id": disk_sid,
                "queries": ["ALPHA_MARKER", "BETA_MARKER"],
                "mode": "text",
                "encoding": "ascii",
                "max_scan_bytes": 524288
            }
        }),
    );
    assert_eq!(raw_p1["result"]["isError"], false);
    let rp1 = &raw_p1["result"]["structuredContent"];
    assert_eq!(rp1["scan_limit_reached"], true);
    assert_eq!(rp1["has_more"], true);
    assert_eq!(rp1["scanned_end_offset"], 524288);
    assert_eq!(rp1["per_query_hits"]["ALPHA_MARKER"], 1);

    let pin_alias = rpc_call(
        &srv,
        14,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "title": "APK C2 domain",
                "category": "HostArtifact",
                "evidence_anchor": format!("file:{apk_fid}"),
                "raw_excerpt": "c2.example.invalid",
                "reasoning": "Verified from APK classes.dex"
            }
        }),
    );
    assert_eq!(pin_alias["result"]["isError"], false);

    let prev_alias = rpc_call(
        &srv,
        15,
        "tools/call",
        json!({ "name": "seatool_generate_report_preview", "arguments": { "case_id": case_id, "section": "findings" } }),
    );
    assert_eq!(prev_alias["result"]["isError"], false);

    let exp_alias = rpc_call(
        &srv,
        16,
        "tools/call",
        json!({ "name": "seatool_export_markdown_report", "arguments": { "case_id": case_id, "format": "markdown", "filename": "alias_test.md" } }),
    );
    assert_eq!(exp_alias["result"]["isError"], false);

    let scan_budget = rpc_call(
        &srv,
        17,
        "tools/call",
        json!({ "name": "seatool_scan_rules", "arguments": { "case_id": case_id, "include_builtin": true, "limit": 5, "max_bytes": 4096 } }),
    );
    assert_eq!(scan_budget["result"]["isError"], false);
    assert!(scan_budget["result"]["structuredContent"]["returned_hits"].as_u64().unwrap() <= 5);
}

#[test]
fn items_1_and_2_multi_source_anchors_bookmarks_and_unscoped_report() {
    use sea_tool::case_store::save_case_meta;
    use sea_tool::mcp::security::resolve_case_dir;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_items_1_2");
    fs::create_dir_all(&ws).unwrap();

    // src-001: small 9 KB standalone artifact
    let small_path = tmp.path().join("small_app.bin");
    fs::write(&small_path, vec![0xABu8; 9 * 1024]).unwrap();

    // src-002: 1 MiB wiped-MBR FAT16 disk image (boot anomaly + LBA #64 > 9 KB!)
    let disk_path = tmp.path().join("secondary_disk.img");
    {
        let mut img = vec![0u8; 2048 * 512];
        img[0x1BE] = 0x80;
        img[0x1BE + 4] = 0x06;
        img[0x1BE + 8..0x1BE + 12].copy_from_slice(&64u32.to_le_bytes());
        img[0x1BE + 12..0x1BE + 16].copy_from_slice(&1984u32.to_le_bytes());
        // Wiped 0x55AA on LBA 0!
        let dbr = 64 * 512;
        img[dbr..dbr + 3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        img[dbr + 3..dbr + 11].copy_from_slice(b"MSDOS5.0");
        img[dbr + 11..dbr + 13].copy_from_slice(&512u16.to_le_bytes());
        img[dbr + 13] = 4;
        img[dbr + 14..dbr + 16].copy_from_slice(&1u16.to_le_bytes());
        img[dbr + 16] = 2;
        img[dbr + 17..dbr + 19].copy_from_slice(&512u16.to_le_bytes());
        img[dbr + 19..dbr + 21].copy_from_slice(&1984u16.to_le_bytes());
        img[dbr + 21] = 0xF8;
        img[dbr + 22..dbr + 24].copy_from_slice(&8u16.to_le_bytes());
        img[dbr + 38] = 0x29;
        img[dbr + 54..dbr + 59].copy_from_slice(b"FAT16");
        img[dbr + 510] = 0x55;
        img[dbr + 511] = 0xAA;
        let fat1 = 65 * 512;
        img[fat1..fat1 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        fs::write(&disk_path, &img).unwrap();
    }

    // src-003: 64 KB standalone firmware blob (offset 0x8000 > src-001 size)
    let fw_path = tmp.path().join("firmware.bin");
    {
        let mut fw = vec![0u8; 64 * 1024];
        fw[0x8000..0x8010].copy_from_slice(b"FW_VERSION=2026!");
        fs::write(&fw_path, &fw).unwrap();
    }

    let srv = McpServer::new(ws.clone(), false);
    let cc = rpc_call(
        &srv,
        1,
        "tools/call",
        json!({ "name": "seatool_create_case", "arguments": { "target_object": "Item12Case", "human_approved": true } }),
    );
    assert_eq!(cc["result"]["isError"], false);
    let case_id = cc["result"]["structuredContent"]["case_id"]
        .as_str()
        .unwrap()
        .to_string();

    for (id, p) in [(2, &small_path), (3, &disk_path), (4, &fw_path)] {
        let r = rpc_call(
            &srv,
            id,
            "tools/call",
            json!({
                "name": "seatool_register_evidence_source",
                "arguments": {
                    "case_id": case_id,
                    "path": p.display().to_string(),
                    "tier": "l1_fast",
                    "auto_ingest": true,
                    "human_approved": true
                }
            }),
        );
        assert_eq!(r["result"]["isError"], false, "register failed: {r:?}");
    }

    // Item 1a: pin physical LBA on src-002 (exceeds 9 KB src-001) + StandaloneArtifact offset on src-003
    let pin2 = rpc_call(
        &srv,
        5,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-002",
                "title": "Wiped MBR boot sig",
                "category": "VolumeAnomaly",
                "evidence_anchor": "LBA #64",
                "raw_excerpt": "Active DBR at LBA #64 despite wiped LBA #0",
                "reasoning": "Verified via volume analysis"
            }
        }),
    );
    assert_eq!(pin2["result"]["isError"], false, "pin2 failed: {pin2:?}");
    assert_eq!(pin2["result"]["structuredContent"]["finding"]["source_id"], "src-002");
    assert_eq!(pin2["result"]["structuredContent"]["bookmark"]["source_id"], "src-002");

    let pin3 = rpc_call(
        &srv,
        6,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-003",
                "title": "Firmware string at 0x8000",
                "category": "EvidenceFile",
                "evidence_anchor": "0x8000",
                "raw_excerpt": "FW_VERSION=2026!",
                "reasoning": "Verified via raw byte search"
            }
        }),
    );
    assert_eq!(pin3["result"]["isError"], false, "pin3 failed: {pin3:?}");
    assert_eq!(pin3["result"]["structuredContent"]["finding"]["source_id"], "src-003");
    assert_eq!(pin3["result"]["structuredContent"]["bookmark"]["source_id"], "src-003");

    // Item 1b: seatool_add_bookmark with explicit source_id="src-002" succeeds & verifies
    let add_bm = rpc_call(
        &srv,
        7,
        "tools/call",
        json!({
            "name": "seatool_add_bookmark",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-002",
                "title": "LBA 65 FAT header",
                "sector": 65,
                "note": "FAT1 start"
            }
        }),
    );
    assert_eq!(add_bm["result"]["isError"], false, "add_bm failed: {add_bm:?}");
    assert_eq!(add_bm["result"]["structuredContent"]["bookmark"]["source_id"], "src-002");

    // Item 1c: Anti-Hallucination Guard still blocks genuine out-of-bounds offset on src-002!
    let oob = rpc_call(
        &srv,
        8,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-002",
                "title": "OOB test",
                "category": "VolumeAnomaly",
                "evidence_anchor": "LBA #99999999",
                "raw_excerpt": "bad",
                "reasoning": "bad"
            }
        }),
    );
    assert_eq!(oob["result"]["isError"], true);
    assert_eq!(oob["result"]["structuredContent"]["error_code"], -32017);

    // Item 1d: seatool_get_evidence_graph verifies all bookmarks against their respective sources!
    let graph = rpc_call(
        &srv,
        9,
        "tools/call",
        json!({ "name": "seatool_get_evidence_graph", "arguments": { "case_id": case_id } }),
    );
    assert_eq!(graph["result"]["isError"], false);
    let bms = graph["result"]["structuredContent"]["bookmarks"]
        .as_array()
        .unwrap();
    assert_eq!(bms.len(), 3);
    for bm in bms {
        assert_eq!(
            bm["anchor_verified"],
            json!(true),
            "bookmark failed anchor verification: {bm:?}"
        );
    }

    // Item 1e: report_preview with source_id + evidence_anchor validates against target source
    let prev = rpc_call(
        &srv,
        10,
        "tools/call",
        json!({
            "name": "seatool_generate_report_preview",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-002",
                "evidence_anchor": "LBA #64",
                "section": 2
            }
        }),
    );
    assert_eq!(prev["result"]["isError"], false, "prev failed: {prev:?}");

    // Item 2: simulate an 11-digit CN-mobile-like byte size (16231199162) on src-003 and real mobile in reasoning,
    // then export unscoped Markdown report (All) and verify:
    // - src-002's 0x1FE wiped boot anomaly appears in Section II
    // - 16231199162 appears cleanly formatted as 16,231,199,162 (no 162****9162 false redaction)
    // - real phone number 13800138000 is still redacted as 138****8000!
    let case_dir = resolve_case_dir(&ws, &case_id).unwrap();
    let mut meta = load_case_meta(&case_dir).unwrap();
    meta.sources[2].total_bytes = 16_231_199_162;
    save_case_meta(&case_dir, &meta).unwrap();

    let pin_phone = rpc_call(
        &srv,
        11,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-003",
                "title": "Contact clue 13800138000",
                "category": "HostArtifact",
                "evidence_anchor": "0x8000",
                "raw_excerpt": "owner_phone=13800138000",
                "reasoning": "Real CN mobile should still mask"
            }
        }),
    );
    assert_eq!(pin_phone["result"]["isError"], false);

    let exp = rpc_call(
        &srv,
        12,
        "tools/call",
        json!({
            "name": "seatool_export_markdown_report",
            "arguments": {
                "case_id": case_id,
                "format": "md",
                "redaction_mode": "masked",
                "filename": "multi_unscoped.md"
            }
        }),
    );
    assert_eq!(exp["result"]["isError"], false, "export failed: {exp:?}");
    let rep_text = fs::read_to_string(case_dir.join("reports").join("multi_unscoped.md")).unwrap();
    assert!(
        rep_text.contains("多源卷结构与引导异常总览"),
        "expected multi-source volume overview in Section II:\n{rep_text}"
    );
    assert!(
        rep_text.contains("`src-002`") && rep_text.contains("0x1FE"),
        "expected src-002 boot anomaly in Section II:\n{rep_text}"
    );
    assert!(
        rep_text.contains("16,231,199,162"),
        "expected unmasked grouped 11-digit byte size 16,231,199,162:\n{rep_text}"
    );
    assert!(
        !rep_text.contains("162****9162"),
        "must not falsely mask 11-digit byte size as phone:\n{rep_text}"
    );
    assert!(
        rep_text.contains("138****8000") && !rep_text.contains("13800138000"),
        "must still redact real CN mobile phone number:\n{rep_text}"
    );
}

#[test]
fn phase3_upgrades_multipartition_zip_streaming_grouping_lvm2_and_ergonomics() {
    use sea_tool::fs_scanner::scan_all_partitions_with_options;
    use sea_tool::rules_engine::{redact_pii_text, RedactionMode};
    use sea_tool::sector_probe::probe_volume_with_candidates;
    use sea_tool::types::TimezoneConfig;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ev = tmp.path().join("ev");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ev).unwrap();

    // 1. Multi-partition image (Part 1 = FAT16 empty/marker, Part 2 = EXT4 with secret file & UUID)
    let multi_img_path = ev.join("dual_part.dd");
    {
        let mut disk = vec![0u8; 8192 * 512]; // 4 MiB
        // Part 1 at LBA 64..1088 (FAT16)
        disk[0x1BE] = 0x80;
        disk[0x1BE + 4] = 0x06;
        disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&64u32.to_le_bytes());
        disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&1024u32.to_le_bytes());
        // Part 2 at LBA 2048..6144 (Linux 0x83 EXT2/4)
        disk[0x1CE + 4] = 0x83;
        disk[0x1CE + 8..0x1CE + 12].copy_from_slice(&2048u32.to_le_bytes());
        disk[0x1CE + 12..0x1CE + 16].copy_from_slice(&4096u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // Valid FAT16 at LBA 64
        let dbr = 64 * 512;
        disk[dbr..dbr + 3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        disk[dbr + 3..dbr + 11].copy_from_slice(b"MSDOS5.0");
        disk[dbr + 11..dbr + 13].copy_from_slice(&512u16.to_le_bytes());
        disk[dbr + 13] = 2;
        disk[dbr + 14..dbr + 16].copy_from_slice(&1u16.to_le_bytes());
        disk[dbr + 16] = 2;
        disk[dbr + 17..dbr + 19].copy_from_slice(&128u16.to_le_bytes());
        disk[dbr + 19..dbr + 21].copy_from_slice(&1024u16.to_le_bytes());
        disk[dbr + 21] = 0xF8;
        disk[dbr + 22..dbr + 24].copy_from_slice(&4u16.to_le_bytes());
        disk[dbr + 38] = 0x29;
        disk[dbr + 54..dbr + 59].copy_from_slice(b"FAT16");
        disk[dbr + 510] = 0x55;
        disk[dbr + 511] = 0xAA;
        disk[65 * 512..65 * 512 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        // Deleted + active entry in FAT16 FDT (LBA 73)
        let fdt = 73 * 512;
        disk[fdt..fdt + 11].copy_from_slice(b"P1FILE  TXT");
        disk[fdt + 11] = 0x20;
        disk[fdt + 26..fdt + 28].copy_from_slice(&2u16.to_le_bytes());
        disk[fdt + 28..fdt + 32].copy_from_slice(&12u32.to_le_bytes());
        disk[fdt + 32..fdt + 43].copy_from_slice(b"\xE5ELETED TXT");
        disk[fdt + 32 + 11] = 0x20;
        let data_c2 = (73 + 8) * 512;
        disk[data_c2..data_c2 + 12].copy_from_slice(b"PART1_SECRET");

        // Minimal valid EXT4 in Part 2 at LBA 2048 (1024B block size)
        let p2_base = 2048 * 512;
        let sb = p2_base + 1024;
        disk[sb..sb + 4].copy_from_slice(&128u32.to_le_bytes()); // s_inodes_count
        disk[sb + 0x04..sb + 0x08].copy_from_slice(&1024u32.to_le_bytes()); // s_blocks_count
        disk[sb + 0x14..sb + 0x18].copy_from_slice(&1u32.to_le_bytes()); // s_first_data_block = 1 (1K blocks)
        disk[sb + 0x18..sb + 0x1C].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size = 0 (1024B)
        disk[sb + 0x20..sb + 0x24].copy_from_slice(&8192u32.to_le_bytes());
        disk[sb + 0x28..sb + 0x2C].copy_from_slice(&128u32.to_le_bytes());
        disk[sb + 0x38..sb + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        disk[sb + 0x4C..sb + 0x50].copy_from_slice(&1u32.to_le_bytes());
        disk[sb + 0x58..sb + 0x5A].copy_from_slice(&128u16.to_le_bytes());
        disk[sb + 0x68..sb + 0x78].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ]);
        // Group 0 descriptor at block 2 (p2_base + 2048)
        let gd = p2_base + 2048;
        disk[gd..gd + 4].copy_from_slice(&3u32.to_le_bytes()); // block_bitmap = 3
        disk[gd + 4..gd + 8].copy_from_slice(&4u32.to_le_bytes()); // inode_bitmap = 4
        disk[gd + 8..gd + 12].copy_from_slice(&5u32.to_le_bytes()); // inode_table = 5
        // Inode 2 (root dir) at inode_table + 1 * 128, block 20
        let ino2 = p2_base + 5 * 1024 + 128;
        disk[ino2..ino2 + 2].copy_from_slice(&0x41EDu16.to_le_bytes()); // dir
        disk[ino2 + 4..ino2 + 8].copy_from_slice(&1024u32.to_le_bytes());
        disk[ino2 + 40..ino2 + 44].copy_from_slice(&20u32.to_le_bytes());
        // Root dir data at block 20: entry for "p2note.txt" (inode 12)
        let dir20 = p2_base + 20 * 1024;
        disk[dir20..dir20 + 4].copy_from_slice(&12u32.to_le_bytes());
        disk[dir20 + 4..dir20 + 6].copy_from_slice(&1024u16.to_le_bytes());
        disk[dir20 + 6] = 10;
        disk[dir20 + 7] = 1; // regular file
        disk[dir20 + 8..dir20 + 18].copy_from_slice(b"p2note.txt");
        // Inode 12 at inode_table + 11 * 128, block 21
        let ino12 = p2_base + 5 * 1024 + 11 * 128;
        disk[ino12..ino12 + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
        disk[ino12 + 4..ino12 + 8].copy_from_slice(&22u32.to_le_bytes());
        disk[ino12 + 40..ino12 + 44].copy_from_slice(&21u32.to_le_bytes());
        let data21 = p2_base + 21 * 1024;
        disk[data21..data21 + 22].copy_from_slice(b"PART2_EXT4_UNIQUE_RULE");
        fs::write(&multi_img_path, &disk).unwrap();
    }

    // 2. Batch directory tree for grouped ingestion + streaming ZIP export & hash test
    let host_sub = ev.join("HostA").join("Mobile");
    fs::create_dir_all(&host_sub).unwrap();
    let zip_path = host_sub.join("bundle.zip");
    {
        let f = fs::File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("sub/payload.bin", opts).unwrap();
        let big_payload = vec![b'Z'; 300_000];
        zw.write_all(&big_payload).unwrap();
        zw.finish().unwrap();
    }

    let srv = McpServer::new(ws.clone(), false);
    let list_res = rpc_call(&srv, 100, "tools/list", json!({}));
    let tools = list_res["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 40);
    let tools_bytes = serde_json::to_vec(&list_res["result"]).unwrap().len();
    assert!(tools_bytes < 120_000, "tools/list must stay < 120KB, got {tools_bytes}");

    let cc = rpc_call(
        &srv,
        101,
        "tools/call",
        json!({ "name": "seatool_create_case", "arguments": { "target_object": "Phase3Reg", "human_approved": true } }),
    );
    let case_id = cc["result"]["structuredContent"]["case_id"].as_str().unwrap().to_string();

    // Register multi-partition disk at L1, then upgrade to L2 -> L3
    let reg_mp = rpc_call(
        &srv,
        102,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": case_id,
                "path": multi_img_path.display().to_string(),
                "group_name": "DiskGrp",
                "tier": "l1_fast",
                "auto_ingest": true,
                "human_approved": true
            }
        }),
    );
    assert_eq!(reg_mp["result"]["isError"], false);
    let l1_files = reg_mp["result"]["structuredContent"]["ingested_summaries"][0]["file_count"]
        .as_u64()
        .unwrap();
    assert!(l1_files >= 3, "expected FAT16 + EXT4 files on L1, got {l1_files}");

    // Upgrade to L3DeepFull and confirm Partition 2 (EXT4) is NOT dropped!
    let ing_l3 = rpc_call(
        &srv,
        103,
        "tools/call",
        json!({
            "name": "seatool_ingest_source",
            "arguments": { "case_id": case_id, "source_id": "src-001", "tier": "l3_deep", "human_approved": true }
        }),
    );
    assert_eq!(ing_l3["result"]["isError"], false, "ing_l3 failed: {ing_l3:?}");
    let l3_files = ing_l3["result"]["structuredContent"]["summary"]["file_count"]
        .as_u64()
        .unwrap();
    assert_eq!(l3_files, l1_files, "L1->L3 upgrade must preserve all partitions' files");

    // Re-calling ingest_source (already_ingested=true) reports persisted SQLite counts cleanly
    let ing_recheck = rpc_call(
        &srv,
        104,
        "tools/call",
        json!({
            "name": "seatool_ingest_source",
            "arguments": { "case_id": case_id, "source_id": "src-001", "tier": "l3_deep", "human_approved": true }
        }),
    );
    assert_eq!(ing_recheck["result"]["structuredContent"]["already_ingested"], true);
    assert_eq!(
        ing_recheck["result"]["structuredContent"]["summary"]["file_count"],
        l3_files
    );

    // Register HostA subtree with batch_directory + caller group_name prefix
    let reg_batch = rpc_call(
        &srv,
        105,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": case_id,
                "path": host_sub.display().to_string(),
                "group_name": "HostA",
                "batch_directory": true,
                "tier": "l2_artifacts",
                "auto_ingest": true,
                "human_approved": true
            }
        }),
    );
    assert_eq!(reg_batch["result"]["isError"], false);
    let batch_grp = reg_batch["result"]["structuredContent"]["registered_sources"][0]["group_name"]
        .as_str()
        .unwrap();
    assert_eq!(batch_grp, "HostA");

    // Hierarchical group_name filtering + path_prefix + deleted_only in list_files
    let lf_grp = rpc_call(
        &srv,
        106,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "group_name": "HostA", "path_prefix": "/sub", "response_format": "json" }
        }),
    );
    assert_eq!(lf_grp["result"]["isError"], false);
    assert_eq!(lf_grp["result"]["structuredContent"]["total_matching"], 1);
    let zip_fid = lf_grp["result"]["structuredContent"]["items"][0]["file_id"]
        .as_u64()
        .unwrap();

    let lf_del = rpc_call(
        &srv,
        107,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "source_id": "src-001", "deleted_only": true, "response_format": "json" }
        }),
    );
    let lf_del_pill = rpc_call(
        &srv,
        1071,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "source_id": "src-001", "filter_pill": "deleted", "response_format": "json" }
        }),
    );
    let del_cnt = lf_del["result"]["structuredContent"]["total_matching"]
        .as_u64()
        .unwrap();
    assert!(del_cnt >= 1, "expected at least 1 deleted entry");
    assert_eq!(
        del_cnt,
        lf_del_pill["result"]["structuredContent"]["total_matching"]
            .as_u64()
            .unwrap()
    );

    // Streaming ZIP read_file_window(decoding + source_id + compute_hash=true) & sliced export_isolated_copy
    let rfw = rpc_call(
        &srv,
        108,
        "tools/call",
        json!({
            "name": "seatool_read_file_window",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-002",
                "file_id": zip_fid,
                "offset": 0,
                "length": 64,
                "decoding": "utf-8",
                "compute_hash": true,
                "response_format": "json"
            }
        }),
    );
    assert_eq!(rfw["result"]["isError"], false, "rfw failed: {rfw:?}");
    let sc_rfw = &rfw["result"]["structuredContent"];
    assert_eq!(sc_rfw["hashed_bytes"], 300_000);
    assert!(sc_rfw["computed_sha256"].as_str().unwrap().len() == 64);
    assert!(sc_rfw["computed_blake3"].as_str().unwrap().len() == 64);
    assert_eq!(sc_rfw["extents_summary"], "zip_entry");

    let exp_slice = rpc_call(
        &srv,
        109,
        "tools/call",
        json!({
            "name": "seatool_export_isolated_copy",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-002",
                "file_id": zip_fid,
                "offset": 1000,
                "length": 4096,
                "reason": "Sliced verification",
                "human_approved": true,
                "response_format": "markdown"
            }
        }),
    );
    assert_eq!(exp_slice["result"]["isError"], false, "exp_slice failed: {exp_slice:?}");
    assert_eq!(exp_slice["result"]["structuredContent"]["is_slice"], true);
    assert_eq!(exp_slice["result"]["structuredContent"]["slice_length"], 4096);

    // Scoped seatool_scan_rules filtering by file_ids / path_prefix
    let p2_list = rpc_call(
        &srv,
        110,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "source_id": "src-001", "search_query": "p2note", "response_format": "json" }
        }),
    );
    let p2_fid = p2_list["result"]["structuredContent"]["items"][0]["file_id"]
        .as_u64()
        .unwrap();
    let scan_scoped = rpc_call(
        &srv,
        111,
        "tools/call",
        json!({
            "name": "seatool_scan_rules",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-001",
                "file_ids": [p2_fid],
                "keywords": ["PART2_EXT4_UNIQUE_RULE"],
                "max_files": 1,
                "response_format": "json"
            }
        }),
    );
    assert_eq!(scan_scoped["result"]["isError"], false, "scan_scoped failed: {scan_scoped:?}");
    assert_eq!(scan_scoped["result"]["structuredContent"]["scanned_files"], 1);
    assert_eq!(scan_scoped["result"]["structuredContent"]["matched_hits"], 1);

    // list_dir_tree with parent_dir + max_depth
    let tree = rpc_call(
        &srv,
        112,
        "tools/call",
        json!({
            "name": "seatool_list_dir_tree",
            "arguments": { "case_id": case_id, "source_id": "src-002", "path_prefix": "/sub", "max_depth": 1, "response_format": "json" }
        }),
    );
    assert_eq!(tree["result"]["isError"], false);
    assert_eq!(tree["result"]["structuredContent"]["total_nodes"], 1);

    // search_raw_bytes with partition_index + context_bytes + no duplicate context_hex
    let raw_s = rpc_call(
        &srv,
        113,
        "tools/call",
        json!({
            "name": "seatool_search_raw_bytes",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-001",
                "partition_index": 2,
                "mode": "text",
                "queries": ["PART2_EXT4_UNIQUE_RULE", "PART1_SECRET"],
                "encoding": "ascii",
                "context_bytes": 16,
                "response_format": "json"
            }
        }),
    );
    assert_eq!(raw_s["result"]["isError"], false, "raw_s failed: {raw_s:?}");
    let raw_sc = &raw_s["result"]["structuredContent"];
    assert_eq!(raw_sc["returned_hits"], 1, "partition 2 should only see PART2 hit, not PART1");
    let h0 = &raw_sc["hits"][0];
    assert!(h0.get("hex_context").is_some());
    assert!(h0.get("context_hex").is_none());

    // Schema ergonomics: pin_finding with file_id, normalized anchor, response_format=markdown
    let pin_fid = rpc_call(
        &srv,
        114,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "file_id": p2_fid,
                "title": "Part2 EXT4 file anchored via file_id",
                "category": "evidence_file",
                "raw_excerpt": "PART2_EXT4_UNIQUE_RULE",
                "reasoning": "Verified on Partition 2 EXT4",
                "response_format": "markdown"
            }
        }),
    );
    assert_eq!(pin_fid["result"]["isError"], false, "pin_fid failed: {pin_fid:?}");

    let pin_prefixed = rpc_call(
        &srv,
        115,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "title": "Normalized source-prefixed anchor",
                "category": "offset_hit",
                "evidence_anchor": "[src-001] /p2note.txt (partition 2)",
                "raw_excerpt": "PART2_EXT4_UNIQUE_RULE",
                "reasoning": "Normalized cleanly while verifying existence"
            }
        }),
    );
    assert_eq!(pin_prefixed["result"]["isError"], false, "pin_prefixed failed: {pin_prefixed:?}");

    // Export raw range via start_sector + sector_count + reason + response_format
    let raw_rng = rpc_call(
        &srv,
        116,
        "tools/call",
        json!({
            "name": "seatool_export_raw_range",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-001",
                "start_sector": 0,
                "sector_count": 1,
                "reason": "Inspect MBR sector",
                "human_approved": true,
                "response_format": "markdown"
            }
        }),
    );
    assert_eq!(raw_rng["result"]["isError"], false);
    assert_eq!(raw_rng["result"]["structuredContent"]["size_bytes"], 512);

    // Special IPs (0.0.0.0 / 255.255.255.0) must NOT be falsely tagged [RFC1918_PRIVATE]
    let net_txt = "listen=0.0.0.0 mask=255.255.255.0 lan=192.168.1.5";
    let net_red = redact_pii_text(net_txt, RedactionMode::Masked);
    assert!(net_red.contains("0.0.0.0") && net_red.contains("255.255.255.0"));
    assert!(!net_red.contains("192.168.1.5"));

    // Parse EXT4 superblock via sector template MCP tool
    let ext4_tmpl = rpc_call(
        &srv,
        117,
        "tools/call",
        json!({
            "name": "seatool_parse_sector_template",
            "arguments": { "case_id": case_id, "source_id": "src-001", "start_sector": 2048, "template": "ext4_superblock" }
        }),
    );
    assert_eq!(ext4_tmpl["result"]["isError"], false);
    assert_eq!(ext4_tmpl["result"]["structuredContent"]["template"], "ext4_superblock");

    // Anti-Hallucination Guard MUST still block fabricated out-of-bounds offset and non-existent path
    let pin_oob = rpc_call(
        &srv,
        118,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-001",
                "title": "Fabricated OOB",
                "category": "offset_hit",
                "evidence_anchor": "0x7FFFFFFF0000",
                "raw_excerpt": "fake",
                "reasoning": "should reject"
            }
        }),
    );
    assert_eq!(pin_oob["result"]["isError"], true);

    let pin_missing = rpc_call(
        &srv,
        119,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": "src-001",
                "title": "Fabricated path",
                "category": "evidence_file",
                "evidence_anchor": "[src-001] /nonexistent/fabricated.txt (partition 2)",
                "raw_excerpt": "fake",
                "reasoning": "should reject"
            }
        }),
    );
    assert_eq!(pin_missing["result"]["isError"], true);

    // 3. Synthetic LVM2 PV + EXT4 LV image scanned end-to-end + physical extent remap + lvm2_pv & esp32_pt templates
    let lvm_img_path = ev.join("lvm_ext4.dd");
    {
        let part_start = 2048u64;
        let part_base = (part_start * 512) as usize;
        let mut disk = vec![0u8; 4 * 1024 * 1024];
        disk[0x1BE + 4] = 0x8E; // Linux LVM
        disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&(part_start as u32).to_le_bytes());
        disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&6144u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        // ESP32 partition table at sector 50 for template verification
        let esp_off = 50 * 512;
        disk[esp_off] = 0xAA;
        disk[esp_off + 1] = 0x50;
        disk[esp_off + 2] = 0x00;
        disk[esp_off + 4..esp_off + 8].copy_from_slice(&0x10000u32.to_le_bytes());
        disk[esp_off + 8..esp_off + 12].copy_from_slice(&0x100000u32.to_le_bytes());
        disk[esp_off + 12..esp_off + 19].copy_from_slice(b"factory");
        disk[esp_off + 32] = 0xEB;
        disk[esp_off + 33] = 0xEB;

        // LVM2 PV header at part_base + 512
        let loff = part_base + 512;
        disk[loff..loff + 8].copy_from_slice(b"LABELONE");
        disk[loff + 8..loff + 16].copy_from_slice(&1u64.to_le_bytes());
        disk[loff + 20..loff + 24].copy_from_slice(&0x20u32.to_le_bytes());
        disk[loff + 24..loff + 32].copy_from_slice(b"LVM2 001");
        let pvh = loff + 0x20;
        disk[pvh..pvh + 32].copy_from_slice(b"LvmTestUuid123456789012345678901");
        disk[pvh + 32..pvh + 40].copy_from_slice(&(3 * 1024 * 1024u64).to_le_bytes());
        disk[pvh + 40..pvh + 48].copy_from_slice(&262144u64.to_le_bytes());
        disk[pvh + 72..pvh + 80].copy_from_slice(&4096u64.to_le_bytes());
        disk[pvh + 80..pvh + 88].copy_from_slice(&65536u64.to_le_bytes());

        // MDA header + VG text
        let mda = part_base + 4096;
        disk[mda + 4..mda + 20].copy_from_slice(b" LVM2 x[5A%r0N*>");
        disk[mda + 20..mda + 24].copy_from_slice(&1u32.to_le_bytes());
        disk[mda + 24..mda + 32].copy_from_slice(&4096u64.to_le_bytes());
        disk[mda + 32..mda + 40].copy_from_slice(&65536u64.to_le_bytes());
        let vg_txt = br#"vg_lab {
            id = "vg-id-1"
            seqno = 1
            extent_size = 1024
            physical_volumes {
                pv0 {
                    id = "LvmTest-Uuid-1234-5678-9012-3456-78901"
                    pe_start = 512
                    pe_count = 4
                }
            }
            logical_volumes {
                lv_data {
                    id = "lv-id-1"
                    segment_count = 1
                    segment1 {
                        start_extent = 0
                        extent_count = 2
                        type = "striped"
                        stripe_count = 1
                        stripes = [ "pv0", 1 ]
                    }
                }
            }
        }"#;
        disk[mda + 40..mda + 48].copy_from_slice(&512u64.to_le_bytes());
        disk[mda + 48..mda + 56].copy_from_slice(&(vg_txt.len() as u64).to_le_bytes());
        disk[mda + 512..mda + 512 + vg_txt.len()].copy_from_slice(vg_txt);

        // Minimal EXT4 inside PE #1: phys base = part_base + (512 + 1024) * 512
        let lv_phys = part_base + (512 + 1024) * 512;
        let sb = lv_phys + 1024;
        disk[sb..sb + 4].copy_from_slice(&128u32.to_le_bytes());
        disk[sb + 0x04..sb + 0x08].copy_from_slice(&512u32.to_le_bytes());
        disk[sb + 0x14..sb + 0x18].copy_from_slice(&1u32.to_le_bytes());
        disk[sb + 0x18..sb + 0x1C].copy_from_slice(&0u32.to_le_bytes());
        disk[sb + 0x20..sb + 0x24].copy_from_slice(&8192u32.to_le_bytes());
        disk[sb + 0x28..sb + 0x2C].copy_from_slice(&128u32.to_le_bytes());
        disk[sb + 0x38..sb + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        disk[sb + 0x4C..sb + 0x50].copy_from_slice(&1u32.to_le_bytes());
        disk[sb + 0x58..sb + 0x5A].copy_from_slice(&128u16.to_le_bytes());
        disk[sb + 0x68..sb + 0x78].copy_from_slice(&[0xAB; 16]);
        let gd = lv_phys + 2048;
        disk[gd..gd + 4].copy_from_slice(&3u32.to_le_bytes());
        disk[gd + 4..gd + 8].copy_from_slice(&4u32.to_le_bytes());
        disk[gd + 8..gd + 12].copy_from_slice(&5u32.to_le_bytes());
        let ino2 = lv_phys + 5 * 1024 + 128;
        disk[ino2..ino2 + 2].copy_from_slice(&0x41EDu16.to_le_bytes());
        disk[ino2 + 4..ino2 + 8].copy_from_slice(&1024u32.to_le_bytes());
        disk[ino2 + 40..ino2 + 44].copy_from_slice(&20u32.to_le_bytes());
        let dir20 = lv_phys + 20 * 1024;
        disk[dir20..dir20 + 4].copy_from_slice(&12u32.to_le_bytes());
        disk[dir20 + 4..dir20 + 6].copy_from_slice(&1024u16.to_le_bytes());
        disk[dir20 + 6] = 13;
        disk[dir20 + 7] = 1;
        disk[dir20 + 8..dir20 + 21].copy_from_slice(b"lv_secret.txt");
        let ino12 = lv_phys + 5 * 1024 + 11 * 128;
        disk[ino12..ino12 + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
        disk[ino12 + 4..ino12 + 8].copy_from_slice(&21u32.to_le_bytes());
        disk[ino12 + 40..ino12 + 44].copy_from_slice(&21u32.to_le_bytes());
        disk[lv_phys + 21 * 1024..lv_phys + 21 * 1024 + 21]
            .copy_from_slice(b"LVM2_EXT4_REMAPPED_OK");
        fs::write(&lvm_img_path, &disk).unwrap();
    }

    let lvm_dev = sea_tool::block_dev::open_image_device(&lvm_img_path).unwrap();
    let lvm_stream = sea_tool::block_dev::DeviceAsImageStream(std::sync::Arc::clone(&lvm_dev));
    let lvm_vol = probe_volume_with_candidates(&lvm_stream, None, None, "Pure Rust".to_string()).unwrap();
    let lvm_scan = scan_all_partitions_with_options(
        &lvm_stream,
        &lvm_vol,
        &TimezoneConfig::default(),
        None,
    )
    .unwrap();
    assert!(
        lvm_scan.extra_notes.iter().any(|n| n.contains("EXT4 UUID: abababab")),
        "expected EXT4 UUID note, got {:?}",
        lvm_scan.extra_notes
    );
    let lv_entry = lvm_scan
        .files
        .iter()
        .find(|f| f.name == "lv_secret.txt")
        .expect("lv_secret.txt must be scanned from LVM2 LV");
    assert!(lv_entry.recoverability_note.contains("LVM2"));
    let lv_bytes = sea_tool::case_sqlite::read_entry_window(lvm_dev.as_ref(), lv_entry, 0, 64).unwrap();
    assert_eq!(lv_bytes.as_slice(), b"LVM2_EXT4_REMAPPED_OK");

    // Register lvm_ext4.dd to verify MCP sector templates lvm2_pv & esp32_pt
    let reg_lvm = rpc_call(
        &srv,
        120,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": case_id,
                "path": lvm_img_path.display().to_string(),
                "tier": "l1_fast",
                "auto_ingest": false,
                "human_approved": true
            }
        }),
    );
    let lvm_sid = reg_lvm["result"]["structuredContent"]["registered_sources"][0]["source_id"]
        .as_str()
        .unwrap()
        .to_string();
    let lvm_tmpl = rpc_call(
        &srv,
        121,
        "tools/call",
        json!({
            "name": "seatool_parse_sector_template",
            "arguments": { "case_id": case_id, "source_id": lvm_sid, "start_sector": 2048, "template": "lvm2_pv" }
        }),
    );
    assert_eq!(lvm_tmpl["result"]["isError"], false, "lvm2_pv template failed: {lvm_tmpl:?}");
    assert!(lvm_tmpl["result"]["structuredContent"]["untrusted_template"]["payload"]["summary"]
        .as_str()
        .unwrap_or("")
        .contains("vg_lab"));

    let esp_tmpl = rpc_call(
        &srv,
        122,
        "tools/call",
        json!({
            "name": "seatool_parse_sector_template",
            "arguments": { "case_id": case_id, "source_id": lvm_sid, "start_sector": 50, "template": "esp32_pt" }
        }),
    );
    assert_eq!(esp_tmpl["result"]["isError"], false, "esp32_pt template failed: {esp_tmpl:?}");
    assert!(esp_tmpl["result"]["structuredContent"]["untrusted_template"]["payload"]["summary"]
        .as_str()
        .unwrap_or("")
        .contains("ESP32"));
}

#[test]
fn mcp_builder_ergonomics_relevance_anchor_and_dbr_selection() {
    use sea_tool::case_sqlite::compute_search_relevance_score;
    use sea_tool::types::{ForensicFileEntry, TimelineEvent, TimelineSource};

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Build a raw disk with real content so pinning / export / search_raw_bytes / file_id all verify
    let img_path = tmp.path().join("ergonomics.dd");
    let mut raw = vec![0u8; 4096 * 512];
    raw[2048 * 512..2048 * 512 + 32].copy_from_slice(b"GLASSWALKER_BINLOG_DATA_01234567");
    fs::write(&img_path, &raw).unwrap();

    let srv = McpServer::new(ws.clone(), false);
    let _case = create_case_with_code(&ws, Some("001"), "ErgoCase", "tester").unwrap();
    let reg = rpc_call(
        &srv,
        0,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": "001",
                "path": img_path.display().to_string(),
                "group_name": "grp",
                "auto_ingest": false,
                "human_approved": true
            }
        }),
    );
    assert_eq!(reg["result"]["isError"], false, "reg failed: {reg:?}");
    let case_id = "001".to_string();
    let src_id = reg["result"]["structuredContent"]["registered_sources"][0]["source_id"]
        .as_str()
        .unwrap()
        .to_string();

    let case_dir = sea_tool::mcp::security::resolve_case_dir(&ws, &case_id).unwrap();
    let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();

    let make_file = |id: usize, name: &str, path: &str, pdir: &str| ForensicFileEntry {
        id,
        source_id: src_id.clone(),
        partition_index: 1,
        fs_kind: "EXT4".to_string(),
        part_start_sector: 0,
        parent_dir: pdir.to_string(),
        path: path.to_string(),
        name: name.to_string(),
        extension: Path::new(name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string(),
        size: 32,
        mtime_utc: "2026-05-06 10:00:00".to_string(),
        sha256: "deadbeef".to_string(),
        strings_preview: "GLASSWALKER".to_string(),
        searchable_text: "binlog.000001 GLASSWALKER openvpn".to_string(),
        physical_location: "Sector #2048".to_string(),
        extent_blob: sea_tool::types::encode_extents(&[(0, 2048 * 512, 32)]),
        integrity_pct: 100,
        first_sector: Some(2048),
        header_hex_16: "47 4C".to_string(),
        has_visible_strings: true,
        ..Default::default()
    };

    // Intentionally assign lower id to body/substring matches than exact filename match `binlog.000001`
    let f1 = make_file(1, "notes.txt", "/tmp/notes.txt", "/tmp");
    let f2 = make_file(2, "binlog.index", "/var/lib/mysql/binlog.index", "/var/lib/mysql");
    let f3 = make_file(3, "binlog.000001.bak", "/var/lib/mysql/binlog.000001.bak", "/var/lib/mysql");
    let f4 = make_file(4, "binlog.000001", "/var/lib/mysql/binlog.000001", "/var/lib/mysql");
    let f5 = make_file(5, "openvpn_admin.py", "/opt/openvpn_admin/openvpn_admin.py", "/opt/openvpn_admin");
    let tl = vec![TimelineEvent {
        id: 1,
        source_id: src_id.clone(),
        timestamp_utc: "2026-03-10 12:00:00 UTC".to_string(),
        epoch_millis: 1_773_144_000_000, // 2026-03-10T12:00:00Z
        source: TimelineSource::LinuxLog,
        macb_flags: "M...".to_string(),
        file_id: Some(4),
        partition_index: Some(1),
        path_or_subject: "/var/lib/mysql/binlog.000001".to_string(),
        event_type: "WRITE".to_string(),
        detail: "binlog write".to_string(),
        physical_location: "sec#2048".to_string(),
        is_timestomp_suspect: false,
    }];
    let dummy_vol = sea_tool::types::VolumeAnalysis {
        tsk_status: "builtin".to_string(),
        ..Default::default()
    };
    store
        .replace_case_index(0, &dummy_vol, &[f1, f2, f3, f4, f5], &[], &[], &tl)
        .unwrap();

    // Unit score sanity
    assert!(
        compute_search_relevance_score("binlog.000001", "/var/lib/mysql/binlog.000001", "binlog.000001")
            < compute_search_relevance_score("binlog.index", "/var/lib/mysql/binlog.index", "binlog.000001")
    );

    // 1. Contract: 37 tools & < 120_000 bytes
    let tlist = rpc_call(&srv, 1, "tools/list", json!({}));
    let tools = tlist["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 40);
    let tools_bytes = serde_json::to_vec(tools).unwrap().len();
    assert!(tools_bytes < 120_000, "tools_bytes={tools_bytes} must stay < 120_000");

    // 2. Actionable -32601 suggestion on unknown seatool_get_file_detail
    let bad_tool = rpc_call(
        &srv,
        2,
        "tools/call",
        json!({ "name": "seatool_get_file_detail", "arguments": { "case_id": case_id, "file_id": 4 } }),
    );
    assert_eq!(bad_tool["error"]["code"], -32601);
    let msg = bad_tool["error"]["message"].as_str().unwrap();
    assert!(msg.contains("seatool_list_files"), "expected suggestion in -32601: {msg}");

    // 3. Auto-relevance ranking + cursor pagination + file_id / file_ids / name_pattern
    let rel_p1 = rpc_call(
        &srv,
        3,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "search_query": "binlog.000001", "limit": 1, "response_format": "json" }
        }),
    );
    assert_eq!(rel_p1["result"]["isError"], false, "rel_p1: {rel_p1:?}");
    let sc1 = &rel_p1["result"]["structuredContent"];
    assert_eq!(sc1["items"][0]["file_id"], 4, "exact name binlog.000001 must rank #1 before id=1/2");
    let cur1 = sc1["page_info"]["next_cursor"].as_str().unwrap();
    let rel_p2 = rpc_call(
        &srv,
        4,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "search_query": "binlog.000001", "cursor": cur1, "limit": 2, "response_format": "json" }
        }),
    );
    assert_eq!(rel_p2["result"]["isError"], false, "rel_p2: {rel_p2:?}");
    assert_eq!(rel_p2["result"]["structuredContent"]["items"][0]["file_id"], 3);

    let fid_lookup = rpc_call(
        &srv,
        5,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "file_id": 5, "response_format": "json" }
        }),
    );
    assert_eq!(fid_lookup["result"]["isError"], false);
    assert_eq!(fid_lookup["result"]["structuredContent"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(fid_lookup["result"]["structuredContent"]["items"][0]["file_id"], 5);

    let glob_lookup = rpc_call(
        &srv,
        6,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "name_pattern": "*openvpn*", "response_format": "json" }
        }),
    );
    assert_eq!(glob_lookup["result"]["isError"], false);
    assert_eq!(glob_lookup["result"]["structuredContent"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(glob_lookup["result"]["structuredContent"]["items"][0]["file_id"], 5);

    // 4. pattern alias on seatool_search_raw_bytes
    let srb_alias = rpc_call(
        &srv,
        7,
        "tools/call",
        json!({
            "name": "seatool_search_raw_bytes",
            "arguments": { "case_id": case_id, "source_id": src_id, "pattern": "GLASSWALKER", "encoding": "ascii", "limit": 10, "response_format": "json" }
        }),
    );
    assert_eq!(srb_alias["result"]["isError"], false, "srb_alias: {srb_alias:?}");
    assert_eq!(srb_alias["result"]["structuredContent"]["returned_hits"], 1);

    // 5. start_utc / end_utc on seatool_query_timeline
    let tl_utc = rpc_call(
        &srv,
        8,
        "tools/call",
        json!({
            "name": "seatool_query_timeline",
            "arguments": { "case_id": case_id, "start_utc": "2026-03-10 00:00:00", "end_utc": "2026-03-10 23:59:59", "response_format": "json" }
        }),
    );
    assert_eq!(tl_utc["result"]["isError"], false, "tl_utc: {tl_utc:?}");
    assert_eq!(tl_utc["result"]["structuredContent"]["total_matching"], 1);

    // 6. export_isolated_copy omitting justification falls back cleanly (still requires human_approved=true)
    let exp_default = rpc_call(
        &srv,
        9,
        "tools/call",
        json!({
            "name": "seatool_export_isolated_copy",
            "arguments": { "case_id": case_id, "file_id": 4, "human_approved": true }
        }),
    );
    assert_eq!(exp_default["result"]["isError"], false, "exp_default: {exp_default:?}");
    assert!(!exp_default["result"]["structuredContent"]["justification"].as_str().unwrap_or("").is_empty());

    // 7. pin_finding anchor normalization + hallucination guard enforcement
    let pin_ok = rpc_call(
        &srv,
        10,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": src_id,
                "title": "Pin with file_id prefix + @offset + paren annotation",
                "category": "涉案文件",
                "evidence_anchor": "file_id=4:/var/lib/mysql/binlog.000001@0x10(disk_sector=2048)",
                "raw_excerpt": "BINLOG_DATA",
                "reasoning": "Verified real file and offset bounds"
            }
        }),
    );
    assert_eq!(pin_ok["result"]["isError"], false, "pin_ok: {pin_ok:?}");

    let pin_lba = rpc_call(
        &srv,
        11,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "source_id": src_id,
                "title": "Pin LBA with hex paren",
                "category": "关键偏移命中",
                "evidence_anchor": "LBA #2048 (0x100000)",
                "raw_excerpt": "GLASSWALKER",
                "reasoning": "Verified sector"
            }
        }),
    );
    assert_eq!(pin_lba["result"]["isError"], false, "pin_lba: {pin_lba:?}");

    // Out-of-bounds @offset, wrong path for file_id, and `;` concat MUST reject (-32017)
    let pin_oob = rpc_call(
        &srv,
        12,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "title": "OOB test",
                "category": "涉案文件",
                "evidence_anchor": "file_id=4:/var/lib/mysql/binlog.000001@0xFFFF",
                "raw_excerpt": "x",
                "reasoning": "x"
            }
        }),
    );
    assert_eq!(pin_oob["result"]["isError"], true);

    let pin_wrong_path = rpc_call(
        &srv,
        13,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "title": "Wrong path test",
                "category": "涉案文件",
                "evidence_anchor": "file_id=4:/etc/fake_path",
                "raw_excerpt": "x",
                "reasoning": "x"
            }
        }),
    );
    assert_eq!(pin_wrong_path["result"]["isError"], true);

    let pin_multi = rpc_call(
        &srv,
        14,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": case_id,
                "title": "Multi test",
                "category": "涉案文件",
                "evidence_anchor": "file_id=4:/var/lib/mysql/binlog.000001;file_id=5",
                "raw_excerpt": "x",
                "reasoning": "x"
            }
        }),
    );
    assert_eq!(pin_multi["result"]["isError"], true);
}

#[test]
fn derived_child_mount_and_embedded_ro_filesystems_e2e() {
    use flate2::{write::ZlibEncoder, Compression};
    use sea_tool::types::{CausalEdgeKind, ERR_ISOLATION_BLOCK};
    use std::io::Write;

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn lz4_encode_literals(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 16);
        let len = data.len();
        out.push(((len.min(15)) as u8) << 4);
        if len >= 15 {
            let mut rem = len - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(data);
        out
    }

    fn build_romfs_img(filename: &str, payload: &[u8], padded_len: Option<usize>) -> Vec<u8> {
        let nb = filename.as_bytes();
        let entry_off = 32usize;
        let hdr_padded = 16 + ((nb.len() + 1 + 15) / 16) * 16;
        let data_padded = payload.len().div_ceil(16) * 16;
        let total = entry_off + hdr_padded + data_padded;
        let size = padded_len.unwrap_or(total.max(512));
        let mut img = vec![0u8; size];
        img[0..8].copy_from_slice(b"-rom1fs-");
        img[8..12].copy_from_slice(&(total as u32).to_be_bytes());
        img[16..24].copy_from_slice(b"ROM_E2E\0");
        img[entry_off..entry_off + 4].copy_from_slice(&2u32.to_be_bytes());
        img[entry_off + 8..entry_off + 12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        img[entry_off + 16..entry_off + 16 + nb.len()].copy_from_slice(nb);
        img[entry_off + hdr_padded..entry_off + hdr_padded + payload.len()]
            .copy_from_slice(payload);
        img
    }

    fn build_sqfs_img(filename: &str, content: &[u8], use_lz4: bool) -> Vec<u8> {
        let block_size = 4096u32;
        let compression: u16 = if use_lz4 { 5 } else { 1 };
        let data_start_base = 96u64;
        let mut data_area = Vec::new();
        let mut inodes_buf = Vec::new();
        let mut dir_entries_buf = Vec::new();

        let mut block_specs = Vec::new();
        for chunk in content.chunks(block_size as usize) {
            let comp = if use_lz4 {
                lz4_encode_literals(chunk)
            } else {
                zlib_compress(chunk)
            };
            if comp.len() < chunk.len() {
                block_specs.push(comp.len() as u32);
                data_area.extend_from_slice(&comp);
            } else {
                block_specs.push((chunk.len() as u32) | 0x0100_0000);
                data_area.extend_from_slice(chunk);
            }
        }
        inodes_buf.extend_from_slice(&2u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0o644u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&1_760_000_000u32.to_le_bytes());
        inodes_buf.extend_from_slice(&1u32.to_le_bytes());
        inodes_buf.extend_from_slice(&(data_start_base as u32).to_le_bytes());
        inodes_buf.extend_from_slice(&u32::MAX.to_le_bytes());
        inodes_buf.extend_from_slice(&0u32.to_le_bytes());
        inodes_buf.extend_from_slice(&(content.len() as u32).to_le_bytes());
        for spec in block_specs {
            inodes_buf.extend_from_slice(&spec.to_le_bytes());
        }

        let root_ino_off = inodes_buf.len() as u64;
        dir_entries_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_entries_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_entries_buf.extend_from_slice(&1u32.to_le_bytes());
        let nb = filename.as_bytes();
        dir_entries_buf.extend_from_slice(&0u16.to_le_bytes());
        dir_entries_buf.extend_from_slice(&0i16.to_le_bytes());
        dir_entries_buf.extend_from_slice(&2u16.to_le_bytes());
        dir_entries_buf.extend_from_slice(&((nb.len() - 1) as u16).to_le_bytes());
        dir_entries_buf.extend_from_slice(nb);

        inodes_buf.extend_from_slice(&1u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0o755u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&1_760_000_000u32.to_le_bytes());
        inodes_buf.extend_from_slice(&2u32.to_le_bytes());
        inodes_buf.extend_from_slice(&0u32.to_le_bytes());
        inodes_buf.extend_from_slice(&2u32.to_le_bytes());
        inodes_buf.extend_from_slice(&((dir_entries_buf.len() + 3) as u16).to_le_bytes());
        inodes_buf.extend_from_slice(&0u16.to_le_bytes());
        inodes_buf.extend_from_slice(&2u32.to_le_bytes());

        let wrap_meta = |plain: &[u8]| -> Vec<u8> {
            let mut m = Vec::with_capacity(2 + plain.len());
            m.extend_from_slice(&((plain.len() as u16) | 0x8000).to_le_bytes());
            m.extend_from_slice(plain);
            m
        };
        let inode_table_start = data_start_base + data_area.len() as u64;
        let ino_meta = wrap_meta(&inodes_buf);
        let dir_table_start = inode_table_start + ino_meta.len() as u64;
        let dir_meta = wrap_meta(&dir_entries_buf);
        let bytes_used = dir_table_start + dir_meta.len() as u64;
        let mut img = vec![0u8; (bytes_used as usize).max(4096)];
        img[0..4].copy_from_slice(&0x7371_7368u32.to_le_bytes());
        img[4..8].copy_from_slice(&2u32.to_le_bytes());
        img[8..12].copy_from_slice(&1_760_000_000u32.to_le_bytes());
        img[12..16].copy_from_slice(&block_size.to_le_bytes());
        img[16..20].copy_from_slice(&0u32.to_le_bytes());
        img[20..22].copy_from_slice(&compression.to_le_bytes());
        img[22..24].copy_from_slice(&12u16.to_le_bytes());
        img[26..28].copy_from_slice(&1u16.to_le_bytes());
        img[28..30].copy_from_slice(&4u16.to_le_bytes());
        img[32..40].copy_from_slice(&root_ino_off.to_le_bytes());
        img[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        img[48..56].copy_from_slice(&bytes_used.to_le_bytes());
        img[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        img[64..72].copy_from_slice(&inode_table_start.to_le_bytes());
        img[72..80].copy_from_slice(&dir_table_start.to_le_bytes());
        img[80..88].copy_from_slice(&u64::MAX.to_le_bytes());
        img[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
        img[96..96 + data_area.len()].copy_from_slice(&data_area);
        img[inode_table_start as usize..inode_table_start as usize + ino_meta.len()]
            .copy_from_slice(&ino_meta);
        img[dir_table_start as usize..dir_table_start as usize + dir_meta.len()]
            .copy_from_slice(&dir_meta);
        img
    }

    fn build_cramfs_img(filename: &str, payload: &[u8]) -> Vec<u8> {
        let name_padded_words = filename.len().div_ceil(4).max(1);
        let root_dir_off = 76u32;
        let root_dir_size = (12 + name_padded_words * 4) as u32;
        let file_data_off = ((root_dir_off + root_dir_size + 3) / 4) * 4;
        let nblocks = payload.len().div_ceil(4096).max(1);
        let mut blocks_blob = Vec::new();
        let mut ptrs = Vec::with_capacity(nblocks);
        let ptr_table_end = file_data_off + (nblocks as u32) * 4;
        for chunk in payload.chunks(4096) {
            let z = zlib_compress(chunk);
            blocks_blob.extend_from_slice(&z);
            ptrs.push(ptr_table_end + blocks_blob.len() as u32);
        }
        let fs_size = ptr_table_end + blocks_blob.len() as u32;
        let mut img = vec![0u8; (fs_size as usize).max(4096)];
        img[0..4].copy_from_slice(&0x28CD_3D45u32.to_le_bytes());
        img[4..8].copy_from_slice(&fs_size.to_le_bytes());
        img[16..32].copy_from_slice(b"Compressed ROMFS");
        img[48..54].copy_from_slice(b"CRAM_T");
        img[64..66].copy_from_slice(&0o040755u16.to_le_bytes());
        img[68..72].copy_from_slice(&root_dir_size.to_le_bytes());
        img[72..76].copy_from_slice(&((root_dir_off / 4) << 6).to_le_bytes());
        let foff = root_dir_off as usize;
        img[foff..foff + 2].copy_from_slice(&0o100644u16.to_le_bytes());
        img[foff + 4..foff + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let word2 = (name_padded_words as u32) | ((file_data_off / 4) << 6);
        img[foff + 8..foff + 12].copy_from_slice(&word2.to_le_bytes());
        img[foff + 12..foff + 12 + filename.len()].copy_from_slice(filename.as_bytes());
        for (i, ptr) in ptrs.iter().enumerate() {
            let p = (file_data_off as usize) + i * 4;
            img[p..p + 4].copy_from_slice(&ptr.to_le_bytes());
        }
        img[ptr_table_end as usize..ptr_table_end as usize + blocks_blob.len()]
            .copy_from_slice(&blocks_blob);
        img
    }

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ev_dir = tmp.path().join("ev");
    fs::create_dir_all(&ev_dir).unwrap();

    // 1. Contract check: tools.len() == 37 & tools_bytes < 120_000
    let srv = McpServer::new(ws.clone(), false);
    let tlist = rpc_call(&srv, 1, "tools/list", json!({}));
    let tools = tlist["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 40);
    let tools_bytes = serde_json::to_vec(tools).unwrap().len();
    assert!(tools_bytes < 120_000, "tools_bytes={tools_bytes} >= 120_000");

    // 2. Create case
    let mk = rpc_call(
        &srv,
        2,
        "tools/call",
        json!({
            "name": "seatool_create_case",
            "arguments": { "case_name": "DerivedAndEmbeddedRoE2E", "actor": "tester", "human_approved": true }
        }),
    );
    assert_eq!(mk["result"]["isError"], false, "{mk:?}");
    let case_id = mk["result"]["structuredContent"]["case_id"]
        .as_str()
        .unwrap()
        .to_string();
    let case_dir = sea_tool::mcp::security::resolve_case_dir(&ws, &case_id).unwrap();

    // 3. Parent FAT16 image containing nested RomFS file INNER.ROM -> one-click child mount
    let inner_payload = b"ROMFS_INNER_SECRET_PREFIX_2026_MIDDLE_MARKER_AND_END_BYTES";
    let nested_romfs = build_romfs_img("inner_secret.txt", inner_payload, Some(512));
    let parent_fat = build_fat16_image_with_files(&[(*b"INNER   ROM", &nested_romfs)]);
    let parent_path = ev_dir.join("parent_fat.dd");
    fs::write(&parent_path, &parent_fat).unwrap();

    let reg_parent = rpc_call(
        &srv,
        3,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": case_id,
                "path": parent_path.to_string_lossy(),
                "display_name": "ParentFat",
                "kind": "disk_image",
                "auto_ingest": false,
                "human_approved": true
            }
        }),
    );
    assert_eq!(reg_parent["result"]["isError"], false, "{reg_parent:?}");
    let parent_src_id = reg_parent["result"]["structuredContent"]["registered_sources"][0]["source_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ing_parent = rpc_call(
        &srv,
        4,
        "tools/call",
        json!({
            "name": "seatool_ingest_source",
            "arguments": {
                "case_id": case_id,
                "source_id": parent_src_id,
                "tier": "l2_artifacts",
                "human_approved": true
            }
        }),
    );
    assert_eq!(ing_parent["result"]["isError"], false, "{ing_parent:?}");

    let lf_parent = rpc_call(
        &srv,
        5,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "source_id": parent_src_id, "search_query": "INNER.ROM" }
        }),
    );
    let inner_rom_id = lf_parent["result"]["structuredContent"]["items"][0]["file_id"]
        .as_u64()
        .unwrap();

    let exp_mount = rpc_call(
        &srv,
        6,
        "tools/call",
        json!({
            "name": "seatool_export_isolated_copy",
            "arguments": {
                "case_id": case_id,
                "file_id": inner_rom_id,
                "justification": "mount embedded RomFS child image",
                "human_approved": true,
                "register_as_child_source": true,
                "auto_ingest": true,
                "child_tier": "l2_artifacts"
            }
        }),
    );
    assert_eq!(exp_mount["result"]["isError"], false, "{exp_mount:?}");
    let exp_sc = &exp_mount["result"]["structuredContent"];
    assert_eq!(exp_sc["child_source"]["parent_source_id"], parent_src_id);
    assert_eq!(exp_sc["child_source"]["parent_file_id"], inner_rom_id);
    assert_eq!(exp_sc["child_source"]["parse_status"], "ReadyL2");
    assert!(exp_sc["child_ingest_summary"]["file_count"].as_u64().unwrap_or(0) >= 1);
    let child_src_id = exp_sc["child_source"]["source_id"].as_str().unwrap().to_string();
    let exported_child_path = exp_sc["export_record"]["export_abs_path"].as_str().unwrap().to_string();

    // DerivedFrom edge persisted in SQLite case_index.db
    let store = CaseSqliteStore::open_or_create(&case_dir).unwrap();
    let edges = store.list_edges().unwrap();
    assert!(
        edges.iter().any(|e| {
            e.kind == CausalEdgeKind::DerivedFrom
                && e.from_node.contains(&child_src_id)
                && (e.to_node == format!("file:{inner_rom_id}") || e.to_node.contains(&parent_src_id))
                && e.rationale.contains(&parent_src_id)
        }),
        "expected DerivedFrom edge for child source in {edges:?}"
    );

    // Query & read mid-file window from child RomFS source
    let lf_child = rpc_call(
        &srv,
        7,
        "tools/call",
        json!({
            "name": "seatool_list_files",
            "arguments": { "case_id": case_id, "source_id": child_src_id, "search_query": "inner_secret.txt" }
        }),
    );
    let child_file_id = lf_child["result"]["structuredContent"]["items"][0]["file_id"]
        .as_u64()
        .unwrap();
    let rw_child = rpc_call(
        &srv,
        8,
        "tools/call",
        json!({
            "name": "seatool_read_file_window",
            "arguments": {
                "case_id": case_id,
                "file_id": child_file_id,
                "offset": 31,
                "length": 13,
                "mode": "strings"
            }
        }),
    );
    assert_eq!(rw_child["result"]["isError"], false);
    assert!(serde_json::to_string(&rw_child)
        .unwrap()
        .contains("MIDDLE_MARKER"));

    // 4. Negative isolation checks
    // 4a. exports/ without parent_source_id MUST fail with ERR_ISOLATION_BLOCK (-32001)
    let bad_no_parent = rpc_call(
        &srv,
        9,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": case_id,
                "path": exported_child_path,
                "display_name": "UnparentedExport",
                "human_approved": true
            }
        }),
    );
    assert_eq!(bad_no_parent["result"]["isError"], true);
    assert_eq!(
        bad_no_parent["result"]["structuredContent"]["error_code"].as_i64(),
        Some(ERR_ISOLATION_BLOCK as i64)
    );

    // 4b. reports/ even WITH parent_source_id MUST fail with ERR_ISOLATION_BLOCK (-32001)
    let reports_dir = case_dir.join("reports");
    fs::create_dir_all(&reports_dir).unwrap();
    let bad_report_file = reports_dir.join("fake_img.dd");
    fs::write(&bad_report_file, b"-rom1fs-\0\0\0\x20TEST").unwrap();
    let bad_reports = rpc_call(
        &srv,
        10,
        "tools/call",
        json!({
            "name": "seatool_register_evidence_source",
            "arguments": {
                "case_id": case_id,
                "path": bad_report_file.to_string_lossy(),
                "display_name": "ReportPathBypass",
                "parent_source_id": parent_src_id,
                "human_approved": true
            }
        }),
    );
    assert_eq!(bad_reports["result"]["isError"], true);
    assert_eq!(
        bad_reports["result"]["structuredContent"]["error_code"].as_i64(),
        Some(ERR_ISOLATION_BLOCK as i64)
    );

    // 5. Standalone SquashFS (zlib & LZ4), CramFS (zlib), and RomFS E2E
    let sqfs_zlib_payload = b"ZLIB_PREFIX_0123456789_SQFS_ZLIB_MID_WINDOW_CHECK_END";
    let sqfs_lz4_payload = b"LZ4_PREFIX_0123456789_SQFS_LZ4_MID_WINDOW_CHECK_END";
    let cramfs_payload = b"CRAMFS_PREFIX_0123456789_CRAMFS_MID_WINDOW_CHECK_END";
    let romfs_payload = b"ROMFS_PREFIX_0123456789_ROMFS_MID_WINDOW_CHECK_END";

    let sqfs_zlib_path = ev_dir.join("fw_zlib.sqsh");
    let sqfs_lz4_path = ev_dir.join("fw_lz4.squashfs");
    let cramfs_path = ev_dir.join("fw_cram.cramfs");
    let romfs_path = ev_dir.join("fw_rom.romfs");
    fs::write(&sqfs_zlib_path, build_sqfs_img("zlib.cfg", sqfs_zlib_payload, false)).unwrap();
    fs::write(&sqfs_lz4_path, build_sqfs_img("lz4.cfg", sqfs_lz4_payload, true)).unwrap();
    fs::write(&cramfs_path, build_cramfs_img("cram.cfg", cramfs_payload)).unwrap();
    fs::write(&romfs_path, build_romfs_img("rom.cfg", romfs_payload, Some(4096))).unwrap();

    let mut req_id = 20u64;
    for (label, path, fname, full_payload, needle) in [
        ("SqfsZlib", &sqfs_zlib_path, "zlib.cfg", sqfs_zlib_payload.as_slice(), "SQFS_ZLIB_MID"),
        ("SqfsLz4", &sqfs_lz4_path, "lz4.cfg", sqfs_lz4_payload.as_slice(), "SQFS_LZ4_MID"),
        ("CramFs", &cramfs_path, "cram.cfg", cramfs_payload.as_slice(), "CRAMFS_MID"),
        ("RomFs", &romfs_path, "rom.cfg", romfs_payload.as_slice(), "ROMFS_MID"),
    ] {
        req_id += 1;
        let reg = rpc_call(
            &srv,
            req_id,
            "tools/call",
            json!({
                "name": "seatool_register_evidence_source",
                "arguments": {
                    "case_id": case_id,
                    "path": path.to_string_lossy(),
                    "display_name": label,
                    "auto_ingest": false,
                    "human_approved": true
                }
            }),
        );
        assert_eq!(reg["result"]["isError"], false, "{label} reg: {reg:?}");
        let sid = reg["result"]["structuredContent"]["registered_sources"][0]["source_id"]
            .as_str()
            .unwrap()
            .to_string();

        req_id += 1;
        let ing = rpc_call(
            &srv,
            req_id,
            "tools/call",
            json!({
                "name": "seatool_ingest_source",
                "arguments": {
                    "case_id": case_id,
                    "source_id": sid,
                    "tier": "l2_artifacts",
                    "human_approved": true
                }
            }),
        );
        assert_eq!(ing["result"]["isError"], false, "{label} ing: {ing:?}");
        assert_eq!(ing["result"]["structuredContent"]["summary"]["file_count"], 1);

        req_id += 1;
        let vol = rpc_call(
            &srv,
            req_id,
            "tools/call",
            json!({
                "name": "seatool_get_volume_analysis",
                "arguments": { "case_id": case_id, "source_id": sid }
            }),
        );
        assert_eq!(vol["result"]["isError"], false, "{label} vol: {vol:?}");

        req_id += 1;
        let lf = rpc_call(
            &srv,
            req_id,
            "tools/call",
            json!({
                "name": "seatool_list_files",
                "arguments": { "case_id": case_id, "source_id": sid, "search_query": fname }
            }),
        );
        let fid = lf["result"]["structuredContent"]["items"][0]["file_id"]
            .as_u64()
            .unwrap();

        req_id += 1;
        let rw = rpc_call(
            &srv,
            req_id,
            "tools/call",
            json!({
                "name": "seatool_read_file_window",
                "arguments": {
                    "case_id": case_id,
                    "file_id": fid,
                    "offset": 12,
                    "length": 28,
                    "mode": "strings"
                }
            }),
        );
        assert_eq!(rw["result"]["isError"], false, "{label} rw: {rw:?}");
        assert!(
            serde_json::to_string(&rw).unwrap().contains(needle),
            "{label} mid-file window missing {needle}: {rw:?}"
        );

        req_id += 1;
        let exp = rpc_call(
            &srv,
            req_id,
            "tools/call",
            json!({
                "name": "seatool_export_isolated_copy",
                "arguments": {
                    "case_id": case_id,
                    "file_id": fid,
                    "justification": format!("verify {label} isolated export"),
                    "human_approved": true
                }
            }),
        );
        assert_eq!(exp["result"]["isError"], false, "{label} exp: {exp:?}");
        let exp_path = exp["result"]["structuredContent"]["export_record"]["export_abs_path"]
            .as_str()
            .unwrap();
        assert_eq!(fs::read(exp_path).unwrap(), full_payload, "{label} export mismatch");
    }
}

#[test]
fn source_registration_and_snapshot_publication_share_the_case_lock() {
    use sea_tool::ingest_queue::ingest_source_tiered;

    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().join("cases");
    fs::create_dir(&workspace).unwrap();
    let meta = create_case(&workspace, "concurrent", "tester").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);
    let first = tmp.path().join("first.zip");
    let second = tmp.path().join("second.zip");
    fs::write(&first, build_zip_bytes(&[("sample.txt", b"sample")])).unwrap();
    fs::write(&second, build_zip_bytes(&[("other.txt", b"other")])).unwrap();
    let (_, source) = register_source(&case_dir, &first, None, None, None, None).unwrap();
    let (at_publish_tx, at_publish_rx) = mpsc::channel();
    let (continue_tx, continue_rx) = mpsc::channel();
    let directory = case_dir.clone();
    let worker = std::thread::spawn(move || {
        let opts = SourceIngestOptions {
            tier: IngestTier::L1FastStructure,
            compute_sha256: false,
            ..Default::default()
        };
        ingest_source_tiered(&directory, &source.source_id, opts, None, None, |event| {
            if matches!(event, IngestQueueEvent::Progress { pct: 92, .. }) {
                at_publish_tx.send(()).unwrap();
                continue_rx.recv().unwrap();
            }
        })
    });

    at_publish_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let db = rusqlite::Connection::open(case_dir.join("case_index.db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    continue_tx.send(()).unwrap();

    // While the publisher waits for SQLite, another registrar must wait at the case lock.
    let file = fs::OpenOptions::new().read(true).write(true)
        .open(case_dir.join("case_meta.lock")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut blocked_since = None;
    let mut coordinated = false;
    while Instant::now() < deadline {
        match file.try_lock() {
            Ok(()) => {
                file.unlock().unwrap();
                blocked_since = None;
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                if blocked_since.get_or_insert_with(Instant::now).elapsed() >= Duration::from_millis(40) {
                    coordinated = true;
                    break;
                }
            }
            Err(err) => panic!("unexpected lock error: {err}"),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let directory = case_dir.clone();
    let registrar = std::thread::spawn(move || {
        register_source(&directory, &second, None, None, None, None)
    });
    db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(worker.join().unwrap().unwrap().parse_status, SourceParseStatus::ReadyL1);
    let (_, registered) = registrar.join().unwrap().unwrap();
    assert!(coordinated, "publisher bypassed the case metadata lock while waiting for SQLite");
    let published = load_case_meta(&case_dir).unwrap();
    let mirror: sea_tool::case_store::CaseMeta = serde_json::from_slice(
        &fs::read(case_dir.join("case_meta.json")).unwrap()
    ).unwrap();
    for meta in [published, mirror] {
        assert_eq!(meta.sources.len(), 2);
        assert!(meta.find_source(&registered.source_id).is_some());
        assert_eq!(meta.sources[0].parse_status, SourceParseStatus::ReadyL1);
    }
}

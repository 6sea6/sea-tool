use cfb::CompoundFile;
use encoding_rs::GB18030;
use sea_tool::case_store::create_case;
use sea_tool::container_scan::{scan_container_bytes, ZipBombLimits};
use sea_tool::load_and_analyze_evidence;
use sea_tool::mcp::handlers::{registered_tool_names, McpServer};
use sea_tool::mcp::http_transport::McpRequestProcessor;
use sea_tool::mcp::schema::JsonRpcRequest;
use sea_tool::md_reporter::generate_case_report;
use sea_tool::relocate_virtual_dbr;
use sea_tool::strings_ioc::extract_ioc_clues;
use sea_tool::types::{ERR_HTML_EXPORT_FORBIDDEN, ERR_HUMAN_APPROVAL_REQUIRED};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use tempfile::TempDir;

fn build_ole2_tmp_bytes(body: &str, gbk_author: &str, template: &str) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut comp = CompoundFile::create(&mut buf).unwrap();

        let mut body_u16 = Vec::new();
        for u in body.encode_utf16() {
            body_u16.extend_from_slice(&u.to_le_bytes());
        }
        let cp_count = body.encode_utf16().count() as u32;
        let mut wd = vec![0u8; 0x0200];
        wd[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
        wd[0x0A..0x0C].copy_from_slice(&0x0200u16.to_le_bytes());
        let text_off = 0x0200u32;
        wd.extend_from_slice(&body_u16);

        let mut t1 = Vec::new();
        t1.push(0x02);
        t1.extend_from_slice(&16u32.to_le_bytes());
        t1.extend_from_slice(&0u32.to_le_bytes());
        t1.extend_from_slice(&cp_count.to_le_bytes());
        t1.extend_from_slice(&[0u8; 2]);
        t1.extend_from_slice(&text_off.to_le_bytes());
        t1.extend_from_slice(&[0u8; 2]);
        wd[0x01A2..0x01A6].copy_from_slice(&0u32.to_le_bytes());
        wd[0x01A6..0x01AA].copy_from_slice(&(t1.len() as u32).to_le_bytes());

        // Construct \x05SummaryInformation PropertySetStream (OS=Win32 10.0)
        // Header (48 B) + 1 section at offset 48
        let mut si = vec![0u8; 48];
        si[0..2].copy_from_slice(&0xFFFEu16.to_le_bytes()); // byte_order
        si[4] = 10; // os_major
        si[5] = 0; // os_minor
        si[6..8].copy_from_slice(&2u16.to_le_bytes()); // Win32
        si[24..28].copy_from_slice(&1u32.to_le_bytes()); // num_sections = 1
        si[44..48].copy_from_slice(&48u32.to_le_bytes()); // sec_offset = 48

        let (author_gbk, _, _) = GB18030.encode(gbk_author);
        let mut author_raw = author_gbk.into_owned();
        author_raw.push(0);
        let mut tpl_raw = template.as_bytes().to_vec();
        tpl_raw.push(0);

        let mut sec = Vec::new();
        sec.extend_from_slice(&0u32.to_le_bytes()); // size placeholder
        sec.extend_from_slice(&4u32.to_le_bytes()); // prop_count = 4 (Author, Template, Created, LastSaved)

        let table_header_len = 8 + 4 * 8;
        let mut vals = Vec::new();
        let mut entries: Vec<(u32, u32)> = Vec::new();

        // prop 4: Author (VT_LPSTR = 30)
        entries.push((4, (table_header_len + vals.len()) as u32));
        vals.extend_from_slice(&30u32.to_le_bytes());
        vals.extend_from_slice(&(author_raw.len() as u32).to_le_bytes());
        vals.extend_from_slice(&author_raw);
        while vals.len() % 4 != 0 {
            vals.push(0);
        }

        // prop 7: Template (VT_LPSTR = 30)
        entries.push((7, (table_header_len + vals.len()) as u32));
        vals.extend_from_slice(&30u32.to_le_bytes());
        vals.extend_from_slice(&(tpl_raw.len() as u32).to_le_bytes());
        vals.extend_from_slice(&tpl_raw);
        while vals.len() % 4 != 0 {
            vals.push(0);
        }

        // prop 12: Created (VT_FILETIME = 64 -> 2024-05-15 08:00:00 UTC)
        let ft_created: u64 = 133_602_336_000_000_000;
        entries.push((12, (table_header_len + vals.len()) as u32));
        vals.extend_from_slice(&64u32.to_le_bytes());
        vals.extend_from_slice(&ft_created.to_le_bytes());

        // prop 13: LastSaved (VT_FILETIME = 64 -> 2024-05-15 09:30:00 UTC)
        let ft_saved: u64 = 133_602_390_000_000_000;
        entries.push((13, (table_header_len + vals.len()) as u32));
        vals.extend_from_slice(&64u32.to_le_bytes());
        vals.extend_from_slice(&ft_saved.to_le_bytes());

        for (pid, rel) in entries {
            sec.extend_from_slice(&pid.to_le_bytes());
            sec.extend_from_slice(&rel.to_le_bytes());
        }
        sec.extend_from_slice(&vals);
        let total_sec_len = sec.len() as u32;
        sec[0..4].copy_from_slice(&total_sec_len.to_le_bytes());
        si.extend_from_slice(&sec);

        comp.create_stream("WordDocument").unwrap().write_all(&wd).unwrap();
        comp.create_stream("1Table").unwrap().write_all(&t1).unwrap();
        comp.create_stream("\x05SummaryInformation")
            .unwrap()
            .write_all(&si)
            .unwrap();
        comp.flush().unwrap();
    }
    buf.into_inner()
}

fn write_ext4_leaf(ext_area: &mut [u8], lblock: u32, pblock: u64, len: u16) {
    ext_area[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    ext_area[2..4].copy_from_slice(&1u16.to_le_bytes());
    ext_area[4..6].copy_from_slice(&4u16.to_le_bytes());
    ext_area[6..8].copy_from_slice(&0u16.to_le_bytes());
    let e = &mut ext_area[12..24];
    e[0..4].copy_from_slice(&lblock.to_le_bytes());
    e[4..6].copy_from_slice(&len.to_le_bytes());
    e[6..8].copy_from_slice(&((pblock >> 32) as u16).to_le_bytes());
    e[8..12].copy_from_slice(&(pblock as u32).to_le_bytes());
}

fn append_ext4_dirent(buf: &mut [u8], cursor: &mut usize, inode: u32, ftype: u8, name: &str, is_last: bool) {
    let nbytes = name.as_bytes();
    let rec_len = if is_last {
        (buf.len() - *cursor) as u16
    } else {
        let raw = 8 + nbytes.len();
        ((raw + 3) & !3) as u16
    };
    buf[*cursor..*cursor + 4].copy_from_slice(&inode.to_le_bytes());
    buf[*cursor + 4..*cursor + 6].copy_from_slice(&rec_len.to_le_bytes());
    buf[*cursor + 6] = nbytes.len() as u8;
    buf[*cursor + 7] = ftype;
    buf[*cursor + 8..*cursor + 8 + nbytes.len()].copy_from_slice(nbytes);
    *cursor += rec_len as usize;
}

fn build_synthetic_ext4_forensic_disk(ole_tmp: &[u8]) -> Vec<u8> {
    let bs = 4096usize;
    let total_blocks = 96usize;
    let mut disk = vec![0u8; total_blocks * bs];

    // Superblock at offset 1024
    let sb = &mut disk[1024..2048];
    sb[0x00..0x04].copy_from_slice(&64u32.to_le_bytes());
    sb[0x04..0x08].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
    sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4096 B blocks
    sb[0x20..0x24].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&64u32.to_le_bytes());
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
    sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());
    sb[0x60..0x64].copy_from_slice(&(0x0040u32 | 0x0002u32).to_le_bytes());

    let bgdt = &mut disk[bs..bs + 32];
    bgdt[0..4].copy_from_slice(&2u32.to_le_bytes()); // block_bitmap
    bgdt[4..8].copy_from_slice(&3u32.to_le_bytes()); // inode_bitmap
    bgdt[8..12].copy_from_slice(&4u32.to_le_bytes()); // inode_table

    // Allocate blocks 0..50 in block bitmap (leave 50..96 unallocated for carving!)
    for b in 0..50 {
        disk[2 * bs + (b / 8)] |= 1 << (b % 8);
    }

    let mut next_block = 10usize;
    let inode_off = |ino: usize| 4 * bs + (ino - 1) * 256;
    let ext4_extents_fl: u32 = 0x0008_0000;
    let ts: u32 = 1_715_740_000;

    let set_dir_inode = |d: &mut [u8], ino: usize, blk: usize| {
        let sl = &mut d[inode_off(ino)..inode_off(ino) + 256];
        sl[0..2].copy_from_slice(&0x4000u16.to_le_bytes());
        sl[4..8].copy_from_slice(&(bs as u32).to_le_bytes());
        sl[0x08..0x0C].copy_from_slice(&ts.to_le_bytes());
        sl[0x0C..0x10].copy_from_slice(&ts.to_le_bytes());
        sl[0x10..0x14].copy_from_slice(&ts.to_le_bytes());
        sl[0x1A..0x1C].copy_from_slice(&2u16.to_le_bytes());
        sl[0x20..0x24].copy_from_slice(&ext4_extents_fl.to_le_bytes());
        write_ext4_leaf(&mut sl[0x28..0x64], 0, blk as u64, 1);
    };

    let set_file_inode = |d: &mut [u8], ino: usize, start_blk: usize, payload: &[u8]| {
        let blocks_needed = payload.len().div_ceil(bs).max(1) as u16;
        d[start_blk * bs..start_blk * bs + payload.len()].copy_from_slice(payload);
        let sl = &mut d[inode_off(ino)..inode_off(ino) + 256];
        sl[0..2].copy_from_slice(&0x8000u16.to_le_bytes());
        sl[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        sl[0x08..0x0C].copy_from_slice(&ts.to_le_bytes());
        sl[0x0C..0x10].copy_from_slice(&ts.to_le_bytes());
        sl[0x10..0x14].copy_from_slice(&ts.to_le_bytes());
        sl[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
        sl[0x20..0x24].copy_from_slice(&ext4_extents_fl.to_le_bytes());
        write_ext4_leaf(&mut sl[0x28..0x64], 0, start_blk as u64, blocks_needed);
    };

    // Blocks for directories:
    let root_blk = next_block; next_block += 1;
    let etc_blk = next_block; next_block += 1;
    let var_blk = next_block; next_block += 1;
    let log_blk = next_block; next_block += 1;
    let cups_blk = next_block; next_block += 1;
    let dot_sec_blk = next_block; next_block += 1;

    set_dir_inode(&mut disk, 2, root_blk);
    set_dir_inode(&mut disk, 12, etc_blk);
    set_dir_inode(&mut disk, 13, var_blk);
    set_dir_inode(&mut disk, 14, log_blk);
    set_dir_inode(&mut disk, 15, cups_blk);
    set_dir_inode(&mut disk, 16, dot_sec_blk);

    // Root dir: etc (12), var (13), .charlie (16), ~WRL0001.tmp (17)
    {
        let mut c = 0;
        let dir = &mut disk[root_blk * bs..(root_blk + 1) * bs];
        append_ext4_dirent(dir, &mut c, 12, 2, "etc", false);
        append_ext4_dirent(dir, &mut c, 13, 2, "var", false);
        append_ext4_dirent(dir, &mut c, 16, 2, ".charlie", false);
        append_ext4_dirent(dir, &mut c, 17, 1, "~WRL0001.tmp", true);
    }
    // /etc: hostname (18), timezone (19), passwd (20)
    {
        let mut c = 0;
        let dir = &mut disk[etc_blk * bs..(etc_blk + 1) * bs];
        append_ext4_dirent(dir, &mut c, 18, 1, "hostname", false);
        append_ext4_dirent(dir, &mut c, 19, 1, "timezone", false);
        append_ext4_dirent(dir, &mut c, 20, 1, "passwd", true);
    }
    // /var: log (14)
    {
        let mut c = 0;
        let dir = &mut disk[var_blk * bs..(var_blk + 1) * bs];
        append_ext4_dirent(dir, &mut c, 14, 2, "log", true);
    }
    // /var/log: cups (15), syslog (21)
    {
        let mut c = 0;
        let dir = &mut disk[log_blk * bs..(log_blk + 1) * bs];
        append_ext4_dirent(dir, &mut c, 15, 2, "cups", false);
        append_ext4_dirent(dir, &mut c, 21, 1, "syslog", true);
    }
    // /var/log/cups: page_log (22)
    {
        let mut c = 0;
        let dir = &mut disk[cups_blk * bs..(cups_blk + 1) * bs];
        append_ext4_dirent(dir, &mut c, 22, 1, "page_log", true);
    }
    // /.charlie: secret.txt (23) -> inherits is_hidden!
    {
        let mut c = 0;
        let dir = &mut disk[dot_sec_blk * bs..(dot_sec_blk + 1) * bs];
        append_ext4_dirent(dir, &mut c, 23, 1, "secret.txt", true);
    }

    let tmp_blk = next_block;
    next_block += ole_tmp.len().div_ceil(bs).max(1);
    set_file_inode(&mut disk, 17, tmp_blk, ole_tmp);
    set_file_inode(&mut disk, 18, next_block, b"ForensicBox\n");
    next_block += 1;
    set_file_inode(&mut disk, 19, next_block, b"Asia/Shanghai\n");
    next_block += 1;
    set_file_inode(&mut disk, 20, next_block, b"root:x:0:0:root:/root:/bin/bash\ncharlie:x:1000:1000::/home/charlie:/bin/bash\n");
    next_block += 1;
    set_file_inode(&mut disk, 21, next_block, b"May 15 10:05:11 box kernel: [1.0] usb 1-1: Product: KeyDrive\nMay 15 10:05:11 box kernel: [1.1] usb 1-1: SerialNumber: 9988AABB\n");
    next_block += 1;
    set_file_inode(&mut disk, 22, next_block, b"Canon charlie 5 [15/May/2024:09:30:00 +0800] 1 1 - localhost plan.pdf - -\n");
    next_block += 1;
    set_file_inode(&mut disk, 23, next_block, b"ALPHA_KEYWORD_MARKER pub=198.51.100.44 phone=13912345678\n");

    // Place structurally valid unallocated carved JPEG (SOI + APP0 + SOS + scan + EOI) at block 60
    let carved_off = 60 * bs;
    let mut jpeg = vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // APP0 (16 B)
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS (8 B)
    ];
    jpeg.extend_from_slice(&[0x41u8; 64]);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    disk[carved_off..carved_off + jpeg.len()].copy_from_slice(&jpeg);

    disk
}

fn build_format2_orphan_fat32_disk() -> Vec<u8> {
    // 1024 sectors (512 KiB)
    let mut disk = vec![0u8; 1024 * 512];

    // MBR partition 1 at sector 128, length 896 sectors
    disk[0x1BE] = 0x80;
    disk[0x1BE + 4] = 0x0C;
    disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&128u32.to_le_bytes());
    disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&896u32.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Empty quick-formatted FAT16 DBR at sector 128 (empty FDT, zeroed sector 134 backup DBR)
    let dbr = &mut disk[128 * 512..129 * 512];
    dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    dbr[3..11].copy_from_slice(b"MSDOS5.0");
    dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    dbr[13] = 4;
    dbr[14..16].copy_from_slice(&32u16.to_le_bytes());
    dbr[16] = 2;
    dbr[17..19].copy_from_slice(&32u16.to_le_bytes());
    dbr[19..21].copy_from_slice(&896u16.to_le_bytes());
    dbr[21] = 0xF8;
    dbr[22..24].copy_from_slice(&4u16.to_le_bytes());
    dbr[0x26] = 0x29;
    dbr[0x36..0x3E].copy_from_slice(b"FAT16   ");
    dbr[510] = 0x55;
    dbr[511] = 0xAA;
    let fat16_f1 = (128 + 32) * 512;
    disk[fat16_f1..fat16_f1 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);

    // Orphan FAT32 structures: FAT1=#400, FAT2=#416, SPF=16, FDT=#432, spc=4 sectors/cluster
    // Cluster 2 -> sector 432 (FDT)
    // Cluster 3 -> sector 436 (Subdir SECRET)
    // Cluster 4 -> sector 440 (FLAG.TXT = 18 B)
    // Cluster 5 -> sector 444 (INNER.TXT = 18 B)
    for fsec in [400usize, 416usize] {
        let base = fsec * 512;
        disk[base..base + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F]);
        disk[base + 4..base + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x0F]);
        for c in 2..=5usize {
            let off = base + c * 4;
            disk[off..off + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }
    }

    let date: u16 = ((2025 - 1980) << 9) | (6 << 5) | 1;
    let time: u16 = (12 << 11) | (0 << 5);

    // Root FDT at sector 432
    {
        let fdt = &mut disk[432 * 512..433 * 512];
        // Slot 0: SECRET hidden subdir (0x12) at cluster 3
        fdt[0..11].copy_from_slice(b"SECRET     ");
        fdt[11] = 0x12;
        fdt[22..24].copy_from_slice(&time.to_le_bytes());
        fdt[24..26].copy_from_slice(&date.to_le_bytes());
        fdt[26..28].copy_from_slice(&3u16.to_le_bytes());
        // Slot 1: FLAG.TXT at cluster 4 (18 B)
        let s1 = &mut fdt[32..64];
        s1[0..11].copy_from_slice(b"FLAG    TXT");
        s1[11] = 0x20;
        s1[22..24].copy_from_slice(&time.to_le_bytes());
        s1[24..26].copy_from_slice(&date.to_le_bytes());
        s1[26..28].copy_from_slice(&4u16.to_le_bytes());
        s1[28..32].copy_from_slice(&18u32.to_le_bytes());
    }

    // SECRET subdir at cluster 3 (sector 436) with canonical "." & ".." and INNER.TXT (cluster 5)
    {
        let sd = &mut disk[436 * 512..437 * 512];
        sd[0..11].copy_from_slice(b".          ");
        sd[11] = 0x10;
        sd[26..28].copy_from_slice(&3u16.to_le_bytes());

        sd[32..43].copy_from_slice(b"..         ");
        sd[43] = 0x10;
        sd[58..60].copy_from_slice(&0u16.to_le_bytes());

        sd[64..75].copy_from_slice(b"INNER   TXT");
        sd[75] = 0x20;
        sd[86..88].copy_from_slice(&time.to_le_bytes());
        sd[88..90].copy_from_slice(&date.to_le_bytes());
        sd[90..92].copy_from_slice(&5u16.to_le_bytes());
        sd[92..96].copy_from_slice(&18u32.to_le_bytes());
    }

    let p4 = b"orphan_fat32_found";
    disk[440 * 512..440 * 512 + p4.len()].copy_from_slice(p4);
    let p5 = b"inside_orphan_dir!";
    disk[444 * 512..444 * 512 + p5.len()].copy_from_slice(p5);

    disk
}

fn rpc_call_raw(srv: &McpServer, id: i64, method: &str, params: Value) -> sea_tool::mcp::schema::JsonRpcResponse {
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

fn rpc_tool(srv: &McpServer, id: i64, name: &str, arguments: Value) -> Result<Value, (i32, String)> {
    let resp = srv
        .handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(id)),
                method: "tools/call".to_string(),
                params: Some(json!({ "name": name, "arguments": arguments })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    if let Some(err) = resp.error {
        Err((err.code, err.message))
    } else {
        let res = resp.result.unwrap();
        if res.get("isError").and_then(Value::as_bool) == Some(true) {
            let code = res["structuredContent"]["error_code"].as_i64().unwrap_or(-1) as i32;
            let msg = res["structuredContent"]["message"]
                .as_str()
                .unwrap_or("")
                .to_string();
            Err((code, msg))
        } else {
            Ok(res["structuredContent"].clone())
        }
    }
}

#[test]
fn orphan_fat32_reconstructs_bpb_and_recovers_files_without_dbr() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ev = tmp.path().join("ev");
    fs::create_dir_all(&ev).unwrap();
    let img_path = ev.join("Format2_Orphan.img");
    fs::write(&img_path, build_format2_orphan_fat32_disk()).unwrap();

    let meta = create_case(&ws, "OrphanFAT32", "tester").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);

    let (vol, initial_files) =
        load_and_analyze_evidence(&case_dir, &img_path, None, |_, _| {}).unwrap();
    assert!(initial_files.is_empty(), "empty FAT16 primary DBR has 0 files");
    assert!(vol.empty_volume_detected);
    assert!(
        vol.candidate_dbrs.iter().any(|c| c.sector == 400 && c.fs_kind == "FAT32"),
        "candidate_dbrs should include orphan FAT1 #400: {:?}",
        vol.candidate_dbrs
    );

    let (new_vol, recovered) = relocate_virtual_dbr(&case_dir, 400).unwrap();
    let bpb = new_vol.bpb.as_ref().unwrap();
    assert_eq!(bpb.fs_kind, "FAT32");
    assert_eq!(bpb.sectors_per_cluster, 4);
    assert_eq!(bpb.fat1_sector, Some(400));
    assert_eq!(bpb.fat2_sector, Some(416));
    assert_eq!(bpb.fdt_sector, Some(432));

    let flag = recovered.iter().find(|f| f.name.eq_ignore_ascii_case("FLAG.TXT")).unwrap();
    assert!(flag.strings_preview.contains("orphan_fat32_found"));
    assert!(!flag.is_hidden);
    let inner = recovered.iter().find(|f| f.name.eq_ignore_ascii_case("INNER.TXT")).unwrap();
    assert!(inner.strings_preview.contains("inside_orphan_dir!"));
    assert!(inner.is_hidden, "FAT file inside hidden subdir must inherit is_hidden=true");
}

#[test]
fn ole2_metadata_tmp_preview_hidden_inheritance_and_landline_ioc() {
    let ole_bytes = build_ole2_tmp_bytes(
        "联系人座机 010-12345678 以及 430-232213，时间 2024-112012",
        "张三",
        "Secret.dotm",
    );

    let scan = scan_container_bytes(&ole_bytes, "~WRL0001.tmp", &ZipBombLimits::default(), None).unwrap();
    assert_eq!(scan.container_kind, "OLE2");
    assert!(scan.metadata.iter().any(|(k, v)| k == "Author" && v == "张三"), "meta={:?}", scan.metadata);
    assert!(scan.metadata.iter().any(|(k, v)| k == "Template" && v == "Secret.dotm"));
    assert!(scan.metadata.iter().any(|(k, v)| k == "CreatedOS" && v.contains("Win32 10.0")));
    assert!(scan.metadata.iter().any(|(k, _)| k == "Created"));
    assert!(scan.metadata.iter().any(|(k, _)| k == "LastSaved"));

    let clues = extract_ioc_clues(&scan.extracted_text);
    assert!(clues.iter().any(|c| c.category == "电话" && c.value == "010-12345678"));
    assert!(clues.iter().any(|c| c.category == "电话" && c.value == "430-232213"));
    assert!(!clues.iter().any(|c| c.value == "2024-112012"));

    // Verify full pipeline EXT4 hidden parent inheritance + OLE2 .tmp persistence
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ev = tmp.path().join("ev");
    fs::create_dir_all(&ev).unwrap();
    let img_path = ev.join("ext4_hidden_ole.img");
    fs::write(&img_path, build_synthetic_ext4_forensic_disk(&ole_bytes)).unwrap();

    let meta = create_case(&ws, "OleExt4Test", "tester").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);
    let (_vol, files) = load_and_analyze_evidence(&case_dir, &img_path, None, |_, _| {}).unwrap();

    let hidden_child = files.iter().find(|f| f.name == "secret.txt").unwrap();
    assert!(hidden_child.is_hidden, "file under .charlie must inherit is_hidden=true");

    let host_file = files.iter().find(|f| f.name == "hostname").unwrap();
    assert!(!host_file.is_hidden);

    let tmp_doc = files.iter().find(|f| f.name == "~WRL0001.tmp").unwrap();
    assert!(tmp_doc.header_hex_16.starts_with("D0 CF 11 E0"));
    assert!(tmp_doc.doc_metadata.iter().any(|kv| kv.key == "Author" && kv.value == "张三"));
    assert!(tmp_doc.strings_preview.contains("010-12345678"));
}

#[test]
fn mcp_chinese_case_id_and_all_new_p1_tools_and_resources() {
    assert_eq!(registered_tool_names().len(), 40);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ev = tmp.path().join("ev");
    fs::create_dir_all(&ev).unwrap();
    let img_path = ev.join("forensic_ext4.dd");

    let ole_bytes = build_ole2_tmp_bytes(
        "内部通报 010-12345678",
        "李四",
        "Report.dotx",
    );
    let raw_disk = build_synthetic_ext4_forensic_disk(&ole_bytes);
    let disk_sha256 = hex::encode(Sha256::digest(&raw_disk));
    fs::write(&img_path, &raw_disk).unwrap();

    let meta = create_case(&ws, "现场扣押U盘", "王警官").unwrap();
    let case_dir = PathBuf::from(&meta.case_dir);
    load_and_analyze_evidence(&case_dir, &img_path, None, |_, _| {}).unwrap();

    let srv = McpServer::new(ws.clone(), false);

    // 1. list_cases returns case_id + Chinese case_name; both work as case_id argument
    let cases_sc = rpc_tool(&srv, 1, "seatool_list_cases", json!({})).unwrap();
    let c0 = &cases_sc["cases"].as_array().unwrap()[0];
    assert_eq!(c0["case_id"].as_str().unwrap(), meta.case_id);
    assert!(c0["case_name"].as_str().unwrap().contains("现场扣押U盘"));

    // Test calling with Chinese case_name directly + percent-encoded resource URI
    let tree_by_zh = rpc_tool(
        &srv,
        2,
        "seatool_list_dir_tree",
        json!({ "case_id": meta.case_name }),
    )
    .unwrap();
    assert!(tree_by_zh["total_nodes"].as_u64().unwrap() >= 4);

    let encoded_uri = "forensic://case/001-%E7%8E%B0%E5%9C%BA%E6%89%A3%E6%8A%BCU%E7%9B%98/meta";
    let res_meta = srv
        .handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(3)),
                method: "resources/read".to_string(),
                params: Some(json!({ "uri": encoded_uri })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(res_meta.error.is_none(), "percent-decoded Chinese case_id should resolve: {:?}", res_meta.error);

    // 2. Enhanced list_files + read_file_window extracted_text
    let files_sc = rpc_tool(
        &srv,
        4,
        "seatool_list_files",
        json!({ "case_id": meta.case_id, "partition_index": 0, "sort_by": "hierarchy" }),
    )
    .unwrap();
    let items = files_sc["items"].as_array().unwrap();
    let tmp_item = items
        .iter()
        .find(|it| it["untrusted_artifact"]["payload"]["name"] == "~WRL0001.tmp")
        .unwrap();
    assert!(tmp_item.get("blake3").is_some());
    assert!(tmp_item.get("ctime_utc").is_some());
    let doc_meta_arr = tmp_item["untrusted_artifact"]["payload"]["doc_metadata"]
        .as_array()
        .unwrap();
    assert!(doc_meta_arr.iter().any(|kv| kv["key"] == "Author" && kv["value"] == "李四"));

    let tmp_fid = tmp_item["file_id"].as_u64().unwrap();
    let ext_win = rpc_tool(
        &srv,
        5,
        "seatool_read_file_window",
        json!({
            "case_id": meta.case_id,
            "file_id": tmp_fid,
            "offset": 0,
            "length": 128,
            "mode": "extracted_text"
        }),
    )
    .unwrap();
    assert_eq!(ext_win["encoding"], "auto");
    assert!(ext_win["untrusted_window"]["payload"]["extracted_text"]
        .as_str()
        .unwrap()
        .contains("内部通报"));

    // 3. Expected SHA-256 verification
    let ver_ok = rpc_tool(
        &srv,
        6,
        "seatool_verify_evidence_integrity",
        json!({
            "case_id": meta.case_id,
            "expected_sha256": disk_sha256
        }),
    )
    .unwrap();
    assert_eq!(ver_ok["expected_hash_match"]["overall_match"], true);

    let ver_bad = rpc_tool(
        &srv,
        7,
        "seatool_verify_evidence_integrity",
        json!({
            "case_id": meta.case_id,
            "verify_image_hash": false,
            "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }),
    )
    .unwrap();
    assert_eq!(ver_bad["expected_hash_match"]["overall_match"], false);

    // 4. Timeline query & LinuxLog events + bodyfile export + HTML -32015 rejection
    let tl_sc = rpc_tool(
        &srv,
        8,
        "seatool_query_timeline",
        json!({ "case_id": meta.case_id, "source": "LinuxLog" }),
    )
    .unwrap();
    assert!(!tl_sc["events"].as_array().unwrap().is_empty());
    assert!(tl_sc["burst_stats"]["total_timeline_events"].as_u64().unwrap() > 0);

    let body_sc = rpc_tool(
        &srv,
        9,
        "seatool_export_markdown_report",
        json!({ "case_id": meta.case_id, "format": "bodyfile" }),
    )
    .unwrap();
    let body_path = PathBuf::from(body_sc["report_abs_path"].as_str().unwrap());
    assert!(body_path.is_file());
    let body_txt = fs::read_to_string(&body_path).unwrap();
    assert!(body_txt.lines().next().unwrap().split('|').count() >= 11);

    let html_err = rpc_tool(
        &srv,
        10,
        "seatool_export_markdown_report",
        json!({ "case_id": meta.case_id, "format": "md", "filename": "bad.html" }),
    )
    .unwrap_err();
    assert_eq!(html_err.0, ERR_HTML_EXPORT_FORBIDDEN);

    // 5. Carved hits list + read_carved_window + export_carved_hit (human gate + success)
    let carved_sc = rpc_tool(&srv, 11, "seatool_list_carved_hits", json!({ "case_id": meta.case_id })).unwrap();
    let carved_hits = carved_sc["hits"].as_array().unwrap();
    assert!(!carved_hits.is_empty(), "expected carved JPEG hit");
    let hid = carved_hits[0]["hit_id"].as_u64().unwrap();

    let carved_win = rpc_tool(
        &srv,
        12,
        "seatool_read_carved_window",
        json!({ "case_id": meta.case_id, "hit_id": hid, "mode": "hex" }),
    )
    .unwrap();
    assert!(carved_win["untrusted_window"]["payload"]["hex_view"]
        .as_str()
        .unwrap()
        .contains("FF D8 FF"));

    let gate_err = rpc_tool(
        &srv,
        13,
        "seatool_export_carved_hit",
        json!({ "case_id": meta.case_id, "hit_id": hid }),
    )
    .unwrap_err();
    assert_eq!(gate_err.0, ERR_HUMAN_APPROVAL_REQUIRED);

    let exp_carved = rpc_tool(
        &srv,
        14,
        "seatool_export_carved_hit",
        json!({ "case_id": meta.case_id, "hit_id": hid, "human_approved": true }),
    )
    .unwrap();
    assert!(PathBuf::from(exp_carved["export_record"]["export_abs_path"].as_str().unwrap()).is_file());

    // 6. Host artifacts + bookmark + causal edge + evidence graph
    let arts_sc = rpc_tool(
        &srv,
        15,
        "seatool_get_host_artifacts",
        json!({ "case_id": meta.case_id, "category": "CupsPrint" }),
    )
    .unwrap();
    assert_eq!(arts_sc["artifacts"].as_array().unwrap().len(), 1);

    let bm_sc = rpc_tool(
        &srv,
        16,
        "seatool_add_bookmark",
        json!({ "case_id": meta.case_id, "title": "关键OLE文档", "file_id": tmp_fid, "note": "含内网通报" }),
    )
    .unwrap();
    let bm_id = bm_sc["bookmark"]["id"].as_u64().unwrap();

    rpc_tool(
        &srv,
        17,
        "seatool_add_evidence_edge",
        json!({
            "case_id": meta.case_id,
            "source_type": "bm",
            "source_id": bm_id.to_string(),
            "relation": "Corroborates",
            "target_type": "carved",
            "target_id": hid.to_string(),
            "note": "同机外联泄密"
        }),
    )
    .unwrap();

    let graph_sc = rpc_tool(&srv, 18, "seatool_get_evidence_graph", json!({ "case_id": meta.case_id })).unwrap();
    assert_eq!(graph_sc["bookmarks"][0]["anchor_verified"], true);
    assert_eq!(graph_sc["edges"].as_array().unwrap().len(), 1);

    // 7. Scan rules: bad TOML (-32602) + keyword persist
    let bad_toml_err = rpc_tool(
        &srv,
        19,
        "seatool_scan_rules",
        json!({ "case_id": meta.case_id, "toml_rules": "[[rules]\nbroken" }),
    )
    .unwrap_err();
    assert_eq!(bad_toml_err.0, -32602);

    let scan_ok = rpc_tool(
        &srv,
        20,
        "seatool_scan_rules",
        json!({
            "case_id": meta.case_id,
            "keywords": ["ALPHA_KEYWORD_MARKER"],
            "persist": true
        }),
    )
    .unwrap();
    assert!(scan_ok["matched_hits"].as_u64().unwrap() >= 1);
    assert!(scan_ok["persisted_count"].as_u64().unwrap() >= 1);

    // 8. Append annotation + query_audit_log
    rpc_tool(
        &srv,
        21,
        "seatool_append_file_annotation",
        json!({ "case_id": meta.case_id, "file_id": tmp_fid, "tag": "Notable", "note": "确认存在内部通报与座机号" }),
    )
    .unwrap();

    let audit_sc = rpc_tool(
        &srv,
        22,
        "seatool_query_audit_log",
        json!({ "case_id": meta.case_id, "limit": 20, "verify_chain": true }),
    )
    .unwrap();
    assert_eq!(audit_sc["chain_report"]["valid"], true);
    assert!(!audit_sc["entries"].as_array().unwrap().is_empty());

    // 9. Verify 4 new resource templates
    for suffix in ["timeline?source=LinuxLog", "carved", "artifacts", "graph"] {
        let uri = format!("forensic://case/{}/{suffix}", meta.case_id);
        let r = srv
            .handle_json_rpc(
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(30)),
                    method: "resources/read".to_string(),
                    params: Some(json!({ "uri": uri })),
                },
                None,
                None,
            )
            .unwrap()
            .unwrap();
        assert!(r.error.is_none(), "resource {suffix} failed: {:?}", r.error);
    }

    // 10. P2 WinHex/Autopsy full workflow: magic_type + file MD5 + manual encoding +
    //     sector template + modulo raw search + raw range/dd exports + expected hash verification
    let doc_files = rpc_tool(
        &srv,
        40,
        "seatool_list_files",
        json!({ "case_id": meta.case_id, "magic_type": "document" }),
    )
    .unwrap();
    let doc_items = doc_files["items"].as_array().unwrap();
    assert!(!doc_items.is_empty(), "expected OLE2 .tmp classified as document");
    assert_eq!(doc_items[0]["magic_category"], "document");
    assert_eq!(
        doc_items[0]["md5"].as_str().map(str::len),
        Some(32),
        "single-pass file MD5 must be populated"
    );

    let win_enc = rpc_tool(
        &srv,
        41,
        "seatool_read_sector_window",
        json!({ "case_id": meta.case_id, "start_sector": 0, "sector_count": 1, "encoding": "ascii" }),
    )
    .unwrap();
    assert_eq!(win_enc["encoding"], "ascii");
    assert!(win_enc["untrusted_sectors"]["payload"].get("decoded_text").is_some());

    let tmpl_mbr = rpc_tool(
        &srv,
        42,
        "seatool_parse_sector_template",
        json!({ "case_id": meta.case_id, "start_sector": 0, "template": "mbr" }),
    )
    .unwrap();
    assert_eq!(tmpl_mbr["template"], "mbr");
    assert!(!tmpl_mbr["untrusted_template"]["payload"]["fields"]
        .as_array()
        .unwrap()
        .is_empty());

    let tmpl_md_resp = srv
        .handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(420)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_parse_sector_template",
                    "arguments": {
                        "case_id": meta.case_id,
                        "start_sector": 0,
                        "template": "mbr",
                        "response_format": "markdown"
                    }
                })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let tmpl_md_text = tmpl_md_resp.result.as_ref().unwrap()["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(tmpl_md_text.contains("| offset | size | field | raw_hex | value |"));

    let raw_hits = rpc_tool(
        &srv,
        43,
        "seatool_search_raw_bytes",
        json!({
            "case_id": meta.case_id,
            "mode": "hex",
            "query": "D0 CF 11 E0",
            "offset_mod": 512,
            "offset_rem": 0
        }),
    )
    .unwrap();
    assert!(raw_hits["total_hits"].as_u64().unwrap() >= 1);
    assert!(raw_hits.get("has_more").is_some());
    assert!(raw_hits.get("limit").is_some());

    // Search near phone PII + verify hex_context masking, limit/next_offset pagination, markdown output & progress
    let progress_msgs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress_msgs_ref = progress_msgs.clone();
    let progress_cb: sea_tool::mcp::http_transport::ProgressCallback =
        std::sync::Arc::new(move |note| {
            progress_msgs_ref.lock().unwrap().push(note);
        });
    let pii_search_resp = srv
        .handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(431)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "_meta": { "progressToken": "raw-search-tok-1" },
                    "name": "seatool_search_raw_bytes",
                    "arguments": {
                        "case_id": meta.case_id,
                        "mode": "text",
                        "include_hex": true,
                        "query": "phone=",
                        "limit": 1,
                        "redaction_mode": "masked",
                        "response_format": "markdown"
                    }
                })),
            },
            None,
            Some(progress_cb),
        )
        .unwrap()
        .unwrap();
    assert!(
        !progress_msgs.lock().unwrap().is_empty(),
        "expected notifications/progress on seatool_search_raw_bytes"
    );
    let pii_res = pii_search_resp.result.as_ref().unwrap();
    assert!(pii_res["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("### Raw Byte Search:"));
    let pii_sc = &pii_res["structuredContent"];
    assert_eq!(pii_sc["limit"], 1);
    let pii_hit = &pii_sc["untrusted_hits"]["payload"]["hits"][0];
    let hex_ctx = pii_hit["hex_context"].as_str().unwrap();
    assert!(
        hex_ctx.contains("XX XX"),
        "expected hex_context to redact adjacent phone bytes with XX: {hex_ctx}"
    );
    assert!(
        !hex_ctx.contains("31 33 39 31 32 33 34 35"),
        "hex_context leaked raw phone bytes: {hex_ctx}"
    );

    // Resource window URI forwards encoding parameter
    let win_uri = format!(
        "forensic://case/{}/file/{tmp_fid}/window?offset=0&length=128&mode=extracted_text&encoding=utf8",
        meta.case_id
    );
    let win_res = srv
        .handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(432)),
                method: "resources/read".to_string(),
                params: Some(json!({ "uri": win_uri })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let win_json: Value = serde_json::from_str(
        win_res.result.as_ref().unwrap()["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(win_json["encoding"], "utf8");

    let raw_range_gate = rpc_tool(
        &srv,
        44,
        "seatool_export_raw_range",
        json!({ "case_id": meta.case_id, "start_offset": 0, "length": 512, "human_approved": false }),
    )
    .unwrap_err();
    assert_eq!(raw_range_gate.0, ERR_HUMAN_APPROVAL_REQUIRED);

    let raw_range_trav = rpc_tool(
        &srv,
        45,
        "seatool_export_raw_range",
        json!({
            "case_id": meta.case_id,
            "start_offset": 0,
            "length": 512,
            "output_name": "../escape.bin",
            "human_approved": true
        }),
    )
    .unwrap_err();
    assert_eq!(raw_range_trav.0, sea_tool::types::ERR_PATH_TRAVERSAL_BLOCKED);

    let raw_range_ok = rpc_tool(
        &srv,
        46,
        "seatool_export_raw_range",
        json!({
            "case_id": meta.case_id,
            "start_offset": 0,
            "length": 512,
            "output_name": "mbr_sector0.bin",
            "justification": "Preserve sector 0 before manual carving",
            "human_approved": true
        }),
    )
    .unwrap();
    assert_eq!(raw_range_ok["size_bytes"], 512);
    assert_eq!(raw_range_ok["md5"].as_str().map(str::len), Some(32));
    assert_eq!(raw_range_ok["justification"], "Preserve sector 0 before manual carving");
    assert!(PathBuf::from(raw_range_ok["export_abs_path"].as_str().unwrap()).is_file());

    let raw_dd_missing_part = rpc_tool(
        &srv,
        470,
        "seatool_export_raw_image",
        json!({ "case_id": meta.case_id, "partition_index": 99, "human_approved": true }),
    )
    .unwrap_err();
    assert!(raw_dd_missing_part.1.contains("seatool_get_volume_analysis"));

    let raw_dd_gate = rpc_tool(
        &srv,
        47,
        "seatool_export_raw_image",
        json!({ "case_id": meta.case_id, "human_approved": false }),
    )
    .unwrap_err();
    assert_eq!(raw_dd_gate.0, ERR_HUMAN_APPROVAL_REQUIRED);

    let raw_dd_ok = rpc_tool(
        &srv,
        48,
        "seatool_export_raw_image",
        json!({
            "case_id": meta.case_id,
            "output_name": "disk_converted.dd",
            "verify_after_write": true,
            "human_approved": true
        }),
    )
    .unwrap();
    assert_eq!(raw_dd_ok["verified_match"], true);
    assert_eq!(raw_dd_ok["source_sha256"], disk_sha256);
    assert_eq!(raw_dd_ok["source_md5"], raw_dd_ok["target_md5"]);
    assert!(PathBuf::from(raw_dd_ok["export_abs_path"].as_str().unwrap()).is_file());

    let (algo, matched, _) =
        sea_tool::verify_case_expected_hash(&case_dir, &disk_sha256).unwrap();
    assert_eq!(algo, "SHA-256");
    assert!(matched);

    // 11. Enhanced Markdown report contains all P1 + P2 expected-hash sections
    let md = generate_case_report(&case_dir, true).unwrap();
    assert!(md.contains("现场封存预期哈希比对"));
    assert!(md.contains("### 主机与操作系统工件摘要"));
    assert!(md.contains("### 证据锚点书签与因果关联图"));
    assert!(md.contains("### 文档内部元数据摘录"));
    assert!(md.contains("### 人工与 AI 研判批注记录"));

    // 12. Regression checks for MCP compliance, markdown default, next_cursor, total_matching,
    //     extracted_text fallback/placeholder suppression, scan_rules guard, aliases, and audit logging.
    let raw_default_files = srv
        .handle_json_rpc(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                id: Some(json!(501)),
                method: "tools/call".to_string(),
                params: Some(json!({
                    "name": "seatool_list_files",
                    "arguments": { "case_id": meta.case_id, "limit": 1 }
                })),
            },
            None,
            None,
        )
        .unwrap()
        .unwrap();
    let files_md_res = raw_default_files.result.as_ref().unwrap();
    let files_md_text = files_md_res["content"][0]["text"].as_str().unwrap();
    assert!(
        files_md_text.contains("### Indexed Files:"),
        "default response_format must be markdown: {files_md_text}"
    );
    assert!(
        files_md_text.contains("next_cursor=`"),
        "markdown pagination must include next_cursor when has_more=true: {files_md_text}"
    );
    assert!(files_md_res["structuredContent"]["total_matching"].as_u64().unwrap() >= 2);

    // Budget fit check on fenced JSON & Markdown (max_bytes = 512..=1024)
    for fmt in ["json", "markdown"] {
        let budgeted = srv
            .handle_json_rpc(
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    id: Some(json!(502)),
                    method: "tools/call".to_string(),
                    params: Some(json!({
                        "name": "seatool_list_files",
                        "arguments": { "case_id": meta.case_id, "limit": 10, "max_bytes": 1024, "response_format": fmt }
                    })),
                },
                None,
                None,
            )
            .unwrap()
            .unwrap();
        let txt = budgeted.result.as_ref().unwrap()["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(
            txt.len() <= 1024,
            "fenced {fmt} content[0].text len {} exceeded max_bytes=1024: {txt}",
            txt.len()
        );
    }

    // partition_bpbs & total_matching across tools
    let vol_sc = rpc_tool(&srv, 503, "seatool_get_volume_analysis", json!({ "case_id": meta.case_id })).unwrap();
    assert!(vol_sc["partition_bpbs"].as_array().is_some());

    let ioc_sc = rpc_tool(&srv, 504, "seatool_query_iocs", json!({ "case_id": meta.case_id, "limit": 1 })).unwrap();
    assert!(ioc_sc["total_matching"].as_u64().unwrap() >= 1);

    let tl_sc = rpc_tool(&srv, 505, "seatool_query_timeline", json!({ "case_id": meta.case_id, "limit": 1 })).unwrap();
    assert!(tl_sc["total_matching"].as_u64().is_some());

    let host_sc = rpc_tool(&srv, 506, "seatool_get_host_artifacts", json!({ "case_id": meta.case_id, "limit": 1 })).unwrap();
    assert!(host_sc["total_matching"].as_u64().unwrap() >= 1);

    let carved_alias_sc = rpc_tool(
        &srv,
        507,
        "seatool_list_carved_hits",
        json!({ "case_id": meta.case_id, "signature_kind": "ZIP" }),
    )
    .unwrap();
    assert!(carved_alias_sc["total_matching"].as_u64().is_some());

    // extracted_text + view/text_encoding aliases on OLE2 .tmp
    let all_files = rpc_tool(
        &srv,
        508,
        "seatool_list_files",
        json!({ "case_id": meta.case_id, "extension": "tmp", "limit": 5 }),
    )
    .unwrap();
    let tmp_id = all_files["items"][0]["file_id"].as_u64().unwrap();
    let tmp_txt = rpc_tool(
        &srv,
        509,
        "seatool_read_file_window",
        json!({ "case_id": meta.case_id, "file_id": tmp_id, "view": "extracted_text", "text_encoding": "auto" }),
    )
    .unwrap();
    assert_eq!(tmp_txt["untrusted_window"]["payload"]["has_visible_strings"], true);
    assert!(tmp_txt["untrusted_window"]["payload"]["extracted_text"]
        .as_str()
        .unwrap()
        .contains("010-12345678"));

    // scan_rules empty-rule guard vs include_builtin=true
    let empty_scan_err = rpc_tool(&srv, 510, "seatool_scan_rules", json!({ "case_id": meta.case_id })).unwrap_err();
    assert_eq!(empty_scan_err.0, sea_tool::types::ERR_INVALID_ARGUMENT);
    let builtin_scan_ok = rpc_tool(
        &srv,
        511,
        "seatool_scan_rules",
        json!({ "case_id": meta.case_id, "include_builtin": true }),
    )
    .unwrap();
    assert!(builtin_scan_ok["scanned_files"].as_u64().unwrap() >= 1);

    // sector alias & ntfs_mft template alias & search_raw_bytes auto-text inference
    let sec_alias = rpc_tool(
        &srv,
        512,
        "seatool_read_sector_window",
        json!({ "case_id": meta.case_id, "sector": 0, "text_encoding": "ascii" }),
    )
    .unwrap();
    assert_eq!(sec_alias["start_sector"], 0);
    let tmpl_alias = rpc_tool(
        &srv,
        513,
        "seatool_parse_sector_template",
        json!({ "case_id": meta.case_id, "sector": 0, "template": "ntfs_mft" }),
    )
    .unwrap();
    assert_eq!(tmpl_alias["template"], "mft_record");
    let raw_auto_text = rpc_tool(
        &srv,
        514,
        "seatool_search_raw_bytes",
        json!({ "case_id": meta.case_id, "query": "ForensicBox", "encoding": "utf8" }),
    )
    .unwrap();
    assert_eq!(raw_auto_text["mode"], "text");
    assert!(raw_auto_text["total_hits"].as_u64().unwrap() >= 1);

    // Actionable Allowed arguments error + pre-validation audit logging on valid case_id
    let audit_before = rpc_tool(
        &srv,
        515,
        "seatool_query_audit_log",
        json!({ "case_id": meta.case_id, "limit": 5 }),
    )
    .unwrap();
    let total_before = audit_before["total_matching"].as_u64().unwrap();
    let bad_arg_err = rpc_tool(
        &srv,
        516,
        "seatool_list_files",
        json!({ "case_id": meta.case_id, "nonexistent_param": 123 }),
    )
    .unwrap_err();
    assert_eq!(bad_arg_err.0, sea_tool::types::ERR_INVALID_ARGUMENT);
    assert!(
        bad_arg_err.1.contains("Allowed arguments:"),
        "expected actionable Allowed arguments hint: {}",
        bad_arg_err.1
    );
    let audit_after = rpc_tool(
        &srv,
        517,
        "seatool_query_audit_log",
        json!({ "case_id": meta.case_id, "limit": 5 }),
    )
    .unwrap();
    let total_after = audit_after["total_matching"].as_u64().unwrap();
    assert_eq!(
        total_after,
        total_before + 1,
        "pre-validation error on valid case_id must write exactly 1 audit log entry"
    );

    // Stage 04 Findings Ledger + Server-Side Anti-Hallucination Guard verification
    let files_sc = rpc_tool(
        &srv,
        518,
        "seatool_list_files",
        json!({ "case_id": meta.case_id, "limit": 10 }),
    )
    .unwrap();
    let real_file_path = files_sc["items"][0]["untrusted_artifact"]["payload"]["path"]
        .as_str()
        .unwrap()
        .to_string();
    let sec0_sc = rpc_tool(
        &srv,
        519,
        "seatool_read_sector_window",
        json!({ "case_id": meta.case_id, "start_sector": 0, "sector_count": 1 }),
    )
    .unwrap();
    assert!(sec0_sc["bytes_read"].as_u64().unwrap() >= 512);

    // Valid physical offset & valid file path succeed and record session verification
    let pin_off = rpc_tool(
        &srv,
        520,
        "seatool_pin_finding",
        json!({
            "case_id": meta.case_id,
            "title": "MBR 启动扇区签名验证",
            "category": "卷结构异常",
            "evidence_anchor": "0x01FE",
            "raw_excerpt": "55 AA",
            "reasoning": "Sector 0 offset 0x1FE confirmed via seatool_read_sector_window"
        }),
    )
    .unwrap();
    assert_eq!(pin_off["finding"]["status"], "pending");
    assert_eq!(pin_off["finding"]["anchor_kind"], "offset");
    assert_eq!(pin_off["finding"]["verification_source"], "session_and_storage");

    let pin_path = rpc_tool(
        &srv,
        521,
        "seatool_pin_finding",
        json!({
            "case_id": meta.case_id,
            "title": "涉案目标文件定位",
            "category": "涉案文件",
            "evidence_anchor": real_file_path,
            "raw_excerpt": "ForensicBox payload header verified",
            "reasoning": "Indexed file path observed via seatool_list_files"
        }),
    )
    .unwrap();
    assert_eq!(pin_path["finding"]["anchor_kind"], "file_path");
    assert_eq!(pin_path["counts"]["total"], 2);

    let list_json = rpc_tool(
        &srv,
        522,
        "seatool_list_findings",
        json!({ "case_id": meta.case_id, "response_format": "json" }),
    )
    .unwrap();
    assert_eq!(list_json["findings"].as_array().unwrap().len(), 2);
    let list_md = rpc_call_raw(
        &srv,
        523,
        "tools/call",
        json!({
            "name": "seatool_list_findings",
            "arguments": { "case_id": meta.case_id, "response_format": "markdown" }
        }),
    )
    .result
    .unwrap();
    assert!(list_md["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("MBR 启动扇区签名验证"));

    // Anti-Hallucination Guard rejects fabricated OOB offset & fabricated file path
    let oob_resp = rpc_call_raw(
        &srv,
        524,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": meta.case_id,
                "title": "幻觉越界偏移",
                "category": "关键偏移命中",
                "evidence_anchor": "0xFFFFFFFFFFFF",
                "raw_excerpt": "DE AD BE EF",
                "reasoning": "Should be rejected by Anti-Hallucination Guard"
            }
        }),
    )
    .result
    .unwrap();
    assert_eq!(oob_resp["isError"], true);
    assert_eq!(
        oob_resp["structuredContent"]["error_code"],
        sea_tool::types::ERR_EVIDENCE_HALLUCINATION_BLOCKED
    );
    assert!(oob_resp["structuredContent"]["recovery_hint"]
        .as_str()
        .unwrap()
        .contains("seatool_get_volume_analysis"));

    let fake_path_resp = rpc_call_raw(
        &srv,
        525,
        "tools/call",
        json!({
            "name": "seatool_pin_finding",
            "arguments": {
                "case_id": meta.case_id,
                "title": "幻觉不存在路径",
                "category": "涉案文件",
                "evidence_anchor": "/hallucinated/nonexistent_secret.docx",
                "raw_excerpt": "Fake content",
                "reasoning": "Should be rejected"
            }
        }),
    )
    .result
    .unwrap();
    assert_eq!(fake_path_resp["isError"], true);
    assert_eq!(
        fake_path_resp["structuredContent"]["error_code"],
        sea_tool::types::ERR_EVIDENCE_HALLUCINATION_BLOCKED
    );
    assert!(fake_path_resp["structuredContent"]["recovery_hint"]
        .as_str()
        .unwrap()
        .contains("seatool_list_files"));

    // Stage 05 report & graph tools also enforce Anti-Hallucination Guard
    let rep_oob = rpc_tool(
        &srv,
        526,
        "seatool_generate_report_preview",
        json!({ "case_id": meta.case_id, "evidence_anchor": "0xFFFFFFFFFFFF" }),
    )
    .unwrap_err();
    assert_eq!(rep_oob.0, sea_tool::types::ERR_EVIDENCE_HALLUCINATION_BLOCKED);

    let export_fake = rpc_tool(
        &srv,
        527,
        "seatool_export_markdown_report",
        json!({ "case_id": meta.case_id, "format": "md", "evidence_anchor": "/fake/absent.txt" }),
    )
    .unwrap_err();
    assert_eq!(export_fake.0, sea_tool::types::ERR_EVIDENCE_HALLUCINATION_BLOCKED);

    let edge_fake = rpc_tool(
        &srv,
        528,
        "seatool_add_evidence_edge",
        json!({
            "case_id": meta.case_id,
            "source_type": "file",
            "source_id": "999999",
            "relation": "Corroborates",
            "target_type": "offset",
            "target_id": "0x200"
        }),
    )
    .unwrap_err();
    assert_eq!(edge_fake.0, sea_tool::types::ERR_EVIDENCE_HALLUCINATION_BLOCKED);
}

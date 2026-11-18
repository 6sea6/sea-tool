use flate2::write::ZlibEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use sea_tool::audit_logger::{count_logs, read_logs_desc};
use sea_tool::case_store::{
    create_case, list_cases, load_case_meta, load_manifest, save_case_meta, update_manifest_tag,
};
use sea_tool::fs_scanner::export_entry_copy;
use sea_tool::hasher::{reverify_file_hash, stream_hash_file, STREAM_CHUNK_BYTES};
use sea_tool::md_reporter::{
    export_csv_manifest, export_markdown_report, generate_markdown_report,
};
use sea_tool::sector_probe::open_image_stream;
use sea_tool::strings_ioc::{extract_ioc_clues, extract_strings_4kb};
use sea_tool::types::EvidenceTag;
use sea_tool::{load_and_analyze_evidence, relocate_virtual_dbr};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

// ============================================================================
// 合成测试检材构造辅助函数（纯 Rust 生成标准二进制磁盘镜像）
// ============================================================================

fn wrap_fixed_vhd(disk_bytes: &[u8]) -> Vec<u8> {
    let mut out = disk_bytes.to_vec();
    let mut footer = [0u8; 512];
    footer[0..8].copy_from_slice(b"conectix");
    footer[8..12].copy_from_slice(&0x0000_0002u32.to_be_bytes()); // features
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // version 1.0
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes()); // data_offset = -1 (Fixed)
    footer[40..48].copy_from_slice(&(disk_bytes.len() as u64).to_be_bytes()); // original size
    footer[48..56].copy_from_slice(&(disk_bytes.len() as u64).to_be_bytes()); // current size
    footer[60..64].copy_from_slice(&2u32.to_be_bytes()); // disk_type = 2 (Fixed)
    let sum: u32 = footer.iter().map(|&b| b as u32).sum();
    footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    out.extend_from_slice(&footer);
    out
}

fn write_mbr(disk: &mut [u8], part_start_lba: u32, part_sectors: u32, part_type: u8, sig_wiped: bool) {
    let off = 0x1BE;
    disk[off] = 0x80; // active
    disk[off + 4] = part_type;
    disk[off + 8..off + 12].copy_from_slice(&part_start_lba.to_le_bytes());
    disk[off + 12..off + 16].copy_from_slice(&part_sectors.to_le_bytes());
    if sig_wiped {
        disk[510] = 0x00;
        disk[511] = 0x00;
    } else {
        disk[510] = 0x55;
        disk[511] = 0xAA;
    }
}

fn write_fat16_volume(disk: &mut [u8], dbr_sector: usize, total_sectors: u32, spf: u16, root_entries: u16) -> (usize, usize, usize, usize) {
    let dbr = &mut disk[dbr_sector * 512..(dbr_sector + 1) * 512];
    dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    dbr[3..11].copy_from_slice(b"MSDOS5.0");
    dbr[11..13].copy_from_slice(&512u16.to_le_bytes()); // BytesPerSector
    dbr[13] = 4; // SectorsPerCluster = 4 (2048 B)
    dbr[14..16].copy_from_slice(&1u16.to_le_bytes()); // Reserved = 1
    dbr[16] = 2; // NumFATs = 2
    dbr[17..19].copy_from_slice(&root_entries.to_le_bytes());
    if total_sectors <= 65535 {
        dbr[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
    } else {
        dbr[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    }
    dbr[21] = 0xF8;
    dbr[22..24].copy_from_slice(&spf.to_le_bytes());
    dbr[0x26] = 0x29;
    dbr[0x36..0x3E].copy_from_slice(b"FAT16   ");
    dbr[510] = 0x55;
    dbr[511] = 0xAA;

    let fat1 = dbr_sector + 1;
    let fat2 = fat1 + spf as usize;
    let fdt = fat2 + spf as usize;
    let root_secs = ((root_entries as usize) * 32 + 511) / 512;
    let data_start = fdt + root_secs;

    // 初始化 FAT1 & FAT2 前两个保留项
    for fsec in [fat1, fat2] {
        let base = fsec * 512;
        disk[base..base + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
    }
    (fat1, fat2, fdt, data_start)
}

fn sfn_checksum_test(sfn11: &[u8; 11]) -> u8 {
    sfn11
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

fn write_fat_dir_sfn(
    slot: &mut [u8],
    sfn11: &[u8; 11],
    attr: u8,
    first_cluster: u16,
    file_size: u32,
    deleted: bool,
) {
    slot.fill(0);
    slot[0..11].copy_from_slice(sfn11);
    if deleted {
        slot[0] = 0xE5;
    }
    slot[11] = attr;
    // DOS 2026-11-16 09:00:00
    let date: u16 = ((2026 - 1980) << 9) | (11 << 5) | 16;
    let time: u16 = (9 << 11) | (0 << 5) | 0;
    slot[14..16].copy_from_slice(&time.to_le_bytes());
    slot[16..18].copy_from_slice(&date.to_le_bytes());
    slot[18..20].copy_from_slice(&date.to_le_bytes());
    slot[22..24].copy_from_slice(&time.to_le_bytes());
    slot[24..26].copy_from_slice(&date.to_le_bytes());
    slot[26..28].copy_from_slice(&first_cluster.to_le_bytes());
    slot[28..32].copy_from_slice(&file_size.to_le_bytes());
}

fn write_fat_lfn_slots(
    dir_base: &mut [u8],
    start_slot_idx: usize,
    long_name: &str,
    checksum: u8,
    deleted: bool,
) -> usize {
    let mut utf16: Vec<u16> = long_name.encode_utf16().collect();
    let num_slots = (utf16.len() + 12) / 13;
    while utf16.len() < num_slots * 13 {
        if utf16.len() == long_name.encode_utf16().count() {
            utf16.push(0x0000);
        } else {
            utf16.push(0xFFFF);
        }
    }
    for rev_i in 0..num_slots {
        let lfn_num = num_slots - rev_i; // 高序号槽位排在前面
        let slot = &mut dir_base[(start_slot_idx + rev_i) * 32..(start_slot_idx + rev_i + 1) * 32];
        slot.fill(0xFF);
        slot[0] = if deleted {
            0xE5
        } else if rev_i == 0 {
            0x40 | (lfn_num as u8)
        } else {
            lfn_num as u8
        };
        slot[11] = 0x0F;
        slot[12] = 0;
        slot[13] = checksum;
        slot[26] = 0;
        slot[27] = 0;

        let chunk = &utf16[(lfn_num - 1) * 13..lfn_num * 13];
        for (j, &code) in chunk[0..5].iter().enumerate() {
            slot[1 + j * 2..3 + j * 2].copy_from_slice(&code.to_le_bytes());
        }
        for (j, &code) in chunk[5..11].iter().enumerate() {
            slot[14 + j * 2..16 + j * 2].copy_from_slice(&code.to_le_bytes());
        }
        for (j, &code) in chunk[11..13].iter().enumerate() {
            slot[28 + j * 2..30 + j * 2].copy_from_slice(&code.to_le_bytes());
        }
    }
    start_slot_idx + num_slots
}

// --- 构造标准测试 NTFS 分区（含 USA Fixup、$MFT、$FILE_NAME、$STANDARD_INFORMATION、$DATA 与 ADS） ---
fn apply_ntfs_usa_fixup(record: &mut [u8], usn: u16) {
    let usa_off = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([record[6], record[7]]) as usize;
    record[usa_off..usa_off + 2].copy_from_slice(&usn.to_le_bytes());
    for s in 1..usa_cnt {
        let sec_end = s * 512 - 2;
        let orig = [record[sec_end], record[sec_end + 1]];
        record[usa_off + s * 2..usa_off + s * 2 + 2].copy_from_slice(&orig);
        record[sec_end..sec_end + 2].copy_from_slice(&usn.to_le_bytes());
    }
}

fn make_non_resident_run(lcn: u64, cluster_count: u64) -> Vec<u8> {
    // 紧凑小端整数编码 Data Run: header=(offset_len<<4)|len_len
    let len_bytes = cluster_count.to_le_bytes();
    let len_len = (1..=8).rev().find(|&i| len_bytes[i - 1] != 0).unwrap_or(1);
    let off_bytes = lcn.to_le_bytes();
    let off_len = (1..=8).rev().find(|&i| off_bytes[i - 1] != 0).unwrap_or(1);
    let mut run = vec![((off_len as u8) << 4) | (len_len as u8)];
    run.extend_from_slice(&len_bytes[..len_len]);
    run.extend_from_slice(&off_bytes[..off_len]);
    run.push(0x00); // terminator
    run
}

fn push_resident_attr(rec: &mut Vec<u8>, ty: u32, name: Option<&str>, instance: u16, value: &[u8]) {
    let name_u16: Vec<u16> = name.map(|n| n.encode_utf16().collect()).unwrap_or_default();
    let name_len = name_u16.len();
    let name_bytes_len = name_len * 2;
    let name_off = 24usize;
    let val_off = ((name_off + name_bytes_len) + 7) & !7;
    let total_len = ((val_off + value.len()) + 7) & !7;

    let start = rec.len();
    rec.resize(start + total_len, 0);
    let a = &mut rec[start..start + total_len];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    a[8] = 0; // resident
    a[9] = name_len as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[14..16].copy_from_slice(&instance.to_le_bytes());
    a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
    for (i, ch) in name_u16.iter().enumerate() {
        a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    a[val_off..val_off + value.len()].copy_from_slice(value);
}

fn push_non_resident_attr(
    rec: &mut Vec<u8>,
    ty: u32,
    name: Option<&str>,
    instance: u16,
    lcn: u64,
    clusters: u64,
    real_size: u64,
    cluster_size: u64,
) {
    let name_u16: Vec<u16> = name.map(|n| n.encode_utf16().collect()).unwrap_or_default();
    let name_len = name_u16.len();
    let runs = make_non_resident_run(lcn, clusters);
    let name_off = 64usize;
    let run_off = ((name_off + name_len * 2) + 7) & !7;
    let total_len = ((run_off + runs.len()) + 7) & !7;

    let start = rec.len();
    rec.resize(start + total_len, 0);
    let a = &mut rec[start..start + total_len];
    a[0..4].copy_from_slice(&ty.to_le_bytes());
    a[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    a[8] = 1; // non-resident
    a[9] = name_len as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[14..16].copy_from_slice(&instance.to_le_bytes());
    // Lowest VCN = 0, Highest VCN = clusters - 1
    a[16..24].copy_from_slice(&0u64.to_le_bytes());
    a[24..32].copy_from_slice(&(clusters.saturating_sub(1)).to_le_bytes());
    a[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
    a[40..48].copy_from_slice(&(clusters * cluster_size).to_le_bytes());
    a[48..56].copy_from_slice(&real_size.to_le_bytes());
    a[56..64].copy_from_slice(&real_size.to_le_bytes());
    for (i, ch) in name_u16.iter().enumerate() {
        a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    a[run_off..run_off + runs.len()].copy_from_slice(&runs);
}

fn make_ntfs_std_info(file_attrs: u32) -> Vec<u8> {
    let mut v = vec![0u8; 48];
    // 2026-11-16 08:30:00 UTC in NT 100ns ticks
    let nt_time: u64 = (1_794_817_800u64 + 11_644_473_600u64) * 10_000_000u64;
    v[0..8].copy_from_slice(&nt_time.to_le_bytes());
    v[8..16].copy_from_slice(&nt_time.to_le_bytes());
    v[16..24].copy_from_slice(&nt_time.to_le_bytes());
    v[24..32].copy_from_slice(&nt_time.to_le_bytes());
    v[32..36].copy_from_slice(&file_attrs.to_le_bytes());
    v
}

fn make_ntfs_filename_val(parent_rec: u64, name: &str, file_attrs: u32, size: u64) -> Vec<u8> {
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    let mut v = vec![0u8; 66 + name_u16.len() * 2];
    let parent_ref = parent_rec | (1u64 << 48); // seq = 1
    v[0..8].copy_from_slice(&parent_ref.to_le_bytes());
    let nt_time: u64 = (1_794_817_800u64 + 11_644_473_600u64) * 10_000_000u64;
    v[8..16].copy_from_slice(&nt_time.to_le_bytes());
    v[16..24].copy_from_slice(&nt_time.to_le_bytes());
    v[24..32].copy_from_slice(&nt_time.to_le_bytes());
    v[32..40].copy_from_slice(&nt_time.to_le_bytes());
    v[40..48].copy_from_slice(&size.to_le_bytes());
    v[48..56].copy_from_slice(&size.to_le_bytes());
    v[56..60].copy_from_slice(&file_attrs.to_le_bytes());
    v[64] = name_u16.len() as u8;
    v[65] = 1; // Win32 namespace
    for (i, ch) in name_u16.iter().enumerate() {
        v[66 + i * 2..68 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }
    v
}

fn build_mft_record(
    flags: u16,
    std_attrs: u32,
    parent_rec: u64,
    name: &str,
    data_streams: &[(&str, Option<&[u8]>, Option<(u64, u64, u64)>)],
) -> [u8; 1024] {
    let mut rec = Vec::with_capacity(1024);
    rec.resize(56, 0);
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count (header + 2 sectors)
    rec[16..18].copy_from_slice(&1u16.to_le_bytes()); // seq number
    rec[18..20].copy_from_slice(&1u16.to_le_bytes()); // hard link count
    rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr offset
    rec[22..24].copy_from_slice(&flags.to_le_bytes());
    rec[28..32].copy_from_slice(&1024u32.to_le_bytes()); // allocated size
    rec[40..42].copy_from_slice(&10u16.to_le_bytes()); // next attr instance

    let fn_attrs = if (flags & 0x0002) != 0 {
        std_attrs | 0x1000_0000
    } else {
        std_attrs
    };
    let main_size = data_streams
        .first()
        .map(|(_, res, nr)| {
            res.map(|b| b.len() as u64)
                .or_else(|| nr.map(|x| x.2))
                .unwrap_or(0)
        })
        .unwrap_or(0);

    let mut inst = 1u16;
    push_resident_attr(&mut rec, 0x10, None, inst, &make_ntfs_std_info(std_attrs));
    inst += 1;
    push_resident_attr(
        &mut rec,
        0x30,
        None,
        inst,
        &make_ntfs_filename_val(parent_rec, name, fn_attrs, main_size),
    );
    inst += 1;

    for (sname, resident_opt, nonresident_opt) in data_streams {
        let sname_opt = if sname.is_empty() { None } else { Some(*sname) };
        if let Some(bytes) = resident_opt {
            push_resident_attr(&mut rec, 0x80, sname_opt, inst, bytes);
            inst += 1;
        } else if let Some((lcn, clusters, real_size)) = nonresident_opt {
            push_non_resident_attr(&mut rec, 0x80, sname_opt, inst, *lcn, *clusters, *real_size, 4096);
            inst += 1;
        }
    }

    rec.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let data_size = rec.len() as u32;
    rec.resize(1024, 0);
    rec[24..28].copy_from_slice(&data_size.to_le_bytes());
    let mut out = [0u8; 1024];
    out.copy_from_slice(&rec[..1024]);
    apply_ntfs_usa_fixup(&mut out, 1);
    out
}

fn build_synthetic_jpeg_with_exif_gps() -> Vec<u8> {
    // 构造标准 JPEG + APP1 EXIF (Little Endian TIFF) 含 GPS 经纬度 30°39'31"N, 104°03'53.5"E
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II");
    tiff.extend_from_slice(&42u16.to_le_bytes());
    tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset = 8

    // IFD0 at offset 8: 1 entry (GPSInfoIFDPointer 0x8825 -> offset 26)
    tiff.extend_from_slice(&1u16.to_le_bytes());
    tiff.extend_from_slice(&0x8825u16.to_le_bytes());
    tiff.extend_from_slice(&4u16.to_le_bytes()); // LONG
    tiff.extend_from_slice(&1u32.to_le_bytes());
    tiff.extend_from_slice(&26u32.to_le_bytes()); // GPS IFD offset
    tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0
    assert_eq!(tiff.len(), 26);

    // GPS IFD at offset 26: 4 entries -> 2 + 4*12 + 4 = 54 bytes (ends at 80)
    let val_base = 26u32 + 54u32; // = 80
    tiff.extend_from_slice(&4u16.to_le_bytes());
    // Entry 1: GPSLatitudeRef (0x0001, ASCII, 2, "N\0")
    tiff.extend_from_slice(&1u16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&2u32.to_le_bytes());
    tiff.extend_from_slice(&[b'N', 0, 0, 0]);
    // Entry 2: GPSLatitude (0x0002, RATIONAL, 3, offset=80)
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&5u16.to_le_bytes());
    tiff.extend_from_slice(&3u32.to_le_bytes());
    tiff.extend_from_slice(&val_base.to_le_bytes());
    // Entry 3: GPSLongitudeRef (0x0003, ASCII, 2, "E\0")
    tiff.extend_from_slice(&3u16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&2u32.to_le_bytes());
    tiff.extend_from_slice(&[b'E', 0, 0, 0]);
    // Entry 4: GPSLongitude (0x0004, RATIONAL, 3, offset=104)
    tiff.extend_from_slice(&4u16.to_le_bytes());
    tiff.extend_from_slice(&5u16.to_le_bytes());
    tiff.extend_from_slice(&3u32.to_le_bytes());
    tiff.extend_from_slice(&(val_base + 24).to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes());

    // Latitude rationals (30/1, 39/1, 31/1)
    for (num, den) in [(30u32, 1u32), (39, 1), (31, 1)] {
        tiff.extend_from_slice(&num.to_le_bytes());
        tiff.extend_from_slice(&den.to_le_bytes());
    }
    // Longitude rationals (104/1, 3/1, 535/10)
    for (num, den) in [(104u32, 1u32), (3, 1), (535, 10)] {
        tiff.extend_from_slice(&num.to_le_bytes());
        tiff.extend_from_slice(&den.to_le_bytes());
    }

    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    let app1_len = (2 + 6 + tiff.len()) as u16;
    jpeg.extend_from_slice(&app1_len.to_be_bytes());
    jpeg.extend_from_slice(b"Exif\0\0");
    jpeg.extend_from_slice(&tiff);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    jpeg
}

fn write_ntfs_volume(
    part: &mut [u8],
    records: &[(u64, [u8; 1024])],
    cluster_payloads: &[(u64, &[u8])],
) {
    let cluster_size = 4096usize; // 8 sectors * 512
    let total_sectors = (part.len() / 512) as u64;
    let mft_lcn = 4u64;
    let mft_mirr_lcn = 20u64;

    // NTFS DBR at sector 0 of partition
    let dbr = &mut part[0..512];
    dbr[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    dbr[3..11].copy_from_slice(b"NTFS    ");
    dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    dbr[13] = 8; // 8 sectors/cluster = 4096B
    dbr[21] = 0xF8;
    dbr[40..48].copy_from_slice(&total_sectors.to_le_bytes());
    dbr[48..56].copy_from_slice(&mft_lcn.to_le_bytes());
    dbr[56..64].copy_from_slice(&mft_mirr_lcn.to_le_bytes());
    dbr[64] = (-10i8) as u8; // 1024B MFT record
    dbr[510] = 0x55;
    dbr[511] = 0xAA;

    let max_rec = records.iter().map(|r| r.0).max().unwrap_or(16).max(16);
    let mft_len = (max_rec + 1) * 1024;
    let mft_clusters = (mft_len + cluster_size as u64 - 1) / (cluster_size as u64);
    let mft_rec0 = build_mft_record(
        0x0001,
        0x06,
        5,
        "$MFT",
        &[("", None, Some((mft_lcn, mft_clusters as u64, mft_len as u64)))],
    );

    let mft_base = (mft_lcn as usize) * cluster_size;
    part[mft_base..mft_base + 1024].copy_from_slice(&mft_rec0);
    for (rec_num, rec_bytes) in records {
        let off = mft_base + (*rec_num as usize) * 1024;
        part[off..off + 1024].copy_from_slice(rec_bytes);
    }

    for (lcn, data) in cluster_payloads {
        let off = (*lcn as usize) * cluster_size;
        part[off..off + data.len()].copy_from_slice(data);
    }
}

fn adler32_ewf(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn make_ewf_section_desc(ty: &str, next_offset: u64, size: u64) -> [u8; 76] {
    let mut sec = [0u8; 76];
    let tb = ty.as_bytes();
    sec[0..tb.len().min(16)].copy_from_slice(&tb[..tb.len().min(16)]);
    sec[16..24].copy_from_slice(&next_offset.to_le_bytes());
    sec[24..32].copy_from_slice(&size.to_le_bytes());
    let crc = adler32_ewf(&sec[0..72]);
    sec[72..76].copy_from_slice(&crc.to_le_bytes());
    sec
}

/// 生成真实有效的 zlib 压缩单段 EWF v1 (.E01) 取证容器，内嵌全盘 MD5
fn build_valid_e01(raw_disk: &[u8]) -> Vec<u8> {
    let chunk_size = 32768usize;
    let sectors_per_chunk = 64u32;
    let total_sectors = (raw_disk.len() / 512) as u32;
    let chunk_count = (raw_disk.len() + chunk_size - 1) / chunk_size;

    let mut e01 = Vec::new();
    // EVF File Header (13 bytes)
    e01.extend_from_slice(b"EVF\x09\x0d\x0a\xff\x00");
    e01.push(0x01);
    e01.extend_from_slice(&1u16.to_le_bytes());
    e01.extend_from_slice(&0u16.to_le_bytes());

    // 1. header section (minimal zlib-compressed EnCase header text)
    let mut enc_hdr = ZlibEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut enc_hdr, b"1\nmain\nc\tn\ta\te\tt\n\n").unwrap();
    let hdr_z = enc_hdr.finish().unwrap();
    let hdr_off = e01.len() as u64;
    let hdr_next = hdr_off + 76 + hdr_z.len() as u64;
    e01.extend_from_slice(&make_ewf_section_desc("header", hdr_next, 76 + hdr_z.len() as u64));
    e01.extend_from_slice(&hdr_z);

    // 2. volume section (76 + 1052 bytes)
    let vol_off = e01.len() as u64;
    let vol_next = vol_off + 76 + 1052;
    e01.extend_from_slice(&make_ewf_section_desc("volume", vol_next, 76 + 1052));
    let mut vol = [0u8; 1052];
    vol[0] = 1;
    vol[4..8].copy_from_slice(&(chunk_count as u32).to_le_bytes());
    vol[8..12].copy_from_slice(&sectors_per_chunk.to_le_bytes());
    vol[12..16].copy_from_slice(&512u32.to_le_bytes());
    vol[16..20].copy_from_slice(&total_sectors.to_le_bytes());
    let vol_crc = adler32_ewf(&vol[0..1048]);
    vol[1048..1052].copy_from_slice(&vol_crc.to_le_bytes());
    e01.extend_from_slice(&vol);

    // 3. sectors section (compressed chunks)
    let sectors_sec_off = e01.len() as u64;
    e01.extend_from_slice(&[0u8; 76]); // placeholder
    let mut chunk_offsets = Vec::with_capacity(chunk_count);
    for idx in 0..chunk_count {
        let start = idx * chunk_size;
        let end = (start + chunk_size).min(raw_disk.len());
        let mut block = vec![0u8; chunk_size];
        block[..end - start].copy_from_slice(&raw_disk[start..end]);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut enc, &block).unwrap();
        let compressed = enc.finish().unwrap();

        let off = e01.len() as u64;
        chunk_offsets.push((off as u32) | 0x8000_0000);
        e01.extend_from_slice(&compressed);
    }
    let table_off = e01.len() as u64;
    let sectors_desc = make_ewf_section_desc("sectors", table_off, table_off - sectors_sec_off);
    e01[sectors_sec_off as usize..sectors_sec_off as usize + 76].copy_from_slice(&sectors_desc);

    // 4. table section (24-byte TableHeader + entries + 4-byte footer CRC)
    let table_body_len = 24 + chunk_count * 4 + 4;
    let hash_off = table_off + 76 + table_body_len as u64;
    e01.extend_from_slice(&make_ewf_section_desc("table", hash_off, 76 + table_body_len as u64));

    let mut thdr = [0u8; 24];
    thdr[0..4].copy_from_slice(&(chunk_count as u32).to_le_bytes());
    let thdr_crc = adler32_ewf(&thdr[0..20]);
    thdr[20..24].copy_from_slice(&thdr_crc.to_le_bytes());
    e01.extend_from_slice(&thdr);

    let mut entries_raw = Vec::with_capacity(chunk_count * 4);
    for co in &chunk_offsets {
        entries_raw.extend_from_slice(&co.to_le_bytes());
    }
    let entries_crc = adler32_ewf(&entries_raw);
    e01.extend_from_slice(&entries_raw);
    e01.extend_from_slice(&entries_crc.to_le_bytes());

    // 5. hash section (76 + 36 bytes: 16B MD5 + 16B padding + 4B Adler32)
    let done_off = hash_off + 76 + 36;
    e01.extend_from_slice(&make_ewf_section_desc("hash", done_off, 76 + 36));
    let mut hash_body = [0u8; 36];
    let md5_val = Md5::digest(raw_disk);
    hash_body[0..16].copy_from_slice(&md5_val);
    let hash_crc = adler32_ewf(&hash_body[0..32]);
    hash_body[32..36].copy_from_slice(&hash_crc.to_le_bytes());
    e01.extend_from_slice(&hash_body);

    // 6. done section (next == self)
    e01.extend_from_slice(&make_ewf_section_desc("done", done_off, 76));
    e01
}

// ============================================================================
// 验收测试套件
// ============================================================================

#[test]
fn test_physical_isolation_and_case_increment() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let c1 = create_case(&ws, "涉案移动存储介质", "徐海洋").unwrap();
    let c2 = create_case(&ws, "现场扣押U盘", "徐海洋").unwrap();
    assert_eq!(c1.case_id, "001");
    assert_eq!(c2.case_id, "002");
    assert!(Path::new(&c1.case_dir).join("exports").is_dir());
    assert!(Path::new(&c1.case_dir).join("reports").is_dir());

    // 在案件目录内部放置镜像，必须触发物理隔离拦截与 BLOCKED 审计日志
    let inside_img = Path::new(&c1.case_dir).join("exports").join("inside.dd");
    fs::write(&inside_img, vec![0u8; 4096]).unwrap();

    let err = load_and_analyze_evidence(Path::new(&c1.case_dir), &inside_img, None, |_, _| {})
        .unwrap_err();
    assert!(err.contains("物理隔离"));

    let logs = read_logs_desc(Path::new(&c1.case_dir)).unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == "ISOLATION_BLOCK" && l.status == "BLOCKED"));

    // 检索与时间筛选验证
    let filtered = list_cases(&ws, "近 3 天", "扣押U盘");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].case_name, c2.case_name);
}

#[test]
fn test_specimen_1_drf2024_vhd_ntfs_anomalies_and_iocs() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let case_meta = create_case(&ws, "DRF2024检材", "徐海洋").unwrap();

    // 构造 2 MB Fixed VHD，#63 分区为 NTFS，0 号扇区 0x1FE 抹除为 00 00
    let disk_sectors = 4096usize;
    let mut disk = vec![0u8; disk_sectors * 512];
    write_mbr(&mut disk, 63, (disk_sectors - 63) as u32, 0x07, true);

    let ioc_payload = b"ip=192.168.56.102:2121\nmail=sandao_ops@163.com\nurl=https://clear-node.example.cn/bill\nphone=13880425021\ncard=6222021900047712880\nftp_login=backup:Sd#88201\n";
    let mut ole2_fake = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0, 0, 0, 0, 0, 0, 0];
    ole2_fake.extend_from_slice(b"OLE2-DOC-HEADER");
    let gps_jpg = build_synthetic_jpeg_with_exif_gps();

    let rec5_root = build_mft_record(0x0003, 0x10, 5, ".", &[]);
    let rec16_dir = build_mft_record(0x0003, 0x10, 5, "evidence", &[]);
    let rec17_ioc = build_mft_record(0x0001, 0x20, 16, "clues.txt", &[("", Some(ioc_payload), None)]);
    let rec18_hidden = build_mft_record(0x0001, 0x02, 16, "hidden.ini", &[("", Some(b"pwd=Winter2021!"), None)]);
    let rec19_deleted = build_mft_record(0x0000, 0x20, 16, "deleted_note.txt", &[("", Some(b"deleted secret=Root#2026"), None)]);
    let rec20_ads = build_mft_record(
        0x0001,
        0x20,
        16,
        "cover.txt",
        &[
            ("", Some(b"normal cover text"), None),
            ("secret.txt", Some(b"token=ADS_9981\n10.10.24.88"), None),
        ],
    );
    let rec21_fake_jpg = build_mft_record(0x0001, 0x20, 16, "fake_photo.jpg", &[("", Some(&ole2_fake), None)]);
    let rec22_gps_jpg = build_mft_record(0x0001, 0x20, 16, "scene_gps.jpg", &[("", Some(&gps_jpg), None)]);

    let part_start = 63 * 512;
    write_ntfs_volume(
        &mut disk[part_start..],
        &[
            (5, rec5_root),
            (16, rec16_dir),
            (17, rec17_ioc),
            (18, rec18_hidden),
            (19, rec19_deleted),
            (20, rec20_ads),
            (21, rec21_fake_jpg),
            (22, rec22_gps_jpg),
        ],
        &[],
    );

    let vhd_path = tmp.path().join("DRF2024.vhd");
    fs::write(&vhd_path, wrap_fixed_vhd(&disk)).unwrap();

    let (vol, files) =
        load_and_analyze_evidence(Path::new(&case_meta.case_dir), &vhd_path, None, |_, _| {})
            .unwrap();

    assert!(vol.sector0_sig_wiped);
    assert!(vol.has_boot_anomaly);
    assert_eq!(vol.active_dbr_sector, 63);
    assert_eq!(vol.container.format_name, "Fixed VHD");

    assert!(files.iter().any(|f| f.is_deleted && f.name == "deleted_note.txt"));
    assert!(files.iter().any(|f| f.is_hidden && f.name == "hidden.ini"));
    let ads_file = files
        .iter()
        .find(|f| f.is_ads && f.path.ends_with("cover.txt:secret.txt"))
        .expect("应检出 NTFS ADS 流 cover.txt:secret.txt");
    let stream = open_image_stream(&vhd_path).unwrap();
    let ads_export = export_entry_copy(
        stream.as_ref(),
        vol.bpb.as_ref().unwrap(),
        ads_file,
        Path::new(&case_meta.case_dir),
        &case_meta.actor,
    )
    .unwrap();
    assert!(fs::read_to_string(&ads_export.export_abs_path)
        .unwrap()
        .contains("token=ADS_9981"));

    assert!(files.iter().any(|f| f.sig_mismatch && f.name == "fake_photo.jpg"));

    let gps_file = files.iter().find(|f| f.name == "scene_gps.jpg").unwrap();
    let gps = gps_file.exif_gps.as_ref().expect("应解析出 EXIF GPS 经纬度");
    assert!(gps.contains("30.658611") && gps.contains("104.064"));

    let clues_file = files.iter().find(|f| f.name == "clues.txt").unwrap();
    let cats: Vec<&str> = clues_file.iocs.iter().map(|c| c.category.as_str()).collect();
    for expected in ["IP", "邮箱", "URL", "手机号", "银行卡", "凭据"] {
        assert!(cats.contains(&expected), "缺少敏感正则类别: {expected}");
    }
}

#[test]
fn test_specimen_2_suspectdata_dd_fat16_deleted_csv_and_tags() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let case_meta = create_case(&ws, "SuspectData检材", "徐海洋").unwrap();

    let mut disk = vec![0u8; 4096 * 512];
    let (fat1, fat2, fdt, data_start) = write_fat16_volume(&mut disk, 0, 4096, 8, 512);
    assert_eq!(fat1, 1);
    assert_eq!(fat2, 9);
    assert_eq!(fdt, 17);
    assert_eq!(data_start, 49);

    // 写入 0xE5 已删除 CSV（位于集群 #2）
    let csv_bytes = "姓名,账号,内网IP,站点\n张三,zhangsan,10.10.24.88,scanme.example.org\n".as_bytes();
    let c2_off = data_start * 512;
    disk[c2_off..c2_off + csv_bytes.len()].copy_from_slice(csv_bytes);

    let fdt_off = fdt * 512;
    write_fat_dir_sfn(
        &mut disk[fdt_off..fdt_off + 32],
        b"RECORDS CSV",
        0x20,
        2,
        csv_bytes.len() as u32,
        true,
    );

    let dd_path = tmp.path().join("SuspectData.dd");
    fs::write(&dd_path, &disk).unwrap();

    let (vol, files) =
        load_and_analyze_evidence(Path::new(&case_meta.case_dir), &dd_path, None, |_, _| {})
            .unwrap();
    let bpb = vol.bpb.as_ref().unwrap();
    assert_eq!(bpb.fat1_sector, Some(1));
    assert_eq!(bpb.fat2_sector, Some(9));
    assert_eq!(bpb.fdt_sector, Some(17));
    assert_eq!(bpb.data_start_sector, Some(49));
    assert!(!vol.has_boot_anomaly);

    let del_csv = files.iter().find(|f| f.is_deleted).unwrap();
    assert!(del_csv.strings_preview.contains("张三"));
    assert!(del_csv.searchable_text.contains("scanme.example.org"));

    // 三级打标并验证持久化
    update_manifest_tag(Path::new(&case_meta.case_dir), del_csv.id, EvidenceTag::Notable).unwrap();
    let reloaded = load_manifest(Path::new(&case_meta.case_dir)).unwrap().unwrap();
    assert_eq!(reloaded.files[0].tag, EvidenceTag::Notable);
}

#[test]
fn test_specimen_3_format1_vhd_fat16_lfn_shift_delete() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let case_meta = create_case(&ws, "Format1检材", "徐海洋").unwrap();

    let mut disk = vec![0u8; 4096 * 512];
    write_mbr(&mut disk, 63, 4000, 0x06, false);
    let (_fat1, _fat2, fdt, data_start) = write_fat16_volume(&mut disk, 63, 4000, 8, 512);

    let long_name = "机密转账计划与内部账号清单.txt";
    let sfn11 = *b"SECRET~1TXT";
    let csum = sfn_checksum_test(&sfn11);
    let content = "机密转账计划：请于明日 09:00 向 6222021900047712880 划转，联系 13880425021。".as_bytes();

    // Cluster 5 -> DataStart + (5 - 2) * 4 = DataStart + 12
    let target_sector = data_start + (5 - 2) * 4;
    let data_off = target_sector * 512;
    disk[data_off..data_off + content.len()].copy_from_slice(content);

    // Shift+Delete：LFN 槽位与 SFN 槽位均标记 0xE5，且 FAT[5] 保持 0x0000
    let fdt_off = fdt * 512;
    let next_slot = write_fat_lfn_slots(&mut disk[fdt_off..fdt_off + 512], 0, long_name, csum, true);
    write_fat_dir_sfn(
        &mut disk[fdt_off + next_slot * 32..fdt_off + (next_slot + 1) * 32],
        &sfn11,
        0x20,
        5,
        content.len() as u32,
        true,
    );

    let vhd_path = tmp.path().join("Format-1.vhd");
    fs::write(&vhd_path, wrap_fixed_vhd(&disk)).unwrap();

    let (vol, files) =
        load_and_analyze_evidence(Path::new(&case_meta.case_dir), &vhd_path, None, |_, _| {})
            .unwrap();
    let bpb = vol.bpb.unwrap();
    assert_eq!(bpb.cluster_to_sector(5), Some(target_sector as u64));

    let recovered = files
        .iter()
        .find(|f| f.name == long_name)
        .expect("应无损恢复被 Shift+Delete 删除的中文 LFN 长文件名");
    assert!(recovered.is_deleted);
    assert_eq!(recovered.first_sector, Some(target_sector as u64));
    assert!(recovered.strings_preview.contains("机密转账计划"));
    assert_eq!(recovered.iocs.len(), 2); // 银行卡 + 手机号
}

#[test]
fn test_specimen_4_format2_vhd_empty_formatted_and_backup_dbr_relocate() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let case_meta = create_case(&ws, "Format2检材", "徐海洋").unwrap();

    let mut disk = vec![0u8; 4096 * 512];
    write_mbr(&mut disk, 63, 4000, 0x06, false);
    // #63 为格式化后 FDT 全空卷
    let (_f1, _f2, _empty_fdt, _) = write_fat16_volume(&mut disk, 63, 300, 2, 128);

    // #512 为原分区备份 DBR（含完整原文件）
    let (bf1, _bf2, bfdt, bdata) = write_fat16_volume(&mut disk, 512, 3000, 8, 512);
    disk[bf1 * 512 + 4..bf1 * 512 + 6].copy_from_slice(&0xFFFFu16.to_le_bytes()); // cluster 2 EOF
    let payload = "格式化前完整合同文档与财务密钥 pwd=BeforeFormat#1".as_bytes();
    disk[bdata * 512..bdata * 512 + payload.len()].copy_from_slice(payload);
    let sfn11 = *b"CONTR~1 TXT";
    let cs = sfn_checksum_test(&sfn11);
    let next_s = write_fat_lfn_slots(&mut disk[bfdt * 512..bfdt * 512 + 512], 0, "恢复前重要合同.txt", cs, false);
    write_fat_dir_sfn(
        &mut disk[bfdt * 512 + next_s * 32..bfdt * 512 + (next_s + 1) * 32],
        &sfn11,
        0x20,
        2,
        payload.len() as u32,
        false,
    );

    let vhd_path = tmp.path().join("Format-2.vhd");
    fs::write(&vhd_path, wrap_fixed_vhd(&disk)).unwrap();
    let before_hash = stream_hash_file(&vhd_path, |_, _| {}).unwrap().sha256;

    // 首次加载：#63 为空卷 -> 自动触发引导异常与扫描出 #512 候选 DBR
    let (vol, files) =
        load_and_analyze_evidence(Path::new(&case_meta.case_dir), &vhd_path, None, |_, _| {})
            .unwrap();
    assert!(vol.empty_volume_detected);
    assert!(vol.has_boot_anomaly);
    assert!(files.is_empty());
    assert!(vol.candidate_dbrs.iter().any(|c| c.sector == 512));

    // 在内存中切换虚拟引导扇区至 #512
    let (reloc_vol, reloc_files) =
        relocate_virtual_dbr(Path::new(&case_meta.case_dir), 512).unwrap();
    assert_eq!(reloc_vol.active_dbr_sector, 512);
    assert_eq!(reloc_files.len(), 1);
    assert_eq!(reloc_files[0].name, "恢复前重要合同.txt");
    assert!(reloc_files[0].strings_preview.contains("格式化前完整合同文档"));

    // 确认只读红线：磁盘上的 Format-2.vhd 字节纹丝不动
    let after_hash = stream_hash_file(&vhd_path, |_, _| {}).unwrap().sha256;
    assert_eq!(before_hash, after_hash);

    let logs = read_logs_desc(Path::new(&case_meta.case_dir)).unwrap();
    assert!(logs.iter().any(|l| l.action == "VIRTUAL_DBR_RELOCATE"));
}

#[test]
fn test_specimen_5_evidence_e01_ntfs_evf_md5_and_bash_history() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let case_meta = create_case(&ws, "EvidenceE01检材", "徐海洋").unwrap();

    // 构造含 MBR + NTFS 分区的 1 MB 原始盘，再打包为真实 zlib-compressed .E01
    let mut disk = vec![0u8; 2048 * 512];
    write_mbr(&mut disk, 63, 1985, 0x07, false);

    let bash_hist = b"curl https://clear-node.example.cn/bill\nftp 192.168.56.102\n";
    let cred_txt = b"ftp_login=backup:Sd#88201\nemail=sandao_ops@163.com\n";
    let rec5 = build_mft_record(0x0003, 0x10, 5, ".", &[]);
    let rec16 = build_mft_record(0x0001, 0x20, 5, ".bash_history", &[("", Some(bash_hist), None)]);
    let rec17 = build_mft_record(0x0001, 0x20, 5, "cred.txt", &[("", Some(cred_txt), None)]);
    write_ntfs_volume(&mut disk[63 * 512..], &[(5, rec5), (16, rec16), (17, rec17)], &[]);

    let e01_bytes = build_valid_e01(&disk);
    let e01_path = tmp.path().join("Evidence.E01");
    fs::write(&e01_path, e01_bytes).unwrap();

    let (vol, files) =
        load_and_analyze_evidence(Path::new(&case_meta.case_dir), &e01_path, None, |_, _| {})
            .unwrap();
    assert_eq!(vol.container.format_name, "EWF (.E01)");
    assert_eq!(vol.container.e01_evf_signature.as_deref(), Some("EVF 09 0D 0A FF 00"));
    assert_eq!(vol.container.e01_md5_verified, Some(true));

    assert!(files
        .iter()
        .any(|f| f.name == ".bash_history" && f.iocs.iter().any(|i| i.category == "IP")));
    assert!(files
        .iter()
        .any(|f| f.name == "cred.txt" && f.iocs.iter().any(|i| i.category == "凭据")));
}

#[test]
fn test_export_report_reverify_streaming_and_error_resilience() {
    assert_eq!(STREAM_CHUNK_BYTES, 4 * 1024 * 1024);

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("CASES");
    let mut case_meta = create_case(&ws, "综合报告验收", "徐海洋").unwrap();
    let case_dir = Path::new(&case_meta.case_dir).to_path_buf();

    // 构造超过 4 MB 的镜像以验证跨 4 MB 边界分块流式哈希进度回调
    let mut big_disk = vec![0u8; 5 * 1024 * 1024];
    let big_secs = (big_disk.len() / 512) as u32;
    let (_f1, _f2, fdt, data_start) = write_fat16_volume(&mut big_disk, 0, big_secs, 32, 512);
    let payload = b"audit target content 192.168.56.102:2121";
    big_disk[data_start * 512..data_start * 512 + payload.len()].copy_from_slice(payload);
    write_fat_dir_sfn(&mut big_disk[fdt * 512..fdt * 512 + 32], b"NOTE    TXT", 0x20, 2, payload.len() as u32, false);

    let img_path = tmp.path().join("large_5mb.dd");
    fs::write(&img_path, &big_disk).unwrap();

    let mut progress_steps = Vec::new();
    let (vol, files) =
        load_and_analyze_evidence(&case_dir, &img_path, None, |done, total| {
            progress_steps.push((done, total));
        })
        .unwrap();
    assert!(progress_steps.len() >= 3); // 0 + 4MB + 5MB

    // 二次复核哈希
    case_meta = load_case_meta(&case_dir).unwrap();
    let expected_sha = case_meta.source_image.as_ref().unwrap().initial_sha256.clone();
    let rev = reverify_file_hash(&img_path, &expected_sha, |_, _| {}).unwrap();
    assert!(rev.is_match);

    // 导出文件副本至 exports/ + CSV 清单 + 纯 Markdown 报告（拦截 HTML）
    let stream = open_image_stream(&img_path).unwrap();
    let rec = export_entry_copy(
        stream.as_ref(),
        vol.bpb.as_ref().unwrap(),
        &files[0],
        &case_dir,
        &case_meta.actor,
    )
    .unwrap();
    assert!(Path::new(&rec.export_abs_path).starts_with(case_dir.join("exports")));
    case_meta.exported_files.push(rec);
    save_case_meta(&case_dir, &case_meta).unwrap();

    let csv_path = export_csv_manifest(&case_dir, &case_meta.case_name, &case_meta.actor, &files, None).unwrap();
    assert!(fs::read_to_string(&csv_path).unwrap().contains("文件路径"));

    let logs_desc = read_logs_desc(&case_dir).unwrap();
    assert!(logs_desc.windows(2).all(|w| w[0].seq > w[1].seq));
    assert_eq!(count_logs(&case_dir), logs_desc.len());

    let md = generate_markdown_report(&case_meta, Some(&vol), &files, &logs_desc);
    for section in [
        "一、案件与原始证据固定信息",
        "二、卷结构参数",
        "三、重点与异常证据清单",
        "四、已导出文件副本记录",
        "五、取证审计日志摘要",
        "六、取证人员确认栏",
    ] {
        assert!(md.contains(section), "报告缺少章节: {section}");
    }
    let md_path = export_markdown_report(&case_dir, &case_meta.case_name, &case_meta.actor, &md, None).unwrap();
    assert!(md_path.extension().unwrap() == "md");

    // 禁止 HTML 导出红线校验
    let html_err = export_markdown_report(
        &case_dir,
        &case_meta.case_name,
        &case_meta.actor,
        &md,
        Some(&tmp.path().join("bad.html")),
    )
    .unwrap_err();
    assert!(html_err.contains("禁止导出 HTML"));

    // 异常文件平稳降级校验（零字节、截断 VHD、假 E01、非磁盘二进制）
    let zero_path = tmp.path().join("empty.dd");
    fs::write(&zero_path, b"").unwrap();
    assert!(load_and_analyze_evidence(&case_dir, &zero_path, None, |_, _| {}).is_err());

    let trunc_vhd = tmp.path().join("broken.vhd");
    fs::write(&trunc_vhd, b"conectix_truncated").unwrap();
    assert!(load_and_analyze_evidence(&case_dir, &trunc_vhd, None, |_, _| {}).is_err());

    let bad_e01 = tmp.path().join("fake.E01");
    fs::write(&bad_e01, b"NOT_AN_EWF_IMAGE_1234567890").unwrap();
    assert!(load_and_analyze_evidence(&case_dir, &bad_e01, None, |_, _| {}).is_err());

    let random_png = tmp.path().join("not_a_disk.bin");
    fs::write(&random_png, vec![0x89u8; 4096]).unwrap();
    assert!(load_and_analyze_evidence(&case_dir, &random_png, None, |_, _| {}).is_err());

    // 二进制 Strings/Hex 回退与 IOC 邮箱边界校验
    let (_, has_vis) = extract_strings_4kb(&[0x01, 0x02, 0x80, 0xFF, 0x00, 0x13]);
    assert!(!has_vis);
    let iocs = extract_ioc_clues("contact sandao_ops@163.com and visit https://clear-node.example.cn/bill");
    assert_eq!(iocs.iter().filter(|c| c.category == "邮箱").count(), 1);
    assert_eq!(iocs.iter().filter(|c| c.category == "URL").count(), 1);

    // 银行卡 Luhn 校验负向验证：非 Luhn 号码与全零串必须被严格拒绝
    let bad_cards = extract_ioc_clues("bad=6222021900047712889 zero=0000000000000000 good=6222021900047712880");
    let bank_cards: Vec<&str> = bad_cards
        .iter()
        .filter(|c| c.category == "银行卡")
        .map(|c| c.value.as_str())
        .collect();
    assert_eq!(bank_cards, vec!["6222021900047712880"]);
}

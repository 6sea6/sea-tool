//! General-purpose structured binary extractors for `seatool_read_file_window(mode="extracted_text")`:
//! - SQLite 3 databases (schema, table row counts, bounded sample rows in strict read-only mode)
//! - Windows PE executables (`PE\0\0` headers, sections, `RT_VERSION` `VS_FIXEDFILEINFO`, UTF-16LE `StringFileInfo`)
//! - PCAP network captures (classic libpcap microsec/nanosec, Ethernet/IPv4/TCP/UDP headers & payload preview)
//! - ESP32 partition tables (`0xAA 0x50` at `0x8000` / `0x9000`)

use chrono::DateTime;
use flate2::read::GzDecoder;
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use tempfile::TempDir;

const MAX_EXTRACTED_BYTES: usize = 1024 * 1024;

fn truncate_to_cap(mut s: String, cap: usize) -> String {
    if s.len() <= cap {
        return s;
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str("\n...[truncated]");
    s
}

#[inline]
fn u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

#[inline]
fn u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn format_unix_utc(secs: i64) -> String {
    DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("unix:{secs}"))
}

fn format_unix_ns_utc(secs: i64, nsec: u32) -> String {
    DateTime::from_timestamp(secs, nsec.min(999_999_999))
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S%.6f UTC").to_string())
        .unwrap_or_else(|| format!("unix:{secs}.{nsec:09}"))
}

/// Dispatches structured binary inspection for SQLite 3 (with optional `-wal` replay),
/// BoltDB, PE (`MZ`), PCAP, ESP32 partition tables, and gzip/`gzexe` scripts.
/// Returns `None` when `bytes` does not match any of these formats.
pub fn try_extract_structured_binary(bytes: &[u8], filename_hint: &str) -> Option<String> {
    try_extract_structured_binary_with_wal(bytes, None, filename_hint)
}

/// Dispatches structured binary inspection with an optional SQLite `-wal` sidecar buffer.
pub fn try_extract_structured_binary_with_wal(
    bytes: &[u8],
    wal_bytes: Option<&[u8]>,
    filename_hint: &str,
) -> Option<String> {
    if bytes.starts_with(b"SQLite format 3\0") {
        return inspect_sqlite_bytes_with_wal(bytes, wal_bytes, filename_hint);
    }
    if let Some(bolt_out) = inspect_boltdb_bytes(bytes, filename_hint) {
        return Some(bolt_out);
    }
    if bytes.len() >= 64 && &bytes[0..2] == b"MZ" {
        if let Some(pe_out) = inspect_pe_bytes(bytes) {
            return Some(pe_out);
        }
    }
    if bytes.len() >= 24 {
        let m_le = u32_le(&bytes[0..4]);
        if matches!(m_le, 0xA1B2_C3D4 | 0xD4C3_B2A1 | 0xA1B2_3C4D | 0x4D3C_B2A1) {
            if let Some(pcap_out) = inspect_pcap_bytes(bytes) {
                return Some(pcap_out);
            }
        }
    }
    if let Some(esp_out) = inspect_esp32_partition_table(bytes) {
        return Some(esp_out);
    }
    if let Some(gz_out) = inspect_gzip_or_gzexe_bytes(bytes, filename_hint) {
        return Some(gz_out);
    }
    None
}

fn inspect_gzip_or_gzexe_bytes(bytes: &[u8], filename_hint: &str) -> Option<String> {
    let (gz_off, kind_label) = if bytes.starts_with(&[0x1F, 0x8B, 0x08]) {
        (0usize, "gzip")
    } else if bytes.starts_with(b"#!") {
        let probe_len = bytes.len().min(4096);
        let head_slice = &bytes[..probe_len];
        let gz_pos = head_slice.windows(3).position(|w| w == [0x1F, 0x8B, 0x08])?;
        let preamble = String::from_utf8_lossy(&head_slice[..gz_pos]);
        if !preamble.contains("gzip") && !preamble.contains("gzexe") && !preamble.contains("tail") {
            return None;
        }
        (gz_pos, "gzexe")
    } else {
        return None;
    };

    let mut decoder = GzDecoder::new(&bytes[gz_off..]);
    let mut decompressed = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_EXTRACTED_BYTES.saturating_sub(decompressed.len()));
                decompressed.extend_from_slice(&chunk[..take]);
                if decompressed.len() >= MAX_EXTRACTED_BYTES {
                    break;
                }
            }
            Err(_) => {
                if decompressed.is_empty() {
                    return None;
                }
                break;
            }
        }
    }
    if decompressed.is_empty() {
        return None;
    }

    // Avoid infinite recursion if decompressed payload starts with gzip again
    if !decompressed.starts_with(&[0x1F, 0x8B, 0x08]) {
        if let Some(nested) = try_extract_structured_binary(&decompressed, filename_hint) {
            return Some(format!(
                "=== {kind_label} Decompressed ({filename_hint}, {} B -> {} B) ===\n{nested}",
                bytes.len(),
                decompressed.len()
            ));
        }
    }

    let mut out = format!(
        "=== {kind_label} Decompressed Stream ({filename_hint}, compressed={} B, decompressed={} B) ===\n",
        bytes.len(),
        decompressed.len()
    );
    let non_printable = decompressed
        .iter()
        .take(4096)
        .filter(|&&b| b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t'))
        .count();
    if non_printable * 10 <= decompressed.len().min(4096) {
        out.push_str(&String::from_utf8_lossy(&decompressed));
    } else {
        out.push_str(&format!(
            "[binary payload, head_hex={}]\n",
            hex::encode(&decompressed[..decompressed.len().min(64)])
        ));
    }
    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

fn format_sqlite_cell(v: ValueRef<'_>) -> String {
    match v {
        ValueRef::Null => "NULL".to_string(),
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => format!("{f}"),
        ValueRef::Text(t) => {
            let s = String::from_utf8_lossy(t).replace(['\r', '\n'], " ");
            if s.chars().count() > 160 {
                let head: String = s.chars().take(157).collect();
                format!("{head}...")
            } else {
                s
            }
        }
        ValueRef::Blob(b) => {
            let take = b.len().min(16);
            let h = hex::encode(&b[..take]);
            if b.len() > 16 {
                format!("<blob {}B: {h}...>", b.len())
            } else {
                format!("<blob {}B: {h}>", b.len())
            }
        }
    }
}

fn inspect_sqlite_bytes(bytes: &[u8], filename_hint: &str) -> Option<String> {
    inspect_sqlite_bytes_with_wal(bytes, None, filename_hint)
}

/// Inspects a SQLite 3 database buffer, optionally replaying an isolated `-wal` sidecar copy.
pub fn inspect_sqlite_bytes_with_wal(
    bytes: &[u8],
    wal_bytes: Option<&[u8]>,
    filename_hint: &str,
) -> Option<String> {
    let dir = TempDir::new().ok()?;
    let db_path = dir.path().join("inspect.db");
    let mut wal_merged = false;
    let mut merged_bytes_opt: Option<Vec<u8>> = None;

    let conn = if let Some(wb) = wal_bytes.filter(|w| !w.is_empty()) {
        let wal_path = dir.path().join("inspect.db-wal");
        std::fs::write(&db_path, bytes).ok()?;
        std::fs::write(&wal_path, wb).ok()?;
        if let Ok(rw_conn) = Connection::open(&db_path) {
            if rw_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").is_ok() {
                wal_merged = true;
            }
            let _ = rw_conn.close();
            merged_bytes_opt = std::fs::read(&db_path).ok();
        }
        Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?
    } else {
        // Standalone WAL-mode SQLite databases (header version bytes [18..20] == [2, 2]) fail
        // SQLITE_OPEN_READ_ONLY on Windows when -shm cannot be created; patch to rollback-journal
        // mode [1, 1] inside our isolated temporary copy so existing main-file pages open cleanly.
        if bytes.len() >= 20 && bytes[18] == 2 && bytes[19] == 2 {
            let mut patched = bytes.to_vec();
            patched[18] = 1;
            patched[19] = 1;
            std::fs::write(&db_path, &patched).ok()?;
            merged_bytes_opt = Some(patched);
        } else {
            std::fs::write(&db_path, bytes).ok()?;
        }
        Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?
    };

    let wal_note = if wal_merged {
        format!(", +WAL merged ({} B)", wal_bytes.map_or(0, |w| w.len()))
    } else {
        String::new()
    };
    let mut out = format!(
        "=== SQLite 3 Database ({}, {} B{}) ===\n",
        filename_hint,
        bytes.len(),
        wal_note
    );
    if let (Ok(ps), Ok(enc)) = (
        conn.query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0)),
        conn.query_row("PRAGMA encoding", [], |r| r.get::<_, String>(0)),
    ) {
        out.push_str(&format!("page_size={ps} | encoding={enc}\n"));
    }

    let mut schema_stmt = conn
        .prepare(
            "SELECT type, name, sql FROM sqlite_master
             WHERE name NOT LIKE 'sqlite_autoindex_%'
             ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'view' THEN 1 ELSE 2 END, name ASC",
        )
        .ok()?;
    let items: Vec<(String, String, Option<String>)> = schema_stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .ok()?
        .filter_map(Result::ok)
        .collect();

    let tables: Vec<String> = items
        .iter()
        .filter(|(t, _, _)| t == "table" || t == "view")
        .map(|(_, n, _)| n.clone())
        .collect();

    out.push_str(&format!("\n-- Schema ({} objects) --\n", items.len()));
    for (tp, name, sql_opt) in &items {
        let ddl = sql_opt
            .as_deref()
            .unwrap_or("")
            .replace(['\r', '\n'], " ");
        out.push_str(&format!("[{tp}] {name}: {ddl}\n"));
    }

    for tbl in tables.into_iter().take(24) {
        if out.len() >= MAX_EXTRACTED_BYTES {
            break;
        }
        let quoted = format!("\"{}\"", tbl.replace('"', "\"\""));
        let count_str = conn
            .query_row(&format!("SELECT COUNT(*) FROM {quoted}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .map(|c| c.to_string())
            .unwrap_or_else(|_| "?".to_string());
        out.push_str(&format!("\n-- Table `{tbl}` (rows={count_str}) --\n"));

        let Ok(mut qstmt) = conn.prepare(&format!("SELECT * FROM {quoted} LIMIT 25")) else {
            continue;
        };
        let col_names: Vec<String> = qstmt
            .column_names()
            .map(str::to_string)
            .collect();
        let col_cnt = col_names.len();
        out.push_str(&format!("columns: {}\n", col_names.join(" | ")));
        if let Ok(mut rows) = qstmt.query([]) {
            let mut ridx = 0usize;
            while let Ok(Some(row)) = rows.next() {
                ridx += 1;
                let vals: Vec<String> = (0..col_cnt)
                    .map(|c| {
                        row.get_ref(c)
                            .map(format_sqlite_cell)
                            .unwrap_or_else(|_| "<err>".to_string())
                    })
                    .collect();
                out.push_str(&format!("[{ridx}] {}\n", vals.join(" | ")));
                if out.len() >= MAX_EXTRACTED_BYTES {
                    break;
                }
            }
        };
    }

    let deleted_hits = extract_sqlite_deleted_artifacts(merged_bytes_opt.as_deref().unwrap_or(bytes));
    if !deleted_hits.is_empty() && out.len() < MAX_EXTRACTED_BYTES {
        out.push_str(&format!(
            "\n-- Deleted / Freeblock / Unallocated Artifacts ({} recovered fragments) --\n",
            deleted_hits.len()
        ));
        for (i, frag) in deleted_hits.iter().enumerate() {
            out.push_str(&format!("[del-{}] {frag}\n", i + 1));
            if out.len() >= MAX_EXTRACTED_BYTES {
                break;
            }
        }
    }

    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

fn read_sqlite_varint(buf: &[u8]) -> Option<(i64, usize)> {
    let mut val: u64 = 0;
    for i in 0..9 {
        let b = *buf.get(i)?;
        if i == 8 {
            val = (val << 8) | (b as u64);
            return Some((val as i64, 9));
        }
        val = (val << 7) | ((b & 0x7F) as u64);
        if (b & 0x80) == 0 {
            return Some((val as i64, i + 1));
        }
    }
    None
}

fn try_decode_sqlite_record_payload(payload: &[u8]) -> Option<String> {
    let (hdr_size, mut pos) = read_sqlite_varint(payload)?;
    let hdr_sz = hdr_size as usize;
    if hdr_sz < 2 || hdr_sz > payload.len().min(128) || pos >= hdr_sz {
        return None;
    }
    let mut serials = Vec::new();
    while pos < hdr_sz && serials.len() < 32 {
        let (st, n) = read_sqlite_varint(&payload[pos..hdr_sz])?;
        if n == 0 || st < 0 {
            return None;
        }
        serials.push(st as u64);
        pos += n;
    }
    if pos != hdr_sz || serials.is_empty() {
        return None;
    }
    let mut dpos = hdr_sz;
    let mut cols = Vec::new();
    for st in serials {
        match st {
            0 => cols.push("NULL".to_string()),
            1 if dpos < payload.len() => {
                cols.push((payload[dpos] as i8).to_string());
                dpos += 1;
            }
            2 if dpos + 2 <= payload.len() => {
                cols.push(i16::from_be_bytes([payload[dpos], payload[dpos + 1]]).to_string());
                dpos += 2;
            }
            3 if dpos + 3 <= payload.len() => {
                let raw = ((payload[dpos] as i32) << 16)
                    | ((payload[dpos + 1] as i32) << 8)
                    | (payload[dpos + 2] as i32);
                let signed = if (raw & 0x80_0000) != 0 {
                    raw | !0xFF_FFFF
                } else {
                    raw
                };
                cols.push(signed.to_string());
                dpos += 3;
            }
            4 if dpos + 4 <= payload.len() => {
                cols.push(
                    i32::from_be_bytes([
                        payload[dpos],
                        payload[dpos + 1],
                        payload[dpos + 2],
                        payload[dpos + 3],
                    ])
                    .to_string(),
                );
                dpos += 4;
            }
            6 if dpos + 8 <= payload.len() => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&payload[dpos..dpos + 8]);
                cols.push(i64::from_be_bytes(arr).to_string());
                dpos += 8;
            }
            8 => cols.push("0".to_string()),
            9 => cols.push("1".to_string()),
            s if s >= 12 && s % 2 == 1 => {
                let len = ((s - 13) / 2) as usize;
                if dpos + len > payload.len() {
                    break;
                }
                let txt = String::from_utf8_lossy(&payload[dpos..dpos + len])
                    .replace(['\r', '\n'], " ");
                cols.push(txt);
                dpos += len;
            }
            s if s >= 12 && s % 2 == 0 => {
                let len = ((s - 12) / 2) as usize;
                if dpos + len > payload.len() {
                    break;
                }
                cols.push(format!("<blob {len}B>"));
                dpos += len;
            }
            _ => break,
        }
    }
    if cols.iter().any(|c| c.chars().filter(|ch| ch.is_ascii_alphanumeric()).count() >= 3) {
        Some(cols.join(" | "))
    } else {
        None
    }
}

fn extract_printable_runs_compact(slice: &[u8], min_len: usize) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = Vec::new();
    for &b in slice {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                runs.push(String::from_utf8_lossy(&cur).trim().to_string());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        runs.push(String::from_utf8_lossy(&cur).trim().to_string());
    }
    runs.into_iter().filter(|s| s.len() >= min_len).collect()
}

fn extract_sqlite_deleted_artifacts(bytes: &[u8]) -> Vec<String> {
    if bytes.len() < 100 || !bytes.starts_with(b"SQLite format 3\0") {
        return Vec::new();
    }
    let raw_ps = u16_be(&bytes[16..18]) as usize;
    let page_size = if raw_ps == 1 { 65536 } else { raw_ps };
    if page_size < 512 || !page_size.is_power_of_two() || bytes.len() < page_size {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_frag = |tag: &str, frag: String| {
        let cleaned = frag.trim().to_string();
        if cleaned.len() >= 4 && seen.insert(cleaned.clone()) && out.len() < 128 {
            out.push(format!("{tag}: {cleaned}"));
        }
    };

    let page_count = (bytes.len() / page_size).min(4096);
    for pno in 0..page_count {
        let p = &bytes[pno * page_size..(pno + 1) * page_size];
        let hdr_off = if pno == 0 { 100 } else { 0 };
        if hdr_off + 8 >= p.len() {
            continue;
        }
        // Only inspect B-tree table leaf pages (0x0D) for freeblocks & unallocated gaps
        if p[hdr_off] != 0x0D {
            continue;
        }
        let first_fb = u16_be(&p[hdr_off + 1..hdr_off + 3]) as usize;
        let cell_cnt = u16_be(&p[hdr_off + 3..hdr_off + 5]) as usize;
        let raw_ccs = u16_be(&p[hdr_off + 5..hdr_off + 7]) as usize;
        let cell_content_start = if raw_ccs == 0 { 65536.min(page_size) } else { raw_ccs };

        // 1. Walk freeblock chain on this leaf page
        let mut fb_off = first_fb;
        let mut hops = 0usize;
        let mut visited_fb = BTreeSet::new();
        while fb_off >= hdr_off + 8 && fb_off + 4 <= page_size && hops < 64 && visited_fb.insert(fb_off) {
            hops += 1;
            let next_fb = u16_be(&p[fb_off..fb_off + 2]) as usize;
            let fb_sz = u16_be(&p[fb_off + 2..fb_off + 4]) as usize;
            if fb_sz >= 5 {
                let fb_end = fb_off.saturating_add(fb_sz).min(page_size);
                let body = &p[fb_off + 4..fb_end];
                let mut decoded = None;
                for skip in 0..body.len().min(6) {
                    if let Some(rec) = try_decode_sqlite_record_payload(&body[skip..]) {
                        decoded = Some(rec);
                        break;
                    }
                }
                if let Some(rec) = decoded {
                    push_frag(&format!("p{} freeblock@{}", pno + 1, fb_off), rec);
                } else {
                    let runs = extract_printable_runs_compact(body, 5);
                    if !runs.is_empty() {
                        push_frag(&format!("p{} freeblock@{}", pno + 1, fb_off), runs.join(" ; "));
                    }
                }
            }
            if next_fb == 0 || next_fb <= fb_off {
                break;
            }
            fb_off = next_fb;
        }

        // 2. Inspect unallocated space between pointer array and cell content area
        let ptr_arr_end = hdr_off + 8 + cell_cnt.saturating_mul(2);
        if cell_content_start > ptr_arr_end && cell_content_start <= page_size {
            let gap = &p[ptr_arr_end..cell_content_start];
            let runs = extract_printable_runs_compact(gap, 5);
            for r in runs.into_iter().take(6) {
                push_frag(&format!("p{} unalloc", pno + 1), r);
            }
        }
    }

    // 3. Inspect freelist trunk pages (if present)
    let mut trunk = u32_be(&bytes[32..36]) as usize;
    let mut freelist_pages = 0usize;
    let mut visited_trunk = BTreeSet::new();
    while trunk >= 1 && trunk <= bytes.len() / page_size && freelist_pages < 16 && visited_trunk.insert(trunk) {
        let tp = &bytes[(trunk - 1) * page_size..trunk * page_size];
        let next_trunk = u32_be(&tp[0..4]) as usize;
        let leaf_cnt = (u32_be(&tp[4..8]) as usize).min((page_size - 8) / 4);
        for i in 0..leaf_cnt.min(12) {
            let lp_no = u32_be(&tp[8 + i * 4..12 + i * 4]) as usize;
            if lp_no >= 1 && lp_no <= bytes.len() / page_size {
                freelist_pages += 1;
                let lp = &bytes[(lp_no - 1) * page_size..lp_no * page_size];
                for r in extract_printable_runs_compact(lp, 6).into_iter().take(4) {
                    push_frag(&format!("freelist-p{lp_no}"), r);
                }
            }
        }
        trunk = next_trunk;
    }

    out
}

fn inspect_boltdb_bytes(bytes: &[u8], filename_hint: &str) -> Option<String> {
    const BOLT_MAGIC: u32 = 0xED0C_DAED;
    let mut page_size: Option<usize> = None;
    let mut meta_ver: u32 = 0;
    let mut meta_txid: u64 = 0;
    for ps in [4096usize, 8192, 16384, 65536] {
        for pidx in [0usize, 1usize] {
            let off = pidx * ps;
            if bytes.len() >= off + 48 {
                let flags = u16_le(&bytes[off + 8..off + 10]);
                let magic = u32_le(&bytes[off + 16..off + 20]);
                if (flags & 0x04) != 0 && magic == BOLT_MAGIC {
                    let psz = u32_le(&bytes[off + 24..off + 28]) as usize;
                    if psz >= 512 && psz.is_power_of_two() && bytes.len() >= psz {
                        page_size = Some(psz);
                        meta_ver = u32_le(&bytes[off + 20..off + 24]);
                        if bytes.len() >= off + 56 {
                            meta_txid = u64::from_le_bytes([
                                bytes[off + 48],
                                bytes[off + 49],
                                bytes[off + 50],
                                bytes[off + 51],
                                bytes[off + 52],
                                bytes[off + 53],
                                bytes[off + 54],
                                bytes[off + 55],
                            ]);
                        }
                        break;
                    }
                }
            }
        }
        if page_size.is_some() {
            break;
        }
    }
    let ps = page_size?;
    let total_pages = bytes.len() / ps;
    let mut out = format!(
        "=== BoltDB / bbolt Database ({filename_hint}, {} B) ===\npage_size={ps} | pages={total_pages} | version={meta_ver} | txid={meta_txid}\n\n-- Leaf Entries --\n",
        bytes.len()
    );

    let mut seen_entries = BTreeSet::new();
    let mut count = 0usize;
    for pid in 2..total_pages {
        let p_hdr = &bytes[pid * ps..(pid + 1) * ps];
        let flags = u16_le(&p_hdr[8..10]);
        if (flags & 0x02) == 0 {
            continue;
        }
        let n_elems = u16_le(&p_hdr[10..12]) as usize;
        let overflow = u32_le(&p_hdr[12..16]) as usize;
        let end_page = (pid + 1 + overflow).min(total_pages);
        let p = &bytes[pid * ps..end_page * ps];
        if 16 + n_elems * 16 > p.len() {
            continue;
        }
        for i in 0..n_elems {
            let hdr = &p[16 + i * 16..32 + i * 16];
            let eflags = u32_le(&hdr[0..4]);
            let pos = u32_le(&hdr[4..8]) as usize;
            let ksize = u32_le(&hdr[8..12]) as usize;
            let vsize = u32_le(&hdr[12..16]) as usize;
            let elem_off = 16 + i * 16;
            let kstart = elem_off.saturating_add(pos);
            let vstart = kstart.saturating_add(ksize);
            if ksize == 0 || ksize > 4096 || vstart > p.len() {
                continue;
            }
            let vend = vstart.saturating_add(vsize).min(p.len());
            let key_raw = &p[kstart..vstart];
            let key_str = if key_raw.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                String::from_utf8_lossy(key_raw).to_string()
            } else {
                String::from_utf8(key_raw.to_vec())
                    .ok()
                    .filter(|s| s.chars().all(|c| !c.is_control()))
                    .unwrap_or_else(|| format!("0x{}", hex::encode(&key_raw[..key_raw.len().min(16)])))
            };
            if eflags == 1 {
                // bucket entry
                if seen_entries.insert(format!("B:{key_str}")) {
                    out.push_str(&format!("[bucket] {key_str}\n"));
                    count += 1;
                }
            } else {
                let val_raw = &p[vstart..vend];
                let val_runs = extract_printable_runs_compact(val_raw, 3);
                let val_str = if !val_runs.is_empty() {
                    let joined = val_runs.join(" ");
                    if joined.len() > 600 {
                        let mut end = 600;
                        while end > 0 && !joined.is_char_boundary(end) {
                            end -= 1;
                        }
                        format!("{}...", &joined[..end])
                    } else {
                        joined
                    }
                } else {
                    format!("<bin {vsize}B>")
                };
                if seen_entries.insert(format!("K:{key_str}={val_str}")) {
                    out.push_str(&format!("{key_str} => {val_str}\n"));
                    count += 1;
                }
            }
            if out.len() >= MAX_EXTRACTED_BYTES {
                break;
            }
        }
        if out.len() >= MAX_EXTRACTED_BYTES {
            break;
        }
    }
    out.push_str(&format!("\nTotal unique entries extracted: {count}\n"));
    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

#[derive(Clone, Copy)]
struct PeSection {
    name: [u8; 8],
    vsize: u32,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn rva_to_file_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            let delta = rva - s.va;
            if delta < s.raw_size {
                return Some(s.raw_ptr.saturating_add(delta) as usize);
            }
        }
    }
    None
}

fn collect_rt_version_blobs<'a>(
    bytes: &'a [u8],
    sections: &[PeSection],
    rsrc_base: usize,
    dir_off: usize,
    depth: u8,
    in_rt_version: bool,
    out: &mut Vec<&'a [u8]>,
) {
    if depth > 4 || dir_off + 16 > bytes.len() || out.len() >= 4 {
        return;
    }
    let named = u16_le(&bytes[dir_off + 12..dir_off + 14]) as usize;
    let id_cnt = u16_le(&bytes[dir_off + 14..dir_off + 16]) as usize;
    let total = (named + id_cnt).min(256);
    for i in 0..total {
        let ent_off = dir_off + 16 + i * 8;
        if ent_off + 8 > bytes.len() {
            break;
        }
        let name_or_id = u32_le(&bytes[ent_off..ent_off + 4]);
        let offset_to_data = u32_le(&bytes[ent_off + 4..ent_off + 8]);
        let is_rt_ver = if depth == 0 {
            (name_or_id & 0x8000_0000) == 0 && name_or_id == 16
        } else {
            in_rt_version
        };
        if depth == 0 && !is_rt_ver {
            continue;
        }
        let is_subdir = (offset_to_data & 0x8000_0000) != 0;
        let rel = (offset_to_data & 0x7FFF_FFFF) as usize;
        let child_off = rsrc_base.saturating_add(rel);
        if is_subdir {
            collect_rt_version_blobs(bytes, sections, rsrc_base, child_off, depth + 1, is_rt_ver, out);
        } else if is_rt_ver && child_off + 16 <= bytes.len() {
            let data_rva = u32_le(&bytes[child_off..child_off + 4]);
            let data_sz = u32_le(&bytes[child_off + 4..child_off + 8]) as usize;
            if let Some(foff) = rva_to_file_offset(sections, data_rva) {
                let end = foff.saturating_add(data_sz).min(bytes.len());
                if end > foff {
                    out.push(&bytes[foff..end]);
                }
            }
        }
    }
}

fn read_utf16le_nul(slice: &[u8]) -> String {
    let mut u16s = Vec::new();
    for pair in slice.chunks_exact(2) {
        let v = u16_le(pair);
        if v == 0 {
            break;
        }
        u16s.push(v);
    }
    String::from_utf16_lossy(&u16s)
}

fn parse_version_info_pairs(blob: &[u8]) -> (Option<(String, String)>, BTreeMap<String, String>) {
    let mut fixed = None;
    // VS_FIXEDFILEINFO signature 0xFEEF04BD (little-endian BD 04 EF FE)
    if let Some(pos) = blob.windows(4).position(|w| w == [0xBD, 0x04, 0xEF, 0xFE]) {
        if pos + 52 <= blob.len() {
            let ms = u32_le(&blob[pos + 8..pos + 12]);
            let ls = u32_le(&blob[pos + 12..pos + 16]);
            let pms = u32_le(&blob[pos + 16..pos + 20]);
            let pls = u32_le(&blob[pos + 20..pos + 24]);
            let fv = format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF);
            let pv = format!("{}.{}.{}.{}", pms >> 16, pms & 0xFFFF, pls >> 16, pls & 0xFFFF);
            fixed = Some((fv, pv));
        }
    }

    let mut kv = BTreeMap::new();
    const KEYS: &[&str] = &[
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "LegalCopyright",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ];
    for key in KEYS {
        let mut pat: Vec<u8> = key.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        pat.extend_from_slice(&[0, 0]);
        if let Some(pos) = blob.windows(pat.len()).position(|w| w == pat.as_slice()) {
            let mut val_off = pos + pat.len();
            // DWORD (4-byte) alignment relative to start of blob
            val_off = (val_off + 3) & !3;
            if val_off + 2 <= blob.len() {
                let v = read_utf16le_nul(&blob[val_off..blob.len().min(val_off + 512)]);
                let cleaned = v.trim();
                if !cleaned.is_empty() {
                    kv.insert((*key).to_string(), cleaned.to_string());
                }
            }
        }
    }
    (fixed, kv)
}

fn inspect_pe_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32_le(&bytes[0x3C..0x40]) as usize;
    if e_lfanew + 24 > bytes.len() || &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let machine = u16_le(&bytes[coff..coff + 2]);
    let num_sections = u16_le(&bytes[coff + 2..coff + 4]) as usize;
    let timedatestamp = u32_le(&bytes[coff + 4..coff + 8]);
    let opt_sz = u16_le(&bytes[coff + 16..coff + 18]) as usize;
    let chars = u16_le(&bytes[coff + 18..coff + 20]);

    let opt_off = coff + 20;
    let (magic_str, subsystem, rsrc_dir) = if opt_off + 2 <= bytes.len() && opt_off + opt_sz <= bytes.len() {
        let opt_magic = u16_le(&bytes[opt_off..opt_off + 2]);
        match opt_magic {
            0x010B if opt_sz >= 96 => {
                let sub = u16_le(&bytes[opt_off + 68..opt_off + 70]);
                let dd_off = opt_off + 96;
                let rsrc = if opt_sz >= 96 + 24 {
                    Some((u32_le(&bytes[dd_off + 16..dd_off + 20]), u32_le(&bytes[dd_off + 20..dd_off + 24])))
                } else {
                    None
                };
                ("PE32", sub, rsrc)
            }
            0x020B if opt_sz >= 112 => {
                let sub = u16_le(&bytes[opt_off + 68..opt_off + 70]);
                let dd_off = opt_off + 112;
                let rsrc = if opt_sz >= 112 + 24 {
                    Some((u32_le(&bytes[dd_off + 16..dd_off + 20]), u32_le(&bytes[dd_off + 20..dd_off + 24])))
                } else {
                    None
                };
                ("PE32+", sub, rsrc)
            }
            _ => ("PE", 0, None),
        }
    } else {
        ("PE", 0, None)
    };

    let sec_table_off = opt_off + opt_sz;
    let mut sections = Vec::new();
    for i in 0..num_sections.min(96) {
        let soff = sec_table_off + i * 40;
        if soff + 40 > bytes.len() {
            break;
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&bytes[soff..soff + 8]);
        sections.push(PeSection {
            name,
            vsize: u32_le(&bytes[soff + 8..soff + 12]),
            va: u32_le(&bytes[soff + 12..soff + 16]),
            raw_size: u32_le(&bytes[soff + 16..soff + 20]),
            raw_ptr: u32_le(&bytes[soff + 20..soff + 24]),
        });
    }

    let machine_name = match machine {
        0x014C => "x86 (0x014C)",
        0x8664 => "x64 / AMD64 (0x8664)",
        0xAA64 => "ARM64 (0xAA64)",
        _ => "Unknown",
    };
    let mut out = format!(
        "=== Windows PE Executable ({magic_str}) ===\nMachine: {machine_name} | Sections: {num_sections} | Characteristics: 0x{chars:04X} | Subsystem: {subsystem}\nCompile TimeDateStamp: {} (0x{timedatestamp:08X})\n",
        format_unix_utc(timedatestamp as i64)
    );

    out.push_str("\n-- Sections --\n");
    for s in &sections {
        let n_end = s.name.iter().position(|&b| b == 0).unwrap_or(8);
        let sname = String::from_utf8_lossy(&s.name[..n_end]);
        out.push_str(&format!(
            "{sname:8} VA=0x{:08X} VSize=0x{:08X} RawPtr=0x{:08X} RawSize=0x{:08X}\n",
            s.va, s.vsize, s.raw_ptr, s.raw_size
        ));
    }

    let mut ver_blobs = Vec::new();
    if let Some((rva, sz)) = rsrc_dir {
        if rva != 0 && sz != 0 {
            if let Some(rsrc_off) = rva_to_file_offset(&sections, rva) {
                collect_rt_version_blobs(bytes, &sections, rsrc_off, rsrc_off, 0, false, &mut ver_blobs);
            }
        }
    }
    if ver_blobs.is_empty() {
        // Fallback: scan directly for VS_VERSION_INFO UTF-16LE marker in case .rsrc was relocated
        let marker: Vec<u8> = "VS_VERSION_INFO"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        if let Some(pos) = bytes.windows(marker.len()).position(|w| w == marker.as_slice()) {
            let start = pos.saturating_sub(6);
            let end = (start + 4096).min(bytes.len());
            ver_blobs.push(&bytes[start..end]);
        }
    }

    if let Some(blob) = ver_blobs.first() {
        let (fixed, kv) = parse_version_info_pairs(blob);
        out.push_str("\n-- VS_VERSION_INFO --\n");
        if let Some((fv, pv)) = fixed {
            out.push_str(&format!("VS_FIXEDFILEINFO FileVersion: {fv}\n"));
            out.push_str(&format!("VS_FIXEDFILEINFO ProductVersion: {pv}\n"));
        }
        for (k, v) in kv {
            out.push_str(&format!("{k}: {v}\n"));
        }
    }

    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

fn fmt_mac(b: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn fmt_ipv4(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn inspect_pcap_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 24 {
        return None;
    }
    let magic = u32_le(&bytes[0..4]);
    let (be, nano) = match magic {
        0xA1B2_C3D4 => (false, false),
        0xD4C3_B2A1 => (true, false),
        0xA1B2_3C4D => (false, true),
        0x4D3C_B2A1 => (true, true),
        _ => return None,
    };
    let r16 = |b: &[u8]| if be { u16_be(b) } else { u16_le(b) };
    let r32 = |b: &[u8]| if be { u32_be(b) } else { u32_le(b) };

    let vmaj = r16(&bytes[4..6]);
    let vmin = r16(&bytes[6..8]);
    let snaplen = r32(&bytes[16..20]);
    let linktype = r32(&bytes[20..24]);

    let mut out = format!(
        "=== PCAP Capture (v{vmaj}.{vmin}, {}, snaplen={snaplen}, linktype={linktype}) ===\n",
        if nano { "nanosec" } else { "microsec" }
    );

    let mut pos = 24usize;
    let mut pkt_idx = 0usize;
    while pos + 16 <= bytes.len() && pkt_idx < 100 && out.len() < MAX_EXTRACTED_BYTES {
        let ts_sec = r32(&bytes[pos..pos + 4]) as i64;
        let ts_sub = r32(&bytes[pos + 4..pos + 8]);
        let incl_len = r32(&bytes[pos + 8..pos + 12]) as usize;
        let orig_len = r32(&bytes[pos + 12..pos + 16]) as usize;
        pos += 16;
        if pos + incl_len > bytes.len() {
            break;
        }
        pkt_idx += 1;
        let pkt = &bytes[pos..pos + incl_len];
        pos += incl_len;

        let nsec = if nano { ts_sub } else { ts_sub.saturating_mul(1000) };
        let ts_utc = format_unix_ns_utc(ts_sec, nsec);
        let mut line = format!("\n[pkt #{pkt_idx}] {ts_utc} (epoch={ts_sec}) len={incl_len}/{orig_len}");

        if linktype == 1 && pkt.len() >= 14 {
            let dst_mac = fmt_mac(&pkt[0..6]);
            let src_mac = fmt_mac(&pkt[6..12]);
            let ethertype = u16_be(&pkt[12..14]);
            line.push_str(&format!("\n  Eth: {src_mac} -> {dst_mac} type=0x{ethertype:04x}"));
            if ethertype == 0x0800 && pkt.len() >= 34 {
                let ip = &pkt[14..];
                let ihl = ((ip[0] & 0x0F) as usize) * 4;
                if ihl >= 20 && ip.len() >= ihl {
                    let ip_tot = u16_be(&ip[2..4]) as usize;
                    let proto = ip[9];
                    let ip_csum = u16_be(&ip[10..12]);
                    let src_ip = fmt_ipv4(&ip[12..16]);
                    let dst_ip = fmt_ipv4(&ip[16..20]);
                    line.push_str(&format!(
                        "\n  IPv4: {src_ip} -> {dst_ip} proto={proto} ihl={ihl} tot={ip_tot} hdr_checksum=0x{ip_csum:04x}"
                    ));
                    let l4_end = ip_tot.min(ip.len());
                    if ihl < l4_end {
                        let l4 = &ip[ihl..l4_end];
                        let (l4_desc, payload) = match proto {
                            6 if l4.len() >= 20 => {
                                let sp = u16_be(&l4[0..2]);
                                let dp = u16_be(&l4[2..4]);
                                let doff = (((l4[12] >> 4) as usize) * 4).max(20);
                                let flags = l4[13];
                                let pay = if doff <= l4.len() { &l4[doff..] } else { &[] };
                                (format!("TCP {sp} -> {dp} flags=0x{flags:02x} payload={}B", pay.len()), pay)
                            }
                            17 if l4.len() >= 8 => {
                                let sp = u16_be(&l4[0..2]);
                                let dp = u16_be(&l4[2..4]);
                                let pay = &l4[8..];
                                (format!("UDP {sp} -> {dp} payload={}B", pay.len()), pay)
                            }
                            _ => (format!("Proto({proto}) len={}B", l4.len()), l4),
                        };
                        line.push_str(&format!("\n  {l4_desc}"));
                        if !payload.is_empty() {
                            let htake = payload.len().min(32);
                            line.push_str(&format!("\n  PayloadHex({htake}B): {}", hex::encode(&payload[..htake])));
                            let ptake = payload.len().min(256);
                            let ascii: String = payload[..ptake]
                                .iter()
                                .map(|&b| {
                                    if matches!(b, b'\r' | b'\n' | b'\t') || (0x20..=0x7E).contains(&b) {
                                        b as char
                                    } else {
                                        '.'
                                    }
                                })
                                .collect();
                            if ascii.chars().any(|c| c.is_ascii_alphanumeric()) {
                                line.push_str(&format!("\n  PayloadPreview: {ascii}"));
                            }
                        }
                    }
                }
            }
        }
        out.push_str(&line);
    }

    out.push_str(&format!("\n\nTotal packets parsed: {pkt_idx}\n"));
    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

/// Parsed ESP32 partition table entry (`0xAA 0x50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Esp32PartitionEntry {
    pub label: String,
    pub ptype: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    pub flags: u32,
}

/// Extracted file entry from a LittleFS v2 partition inside an ESP32 flash image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Esp32LittleFsFile {
    pub partition_label: String,
    pub path: String,
    pub size: usize,
    /// Byte runs `(logical_offset, disk_offset_in_flash_image, length)`.
    pub runs: Vec<(u64, u64, u64)>,
}

fn coalesce_flash_runs(runs: Vec<(u64, u64, u64)>) -> Vec<(u64, u64, u64)> {
    let mut out: Vec<(u64, u64, u64)> = Vec::with_capacity(runs.len());
    for r in runs {
        if r.2 == 0 {
            continue;
        }
        if let Some(last) = out.last_mut() {
            if last.0 + last.2 == r.0 && last.1 + last.2 == r.1 {
                last.2 += r.2;
                continue;
            }
        }
        out.push(r);
    }
    out
}

fn parse_esp32_table_entries(bytes: &[u8]) -> Option<(usize, Vec<Esp32PartitionEntry>)> {
    let mut table_off = None;
    for off in [0x8000usize, 0x9000usize] {
        if bytes.len() >= off + 64 && bytes[off] == 0xAA && bytes[off + 1] == 0x50 {
            table_off = Some(off);
            break;
        }
    }
    let off = table_off?;
    let mut pos = off;
    let mut count = 0usize;
    let mut parsed_parts = Vec::new();
    while pos + 32 <= bytes.len() && count < 64 {
        let ent = &bytes[pos..pos + 32];
        if (ent[0] == 0xFF && ent[1] == 0xFF) || (ent[0] == 0xEB && ent[1] == 0xEB) {
            break;
        }
        if ent[0] != 0xAA || ent[1] != 0x50 {
            break;
        }
        let ptype = ent[2];
        let subtype = ent[3];
        let p_off = u32_le(&ent[4..8]);
        let p_sz = u32_le(&ent[8..12]);
        let label_raw = &ent[12..28];
        let nul = label_raw
            .iter()
            .position(|&b| b == 0 || b == 0xFF)
            .unwrap_or(16);
        let label = String::from_utf8_lossy(&label_raw[..nul]).to_string();
        let flags = u32_le(&ent[28..32]);
        parsed_parts.push(Esp32PartitionEntry {
            label,
            ptype,
            subtype,
            offset: p_off,
            size: p_sz,
            flags,
        });
        count += 1;
        pos += 32;
    }
    if parsed_parts.is_empty() {
        return None;
    }
    Some((off, parsed_parts))
}

/// Extracts ESP32 partition entries and all LittleFS v2 files with flash-image byte runs.
pub fn extract_esp32_flash_index(
    bytes: &[u8],
) -> Option<(usize, Vec<Esp32PartitionEntry>, Vec<Esp32LittleFsFile>)> {
    let (table_off, parts) = parse_esp32_table_entries(bytes)?;
    let mut all_files = Vec::new();
    for p in &parts {
        let start = p.offset as usize;
        let end = start.saturating_add(p.size as usize).min(bytes.len());
        if start >= bytes.len() || end <= start {
            continue;
        }
        let pslice = &bytes[start..end];
        if let Some(files) = collect_littlefs_v2_files(pslice, &p.label, start) {
            all_files.extend(files);
        }
    }
    Some((table_off, parts, all_files))
}

fn inspect_esp32_partition_table(bytes: &[u8]) -> Option<String> {
    let (off, parsed_parts) = parse_esp32_table_entries(bytes)?;
    let mut out = format!("=== ESP32 Partition Table (offset=0x{off:X}) ===\n");
    out.push_str("name | type | subtype | offset | size | flags\n");
    for p in &parsed_parts {
        let type_str = match p.ptype {
            0x00 => "app",
            0x01 => "data",
            _ => "other",
        };
        out.push_str(&format!(
            "{} | {type_str}(0x{:02X}) | 0x{:02X} | 0x{:X} | 0x{:X} ({} B) | 0x{:X}\n",
            p.label, p.ptype, p.subtype, p.offset, p.size, p.size, p.flags
        ));
    }

    for p in &parsed_parts {
        let start = p.offset as usize;
        let end = start.saturating_add(p.size as usize).min(bytes.len());
        if start >= bytes.len() || end <= start {
            continue;
        }
        let pslice = &bytes[start..end];
        if let Some(lfs_out) = inspect_littlefs_v2(pslice, &p.label, start) {
            out.push('\n');
            out.push_str(&lfs_out);
        } else if p.ptype == 0x01 && p.subtype == 0x02 {
            if let Some(nvs_out) = inspect_esp_nvs(pslice, &p.label) {
                out.push('\n');
                out.push_str(&nvs_out);
            }
        } else if (p.ptype == 0x01 && p.subtype == 0x03)
            || p.label.eq_ignore_ascii_case("coredump")
            || p.ptype == 0x00
        {
            let hints = extract_firmware_high_signal_lines(pslice, 24);
            if !hints.is_empty() {
                out.push_str(&format!("\n-- Partition `{}` High-Signal Strings --\n", p.label));
                for h in hints {
                    out.push_str(&format!("  {h}\n"));
                }
            }
        }
        if out.len() >= MAX_EXTRACTED_BYTES {
            break;
        }
    }

    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

fn ctz_block_ptrs(idx: usize) -> usize {
    if idx == 0 {
        0
    } else {
        (idx.trailing_zeros() as usize) + 1
    }
}

fn read_littlefs_ctz_with_runs(
    part: &[u8],
    block_size: usize,
    part_off: usize,
    head_block: usize,
    file_size: usize,
) -> Option<(Vec<u8>, Vec<(u64, u64, u64)>)> {
    let n_blocks = part.len() / block_size;
    if file_size == 0 {
        return Some((Vec::new(), Vec::new()));
    }
    if file_size > 2 * 1024 * 1024 || head_block >= n_blocks {
        return None;
    }
    let mut cap = 0usize;
    let mut cnt = 0usize;
    while cap < file_size && cnt < n_blocks {
        let hdr_bytes = ctz_block_ptrs(cnt) * 4;
        if hdr_bytes >= block_size {
            return None;
        }
        cap += block_size - hdr_bytes;
        cnt += 1;
    }
    if cap < file_size || cnt == 0 {
        return None;
    }
    let mut chain = Vec::with_capacity(cnt);
    let mut cur = head_block;
    let mut seen = BTreeSet::new();
    for rev_i in (0..cnt).rev() {
        if cur >= n_blocks || !seen.insert(cur) {
            return None;
        }
        let bstart = cur * block_size;
        let ptr_cnt = ctz_block_ptrs(rev_i);
        let hdr_bytes = ptr_cnt * 4;
        if hdr_bytes > block_size {
            return None;
        }
        chain.push((cur, ptr_cnt));
        if rev_i > 0 {
            cur = u32_le(&part[bstart..bstart + 4]) as usize;
        }
    }
    chain.reverse();
    let mut out = Vec::with_capacity(file_size);
    let mut runs = Vec::with_capacity(chain.len());
    let mut logical_acc = 0u64;
    for (blk, ptr_cnt) in chain {
        let bstart = blk * block_size;
        let data_off = bstart + ptr_cnt * 4;
        let take = (file_size - out.len()).min(block_size - ptr_cnt * 4);
        if take > 0 {
            out.extend_from_slice(&part[data_off..data_off + take]);
            runs.push((logical_acc, (part_off + data_off) as u64, take as u64));
            logical_acc += take as u64;
        }
    }
    Some((out, coalesce_flash_runs(runs)))
}

#[derive(Default, Clone)]
struct LfsMdirEntry {
    name: String,
    ftype: u16,
    dir_pair: Option<(usize, usize)>,
    inline_data: Option<Vec<u8>>,
    /// `(in_block_data_offset, data_len)` within the chosen mdir block.
    inline_loc: Option<(usize, usize)>,
    ctz_head: Option<(usize, usize)>,
}

fn parse_littlefs_mdir_block(
    blk: &[u8],
) -> Option<(u32, BTreeMap<u16, LfsMdirEntry>, Option<(usize, usize)>)> {
    if blk.len() < 16 {
        return None;
    }
    let rev = u32_le(&blk[0..4]);
    if rev == 0xFFFF_FFFF {
        return None;
    }
    let mut pos = 4usize;
    let mut prev_tag = 0xFFFF_FFFFu32;
    let mut entries: BTreeMap<u16, LfsMdirEntry> = BTreeMap::new();
    let mut hard_tail: Option<(usize, usize)> = None;
    let mut any_valid = false;

    while pos + 4 <= blk.len() {
        let raw_tag = u32_be(&blk[pos..pos + 4]);
        if raw_tag == 0xFFFF_FFFF {
            break;
        }
        let tag = (raw_tag ^ prev_tag) & 0x7FFF_FFFF;
        prev_tag = tag;
        let type3 = ((tag >> 20) & 0x7FF) as u16;
        let id = ((tag >> 10) & 0x3FF) as u16;
        let dsize = (tag & 0x3FF) as usize;
        pos += 4;
        if dsize == 0x3FF || pos + dsize > blk.len() {
            break;
        }
        any_valid = true;
        let data_off = pos;
        let data = &blk[pos..pos + dsize];
        pos += dsize;

        match type3 {
            0x0FF | 0x2FF | 0x500..=0x5FF | 0x7FF => {}
            0x001 | 0x002 => {
                let ent = entries.entry(id).or_default();
                ent.ftype = type3;
                ent.name = String::from_utf8_lossy(data).to_string();
            }
            0x200 if dsize >= 8 => {
                let b0 = u32_le(&data[0..4]) as usize;
                let b1 = u32_le(&data[4..8]) as usize;
                entries.entry(id).or_default().dir_pair = Some((b0, b1));
            }
            0x201 if id != 0x3FF => {
                let ent = entries.entry(id).or_default();
                ent.inline_data = Some(data.to_vec());
                ent.inline_loc = Some((data_off, dsize));
                ent.ctz_head = None;
            }
            0x202 if dsize >= 8 => {
                let head = u32_le(&data[0..4]) as usize;
                let sz = u32_le(&data[4..8]) as usize;
                let ent = entries.entry(id).or_default();
                ent.ctz_head = Some((head, sz));
                ent.inline_data = None;
                ent.inline_loc = None;
            }
            0x4FF => {
                entries.remove(&id);
                let shifted: BTreeMap<u16, LfsMdirEntry> = std::mem::take(&mut entries)
                    .into_iter()
                    .map(|(k, v)| (if k > id { k - 1 } else { k }, v))
                    .collect();
                entries = shifted;
            }
            0x401 => {
                let shifted: BTreeMap<u16, LfsMdirEntry> = std::mem::take(&mut entries)
                    .into_iter()
                    .map(|(k, v)| (if k >= id { k + 1 } else { k }, v))
                    .collect();
                entries = shifted;
            }
            0x601 if dsize >= 8 => {
                let b0 = u32_le(&data[0..4]) as usize;
                let b1 = u32_le(&data[4..8]) as usize;
                if b0 != 0xFFFF_FFFF && b1 != 0xFFFF_FFFF {
                    hard_tail = Some((b0, b1));
                }
            }
            _ => {}
        }
    }

    if any_valid {
        Some((rev, entries, hard_tail))
    } else {
        None
    }
}

fn detect_littlefs_v2_block_size(part: &[u8]) -> Option<(usize, usize)> {
    if part.len() < 1024 {
        return None;
    }
    let mut block_size = 4096usize;
    if &part[8..16] == b"littlefs" {
        if let Some((_, entries, _)) = parse_littlefs_mdir_block(&part[..part.len().min(8192)]) {
            if let Some(sb) = entries.get(&0).and_then(|e| e.inline_data.as_deref()) {
                if sb.len() >= 8 {
                    let bs = u32_le(&sb[4..8]) as usize;
                    if (512..=65536).contains(&bs) && bs.is_power_of_two() && part.len() >= bs * 2 {
                        block_size = bs;
                    }
                }
            }
        }
    }
    let n_blocks = part.len() / block_size;
    if n_blocks < 2 {
        return None;
    }
    let has_magic = |b: usize| -> bool {
        let s = b * block_size;
        s + 32 <= part.len() && &part[s + 8..s + 16] == b"littlefs"
    };
    if !has_magic(0) && !has_magic(1) {
        return None;
    }
    Some((block_size, n_blocks))
}

fn collect_littlefs_v2_files(
    part: &[u8],
    label: &str,
    part_off: usize,
) -> Option<Vec<Esp32LittleFsFile>> {
    let (block_size, n_blocks) = detect_littlefs_v2_block_size(part)?;
    let mut visited_pairs = BTreeSet::new();
    let mut queue: std::collections::VecDeque<(String, usize, usize, usize)> =
        std::collections::VecDeque::from([(String::new(), 0usize, 1usize, 0usize)]);
    let mut out = Vec::new();

    while let Some((prefix, mut b0, mut b1, depth)) = queue.pop_front() {
        let mut chain_hops = 0usize;
        while depth <= 8 && chain_hops < 16 {
            chain_hops += 1;
            let key = (b0.min(b1), b0.max(b1));
            if b0 >= n_blocks || b1 >= n_blocks || !visited_pairs.insert(key) {
                break;
            }
            let p0 = parse_littlefs_mdir_block(&part[b0 * block_size..(b0 + 1) * block_size]);
            let p1 = parse_littlefs_mdir_block(&part[b1 * block_size..(b1 + 1) * block_size]);
            let chosen = match (p0, p1) {
                (Some(a), Some(b)) => {
                    if a.0 >= b.0 {
                        Some((b0, a))
                    } else {
                        Some((b1, b))
                    }
                }
                (Some(a), None) => Some((b0, a)),
                (None, Some(b)) => Some((b1, b)),
                (None, None) => None,
            };
            let Some((chosen_blk, (_, entries, tail))) = chosen else {
                break;
            };

            for ent in entries.values() {
                if ent.name.is_empty() {
                    continue;
                }
                let full_path = if prefix.is_empty() {
                    format!("/{}", ent.name)
                } else {
                    format!("{prefix}/{}", ent.name)
                };
                if ent.ftype == 0x002 {
                    if let Some((cb0, cb1)) = ent.dir_pair {
                        queue.push_back((full_path, cb0, cb1, depth + 1));
                    }
                } else if ent.ftype == 0x001 {
                    if let Some((hb, fsz)) = ent.ctz_head {
                        if let Some((fb, runs)) =
                            read_littlefs_ctz_with_runs(part, block_size, part_off, hb, fsz)
                        {
                            out.push(Esp32LittleFsFile {
                                partition_label: label.to_string(),
                                path: full_path,
                                size: fb.len(),
                                runs,
                            });
                        }
                    } else if let Some((in_blk_off, dlen)) = ent.inline_loc {
                        let runs = if dlen > 0 {
                            vec![(
                                0u64,
                                (part_off + chosen_blk * block_size + in_blk_off) as u64,
                                dlen as u64,
                            )]
                        } else {
                            Vec::new()
                        };
                        out.push(Esp32LittleFsFile {
                            partition_label: label.to_string(),
                            path: full_path,
                            size: dlen,
                            runs,
                        });
                    }
                }
                if out.len() >= 1024 {
                    return Some(out);
                }
            }
            if let Some((nb0, nb1)) = tail {
                b0 = nb0;
                b1 = nb1;
            } else {
                break;
            }
        }
    }
    Some(out)
}

fn inspect_littlefs_v2(part: &[u8], label: &str, part_off: usize) -> Option<String> {
    let (block_size, n_blocks) = detect_littlefs_v2_block_size(part)?;

    let mut out = format!(
        "=== LittleFS v2 Partition `{label}` (offset=0x{part_off:X}, {} B, blocks={n_blocks}) ===\n",
        part.len()
    );
    let mut visited_pairs = BTreeSet::new();
    let mut queue: std::collections::VecDeque<(String, usize, usize, usize)> =
        std::collections::VecDeque::from([(String::new(), 0usize, 1usize, 0usize)]);
    let mut listed = 0usize;

    while let Some((prefix, mut b0, mut b1, depth)) = queue.pop_front() {
        let mut chain_hops = 0usize;
        while depth <= 8 && chain_hops < 16 {
            chain_hops += 1;
            let key = (b0.min(b1), b0.max(b1));
            if b0 >= n_blocks || b1 >= n_blocks || !visited_pairs.insert(key) {
                break;
            }
            let p0 = parse_littlefs_mdir_block(&part[b0 * block_size..(b0 + 1) * block_size]);
            let p1 = parse_littlefs_mdir_block(&part[b1 * block_size..(b1 + 1) * block_size]);
            let chosen = match (p0, p1) {
                (Some(a), Some(b)) => {
                    if a.0 >= b.0 {
                        Some(a)
                    } else {
                        Some(b)
                    }
                }
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let Some((_, entries, tail)) = chosen else {
                break;
            };

            for ent in entries.values() {
                if ent.name.is_empty() {
                    continue;
                }
                let full_path = if prefix.is_empty() {
                    format!("/{}", ent.name)
                } else {
                    format!("{prefix}/{}", ent.name)
                };
                if ent.ftype == 0x002 {
                    out.push_str(&format!("[dir]  {full_path}\n"));
                    if let Some((cb0, cb1)) = ent.dir_pair {
                        queue.push_back((full_path, cb0, cb1, depth + 1));
                    }
                    listed += 1;
                } else if ent.ftype == 0x001 {
                    listed += 1;
                    let file_bytes_opt = if let Some((hb, fsz)) = ent.ctz_head {
                        read_littlefs_ctz_with_runs(part, block_size, part_off, hb, fsz)
                            .map(|(b, _)| b)
                    } else if let Some(inl) = &ent.inline_data {
                        Some(inl.clone())
                    } else {
                        None
                    };
                    if let Some(fb) = file_bytes_opt {
                        out.push_str(&format!("[file] {full_path} ({} B)\n", fb.len()));
                        if fb.starts_with(b"SQLite format 3\0") {
                            if let Some(sql_txt) = inspect_sqlite_bytes(&fb, &ent.name) {
                                for line in sql_txt.lines().take(200) {
                                    out.push_str(&format!("  | {line}\n"));
                                }
                            }
                        } else if !fb.is_empty()
                            && fb.len() <= 32 * 1024
                            && fb.iter().filter(|&&b| b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')).count() == 0
                        {
                            let txt = String::from_utf8_lossy(&fb);
                            let preview: String = txt.chars().take(1500).collect();
                            for line in preview.lines().take(24) {
                                out.push_str(&format!("  | {line}\n"));
                            }
                        } else if fb.len() >= 4 {
                            let htake = fb.len().min(24);
                            out.push_str(&format!("  | head_hex: {}\n", hex::encode(&fb[..htake])));
                        }
                    } else if let Some((hb, fsz)) = ent.ctz_head {
                        out.push_str(&format!("[file] {full_path} ({fsz} B, ctz_head={hb})\n"));
                    }
                }
                if listed >= 256 || out.len() >= MAX_EXTRACTED_BYTES {
                    break;
                }
            }
            if let Some((nb0, nb1)) = tail {
                b0 = nb0;
                b1 = nb1;
            } else {
                break;
            }
        }
    }

    Some(truncate_to_cap(out, MAX_EXTRACTED_BYTES))
}

fn inspect_esp_nvs(part: &[u8], label: &str) -> Option<String> {
    const NVS_PAGE_SIZE: usize = 4096;
    let n_pages = (part.len() / NVS_PAGE_SIZE).min(64);
    let mut namespaces: BTreeMap<u8, String> = BTreeMap::new();
    let mut rows = Vec::new();
    for pno in 0..n_pages {
        let p = &part[pno * NVS_PAGE_SIZE..(pno + 1) * NVS_PAGE_SIZE];
        let state = u32_le(&p[0..4]);
        if state == 0xFFFF_FFFF || state == 0 {
            continue;
        }
        let bitmap = &p[32..64];
        let mut idx = 0usize;
        while idx < 126 {
            let st = (bitmap[idx / 4] >> ((idx % 4) * 2)) & 0x03;
            let off = 64 + idx * 32;
            if st == 0x02 && off + 32 <= p.len() {
                let ns_idx = p[off];
                let etype = p[off + 1];
                let span = (p[off + 2] as usize).max(1);
                let key_raw = &p[off + 8..off + 24];
                let klen = key_raw.iter().position(|&b| b == 0).unwrap_or(16);
                let key = String::from_utf8_lossy(&key_raw[..klen]).to_string();
                if ns_idx == 0 && etype == 0x01 && !key.is_empty() {
                    namespaces.insert(p[off + 24], key);
                } else if !key.is_empty() {
                    let ns_name = namespaces
                        .get(&ns_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("ns{ns_idx}"));
                    let val_str = match etype {
                        0x21 if span > 1 && off + span * 32 <= p.len() => {
                            let sz = u16_le(&p[off + 24..off + 26]) as usize;
                            let vslice = &p[off + 32..off + 32 + sz.min((span - 1) * 32)];
                            String::from_utf8_lossy(vslice)
                                .trim_end_matches('\0')
                                .to_string()
                        }
                        0x01..=0x08 | 0x11..=0x18 => {
                            let v = u64::from_le_bytes([
                                p[off + 24],
                                p[off + 25],
                                p[off + 26],
                                p[off + 27],
                                p[off + 28],
                                p[off + 29],
                                p[off + 30],
                                p[off + 31],
                            ]);
                            format!("{v} (0x{v:X})")
                        }
                        _ => format!("type=0x{etype:02X} span={span}"),
                    };
                    rows.push(format!("{ns_name}.{key} = {val_str}"));
                }
                idx += span;
            } else {
                idx += 1;
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    let mut out = format!("=== ESP-IDF NVS Partition `{label}` ({} entries) ===\n", rows.len());
    for r in rows.into_iter().take(64) {
        out.push_str(&format!("  {r}\n"));
    }
    Some(out)
}

fn extract_firmware_high_signal_lines(slice: &[u8], limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for s in extract_printable_runs_compact(slice, 8) {
        let interesting = s.contains("BUILD_ID=")
            || s.contains("CORE-DUMP")
            || s.contains("http://")
            || s.contains("https://")
            || (s.starts_with('{') && s.ends_with('}'))
            || (s.contains('=') && s.contains('-') && s.len() <= 160);
        if interesting && seen.insert(s.clone()) {
            out.push(s);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn extracts_sqlite_tables_and_rows_readonly() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch(
                "CREATE TABLE tasks (id INTEGER PRIMARY KEY, code TEXT, status TEXT);
                 INSERT INTO tasks (code, status) VALUES ('T001', 'ok'), ('T002', 'error');",
            )
            .unwrap();
        }
        let bytes = std::fs::read(tmp.path()).unwrap();
        let out = try_extract_structured_binary(&bytes, "tasks.sqlite").unwrap();
        assert!(out.contains("SQLite 3 Database"), "{out}");
        assert!(out.contains("Table `tasks` (rows=2)"), "{out}");
        assert!(out.contains("T001 | ok"), "{out}");
        assert!(out.contains("T002 | error"), "{out}");
    }

    #[test]
    fn extracts_pe_headers_and_vs_version_info() {
        let mut pe = vec![0u8; 1024];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
        pe[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[coff + 4..coff + 8].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        pe[coff + 16..coff + 18].copy_from_slice(&112u16.to_le_bytes()); // opt header size
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // GUI
        let sec = opt + 112;
        pe[sec..sec + 5].copy_from_slice(b".rsrc");
        pe[sec + 8..sec + 12].copy_from_slice(&256u32.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&256u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&512u32.to_le_bytes());

        // Embed VS_VERSION_INFO + VS_FIXEDFILEINFO (6.0.0.0) + FileVersion UTF-16LE
        let mut ver = Vec::new();
        for u in "VS_VERSION_INFO".encode_utf16() {
            ver.extend_from_slice(&u.to_le_bytes());
        }
        ver.extend_from_slice(&[0, 0, 0, 0]);
        ver.extend_from_slice(&[0xBD, 0x04, 0xEF, 0xFE]); // magic
        ver.extend_from_slice(&0u32.to_le_bytes()); // struct ver
        ver.extend_from_slice(&((6u32 << 16) | 0).to_le_bytes()); // FileVersionMS 6.0
        ver.extend_from_slice(&((0u32 << 16) | 0).to_le_bytes()); // FileVersionLS 0.0
        ver.extend_from_slice(&((6u32 << 16) | 0).to_le_bytes());
        ver.extend_from_slice(&((0u32 << 16) | 0).to_le_bytes());
        ver.resize(ver.len() + 32, 0);
        while ver.len() % 4 != 0 {
            ver.push(0);
        }
        for u in "FileVersion".encode_utf16() {
            ver.extend_from_slice(&u.to_le_bytes());
        }
        ver.extend_from_slice(&[0, 0]);
        while ver.len() % 4 != 0 {
            ver.push(0);
        }
        for u in "6.0.0.0".encode_utf16() {
            ver.extend_from_slice(&u.to_le_bytes());
        }
        ver.extend_from_slice(&[0, 0]);
        pe[512..512 + ver.len()].copy_from_slice(&ver);

        let out = try_extract_structured_binary(&pe, "app.exe").unwrap();
        assert!(out.contains("Windows PE Executable (PE32+)"), "{out}");
        assert!(out.contains("VS_FIXEDFILEINFO FileVersion: 6.0.0.0"), "{out}");
        assert!(out.contains("FileVersion: 6.0.0.0"), "{out}");
    }

    #[test]
    fn extracts_pcap_ethernet_ipv4_tcp_http() {
        let mut frame = Vec::new();
        // Ethernet: dst 10:20:30:40:50:60, src aa:bb:cc:dd:ee:ff, type 0x0800
        frame.extend_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        frame.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        frame.extend_from_slice(&[0x08, 0x00]);
        let http = b"POST /upload HTTP/1.1\r\nHost: 192.0.2.10:8080\r\n";
        let ip_tot = (20 + 20 + http.len()) as u16;
        // IPv4 header (20B)
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&ip_tot.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6]); // proto=6 TCP
        frame.extend_from_slice(&[0xA5, 0x9C]); // checksum 0xa59c
        frame.extend_from_slice(&[192, 0, 2, 5]);
        frame.extend_from_slice(&[192, 0, 2, 10]);
        // TCP header (20B): src=43210 dst=8080
        frame.extend_from_slice(&43210u16.to_be_bytes());
        frame.extend_from_slice(&8080u16.to_be_bytes());
        frame.extend_from_slice(&[0; 8]);
        frame.extend_from_slice(&[0x50, 0x18, 0x10, 0x00, 0, 0, 0, 0]);
        frame.extend_from_slice(http);

        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
        // Packet header
        pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        pcap.extend_from_slice(&123_456u32.to_le_bytes());
        pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&frame);

        let out = try_extract_structured_binary(&pcap, "session.pcap").unwrap();
        assert!(out.contains("10:20:30:40:50:60"), "{out}");
        assert!(out.contains("hdr_checksum=0xa59c"), "{out}");
        assert!(out.contains("TCP 43210 -> 8080"), "{out}");
        assert!(out.contains("POST /upload HTTP/1.1"), "{out}");
    }

    #[test]
    fn extracts_esp32_partition_table() {
        let mut flash = vec![0xFFu8; 0x9000];
        let e0 = &mut flash[0x8000..0x8020];
        e0[0..2].copy_from_slice(&[0xAA, 0x50]);
        e0[2] = 0x00; // app
        e0[3] = 0x10; // ota_0
        e0[4..8].copy_from_slice(&0x10000u32.to_le_bytes());
        e0[8..12].copy_from_slice(&0x1A0000u32.to_le_bytes());
        e0[12..16].copy_from_slice(b"app0");

        let e1 = &mut flash[0x8020..0x8040];
        e1[0..2].copy_from_slice(&[0xAA, 0x50]);
        e1[2] = 0x01; // data
        e1[3] = 0x03; // coredump
        e1[4..8].copy_from_slice(&0x3F0000u32.to_le_bytes());
        e1[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
        e1[12..20].copy_from_slice(b"coredump");

        let out = try_extract_structured_binary(&flash, "flash.bin").unwrap();
        assert!(out.contains("ESP32 Partition Table (offset=0x8000)"), "{out}");
        assert!(out.contains("coredump | data(0x01) | 0x03 | 0x3F0000 | 0x10000"), "{out}");
    }

    #[test]
    fn recovers_deleted_sqlite_row_from_freeblock_and_unalloc() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let conn = Connection::open(tmp.path()).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA secure_delete = OFF;
                 CREATE TABLE logs (id INTEGER PRIMARY KEY, task_id TEXT, status TEXT);
                 INSERT INTO logs (task_id, status) VALUES
                    ('T1000000001', 'ok'),
                    ('T9999999999_DELETED_SECRET', 'removed'),
                    ('T1000000002', 'ok');
                 DELETE FROM logs WHERE id = 2;",
            )
            .unwrap();
        }
        let bytes = std::fs::read(tmp.path()).unwrap();
        let out = try_extract_structured_binary(&bytes, "tasks.sqlite").unwrap();
        assert!(out.contains("Table `logs` (rows=2)"), "{out}");
        assert!(
            out.contains("T9999999999_DELETED_SECRET"),
            "expected deleted freeblock artifact in output:\n{out}"
        );
    }

    #[test]
    fn extracts_boltdb_leaf_entries_beyond_meta() {
        let ps = 4096usize;
        let mut db = vec![0u8; ps * 3];
        // Page 0: BoltDB meta (flags=0x04, magic=0xED0CDAED, ver=2, pagesize=4096, txid=9)
        db[8..10].copy_from_slice(&0x04u16.to_le_bytes());
        db[16..20].copy_from_slice(&0xED0C_DAEDu32.to_le_bytes());
        db[20..24].copy_from_slice(&2u32.to_le_bytes());
        db[24..28].copy_from_slice(&(ps as u32).to_le_bytes());
        db[48..56].copy_from_slice(&9u64.to_le_bytes());

        // Page 2: BoltDB leaf page (flags=0x02 at +8..10, count=1 at +10..12, overflow=0 at +12..16)
        let p2 = 2 * ps;
        db[p2 + 8..p2 + 10].copy_from_slice(&0x02u16.to_le_bytes());
        db[p2 + 10..p2 + 12].copy_from_slice(&1u16.to_le_bytes());
        db[p2 + 12..p2 + 16].copy_from_slice(&0u32.to_le_bytes());
        let key = b"/registry/services/specs/shop/app";
        let val = b"{\"nodePort\":30080}";
        // element 0 header at p2 + 16: flags=0 at +0..4, pos=16 at +4..8
        db[p2 + 16..p2 + 20].copy_from_slice(&0u32.to_le_bytes());
        db[p2 + 20..p2 + 24].copy_from_slice(&16u32.to_le_bytes());
        db[p2 + 24..p2 + 28].copy_from_slice(&(key.len() as u32).to_le_bytes());
        db[p2 + 28..p2 + 32].copy_from_slice(&(val.len() as u32).to_le_bytes());
        db[p2 + 32..p2 + 32 + key.len()].copy_from_slice(key);
        db[p2 + 32 + key.len()..p2 + 32 + key.len() + val.len()].copy_from_slice(val);

        let out = try_extract_structured_binary(&db, "snap_db").unwrap();
        assert!(out.contains("BoltDB / bbolt Database"), "{out}");
        assert!(out.contains("/registry/services/specs/shop/app"), "{out}");
        assert!(out.contains("\"nodePort\":30080"), "{out}");
    }

    #[test]
    fn extracts_littlefs_v2_mdir_and_inline_and_ctz_files() {
        fn push_lfs_tag(blk: &mut [u8], pos: &mut usize, prev: &mut u32, type3: u16, id: u16, data: &[u8]) {
            let tag: u32 = ((type3 as u32 & 0x7FF) << 20)
                | ((id as u32 & 0x3FF) << 10)
                | (data.len() as u32 & 0x3FF);
            let raw = tag ^ *prev;
            *prev = tag;
            blk[*pos..*pos + 4].copy_from_slice(&raw.to_be_bytes());
            *pos += 4;
            blk[*pos..*pos + data.len()].copy_from_slice(data);
            *pos += data.len();
        }

        let mut part = vec![0xFFu8; 4 * 4096];
        // Block 0: superblock + 1 inline config + 1 CTZ file pointing to block 2
        let mut pos = 4usize;
        let mut prev = 0xFFFF_FFFFu32;
        part[0..4].copy_from_slice(&1u32.to_le_bytes());
        push_lfs_tag(&mut part[..4096], &mut pos, &mut prev, 0x000, 0, b"littlefs");
        push_lfs_tag(&mut part[..4096], &mut pos, &mut prev, 0x001, 1, b"device.json");
        push_lfs_tag(&mut part[..4096], &mut pos, &mut prev, 0x201, 1, b"{\"id\":\"RV-TEST-01\"}");
        push_lfs_tag(&mut part[..4096], &mut pos, &mut prev, 0x001, 2, b"net.log");
        let mut ctz_meta = [0u8; 8];
        ctz_meta[0..4].copy_from_slice(&2u32.to_le_bytes()); // block 2
        ctz_meta[4..8].copy_from_slice(&19u32.to_le_bytes());
        push_lfs_tag(&mut part[..4096], &mut pos, &mut prev, 0x202, 2, &ctz_meta);
        // Block 2: CTZ block 0 payload
        part[2 * 4096..2 * 4096 + 19].copy_from_slice(b"POST /upload 18432\n");

        let out = inspect_littlefs_v2(&part, "spiffs", 0x2B0000).unwrap();
        assert!(out.contains("/device.json"), "{out}");
        assert!(out.contains("RV-TEST-01"), "{out}");
        assert!(out.contains("/net.log"), "{out}");
        assert!(out.contains("POST /upload 18432"), "{out}");
    }

    #[test]
    fn merges_sqlite_wal_sidecar_during_inspection() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("app.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE auth (k TEXT, v TEXT);
             INSERT INTO auth (k, v) VALUES ('base', 'BASE_OK_1');
             PRAGMA wal_checkpoint(TRUNCATE);
             INSERT INTO auth (k, v) VALUES ('wal_only', 'SECRET_WAL_VALUE_991');",
        )
        .unwrap();

        let main_bytes = std::fs::read(&db_path).unwrap();
        let wal_bytes = std::fs::read(dir.path().join("app.db-wal")).unwrap();
        drop(conn);
        assert!(!wal_bytes.is_empty(), "expected non-empty WAL sidecar");

        let without_wal = try_extract_structured_binary(&main_bytes, "app.db").unwrap();
        assert!(!without_wal.contains("SECRET_WAL_VALUE_991"), "{without_wal}");

        let with_wal =
            try_extract_structured_binary_with_wal(&main_bytes, Some(&wal_bytes), "app.db")
                .unwrap();
        assert!(with_wal.contains("+WAL merged"), "{with_wal}");
        assert!(with_wal.contains("SECRET_WAL_VALUE_991"), "{with_wal}");
    }

    #[test]
    fn decompresses_gzip_and_gzexe_payloads() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        let mut enc_plain = GzEncoder::new(Vec::new(), Compression::default());
        enc_plain.write_all(b"{\"hello\":\"GZIP_JSON_BODY\"}").unwrap();
        let gz_bytes = enc_plain.finish().unwrap();
        let gz_out = try_extract_structured_binary(&gz_bytes, "payload.json.gz").unwrap();
        assert!(gz_out.contains("GZIP_JSON_BODY"), "{gz_out}");

        let mut enc_exe = GzEncoder::new(Vec::new(), Compression::default());
        enc_exe
            .write_all(b"#!/bin/sh\necho DECOMPRESSED_GZEXE_PAYLOAD\n")
            .unwrap();
        let gzexe_tail = enc_exe.finish().unwrap();
        let mut gzexe_bytes = b"#!/bin/sh\nskip=2\ntail -n +$skip \"$0\" | gzip -cd\nexit\n".to_vec();
        gzexe_bytes.extend_from_slice(&gzexe_tail);
        let exe_out = try_extract_structured_binary(&gzexe_bytes, "backdoor.sh").unwrap();
        assert!(exe_out.contains("DECOMPRESSED_GZEXE_PAYLOAD"), "{exe_out}");
    }

    #[test]
    fn opens_standalone_wal_mode_sqlite_without_sidecar() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("History");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
             INSERT INTO urls (url) VALUES ('https://example.invalid/checkpointed');
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        drop(conn);

        let main_bytes = std::fs::read(&db_path).unwrap();
        assert_eq!(&main_bytes[18..20], &[2, 2], "expected WAL mode SQLite header");

        let out = try_extract_structured_binary_with_wal(&main_bytes, None, "History").unwrap();
        assert!(out.contains("https://example.invalid/checkpointed"), "{out}");
    }
}

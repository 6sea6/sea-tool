//! Pure-Rust Windows Prefetch (`.pf`) forensic parser.
//! Supports uncompressed `SCCA` (v17 XP, v23 Vista/7, v26 Win8, v30 Win10/11) and
//! Windows 10/11 `MAM\x04` (MS-XCA LZ77 + Canonical Huffman) compressed `.pf` files.

use crate::parsers::filetime_to_utc;
use crate::types::{HostArtifactRecord, TimelineEvent, TimelineSource};
use encoding_rs::UTF_16LE;

const XPRESS_CHUNK_BYTES: usize = 65_536;
const HUFF_SYMBOLS: usize = 512;
const HUFF_MAX_BITS: usize = 15;
const MAX_DECOMPRESSED_PF_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ParsedPrefetch {
    pub version: u32,
    pub exe_name: String,
    pub prefetch_hash: u32,
    pub run_count: u32,
    pub last_run_times: Vec<(String, i64)>,
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn build_xca_huffman_lut(lengths: &[u8; HUFF_SYMBOLS]) -> Result<Vec<(u16, u8)>, String> {
    let lut_len = 1usize << HUFF_MAX_BITS;
    let mut lut = vec![(0u16, 0u8); lut_len];
    let mut next_code: u32 = 0;

    for bits in 1..=HUFF_MAX_BITS {
        let span = 1usize << (HUFF_MAX_BITS - bits);
        for (sym, &sym_len) in lengths.iter().enumerate() {
            if sym_len as usize == bits {
                let base = (next_code as usize) << (HUFF_MAX_BITS - bits);
                if base + span > lut_len {
                    return Err("XPRESS Huffman 码长表溢出 15 位前缀空间".to_string());
                }
                lut[base..base + span].fill((sym as u16, bits as u8));
                next_code += 1;
            }
        }
        next_code <<= 1;
    }
    Ok(lut)
}

/// Decompresses Microsoft `[MS-XCA]` §2.2.4 LZ77+Huffman (`COMPRESSION_FORMAT_XPRESS_HUFF`) payload.
pub fn decompress_xpress_huffman(input: &[u8], expected_size: usize) -> Result<Vec<u8>, String> {
    if expected_size == 0 {
        return Ok(Vec::new());
    }
    if expected_size > MAX_DECOMPRESSED_PF_BYTES {
        return Err(format!("Prefetch 解压目标尺寸异常 ({expected_size} B)"));
    }
    let mut out = Vec::with_capacity(expected_size);
    let mut pos = 0usize;

    while out.len() < expected_size {
        if pos + 256 > input.len() {
            return Err("XPRESS Huffman 块头 256 字节表不完整".to_string());
        }
        let mut lengths = [0u8; HUFF_SYMBOLS];
        for (i, &b) in input[pos..pos + 256].iter().enumerate() {
            lengths[i * 2] = b & 0x0F;
            lengths[i * 2 + 1] = (b >> 4) & 0x0F;
        }
        pos += 256;
        let lut = build_xca_huffman_lut(&lengths)?;

        if pos + 4 > input.len() {
            return Err("XPRESS Huffman 位流初始 32 位窗口不足".to_string());
        }
        let w0 = u16::from_le_bytes([input[pos], input[pos + 1]]) as u32;
        let w1 = u16::from_le_bytes([input[pos + 2], input[pos + 3]]) as u32;
        pos += 4;
        let mut next_bits: u32 = (w0 << 16) | w1;
        let mut extra_bits: i32 = 16;

        let consume_bits = |k: i32, nb: &mut u32, eb: &mut i32, p: &mut usize| {
            if k > 0 {
                *nb = nb.wrapping_shl(k as u32);
                *eb -= k;
                if *eb < 0 {
                    if *p + 2 <= input.len() {
                        let w = u16::from_le_bytes([input[*p], input[*p + 1]]) as u32;
                        *p += 2;
                        *nb |= w << ((-*eb) as u32);
                    } else if *p < input.len() {
                        let b = input[*p] as u32;
                        *p += 1;
                        *nb |= b << ((-*eb) as u32);
                    }
                    *eb += 16;
                }
            }
        };

        let chunk_target = (out.len() + XPRESS_CHUNK_BYTES).min(expected_size);
        while out.len() < chunk_target {
            let (sym, blen) = lut[(next_bits >> 17) as usize];
            if blen == 0 {
                return Err("XPRESS Huffman 遇到无效零长符号".to_string());
            }
            consume_bits(blen as i32, &mut next_bits, &mut extra_bits, &mut pos);

            if sym < 256 {
                out.push(sym as u8);
            } else {
                let adj = (sym as usize) - 256;
                let mut match_len = adj & 0x0F;
                let offset_bits = ((adj >> 4) & 0x0F) as i32;

                if match_len == 15 {
                    if pos >= input.len() {
                        return Err("XPRESS Huffman 扩展长度字节越界".to_string());
                    }
                    let ext_b = input[pos] as usize;
                    pos += 1;
                    if ext_b == 255 {
                        if pos + 2 > input.len() {
                            return Err("XPRESS Huffman 16 位扩展长度越界".to_string());
                        }
                        let w = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
                        pos += 2;
                        if w == 0 {
                            if pos + 4 > input.len() {
                                return Err("XPRESS Huffman 32 位扩展长度越界".to_string());
                            }
                            match_len = u32::from_le_bytes([
                                input[pos],
                                input[pos + 1],
                                input[pos + 2],
                                input[pos + 3],
                            ]) as usize;
                            pos += 4;
                        } else {
                            if w < 15 {
                                return Err("XPRESS Huffman 非法扩展长度 (<15)".to_string());
                            }
                            match_len = w - 15;
                        }
                    } else {
                        match_len = ext_b;
                    }
                    match_len += 15;
                }
                match_len += 3;

                let off_low = if offset_bits > 0 {
                    (next_bits >> (32 - offset_bits) as u32) as usize
                } else {
                    0
                };
                consume_bits(offset_bits, &mut next_bits, &mut extra_bits, &mut pos);
                let distance = (1usize << offset_bits) + off_low;
                if distance == 0 || distance > out.len() {
                    return Err(format!(
                        "XPRESS Huffman 回溯偏移越界: dist={distance}, out={}",
                        out.len()
                    ));
                }

                let copy_cap = match_len.min(expected_size - out.len());
                for _ in 0..copy_cap {
                    let src_idx = out.len() - distance;
                    let b = out[src_idx];
                    out.push(b);
                }
            }
        }
    }

    Ok(out)
}

/// Decompresses `MAM\x04`-wrapped Prefetch files or returns raw `SCCA` bytes unchanged.
pub fn maybe_decompress_prefetch(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() >= 8 && &raw[..3] == b"MAM" && (raw[3] & 0x0F) == 0x04 {
        let uncompressed_size = read_u32_le(raw, 4).unwrap_or(0) as usize;
        let payload_off = if (raw[3] & 0x80) != 0 && raw.len() >= 12 {
            12
        } else {
            8
        };
        decompress_xpress_huffman(&raw[payload_off..], uncompressed_size)
    } else {
        Ok(raw.to_vec())
    }
}

/// Parses a Windows `.pf` binary buffer (`MAM\x04` compressed or plain `SCCA`).
pub fn parse_prefetch_bytes(raw: &[u8]) -> Result<ParsedPrefetch, String> {
    let data = maybe_decompress_prefetch(raw)?;
    if data.len() < 0x98 || data.get(4..8) != Some(b"SCCA") {
        return Err("不是有效的 Windows Prefetch (SCCA) 结构".to_string());
    }
    let version = read_u32_le(&data, 0).unwrap_or(0);
    let exe_slice = &data[0x10..0x4C];
    let mut nul_pos = exe_slice.len();
    for i in (0..exe_slice.len().saturating_sub(1)).step_by(2) {
        if exe_slice[i] == 0 && exe_slice[i + 1] == 0 {
            nul_pos = i;
            break;
        }
    }
    let (exe_decoded, _, _) = UTF_16LE.decode(&exe_slice[..nul_pos]);
    let exe_name = exe_decoded.trim().to_string();
    let prefetch_hash = read_u32_le(&data, 0x4C).unwrap_or(0);

    let (last_run_times, run_count) = match version {
        17 => {
            let mut times = Vec::new();
            if let Some(ft) = read_u64_le(&data, 0x78) {
                if let Some(t) = filetime_to_utc(ft) {
                    times.push(t);
                }
            }
            let cnt = read_u32_le(&data, 0x90).unwrap_or(0);
            (times, cnt)
        }
        23 => {
            let mut times = Vec::new();
            if let Some(ft) = read_u64_le(&data, 0x80) {
                if let Some(t) = filetime_to_utc(ft) {
                    times.push(t);
                }
            }
            let cnt = read_u32_le(&data, 0x98).unwrap_or(0);
            (times, cnt)
        }
        26 | 30 => {
            let mut times = Vec::new();
            for slot in 0..8 {
                if let Some(ft) = read_u64_le(&data, 0x80 + slot * 8) {
                    if let Some(t) = filetime_to_utc(ft) {
                        times.push(t);
                    }
                }
            }
            // Win10 v30 v30a has run_count at 0xD0; Win10 1903+ v30b uses 0xC8 (with 0xD0 often 0)
            let cnt_d0 = read_u32_le(&data, 0xD0).unwrap_or(0);
            let cnt_c8 = read_u32_le(&data, 0xC8).unwrap_or(0);
            let cnt = if (1..=1_000_000).contains(&cnt_d0) {
                cnt_d0
            } else {
                cnt_c8
            };
            (times, cnt)
        }
        _ => (Vec::new(), 0),
    };

    Ok(ParsedPrefetch {
        version,
        exe_name,
        prefetch_hash,
        run_count,
        last_run_times,
    })
}

/// Converts raw `.pf` bytes into `HostArtifactRecord` and `TimelineEvent`s.
pub fn parse_prefetch_to_forensic_records(
    raw: &[u8],
    source_path: &str,
    file_id: Option<usize>,
    partition_index: Option<usize>,
) -> (Vec<HostArtifactRecord>, Vec<TimelineEvent>) {
    let mut arts = Vec::new();
    let mut events = Vec::new();
    let Ok(pf) = parse_prefetch_bytes(raw) else {
        return (arts, events);
    };
    let latest_ts = pf.last_run_times.first().map(|(utc, _)| utc.clone());
    let all_ts_summary = pf
        .last_run_times
        .iter()
        .take(3)
        .map(|(utc, _)| utc.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let detail = if all_ts_summary.is_empty() {
        format!(
            "v{} hash={:08X} run_count={}",
            pf.version, pf.prefetch_hash, pf.run_count
        )
    } else {
        format!(
            "v{} hash={:08X} run_count={} last_runs=[{}]",
            pf.version, pf.prefetch_hash, pf.run_count, all_ts_summary
        )
    };
    let subject = if pf.exe_name.is_empty() {
        source_path.rsplit('/').next().unwrap_or(source_path).to_string()
    } else {
        pf.exe_name.clone()
    };

    arts.push(HostArtifactRecord {
        id: 0,
        source_id: String::new(),
        os_family: "windows".to_string(),
        category: "WindowsPrefetch".to_string(),
        subject: subject.clone(),
        detail: detail.clone(),
        timestamp_utc: latest_ts,
        source_path: source_path.to_string(),
        file_id,
    });

    for (utc, ms) in pf.last_run_times {
        events.push(TimelineEvent {
            id: 0,
            source_id: String::new(),
            timestamp_utc: utc,
            epoch_millis: ms,
            source: TimelineSource::WindowsPrefetch,
            macb_flags: "E".to_string(),
            file_id,
            partition_index,
            path_or_subject: subject.clone(),
            event_type: "PREFETCH_RUN".to_string(),
            detail: format!("run_count={} hash={:08X} pf={source_path}", pf.run_count, pf.prefetch_hash),
            physical_location: source_path.to_string(),
            is_timestomp_suspect: false,
        });
    }

    (arts, events)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_uncompressed_v30_pf(exe: &str, hash: u32, run_count: u32, fts: &[u64]) -> Vec<u8> {
        let mut buf = vec![0u8; 0xF0];
        buf[0..4].copy_from_slice(&30u32.to_le_bytes());
        buf[4..8].copy_from_slice(b"SCCA");
        let total_len = buf.len() as u32;
        buf[0x0C..0x10].copy_from_slice(&total_len.to_le_bytes());
        let units: Vec<u16> = exe.encode_utf16().collect();
        for (i, u) in units.iter().take(29).enumerate() {
            buf[0x10 + i * 2..0x12 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        buf[0x4C..0x50].copy_from_slice(&hash.to_le_bytes());
        for (idx, &ft) in fts.iter().take(8).enumerate() {
            let off = 0x80 + idx * 8;
            buf[off..off + 8].copy_from_slice(&ft.to_le_bytes());
        }
        buf[0xD0..0xD4].copy_from_slice(&run_count.to_le_bytes());
        buf
    }

    #[test]
    fn parses_uncompressed_v30_prefetch() {
        let pf = build_uncompressed_v30_pf(
            "SDELETE64.EXE",
            0x98E2_F121,
            5,
            &[133_485_408_000_000_000, 133_485_407_400_000_000],
        );
        let (arts, evs) = parse_prefetch_to_forensic_records(
            &pf,
            "/Windows/Prefetch/SDELETE64.EXE-98E2F121.pf",
            Some(28466),
            Some(2),
        );
        assert_eq!(arts.len(), 1);
        assert_eq!(arts[0].category, "WindowsPrefetch");
        assert_eq!(arts[0].subject, "SDELETE64.EXE");
        assert!(arts[0].detail.contains("run_count=5"));
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].source, TimelineSource::WindowsPrefetch);
        assert_eq!(evs[0].timestamp_utc, "2024-01-01 00:00:00");
    }

    #[test]
    fn decompresses_mam04_xpress_huffman_stream() {
        // Construct a minimal MAM\x04 block compressing 6 bytes: [0x01, 0x02, 0x01, 0x02, 0x01, 0x02]
        // via 3 literal symbols (0x01, 0x02 -> wait: 2-bit code lengths) + LZ77 match sym=256+16 (offset_bits=1, match_len=0 -> len=3? No, offset_bits=1 => dist=2+0=2, len=4: sym = 256 + (1<<4) + 1 = 273).
        // Used symbols (all length 2 -> 4 symbols total, sums to 4/4 = 1.0):
        //   sym 0x01 -> len 2 (code 00)
        //   sym 0x02 -> len 2 (code 01)
        //   sym 0x03 -> len 2 (code 10) (unused padding to form complete tree)
        //   sym 273  -> len 2 (code 11) -> adj=17: match_len=1 (+3 = 4), offset_bits=1
        // Bitstream MSB-first: 00 (0x01), 01 (0x02), 11 (sym 273), 0 (offset_low=0 => dist=2)
        // Bits = 0001_1100_0000_0000 = 0x1C00 (first LE u16 = [0x00, 0x1C]), second LE u16 = [0x00, 0x00]
        let mut mam = Vec::new();
        mam.extend_from_slice(b"MAM\x04");
        mam.extend_from_slice(&6u32.to_le_bytes()); // uncompressed_size = 6

        let mut table = [0u8; 256];
        // sym 1 -> byte 0 high nibble, sym 2 -> byte 1 low nibble, sym 3 -> byte 1 high nibble
        table[0] = 0x20; // sym 0: 0, sym 1: 2
        table[1] = 0x22; // sym 2: 2, sym 3: 2
        // sym 273 = byte 136 high nibble
        table[136] = 0x20;
        mam.extend_from_slice(&table);
        mam.extend_from_slice(&0x1C00u16.to_le_bytes());
        mam.extend_from_slice(&0x0000u16.to_le_bytes());

        let raw_out = maybe_decompress_prefetch(&mam).expect("valid MAM04 decode");
        assert_eq!(raw_out, vec![0x01, 0x02, 0x01, 0x02, 0x01, 0x02]);
    }
}

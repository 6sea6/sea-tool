use crate::McpHexCompareUiRow;
use slint::SharedString;

/// Build 16-byte/row structured hex + ASCII compare rows with optional relative byte highlight `[start, end)`.
pub(crate) fn build_structured_hex_rows(
    bytes: &[u8],
    base_offset: u64,
    highlight_range: Option<(usize, usize)>,
    max_rows: usize,
) -> Vec<McpHexCompareUiRow> {
    if bytes.is_empty() || max_rows == 0 {
        return Vec::new();
    }

    let (hit_s, hit_e) = match highlight_range {
        Some((s, e)) if s < e && s < bytes.len() => (s, e.min(bytes.len())),
        _ => (0, 0),
    };
    let has_valid_hit = hit_s < hit_e;

    let mut rows = Vec::with_capacity(bytes.len().div_ceil(16).min(max_rows));
    for (row_idx, chunk) in bytes.chunks(16).take(max_rows).enumerate() {
        let row_base = row_idx * 16;
        let abs_offset = base_offset.saturating_add(row_base as u64);

        let mut hex_pre = String::with_capacity(52);
        let mut hex_hit = String::with_capacity(52);
        let mut hex_post = String::with_capacity(52);
        let mut text_pre = String::with_capacity(16);
        let mut text_hit = String::with_capacity(16);
        let mut text_post = String::with_capacity(16);
        let mut row_has_hit = false;

        for (i, &b) in chunk.iter().enumerate() {
            let abs_i = row_base + i;
            let sep = if i == 0 {
                ""
            } else if i == 8 {
                "  "
            } else {
                " "
            };
            let byte_txt = format!("{b:02X}");
            let ascii_ch = if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            };

            if !has_valid_hit || abs_i < hit_s {
                hex_pre.push_str(sep);
                hex_pre.push_str(&byte_txt);
                text_pre.push(ascii_ch);
            } else if abs_i < hit_e {
                row_has_hit = true;
                if hex_hit.is_empty() {
                    hex_pre.push_str(sep);
                } else {
                    hex_hit.push_str(sep);
                }
                hex_hit.push_str(&byte_txt);
                text_hit.push(ascii_ch);
            } else {
                hex_post.push_str(sep);
                hex_post.push_str(&byte_txt);
                text_post.push(ascii_ch);
            }
        }

        rows.push(McpHexCompareUiRow {
            offset_hex: SharedString::from(format!("0x{abs_offset:08X}")),
            hex_pre: SharedString::from(hex_pre),
            hex_hit: SharedString::from(hex_hit),
            hex_post: SharedString::from(hex_post),
            text_pre: SharedString::from(text_pre),
            text_hit: SharedString::from(text_hit),
            text_post: SharedString::from(text_post),
            has_hit: row_has_hit,
        });
    }

    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_hex_rows_highlights_cross_row_and_caps() {
        let mut data = vec![0x41u8; 48];
        data[15] = 0xAA;
        data[16] = 0x55;
        data[17] = 0x00;

        let rows = build_structured_hex_rows(&data, 0x200, Some((14, 18)), 3);
        assert_eq!(rows.len(), 3);

        assert_eq!(rows[0].offset_hex.as_str(), "0x00000200");
        assert!(rows[0].has_hit);
        assert_eq!(rows[0].hex_hit.as_str(), "41 AA");
        assert_eq!(rows[0].text_hit.as_str(), "A.");

        assert_eq!(rows[1].offset_hex.as_str(), "0x00000210");
        assert!(rows[1].has_hit);
        assert_eq!(rows[1].hex_hit.as_str(), "55 00");
        assert_eq!(rows[1].text_hit.as_str(), "U.");
        assert_eq!(rows[1].hex_post.trim_start(), "41 41 41 41 41 41  41 41 41 41 41 41 41 41");

        assert!(!rows[2].has_hit);
        assert!(rows[2].hex_hit.is_empty());

        let capped = build_structured_hex_rows(&data, 0, None, 2);
        assert_eq!(capped.len(), 2);
    }
}

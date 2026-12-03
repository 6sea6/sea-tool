use super::*;
use md5::Md5;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8]) -> u16 {
        let bytes = [data[0], data[1]];
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    fn u32(self, data: &[u8]) -> u32 {
        let bytes = [data[0], data[1], data[2], data[3]];
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }
}

#[derive(Clone, Copy)]
struct Interface {
    link: u32,
    ticks_per_second: f64,
    offset_seconds: i64,
}

struct Frame<'a> {
    index: usize,
    timestamp: Option<f64>,
    original_len: u32,
    data: &'a [u8],
    link: u32,
}

#[cfg(test)]
pub(crate) fn test_capture() -> Vec<u8> {
    let payload = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mut packet = vec![0u8; 14 + 20 + 20];
    packet[12..14].copy_from_slice(&0x800u16.to_be_bytes());
    packet[14] = 0x45;
    packet[16..18].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
    packet[23] = 6;
    packet[26..30].copy_from_slice(&[192, 0, 2, 1]);
    packet[30..34].copy_from_slice(&[192, 0, 2, 2]);
    packet[34..36].copy_from_slice(&1234u16.to_be_bytes());
    packet[36..38].copy_from_slice(&80u16.to_be_bytes());
    packet[46] = 0x50;
    packet[47] = 0x18;
    packet.extend(payload);
    let mut capture = vec![0u8; 24 + 16];
    capture[..4].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    capture[4..6].copy_from_slice(&2u16.to_le_bytes());
    capture[6..8].copy_from_slice(&4u16.to_le_bytes());
    capture[16..20].copy_from_slice(&65535u32.to_le_bytes());
    capture[20..24].copy_from_slice(&1u32.to_le_bytes());
    capture[32..36].copy_from_slice(&(packet.len() as u32).to_le_bytes());
    capture[36..40].copy_from_slice(&(packet.len() as u32).to_le_bytes());
    capture.extend(packet);
    capture
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_formats_and_truncation() {
        let little = test_capture();
        let data = &little[40..];
        for magic in [
            [0xa1, 0xb2, 0xc3, 0xd4],
            [0xa1, 0xb2, 0x3c, 0x4d],
            [0x4d, 0x3c, 0xb2, 0xa1],
        ] {
            let mut capture = little.clone();
            capture[..4].copy_from_slice(&magic);
            if magic[0] == 0xa1 {
                for start in [16, 20, 24, 28, 32, 36] {
                    capture[start..start + 4].reverse();
                }
                capture[4..6].reverse();
                capture[6..8].reverse();
            }
            assert_eq!(
                capture_frames(&capture, |f| assert_eq!(f.data, data)).unwrap(),
                "pcap"
            );
            assert!(capture_frames(&capture[..capture.len() - 1], |_| {}).is_err());
        }
        let mut pcapng = Vec::new();
        let mut block = |kind: u32, body: &[u8]| {
            let len = (12 + body.len().next_multiple_of(4)) as u32;
            pcapng.extend(kind.to_le_bytes());
            pcapng.extend(len.to_le_bytes());
            pcapng.extend(body);
            pcapng.resize(pcapng.len() + (4 - body.len() % 4) % 4, 0);
            pcapng.extend(len.to_le_bytes());
        };
        block(
            0x0a0d0d0a,
            &[
                0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
            ],
        );
        block(1, &[1, 0, 0, 0, 255, 255, 0, 0]);
        let mut enhanced = vec![0u8; 20];
        enhanced[12..16].copy_from_slice(&(data.len() as u32).to_le_bytes());
        enhanced[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        enhanced.extend(data);
        block(6, &enhanced);
        assert_eq!(
            capture_frames(&pcapng, |f| assert_eq!(f.data, data)).unwrap(),
            "pcapng"
        );
        assert!(capture_frames(&pcapng[..pcapng.len() - 1], |_| {}).is_err());
    }

    #[test]
    fn tcp_reassembly_reorders_and_handles_retransmits_and_gaps() {
        let mut flow = Flow {
            first_index: 0,
            parts: vec![(103, b"def"), (100, b"abc"), (101, b"bcde")],
        };
        assert_eq!(flow_bytes(&mut flow), (b"abcdef".to_vec(), false));
        flow.parts.push((109, b"gap"));
        assert_eq!(flow_bytes(&mut flow), (b"abcdef".to_vec(), true));
    }
}

fn malformed() -> McpError {
    McpError::invalid_argument(
        "Invalid or truncated PCAP/PCAPNG. Select a complete capture file_id.",
    )
}

fn capture_frames<'a>(
    bytes: &'a [u8],
    mut visit: impl FnMut(Frame<'a>),
) -> Result<&'static str, McpError> {
    let mut index = 0;
    let magic = bytes.get(..4).ok_or_else(malformed)?;
    if magic != [0x0a, 0x0d, 0x0d, 0x0a] {
        let (order, ticks) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, 1e6),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, 1e6),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, 1e9),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, 1e9),
            _ => return Err(malformed()),
        };
        let header = bytes.get(..24).ok_or_else(malformed)?;
        let link = order.u32(&header[20..]) & 0xffff;
        let mut tail = &bytes[24..];
        while !tail.is_empty() {
            let hdr = tail.get(..16).ok_or_else(malformed)?;
            let len = order.u32(&hdr[8..]) as usize;
            let end = 16usize.checked_add(len).ok_or_else(malformed)?;
            let data = tail.get(16..end).ok_or_else(malformed)?;
            let timestamp = f64::from(order.u32(hdr)) + f64::from(order.u32(&hdr[4..])) / ticks;
            visit(Frame {
                index,
                timestamp: Some(timestamp),
                original_len: order.u32(&hdr[12..]),
                data,
                link,
            });
            tail = &tail[end..];
            index += 1;
        }
        return Ok("pcap");
    }

    let mut order = Endian::Little;
    let mut interfaces = Vec::new();
    let mut tail = bytes;
    while !tail.is_empty() {
        let header = tail.get(..12).ok_or_else(malformed)?;
        let is_section = &header[..4] == magic;
        if is_section {
            order = match &header[8..12] {
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
                _ => return Err(malformed()),
            };
            interfaces.clear();
        }
        let len = order.u32(&header[4..]) as usize;
        if len < 12 || !len.is_multiple_of(4) {
            return Err(malformed());
        }
        let block = tail.get(..len).ok_or_else(malformed)?;
        if order.u32(&block[len - 4..]) as usize != len {
            return Err(malformed());
        }
        let body = &block[8..len - 4];
        match order.u32(header) {
            0x0a0d0d0a if body.len() < 16 => return Err(malformed()),
            1 => {
                if body.len() < 8 || interfaces.len() >= 4096 {
                    return Err(malformed());
                }
                let mut interface = Interface {
                    link: u32::from(order.u16(body)),
                    ticks_per_second: 1e6,
                    offset_seconds: 0,
                };
                let mut options = &body[8..];
                while !options.is_empty() {
                    let hdr = options.get(..4).ok_or_else(malformed)?;
                    let kind = order.u16(hdr);
                    if kind == 0 {
                        break;
                    }
                    let length = usize::from(order.u16(&hdr[2..]));
                    let data = options.get(4..4 + length).ok_or_else(malformed)?;
                    match (kind, data) {
                        (9, [resolution]) if resolution & 128 != 0 => {
                            interface.ticks_per_second = 2f64.powi(i32::from(resolution & 127));
                        }
                        (9, [resolution]) => {
                            interface.ticks_per_second = 10f64.powi(i32::from(*resolution))
                        }
                        (14, data) if data.len() == 8 => {
                            let raw = <[u8; 8]>::try_from(data).map_err(|_| malformed())?;
                            interface.offset_seconds = match order {
                                Endian::Little => i64::from_le_bytes(raw),
                                Endian::Big => i64::from_be_bytes(raw),
                            };
                        }
                        _ => {}
                    }
                    options = options
                        .get(4 + length.next_multiple_of(4)..)
                        .ok_or_else(malformed)?;
                }
                interfaces.push((interface, order.u32(&body[4..])));
            }
            2 | 6 => {
                if body.len() < 20 {
                    return Err(malformed());
                }
                let interface_id = if order.u32(header) == 2 {
                    u32::from(order.u16(body))
                } else {
                    order.u32(body)
                };
                let (iface, _) = interfaces
                    .get(interface_id as usize)
                    .ok_or_else(malformed)?;
                let ticks =
                    (u64::from(order.u32(&body[4..])) << 32) | u64::from(order.u32(&body[8..]));
                let cap_len = order.u32(&body[12..]) as usize;
                let end = 20usize.checked_add(cap_len).ok_or_else(malformed)?;
                let data = body.get(20..end).ok_or_else(malformed)?;
                visit(Frame {
                    index,
                    timestamp: Some(
                        ticks as f64 / iface.ticks_per_second + iface.offset_seconds as f64,
                    ),
                    original_len: order.u32(&body[16..]),
                    data,
                    link: iface.link,
                });
                index += 1;
            }
            3 => {
                if body.len() < 4 {
                    return Err(malformed());
                }
                let (iface, snap_len) = interfaces.first().ok_or_else(malformed)?;
                let original_len = order.u32(body);
                let capture_len = if *snap_len == 0 {
                    original_len
                } else {
                    original_len.min(*snap_len)
                };
                let data = body
                    .get(4..4usize.saturating_add(capture_len as usize))
                    .ok_or_else(malformed)?;
                visit(Frame {
                    index,
                    timestamp: None,
                    original_len,
                    data,
                    link: iface.link,
                });
                index += 1;
            }
            _ => {}
        }
        tail = &tail[len..];
    }
    Ok("pcapng")
}

#[derive(Default)]
struct Packet<'a> {
    source_mac: Option<String>,
    dest_mac: Option<String>,
    source_ip: Option<IpAddr>,
    dest_ip: Option<IpAddr>,
    ip_checksum: Option<bool>,
    transport_checksum: Option<bool>,
    protocol: Option<u8>,
    source_port: Option<u16>,
    dest_port: Option<u16>,
    flags: Option<u8>,
    sequence: Option<u32>,
    payload: &'a [u8],
}

fn checksum_valid(parts: &[&[u8]]) -> bool {
    let mut sum = 0u64;
    for part in parts {
        let mut words = part.chunks_exact(2);
        for word in &mut words {
            sum += u64::from(u16::from_be_bytes([word[0], word[1]]));
        }
        if let [byte] = words.remainder() {
            sum += u64::from(*byte) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn u16be(bytes: &[u8]) -> u16 {
    Endian::Big.u16(bytes)
}

fn decode<'a>(frame: &Frame<'a>) -> Packet<'a> {
    let mut packet = Packet::default();
    let data = frame.data;
    let (mut kind, mut ip) = match frame.link {
        1 if data.len() >= 14 => {
            let mac = |bytes: &[u8]| {
                bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            };
            packet.dest_mac = Some(mac(&data[..6]));
            packet.source_mac = Some(mac(&data[6..12]));
            (u16be(&data[12..]), &data[14..])
        }
        101 | 12 => (
            if data.first().is_some_and(|b| b >> 4 == 6) {
                0x86dd
            } else {
                0x800
            },
            data,
        ),
        228 => (0x800, data),
        229 => (0x86dd, data),
        _ => return packet,
    };
    while matches!(kind, 0x8100 | 0x88a8 | 0x9100) && ip.len() >= 4 {
        kind = u16be(&ip[2..]);
        ip = &ip[4..];
    }
    let (transport, complete) = match kind {
        0x800 if ip.len() >= 20 && ip[0] >> 4 == 4 => {
            let header_len = usize::from(ip[0] & 15) * 4;
            let total = usize::from(u16be(&ip[2..]));
            if header_len < 20 || header_len > ip.len() || total < header_len {
                return packet;
            }
            packet.source_ip = Some(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).into());
            packet.dest_ip = Some(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]).into());
            packet.ip_checksum = Some(checksum_valid(&[&ip[..header_len]]));
            packet.protocol = Some(ip[9]);
            let frag = u16be(&ip[6..]);
            if frag & 0x1fff != 0 {
                return packet;
            }
            (
                &ip[header_len..total.min(ip.len())],
                total <= ip.len() && frag & 0x2000 == 0,
            )
        }
        0x86dd if ip.len() >= 40 && ip[0] >> 4 == 6 => {
            packet.source_ip = <[u8; 16]>::try_from(&ip[8..24])
                .ok()
                .map(|b| IpAddr::from(Ipv6Addr::from(b)));
            packet.dest_ip = <[u8; 16]>::try_from(&ip[24..40])
                .ok()
                .map(|b| IpAddr::from(Ipv6Addr::from(b)));
            let end = 40 + usize::from(u16be(&ip[4..]));
            let mut transport = &ip[40..end.min(ip.len())];
            let mut complete = end <= ip.len();
            let mut protocol = ip[6];
            while matches!(protocol, 0 | 43 | 44 | 51 | 60) {
                if transport.len() < 2 {
                    return packet;
                }
                let len = match protocol {
                    44 if transport.len() >= 8 => {
                        let fragment = u16be(&transport[2..]);
                        if fragment & 0xfff8 != 0 {
                            return packet;
                        }
                        complete &= fragment & 1 == 0;
                        8
                    }
                    44 => return packet,
                    51 => (usize::from(transport[1]) + 2) * 4,
                    _ => (usize::from(transport[1]) + 1) * 8,
                };
                protocol = transport[0];
                let Some(next) = transport.get(len..) else {
                    return packet;
                };
                transport = next;
            }
            packet.protocol = Some(protocol);
            (transport, complete)
        }
        _ => return packet,
    };
    let (header_len, length) = match packet.protocol {
        Some(6) if transport.len() >= 20 => {
            let len = usize::from(transport[12] >> 4) * 4;
            if len < 20 || len > transport.len() {
                return packet;
            }
            packet.flags = Some(transport[13]);
            packet.sequence = Some(
                Endian::Big
                    .u32(&transport[4..])
                    .wrapping_add(u32::from(transport[13] & 2 != 0)),
            );
            (len, transport.len())
        }
        Some(17) if transport.len() >= 8 => {
            let len = usize::from(u16be(&transport[4..]));
            if len < 8 {
                return packet;
            }
            (8, len)
        }
        _ => return packet,
    };
    packet.source_port = Some(u16be(transport));
    packet.dest_port = Some(u16be(&transport[2..]));
    packet.payload = &transport[header_len..length.min(transport.len())];
    if complete
        && length <= transport.len()
        && !(packet.protocol == Some(17)
            && u16be(&transport[6..]) == 0
            && matches!(packet.source_ip, Some(IpAddr::V4(_))))
    {
        let proto = packet.protocol.unwrap_or_default();
        packet.transport_checksum = match (packet.source_ip, packet.dest_ip) {
            (Some(IpAddr::V4(src)), Some(IpAddr::V4(dst))) => Some(checksum_valid(&[
                &src.octets(),
                &dst.octets(),
                &[0, proto],
                &(length as u16).to_be_bytes(),
                &transport[..length],
            ])),
            (Some(IpAddr::V6(src)), Some(IpAddr::V6(dst))) => Some(checksum_valid(&[
                &src.octets(),
                &dst.octets(),
                &(length as u32).to_be_bytes(),
                &[0, 0, 0, proto],
                &transport[..length],
            ])),
            _ => None,
        };
    }
    packet
}

fn proto_name(protocol: Option<u8>) -> &'static str {
    match protocol {
        Some(6) => "tcp",
        Some(17) => "udp",
        Some(1 | 58) => "icmp",
        _ => "other",
    }
}

fn preview(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    sanitize_and_redact_text(&text, true, RedactionPolicy::Raw).0
}

fn http_parts(bytes: &[u8]) -> Option<(&[u8], &[u8], bool)> {
    let line_end = bytes.iter().position(|&b| b == b'\n')?;
    if line_end > 8192 {
        return None;
    }
    let line = std::str::from_utf8(&bytes[..line_end]).ok()?;
    let mut words = line.split_ascii_whitespace();
    let first = words.next()?;
    let http = first.starts_with("HTTP/1.")
        || (matches!(
            first,
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "CONNECT" | "TRACE"
        ) && words.nth(1).is_some_and(|v| v.starts_with("HTTP/1.")));
    if !http {
        return None;
    }
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header = &bytes[..end + 4];
    let available = &bytes[end + 4..];
    let mut lengths = String::from_utf8_lossy(header).into_owned();
    // Transfer-Encoding overrides Content-Length. Return the captured wire body in that case.
    if lengths.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    }) {
        lengths.clear();
    }
    let declared = lengths
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .next();
    let body_len = declared.unwrap_or(available.len());
    Some((
        header,
        &available[..body_len.min(available.len())],
        body_len > available.len(),
    ))
}

fn bounded_preview(bytes: &[u8], policy: RedactionPolicy) -> String {
    // Redact with trailing context before cutting the rendered preview.
    let context = &bytes[..bytes.len().min(2048)];
    let text = preview(context);
    let safe = sanitize_and_redact_text(&text, true, policy).0;
    truncate_utf8_chars(&safe, 256).to_owned()
}

fn payload_details(bytes: &[u8], policy: RedactionPolicy) -> Value {
    let http = http_parts(bytes).map(|(header, body, body_truncated)| {
        json!({
            "header_preview": bounded_preview(header, policy),
            "body_preview": bounded_preview(body, policy),
            "body_len": body.len(),
            "body_truncated": body_truncated,
            "body_sha256": format!("{:x}", Sha256::digest(body)),
            "body_md5": format!("{:x}", Md5::digest(body))
        })
    });
    json!({
        "payload_len": bytes.len(), "payload_preview": bounded_preview(bytes, policy),
        "payload_sha256": format!("{:x}", Sha256::digest(bytes)),
        "payload_md5": format!("{:x}", Md5::digest(bytes)), "http": http
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey(IpAddr, u16, IpAddr, u16);

struct Flow<'a> {
    first_index: usize,
    parts: Vec<(u32, &'a [u8])>,
}

fn flow_bytes(flow: &mut Flow<'_>) -> (Vec<u8>, bool) {
    let seq = flow.parts[0].0;
    flow.parts.sort_by_key(|(n, _)| n.wrapping_sub(seq) as i32);
    let base = flow.parts[0].0;
    let mut bytes = Vec::new();
    for &(n, part) in &flow.parts {
        let offset = n.wrapping_sub(base) as usize;
        if offset > bytes.len() {
            return (bytes, true);
        }
        let overlap = bytes.len() - offset;
        let common = overlap.min(part.len());
        if bytes[offset..offset + common] != part[..common] {
            return (bytes, true);
        }
        if part.len() > overlap {
            bytes.extend_from_slice(&part[overlap..]);
        }
    }
    (bytes, false)
}

pub(super) fn inspect(
    bytes: &[u8],
    args: &Map<String, Value>,
    limit: usize,
    offset: usize,
    policy: RedactionPolicy,
) -> Result<ArtifactPage, McpError> {
    let mode = opt_str(args, "mode")?.unwrap_or("summary");
    if !matches!(mode, "summary" | "packets" | "stream") {
        return Err(McpError::invalid_argument(
            "Choose mode=summary, packets or stream.",
        ));
    }
    let ip = opt_str(args, "ip")?
        .map(str::parse::<IpAddr>)
        .transpose()
        .map_err(|_| McpError::invalid_argument("ip requires an IPv4 or IPv6 address."))?;
    let port = opt_u64(args, "port")?
        .map(u16::try_from)
        .transpose()
        .map_err(|_| McpError::invalid_argument("port must be between 0 and 65535."))?;
    let proto = opt_str(args, "protocol")?;
    if proto.is_some_and(|p| !matches!(p, "tcp" | "udp" | "icmp" | "other")) {
        return Err(McpError::invalid_argument(
            "Use protocol=tcp, udp, icmp or other.",
        ));
    }
    let index = opt_usize(args, "packet_index")?;
    let mut packets = 0;
    let mut matched = 0;
    let mut protocols = BTreeMap::<&str, usize>::new();
    let mut links = BTreeMap::<u32, usize>::new();
    let mut frames = Vec::new();
    let mut flows = BTreeMap::<FlowKey, Flow>::new();
    let mut flow_limit = false;
    let mut udp = Vec::new();
    let format = capture_frames(bytes, |frame| {
        packets += 1;
        let pkt = decode(&frame);
        let protocol = proto_name(pkt.protocol);
        if index.is_some_and(|i| i != frame.index)
            || proto.is_some_and(|p| p != protocol)
            || ip.is_some_and(|i| Some(i) != pkt.source_ip && Some(i) != pkt.dest_ip)
            || port.is_some_and(|p| Some(p) != pkt.source_port && Some(p) != pkt.dest_port)
        {
            return;
        }
        let position = matched;
        matched += 1;
        *protocols.entry(protocol).or_default() += 1;
        *links.entry(frame.link).or_default() += 1;
        if mode == "packets" && (offset..offset + limit).contains(&position) {
            frames.push(json!({
                "packet_index": frame.index, "timestamp_unix": frame.timestamp, "capture_len": frame.data.len(),
                "original_len": frame.original_len, "link_type": frame.link,
                "source_mac": pkt.source_mac, "dest_mac": pkt.dest_mac,
                "source_ip": pkt.source_ip, "dest_ip": pkt.dest_ip, "protocol": protocol,
                "source_port": pkt.source_port, "dest_port": pkt.dest_port, "tcp_flags": pkt.flags,
                "ipv4_checksum_valid": pkt.ip_checksum, "transport_checksum_valid": pkt.transport_checksum,
                "payload_len": pkt.payload.len(), "payload_preview": bounded_preview(pkt.payload, policy)
            }));
        }
        if mode != "stream" || pkt.payload.is_empty() {
            return;
        }
        if let (Some(src), Some(sp), Some(dst), Some(dp)) =
            (pkt.source_ip, pkt.source_port, pkt.dest_ip, pkt.dest_port)
        {
            let key = FlowKey(src, sp, dst, dp);
            if let Some(seq) = pkt.sequence {
                if flows.len() >= 16_384 && !flows.contains_key(&key) {
                    flow_limit = true;
                } else {
                    flows
                        .entry(key)
                        .or_insert_with(|| Flow {
                            first_index: frame.index,
                            parts: Vec::new(),
                        })
                        .parts
                        .push((seq, pkt.payload));
                }
            } else {
                udp.push((frame.index, key, pkt.payload));
            }
        }
    })?;
    if flow_limit {
        return Err(McpError::invalid_argument(
            "Too many TCP flows. Narrow stream inspection using ip or port.",
        ));
    }

    let total = match mode {
        "summary" => 0,
        "packets" => matched,
        _ => {
            let mut streams = flows
                .into_iter()
                .map(|(key, flow)| (flow.first_index, key, Some(flow), &[][..]))
                .chain(
                    udp.into_iter()
                        .map(|(i, key, payload)| (i, key, None, payload)),
                )
                .collect::<Vec<_>>();
            streams.sort_unstable_by_key(|stream| stream.0);
            let total = streams.len();
            for (first, FlowKey(src, sp, dst, dp), flow, udp_payload) in
                streams.into_iter().skip(offset).take(limit)
            {
                let (transport, payload, interrupted) = if let Some(mut flow) = flow {
                    let (bytes, interrupted) = flow_bytes(&mut flow);
                    ("tcp", std::borrow::Cow::Owned(bytes), interrupted)
                } else {
                    ("udp", std::borrow::Cow::Borrowed(udp_payload), false)
                };
                let mut item = payload_details(&payload, policy);
                item["packet_index"] = json!(first);
                item["source_ip"] = json!(src);
                item["dest_ip"] = json!(dst);
                item["source_port"] = json!(sp);
                item["dest_port"] = json!(dp);
                item["protocol"] = json!(transport);
                item["interrupted"] = json!(interrupted);
                frames.push(item);
            }
            total
        }
    };
    Ok(ArtifactPage {
        more: offset + frames.len() < total,
        items: frames,
        total: Some(total),
        next_cursor: None,
        meta: json!({
            "mode": mode, "format": format, "packet_count": packets, "matched_packets": matched,
            "protocol_counts": protocols, "link_type_counts": links
        }),
    })
}

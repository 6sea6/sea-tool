//! Stdio-to-Loopback-HTTP MCP bridge (`seatool-mcp --bridge http://127.0.0.1:<port>/mcp --token <tok>`).
//! Allows stdio-only MCP clients (e.g. Claude Desktop) to route live through SeaTool.exe's
//! embedded Streamable HTTP + live SSE server so the desktop UI monitors AI execution in real time.

use crate::case_store::load_config;
use crate::mcp::handlers::McpServer;
use crate::mcp::http_transport::{read_http_body_sync, McpRequestProcessor, ProgressCallback};
use crate::mcp::schema::{
    JsonRpcRequest, JsonRpcResponse, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Validates that `--bridge <url>` targets strictly loopback `127.0.0.1:<port>` or `localhost:<port>`.
pub fn parse_loopback_bridge_url(url: &str) -> Result<(SocketAddr, String, String), String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("--bridge URL must start with http://127.0.0.1:<port> (got '{url}')"))?;

    let (authority, path) = match rest.split_once('/') {
        Some((auth, p)) => (auth, format!("/{p}")),
        None => (rest, "/mcp".to_string()),
    };

    if authority.contains('@') || authority.contains(char::is_whitespace) || authority.is_empty() {
        return Err(format!("Invalid --bridge URL authority: '{authority}'"));
    }

    let (host, port_str) = authority
        .split_once(':')
        .ok_or_else(|| format!("--bridge URL must include explicit port: '{url}'"))?;

    let host_lower = host.to_ascii_lowercase();
    if !matches!(host_lower.as_str(), "127.0.0.1" | "localhost") {
        return Err(format!(
            "Security policy violation: --bridge ONLY allows loopback 127.0.0.1 or localhost, refusing '{host}'"
        ));
    }

    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("Invalid --bridge port '{port_str}': {e}"))?;
    if port == 0 {
        return Err("--bridge port must be >= 1".to_string());
    }

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let host_header = format!("{host_lower}:{port}");
    Ok((addr, host_header, path))
}

enum BridgeError {
    ConnectFailed(String),
    EndpointMismatch(String),
    HttpStatus { code: u16, msg: String },
    Other(String),
}

impl BridgeError {
    fn into_message(self) -> String {
        match self {
            Self::ConnectFailed(m) | Self::EndpointMismatch(m) | Self::Other(m) => m,
            Self::HttpStatus { code, msg } => format!("Embedded MCP returned HTTP {code}: {msg}"),
        }
    }
}

fn is_valid_jsonrpc_frame(s: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(s) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
        && (obj.contains_key("result") || obj.contains_key("error") || obj.contains_key("method"))
}

/// Bridges NDJSON JSON-RPC 2.0 frames from `reader` over loopback Streamable HTTP + live SSE
/// to `url` with `Authorization: Bearer <token>`, writing response and live progress frames to `writer`.
pub fn run_stdio_bridge_loop<R: Read, W: Write + Send + 'static>(
    url: &str,
    token: &str,
    reader: R,
    writer: W,
) -> Result<(), String> {
    run_stdio_bridge_loop_with_fallback(url, token, None, None, reader, writer)
}

/// Bridges NDJSON JSON-RPC 2.0 frames to `SeaTool.exe`'s embedded HTTP/SSE server, seamlessly
/// falling back to an in-process `McpServer` when the desktop GUI is not running yet and
/// hot-attaching (with automatic `initialize` + `config.json` port/token refresh) once it starts.
pub fn run_stdio_bridge_loop_with_fallback<R: Read, W: Write + Send + 'static>(
    url: &str,
    token: &str,
    fallback_server: Option<Arc<McpServer>>,
    config_path: Option<PathBuf>,
    reader: R,
    writer: W,
) -> Result<(), String> {
    if token.trim().is_empty() {
        return Err("--bridge requires a non-empty --token <secret>".to_string());
    }
    let (mut addr, mut host_header, path) = parse_loopback_bridge_url(url)?;
    let mut active_token = token.to_string();
    let cli_allow_raw_pii = fallback_server
        .as_ref()
        .is_some_and(|srv| srv.allow_raw_pii());

    let mut buf_reader = BufReader::new(reader);
    let shared_writer = Arc::new(Mutex::new(writer));
    let mut session_id: Option<String> = None;
    let mut init_params: Option<Value> = None;

    let write_line = |w: &Arc<Mutex<W>>, json_line: &str| -> Result<(), String> {
        let mut guard = w
            .lock()
            .map_err(|_| "stdout writer lock poisoned".to_string())?;
        writeln!(guard, "{json_line}").map_err(|e| format!("write bridge frame failed: {e}"))?;
        guard
            .flush()
            .map_err(|e| format!("flush bridge frame failed: {e}"))?;
        Ok(())
    };

    let mut line = String::new();
    loop {
        line.clear();
        let n = buf_reader
            .read_line(&mut line)
            .map_err(|e| format!("read stdin line failed: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {e}"),
                    None,
                );
                write_line(
                    &shared_writer,
                    &serde_json::to_string(&err_resp).unwrap_or_default(),
                )?;
                continue;
            }
        };

        if req.jsonrpc != "2.0" {
            let err_resp = JsonRpcResponse::err(
                req.id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: jsonrpc must be '2.0'",
                None,
            );
            write_line(
                &shared_writer,
                &serde_json::to_string(&err_resp).unwrap_or_default(),
            )?;
            continue;
        }

        if req.method == "initialize" {
            init_params = req.params.clone();
        }

        let is_notification = req.id.is_none();
        let req_id_for_err = req.id.clone().unwrap_or(Value::Null);
        let req_method = req.method.clone();

        match forward_with_hot_attach(
            &mut addr,
            &mut host_header,
            &path,
            &mut active_token,
            &mut session_id,
            init_params.as_ref(),
            config_path.as_deref(),
            trimmed,
            &req_method,
            is_notification,
            &shared_writer,
            &write_line,
        ) {
            Ok(()) => {}
            Err(BridgeError::ConnectFailed(msg)) | Err(BridgeError::EndpointMismatch(msg)) => {
                if let Some(srv) = &fallback_server {
                    if let Some(cfg_p) = config_path.as_deref() {
                        let cfg = load_config(cfg_p);
                        if !cfg.workspace_root.trim().is_empty() {
                            srv.set_workspace_root(PathBuf::from(cfg.workspace_root.trim()));
                        }
                        srv.set_allow_raw_pii(cli_allow_raw_pii || cfg.mcp_allow_raw_pii);
                    }
                    let w_cb = Arc::clone(&shared_writer);
                    let progress_cb: ProgressCallback = Arc::new(move |notif| {
                        if let Ok(notif_json) = serde_json::to_string(&notif) {
                            if let Ok(mut guard) = w_cb.lock() {
                                let _ = writeln!(guard, "{notif_json}");
                                let _ = guard.flush();
                            }
                        }
                    });
                    let resp_opt = match srv.handle_json_rpc(req, None, Some(progress_cb)) {
                        Ok(opt) => opt,
                        Err(e) => Some(JsonRpcResponse::err(
                            req_id_for_err,
                            e.code,
                            e.message,
                            e.data,
                        )),
                    };
                    if let Some(resp) = resp_opt {
                        let json_str = serde_json::to_string(&resp).unwrap_or_else(|e| {
                            serde_json::to_string(&JsonRpcResponse::err(
                                Value::Null,
                                JSONRPC_INTERNAL_ERROR,
                                format!("Serialize response failed: {e}"),
                                None,
                            ))
                            .unwrap_or_default()
                        });
                        write_line(&shared_writer, &json_str)?;
                    }
                } else if !is_notification {
                    let rpc_err = JsonRpcResponse::err(req_id_for_err, -32000, msg, None);
                    write_line(
                        &shared_writer,
                        &serde_json::to_string(&rpc_err).unwrap_or_default(),
                    )?;
                }
            }
            Err(err) => {
                if !is_notification {
                    let rpc_err =
                        JsonRpcResponse::err(req_id_for_err, -32000, err.into_message(), None);
                    write_line(
                        &shared_writer,
                        &serde_json::to_string(&rpc_err).unwrap_or_default(),
                    )?;
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn forward_with_hot_attach<W: Write + Send + 'static, F>(
    addr: &mut SocketAddr,
    host_header: &mut String,
    path: &str,
    active_token: &mut String,
    session_id: &mut Option<String>,
    init_params: Option<&Value>,
    config_path: Option<&Path>,
    body_json: &str,
    req_method: &str,
    is_notification: bool,
    shared_writer: &Arc<Mutex<W>>,
    write_line: &F,
) -> Result<(), BridgeError>
where
    F: Fn(&Arc<Mutex<W>>, &str) -> Result<(), String>,
{
    if session_id.is_none() && req_method != "initialize" {
        if let Some(params) = init_params {
            match send_silent_initialize(*addr, host_header, path, active_token, params) {
                Ok(sid_opt) => *session_id = sid_opt,
                Err(BridgeError::EndpointMismatch(m)) => {
                    if !try_refresh_and_silent_initialize(
                        addr,
                        host_header,
                        path,
                        active_token,
                        session_id,
                        config_path,
                        params,
                    ) {
                        return Err(BridgeError::EndpointMismatch(m));
                    }
                }
                Err(BridgeError::ConnectFailed(_)) | Err(BridgeError::HttpStatus { code: 401, .. }) => {
                    let _ = try_refresh_and_silent_initialize(
                        addr,
                        host_header,
                        path,
                        active_token,
                        session_id,
                        config_path,
                        params,
                    );
                }
                Err(_) => {}
            }
        }
    }

    match forward_frame_http(
        *addr,
        host_header,
        path,
        active_token,
        session_id,
        body_json,
        is_notification,
        shared_writer,
        write_line,
    ) {
        Ok(()) => Ok(()),
        Err(BridgeError::HttpStatus { code: 404, .. }) => {
            *session_id = None;
            if req_method != "initialize" {
                if let Some(params) = init_params {
                    match send_silent_initialize(*addr, host_header, path, active_token, params) {
                        Ok(sid_opt) => *session_id = sid_opt,
                        Err(BridgeError::EndpointMismatch(m)) => {
                            if !try_refresh_and_silent_initialize(
                                addr,
                                host_header,
                                path,
                                active_token,
                                session_id,
                                config_path,
                                params,
                            ) {
                                return Err(BridgeError::EndpointMismatch(m));
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            match forward_frame_http(
                *addr,
                host_header,
                path,
                active_token,
                session_id,
                body_json,
                is_notification,
                shared_writer,
                write_line,
            ) {
                Ok(()) => Ok(()),
                Err(BridgeError::HttpStatus { code: 404, msg }) => {
                    Err(BridgeError::EndpointMismatch(format!(
                        "目标端口返回 HTTP 404，非 SeaTool MCP 服务: {msg}"
                    )))
                }
                Err(other) => Err(other),
            }
        }
        Err(
            orig_err @ (BridgeError::EndpointMismatch(_)
            | BridgeError::ConnectFailed(_)
            | BridgeError::HttpStatus { code: 401, .. }),
        ) => {
            if try_refresh_and_forward_frame(
                addr,
                host_header,
                path,
                active_token,
                session_id,
                init_params,
                config_path,
                body_json,
                req_method,
                is_notification,
                shared_writer,
                write_line,
            ) {
                Ok(())
            } else {
                Err(orig_err)
            }
        }
        Err(other) => Err(other),
    }
}

fn try_refresh_and_silent_initialize(
    addr: &mut SocketAddr,
    host_header: &mut String,
    path: &str,
    active_token: &mut String,
    session_id: &mut Option<String>,
    config_path: Option<&Path>,
    params: &Value,
) -> bool {
    let orig_addr = *addr;
    let orig_host = host_header.clone();
    let orig_token = active_token.clone();
    if !refresh_target_from_config(addr, host_header, active_token, config_path) {
        return false;
    }
    match send_silent_initialize(*addr, host_header, path, active_token, params) {
        Ok(sid_opt) => {
            *session_id = sid_opt;
            true
        }
        Err(_) => {
            *addr = orig_addr;
            *host_header = orig_host;
            *active_token = orig_token;
            *session_id = None;
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_refresh_and_forward_frame<W: Write + Send + 'static, F>(
    addr: &mut SocketAddr,
    host_header: &mut String,
    path: &str,
    active_token: &mut String,
    session_id: &mut Option<String>,
    init_params: Option<&Value>,
    config_path: Option<&Path>,
    body_json: &str,
    req_method: &str,
    is_notification: bool,
    shared_writer: &Arc<Mutex<W>>,
    write_line: &F,
) -> bool
where
    F: Fn(&Arc<Mutex<W>>, &str) -> Result<(), String>,
{
    let orig_addr = *addr;
    let orig_host = host_header.clone();
    let orig_token = active_token.clone();
    if !refresh_target_from_config(addr, host_header, active_token, config_path) {
        return false;
    }
    *session_id = None;
    if req_method != "initialize" {
        if let Some(params) = init_params {
            match send_silent_initialize(*addr, host_header, path, active_token, params) {
                Ok(sid_opt) => *session_id = sid_opt,
                Err(_) => {
                    *addr = orig_addr;
                    *host_header = orig_host;
                    *active_token = orig_token;
                    *session_id = None;
                    return false;
                }
            }
        }
    }
    if forward_frame_http(
        *addr,
        host_header,
        path,
        active_token,
        session_id,
        body_json,
        is_notification,
        shared_writer,
        write_line,
    )
    .is_ok()
    {
        true
    } else {
        *addr = orig_addr;
        *host_header = orig_host;
        *active_token = orig_token;
        *session_id = None;
        false
    }
}

fn refresh_target_from_config(
    addr: &mut SocketAddr,
    host_header: &mut String,
    active_token: &mut String,
    config_path: Option<&Path>,
) -> bool {
    let Some(cfg_p) = config_path else {
        return false;
    };
    let cfg = load_config(cfg_p);
    let tok = cfg.mcp_bearer_token.trim();
    if cfg.mcp_port == 0 || tok.is_empty() {
        return false;
    }
    if cfg.mcp_port == addr.port() && tok == active_token.as_str() {
        return false;
    }
    *addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.mcp_port);
    *host_header = format!("127.0.0.1:{}", cfg.mcp_port);
    *active_token = tok.to_string();
    true
}

fn send_silent_initialize(
    addr: SocketAddr,
    host_header: &str,
    path: &str,
    token: &str,
    params: &Value,
) -> Result<Option<String>, BridgeError> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": "__bridge_attach_init",
        "method": "initialize",
        "params": params,
    })
    .to_string();

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(350))
        .map_err(|e| BridgeError::ConnectFailed(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Origin: http://127.0.0.1\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| BridgeError::Other(format!("silent initialize write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| BridgeError::Other(format!("silent initialize flush failed: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| BridgeError::ConnectFailed(format!("silent initialize status read failed: {e}")))?;
    if n == 0 {
        return Err(BridgeError::ConnectFailed("empty silent initialize response".to_string()));
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut sid_opt = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    loop {
        let mut hdr_line = String::new();
        let hn = reader
            .read_line(&mut hdr_line)
            .map_err(|e| BridgeError::Other(format!("silent initialize header read failed: {e}")))?;
        if hn == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
        if let Some((k, v)) = hdr_line.trim_end_matches(['\r', '\n']).split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "mcp-session-id" && !val.is_empty() {
                sid_opt = Some(val.to_string());
            } else if kl == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    if matches!(status_code, 404 | 405 | 501 | 502 | 503) {
        return Err(BridgeError::EndpointMismatch(format!(
            "目标回环端口返回 HTTP {status_code}，非 SeaTool MCP 服务"
        )));
    }

    if status_code != 200 {
        return Err(BridgeError::HttpStatus {
            code: status_code,
            msg: "silent initialize rejected".to_string(),
        });
    }

    let body = read_remaining_http_body(&mut reader, is_chunked, content_length)
        .map_err(BridgeError::Other)?;
    let trimmed_body = String::from_utf8_lossy(&body).trim().to_string();
    let parsed_init: Value = serde_json::from_str(&trimmed_body).map_err(|_| {
        BridgeError::EndpointMismatch("目标端口 200 响应不是合法 JSON-RPC 载荷，已拒绝桥接".to_string())
    })?;
    let is_seatool = parsed_init
        .get("result")
        .and_then(|r| r.get("serverInfo"))
        .and_then(|s| s.get("name"))
        .and_then(|n| n.as_str())
        == Some("seatool-mcp");
    if parsed_init.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") || !is_seatool {
        return Err(BridgeError::EndpointMismatch(
            "目标端口响应缺少 seatool-mcp 身份标识，识别为异构本地服务".to_string(),
        ));
    }

    if let Some(ref sid) = sid_opt {
        if let Ok(mut notif_stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(350)) {
            let notif_body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
            let notif_req = format!(
                "POST {path} HTTP/1.1\r\n\
                 Host: {host_header}\r\n\
                 Origin: http://127.0.0.1\r\n\
                 Authorization: Bearer {token}\r\n\
                 Mcp-Session-Id: {sid}\r\n\
                 Accept: application/json\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{notif_body}",
                notif_body.len()
            );
            let _ = notif_stream.write_all(notif_req.as_bytes());
            let _ = notif_stream.flush();
        }
    }

    Ok(sid_opt)
}

#[allow(clippy::too_many_arguments)]
fn forward_frame_http<W: Write + Send + 'static, F>(
    addr: SocketAddr,
    host_header: &str,
    path: &str,
    token: &str,
    session_id: &mut Option<String>,
    body_json: &str,
    is_notification: bool,
    shared_writer: &Arc<Mutex<W>>,
    write_line: &F,
) -> Result<(), BridgeError>
where
    F: Fn(&Arc<Mutex<W>>, &str) -> Result<(), String>,
{
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(350)).map_err(|e| {
        BridgeError::ConnectFailed(format!(
            "无法连接 SeaTool 嵌入式 MCP 服务 ({addr})，请确认 SeaTool.exe 已开启 MCP 服务: {e}"
        ))
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let accept_hdr = if is_notification {
        "application/json"
    } else {
        "text/event-stream"
    };

    let mut req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Origin: http://127.0.0.1\r\n\
         Authorization: Bearer {token}\r\n\
         Accept: {accept_hdr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n",
        body_json.len()
    );
    if let Some(sid) = session_id.as_deref() {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body_json);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| BridgeError::Other(format!("bridge HTTP write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| BridgeError::Other(format!("bridge HTTP flush failed: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| BridgeError::ConnectFailed(format!("bridge HTTP status read failed: {e}")))?;
    if n == 0 {
        return Err(BridgeError::ConnectFailed(
            "bridge received empty HTTP response".to_string(),
        ));
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut is_sse = false;
    loop {
        let mut hdr_line = String::new();
        let hn = reader
            .read_line(&mut hdr_line)
            .map_err(|e| BridgeError::Other(format!("bridge HTTP header read failed: {e}")))?;
        if hn == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
        if let Some((k, v)) = hdr_line.trim_end_matches(['\r', '\n']).split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "mcp-session-id" && !val.is_empty() {
                *session_id = Some(val);
            } else if kl == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if kl == "content-type" && val.to_ascii_lowercase().contains("text/event-stream")
            {
                is_sse = true;
            }
        }
    }

    if status_code == 202 || is_notification {
        return Ok(());
    }

    if status_code != 200 {
        let err_bytes = read_remaining_http_body(&mut reader, is_chunked, content_length)
            .map_err(BridgeError::Other)?;
        let err_txt = String::from_utf8_lossy(&err_bytes).trim().to_string();
        if matches!(status_code, 405 | 501 | 502 | 503) {
            return Err(BridgeError::EndpointMismatch(format!(
                "目标回环端口返回 HTTP {status_code}，非 SeaTool MCP 服务: {err_txt}"
            )));
        }
        return Err(BridgeError::HttpStatus {
            code: status_code,
            msg: err_txt,
        });
    }

    if is_sse {
        let mut sse_parser = SseEventParser::default();
        let emit_valid_sse = |frame_json: &str| -> Result<(), BridgeError> {
            if !is_valid_jsonrpc_frame(frame_json) {
                return Err(BridgeError::EndpointMismatch(
                    "收到非 JSON-RPC SSE 帧，已拦截以防污染 stdio 流".to_string(),
                ));
            }
            write_line(shared_writer, frame_json).map_err(BridgeError::Other)
        };
        if is_chunked {
            loop {
                let mut size_line = String::new();
                let sn = reader
                    .read_line(&mut size_line)
                    .map_err(|e| BridgeError::Other(format!("bridge chunk size read failed: {e}")))?;
                if sn == 0 {
                    break;
                }
                let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
                if hex_part.is_empty() {
                    continue;
                }
                let sz = usize::from_str_radix(hex_part, 16).map_err(|e| {
                    BridgeError::Other(format!("bridge invalid chunk size '{hex_part}': {e}"))
                })?;
                if sz == 0 {
                    let mut trailer = String::new();
                    let _ = reader.read_line(&mut trailer);
                    break;
                }
                let mut chunk = vec![0u8; sz];
                reader
                    .read_exact(&mut chunk)
                    .map_err(|e| BridgeError::Other(format!("bridge chunk payload read failed: {e}")))?;
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf);

                for frame_json in sse_parser.feed(&chunk) {
                    emit_valid_sse(&frame_json)?;
                }
            }
        } else if let Some(len) = content_length {
            let mut body = vec![0u8; len];
            reader
                .read_exact(&mut body)
                .map_err(|e| BridgeError::Other(format!("bridge SSE body read failed: {e}")))?;
            for frame_json in sse_parser.feed(&body) {
                emit_valid_sse(&frame_json)?;
            }
        } else {
            let mut buf = [0u8; 4096];
            loop {
                let rn = reader
                    .read(&mut buf)
                    .map_err(|e| BridgeError::Other(format!("bridge SSE stream read failed: {e}")))?;
                if rn == 0 {
                    break;
                }
                for frame_json in sse_parser.feed(&buf[..rn]) {
                    emit_valid_sse(&frame_json)?;
                }
            }
        }
        if let Some(tail) = sse_parser.flush() {
            emit_valid_sse(&tail)?;
        }
        return Ok(());
    }

    let body = read_remaining_http_body(&mut reader, is_chunked, content_length)
        .map_err(BridgeError::Other)?;
    let trimmed_body = String::from_utf8_lossy(&body).trim().to_string();
    if trimmed_body.is_empty() {
        return Err(BridgeError::EndpointMismatch(
            "目标端口返回空响应体，非有效 SeaTool JSON-RPC 2.0 服务".to_string(),
        ));
    }
    if !is_valid_jsonrpc_frame(&trimmed_body) {
        return Err(BridgeError::EndpointMismatch(
            "目标端口返回非 JSON-RPC 2.0 载荷（如 HTML 或异构 JSON），已拦截并切换回退".to_string(),
        ));
    }
    if req_method_is_init_but_not_seatool(&trimmed_body, body_json) {
        return Err(BridgeError::EndpointMismatch(
            "目标端口响应的 serverInfo 非 seatool-mcp，识别为异构服务".to_string(),
        ));
    }
    write_line(shared_writer, &trimmed_body).map_err(BridgeError::Other)?;
    Ok(())
}

fn req_method_is_init_but_not_seatool(resp_json: &str, req_body_json: &str) -> bool {
    let Ok(req_v) = serde_json::from_str::<Value>(req_body_json) else {
        return false;
    };
    if req_v.get("method").and_then(|m| m.as_str()) != Some("initialize") {
        return false;
    }
    let Ok(resp_v) = serde_json::from_str::<Value>(resp_json) else {
        return true;
    };
    let Some(res) = resp_v.get("result") else {
        return false;
    };
    res.get("serverInfo")
        .and_then(|s| s.get("name"))
        .and_then(|n| n.as_str())
        != Some("seatool-mcp")
}

fn read_remaining_http_body<R: BufRead>(
    reader: &mut R,
    is_chunked: bool,
    content_length: Option<usize>,
) -> Result<Vec<u8>, String> {
    read_http_body_sync(reader, is_chunked, content_length)
}

#[derive(Default)]
struct SseEventParser {
    line_buf: String,
    data_lines: Vec<String>,
}

impl SseEventParser {
    fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        self.line_buf.push_str(&String::from_utf8_lossy(bytes));
        let mut emitted = Vec::new();

        while let Some(pos) = self.line_buf.find('\n') {
            let mut line = self.line_buf[..pos].to_string();
            self.line_buf.drain(..=pos);
            if line.ends_with('\r') {
                line.pop();
            }
            if line.is_empty() {
                if !self.data_lines.is_empty() {
                    let payload = self.data_lines.join("\n");
                    self.data_lines.clear();
                    let trimmed = payload.trim();
                    if !trimmed.is_empty() {
                        emitted.push(trimmed.to_string());
                    }
                }
            } else if let Some(rest) = line.strip_prefix("data:") {
                let data = rest.strip_prefix(' ').unwrap_or(rest);
                self.data_lines.push(data.to_string());
            }
        }
        emitted
    }

    fn flush(&mut self) -> Option<String> {
        if !self.line_buf.is_empty() {
            let mut line = std::mem::take(&mut self.line_buf);
            if line.ends_with('\r') {
                line.pop();
            }
            if let Some(rest) = line.strip_prefix("data:") {
                let data = rest.strip_prefix(' ').unwrap_or(rest);
                self.data_lines.push(data.to_string());
            }
        }
        if !self.data_lines.is_empty() {
            let payload = self.data_lines.join("\n");
            self.data_lines.clear();
            let trimmed = payload.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_store::create_case;
    use crate::load_and_analyze_evidence;
    use crate::mcp::http_transport::generate_random_bearer_token;
    use crate::mcp::runtime::EmbeddedMcpManager;
    use crate::mcp::telemetry::{McpActivityEvent, McpActivityObserver, McpDirectionTracker};
    use serde_json::json;
    use std::io::Cursor;
    use tempfile::TempDir;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct TrackerObs(Arc<Mutex<McpDirectionTracker>>);
    impl McpActivityObserver for TrackerObs {
        fn on_event(&self, event: McpActivityEvent) {
            self.0.lock().unwrap().apply_event(event);
        }
    }

    fn build_min_fat16_disk() -> Vec<u8> {
        let mut disk = vec![0u8; 128 * 512];
        disk[0x1BE] = 0x80;
        disk[0x1BE + 4] = 0x06;
        disk[0x1BE + 8..0x1BE + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[0x1BE + 12..0x1BE + 16].copy_from_slice(&120u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        let dbr = &mut disk[512..1024];
        dbr[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        dbr[3..11].copy_from_slice(b"MSDOS5.0");
        dbr[11..13].copy_from_slice(&512u16.to_le_bytes());
        dbr[13] = 4;
        dbr[14..16].copy_from_slice(&1u16.to_le_bytes());
        dbr[16] = 2;
        dbr[17..19].copy_from_slice(&32u16.to_le_bytes());
        dbr[19..21].copy_from_slice(&120u16.to_le_bytes());
        dbr[21] = 0xF8;
        dbr[22..24].copy_from_slice(&1u16.to_le_bytes());
        dbr[0x26] = 0x29;
        dbr[0x36..0x3E].copy_from_slice(b"FAT16   ");
        dbr[510] = 0x55;
        dbr[511] = 0xAA;

        for fsec in [2usize, 3usize] {
            let base = fsec * 512;
            disk[base..base + 3].copy_from_slice(&[0xF8, 0xFF, 0xFF]);
        }
        disk
    }

    #[test]
    fn bridge_validates_loopback_and_streams_live_sse_through_embedded_server() {
        assert!(parse_loopback_bridge_url("http://127.0.0.1:8787/mcp").is_ok());
        assert!(parse_loopback_bridge_url("http://localhost:8787/mcp").is_ok());
        assert!(parse_loopback_bridge_url("http://0.0.0.0:8787/mcp").is_err());
        assert!(parse_loopback_bridge_url("http://192.168.1.5:8787/mcp").is_err());
        assert!(parse_loopback_bridge_url("https://127.0.0.1:8787/mcp").is_err());

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("cases");
        let ev_dir = tmp.path().join("ev");
        std::fs::create_dir_all(&ev_dir).unwrap();
        let img = ev_dir.join("bridge_test.dd");
        std::fs::write(&img, build_min_fat16_disk()).unwrap();

        let meta = create_case(&ws, "BridgeTest", "auditor").unwrap();
        load_and_analyze_evidence(std::path::Path::new(&meta.case_dir), &img, None, |_, _| {})
            .unwrap();

        let tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
        let obs: Arc<dyn McpActivityObserver> = Arc::new(TrackerObs(Arc::clone(&tracker)));
        let mgr = EmbeddedMcpManager::new(ws, false, obs);
        let tok = generate_random_bearer_token().unwrap();
        let addr = mgr.start(0, tok.clone()).unwrap();
        let url = format!("http://{addr}/mcp");

        let input = format!(
            "{}\n{}\n{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":crate::mcp::schema::MCP_PROTOCOL_VERSION,"clientInfo":{"name":"claude-bridge-test","version":"1.0"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"seatool_verify_evidence_integrity","arguments":{"case_id":meta.case_id},"_meta":{"progressToken":"p-1"}}})
        );

        let out_buf = SharedBuf::default();
        run_stdio_bridge_loop(&url, &tok, Cursor::new(input.as_bytes()), out_buf.clone()).unwrap();
        let out_str = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();

        // Expected: init resp, tools/list resp, >=1 progress notification, verify resp
        assert!(
            lines.len() >= 4,
            "expected init + tools/list + live progress + final verify, got {} lines: {lines:?}",
            lines.len()
        );
        let has_progress = lines.iter().any(|l| l.contains("notifications/progress"));
        assert!(has_progress, "expected live notifications/progress via SSE bridge");
        assert!(lines.last().unwrap().contains("\"id\":3"));

        let snap = tracker.lock().unwrap().clone();
        assert!(snap.active_client.contains("claude-bridge-test"));
        assert!(snap.total_calls >= 3);
        assert!(snap.trajectory_text().contains("线索与验真"));

        mgr.stop();
    }

    struct ChannelReader {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        cur: Vec<u8>,
        pos: usize,
    }

    impl Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            while self.pos >= self.cur.len() {
                match self.rx.recv() {
                    Ok(next) => {
                        self.cur = next;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let n = (self.cur.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn bridge_fallback_handles_offline_init_then_hot_attaches_when_gui_starts() {
        use crate::case_store::{save_config, AppConfig};

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("cases");
        std::fs::create_dir_all(&ws).unwrap();
        create_case(&ws, "HotAttachCase", "investigator").unwrap();

        // Reserve an unused loopback port and close it so GUI appears offline initially
        let free_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = free_listener.local_addr().unwrap().port();
        drop(free_listener);

        let cfg_path = tmp.path().join("config.json");
        let stale_tok = "stale-initial-token".to_string();
        let mut cfg = AppConfig {
            workspace_root: ws.to_string_lossy().replace('\\', "/"),
            last_actor: "tester".to_string(),
            mcp_port: closed_port,
            mcp_auto_start: true,
            mcp_allow_raw_pii: false,
            mcp_bearer_token: stale_tok.clone(),
            ..AppConfig::default()
        };
        save_config(&cfg_path, &cfg).unwrap();

        let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let out_buf = SharedBuf::default();
        let out_clone = out_buf.clone();
        let fallback = Arc::new(McpServer::new(ws.clone(), false));
        let cfg_path_thread = cfg_path.clone();
        let url = format!("http://127.0.0.1:{closed_port}/mcp");
        let stale_tok_thread = stale_tok.clone();

        let bridge_thread = std::thread::spawn(move || {
            let reader = ChannelReader {
                rx: in_rx,
                cur: Vec::new(),
                pos: 0,
            };
            run_stdio_bridge_loop_with_fallback(
                &url,
                &stale_tok_thread,
                Some(fallback),
                Some(cfg_path_thread),
                reader,
                out_clone,
            )
            .unwrap();
            let _ = done_tx.send(());
        });

        // Phase A: GUI is offline -> initialize + notifications/initialized + tools/list must succeed via fallback
        in_tx
            .send(
                format!(
                    "{}\n{}\n{}\n",
                    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":crate::mcp::schema::MCP_PROTOCOL_VERSION,"clientInfo":{"name":"antigravity-e2e","version":"1.0"}}}),
                    json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                    json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
                )
                .into_bytes(),
            )
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let out_s = String::from_utf8_lossy(&out_buf.0.lock().unwrap()).to_string();
            if out_s.lines().count() >= 2 {
                assert!(out_s.contains("\"id\":1"));
                assert!(out_s.contains("\"id\":2"));
                assert!(out_s.contains("seatool_list_cases"));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for offline fallback responses, got: {out_s}"
            );
            std::thread::sleep(Duration::from_millis(15));
        }

        // Phase B: GUI starts mid-session on a new ephemeral port + rotated token -> config.json updated
        let tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
        let obs: Arc<dyn McpActivityObserver> = Arc::new(TrackerObs(Arc::clone(&tracker)));
        let mgr = EmbeddedMcpManager::new(ws, false, obs);
        let live_tok = generate_random_bearer_token().unwrap();
        let live_addr = mgr.start(0, live_tok.clone()).unwrap();
        cfg.mcp_port = live_addr.port();
        cfg.mcp_bearer_token = live_tok;
        save_config(&cfg_path, &cfg).unwrap();

        in_tx
            .send(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"seatool_list_cases","arguments":{}}})
                )
                .into_bytes(),
            )
            .unwrap();
        drop(in_tx);
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        bridge_thread.join().unwrap();

        let final_out = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
        assert!(final_out.contains("\"id\":3"), "got: {final_out}");
        assert!(final_out.contains("HotAttachCase"), "got: {final_out}");

        let snap = tracker.lock().unwrap().clone();
        assert!(
            snap.active_client.contains("antigravity-e2e"),
            "expected silent initialize to register clientInfo, got '{}'",
            snap.active_client
        );
        assert!(
            snap.records.iter().any(|r| r.target_name == "seatool_list_cases"),
            "expected hot-attached call to light up GUI tracker"
        );

        mgr.stop();
    }

    #[test]
    fn bridge_blocks_foreign_http_200_html_or_json_and_falls_back_cleanly() {
        use crate::case_store::{save_config, AppConfig};
        use std::fs;
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let fallback_img = tmp.path().join("foreign_test.dd");
        fs::write(&fallback_img, vec![0u8; 64 * 1024]).unwrap();
        let meta = create_case(&ws, "ForeignFallbackCase", "tester").unwrap();
        let _ = fs::remove_file(&fallback_img);

        let fallback = Arc::new(McpServer::new(ws.clone(), false));

        // Start an unrelated SeaTool instance on another port whose token mismatches config.json
        let other_tracker = Arc::new(Mutex::new(McpDirectionTracker::default()));
        let other_obs: Arc<dyn McpActivityObserver> = Arc::new(TrackerObs(other_tracker));
        let other_mgr = EmbeddedMcpManager::new(tmp.path().join("other_ws"), false, other_obs);
        let other_addr = other_mgr
            .start(0, "other-host-live-token".to_string())
            .unwrap();
        let cfg_path = tmp.path().join("config.json");
        let cfg = AppConfig {
            workspace_root: ws.to_string_lossy().replace('\\', "/"),
            last_actor: "tester".to_string(),
            mcp_port: other_addr.port(),
            mcp_auto_start: true,
            mcp_allow_raw_pii: false,
            mcp_bearer_token: "mismatched-local-token".to_string(),
            ..AppConfig::default()
        };
        save_config(&cfg_path, &cfg).unwrap();

        // Spin up a mock non-blocking foreign HTTP server returning 200 OK HTML and non-MCP JSON
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let server_thread = std::thread::spawn(move || {
            let mut idx = 0usize;
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut req_buf = [0u8; 2048];
                        let _ = sock.read(&mut req_buf);
                        let body = if idx == 0 {
                            "<html><body>Foreign Web App</body></html>"
                        } else {
                            "{\"status\":\"ok\",\"service\":\"foreign-http\"}"
                        };
                        let ctype = if idx == 0 { "text/html" } else { "application/json" };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes());
                        let _ = sock.flush();
                        idx += 1;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let url = format!("http://127.0.0.1:{port}/mcp");
        let input = format!(
            "{}\n{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":crate::mcp::schema::MCP_PROTOCOL_VERSION,"clientInfo":{"name":"foreign-probe","version":"1.0"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"seatool_list_cases","arguments":{}}}),
        );
        let out_buf = SharedBuf::default();
        run_stdio_bridge_loop_with_fallback(
            &url,
            "any-token",
            Some(fallback),
            Some(cfg_path),
            Cursor::new(input.into_bytes()),
            out_buf.clone(),
        )
        .unwrap();
        stop_flag.store(true, Ordering::Relaxed);
        server_thread.join().unwrap();
        other_mgr.stop();

        let out_str = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
        assert!(!out_str.contains("Foreign Web App"), "stdout polluted by HTML: {out_str}");
        assert!(!out_str.contains("foreign-http"), "stdout polluted by foreign JSON: {out_str}");
        assert!(!out_str.contains("401") && !out_str.contains("Unauthorized"), "speculative config refresh leaked HTTP 401: {out_str}");
        let lines: Vec<&str> = out_str.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2, "expected 2 clean JSON-RPC lines, got: {out_str}");
        assert!(lines[0].contains("seatool-mcp"));
        assert!(lines[1].contains(&meta.case_name), "expected fallback case_name '{}', got: {}", meta.case_name, lines[1]);
    }
}

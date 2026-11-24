//! Localhost-only (`127.0.0.1`) Axum Streamable HTTP + live chunked SSE MCP transport
//! with `Host`/`Origin` DNS-rebinding defense (HTTP 403), constant-time Bearer auth (HTTP 401),
//! `Mcp-Session-Id` tracking, and `notifications/progress` SSE streaming.

use crate::mcp::schema::{
    ClientInfo, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
};
use crate::mcp::security::McpError;
use crate::mcp::telemetry::{current_hms_utc, McpActivityEvent, McpActivityObserver};
use crate::types::{
    ERR_CASE_NOT_FOUND, ERR_EVIDENCE_HALLUCINATION_BLOCKED, ERR_FILE_NOT_FOUND,
    ERR_INVALID_ARGUMENT,
};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{serve::Listener, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};

/// Default bind host enforced to prevent accidental non-loopback exposure.
pub const DEFAULT_HTTP_HOST: &str = "127.0.0.1";
/// Maximum concurrent HTTP sessions retained in memory before LRU eviction.
pub const MAX_ACTIVE_SESSIONS: usize = 256;
/// Idle timeout after which inactive HTTP sessions expire.
pub const SESSION_TTL: Duration = Duration::from_secs(3600);
/// Hard cap for incoming HTTP POST bodies (4 MiB).
pub(crate) const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Shared synchronous HTTP chunked transfer-decoding helper used by `bridge` and `runtime`.
pub(crate) fn read_chunked_body_sync<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .by_ref()
            .take(1025)
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size failed: {e}"))?;
        if n == 0 {
            break;
        }
        if size_line.len() > 1024 {
            return Err("chunk header line exceeds 1024 bytes".to_string());
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() {
            continue;
        }
        let sz = usize::from_str_radix(hex_part, 16)
            .map_err(|e| format!("invalid chunk size '{hex_part}': {e}"))?;
        if sz == 0 {
            let mut trailer = String::new();
            let _ = reader.by_ref().take(1024).read_line(&mut trailer);
            break;
        }
        if sz > MAX_HTTP_BODY_BYTES || out.len().saturating_add(sz) > MAX_HTTP_BODY_BYTES {
            return Err(format!(
                "HTTP chunked body exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes"
            ));
        }
        let mut chunk = vec![0u8; sz];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("read chunk body failed: {e}"))?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

/// Shared synchronous HTTP body reader supporting `Transfer-Encoding: chunked`, `Content-Length`, or EOF.
pub(crate) fn read_http_body_sync<R: BufRead>(
    reader: &mut R,
    is_chunked: bool,
    content_length: Option<usize>,
) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    if is_chunked {
        read_chunked_body_sync(reader)
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(format!(
                "HTTP Content-Length {len} exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes"
            ));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read HTTP body failed: {e}"))?;
        Ok(buf)
    } else {
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take((MAX_HTTP_BODY_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("read HTTP stream failed: {e}"))?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(format!(
                "HTTP body stream exceeds maximum limit of {MAX_HTTP_BODY_BYTES} bytes"
            ));
        }
        Ok(buf)
    }
}

/// Formats a Bearer token safely for diagnostic logs without exposing the full secret.
pub fn mask_bearer_token_for_log(token: &str) -> String {
    let trimmed = token.trim();
    if trimmed.len() <= 10 {
        return "********".to_string();
    }
    format!("{}...{}", &trimmed[..6], &trimmed[trimmed.len() - 4..])
}

/// Callback invoked by long-running tools to emit `notifications/progress` events.
pub type ProgressCallback = Arc<dyn Fn(JsonRpcNotification) + Send + Sync>;

/// Transport-agnostic JSON-RPC and authenticated local REST processor implemented by `handlers::McpServer`.
pub trait McpRequestProcessor: Send + Sync + 'static {
    fn handle_json_rpc(
        &self,
        req: JsonRpcRequest,
        session_client: Option<&ClientInfo>,
        progress_cb: Option<ProgressCallback>,
    ) -> Result<Option<JsonRpcResponse>, McpError>;

    fn rest_list_findings(
        &self,
        _case_id: &str,
        _status: Option<&str>,
        _category: Option<&str>,
    ) -> Result<Value, McpError> {
        Err(McpError::new(-32601, "Findings REST endpoint not supported"))
    }

    fn rest_update_finding_status(
        &self,
        _case_id: &str,
        _finding_id: u64,
        _status: &str,
        _actor: Option<&str>,
        _note: Option<&str>,
    ) -> Result<Value, McpError> {
        Err(McpError::new(-32601, "Findings REST endpoint not supported"))
    }
}

/// Validates that `--http <addr>` binds strictly to loopback `127.0.0.1:<port>`.
/// Rejects `0.0.0.0`, `::`, LAN IPs, and hostnames immediately.
pub fn validate_loopback_bind_addr(addr: &str) -> Result<SocketAddr, String> {
    let trimmed = addr.trim();
    let parsed: SocketAddr = trimmed.parse().map_err(|e| {
        format!("Invalid --http bind address '{addr}': must be '127.0.0.1:<port>' ({e})")
    })?;
    if parsed.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(format!(
            "Security policy violation: HTTP MCP server MUST bind strictly to 127.0.0.1:<port>, refusing '{}'",
            parsed.ip()
        ));
    }
    Ok(parsed)
}

/// Generates a 256-bit cryptographically random Bearer token (64 lowercase hex characters).
pub fn generate_random_bearer_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("Failed to generate 256-bit random token: {e}"))?;
    Ok(hex::encode(bytes))
}

fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time comparison of `Authorization: Bearer <token>` header against expected secret.
pub fn verify_bearer_header(auth_header: Option<&str>, expected_token: &str) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let trimmed = raw.trim();
    let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    else {
        return false;
    };
    let provided = rest.trim();
    let a = provided.as_bytes();
    let b = expected_token.as_bytes();
    if a.len() != b.len() {
        // Still exercise constant-time compare on equal-length dummy slice to avoid branch timing skew
        let _ = b.ct_eq(b);
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Enforces `Host` header against localhost whitelist (`127.0.0.1`, `localhost`, `[::1]`).
pub fn validate_host_header(host_header: Option<&str>, expected_port: Option<u16>) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() || h.contains('/') || h.contains('@') || h.contains(char::is_whitespace) {
        return false;
    }
    let (hostname, port_opt) = if let Some(rest) = h.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        if tail.is_empty() {
            ("[::1]", None)
        } else if let Some(p) = tail.strip_prefix(':') {
            ("[::1]", Some(p))
        } else {
            return false;
        }
    } else if let Some((name, p)) = h.split_once(':') {
        (name, Some(p))
    } else {
        (h.as_str(), None)
    };

    if !matches!(hostname, "127.0.0.1" | "localhost" | "[::1]") {
        return false;
    }
    if let Some(port_str) = port_opt {
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
        if let Some(exp) = expected_port {
            if exp != 0 && port != exp {
                return false;
            }
        }
    }
    true
}

/// Enforces strict localhost `Origin` whitelist whenever an `Origin` header is present.
/// Per MCP 2025-03-26 Streamable HTTP specification, non-browser MCP clients omit `Origin`,
/// so missing `Origin` (`None`) is allowed while empty/null/non-local origins fail (`403 Forbidden`).
/// DNS-rebinding defense is maintained by `127.0.0.1` bind + `Host` whitelist + 256-bit Bearer auth.
pub fn validate_origin_header(origin_header: Option<&str>) -> bool {
    let Some(raw) = origin_header else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains(char::is_whitespace)
    {
        return false;
    }
    let (host, port_opt) = if let Some(v6_rest) = rest.strip_prefix('[') {
        let Some((addr, tail)) = v6_rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        if tail.is_empty() {
            ("[::1]", None)
        } else if let Some(p) = tail.strip_prefix(':') {
            ("[::1]", Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = rest.split_once(':') {
        (h, Some(p))
    } else {
        (rest, None)
    };

    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return false;
    }
    if let Some(port_str) = port_opt {
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub client_info: Option<ClientInfo>,
    pub last_seen: Instant,
    pub progress_tx: broadcast::Sender<String>,
}

/// Shared state for Axum HTTP + SSE MCP server.
pub struct HttpServerState {
    pub processor: Arc<dyn McpRequestProcessor>,
    pub bearer_token: String,
    pub bound_port: u16,
    pub sessions: Mutex<HashMap<String, SessionInfo>>,
    pub observer: Option<Arc<dyn McpActivityObserver>>,
}

impl HttpServerState {
    pub fn new(
        processor: Arc<dyn McpRequestProcessor>,
        bearer_token: String,
        bound_port: u16,
    ) -> Arc<Self> {
        Self::new_with_observer(processor, bearer_token, bound_port, None)
    }

    pub fn new_with_observer(
        processor: Arc<dyn McpRequestProcessor>,
        bearer_token: String,
        bound_port: u16,
        observer: Option<Arc<dyn McpActivityObserver>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            processor,
            bearer_token,
            bound_port,
            sessions: Mutex::new(HashMap::new()),
            observer,
        })
    }

    fn format_client_label(client: Option<&ClientInfo>) -> String {
        if let Some(ci) = client {
            let name = ci.name.trim();
            if !name.is_empty() {
                let ver = ci.version.trim();
                return if ver.is_empty() {
                    name.to_string()
                } else {
                    format!("{name}/{ver}")
                };
            }
        }
        String::new()
    }

    fn prune_sessions_locked(guard: &mut HashMap<String, SessionInfo>, now: Instant) {
        guard.retain(|_, info| now.duration_since(info.last_seen) <= SESSION_TTL);
        while guard.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, info)| info.last_seen)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn create_session(&self, client: Option<ClientInfo>) -> (String, broadcast::Sender<String>) {
        let sid = generate_session_id();
        let client_label = Self::format_client_label(client.as_ref());
        let (tx, _) = broadcast::channel(128);
        let now = Instant::now();
        let active_sessions = if let Ok(mut guard) = self.sessions.lock() {
            Self::prune_sessions_locked(&mut guard, now);
            guard.insert(
                sid.clone(),
                SessionInfo {
                    client_info: client,
                    last_seen: now,
                    progress_tx: tx.clone(),
                },
            );
            guard.len()
        } else {
            0
        };
        if let Some(obs) = &self.observer {
            obs.on_event(McpActivityEvent::SessionConnected {
                session_id: sid.clone(),
                client_label,
                active_sessions,
            });
        }
        (sid, tx)
    }

    fn get_session(&self, sid: &str) -> Option<SessionInfo> {
        let mut guard = self.sessions.lock().ok()?;
        let now = Instant::now();
        let expired = guard
            .get(sid)
            .map(|info| now.duration_since(info.last_seen) > SESSION_TTL)?;
        if expired {
            guard.remove(sid);
            return None;
        }
        let info = guard.get_mut(sid)?;
        info.last_seen = now;
        Some(info.clone())
    }

    fn update_session_client(&self, sid: &str, client: ClientInfo) {
        let label = Self::format_client_label(Some(&client));
        let now = Instant::now();
        let active_sessions = if let Ok(mut guard) = self.sessions.lock() {
            if let Some(entry) = guard.get_mut(sid) {
                entry.client_info = Some(client);
                entry.last_seen = now;
            }
            guard.len()
        } else {
            0
        };
        if let Some(obs) = &self.observer {
            obs.on_event(McpActivityEvent::SessionConnected {
                session_id: sid.to_string(),
                client_label: label,
                active_sessions,
            });
        }
    }

    fn remove_session(&self, sid: &str) -> bool {
        let (removed, active_sessions) = match self.sessions.lock() {
            Ok(mut g) => {
                let r = g.remove(sid).is_some();
                (r, g.len())
            }
            Err(_) => (false, 0),
        };
        if removed {
            if let Some(obs) = &self.observer {
                obs.on_event(McpActivityEvent::SessionDisconnected {
                    session_id: sid.to_string(),
                    active_sessions,
                });
            }
        }
        removed
    }

    fn authorize_headers(
        &self,
        host: Option<&str>,
        origin: Option<&str>,
        authorization: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Option<(String, SessionInfo)>, (StatusCode, &'static str)> {
        if !validate_host_header(host, Some(self.bound_port)) {
            if let Some(obs) = &self.observer {
                obs.on_event(McpActivityEvent::SecurityRejected {
                    timestamp_hms: current_hms_utc(),
                    status_code: 403,
                    reason: "invalid or missing Host header".to_string(),
                });
            }
            return Err((StatusCode::FORBIDDEN, "Forbidden: invalid or missing Host header"));
        }
        if !validate_origin_header(origin) {
            if let Some(obs) = &self.observer {
                obs.on_event(McpActivityEvent::SecurityRejected {
                    timestamp_hms: current_hms_utc(),
                    status_code: 403,
                    reason: "invalid or non-local Origin header".to_string(),
                });
            }
            return Err((
                StatusCode::FORBIDDEN,
                "Forbidden: invalid or non-local Origin header",
            ));
        }
        if !verify_bearer_header(authorization, &self.bearer_token) {
            if let Some(obs) = &self.observer {
                obs.on_event(McpActivityEvent::SecurityRejected {
                    timestamp_hms: current_hms_utc(),
                    status_code: 401,
                    reason: "invalid Bearer token".to_string(),
                });
            }
            return Err((StatusCode::UNAUTHORIZED, "Unauthorized: invalid Bearer token"));
        }
        if let Some(sid) = session_id {
            match self.get_session(sid) {
                Some(info) => Ok(Some((sid.to_string(), info))),
                None => Err((StatusCode::NOT_FOUND, "Unknown or expired Mcp-Session-Id")),
            }
        } else {
            Ok(None)
        }
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn error_response(status: StatusCode, msg: &'static str) -> Response {
    let mut resp = (status, msg).into_response();
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"seatool-mcp\""),
        );
    }
    resp
}

fn extract_client_info(req: &JsonRpcRequest) -> Option<ClientInfo> {
    if req.method != "initialize" {
        return None;
    }
    req.params
        .as_ref()
        .and_then(|p| p.get("clientInfo"))
        .and_then(|ci| serde_json::from_value::<ClientInfo>(ci.clone()).ok())
}

fn format_sse_message(json_payload: &str) -> String {
    format!("event: message\ndata: {json_payload}\n\n")
}

async fn handle_post_mcp(
    State(state): State<Arc<HttpServerState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let host = header_str(&headers, "host");
    let origin = header_str(&headers, "origin");
    let auth = header_str(&headers, "authorization");
    let req_sid = header_str(&headers, "mcp-session-id");
    let accept = header_str(&headers, "accept").unwrap_or("");

    let session_opt = match state.authorize_headers(host, origin, auth, req_sid) {
        Ok(s) => s,
        Err((st, msg)) => return error_response(st, msg),
    };

    let trimmed_body = body.trim();
    if trimmed_body.starts_with('[') {
        let batch: Vec<JsonRpcRequest> = match serde_json::from_str(trimmed_body) {
            Ok(b) => b,
            Err(e) => {
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {e}"),
                    None,
                );
                return (
                    StatusCode::BAD_REQUEST,
                    [(header::CONTENT_TYPE, "application/json")],
                    serde_json::to_string(&err_resp).unwrap_or_default(),
                )
                    .into_response();
            }
        };
        if batch.is_empty() {
            let err_resp = JsonRpcResponse::err(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: empty JSON-RPC batch",
                None,
            );
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&err_resp).unwrap_or_default(),
            )
                .into_response();
        }
        let mut active_sid = session_opt.as_ref().map(|(s, _)| s.clone());
        let mut session_tx = session_opt.as_ref().map(|(_, info)| info.progress_tx.clone());
        let mut client_info = session_opt.and_then(|(_, info)| info.client_info);
        let mut responses = Vec::new();
        for item in batch {
            if item.jsonrpc != "2.0" {
                responses.push(JsonRpcResponse::err(
                    item.id.unwrap_or(Value::Null),
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: jsonrpc must be '2.0'",
                    None,
                ));
                continue;
            }
            if item.method == "initialize" {
                let init_client = extract_client_info(&item);
                if let Some(ref sid) = active_sid {
                    if let Some(ci) = init_client.clone() {
                        state.update_session_client(sid, ci);
                    }
                } else {
                    let (new_sid, new_tx) = state.create_session(init_client.clone());
                    active_sid = Some(new_sid);
                    session_tx = Some(new_tx);
                }
                if init_client.is_some() {
                    client_info = init_client;
                }
            }
            let processor = Arc::clone(&state.processor);
            let req_id_for_err = item.id.clone().unwrap_or(Value::Null);
            let ci_clone = client_info.clone();
            let tx_opt = session_tx.clone();
            let progress_cb: ProgressCallback = Arc::new(move |notif| {
                if let Some(tx) = &tx_opt {
                    if let Ok(json_line) = serde_json::to_string(&notif) {
                        let _ = tx.send(json_line);
                    }
                }
            });
            let outcome = tokio::task::spawn_blocking(move || {
                processor.handle_json_rpc(item, ci_clone.as_ref(), Some(progress_cb))
            })
            .await;
            match outcome {
                Ok(Ok(Some(r))) => responses.push(r),
                Ok(Ok(None)) => {}
                Ok(Err(mcp_err)) => responses.push(JsonRpcResponse::err(
                    req_id_for_err,
                    mcp_err.code,
                    mcp_err.message,
                    mcp_err.data,
                )),
                Err(join_err) => responses.push(JsonRpcResponse::err(
                    req_id_for_err,
                    -32603,
                    format!("Internal server task error: {join_err}"),
                    None,
                )),
            }
        }
        let mut resp = if responses.is_empty() {
            StatusCode::ACCEPTED.into_response()
        } else {
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&responses).unwrap_or_default(),
            )
                .into_response()
        };
        if let Some(sid) = active_sid {
            if let Ok(hv) = HeaderValue::from_str(&sid) {
                resp.headers_mut().insert("mcp-session-id", hv);
            }
        }
        return resp;
    }

    let parsed: JsonRpcRequest = match serde_json::from_str(trimmed_body) {
        Ok(r) => r,
        Err(e) => {
            let err_resp = JsonRpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("Parse error: {e}"),
                None,
            );
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&err_resp).unwrap_or_default(),
            )
                .into_response();
        }
    };

    if parsed.jsonrpc != "2.0" {
        let err_resp = JsonRpcResponse::err(
            parsed.id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be '2.0'",
            None,
        );
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&err_resp).unwrap_or_default(),
        )
            .into_response();
    }

    let is_initialize = parsed.method == "initialize";
    let init_client = extract_client_info(&parsed);

    let (active_sid, session_tx) = if let Some((sid, info)) = &session_opt {
        if let Some(ci) = init_client.clone() {
            state.update_session_client(sid, ci);
        }
        (Some(sid.clone()), Some(info.progress_tx.clone()))
    } else if is_initialize {
        let (sid, tx) = state.create_session(init_client.clone());
        (Some(sid), Some(tx))
    } else {
        (None, None)
    };

    let client_info = init_client.or_else(|| session_opt.and_then(|(_, info)| info.client_info));

    let sse_only_requested =
        accept.contains("text/event-stream") && !accept.contains("application/json");
    let collected_events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let collected_clone = Arc::clone(&collected_events);

    let progress_cb: ProgressCallback = Arc::new(move |notif| {
        if let Ok(json_line) = serde_json::to_string(&notif) {
            if let Some(tx) = &session_tx {
                let _ = tx.send(json_line.clone());
            }
            if sse_only_requested {
                if let Ok(mut guard) = collected_clone.lock() {
                    guard.push(json_line);
                }
            }
        }
    });

    let processor = Arc::clone(&state.processor);
    let req_id_for_err = parsed.id.clone().unwrap_or(Value::Null);
    let outcome = tokio::task::spawn_blocking(move || {
        processor.handle_json_rpc(parsed, client_info.as_ref(), Some(progress_cb))
    })
    .await;

    let rpc_resp_opt = match outcome {
        Ok(Ok(opt)) => opt,
        Ok(Err(mcp_err)) => Some(JsonRpcResponse::err(
            req_id_for_err,
            mcp_err.code,
            mcp_err.message,
            mcp_err.data,
        )),
        Err(join_err) => Some(JsonRpcResponse::err(
            req_id_for_err,
            -32603,
            format!("Internal server task error: {join_err}"),
            None,
        )),
    };

    let mut resp = match rpc_resp_opt {
        None => StatusCode::ACCEPTED.into_response(),
        Some(rpc_resp) => {
            let json_body = serde_json::to_string(&rpc_resp).unwrap_or_default();
            if sse_only_requested {
                let mut sse_body = String::new();
                if let Ok(evts) = collected_events.lock() {
                    for ev in evts.iter() {
                        sse_body.push_str(&format_sse_message(ev));
                    }
                }
                sse_body.push_str(&format_sse_message(&json_body));
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "text/event-stream"),
                        (header::CACHE_CONTROL, "no-cache"),
                    ],
                    sse_body,
                )
                    .into_response()
            } else {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    json_body,
                )
                    .into_response()
            }
        }
    };

    if let Some(sid) = active_sid {
        if let Ok(hv) = HeaderValue::from_str(&sid) {
            resp.headers_mut().insert("mcp-session-id", hv);
        }
    }
    resp
}

async fn handle_get_mcp_fallback(
    State(state): State<Arc<HttpServerState>>,
    headers: HeaderMap,
) -> Response {
    let host = header_str(&headers, "host");
    let origin = header_str(&headers, "origin");
    let auth = header_str(&headers, "authorization");
    let req_sid = header_str(&headers, "mcp-session-id");

    let sid = match state.authorize_headers(host, origin, auth, req_sid) {
        Ok(Some((sid, _))) => sid,
        Ok(None) => state.create_session(None).0,
        Err((st, msg)) => return error_response(st, msg),
    };

    let mut resp = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        ": connected\n\n".to_string(),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&sid) {
        resp.headers_mut().insert("mcp-session-id", hv);
    }
    resp
}

async fn handle_delete_mcp(
    State(state): State<Arc<HttpServerState>>,
    headers: HeaderMap,
) -> Response {
    let host = header_str(&headers, "host");
    let origin = header_str(&headers, "origin");
    let auth = header_str(&headers, "authorization");
    let req_sid = header_str(&headers, "mcp-session-id");

    let sid = match state.authorize_headers(host, origin, auth, req_sid) {
        Ok(Some((sid, _))) => sid,
        Ok(None) => return (StatusCode::BAD_REQUEST, "Missing Mcp-Session-Id").into_response(),
        Err((st, msg)) => return error_response(st, msg),
    };

    if state.remove_session(&sid) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (StatusCode::NOT_FOUND, "Session not found").into_response()
    }
}

#[derive(Debug, Deserialize)]
struct FindingsQueryParams {
    status: Option<String>,
    category: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateFindingStatusPayload {
    status: String,
    actor: Option<String>,
    reviewer_note: Option<String>,
}

fn mcp_error_to_http_response(err: McpError) -> Response {
    let status = match err.code {
        ERR_CASE_NOT_FOUND | ERR_FILE_NOT_FOUND => StatusCode::NOT_FOUND,
        ERR_INVALID_ARGUMENT => StatusCode::BAD_REQUEST,
        ERR_EVIDENCE_HALLUCINATION_BLOCKED => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let body = json!({
        "isError": true,
        "error_code": err.code,
        "message": err.message,
        "data": err.data,
    });
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

async fn handle_rest_list_findings(
    State(state): State<Arc<HttpServerState>>,
    headers: HeaderMap,
    AxumPath(case_id): AxumPath<String>,
    Query(query): Query<FindingsQueryParams>,
) -> Response {
    let host = header_str(&headers, "host");
    let origin = header_str(&headers, "origin");
    let auth = header_str(&headers, "authorization");
    if let Err((st, msg)) = state.authorize_headers(host, origin, auth, None) {
        return error_response(st, msg);
    }

    let processor = Arc::clone(&state.processor);
    let outcome = tokio::task::spawn_blocking(move || {
        processor.rest_list_findings(
            &case_id,
            query.status.as_deref(),
            query.category.as_deref(),
        )
    })
    .await;

    match outcome {
        Ok(Ok(val)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&val).unwrap_or_default(),
        )
            .into_response(),
        Ok(Err(mcp_err)) => mcp_error_to_http_response(mcp_err),
        Err(join_err) => {
            let err_body = json!({
                "isError": true,
                "error_code": -32603,
                "message": format!("Internal server task error: {join_err}"),
            });
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&err_body).unwrap_or_default(),
            )
                .into_response()
        }
    }
}

async fn handle_rest_update_finding_status(
    State(state): State<Arc<HttpServerState>>,
    headers: HeaderMap,
    AxumPath((case_id, finding_id)): AxumPath<(String, u64)>,
    body: String,
) -> Response {
    let host = header_str(&headers, "host");
    let origin = header_str(&headers, "origin");
    let auth = header_str(&headers, "authorization");
    if let Err((st, msg)) = state.authorize_headers(host, origin, auth, None) {
        return error_response(st, msg);
    }

    let payload: UpdateFindingStatusPayload = match serde_json::from_str(&body) {
        Ok(p) => p,
        Err(e) => {
            return mcp_error_to_http_response(McpError::invalid_argument(format!(
                "Invalid JSON body for status update: {e}"
            )));
        }
    };

    let processor = Arc::clone(&state.processor);
    let outcome = tokio::task::spawn_blocking(move || {
        processor.rest_update_finding_status(
            &case_id,
            finding_id,
            &payload.status,
            payload.actor.as_deref(),
            payload.reviewer_note.as_deref(),
        )
    })
    .await;

    match outcome {
        Ok(Ok(val)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&val).unwrap_or_default(),
        )
            .into_response(),
        Ok(Err(mcp_err)) => mcp_error_to_http_response(mcp_err),
        Err(join_err) => {
            let err_body = json!({
                "isError": true,
                "error_code": -32603,
                "message": format!("Internal server task error: {join_err}"),
            });
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_string(&err_body).unwrap_or_default(),
            )
                .into_response()
        }
    }
}

/// Builds the Axum `Router` for `/mcp` (`POST`, `GET`, `DELETE`) and authenticated local Findings REST APIs.
pub fn build_router(state: Arc<HttpServerState>) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(handle_post_mcp)
                .get(handle_get_mcp_fallback)
                .delete(handle_delete_mcp),
        )
        .route(
            "/api/cases/{case_id}/findings",
            get(handle_rest_list_findings),
        )
        .route(
            "/api/cases/{case_id}/findings/{finding_id}/status",
            post(handle_rest_update_finding_status).patch(handle_rest_update_finding_status),
        )
        .with_state(state)
}

struct ChannelListener {
    rx: mpsc::Receiver<(TcpStream, SocketAddr)>,
    local_addr: SocketAddr,
}

impl Listener for ChannelListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

async fn write_http_error(stream: &mut TcpStream, status: StatusCode, msg: &str) {
    let extra = if status == StatusCode::UNAUTHORIZED {
        "WWW-Authenticate: Bearer realm=\"seatool-mcp\"\r\n"
    } else {
        ""
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{msg}",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Error"),
        msg.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn write_http_chunk(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", data.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

struct ParsedHttpHead {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut TcpStream,
    read_body: bool,
) -> Result<ParsedHttpHead, &'static str> {
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    let mut total_head = 0usize;
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .map_err(|_| "Request header timeout")?
            .map_err(|_| "Read header error")?;
        if n == 0 {
            return Err("Unexpected EOF");
        }
        total_head += n;
        if total_head > 32 * 1024 {
            return Err("Header too large");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        lines.push(trimmed.to_string());
    }
    let Some(req_line) = lines.first() else {
        return Err("Missing request line");
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("Missing method")?.to_string();
    let target = parts.next().ok_or("Missing target")?.to_string();

    let mut headers = HashMap::new();
    for line in &lines[1..] {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body = Vec::new();
    if read_body {
        let is_chunked = headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        if is_chunked {
            loop {
                let mut size_line = String::new();
                let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut size_line))
                    .await
                    .map_err(|_| "Chunk size timeout")?
                    .map_err(|_| "Read chunk size error")?;
                if n == 0 {
                    return Err("Unexpected EOF in chunked body");
                }
                let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
                if hex_part.is_empty() {
                    continue;
                }
                let sz = usize::from_str_radix(hex_part, 16)
                    .map_err(|_| "Invalid chunk size")?;
                if sz == 0 {
                    let mut trailer = String::new();
                    let _ = reader.read_line(&mut trailer).await;
                    break;
                }
                if body.len().saturating_add(sz) > MAX_HTTP_BODY_BYTES {
                    return Err("Body too large");
                }
                let start = body.len();
                body.resize(start + sz, 0);
                reader
                    .read_exact(&mut body[start..])
                    .await
                    .map_err(|_| "Incomplete chunked body")?;
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf).await;
            }
        } else if let Some(len_str) = headers.get("content-length") {
            let len: usize = len_str.parse().map_err(|_| "Invalid Content-Length")?;
            if len > MAX_HTTP_BODY_BYTES {
                return Err("Body too large");
            }
            body.resize(len, 0);
            if len > 0 {
                reader
                    .read_exact(&mut body)
                    .await
                    .map_err(|_| "Incomplete request body")?;
            }
        }
    }

    Ok(ParsedHttpHead {
        method,
        target,
        headers,
        body,
    })
}

async fn handle_live_sse_get(mut stream: TcpStream, state: Arc<HttpServerState>) {
    let head = match read_http_request(&mut stream, false).await {
        Ok(h) => h,
        Err(msg) => {
            write_http_error(&mut stream, StatusCode::BAD_REQUEST, msg).await;
            return;
        }
    };
    let path_only = head.target.split('?').next().unwrap_or(&head.target);
    if head.method != "GET" || path_only != "/mcp" {
        write_http_error(&mut stream, StatusCode::NOT_FOUND, "Not Found").await;
        return;
    }

    let host = head.headers.get("host").map(String::as_str);
    let origin = head.headers.get("origin").map(String::as_str);
    let auth = head.headers.get("authorization").map(String::as_str);
    let req_sid = head.headers.get("mcp-session-id").map(String::as_str);

    let (sid, session_tx) = match state.authorize_headers(host, origin, auth, req_sid) {
        Ok(Some((sid, info))) => (sid, info.progress_tx),
        Ok(None) => state.create_session(None),
        Err((st, msg)) => {
            write_http_error(&mut stream, st, msg).await;
            return;
        }
    };

    let mut rx = session_tx.subscribe();
    let resp_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nMcp-Session-Id: {sid}\r\n\r\n"
    );
    if stream.write_all(resp_head.as_bytes()).await.is_err() {
        return;
    }
    if write_http_chunk(&mut stream, b": connected\n\n").await.is_err() {
        return;
    }

    let mut keepalive = tokio::time::interval(Duration::from_secs(15));
    keepalive.tick().await;

    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(json_line) => {
                        let frame = format_sse_message(&json_line);
                        if write_http_chunk(&mut stream, frame.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = keepalive.tick() => {
                if write_http_chunk(&mut stream, b": keepalive\n\n").await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
}

async fn handle_live_sse_post(mut stream: TcpStream, state: Arc<HttpServerState>) {
    let head = match read_http_request(&mut stream, true).await {
        Ok(h) => h,
        Err(msg) => {
            write_http_error(&mut stream, StatusCode::BAD_REQUEST, msg).await;
            return;
        }
    };

    let host = head.headers.get("host").map(String::as_str);
    let origin = head.headers.get("origin").map(String::as_str);
    let auth = head.headers.get("authorization").map(String::as_str);
    let req_sid = head.headers.get("mcp-session-id").map(String::as_str);

    let session_opt = match state.authorize_headers(host, origin, auth, req_sid) {
        Ok(s) => s,
        Err((st, msg)) => {
            write_http_error(&mut stream, st, msg).await;
            return;
        }
    };

    let body_str = match String::from_utf8(head.body) {
        Ok(s) => s,
        Err(_) => {
            write_http_error(&mut stream, StatusCode::BAD_REQUEST, "Invalid UTF-8 body").await;
            return;
        }
    };
    let parsed: JsonRpcRequest = match serde_json::from_str(&body_str) {
        Ok(r) => r,
        Err(e) => {
            let err_resp = JsonRpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("Parse error: {e}"),
                None,
            );
            let json = serde_json::to_string(&err_resp).unwrap_or_default();
            let http = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            let _ = stream.write_all(http.as_bytes()).await;
            return;
        }
    };

    if parsed.jsonrpc != "2.0" {
        let err_resp = JsonRpcResponse::err(
            parsed.id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be '2.0'",
            None,
        );
        let json = serde_json::to_string(&err_resp).unwrap_or_default();
        let http = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        let _ = stream.write_all(http.as_bytes()).await;
        return;
    }

    let is_initialize = parsed.method == "initialize";
    let is_notification = parsed.id.is_none();
    let init_client = extract_client_info(&parsed);
    let (active_sid, session_tx) = if let Some((sid, info)) = &session_opt {
        if let Some(ci) = init_client.clone() {
            state.update_session_client(sid, ci);
        }
        (Some(sid.clone()), Some(info.progress_tx.clone()))
    } else if is_initialize {
        let (sid, tx) = state.create_session(init_client.clone());
        (Some(sid), Some(tx))
    } else {
        (None, None)
    };
    let client_info = init_client.or_else(|| session_opt.and_then(|(_, info)| info.client_info));

    if is_notification {
        let processor = Arc::clone(&state.processor);
        let _ = tokio::task::spawn_blocking(move || {
            processor.handle_json_rpc(parsed, client_info.as_ref(), None)
        })
        .await;
        let sid_hdr = active_sid
            .as_deref()
            .map(|s| format!("Mcp-Session-Id: {s}\r\n"))
            .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n{sid_hdr}\r\n"
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        return;
    }

    let sid_hdr = active_sid
        .as_deref()
        .map(|s| format!("Mcp-Session-Id: {s}\r\n"))
        .unwrap_or_default();
    let resp_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n{sid_hdr}\r\n"
    );
    if stream.write_all(resp_head.as_bytes()).await.is_err() {
        return;
    }

    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<String>();
    let progress_cb: ProgressCallback = Arc::new(move |notif| {
        if let Ok(json_line) = serde_json::to_string(&notif) {
            if let Some(tx) = &session_tx {
                let _ = tx.send(json_line.clone());
            }
            let _ = evt_tx.send(json_line);
        }
    });

    let processor = Arc::clone(&state.processor);
    let req_id_for_err = parsed.id.clone().unwrap_or(Value::Null);
    let mut handle = tokio::task::spawn_blocking(move || {
        processor.handle_json_rpc(parsed, client_info.as_ref(), Some(progress_cb))
    });

    loop {
        tokio::select! {
            maybe_evt = evt_rx.recv() => {
                if let Some(json_line) = maybe_evt {
                    let frame = format_sse_message(&json_line);
                    if write_http_chunk(&mut stream, frame.as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
            res = &mut handle => {
                while let Ok(json_line) = evt_rx.try_recv() {
                    let frame = format_sse_message(&json_line);
                    if write_http_chunk(&mut stream, frame.as_bytes()).await.is_err() {
                        return;
                    }
                }
                let final_resp = match res {
                    Ok(Ok(Some(r))) => Some(r),
                    Ok(Ok(None)) => None,
                    Ok(Err(mcp_err)) => Some(JsonRpcResponse::err(req_id_for_err, mcp_err.code, mcp_err.message, mcp_err.data)),
                    Err(e) => Some(JsonRpcResponse::err(req_id_for_err, -32603, format!("Task error: {e}"), None)),
                };
                if let Some(r) = final_resp {
                    let json = serde_json::to_string(&r).unwrap_or_default();
                    let frame = format_sse_message(&json);
                    let _ = write_http_chunk(&mut stream, frame.as_bytes()).await;
                }
                break;
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
}

fn classify_peeked_request(peek_str: &str) -> PeekDispatch {
    let (head_part, body_part) = peek_str
        .split_once("\r\n\r\n")
        .or_else(|| peek_str.split_once("\n\n"))
        .unwrap_or((peek_str, ""));
    let mut lines = head_part.lines();
    let first = lines.next().unwrap_or("").trim();
    if first.starts_with("GET /mcp ") || first.starts_with("GET /mcp?") {
        return PeekDispatch::SseGet;
    }
    if first.starts_with("POST /mcp ") || first.starts_with("POST /mcp?") {
        let mut accepts_sse = false;
        let mut accepts_json = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("accept") {
                    let val = v.to_ascii_lowercase();
                    if val.contains("text/event-stream") {
                        accepts_sse = true;
                    }
                    if val.contains("application/json") {
                        accepts_json = true;
                    }
                }
            }
        }
        // Stream live SSE for SSE-only requests, and also for standard MCP clients sending
        // `Accept: application/json, text/event-stream` when they attach `_meta.progressToken`.
        let trimmed_body = body_part.trim_start();
        let is_batch = trimmed_body.starts_with('[');
        if accepts_sse
            && !is_batch
            && (!accepts_json || body_part.contains("\"progressToken\""))
        {
            return PeekDispatch::SsePost;
        }
    }
    PeekDispatch::Axum
}

enum PeekDispatch {
    SseGet,
    SsePost,
    Axum,
}

async fn peek_request_dispatch(stream: &TcpStream) -> PeekDispatch {
    let mut buf = [0u8; 8192];
    for _ in 0..20 {
        if stream.readable().await.is_err() {
            break;
        }
        match stream.peek(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let s = String::from_utf8_lossy(&buf[..n]);
                if s.contains("\r\n\r\n") || s.contains("\n\n") || n >= buf.len() {
                    return classify_peeked_request(&s);
                }
                // Wait briefly for complete request headers
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    if let Ok(n) = stream.try_read(&mut []) {
        let _ = n;
    }
    if let Ok(n) = stream.peek(&mut buf).await {
        let s = String::from_utf8_lossy(&buf[..n]);
        return classify_peeked_request(&s);
    }
    PeekDispatch::Axum
}

/// Runs the Streamable HTTP + live SSE MCP server bound strictly to `127.0.0.1:<port>`.
/// Returns the bound `SocketAddr` once listening (useful for ephemeral `:0` tests) and runs until `shutdown`.
pub async fn serve_with_listener<F>(
    listener: TcpListener,
    processor: Arc<dyn McpRequestProcessor>,
    bearer_token: String,
    shutdown: F,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve_with_listener_observed(listener, processor, bearer_token, shutdown, None).await
}

/// Runs the Streamable HTTP + live SSE MCP server with an optional real-time `McpActivityObserver`.
pub async fn serve_with_listener_observed<F>(
    listener: TcpListener,
    processor: Arc<dyn McpRequestProcessor>,
    bearer_token: String,
    shutdown: F,
    observer: Option<Arc<dyn McpActivityObserver>>,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound HTTP address: {e}"))?;
    if local_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(format!(
            "Refusing non-loopback listener address: {local_addr}"
        ));
    }

    let state = HttpServerState::new_with_observer(processor, bearer_token, local_addr.port(), observer);
    let router = build_router(Arc::clone(&state));
    let (axum_tx, axum_rx) = mpsc::channel::<(TcpStream, SocketAddr)>(128);
    let ch_listener = ChannelListener {
        rx: axum_rx,
        local_addr,
    };

    tokio::spawn(async move {
        let _ = axum::serve(ch_listener, router).await;
    });

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let state_clone = Arc::clone(&state);
                let axum_tx_clone = axum_tx.clone();
                tokio::spawn(async move {
                    match peek_request_dispatch(&stream).await {
                        PeekDispatch::SseGet => handle_live_sse_get(stream, state_clone).await,
                        PeekDispatch::SsePost => handle_live_sse_post(stream, state_clone).await,
                        PeekDispatch::Axum => {
                            let _ = axum_tx_clone.send((stream, peer)).await;
                        }
                    }
                });
            }
        }
    }

    Ok(())
}

/// Binds strictly to `127.0.0.1:<port>` and starts serving Streamable HTTP + SSE until Ctrl+C.
pub async fn run_http_server(
    bind_addr: &str,
    processor: Arc<dyn McpRequestProcessor>,
    bearer_token: String,
) -> Result<(), String> {
    let addr = validate_loopback_bind_addr(bind_addr)?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind HTTP MCP server on {addr}: {e}"))?;
    let actual = listener
        .local_addr()
        .map_err(|e| format!("Failed to query bound addr: {e}"))?;
    eprintln!("[seatool-mcp] Streamable HTTP listening on http://{actual}/mcp");
    eprintln!(
        "[seatool-mcp] Bearer auth active (masked={}, pass via SEATOOL_MCP_TOKEN env or Authorization header)",
        mask_bearer_token_for_log(&bearer_token)
    );

    serve_with_listener(listener, processor, bearer_token, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::schema::MCP_PROTOCOL_VERSION;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MockProcessor;

    impl McpRequestProcessor for MockProcessor {
        fn handle_json_rpc(
            &self,
            req: JsonRpcRequest,
            _session_client: Option<&ClientInfo>,
            progress_cb: Option<ProgressCallback>,
        ) -> Result<Option<JsonRpcResponse>, McpError> {
            if req.id.is_none() {
                return Ok(None);
            }
            let id = req.id.unwrap_or(Value::Null);
            match req.method.as_str() {
                "initialize" => Ok(Some(JsonRpcResponse::ok(
                    id,
                    json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "serverInfo": { "name": "seatool-mcp", "version": "0.1.0" }
                    }),
                ))),
                "tools/call" => {
                    if let Some(cb) = progress_cb {
                        cb(JsonRpcNotification::progress(
                            json!("tok-1"),
                            50,
                            Some(100),
                            Some("50% verified".to_string()),
                        ));
                    }
                    Ok(Some(JsonRpcResponse::ok(id, json!({ "ok": true }))))
                }
                _ => Ok(Some(JsonRpcResponse::ok(id, json!({})))),
            }
        }
    }

    #[test]
    fn bind_addr_rejects_non_loopback_and_accepts_localhost() {
        assert!(validate_loopback_bind_addr("127.0.0.1:8080").is_ok());
        assert!(validate_loopback_bind_addr("127.0.0.1:0").is_ok());
        assert!(validate_loopback_bind_addr("0.0.0.0:8080").is_err());
        assert!(validate_loopback_bind_addr("192.168.1.10:8080").is_err());
        assert!(validate_loopback_bind_addr("[::]:8080").is_err());
    }

    #[test]
    fn host_origin_and_bearer_validators_enforce_security_policy() {
        assert!(validate_origin_header(Some("http://127.0.0.1:5173")));
        assert!(validate_origin_header(Some("http://localhost:3000")));
        assert!(validate_origin_header(Some("https://localhost")));
        // Non-browser MCP clients omit Origin; Host + Bearer still protect the endpoint
        assert!(validate_origin_header(None));
        assert!(!validate_origin_header(Some("")));
        assert!(!validate_origin_header(Some("https://evil.example.com")));
        assert!(!validate_origin_header(Some("http://localhost.evil.com")));
        assert!(!validate_origin_header(Some("null")));

        assert!(validate_host_header(Some("127.0.0.1:8080"), Some(8080)));
        assert!(validate_host_header(Some("localhost:8080"), Some(8080)));
        assert!(!validate_host_header(Some("evil.com"), Some(8080)));
        assert!(!validate_host_header(None, Some(8080)));

        let token = generate_random_bearer_token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(verify_bearer_header(Some(&format!("Bearer {token}")), &token));
        assert!(!verify_bearer_header(Some("Bearer wrong"), &token));
        assert!(!verify_bearer_header(None, &token));
    }

    async fn raw_http_exchange(addr: SocketAddr, raw_req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp)).await;
        String::from_utf8_lossy(&resp).into_owned()
    }

    fn extract_header_value(raw_http: &str, name_lower: &str) -> Option<String> {
        let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name_lower) {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_transport_enforces_403_401_session_and_live_sse() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "test-secret-token-256bit";
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(serve_with_listener(
            listener,
            Arc::new(MockProcessor),
            token.to_string(),
            async move {
                let _ = stop_rx.await;
            },
        ));

        // 1. Missing Origin (standard non-browser MCP client) with valid Host + Bearer -> 200 OK
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let req_no_origin = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let resp_no_origin = raw_http_exchange(addr, &req_no_origin).await;
        assert!(resp_no_origin.starts_with("HTTP/1.1 200"), "got: {resp_no_origin}");
        let sid = extract_header_value(&resp_no_origin, "mcp-session-id")
            .expect("initialize should return Mcp-Session-Id");

        // 2. Non-local Origin -> 403 Forbidden
        let req_bad_origin = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://attacker.evil\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let resp_403_bad = raw_http_exchange(addr, &req_bad_origin).await;
        assert!(resp_403_bad.starts_with("HTTP/1.1 403"), "got: {resp_403_bad}");

        // 3. Invalid Bearer token -> 401 Unauthorized
        let req_401 = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer wrong\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let resp_401 = raw_http_exchange(addr, &req_401).await;
        assert!(resp_401.starts_with("HTTP/1.1 401"), "got: {resp_401}");

        // 4. Notification with Accept: text/event-stream -> 202 Accepted
        let notif_body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let req_notif = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{notif_body}",
            addr.port(),
            notif_body.len()
        );
        let resp_notif = raw_http_exchange(addr, &req_notif).await;
        assert!(resp_notif.starts_with("HTTP/1.1 202"), "got: {resp_notif}");

        // 5. Standard Accept: application/json, text/event-stream with progressToken streams live SSE
        let prog_call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"test","_meta":{"progressToken":"tok-1"}}}"#;
        let req_std_sse = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{prog_call}",
            addr.port(),
            prog_call.len()
        );
        let resp_std_sse = raw_http_exchange(addr, &req_std_sse).await;
        assert!(resp_std_sse.starts_with("HTTP/1.1 200"), "got: {resp_std_sse}");
        assert!(resp_std_sse.to_ascii_lowercase().contains("text/event-stream"));
        assert!(resp_std_sse.contains("notifications/progress"));

        // 6. JSON-RPC batch request returns JSON array
        let batch_body = r#"[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","id":11,"method":"ping"}]"#;
        let req_batch = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{batch_body}",
            addr.port(),
            batch_body.len()
        );
        let resp_batch = raw_http_exchange(addr, &req_batch).await;
        assert!(resp_batch.starts_with("HTTP/1.1 200"), "got: {resp_batch}");
        let batch_payload = resp_batch.split("\r\n\r\n").nth(1).unwrap_or("");
        let batch_json: Value = serde_json::from_str(batch_payload).unwrap();
        assert_eq!(batch_json.as_array().unwrap().len(), 2);

        // 7. Live GET /mcp SSE receives notifications/progress strictly for its own session
        let mut sse_stream = TcpStream::connect(addr).await.unwrap();
        let get_req = format!(
            "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\n\r\n",
            addr.port()
        );
        sse_stream.write_all(get_req.as_bytes()).await.unwrap();
        sse_stream.flush().await.unwrap();

        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), sse_stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let initial = String::from_utf8_lossy(&buf[..n]);
        assert!(initial.contains("HTTP/1.1 200 OK") && initial.contains("text/event-stream"), "got: {initial}");

        // Trigger tools/call on the same session -> emits notifications/progress to sse_stream
        let call_body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"test"}}"#;
        let req_call = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
            addr.port(),
            call_body.len()
        );
        let resp_call = raw_http_exchange(addr, &req_call).await;
        assert!(resp_call.starts_with("HTTP/1.1 200"));

        let mut got_progress = initial.contains("notifications/progress");
        if !got_progress {
            for _ in 0..5 {
                let n2 = tokio::time::timeout(Duration::from_secs(2), sse_stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                let chunk = String::from_utf8_lossy(&buf[..n2]);
                if chunk.contains("notifications/progress") {
                    got_progress = true;
                    break;
                }
            }
        }
        assert!(got_progress, "expected notifications/progress SSE event for matching session");

        let _ = stop_tx.send(());
        let _ = srv.await;
    }

    #[test]
    fn sync_http_body_reader_rejects_oversized_content_length_and_chunks() {
        let too_big = MAX_HTTP_BODY_BYTES + 1;
        let mut empty_cursor = std::io::Cursor::new(Vec::<u8>::new());
        let cl_err = read_http_body_sync(&mut empty_cursor, false, Some(too_big)).unwrap_err();
        assert!(cl_err.contains("exceeds maximum limit"));

        let oversized_chunk_hdr = format!("{too_big:x}\r\n");
        let mut chunk_cursor = std::io::Cursor::new(oversized_chunk_hdr.into_bytes());
        let ch_err = read_http_body_sync(&mut chunk_cursor, true, None).unwrap_err();
        assert!(ch_err.contains("exceeds maximum limit"));
    }
}

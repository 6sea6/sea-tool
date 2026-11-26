//! Local Forensics MCP Server subsystem (`stdio`, `--bridge`, and `127.0.0.1` Streamable HTTP).

pub mod bridge;
pub mod dlp_egress;
pub mod handlers;
pub mod history;
pub mod http_transport;
pub mod runtime;
pub mod schema;
pub mod security;
pub mod telemetry;

use crate::case_store::{default_config_path, load_config, resolve_default_workspace_root};
use crate::mcp::bridge::{parse_loopback_bridge_url, run_stdio_bridge_loop_with_fallback};
use crate::mcp::handlers::McpServer;
use crate::mcp::history::{HeadlessTraceObserver, McpCaseRecorder};
use crate::mcp::http_transport::{
    generate_random_bearer_token, run_http_server, validate_loopback_bind_addr,
    McpRequestProcessor, ProgressCallback,
};
use crate::mcp::schema::{
    JsonRpcRequest, JsonRpcResponse, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
};
use crate::mcp::telemetry::McpActivityObserver;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Selected MCP transport mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportMode {
    Stdio,
    Http {
        bind_addr: String,
        token: Option<String>,
    },
    Bridge {
        url: String,
        token: String,
    },
}

/// Parsed CLI configuration for `seatool-mcp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpCliConfig {
    pub workspace: PathBuf,
    pub transport: TransportMode,
    pub allow_raw_pii: bool,
    pub show_help: bool,
    pub show_version: bool,
}

fn default_workspace_fallback() -> PathBuf {
    if let Ok(env_ws) = std::env::var("SEATOOL_WORKSPACE") {
        let trimmed = env_ws.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let cfg = load_config(&default_config_path());
    resolve_default_workspace_root(&cfg)
}

/// Parses CLI arguments into `McpCliConfig` without side effects (unit-testable).
pub fn parse_cli_args<I, S>(args: I) -> Result<McpCliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_cli_args_with_env(args, None)
}

/// Parses CLI arguments with an optional `SEATOOL_MCP_TOKEN` environment fallback.
pub fn parse_cli_args_with_env<I, S>(
    args: I,
    env_token: Option<String>,
) -> Result<McpCliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut workspace: Option<PathBuf> = None;
    let mut saw_stdio = false;
    let mut http_addr: Option<String> = None;
    let mut bridge_url: Option<String> = None;
    let mut token: Option<String> = None;
    let mut allow_raw_pii = false;
    let mut show_help = false;
    let mut show_version = false;

    let mut iter = args.into_iter();
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "--help" | "-h" => {
                show_help = true;
            }
            "--version" | "-V" => {
                show_version = true;
            }
            "--stdio" => {
                saw_stdio = true;
            }
            "--allow-raw-pii" => {
                allow_raw_pii = true;
            }
            "--workspace" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --workspace <dir>".to_string())?;
                workspace = Some(PathBuf::from(val.as_ref()));
            }
            "--http" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --http <127.0.0.1:port>".to_string())?;
                http_addr = Some(val.as_ref().to_string());
            }
            "--bridge" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --bridge <http://127.0.0.1:port/mcp>".to_string())?;
                bridge_url = Some(val.as_ref().to_string());
            }
            "--token" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing value for --token <secret>".to_string())?;
                token = Some(val.as_ref().to_string());
            }
            other if other.starts_with("--workspace=") => {
                let val = &other["--workspace=".len()..];
                if val.is_empty() {
                    return Err("Empty value for --workspace=".to_string());
                }
                workspace = Some(PathBuf::from(val));
            }
            other if other.starts_with("--http=") => {
                let val = &other["--http=".len()..];
                if val.is_empty() {
                    return Err("Empty value for --http=".to_string());
                }
                http_addr = Some(val.to_string());
            }
            other if other.starts_with("--bridge=") => {
                let val = &other["--bridge=".len()..];
                if val.is_empty() {
                    return Err("Empty value for --bridge=".to_string());
                }
                bridge_url = Some(val.to_string());
            }
            other if other.starts_with("--token=") => {
                let val = &other["--token=".len()..];
                if val.is_empty() {
                    return Err("Empty value for --token=".to_string());
                }
                token = Some(val.to_string());
            }
            other => {
                return Err(format!("Unknown argument '{other}'. Use --help for usage."));
            }
        }
    }

    let mode_count = usize::from(saw_stdio)
        + usize::from(http_addr.is_some())
        + usize::from(bridge_url.is_some());
    if mode_count > 1 {
        return Err("Cannot combine --stdio, --http, and --bridge simultaneously.".to_string());
    }

    let effective_token = token
        .filter(|t| !t.trim().is_empty())
        .or_else(|| env_token.filter(|t| !t.trim().is_empty()));

    let transport = if let Some(addr) = http_addr {
        // Immediately enforce 127.0.0.1:<port> loopback policy before runtime startup
        let _ = validate_loopback_bind_addr(&addr)?;
        TransportMode::Http {
            bind_addr: addr,
            token: effective_token,
        }
    } else if let Some(url) = bridge_url {
        let _ = parse_loopback_bridge_url(&url)?;
        let tok = effective_token
            .ok_or_else(|| "--bridge requires SEATOOL_MCP_TOKEN env or --token <secret>".to_string())?;
        TransportMode::Bridge { url, token: tok }
    } else {
        TransportMode::Stdio
    };

    Ok(McpCliConfig {
        workspace: workspace.unwrap_or_else(default_workspace_fallback),
        transport,
        allow_raw_pii,
        show_help,
        show_version,
    })
}

/// Processes newline-delimited JSON-RPC 2.0 frames (single objects or batches) from `reader`
/// and writes responses strictly to `writer`.
pub fn run_stdio_loop<R: std::io::Read, W: Write + Send + 'static>(
    server: Arc<McpServer>,
    reader: R,
    writer: W,
) -> Result<(), String> {
    let mut buf_reader = BufReader::new(reader);
    let shared_writer = Arc::new(Mutex::new(writer));

    let write_line = |w: &Arc<Mutex<W>>, json_line: &str| -> Result<(), String> {
        let mut guard = w
            .lock()
            .map_err(|_| "stdout writer lock poisoned".to_string())?;
        writeln!(guard, "{json_line}").map_err(|e| format!("write stdio frame failed: {e}"))?;
        guard
            .flush()
            .map_err(|e| format!("flush stdio frame failed: {e}"))?;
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

        if trimmed.starts_with('[') {
            let batch: Vec<JsonRpcRequest> = match serde_json::from_str(trimmed) {
                Ok(b) => b,
                Err(e) => {
                    let err_resp = JsonRpcResponse::err(
                        Value::Null,
                        JSONRPC_PARSE_ERROR,
                        format!("Parse error: {e}"),
                        None,
                    );
                    let json = serde_json::to_string(&err_resp).unwrap_or_default();
                    write_line(&shared_writer, &json)?;
                    continue;
                }
            };
            if batch.is_empty() {
                let err_resp = JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: empty JSON-RPC batch",
                    None,
                );
                let json = serde_json::to_string(&err_resp).unwrap_or_default();
                write_line(&shared_writer, &json)?;
                continue;
            }
            let mut responses = Vec::new();
            for req in batch {
                if req.jsonrpc != "2.0" {
                    responses.push(JsonRpcResponse::err(
                        req.id.unwrap_or(Value::Null),
                        JSONRPC_INVALID_REQUEST,
                        "Invalid Request: jsonrpc must be '2.0'",
                        None,
                    ));
                    continue;
                }
                let req_id_for_err = req.id.clone().unwrap_or(Value::Null);
                let w_cb = Arc::clone(&shared_writer);
                let progress_cb: ProgressCallback = Arc::new(move |notif| {
                    if let Ok(notif_json) = serde_json::to_string(&notif) {
                        if let Ok(mut guard) = w_cb.lock() {
                            let _ = writeln!(guard, "{notif_json}");
                            let _ = guard.flush();
                        }
                    }
                });
                match server.handle_json_rpc(req, None, Some(progress_cb)) {
                    Ok(Some(r)) => responses.push(r),
                    Ok(None) => {}
                    Err(e) => responses.push(JsonRpcResponse::err(req_id_for_err, e.code, e.message, e.data)),
                }
            }
            if !responses.is_empty() {
                let json_str = serde_json::to_string(&responses).unwrap_or_default();
                write_line(&shared_writer, &json_str)?;
            }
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
                let json = serde_json::to_string(&err_resp).unwrap_or_default();
                write_line(&shared_writer, &json)?;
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
            let json = serde_json::to_string(&err_resp).unwrap_or_default();
            write_line(&shared_writer, &json)?;
            continue;
        }

        let req_id_for_err = req.id.clone().unwrap_or(Value::Null);
        let w_cb = Arc::clone(&shared_writer);
        let progress_cb: ProgressCallback = Arc::new(move |notif| {
            if let Ok(notif_json) = serde_json::to_string(&notif) {
                if let Ok(mut guard) = w_cb.lock() {
                    let _ = writeln!(guard, "{notif_json}");
                    let _ = guard.flush();
                }
            }
        });

        let resp_opt = match server.handle_json_rpc(req, None, Some(progress_cb)) {
            Ok(opt) => opt,
            Err(e) => Some(JsonRpcResponse::err(req_id_for_err, e.code, e.message, e.data)),
        };

        if let Some(resp) = resp_opt {
            let out = serde_json::to_string(&resp).map_err(|e| {
                serde_json::to_string(&JsonRpcResponse::err(
                    Value::Null,
                    JSONRPC_INTERNAL_ERROR,
                    format!("Serialize response failed: {e}"),
                    None,
                ))
                .unwrap_or_default()
            });
            match out {
                Ok(json_str) => write_line(&shared_writer, &json_str)?,
                Err(fallback_json) => write_line(&shared_writer, &fallback_json)?,
            }
        }
    }

    Ok(())
}

/// CLI entrypoint invoked by `seatool-mcp` binary.
pub fn run_cli() -> Result<(), String> {
    let env_token = std::env::var("SEATOOL_MCP_TOKEN").ok();
    let cfg = parse_cli_args_with_env(std::env::args().skip(1), env_token)?;

    if cfg.show_help {
        eprintln!(
            "seatool-mcp {} (Sea Tool Forensics MCP Server)\n\
             Usage: seatool-mcp --workspace <dir> [--stdio | --http 127.0.0.1:<port> | --bridge http://127.0.0.1:<port>/mcp] [--token <secret>] [--allow-raw-pii]\n\
             Env:   SEATOOL_WORKSPACE=<cases_dir>, SEATOOL_MCP_TOKEN=<bearer_token> (preferred over --token)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if cfg.show_version {
        eprintln!("seatool-mcp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    match cfg.transport {
        TransportMode::Stdio => {
            let recorder = Arc::new(McpCaseRecorder::new(cfg.workspace.clone()));
            let obs: Arc<dyn McpActivityObserver> =
                Arc::new(HeadlessTraceObserver::new(Arc::clone(&recorder)));
            let server = Arc::new(McpServer::with_observer(
                cfg.workspace.clone(),
                cfg.allow_raw_pii,
                Some(obs),
            ));
            eprintln!(
                "[seatool-mcp] stdio mode ready (workspace={}, allow_raw_pii={})",
                cfg.workspace.display(),
                cfg.allow_raw_pii
            );
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let res = run_stdio_loop(server, stdin.lock(), stdout);
            let _ = recorder.flush_pending();
            res
        }
        TransportMode::Http { bind_addr, token } => {
            let recorder = Arc::new(McpCaseRecorder::new(cfg.workspace.clone()));
            let obs: Arc<dyn McpActivityObserver> =
                Arc::new(HeadlessTraceObserver::new(Arc::clone(&recorder)));
            let server = Arc::new(McpServer::with_observer(
                cfg.workspace.clone(),
                cfg.allow_raw_pii,
                Some(obs),
            ));
            let secret = match token {
                Some(t) if !t.trim().is_empty() => t,
                _ => generate_random_bearer_token()?,
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("Failed to start Tokio runtime: {e}"))?;
            let res = rt.block_on(run_http_server(&bind_addr, server, secret));
            let _ = recorder.flush_pending();
            res
        }
        TransportMode::Bridge { url, token } => {
            let recorder = Arc::new(McpCaseRecorder::new(cfg.workspace.clone()));
            let obs: Arc<dyn McpActivityObserver> =
                Arc::new(HeadlessTraceObserver::new(Arc::clone(&recorder)));
            let fallback = Arc::new(McpServer::with_observer(
                cfg.workspace.clone(),
                cfg.allow_raw_pii,
                Some(obs),
            ));
            eprintln!(
                "[seatool-mcp] stdio bridge targeting {url} (offline fallback workspace={})",
                cfg.workspace.display()
            );
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            let res = run_stdio_bridge_loop_with_fallback(
                &url,
                &token,
                Some(fallback),
                Some(default_config_path()),
                stdin.lock(),
                stdout,
            );
            let _ = recorder.flush_pending();
            res
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn cli_parser_rejects_non_loopback_http_and_defaults_to_stdio() {
        let def = parse_cli_args(["--workspace", "D:/cases"]).unwrap();
        assert_eq!(def.transport, TransportMode::Stdio);
        assert!(!def.allow_raw_pii);

        let http_ok = parse_cli_args([
            "--workspace",
            "D:/cases",
            "--http",
            "127.0.0.1:8787",
            "--token",
            "tok123",
            "--allow-raw-pii",
        ])
        .unwrap();
        assert_eq!(
            http_ok.transport,
            TransportMode::Http {
                bind_addr: "127.0.0.1:8787".to_string(),
                token: Some("tok123".to_string()),
            }
        );
        assert!(http_ok.allow_raw_pii);

        assert!(parse_cli_args(["--http", "0.0.0.0:8787"]).is_err());
        assert!(parse_cli_args(["--http", "192.168.1.5:8787"]).is_err());
        assert!(parse_cli_args(["--stdio", "--http", "127.0.0.1:8787"]).is_err());

        let br_ok = parse_cli_args([
            "--bridge",
            "http://127.0.0.1:8787/mcp",
            "--token",
            "tok123",
        ])
        .unwrap();
        assert_eq!(
            br_ok.transport,
            TransportMode::Bridge {
                url: "http://127.0.0.1:8787/mcp".to_string(),
                token: "tok123".to_string(),
            }
        );
        assert!(parse_cli_args(["--bridge", "http://127.0.0.1:8787/mcp"]).is_err());
        assert!(parse_cli_args([
            "--bridge",
            "http://192.168.1.5:8787/mcp",
            "--token",
            "tok123"
        ])
        .is_err());
        assert!(parse_cli_args([
            "--stdio",
            "--bridge",
            "http://127.0.0.1:8787/mcp",
            "--token",
            "tok123"
        ])
        .is_err());

        // SEATOOL_MCP_TOKEN env fallback works for --bridge and --http without exposing secret in argv
        let br_env = parse_cli_args_with_env(
            ["--bridge", "http://127.0.0.1:8787/mcp"],
            Some("env-secret-tok".to_string()),
        )
        .unwrap();
        assert_eq!(
            br_env.transport,
            TransportMode::Bridge {
                url: "http://127.0.0.1:8787/mcp".to_string(),
                token: "env-secret-tok".to_string(),
            }
        );
    }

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

    #[test]
    fn stdio_loop_emits_strict_ndjson_and_skips_notifications() {
        let tmp = tempfile::TempDir::new().unwrap();
        let srv = Arc::new(McpServer::new(tmp.path().to_path_buf(), false));
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cli","version":"1"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
        );
        let out_buf = SharedBuf::default();
        run_stdio_loop(srv, Cursor::new(input.as_bytes()), out_buf.clone()).unwrap();
        let bytes = out_buf.0.lock().unwrap().clone();
        let out_str = String::from_utf8(bytes).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();
        // Notification must NOT produce a response line!
        assert_eq!(lines.len(), 3);
        let r1: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r1["id"], 1);
        let r2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r2["id"], 2);
        let r3: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(r3["result"]["tools"].as_array().unwrap().len(), 37);
    }
}

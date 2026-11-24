//! MCP 2025-03-26 / JSON-RPC 2.0 protocol types, tool/resource/prompt schemas, and pagination metadata.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Supported MCP protocol revision.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Default and hard limits for MCP response budgets and read windows.
pub const DEFAULT_PAGE_SIZE: usize = 25;
pub const MAX_PAGE_SIZE: usize = 100;
pub const MIN_MAX_BYTES: usize = 2048;
pub const DEFAULT_MAX_BYTES: usize = 32_768;
pub const MAX_MAX_BYTES: usize = 131_072;
pub const MAX_FILE_WINDOW_BYTES: usize = 32_768;
pub const MAX_SECTOR_WINDOW_SECTORS: usize = 32;
pub const MAX_EXPORT_COPY_BYTES: u64 = 256 * 1024 * 1024;

/// Standard JSON-RPC 2.0 error codes.
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i32 = -32603;

/// Pagination and serialization byte-budget metadata attached to MCP list responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageInfo {
    pub page_size_requested: usize,
    pub returned_count: usize,
    pub has_more: bool,
    pub next_cursor: Option<String>,
    pub truncated_by_budget: bool,
    pub bytes_returned: usize,
    pub max_bytes: usize,
    pub snapshot_epoch: u64,
}

/// Incoming JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// Outgoing JSON-RPC 2.0 notification (e.g. `notifications/progress`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: &'static str,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcNotification {
    pub fn progress(
        progress_token: Value,
        progress: u64,
        total: Option<u64>,
        message: Option<String>,
    ) -> Self {
        let mut params = json!({
            "progressToken": progress_token,
            "progress": progress,
        });
        if let Some(t) = total {
            params["total"] = json!(t);
        }
        if let Some(msg) = message {
            params["message"] = json!(msg);
        }
        Self {
            jsonrpc: "2.0",
            method: "notifications/progress".to_string(),
            params: Some(params),
        }
    }
}

/// MCP client identity captured during `initialize`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
}

/// Shared `$defs` fragment for `PageInfo` and `UntrustedEvidenceEnvelope`.
pub fn shared_schema_defs() -> Value {
    json!({
        "PageInfo": {
            "type": "object",
            "required": [
                "page_size_requested",
                "returned_count",
                "has_more",
                "truncated_by_budget",
                "bytes_returned",
                "max_bytes",
                "snapshot_epoch"
            ],
            "properties": {
                "page_size_requested": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE },
                "returned_count": { "type": "integer", "minimum": 0 },
                "has_more": { "type": "boolean" },
                "next_cursor": { "type": ["string", "null"] },
                "truncated_by_budget": { "type": "boolean" },
                "bytes_returned": { "type": "integer", "minimum": 0 },
                "max_bytes": { "type": "integer", "minimum": MIN_MAX_BYTES, "maximum": MAX_MAX_BYTES },
                "snapshot_epoch": { "type": "integer", "minimum": 0 }
            },
            "additionalProperties": false
        },
        "UntrustedEvidenceEnvelope": {
            "type": "object",
            "required": ["data_trust", "sanitization_applied", "payload"],
            "properties": {
                "data_trust": { "type": "string", "const": "untrusted_disk_artifact" },
                "sanitization_applied": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": [
                            "strip_c0_c1_ctrl",
                            "strip_ansi_csi",
                            "strip_unicode_bidi_and_zero_width",
                            "escape_prompt_delimiters",
                            "pii_masked",
                            "pii_hashed"
                        ]
                    }
                },
                "payload": { "type": "object" }
            },
            "additionalProperties": false
        }
    })
}

fn case_id_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": "Case identifier (case_id) or case folder name inside the configured workspace (e.g. '001-DiskCase' or '现场扣押U盘')."
    })
}

fn redaction_mode_schema(allow_raw_pii: bool) -> Value {
    if allow_raw_pii {
        json!({
            "type": "string",
            "enum": ["masked", "hashed", "raw"],
            "default": "masked",
            "description": "PII/RFC1918 redaction policy ('masked' masks sensitive tokens, 'hashed' emits short SHA-256 placeholders, 'raw' returns unmasked evidence)."
        })
    } else {
        json!({
            "type": "string",
            "enum": ["masked", "hashed"],
            "default": "masked",
            "description": "PII/RFC1918 redaction policy ('masked' masks sensitive tokens, 'hashed' emits short SHA-256 placeholders; 'raw' is disabled on this server unless enabled via SeaTool MCP settings or --allow-raw-pii)."
        })
    }
}

fn response_format_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["markdown", "json"],
        "default": "markdown",
        "description": "Text presentation format for content[0].text ('markdown' for concise human/LLM-friendly summary [default], 'json' for compact machine-readable JSON). structuredContent is always returned as JSON."
    })
}

fn cursor_schema() -> Value {
    json!({
        "type": ["string", "null"],
        "default": null,
        "description": "Opaque HMAC-SHA256 pagination cursor returned in page_info.next_cursor from a previous call; pass null to start from the first page."
    })
}

fn limit_schema(default_val: usize, max_val: usize) -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": max_val,
        "default": default_val,
        "description": format!("Maximum number of items to return in this page (1..={max_val}, default {default_val}).")
    })
}

fn max_bytes_schema(default_val: usize) -> Value {
    json!({
        "type": "integer",
        "minimum": MIN_MAX_BYTES,
        "maximum": MAX_MAX_BYTES,
        "default": default_val,
        "description": format!("Maximum serialized JSON response byte budget ({MIN_MAX_BYTES}..={MAX_MAX_BYTES}, default {default_val}).")
    })
}

fn tool_annotations(read_only: bool, destructive: bool, idempotent: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": false
    })
}

/// Returns all 30 Sea Tool MCP tool definitions with MCP 2025-03-26 JSON Schemas (`inputSchema`, `outputSchema`, and `annotations`).
pub fn tool_definitions() -> Vec<Value> {
    tool_definitions_for_policy(true)
}

/// Returns all 30 Sea Tool MCP tool definitions dynamically tailored to whether `raw` PII output is enabled.
pub fn tool_definitions_for_policy(allow_raw_pii: bool) -> Vec<Value> {
    let defs = shared_schema_defs();
    let tools = vec![
        // 1. seatool_list_cases
        json!({
            "name": "seatool_list_cases",
            "title": "List Isolated Forensic Cases",
            "description": "Paginated listing of forensic cases inside the configured read-only workspace. Use this first to discover valid case_id values.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "time_filter": {
                        "type": "string",
                        "maxLength": 32,
                        "default": "",
                        "description": "Optional UTC date prefix or preset filter on case creation time (e.g. '', '2026-11', 'today', '7d', '30d')."
                    },
                    "search_query": {
                        "type": "string",
                        "maxLength": 256,
                        "default": "",
                        "description": "Case-insensitive substring matched against case_id, case_name, target_object, or actor (e.g. 'USB')."
                    },
                    "cursor": cursor_schema(),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["total_matching", "cases", "page_info"],
                "properties": {
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "cases": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["ordinal", "case_id", "case_name", "target_object", "actor", "created_at_utc", "is_fixed", "has_index"],
                            "properties": {
                                "ordinal": { "type": "integer", "minimum": 1 },
                                "case_id": { "type": "string" },
                                "case_name": { "type": "string" },
                                "target_object": { "type": "string" },
                                "actor": { "type": "string" },
                                "created_at_utc": { "type": "string" },
                                "is_fixed": { "type": "boolean" },
                                "has_index": { "type": "boolean" }
                            }
                        }
                    },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 2. seatool_get_volume_analysis
        json!({
            "name": "seatool_get_volume_analysis",
            "title": "Get Volume & Partition Structure",
            "description": "Returns disk container metadata, MBR/GPT partitions, candidate DBR sectors, active BPB parameters, and sanitized untrusted_anomaly_note.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": [
                    "case_id", "case_name", "snapshot_epoch", "container",
                    "sector0_sig_wiped", "empty_volume_detected", "has_boot_anomaly",
                    "active_dbr_sector", "partitions", "partition_bpbs", "candidate_dbrs", "bpb",
                    "untrusted_anomaly_note"
                ],
                "properties": {
                    "case_id": { "type": "string" },
                    "case_name": { "type": "string" },
                    "snapshot_epoch": { "type": "integer", "minimum": 0 },
                    "container": { "type": ["object", "null"] },
                    "sector0_sig_wiped": { "type": "boolean" },
                    "empty_volume_detected": { "type": "boolean" },
                    "has_boot_anomaly": { "type": "boolean" },
                    "active_dbr_sector": { "type": ["integer", "null"] },
                    "partitions": { "type": "array", "items": { "type": "object" } },
                    "partition_bpbs": { "type": "array", "items": { "type": "object" } },
                    "candidate_dbrs": { "type": "array", "items": { "type": "object" } },
                    "bpb": { "type": ["object", "null"] },
                    "untrusted_anomaly_note": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 3. seatool_list_files
        json!({
            "name": "seatool_list_files",
            "title": "List Indexed Forensic Files",
            "description": "Cursor-paginated, byte-budgeted query over case_index.db with FTS5 trigram search, directory/extension filters, and anomaly pill filtering.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "filter_pill": {
                        "type": "string",
                        "enum": ["all", "has_iocs", "deleted", "hidden", "ads", "sig_mismatch", "tagged"],
                        "default": "all",
                        "description": "Forensic anomaly filter pill (e.g. 'deleted', 'ads', 'sig_mismatch', 'has_iocs', or 'all')."
                    },
                    "partition_index": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Optional partition index filter matching seatool_get_volume_analysis.partitions[].index and seatool_list_dir_tree (0 for unpartitioned/superfloppy/relocated single volume, 1..N for MBR/GPT partitions)."
                    },
                    "parent_dir": {
                        "type": ["string", "null"],
                        "maxLength": 512,
                        "default": null,
                        "description": "Optional normalized parent directory path filter (e.g. '/Users/Alice/Desktop' or '/')."
                    },
                    "extension": {
                        "type": ["string", "null"],
                        "maxLength": 32,
                        "default": null,
                        "description": "Optional lowercase file extension filter without leading dot (e.g. 'docx', 'pdf', 'exe')."
                    },
                    "magic_type": {
                        "type": ["string", "null"],
                        "enum": ["all", "document", "image", "archive", "executable", "database", "text", "other", null],
                        "default": null,
                        "description": "Optional true file-header magic category filter (Autopsy Sort Files by Type: document/image/archive/executable/database/text/other)."
                    },
                    "search_query": {
                        "type": "string",
                        "maxLength": 256,
                        "default": "",
                        "description": "FTS5 trigram / substring search across file path, name, IOCs, and extracted searchable text (e.g. 'password')."
                    },
                    "sort_by": {
                        "type": "string",
                        "enum": ["id", "hierarchy", "path", "size_desc", "mtime_desc"],
                        "default": "id",
                        "description": "Ordering key for cursor pagination ('id', 'hierarchy', 'path', 'size_desc', or 'mtime_desc')."
                    },
                    "include_strings_snippet": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, attaches a 240-byte redacted strings snippet inside each item's untrusted_artifact.payload."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "cursor": cursor_schema(),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_matching", "counts", "items", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "counts": { "type": "object" },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": [
                                "file_id", "partition_index", "size", "mtime_utc", "atime_utc",
                                "ctime_utc", "deleted_at_utc", "flags", "physical_location",
                                "header_hex_16", "magic_category", "sha256", "md5", "blake3",
                                "tag", "ioc_count", "untrusted_artifact"
                            ],
                            "properties": {
                                "file_id": { "type": "integer", "minimum": 1 },
                                "partition_index": { "type": "integer", "minimum": 0 },
                                "size": { "type": "integer", "minimum": 0 },
                                "mtime_utc": { "type": "string" },
                                "atime_utc": { "type": ["string", "null"] },
                                "ctime_utc": { "type": ["string", "null"] },
                                "deleted_at_utc": { "type": ["string", "null"] },
                                "flags": { "type": "object" },
                                "physical_location": { "type": "string" },
                                "header_hex_16": { "type": "string" },
                                "magic_category": {
                                    "type": "string",
                                    "enum": ["document", "image", "archive", "executable", "database", "text", "other"]
                                },
                                "sha256": { "type": "string" },
                                "md5": { "type": ["string", "null"] },
                                "blake3": { "type": ["string", "null"] },
                                "tag": { "type": "string", "enum": ["None", "Notable", "Bookmark", "FollowUp"] },
                                "ioc_count": { "type": "integer", "minimum": 0 },
                                "untrusted_artifact": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                            }
                        }
                    },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 4. seatool_read_file_window
        json!({
            "name": "seatool_read_file_window",
            "title": "Read Arbitrary File Byte Window",
            "description": "Reads up to 32768 bytes from an arbitrary file offset in hex, redacted strings, both, or extracted_text mode directly from the read-only image.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "file_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "file_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Numeric file_id obtained from seatool_list_files (e.g. 1)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Zero-based byte offset into the file (or extracted_text UTF-8 buffer when mode='extracted_text')."
                    },
                    "length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_FILE_WINDOW_BYTES,
                        "default": 4096,
                        "description": "Number of bytes to read (1..=32768, default 4096)."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "strings", "hex", "both", "extracted_text"],
                        "default": "auto",
                        "description": "Output view mode: 'auto' chooses strings or hex, 'both' returns both, 'extracted_text' pages parsed Office/PDF/container text."
                    },
                    "view": {
                        "type": ["string", "null"],
                        "enum": ["auto", "strings", "hex", "both", "extracted_text", null],
                        "default": null,
                        "description": "Ergonomic alias for 'mode' ('auto', 'strings', 'hex', 'both', or 'extracted_text')."
                    },
                    "encoding": {
                        "type": "string",
                        "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le"],
                        "default": "auto",
                        "description": "Character encoding used when decoding raw bytes into strings_text ('auto', 'utf-8', 'gbk', 'utf-16le', 'ascii', plus aliases 'utf8'/'gb18030'/'utf16le')."
                    },
                    "text_encoding": {
                        "type": ["string", "null"],
                        "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le", null],
                        "default": null,
                        "description": "Ergonomic alias for 'encoding' ('auto', 'utf-8', 'gbk', 'utf-16le', 'ascii')."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "file_id", "file_size", "offset", "bytes_read", "mode", "encoding", "redaction_mode", "untrusted_window"],
                "properties": {
                    "case_id": { "type": "string" },
                    "file_id": { "type": "integer", "minimum": 1 },
                    "file_size": { "type": "integer", "minimum": 0 },
                    "offset": { "type": "integer", "minimum": 0 },
                    "bytes_read": { "type": "integer", "minimum": 0 },
                    "total_text_bytes": { "type": "integer", "minimum": 0 },
                    "has_more": { "type": "boolean" },
                    "next_offset": { "type": ["integer", "null"] },
                    "mode": { "type": "string" },
                    "encoding": { "type": "string", "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le"] },
                    "redaction_mode": { "type": "string" },
                    "dlp_masked_count": { "type": "integer", "minimum": 0 },
                    "untrusted_window": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 5. seatool_read_sector_window
        json!({
            "name": "seatool_read_sector_window",
            "title": "Read Raw Disk Sectors (Read-Only)",
            "description": "Reads up to 32 LBA sectors (<= 32768 B) directly from the evidence image in redacted hex + ASCII preview.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "start_sector": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Zero-based logical block address (LBA) sector index to begin reading (e.g. 0 for MBR, 2048 for partition start). Required unless 'sector' alias is provided."
                    },
                    "sector": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Ergonomic alias for 'start_sector' (0-based LBA sector index)."
                    },
                    "sector_count": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_SECTOR_WINDOW_SECTORS,
                        "default": 1,
                        "description": "Number of contiguous sectors to read (1..=32, default 1)."
                    },
                    "encoding": {
                        "type": "string",
                        "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le"],
                        "default": "auto",
                        "description": "Character encoding for decoded_text output alongside redacted hex_view ('auto', 'utf-8', 'gbk', 'utf-16le', 'ascii', plus aliases 'utf8'/'gb18030'/'utf16le')."
                    },
                    "text_encoding": {
                        "type": ["string", "null"],
                        "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le", null],
                        "default": null,
                        "description": "Ergonomic alias for 'encoding' ('auto', 'utf-8', 'gbk', 'utf-16le', 'ascii')."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "start_sector", "sector_count_requested", "sector_size", "bytes_read", "encoding", "redaction_mode", "untrusted_sectors"],
                "properties": {
                    "case_id": { "type": "string" },
                    "start_sector": { "type": "integer", "minimum": 0 },
                    "sector_count_requested": { "type": "integer", "minimum": 1 },
                    "sector_size": { "type": "integer", "minimum": 512 },
                    "bytes_read": { "type": "integer", "minimum": 0 },
                    "encoding": { "type": "string", "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le"] },
                    "redaction_mode": { "type": "string" },
                    "dlp_masked_count": { "type": "integer", "minimum": 0 },
                    "untrusted_sectors": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 6. seatool_query_iocs
        json!({
            "name": "seatool_query_iocs",
            "title": "Query Validated IOC Hits",
            "description": "Cursor-paginated query of extracted IOCs with IocScope classification, egress DLP tier (L0..L3), and value_sha256 fingerprints.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "category": {
                        "type": ["string", "null"],
                        "maxLength": 64,
                        "default": null,
                        "description": "Optional IOC category filter (e.g. 'IPv4', 'URL', 'Email', '电话', '银行卡', '身份证', 'KeywordHit')."
                    },
                    "public_only": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, returns only PublicRoutable (L0/L1) indicators suitable for threat-intel correlation."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "cursor": cursor_schema(),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_matching", "public_only", "redaction_mode", "items", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "public_only": { "type": "boolean" },
                    "redaction_mode": { "type": "string" },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["ordinal", "id", "file_id", "category", "value_sha256", "scope", "egress_tier", "egress_allowed", "untrusted_indicator"],
                            "properties": {
                                "ordinal": { "type": "integer", "minimum": 1 },
                                "id": { "type": "integer" },
                                "file_id": { "type": ["integer", "null"] },
                                "category": { "type": "string" },
                                "value_sha256": { "type": "string" },
                                "scope": { "type": "string" },
                                "egress_tier": { "type": "string" },
                                "egress_allowed": { "type": "boolean" },
                                "rule_id": { "type": ["string", "null"] },
                                "file_offset": { "type": ["integer", "null"] },
                                "disk_offset": { "type": ["integer", "null"] },
                                "untrusted_indicator": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                            }
                        }
                    },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 7. seatool_virtual_dbr_preview
        json!({
            "name": "seatool_virtual_dbr_preview",
            "title": "Virtual In-Memory DBR Probe / Relocate",
            "description": "Probes BPB metrics at a candidate DBR sector (dry_run=true is read-only; dry_run=false rebuilds case_index.db with the relocated virtual DBR and bumps snapshot_epoch, invalidating prior pagination cursors).",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "target_sector"],
                "properties": {
                    "case_id": case_id_schema(),
                    "target_sector": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Candidate DBR/FAT1 LBA sector number discovered from seatool_get_volume_analysis (e.g. 63 or 400)."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "default": true,
                        "description": "When true (default), probes BPB strictly in memory without altering case_index.db. Set false to persist virtual relocation."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii)
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "target_sector", "dry_run", "snapshot_epoch", "detected_file_count", "bpb", "partitions", "untrusted_anomaly_note"],
                "properties": {
                    "case_id": { "type": "string" },
                    "target_sector": { "type": "integer", "minimum": 0 },
                    "dry_run": { "type": "boolean" },
                    "snapshot_epoch": { "type": "integer", "minimum": 0 },
                    "detected_file_count": { "type": ["integer", "null"] },
                    "bpb": { "type": ["object", "null"] },
                    "partitions": { "type": "array", "items": { "type": "object" } },
                    "untrusted_anomaly_note": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 8. seatool_verify_evidence_integrity
        json!({
            "name": "seatool_verify_evidence_integrity",
            "title": "Verify Source Image SHA-256 & Audit Chain",
            "description": "Streams source evidence in 4 MB chunks to reverify SHA-256/MD5/BLAKE3 (emitting notifications/progress), persists verification status into case_meta.json, and verifies the audit_log.jsonl SHA-256/Ed25519 chain.",
            "annotations": tool_annotations(false, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "verify_image_hash": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to stream-recompute hashes over the bound evidence image file(s)."
                    },
                    "verify_audit_chain": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to verify SHA-256 hash linkage and optional Ed25519 signatures on audit_log.jsonl."
                    },
                    "expected_sha256": {
                        "type": ["string", "null"],
                        "maxLength": 64,
                        "default": null,
                        "description": "Optional external 64-hex-char SHA-256 digest to compare against the evidence image."
                    },
                    "expected_md5": {
                        "type": ["string", "null"],
                        "maxLength": 32,
                        "default": null,
                        "description": "Optional external 32-hex-char MD5 digest to compare against the evidence image."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "image_verification", "expected_hash_match", "audit_chain"],
                "properties": {
                    "case_id": { "type": "string" },
                    "image_verification": { "type": ["object", "null"] },
                    "expected_hash_match": { "type": ["object", "null"] },
                    "audit_chain": { "type": ["object", "null"] }
                }
            }
        }),
        // 9. seatool_generate_report_preview
        json!({
            "name": "seatool_generate_report_preview",
            "title": "Generate Pure Markdown Report Preview",
            "description": "Renders a six-section pure Markdown forensic report preview in memory with optional section selector, PII redaction, and verified Findings Ledger conclusions (if pinned via Stage 04). Enforces Anti-Hallucination Guard on supplied evidence_anchor.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "section": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": 6,
                        "default": null,
                        "description": "Optional section number 1..=6 (1=Case & Image Fixation, 2=Volume/Partitions, 3=Key Files & Anomalies, 4=IOC & Timeline, 5=Bookmarks & Annotations, 6=Audit Chain). Omit for full report."
                    },
                    "evidence_anchor": {
                        "type": ["string", "null"],
                        "maxLength": 512,
                        "default": null,
                        "description": "Optional primary physical offset ('0x...' / 'LBA #...') or indexed file path ('/...') verified by the server-side Anti-Hallucination Guard before rendering."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "section", "redaction_mode", "truncated_by_budget", "max_bytes", "untrusted_report"],
                "properties": {
                    "case_id": { "type": "string" },
                    "section": { "type": ["integer", "null"] },
                    "redaction_mode": { "type": "string" },
                    "truncated_by_budget": { "type": "boolean" },
                    "max_bytes": { "type": "integer" },
                    "untrusted_report": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 10. seatool_append_file_annotation
        json!({
            "name": "seatool_append_file_annotation",
            "title": "Append Investigator Annotation",
            "description": "Append-only investigator tag and analytical note stored in case_index.db file_annotations plus tamper-evident audit log.",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "file_id", "tag", "note"],
                "properties": {
                    "case_id": case_id_schema(),
                    "file_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Target file_id from seatool_list_files (e.g. 42)."
                    },
                    "tag": {
                        "type": "string",
                        "enum": ["None", "Notable", "Bookmark", "FollowUp"],
                        "description": "Forensic evidence classification tag ('Notable', 'Bookmark', 'FollowUp', or 'None')."
                    },
                    "note": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 2000,
                        "description": "Investigator finding or rationale (1..=2000 characters)."
                    },
                    "actor": {
                        "type": ["string", "null"],
                        "maxLength": 64,
                        "default": null,
                        "description": "Optional investigator/analyst identity override; defaults to the connected MCP client identity."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "annotation"],
                "properties": {
                    "case_id": { "type": "string" },
                    "annotation": { "type": "object" }
                }
            }
        }),
        // 11. seatool_export_isolated_copy (NO dest_path in schema!)
        json!({
            "name": "seatool_export_isolated_copy",
            "title": "Export Isolated Evidence File Copy",
            "description": "Extracts an evidence file or NTFS ADS stream strictly into case_dir/exports/ (<= 256 MB). Requires explicit human_approved=true confirmation; custom destination paths are forbidden.",
            "annotations": tool_annotations(false, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "file_id", "justification"],
                "properties": {
                    "case_id": case_id_schema(),
                    "file_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Indexed file_id to extract from the read-only image."
                    },
                    "justification": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 512,
                        "description": "Audit-logged reason for extracting an isolated copy (e.g. 'Static malware analysis of suspicious payload')."
                    },
                    "human_approved": {
                        "type": "boolean",
                        "default": false,
                        "description": "Must be explicitly set to true after obtaining human investigator approval."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "file_id", "justification", "export_record"],
                "properties": {
                    "case_id": { "type": "string" },
                    "file_id": { "type": "integer", "minimum": 1 },
                    "justification": { "type": "string" },
                    "export_record": { "type": "object" }
                }
            }
        }),
        // 12. seatool_export_markdown_report
        json!({
            "name": "seatool_export_markdown_report",
            "title": "Export Pure Markdown Report, CSV Manifest, or TSK Bodyfile",
            "description": "Writes pure .md report (including Stage 04 Findings Ledger entries), .csv file manifest, or .body TSK bodyfile strictly under case_dir/reports/. HTML/HTM, path traversal, and fabricated evidence_anchor values are blocked.",
            "annotations": tool_annotations(false, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "format": {
                        "type": "string",
                        "enum": ["md", "csv", "bodyfile"],
                        "default": "md",
                        "description": "Output file format: 'md' (Markdown report), 'csv' (file hash manifest), or 'bodyfile' (TSK v3 timeline)."
                    },
                    "filename": {
                        "type": ["string", "null"],
                        "maxLength": 128,
                        "default": null,
                        "description": "Optional bare filename inside case_dir/reports/ with matching extension (e.g. 'final_report.md'); no slashes or '..'."
                    },
                    "evidence_anchor": {
                        "type": ["string", "null"],
                        "maxLength": 512,
                        "default": null,
                        "description": "Optional primary physical offset ('0x...' / 'LBA #...') or indexed file path ('/...') verified by the server-side Anti-Hallucination Guard prior to exporting."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii)
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "format", "redaction_mode", "report_rel_path", "report_abs_path"],
                "properties": {
                    "case_id": { "type": "string" },
                    "format": { "type": "string" },
                    "redaction_mode": { "type": "string" },
                    "report_rel_path": { "type": "string" },
                    "report_abs_path": { "type": "string" }
                }
            }
        }),
        // 13. seatool_list_dir_tree
        json!({
            "name": "seatool_list_dir_tree",
            "title": "List Partition & Directory Tree",
            "description": "Cursor-paginated, byte-budgeted listing of indexed partition/directory hierarchy with file counts and anomaly counts.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "partition_index": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Optional partition index filter matching seatool_get_volume_analysis.partitions[].index and seatool_list_dir_tree (0 for unpartitioned/superfloppy/relocated single volume, 1..N for MBR/GPT partitions)."
                    },
                    "cursor": cursor_schema(),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_nodes", "returned_count", "nodes", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_nodes": { "type": "integer", "minimum": 0 },
                    "returned_count": { "type": "integer", "minimum": 0 },
                    "nodes": { "type": "array", "items": { "type": "object" } },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 14. seatool_query_timeline
        json!({
            "name": "seatool_query_timeline",
            "title": "Query Unified Forensic Super-Timeline",
            "description": "Cursor-paginated, byte-budgeted query over multi-source timeline events (Filesystem/USN/LogFile/EVTX/Registry/EXIF/LinuxLog) with MAD burst statistics.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "source": {
                        "type": ["string", "null"],
                        "enum": ["FilesystemMacb", "NtfsUsnJournal", "NtfsLogFile", "RecycleBin", "RegistryHive", "WindowsEvtx", "LinuxLog", "ExifMetadata", "BrowserHistory", "WindowsLnk", "WindowsPrefetch", null],
                        "default": null,
                        "description": "Optional timeline artifact source filter (e.g. 'WindowsEvtx', 'LinuxLog', 'NtfsUsnJournal')."
                    },
                    "search_query": {
                        "type": "string",
                        "maxLength": 256,
                        "default": "",
                        "description": "Case-insensitive substring matched against event subject/path or detail."
                    },
                    "start_epoch_ms": {
                        "type": ["integer", "null"],
                        "default": null,
                        "description": "Optional inclusive lower bound in Unix epoch milliseconds (e.g. 1704067200000)."
                    },
                    "end_epoch_ms": {
                        "type": ["integer", "null"],
                        "default": null,
                        "description": "Optional inclusive upper bound in Unix epoch milliseconds."
                    },
                    "suspect_only": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, returns only events flagged as potential timestomping anomalies."
                    },
                    "bucket_seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 86400,
                        "default": 60,
                        "description": "Time bucket width in seconds for MAD burst anomaly statistics (1..=86400, default 60)."
                    },
                    "include_bursts": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to compute and include MAD burst distribution stats in burst_stats."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "cursor": cursor_schema(),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "snapshot_epoch", "total_matching", "events", "has_more", "next_cursor", "burst_stats", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "snapshot_epoch": { "type": "integer", "minimum": 0 },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "events": { "type": "array", "items": { "type": "object" } },
                    "has_more": { "type": "boolean" },
                    "next_cursor": { "type": ["string", "null"] },
                    "burst_stats": { "type": ["object", "null"] },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 15. seatool_list_carved_hits
        json!({
            "name": "seatool_list_carved_hits",
            "title": "List Unallocated Carved File Hits",
            "description": "Cursor-paginated, byte-budgeted listing of signature-carved unallocated space hits.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "signature_kind": {
                        "type": ["string", "null"],
                        "enum": ["JPEG", "PNG", "PDF", "ZIP/OOXML", "ZIP", "OOXML", "OLE2", "SQLite", "PE", null],
                        "default": null,
                        "description": "Optional carved file signature filter ('JPEG', 'PNG', 'PDF', 'ZIP/OOXML' [aliases: 'ZIP', 'OOXML'], 'OLE2', 'SQLite', 'PE')."
                    },
                    "completeness": {
                        "type": ["string", "null"],
                        "enum": ["Complete", "Truncated", "HeaderOnly", null],
                        "default": null,
                        "description": "Optional boundary completeness filter ('Complete', 'Truncated', or 'HeaderOnly')."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "cursor": cursor_schema(),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_matching", "hits", "has_more", "next_cursor", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "hits": { "type": "array", "items": { "type": "object" } },
                    "has_more": { "type": "boolean" },
                    "next_cursor": { "type": ["string", "null"] },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 16. seatool_read_carved_window
        json!({
            "name": "seatool_read_carved_window",
            "title": "Read Carved Hit Byte Window",
            "description": "Reads up to 16384 bytes from a carved hit's physical disk offset range in hex, redacted strings, or both mode.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "hit_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "hit_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Numeric carved hit_id obtained from seatool_list_carved_hits (e.g. 1)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 0,
                        "description": "Zero-based byte offset relative to the carved hit start."
                    },
                    "length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 16384,
                        "default": 4096,
                        "description": "Number of bytes to read (1..=16384, default 4096)."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "strings", "hex", "both"],
                        "default": "auto",
                        "description": "Output view mode: 'auto', 'strings', 'hex', or 'both'."
                    },
                    "view": {
                        "type": ["string", "null"],
                        "enum": ["auto", "strings", "hex", "both", null],
                        "default": null,
                        "description": "Ergonomic alias for 'mode' ('auto', 'strings', 'hex', or 'both')."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "hit_id", "disk_offset", "bytes_read", "estimated_size", "mode", "redaction_mode", "untrusted_window"],
                "properties": {
                    "case_id": { "type": "string" },
                    "hit_id": { "type": "integer", "minimum": 1 },
                    "disk_offset": { "type": "integer", "minimum": 0 },
                    "bytes_read": { "type": "integer", "minimum": 0 },
                    "estimated_size": { "type": "integer", "minimum": 0 },
                    "mode": { "type": "string" },
                    "redaction_mode": { "type": "string" },
                    "dlp_masked_count": { "type": "integer", "minimum": 0 },
                    "untrusted_window": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 17. seatool_export_carved_hit
        json!({
            "name": "seatool_export_carved_hit",
            "title": "Export Isolated Carved Hit Copy",
            "description": "Exports carved bytes strictly under case_dir/exports/ (<= 256 MB, overwrites same hit filename). Requires explicit human_approved=true confirmation.",
            "annotations": tool_annotations(false, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "hit_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "hit_id": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Numeric carved hit_id from seatool_list_carved_hits."
                    },
                    "human_approved": {
                        "type": "boolean",
                        "default": false,
                        "description": "Must be explicitly set to true after obtaining human investigator approval."
                    },
                    "note": {
                        "type": "string",
                        "maxLength": 512,
                        "default": "",
                        "description": "Optional justification or context note recorded in export response."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "hit_id", "note", "export_record"],
                "properties": {
                    "case_id": { "type": "string" },
                    "hit_id": { "type": "integer", "minimum": 1 },
                    "note": { "type": "string" },
                    "export_record": { "type": "object" }
                }
            }
        }),
        // 18. seatool_get_host_artifacts
        json!({
            "name": "seatool_get_host_artifacts",
            "title": "Query Host & OS Artifacts",
            "description": "Cursor-paginated, byte-budgeted query over parsed Windows Registry/UserAssist/SAM/USBSTOR and Linux Host/User/CUPS/USB/Auth/Shell artifacts.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "category": {
                        "type": ["string", "null"],
                        "maxLength": 64,
                        "default": null,
                        "description": "Optional artifact category filter (e.g. 'UserAssist', 'UsbDevice', 'SamAccount', 'CupsPrint', 'ShellHistory', 'HostInfo')."
                    },
                    "search_query": {
                        "type": "string",
                        "maxLength": 256,
                        "default": "",
                        "description": "Case-insensitive substring matched against subject, detail, source_path, or category."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "cursor": cursor_schema(),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_matching", "returned_count", "artifacts", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "returned_count": { "type": "integer", "minimum": 0 },
                    "artifacts": { "type": "array", "items": { "type": "object" } },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 19. seatool_add_bookmark
        json!({
            "name": "seatool_add_bookmark",
            "title": "Add Sector-Anchored Evidence Bookmark",
            "description": "Captures a SHA-256 byte/sector anchor on the read-only image and persists an evidence bookmark. At least one of file_id, disk_offset, or sector must be supplied.",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "title"],
                "properties": {
                    "case_id": case_id_schema(),
                    "title": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Concise bookmark title (1..=256 chars, e.g. 'Exfiltration script header')."
                    },
                    "file_id": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "default": null,
                        "description": "Optional file_id whose first physical sector will be anchored (required if disk_offset and sector are omitted)."
                    },
                    "disk_offset": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Optional absolute byte offset on the evidence image to anchor (takes precedence over sector/file_id)."
                    },
                    "sector": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Optional LBA sector number to anchor (takes precedence over file_id)."
                    },
                    "note": {
                        "type": "string",
                        "maxLength": 2000,
                        "default": "",
                        "description": "Optional investigator explanation stored with the bookmark (<= 2000 chars)."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "bookmark"],
                "properties": {
                    "case_id": { "type": "string" },
                    "bookmark": { "type": "object" }
                }
            }
        }),
        // 20. seatool_add_evidence_edge
        json!({
            "name": "seatool_add_evidence_edge",
            "title": "Add Causal Evidence Graph Edge",
            "description": "Records a directed causal edge linking two forensic evidence nodes in case_index.db (displayed in Stage 03 '证据与工件' causal graph and exported in Stage 05 reports). Supported node types: 'file', 'bm', 'carved', 'finding', 'sector'/'lba'/'offset', 'ioc', 'event'. Accepts bare IDs ('17') or prefixed anchors ('file:17'); e.g., file:17 -> DerivedFrom -> file:10 or file:18 -> Corroborates -> file:24.",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "source_type", "source_id", "relation", "target_type", "target_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "source_type": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Source node category: 'file', 'bm', 'carved', 'finding', 'sector'/'lba'/'offset', 'ioc', or 'event'."
                    },
                    "source_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Source node identifier within source_type: bare ID (e.g. '17', '2'), indexed path ('/三刀.txt'), physical offset ('0x0C83409A'), or prefixed anchor ('file:17')."
                    },
                    "relation": {
                        "type": "string",
                        "enum": ["DerivedFrom", "CarvedFrom", "Corroborates", "TimestompContradicts"],
                        "description": "Directed forensic causal relationship between source and target."
                    },
                    "target_type": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Target node category: 'file', 'bm', 'carved', 'finding', 'sector'/'lba'/'offset', 'ioc', or 'event'."
                    },
                    "target_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Target node identifier within target_type: bare ID (e.g. '10', '24'), indexed path, physical offset, or prefixed anchor ('file:10')."
                    },
                    "note": {
                        "type": "string",
                        "maxLength": 2000,
                        "default": "",
                        "description": "Optional forensic rationale supporting this causal link (<= 2000 chars)."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "edge"],
                "properties": {
                    "case_id": { "type": "string" },
                    "edge": { "type": "object" }
                }
            }
        }),
        // 21. seatool_get_evidence_graph
        json!({
            "name": "seatool_get_evidence_graph",
            "title": "Get Evidence Bookmarks & Causal Graph",
            "description": "Returns sector-anchored evidence bookmarks (with live SHA-256 anchor verification status) and causal graph edges under a response byte budget.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "cursor": cursor_schema(),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_bookmarks", "total_edges", "bookmarks", "edges", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_bookmarks": { "type": "integer", "minimum": 0 },
                    "total_edges": { "type": "integer", "minimum": 0 },
                    "bookmarks": { "type": "array", "items": { "type": "object" } },
                    "edges": { "type": "array", "items": { "type": "object" } },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 22. seatool_scan_rules
        json!({
            "name": "seatool_scan_rules",
            "title": "Run Custom Keywords / TOML / YARA Rules Scan",
            "description": "Scans indexed files with custom keywords, TOML regex rules, or YARA rules; when persist=true, writes matched hits into case_index.db and appends to audit_log.jsonl.",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "keywords": {
                        "type": ["array", "null"],
                        "items": { "type": "string", "minLength": 1, "maxLength": 256 },
                        "maxItems": 64,
                        "default": null,
                        "description": "Optional list of up to 64 literal case-insensitive keywords to match (e.g. ['confidential', 'wire_transfer'])."
                    },
                    "toml_rules": {
                        "type": ["string", "null"],
                        "maxLength": 65536,
                        "default": null,
                        "description": "Optional TOML rule definition string ([[rules]] entries with id, category, pattern)."
                    },
                    "yara_rules": {
                        "type": ["string", "null"],
                        "maxLength": 65536,
                        "default": null,
                        "description": "Optional YARA rule source string (rule name { strings: ... condition: ... })."
                    },
                    "include_builtin": {
                        "type": "boolean",
                        "default": false,
                        "description": "Allow scanning with built-in PII/IOC rules alone when no custom keywords, toml_rules, or yara_rules are provided (default false; empty custom rules return -32008 unless include_builtin=true)."
                    },
                    "persist": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, persists matched hits as custom IOCs into case_index.db."
                    },
                    "max_files": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5000,
                        "default": 500,
                        "description": "Maximum number of indexed files to scan (1..=5000, default 500)."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii)
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "scanned_files", "matched_hits", "persisted", "persisted_count", "hits"],
                "properties": {
                    "case_id": { "type": "string" },
                    "scanned_files": { "type": "integer", "minimum": 0 },
                    "matched_hits": { "type": "integer", "minimum": 0 },
                    "persisted": { "type": "boolean" },
                    "persisted_count": { "type": "integer", "minimum": 0 },
                    "hits": { "type": "array", "items": { "type": "object" } }
                }
            }
        }),
        // 23. seatool_query_audit_log
        json!({
            "name": "seatool_query_audit_log",
            "title": "Query & Verify Audit Log Chain",
            "description": "Queries append-only audit_log.jsonl entries in reverse sequence order with action/status filters, byte budgeting, and SHA-256/Ed25519 chain verification.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "action_filter": {
                        "type": ["string", "null"],
                        "maxLength": 64,
                        "default": null,
                        "description": "Optional case-insensitive action filter (e.g. 'MCP_TOOL_CALL', 'EGRESS_DLP_BLOCK', 'ISOLATION_BLOCK')."
                    },
                    "status_filter": {
                        "type": ["string", "null"],
                        "maxLength": 32,
                        "default": null,
                        "description": "Optional case-insensitive status filter (e.g. 'SUCCESS', 'WARN', 'BLOCKED')."
                    },
                    "limit": limit_schema(50, MAX_PAGE_SIZE),
                    "before_seq": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "default": null,
                        "description": "Optional sequence cursor: return only entries with seq < before_seq (pass next_before_seq from prior call)."
                    },
                    "verify_chain": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to verify full SHA-256 hash chain and optional Ed25519 signatures."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "total_matching", "returned_count", "has_more", "next_before_seq", "chain_report", "entries", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "returned_count": { "type": "integer", "minimum": 0 },
                    "has_more": { "type": "boolean" },
                    "next_before_seq": { "type": ["integer", "null"] },
                    "chain_report": { "type": ["object", "null"] },
                    "entries": { "type": "array", "items": { "type": "object" } },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
        // 24. seatool_check_egress_dlp
        json!({
            "name": "seatool_check_egress_dlp",
            "title": "Evaluate Outbound Indicator Against 4-Tier Egress DLP Gate",
            "description": "Classifies an indicator or payload into L0HashOnly / L1PublicIndicator / L2RedactedSummary / L3RawEvidence before sending to external threat-intel MCPs (e.g. VirusTotal, AbuseIPDB). Blocks RFC1918, internal hosts, and L3 PII/secrets and records EGRESS_DLP_BLOCK to audit_log.jsonl when case_id is provided.",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["payload"],
                "properties": {
                    "case_id": {
                        "type": ["string", "null"],
                        "minLength": 1,
                        "maxLength": 128,
                        "default": null,
                        "description": "Optional case_id for recording EGRESS_DLP_BLOCK into case_dir/audit_log.jsonl when blocked."
                    },
                    "target": {
                        "type": "string",
                        "enum": ["virustotal", "malwarebazaar", "abuseipdb", "external_threat_intel", "local_air_gapped"],
                        "default": "external_threat_intel",
                        "description": "Destination MCP ecosystem category (external targets enforce L0/L1-only allowlist)."
                    },
                    "payload": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096,
                        "description": "Candidate hash, IP, domain, URL, or text snippet to evaluate before outbound transmission (e.g. '198.51.100.42')."
                    },
                    "kind_hint": {
                        "type": ["string", "null"],
                        "maxLength": 32,
                        "default": null,
                        "description": "Optional classification hint (e.g. 'hash', 'ip', 'url', 'summary', 'l2')."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["allowed", "tier", "sanitized_indicator", "reason", "target", "audited"],
                "properties": {
                    "allowed": { "type": "boolean" },
                    "tier": {
                        "type": "string",
                        "enum": ["L0HashOnly", "L1PublicIndicator", "L2RedactedSummary", "L3RawEvidence"]
                    },
                    "sanitized_indicator": { "type": ["string", "null"] },
                    "reason": { "type": "string" },
                    "target": { "type": "string" },
                    "audited": { "type": "boolean" }
                }
            }
        }),
        // 25. seatool_parse_sector_template
        json!({
            "name": "seatool_parse_sector_template",
            "title": "Parse Sector with Binary Forensic Template",
            "description": "Decodes raw disk sector(s) into structured forensic fields using WinHex-style templates: MBR (with CHS/LBA), EBR extended chain, GPT header & entries, FAT12/16/32 BPB (with FAT1/FAT2/FDT math), NTFS BPB, FAT 32B directory entries (LFN/0xE5), or 1024B NTFS MFT record.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "start_sector": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Zero-based LBA sector number to parse (e.g. 0 for MBR/EBR chain, 1 for GPT, 63 or 128 for DBR). Required unless 'sector' alias is provided."
                    },
                    "sector": {
                        "type": ["integer", "null"],
                        "minimum": 0,
                        "default": null,
                        "description": "Ergonomic alias for 'start_sector' (0-based LBA sector number)."
                    },
                    "template": {
                        "type": "string",
                        "enum": ["auto", "mbr", "ebr_chain", "gpt", "fat_bpb", "ntfs_bpb", "fat_dir", "mft_record", "ntfs_mft"],
                        "default": "auto",
                        "description": "Binary structure template to apply ('auto' detects signature automatically; 'mft_record' and 'ntfs_mft' are aliases)."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "template", "template_label", "start_sector", "byte_offset", "untrusted_template"],
                "properties": {
                    "case_id": { "type": "string" },
                    "template": { "type": "string" },
                    "template_label": { "type": "string" },
                    "start_sector": { "type": "integer", "minimum": 0 },
                    "byte_offset": { "type": "integer", "minimum": 0 },
                    "untrusted_template": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
                }
            }
        }),
        // 26. seatool_search_raw_bytes
        seatool_search_raw_bytes_schema(&defs, allow_raw_pii),
        // 27. seatool_export_raw_range
        json!({
            "name": "seatool_export_raw_range",
            "title": "Export Raw Disk Byte Range (Read-Only Block Copy)",
            "description": "Copies an arbitrary [start_offset, start_offset + length) raw byte block (<= 256 MiB) strictly read-only into case_dir/exports/, computing SHA-256 and MD5 and logging EXPORT_RAW_RANGE. Requires human_approved=true.",
            "annotations": tool_annotations(false, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "start_offset", "length", "human_approved"],
                "properties": {
                    "case_id": case_id_schema(),
                    "start_offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Zero-based logical byte offset in the evidence image."
                    },
                    "length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_EXPORT_COPY_BYTES,
                        "description": "Number of bytes to copy (1..=268435456)."
                    },
                    "output_name": {
                        "type": ["string", "null"],
                        "maxLength": 128,
                        "default": null,
                        "description": "Optional filename inside case_dir/exports/ (path separators stripped)."
                    },
                    "justification": {
                        "type": ["string", "null"],
                        "maxLength": 512,
                        "default": null,
                        "description": "Optional investigator rationale recorded in structured output and audit log."
                    },
                    "human_approved": {
                        "type": "boolean",
                        "description": "Must be true to confirm investigator authorization for writing an isolated block copy."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "start_offset", "start_sector", "size_bytes", "sha256", "md5", "export_rel_path", "export_abs_path", "justification"],
                "properties": {
                    "case_id": { "type": "string" },
                    "start_offset": { "type": "integer", "minimum": 0 },
                    "start_sector": { "type": "integer", "minimum": 0 },
                    "size_bytes": { "type": "integer", "minimum": 0 },
                    "sha256": { "type": "string" },
                    "md5": { "type": "string" },
                    "export_rel_path": { "type": "string" },
                    "export_abs_path": { "type": "string" },
                    "justification": { "type": ["string", "null"] }
                }
            }
        }),
        // 28. seatool_export_raw_image
        json!({
            "name": "seatool_export_raw_image",
            "title": "Convert Evidence Container or Partition to RAW (.dd)",
            "description": "Read-only streams the full logical disk (or a single partition) from VHD/VHDX/E01/RAW into an isolated RAW .dd image under case_dir/exports/, with optional post-write SHA-256 + MD5 read-back verification. Requires human_approved=true.",
            "annotations": tool_annotations(false, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "human_approved"],
                "properties": {
                    "case_id": case_id_schema(),
                    "partition_index": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "default": null,
                        "description": "Optional 1-based partition index to extract only that partition; omit to convert the entire logical disk."
                    },
                    "output_name": {
                        "type": ["string", "null"],
                        "maxLength": 128,
                        "default": null,
                        "description": "Optional output filename under case_dir/exports/ ('.dd' appended if missing)."
                    },
                    "verify_after_write": {
                        "type": "boolean",
                        "default": true,
                        "description": "If true, re-reads the exported .dd file to verify target SHA-256 and MD5 match the source stream."
                    },
                    "justification": {
                        "type": ["string", "null"],
                        "maxLength": 512,
                        "default": null,
                        "description": "Optional investigator rationale recorded in structured output and audit log."
                    },
                    "human_approved": {
                        "type": "boolean",
                        "description": "Must be true to confirm investigator authorization for writing an isolated .dd image."
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": [
                    "case_id", "partition_index", "start_sector", "total_bytes",
                    "source_sha256", "source_md5", "target_sha256", "target_md5",
                    "verified_match", "export_rel_path", "export_abs_path", "justification"
                ],
                "properties": {
                    "case_id": { "type": "string" },
                    "partition_index": { "type": ["integer", "null"] },
                    "start_sector": { "type": "integer", "minimum": 0 },
                    "total_bytes": { "type": "integer", "minimum": 0 },
                    "source_sha256": { "type": "string" },
                    "source_md5": { "type": "string" },
                    "target_sha256": { "type": ["string", "null"] },
                    "target_md5": { "type": ["string", "null"] },
                    "verified_match": { "type": ["boolean", "null"] },
                    "export_rel_path": { "type": "string" },
                    "export_abs_path": { "type": "string" },
                    "justification": { "type": ["string", "null"] }
                }
            }
        }),
        // 29. seatool_pin_finding
        json!({
            "name": "seatool_pin_finding",
            "title": "Pin Forensic Finding to Case Ledger (Stage 04)",
            "description": "Stage 04 (04 线索与验真) closed-loop tool: pins a verified analytical finding into the case Findings Ledger before Stage 05 report generation. Runs mandatory Anti-Hallucination Guard on case_id and evidence_anchor (physical offset '0x...' / 'LBA #...' or indexed file path '/...'), rejecting fabricated out-of-bounds offsets or non-existent paths with isError=true. By default (auto_bookmark=true), also anchors a deduplicated SHA-256 physical sector bookmark and accepts optional causal_links (or follow-up seatool_add_evidence_edge calls) so Stage 03 '证据与工件' bookmarks & causal graph stay synchronized with Stage 04 '案件证据篮'.",
            "annotations": tool_annotations(false, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "title", "category", "evidence_anchor", "raw_excerpt", "reasoning"],
                "properties": {
                    "case_id": case_id_schema(),
                    "title": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256,
                        "description": "Concise forensic conclusion title summarizing the verified finding."
                    },
                    "category": {
                        "type": "string",
                        "enum": ["卷结构异常", "关键偏移命中", "涉案文件", "关联线索"],
                        "description": "Finding category: '卷结构异常' (volume/boot anomaly), '关键偏移命中' (physical offset hit), '涉案文件' (evidence file), or '关联线索' (correlated clue)."
                    },
                    "evidence_anchor": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 512,
                        "description": "Verified physical offset ('0x1FE', '0x1000..0x1200', 'LBA #128') or indexed evidence file path ('/Users/secret.doc', 'file:12')."
                    },
                    "raw_excerpt": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096,
                        "description": "Raw hex bytes or text excerpt observed directly from read-only inspection at evidence_anchor."
                    },
                    "reasoning": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4000,
                        "description": "Analytical explanation connecting raw_excerpt and evidence_anchor to the forensic conclusion."
                    },
                    "actor": {
                        "type": ["string", "null"],
                        "maxLength": 128,
                        "default": null,
                        "description": "Optional investigator or AI client identifier override; defaults to the active MCP session actor."
                    },
                    "auto_bookmark": {
                        "type": "boolean",
                        "default": true,
                        "description": "When true (default), automatically captures and persists a deduplicated SHA-256 sector bookmark in case_index.db whenever evidence_anchor resolves to a physical disk offset/sector."
                    },
                    "causal_links": {
                        "type": ["array", "null"],
                        "default": null,
                        "maxItems": 16,
                        "description": "Optional directed causal edges linking this finding/artifact to related evidence nodes in the Evidence Graph (equivalent to calling seatool_add_evidence_edge).",
                        "items": {
                            "type": "object",
                            "required": ["relation", "target_type", "target_id"],
                            "properties": {
                                "source_type": { "type": ["string", "null"], "maxLength": 64, "default": null },
                                "source_id": { "type": ["string", "null"], "maxLength": 128, "default": null },
                                "relation": {
                                    "type": "string",
                                    "enum": ["DerivedFrom", "CarvedFrom", "Corroborates", "TimestompContradicts"]
                                },
                                "target_type": { "type": "string", "minLength": 1, "maxLength": 64 },
                                "target_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                                "note": { "type": "string", "maxLength": 2000, "default": "" }
                            },
                            "additionalProperties": false
                        }
                    }
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "type": "object",
                "required": ["case_id", "finding", "counts"],
                "properties": {
                    "case_id": { "type": "string" },
                    "finding": { "type": "object" },
                    "counts": { "type": "object" },
                    "bookmark": { "type": ["object", "null"] },
                    "edges_added": { "type": "array", "items": { "type": "object" } },
                    "evidence_graph_counts": { "type": "object" },
                    "workflow_hint": { "type": ["string", "null"] }
                }
            }
        }),
        // 30. seatool_list_findings
        json!({
            "name": "seatool_list_findings",
            "title": "List Pinned Case Findings & Review Status (Stage 04)",
            "description": "Stage 04 (04 线索与验真) read-only query: lists all findings pinned in the case Findings Ledger (`findings_ledger`) along with human review status (`pending` 待核验 / `verified` 已验真 / `excluded` 已排除) and aggregated counts.",
            "annotations": tool_annotations(true, false, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "status": {
                        "type": ["string", "null"],
                        "enum": ["pending", "verified", "excluded", null],
                        "default": null,
                        "description": "Optional human review status filter: 'pending' (待核验), 'verified' (已验真), or 'excluded' (已排除)."
                    },
                    "category": {
                        "type": ["string", "null"],
                        "enum": ["卷结构异常", "关键偏移命中", "涉案文件", "关联线索", null],
                        "default": null,
                        "description": "Optional finding category filter."
                    },
                    "redaction_mode": redaction_mode_schema(allow_raw_pii),
                    "cursor": cursor_schema(),
                    "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES),
                    "response_format": response_format_schema()
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "counts", "total_matching", "redaction_mode", "findings", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "counts": { "type": "object" },
                    "total_matching": { "type": "integer", "minimum": 0 },
                    "redaction_mode": { "type": "string" },
                    "findings": {
                        "type": "array",
                        "items": { "type": "object" }
                    },
                    "page_info": { "$ref": "#/$defs/PageInfo" }
                }
            }
        }),
    ];

    apply_tool_schema_middleware(tools)
}

/// Middleware / decorator applied uniformly across all registered MCP tools:
/// 1. Injects optional but strongly recommended `"intent"` into every tool's `inputSchema.properties`.
/// 2. Normalizes standard MCP 2025-03-26 `annotations` (`readOnlyHint`, `destructiveHint`,
///    `idempotentHint`, `openWorldHint`, `title`) and distinguishes explicit permission tiers
///    (`read_only` vs `sandbox_export` vs `annotation_write` vs `audit_*`).
fn apply_tool_schema_middleware(tools: Vec<Value>) -> Vec<Value> {
    tools
        .into_iter()
        .map(|mut tool| {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let title = tool
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(&name)
                .to_string();

            if let Some(props) = tool
                .pointer_mut("/inputSchema/properties")
                .and_then(Value::as_object_mut)
            {
                props.insert(
                    "intent".to_string(),
                    json!({
                        "type": "string",
                        "maxLength": 240,
                        "description": "用一句话简要说明本次调用的取证假设或目的，用于审计轨迹展示"
                    }),
                );
            }

            let is_sandbox_export = matches!(
                name.as_str(),
                "seatool_export_isolated_copy"
                    | "seatool_export_carved_hit"
                    | "seatool_export_raw_range"
                    | "seatool_export_raw_image"
                    | "seatool_export_markdown_report"
            );
            let requires_human_approval = matches!(
                name.as_str(),
                "seatool_export_isolated_copy"
                    | "seatool_export_carved_hit"
                    | "seatool_export_raw_range"
                    | "seatool_export_raw_image"
            );
            let is_relocate = name == "seatool_virtual_dbr_preview";
            let is_verify = name == "seatool_verify_evidence_integrity";
            let is_dlp = name == "seatool_check_egress_dlp";

            if let Some(ann) = tool.get_mut("annotations").and_then(Value::as_object_mut) {
                let read_only = ann
                    .get("readOnlyHint")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                ann.entry("destructiveHint".to_string())
                    .or_insert(Value::Bool(false));
                ann.entry("openWorldHint".to_string())
                    .or_insert(Value::Bool(false));
                ann.insert("title".to_string(), Value::String(title));

                let perm_level = if read_only {
                    "read_only"
                } else if is_sandbox_export {
                    "sandbox_export"
                } else if is_relocate {
                    "sandbox_relocate"
                } else if is_verify {
                    "audit_verify"
                } else if is_dlp {
                    "audit_dlp_gate"
                } else {
                    "annotation_write"
                };
                ann.insert(
                    "permissionLevel".to_string(),
                    Value::String(perm_level.to_string()),
                );
                if is_sandbox_export {
                    ann.insert(
                        "requiresHumanApproval".to_string(),
                        Value::Bool(requires_human_approval),
                    );
                }
            }

            tool
        })
        .collect()
}

fn seatool_search_raw_bytes_schema(defs: &Value, allow_raw_pii: bool) -> Value {
    let input_props = json!({
        "case_id": case_id_schema(),
        "query": {
            "type": ["string", "null"],
            "minLength": 1,
            "maxLength": 512,
            "default": null,
            "description": "Hex bytes (e.g. '55 AA', 'F8 FF FF 0F') when mode='hex', or text string when mode='text'. Provide either 'query' or 'queries'."
        },
        "queries": {
            "type": ["array", "null"],
            "default": null,
            "minItems": 1,
            "maxItems": 32,
            "items": { "type": "string", "minLength": 1, "maxLength": 512 },
            "description": "Optional batch list of up to 32 hex or text patterns scanned concurrently in a single read-only disk pass (with UTF-8/GBK/UTF-16LE auto-matching when mode='text' and encoding='auto'). Prefer passing queries=[...] instead of calling seatool_search_raw_bytes repeatedly."
        },
        "mode": {
            "type": "string",
            "enum": ["hex", "text"],
            "default": "hex",
            "description": "Search mode enum ('hex' or 'text'). If omitted, automatically switches to 'text' when 'encoding'/'text_encoding' or 'case_insensitive=true' is provided."
        },
        "encoding": {
            "type": "string",
            "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le"],
            "default": "auto",
            "description": "Text encoding used when mode='text': 'auto' (default: concurrently matches UTF-8, GBK, UTF-16LE and deduplicates by offset), 'utf-8', 'gbk', 'utf-16le', or 'ascii' (also accepts 'utf8', 'gb18030', 'utf16le')."
        },
        "text_encoding": {
            "type": ["string", "null"],
            "enum": ["auto", "utf-8", "gbk", "utf-16le", "ascii", "utf8", "gb18030", "utf16le", null],
            "default": null,
            "description": "Ergonomic alias for 'encoding' ('auto', 'utf-8', 'gbk', 'utf-16le', 'ascii')."
        },
        "case_insensitive": {
            "type": "boolean",
            "default": false,
            "description": "Case-insensitive ASCII matching when mode='text'."
        },
        "offset_mod": {
            "type": ["integer", "null"],
            "minimum": 1,
            "default": null,
            "description": "Optional offset modulus filter (e.g. 512 for sector-aligned matching)."
        },
        "offset_rem": {
            "type": ["integer", "null"],
            "minimum": 0,
            "default": null,
            "description": "Optional remainder required for byte_offset % offset_mod == offset_rem (e.g. 510 for 55 AA, 0 for FAT1 header)."
        },
        "start_offset": {
            "type": "integer",
            "minimum": 0,
            "default": 0,
            "description": "Optional starting byte offset to resume scanning from (pass next_offset from a previous page)."
        },
        "limit": limit_schema(DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE),
        "page_size": {
            "type": ["integer", "null"],
            "minimum": 1,
            "maximum": MAX_PAGE_SIZE,
            "default": null,
            "description": "Alias for 'limit' (1..=100)."
        },
        "max_hits": {
            "type": "integer",
            "minimum": 1,
            "maximum": 500,
            "default": 100,
            "description": "Legacy alias for 'limit' (1..=500); prefer 'limit' for bounded context."
        },
        "max_matches": {
            "type": ["integer", "null"],
            "minimum": 1,
            "maximum": 500,
            "default": null,
            "description": "Alias for 'limit' / 'max_hits' (1..=500)."
        },
        "max_bytes": max_bytes_schema(65_536),
        "redaction_mode": redaction_mode_schema(allow_raw_pii),
        "response_format": response_format_schema()
    });
    let hit_item_schema = json!({
        "type": "object",
        "required": [
            "hit_index", "offset_hex", "offset_dec", "byte_offset",
            "sector", "sector_index", "sector_offset",
            "matched_encoding", "context_hex", "context_preview"
        ],
        "properties": {
            "hit_index": { "type": "integer", "minimum": 1 },
            "offset_hex": { "type": "string" },
            "offset_dec": { "type": "integer", "minimum": 0 },
            "byte_offset": { "type": "integer", "minimum": 0 },
            "sector": { "type": "integer", "minimum": 0 },
            "sector_index": { "type": "integer", "minimum": 0 },
            "sector_offset": { "type": "integer", "minimum": 0 },
            "matched_encoding": { "type": "string" },
            "matched_len": { "type": "integer", "minimum": 1 },
            "context_hex": { "type": "string" },
            "context_preview": { "type": "string" },
            "hex_context": { "type": "string" },
            "ascii_context": { "type": "string" }
        }
    });
    let output_props = json!({
        "case_id": { "type": "string" },
        "mode": { "type": "string", "enum": ["hex", "text"] },
        "encoding": { "type": "string" },
        "limit": { "type": "integer", "minimum": 1 },
        "start_offset": { "type": "integer", "minimum": 0 },
        "total_hits": { "type": "integer", "minimum": 0 },
        "returned_hits": { "type": "integer", "minimum": 0 },
        "has_more": { "type": "boolean" },
        "next_offset": { "type": ["integer", "null"] },
        "truncated": { "type": "boolean" },
        "truncated_by_budget": { "type": "boolean" },
        "hits": {
            "type": "array",
            "items": hit_item_schema
        },
        "untrusted_hits": { "$ref": "#/$defs/UntrustedEvidenceEnvelope" }
    });
    json!({
        "name": "seatool_search_raw_bytes",
        "title": "Search Raw Disk Bytes / Hex / Multi-Encoding Text",
        "description": "Streams the read-only disk image in 4 MiB chunks with boundary overlap and sparse zero-hole skipping to find Hex byte sequences or encoded text hits. Supports batch queries=[...] and mode='text' with encoding='auto' (default) to concurrently scan UTF-8, GBK, and UTF-16LE in a single disk pass.",
        "annotations": tool_annotations(true, false, true),
        "inputSchema": {
            "type": "object",
            "required": ["case_id"],
            "properties": input_props,
            "additionalProperties": false
        },
        "outputSchema": {
            "$defs": defs,
            "type": "object",
            "required": [
                "case_id", "mode", "encoding", "limit", "start_offset", "total_hits",
                "returned_hits", "has_more", "next_offset", "truncated", "truncated_by_budget",
                "hits", "untrusted_hits"
            ],
            "properties": output_props
        }
    })
}

/// Static MCP resource descriptors (`resources/list`).
pub fn static_resources() -> Vec<Value> {
    vec![json!({
        "uri": "forensic://cases",
        "name": "Forensic Workspace Cases",
        "description": "Summary list of all isolated forensic cases in the configured workspace.",
        "mimeType": "application/json"
    })]
}

/// Parameterized MCP resource URI templates (`resources/templates/list`).
pub fn resource_templates() -> Vec<Value> {
    vec![
        json!({
            "uriTemplate": "forensic://case/{case_id}/meta",
            "name": "Case Metadata",
            "description": "Sanitized case metadata including source image hash fixation and active DBR.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/volume",
            "name": "Volume Analysis",
            "description": "Partition table, candidate DBRs, and active BPB parameters.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/audit-log{?limit,before_seq}",
            "name": "Tamper-Evident Audit Log",
            "description": "Append-only SHA-256 hash-chained audit_log.jsonl entries and chain verification status.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/report.md",
            "name": "Forensic Markdown Report",
            "description": "Pure Markdown six-section forensic report preview (redacted by default).",
            "mimeType": "text/markdown"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/file/{file_id}/metadata",
            "name": "File Entry Metadata",
            "description": "Detailed metadata, hashes, physical location, and annotations for a file entry.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/file/{file_id}/window{?offset,length,mode,encoding}",
            "name": "File Byte Window",
            "description": "Arbitrary-offset redacted strings/hex window (up to 32768 B).",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/iocs/summary",
            "name": "Case IOC Summary",
            "description": "Aggregated IOC counts by category and scope with value_sha256 fingerprints.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/timeline{?source,limit,suspect_only}",
            "name": "Case Unified Timeline",
            "description": "Multi-source super-timeline events and MAD burst anomaly summary.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/carved{?signature_kind,limit}",
            "name": "Case Carved Hits",
            "description": "Unallocated space signature carving hits for the case.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/artifacts{?category,limit}",
            "name": "Case Host & OS Artifacts",
            "description": "Parsed Windows Registry/SAM/UserAssist and Linux Host/CUPS/USB/Auth/Shell artifacts.",
            "mimeType": "application/json"
        }),
        json!({
            "uriTemplate": "forensic://case/{case_id}/graph",
            "name": "Case Evidence Graph",
            "description": "Sector-anchored evidence bookmarks and causal graph edges.",
            "mimeType": "application/json"
        }),
    ]
}

/// Returns all 4 forensic prompt templates (`prompts/list`).
pub fn prompt_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "forensic_triage_boot_and_fs",
            "title": "Boot Sector & Multi-Partition Filesystem Triage",
            "description": "Guides systematic analysis of MBR/GPT partitions, wiped 0x1FE signatures, backup DBR relocation, and filesystem coverage.",
            "arguments": [
                { "name": "case_id", "description": "Target case identifier", "required": true }
            ]
        }),
        json!({
            "name": "forensic_deleted_and_ads_hunt",
            "title": "Deleted Files, NTFS ADS, Index Slack & Carving Hunt",
            "description": "Guides inspection of deleted entries, NTFS Alternate Data Streams, $I30 slack remnants, Recycle Bin $I/$R pairs, and unallocated carvings.",
            "arguments": [
                { "name": "case_id", "description": "Target case identifier", "required": true }
            ]
        }),
        json!({
            "name": "forensic_ioc_and_exfil_correlation",
            "title": "IOC Validation & DLP-Safe Threat-Intel Correlation",
            "description": "Guides IOC review, RFC1918/PII filtering, L0/L1 Egress DLP verification via seatool_check_egress_dlp, and timeline burst correlation.",
            "arguments": [
                { "name": "case_id", "description": "Target case identifier", "required": true }
            ]
        }),
        json!({
            "name": "forensic_court_ready_md_review",
            "title": "Court-Ready Markdown Report & Integrity Chain Review",
            "description": "Guides SHA-256 fixation verification, audit hash-chain validation, and final pure Markdown report verification.",
            "arguments": [
                { "name": "case_id", "description": "Target case identifier", "required": true }
            ]
        }),
    ]
}

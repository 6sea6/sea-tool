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
                "page_size_requested": { "type": "integer", "minimum": 1, "maximum": 200 },
                "returned_count": { "type": "integer", "minimum": 0 },
                "has_more": { "type": "boolean" },
                "next_cursor": { "type": ["string", "null"] },
                "truncated_by_budget": { "type": "boolean" },
                "bytes_returned": { "type": "integer", "minimum": 0 },
                "max_bytes": { "type": "integer", "minimum": 2048, "maximum": 131072 },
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
        "maxLength": 64,
        "pattern": "^[A-Za-z0-9._-]+$",
        "description": "Case identifier or case folder name inside the configured workspace"
    })
}

fn redaction_mode_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["masked", "hashed", "raw"],
        "default": "masked",
        "description": "PII/RFC1918 redaction policy. 'raw' requires --allow-raw-pii."
    })
}

fn max_bytes_schema(default_val: usize) -> Value {
    json!({
        "type": "integer",
        "minimum": MIN_MAX_BYTES,
        "maximum": MAX_MAX_BYTES,
        "default": default_val,
        "description": "Maximum serialized response byte budget (2048..=131072)"
    })
}

fn tool_annotations(read_only: bool, idempotent: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": false,
        "idempotentHint": idempotent,
        "openWorldHint": false
    })
}

/// Returns all 12 Sea Tool MCP tool definitions with MCP 2025-03-26 JSON Schemas.
pub fn tool_definitions() -> Vec<Value> {
    let defs = shared_schema_defs();
    vec![
        // 1. seatool_list_cases
        json!({
            "name": "seatool_list_cases",
            "title": "List Isolated Forensic Cases",
            "description": "Paginated listing of forensic cases inside the configured read-only workspace.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "time_filter": { "type": "string", "maxLength": 32, "default": "" },
                    "search_query": { "type": "string", "maxLength": 256, "default": "" },
                    "cursor": { "type": ["string", "null"], "default": null },
                    "page_size": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE, "default": DEFAULT_PAGE_SIZE },
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES)
                },
                "additionalProperties": false
            }
        }),
        // 2. seatool_get_volume_analysis
        json!({
            "name": "seatool_get_volume_analysis",
            "title": "Get Volume & Partition Structure",
            "description": "Returns container metadata, MBR/GPT partitions, candidate DBRs, active BPB, and sanitized untrusted_anomaly_note.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "redaction_mode": redaction_mode_schema()
                },
                "additionalProperties": false
            }
        }),
        // 3. seatool_list_files
        json!({
            "name": "seatool_list_files",
            "title": "List Indexed Forensic Files",
            "description": "Cursor-paginated, byte-budgeted query over case_index.db with FTS5 trigram search and anomaly pill filtering.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "filter_pill": {
                        "type": "string",
                        "enum": ["all", "has_iocs", "deleted", "hidden", "ads", "sig_mismatch", "tagged"],
                        "default": "all"
                    },
                    "parent_dir": { "type": ["string", "null"], "maxLength": 512, "default": null },
                    "extension": { "type": ["string", "null"], "maxLength": 32, "default": null },
                    "search_query": { "type": "string", "maxLength": 256, "default": "" },
                    "sort_by": {
                        "type": "string",
                        "enum": ["id", "path", "size_desc", "mtime_desc"],
                        "default": "id"
                    },
                    "include_strings_snippet": { "type": "boolean", "default": false },
                    "redaction_mode": redaction_mode_schema(),
                    "cursor": { "type": ["string", "null"], "default": null },
                    "page_size": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE, "default": DEFAULT_PAGE_SIZE },
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES)
                },
                "additionalProperties": false
            },
            "outputSchema": {
                "$defs": defs,
                "type": "object",
                "required": ["case_id", "counts", "items", "page_info"],
                "properties": {
                    "case_id": { "type": "string" },
                    "counts": { "type": "object" },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["file_id", "size", "mtime_utc", "flags", "physical_location", "header_hex_16", "sha256", "tag", "ioc_count", "untrusted_artifact"],
                            "properties": {
                                "file_id": { "type": "integer", "minimum": 1 },
                                "size": { "type": "integer", "minimum": 0 },
                                "mtime_utc": { "type": "string" },
                                "flags": { "type": "object" },
                                "physical_location": { "type": "string" },
                                "header_hex_16": { "type": "string" },
                                "sha256": { "type": "string" },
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
            "description": "Reads up to 32768 bytes from an arbitrary file offset in hex or redacted strings mode.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "file_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "file_id": { "type": "integer", "minimum": 1 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "length": { "type": "integer", "minimum": 1, "maximum": MAX_FILE_WINDOW_BYTES, "default": 4096 },
                    "mode": { "type": "string", "enum": ["auto", "strings", "hex", "both"], "default": "auto" },
                    "redaction_mode": redaction_mode_schema()
                },
                "additionalProperties": false
            }
        }),
        // 5. seatool_read_sector_window
        json!({
            "name": "seatool_read_sector_window",
            "title": "Read Raw Disk Sectors (Read-Only)",
            "description": "Reads up to 32 LBA sectors (16384 B) in hex + redacted ASCII preview.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "start_sector"],
                "properties": {
                    "case_id": case_id_schema(),
                    "start_sector": { "type": "integer", "minimum": 0 },
                    "sector_count": { "type": "integer", "minimum": 1, "maximum": MAX_SECTOR_WINDOW_SECTORS, "default": 1 },
                    "redaction_mode": redaction_mode_schema()
                },
                "additionalProperties": false
            }
        }),
        // 6. seatool_query_iocs
        json!({
            "name": "seatool_query_iocs",
            "title": "Query Validated IOC Hits",
            "description": "Paginated query of extracted IOCs with IocScope classification and value_sha256.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "category": { "type": ["string", "null"], "maxLength": 64, "default": null },
                    "public_only": { "type": "boolean", "default": false },
                    "redaction_mode": redaction_mode_schema(),
                    "cursor": { "type": ["string", "null"], "default": null },
                    "page_size": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE, "default": DEFAULT_PAGE_SIZE },
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES)
                },
                "additionalProperties": false
            }
        }),
        // 7. seatool_virtual_dbr_preview
        json!({
            "name": "seatool_virtual_dbr_preview",
            "title": "Virtual In-Memory DBR Probe / Relocate",
            "description": "Probes BPB metrics at a candidate DBR sector in memory (dry_run=true by default; dry_run=false updates virtual DBR state & bumps snapshot_epoch).",
            "annotations": tool_annotations(true, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "target_sector"],
                "properties": {
                    "case_id": case_id_schema(),
                    "target_sector": { "type": "integer", "minimum": 0 },
                    "dry_run": { "type": "boolean", "default": true },
                    "redaction_mode": redaction_mode_schema()
                },
                "additionalProperties": false
            }
        }),
        // 8. seatool_verify_evidence_integrity
        json!({
            "name": "seatool_verify_evidence_integrity",
            "title": "Verify Source Image SHA-256 & Audit Chain",
            "description": "Streams source evidence in 4 MB chunks to reverify SHA-256 (with SSE progress notifications) and verifies audit_log.jsonl SHA-256/Ed25519 chain.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "verify_image_hash": { "type": "boolean", "default": true },
                    "verify_audit_chain": { "type": "boolean", "default": true }
                },
                "additionalProperties": false
            }
        }),
        // 9. seatool_generate_report_preview
        json!({
            "name": "seatool_generate_report_preview",
            "title": "Generate Pure Markdown Report Preview",
            "description": "Renders pure Markdown forensic report preview in memory with optional section selector and PII redaction.",
            "annotations": tool_annotations(true, true),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "section": { "type": ["integer", "null"], "minimum": 1, "maximum": 6, "default": null },
                    "redaction_mode": redaction_mode_schema(),
                    "max_bytes": max_bytes_schema(DEFAULT_MAX_BYTES)
                },
                "additionalProperties": false
            }
        }),
        // 10. seatool_append_file_annotation
        json!({
            "name": "seatool_append_file_annotation",
            "title": "Append Investigator Annotation",
            "description": "Append-only investigator tag and note stored in case_index.db file_annotations plus audit log.",
            "annotations": tool_annotations(false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "file_id", "tag", "note"],
                "properties": {
                    "case_id": case_id_schema(),
                    "file_id": { "type": "integer", "minimum": 1 },
                    "tag": { "type": "string", "enum": ["None", "Notable", "Bookmark", "FollowUp"] },
                    "note": { "type": "string", "minLength": 1, "maxLength": 2000 },
                    "actor": { "type": ["string", "null"], "maxLength": 64, "default": null }
                },
                "additionalProperties": false
            }
        }),
        // 11. seatool_export_isolated_copy (NO dest_path in schema!)
        json!({
            "name": "seatool_export_isolated_copy",
            "title": "Export Isolated Evidence File Copy",
            "description": "Extracts an evidence file/ADS stream strictly into case_dir/exports/ (<= 256 MB). Requires explicit human_approved=true confirmation.",
            "annotations": tool_annotations(false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id", "file_id", "justification"],
                "properties": {
                    "case_id": case_id_schema(),
                    "file_id": { "type": "integer", "minimum": 1 },
                    "justification": { "type": "string", "minLength": 1, "maxLength": 512 },
                    "human_approved": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }
        }),
        // 12. seatool_export_markdown_report
        json!({
            "name": "seatool_export_markdown_report",
            "title": "Export Pure Markdown Report or CSV Manifest",
            "description": "Writes pure .md report or .csv manifest strictly under case_dir/reports/. HTML/HTM and path traversal are unconditionally blocked.",
            "annotations": tool_annotations(false, false),
            "inputSchema": {
                "type": "object",
                "required": ["case_id"],
                "properties": {
                    "case_id": case_id_schema(),
                    "format": { "type": "string", "enum": ["md", "csv"], "default": "md" },
                    "filename": { "type": ["string", "null"], "maxLength": 128, "default": null },
                    "redaction_mode": redaction_mode_schema()
                },
                "additionalProperties": false
            }
        }),
    ]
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
            "description": "Case metadata including source image hash fixation and active DBR.",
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
            "uriTemplate": "forensic://case/{case_id}/file/{file_id}/window{?offset,bytes,mode}",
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
            "description": "Guides IOC review, RFC1918/PII filtering, L0/L1 threat-intel correlation, and timeline burst correlation.",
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

use super::*;
use crate::container_scan::{scan_container_bytes, ZipBombLimits};
use crate::strings_ioc::try_decode_clean_text;
use regex::RegexBuilder;
use rusqlite::{
    fallible_iterator::FallibleIterator,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::ValueRef,
    Connection, OpenFlags,
};

#[path = "artifact_tools/pcap.rs"]
mod pcap;

#[cfg(test)]
pub(super) use pcap::test_capture;

const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TEXT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TEXT_SCAN_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TEXT_SCAN_FILES: usize = 4096;
const MAX_OFFSET: usize = 1_000_000;

struct ArtifactPage {
    items: Vec<Value>,
    total: Option<usize>,
    more: bool,
    meta: Value,
    next_cursor: Option<String>,
}

impl McpServer {
    pub(super) fn tool_inspect_artifact(
        &self,
        tool: &str,
        args: &Map<String, Value>,
        actor: &str,
    ) -> Result<Value, McpError> {
        let case_dir = resolve_case_dir(&self.workspace_root_path(), req_str(args, "case_id")?)?;
        let result = (|| {
            let extra: &[&str] = match tool {
                "seatool_query_sqlite" => &["file_id", "action", "sql"],
                "seatool_search_text" => &[
                    "query",
                    "pattern",
                    "is_regex",
                    "case_sensitive",
                    "path_prefix",
                    "exclude_path_prefixes",
                    "extension",
                    "max_file_size",
                    "cursor",
                ],
                _ => &["file_id", "mode", "ip", "port", "protocol", "packet_index"],
            };
            let mut fields = vec![
                "case_id",
                "source_id",
                "limit",
                "offset",
                "max_bytes",
                "response_format",
                "redaction_mode",
            ];
            fields.extend_from_slice(extra);
            ensure_allowed_keys(args, &fields)?;
            let (limit, max_bytes) =
                validate_page_params(opt_usize(args, "limit")?, opt_usize(args, "max_bytes")?)?;
            let offset = opt_usize(args, "offset")?.unwrap_or(0);
            if offset > MAX_OFFSET {
                return Err(McpError::invalid_argument(
                    "offset exceeds 1000000. Narrow the query.",
                ));
            }
            let policy =
                parse_redaction_mode(opt_str(args, "redaction_mode")?, self.allow_raw_pii())?;
            let format = parse_response_format(opt_str(args, "response_format")?)?;
            let meta = load_case_meta(&case_dir).map_err(McpError::case_not_found)?;
            let store = CaseSqliteStore::open_or_create(&case_dir)
                .map_err(McpError::evidence_unavailable)?;
            let mut page = if tool == "seatool_search_text" {
                self.search_indexed_text(&case_dir, &meta, &store, args, limit, offset)?
            } else {
                let (prefix, id) = req_file_id_arg(args, "file_id")?;
                let requested = reconcile_source_and_fid_prefix(
                    opt_str(args, "source_id")?,
                    prefix.as_deref(),
                )?;
                let entry = store
                    .get_file_by_id(id)
                    .map_err(McpError::evidence_unavailable)?
                    .ok_or_else(|| {
                        McpError::file_not_found("Call seatool_list_files to find a valid file_id.")
                    })?;
                let source = resolve_entry_source(&meta, &entry.source_id)?;
                if requested
                    .as_deref()
                    .is_some_and(|sid| sid != source.source_id)
                {
                    return Err(McpError::invalid_argument(
                        "file_id belongs to another source. Check seatool_list_files.",
                    ));
                }
                let bytes = self.read_artifact(&case_dir, source, &entry, MAX_ARTIFACT_BYTES)?;
                let mut page = if tool == "seatool_query_sqlite" {
                    let wal = if bytes.starts_with(b"SQLite format 3\0") {
                        store
                            .find_sibling_file_by_name(
                                &source.source_id,
                                &entry.parent_dir,
                                &format!("{}-wal", entry.name),
                            )
                            .map_err(McpError::evidence_unavailable)?
                            .filter(|w| {
                                !w.is_deleted
                                    && w.size > 0
                                    && w.partition_index == entry.partition_index
                            })
                            .map(|w| self.read_artifact(&case_dir, source, &w, MAX_ARTIFACT_BYTES))
                            .transpose()?
                    } else {
                        None
                    };
                    query_sqlite(
                        &bytes,
                        wal.as_deref(),
                        args,
                        limit,
                        offset,
                        max_bytes,
                        policy,
                    )?
                } else {
                    pcap::inspect(&bytes, args, limit, offset, policy)?
                };
                page.meta["file_id"] = json!(id);
                page.meta["source_id"] = json!(source.source_id);
                self.record_case_read(
                    &[&meta.case_id, &meta.case_name],
                    &[id],
                    &[entry.path.as_str()],
                    &[],
                    &[],
                );
                page
            };

            let mut envelope = wrap_untrusted_json_payload(json!(page.items), true, policy);
            let structured = loop {
                let returned = envelope.payload.as_array().map_or(0, Vec::len);
                let more = page.more || page.next_cursor.is_some();
                let next_offset = (more && (page.more || page.next_cursor.is_none()))
                    .then_some(offset + returned);
                let result = json!({
                    "case_id": meta.case_id, "details": page.meta,
                    "offset": offset, "returned_count": returned, "total_count": page.total,
                    "has_more": more, "next_offset": next_offset,
                    "next_cursor": if page.more { None } else { page.next_cursor.as_deref() },
                    "max_bytes": max_bytes, "untrusted_items": envelope
                });
                if result.to_string().len() <= max_bytes.saturating_sub(220) {
                    break result;
                }
                if returned <= 1 {
                    return Err(McpError::invalid_argument(
                        "One result exceeds max_bytes. Increase max_bytes or narrow the selected columns or packet filters.",
                    ));
                }
                if let Some(items) = envelope.payload.as_array_mut() {
                    items.pop();
                }
                page.more = true;
            };
            Ok(tool_result_formatted(
                &structured,
                format,
                |data| format!("### {tool}\n\n{}", render_simple_json_markdown(data)),
                true,
                Some(tool),
            ))
        })();
        audit_case_result(&case_dir, actor, "MCP_TOOL_CALL", tool, &result)?;
        result
    }

    fn read_artifact(
        &self,
        case_dir: &Path,
        source: &SourceEvidenceMeta,
        entry: &ForensicFileEntry,
        cap: u64,
    ) -> Result<Vec<u8>, McpError> {
        if !readable_entry(entry, cap) {
            return Err(McpError::evidence_unavailable(format!(
                "File #{} is empty, unrecoverable or exceeds the {} byte inspection cap. Check seatool_list_files.",
                entry.id, cap
            )));
        }
        validate_source_sandbox(case_dir, source)?;
        let bytes = read_source_entry_window(case_dir, &self.device_pool, source, entry, 0, entry.size as usize)
            .map_err(|_| McpError::evidence_unavailable(format!(
                "Cannot read file #{}. Check source availability and unlock encrypted evidence before retrying.", entry.id
            )))?;
        if bytes.len() as u64 != entry.size {
            return Err(McpError::evidence_unavailable(
                "Incomplete evidence read. Check source availability and file recoverability.",
            ));
        }
        Ok(bytes)
    }

    fn search_indexed_text(
        &self,
        case_dir: &Path,
        meta: &CaseMeta,
        store: &CaseSqliteStore,
        args: &Map<String, Value>,
        limit: usize,
        offset: usize,
    ) -> Result<ArtifactPage, McpError> {
        let query = opt_str_alias(args, "query", "pattern")?
            .filter(|q| !q.is_empty() && q.len() <= 512)
            .ok_or_else(|| {
                McpError::invalid_argument("Supply query or pattern between 1 and 512 bytes.")
            })?;
        let regex = opt_bool(args, "is_regex")?.unwrap_or(false);
        let policy = parse_redaction_mode(opt_str(args, "redaction_mode")?, self.allow_raw_pii())?;
        let sensitive = opt_bool(args, "case_sensitive")?.unwrap_or(false);
        let regex_src = if regex {
            query.to_owned()
        } else {
            regex::escape(query)
        };
        let matcher = RegexBuilder::new(&regex_src)
            .case_insensitive(!sensitive)
            .size_limit(1024 * 1024)
            .build()
            .map_err(|_| {
                McpError::invalid_argument(
                    "Invalid or too complex regex. Simplify pattern or set is_regex=false.",
                )
            })?;
        let max_size = opt_u64(args, "max_file_size")?.unwrap_or(MAX_TEXT_FILE_BYTES);
        if !(1..=MAX_TEXT_FILE_BYTES).contains(&max_size) {
            return Err(McpError::invalid_argument(
                "max_file_size must be between 1 and 16777216 bytes.",
            ));
        }
        let exclusions = excluded_prefixes(args)?;
        let source_id = validate_optional_source_filter(meta, opt_str(args, "source_id")?)?;
        let filter = FileQueryFilter {
            source_id,
            path_prefix: opt_str(args, "path_prefix")?.map(str::to_owned),
            extension: opt_str(args, "extension")?.map(str::to_owned),
            ..Default::default()
        };
        let epoch = store
            .snapshot_epoch()
            .map_err(McpError::evidence_unavailable)?;
        let query_key = json!([
            meta.case_id,
            query,
            regex,
            sensitive,
            max_size,
            exclusions,
            filter
        ]);
        let qhash = compute_query_hash(&[&query_key.to_string()]);
        let cursor = opt_str(args, "cursor")?;
        let mut after = cursor
            .map(|tok| process_cursor_signer().verify(tok, epoch, &qhash, "text_file"))
            .transpose()?
            .map(|p| p.last_id as usize);
        let mut scanned = 0u64;
        let mut files = 0usize;
        let mut read_failures = 0usize;
        let mut seen = 0usize;
        let mut items = Vec::new();
        let mut more = false;
        let mut scan_limited = false;
        'files: loop {
            let (batch, has_more) = store
                .query_files_cursor(&filter, after, None, 128)
                .map_err(McpError::evidence_unavailable)?;
            for entry in batch {
                if files == MAX_TEXT_SCAN_FILES
                    || scanned.saturating_add(entry.size) > MAX_TEXT_SCAN_BYTES
                        && readable_entry(&entry, max_size)
                        && !path_excluded(&entry.path, &exclusions)
                {
                    scan_limited = true;
                    break 'files;
                }
                after = Some(entry.id);
                files += 1;
                if !readable_entry(&entry, max_size) || path_excluded(&entry.path, &exclusions) {
                    continue;
                }
                scanned += entry.size;
                let bytes = resolve_entry_source(meta, &entry.source_id)
                    .and_then(|source| self.read_artifact(case_dir, source, &entry, max_size));
                let Ok(bytes) = bytes else {
                    read_failures += 1;
                    continue;
                };
                let extracted = try_decode_clean_text(&bytes)
                    .or_else(|| {
                        crate::is_container_candidate(&entry)
                            .then(|| {
                                scan_container_bytes(
                                    &bytes,
                                    &entry.name,
                                    &ZipBombLimits::default(),
                                    None,
                                )
                                .ok()
                                .map(|output| output.extracted_text)
                            })
                            .flatten()
                    })
                    .or_else(|| {
                        (!entry.searchable_text.trim().is_empty()
                            && !crate::is_placeholder_preview(&entry.searchable_text))
                        .then(|| entry.searchable_text.clone())
                    });
                let Some(text) = extracted else { continue };
                let mut line_offset = 0;
                for (line_number, line) in text.split_inclusive('\n').enumerate() {
                    let line_text = line.trim_end_matches(['\r', '\n']);
                    let mut safe_line = None;
                    for m in matcher.find_iter(line_text) {
                        seen += 1;
                        if seen <= offset {
                            continue;
                        }
                        if items.len() == limit {
                            more = true;
                            break 'files;
                        }
                        // Redact the complete line before clipping so a boundary cannot expose a partial PII token.
                        let safe = safe_line.get_or_insert_with(|| {
                            sanitize_and_redact_text(line_text, false, policy).0
                        });
                        let start = if safe == line_text {
                            m.start().saturating_sub(120)
                        } else {
                            0
                        };
                        let (snippet, _) = slice_utf8_window(safe, start, 360);
                        items.push(json!({
                            "file_id": entry.id, "source_id": entry.source_id, "path": entry.path,
                            "line_number": line_number + 1, "match_offset": line_offset + m.start(),
                            "snippet": snippet
                        }));
                    }
                    line_offset += line.len();
                }
            }
            if !has_more {
                break;
            }
        }
        let next_cursor = if scan_limited {
            after
                .map(|id| {
                    process_cursor_signer().sign(&CursorPayload {
                        last_id: id as u64,
                        last_sort_val: None,
                        snapshot_epoch: epoch,
                        query_hash: qhash,
                        sort_key: "text_file".to_owned(),
                    })
                })
                .transpose()?
        } else {
            None
        };
        Ok(ArtifactPage {
            items,
            total: (!more && !scan_limited && cursor.is_none()).then_some(seen),
            more,
            meta: json!({
                "offset_unit": "decoded UTF-8 bytes", "files_examined": files, "bytes_examined": scanned,
                "read_failures": read_failures, "scan_limited": scan_limited
            }),
            next_cursor,
        })
    }
}

fn readable_entry(entry: &ForensicFileEntry, cap: u64) -> bool {
    entry.size > 0
        && entry.size <= cap
        && !matches!(
            entry.recoverability_state.as_str(),
            "IndexSlack" | "Overwritten"
        )
}

pub(super) fn excluded_prefixes(args: &Map<String, Value>) -> Result<Vec<String>, McpError> {
    let Some(value) = args.get("exclude_path_prefixes").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let invalid = || {
        McpError::invalid_argument(
            "exclude_path_prefixes expects up to 32 nonempty paths, e.g. ['/cache/'].",
        )
    };
    let paths = value
        .as_array()
        .filter(|p| p.len() <= 32)
        .ok_or_else(invalid)?;
    paths
        .iter()
        .map(|p| {
            p.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.chars().count() <= 512)
                .map(|path| normalize_dir_filter_arg(path).to_ascii_lowercase())
                .ok_or_else(invalid)
        })
        .collect()
}

pub(super) fn path_excluded(path: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    let path = normalize_dir_filter_arg(path).to_ascii_lowercase();
    prefixes.iter().any(|prefix| {
        prefix == "/"
            || path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn authorize_sqlite(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Recursive => {
            Authorization::Allow
        }
        AuthAction::Pragma {
            pragma_name,
            pragma_value: Some(_),
        } if pragma_name.eq_ignore_ascii_case("table_info") => Authorization::Allow,
        AuthAction::Function { function_name }
            if !["load_extension", "readfile", "writefile", "fts3_tokenizer"]
                .iter()
                .any(|f| function_name.eq_ignore_ascii_case(f)) =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

fn query_sqlite(
    bytes: &[u8],
    wal: Option<&[u8]>,
    args: &Map<String, Value>,
    limit: usize,
    offset: usize,
    max_bytes: usize,
    policy: RedactionPolicy,
) -> Result<ArtifactPage, McpError> {
    if !bytes.starts_with(b"SQLite format 3\0") || bytes.len() < 100 {
        return Err(McpError::invalid_argument(
            "File is not a SQLite database. Select the main database file_id.",
        ));
    }
    let action = opt_str(args, "action")?.unwrap_or("schema");
    let sql = match action {
        "schema" => "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name",
        "query" => req_str(args, "sql")?,
        _ => {
            return Err(McpError::invalid_argument(
                "Choose action=schema or action=query.",
            ))
        }
    };
    let sql_error = || {
        McpError::invalid_argument(
        "Supply one read-only SELECT, WITH SELECT, or PRAGMA table_info(table_name) statement. Check table names with action=schema.",
    )
    };
    if sql.len() > 16_384 || sql.contains('\0') {
        return Err(sql_error());
    }
    let token = sql
        .trim_start()
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    if !["SELECT", "WITH", "PRAGMA"]
        .iter()
        .any(|k| token.eq_ignore_ascii_case(k))
    {
        return Err(sql_error());
    }

    let io_error = |_| {
        McpError::evidence_unavailable(
            "Cannot stage SQLite in a temporary directory. Check local temporary storage.",
        )
    };
    let dir = tempfile::TempDir::new().map_err(io_error)?;
    let db = dir.path().join("evidence.db");
    let patch = wal.is_none() && bytes[18..20] == [2, 2];
    if patch {
        let mut copy = File::create(&db).map_err(io_error)?;
        copy.write_all(&bytes[..18]).map_err(io_error)?;
        copy.write_all(&[1, 1]).map_err(io_error)?;
        copy.write_all(&bytes[20..]).map_err(io_error)?;
    } else {
        std::fs::write(&db, bytes).map_err(io_error)?;
    }
    if let Some(wal) = wal {
        std::fs::write(dir.path().join("evidence.db-wal"), wal).map_err(io_error)?;
    }
    let sqlite_error = |_| {
        McpError::evidence_unavailable(
        "SQLite could not read the isolated database or WAL. Check the database and sidecar integrity.",
    )
    };
    let mut conn = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(sqlite_error)?;
    conn.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
    )
    .map_err(sqlite_error)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_ARTIFACT_BYTES as i32)
        .map_err(sqlite_error)?;
    conn.set_limit(Limit::SQLITE_LIMIT_COLUMN, 512)
        .map_err(sqlite_error)?;
    conn.authorizer(Some(authorize_sqlite))
        .map_err(sqlite_error)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    conn.progress_handler(1000, Some(move || Instant::now() >= deadline))
        .map_err(sqlite_error)?;

    // Batch exposes SQLite's parsed tail, so semicolons in strings/comments are handled correctly.
    let mut batch = rusqlite::Batch::new(&conn, sql);
    let mut statement = batch
        .next()
        .map_err(|_| sql_error())?
        .ok_or_else(sql_error)?;
    if !statement.readonly()
        || statement.column_count() == 0
        || batch.next().map_err(|_| sql_error())?.is_some()
    {
        return Err(sql_error());
    }
    let columns = statement
        .column_names()
        .into_iter()
        .map(|name| name.to_owned())
        .collect::<Vec<_>>();
    let mut rows = statement.query([]).map_err(|_| sql_error())?;
    let mut items = Vec::new();
    let mut items_bytes = 0;
    let mut seen = 0;
    let mut more = false;
    let row_error = |_| {
        McpError::evidence_unavailable(
        "SQLite query failed or reached its execution budget. Check database integrity or add restrictive WHERE and LIMIT clauses.",
    )
    };
    while let Some(row) = rows.next().map_err(row_error)? {
        seen += 1;
        if seen <= offset {
            continue;
        }
        if items.len() == limit {
            more = true;
            break;
        }
        let mut cells = Vec::new();
        for index in 0..columns.len() {
            let cell = match row.get_ref(index).map_err(row_error)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => {
                    let raw = n.to_string();
                    let safe = redact_text_for_policy(&raw, policy);
                    if raw == safe {
                        json!(n)
                    } else {
                        json!(safe)
                    }
                }
                ValueRef::Real(n) => json!(n),
                ValueRef::Text(raw) => {
                    let text = String::from_utf8_lossy(raw);
                    // Suppress oversized cells instead of clipping through a sensitive token.
                    if text.len() > 4096 {
                        json!({"text_bytes": raw.len(), "omitted": true})
                    } else {
                        json!(text)
                    }
                }
                ValueRef::Blob(b) => json!({"blob_bytes": b.len()}),
            };
            cells.push(cell);
        }
        // Column labels are evidence or user-defined SQL strings and travel inside the envelope.
        let item = json!({"columns": columns, "values": cells});
        let item_bytes = item.to_string().len();
        if !items.is_empty() && items_bytes + item_bytes > max_bytes {
            more = true;
            break;
        }
        items_bytes += item_bytes;
        items.push(item);
    }
    Ok(ArtifactPage {
        items,
        total: (!more).then_some(seen),
        more,
        next_cursor: None,
        meta: json!({"action": action, "wal_sidecar_used": wal.is_some(), "standalone_wal_header_patched": patch}),
    })
}

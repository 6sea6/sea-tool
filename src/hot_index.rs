//! Compact in-memory metadata index (Everything / Nucleo style) with:
//! - Contiguous SoA arrays + single-allocation lowercased string pool (bounded at `HOT_INDEX_MAX_ROWS`)
//! - Pre-computed sort-order sub-indexes (`Hierarchy`, `Id`, `SizeDesc`, `MtimeDesc`) for zero runtime sorting
//! - Lock-free `AtomicU8` flag updates (`tag`, `has_iocs`) so UI mutations never trigger index rebuilds
//! - Prefix-refinement cache (`PrefixSearchCache`) + multi-core parallel scanning with microsecond cancellation
//! - Exact Stage-2 body/IOC merge preserving active `FileSortBy` ordering

use crate::case_sqlite::{FileFilterPill, FileQueryFilter, FileSortBy};
use crate::fs::{classify_magic_category, MagicCategory};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

/// Maximum row count kept in RAM hot index (~35–45 MiB at 500k rows).
/// Larger cases (> 500k rows) seamlessly stay out-of-core on the warm SQLite read worker.
pub const HOT_INDEX_MAX_ROWS: usize = 500_000;

const FLAG_DELETED: u8 = 1 << 0;
const FLAG_HIDDEN: u8 = 1 << 1;
const FLAG_ADS: u8 = 1 << 2;
const FLAG_SIG_MISMATCH: u8 = 1 << 3;
const FLAG_HAS_IOCS: u8 = 1 << 4;
const FLAG_TAGGED: u8 = 1 << 5;

const PARALLEL_THRESHOLD: usize = 32_768;
const CANCEL_CHECK_STRIDE: usize = 4_096;

#[derive(Clone, Copy)]
struct ResolvedConstraints<'a> {
    req_flag: u8,
    req_part: Option<u16>,
    req_dir: Option<u32>,
    req_ext: Option<u32>,
    req_magic: Option<u8>,
    req_source: Option<u16>,
    req_group: Option<&'a [u16]>,
}

impl<'a> ResolvedConstraints<'a> {
    #[inline]
    fn is_unfiltered(&self) -> bool {
        self.req_flag == 0
            && self.req_part.is_none()
            && self.req_dir.is_none()
            && self.req_ext.is_none()
            && self.req_magic.is_none()
            && self.req_source.is_none()
            && self.req_group.is_none()
    }
}

/// Non-query filter scope used to check whether a previous match list can be refined incrementally.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BaseScopeKey {
    source_id: Option<String>,
    group_name: Option<String>,
    pill: FileFilterPill,
    partition_index: Option<usize>,
    parent_dir: Option<String>,
    extension: Option<String>,
    magic_category: Option<MagicCategory>,
    sort_by: FileSortBy,
}

impl BaseScopeKey {
    fn from_filter(f: &FileQueryFilter) -> Self {
        Self {
            source_id: f
                .source_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            group_name: f
                .group_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            pill: f.pill,
            partition_index: f.partition_index,
            parent_dir: f
                .parent_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            extension: f
                .extension
                .as_deref()
                .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
            magic_category: f.magic_category,
            sort_by: f.sort_by,
        }
    }
}

/// Reusable per-worker prefix cache enabling fzf/nucleo-style incremental query narrowing.
#[derive(Default)]
pub struct PrefixSearchCache {
    index_ptr: usize,
    scope: Option<BaseScopeKey>,
    tokens_lower: Vec<String>,
    /// Matched internal row indices (`0..N`) in exact `scope.sort_by` order.
    matched_rows: Arc<Vec<u32>>,
    /// Cached generation/version of flag mutations so tag/IOC edits invalidate stale pill caches.
    mutation_epoch: u64,
}

impl PrefixSearchCache {
    pub fn clear(&mut self) {
        self.scope = None;
        self.tokens_lower.clear();
        self.matched_rows = Arc::new(Vec::new());
    }
}

/// Result of a Stage-1 hot-index metadata search.
pub struct HotSearchOutcome {
    /// Matched internal row indices (`0..N`) in exact `sort_by` order.
    pub matched_rows: Arc<Vec<u32>>,
    /// Corresponding SQLite `files.id` values in exact `sort_by` order.
    pub matched_ids: Arc<Vec<u32>>,
    /// Whether incremental prefix narrowing was used.
    pub narrowed_from_cache: bool,
}

/// Compact Struct-of-Arrays metadata index for instant (< 5 ms) filename/path/flag filtering.
///
/// Row positions `0..len` are stored in `FileSortBy::Hierarchy` order
/// (`partition_index ASC, parent_dir ASC, name ASC, id ASC`), matching `idx_files_hierarchy`.
pub struct HotFileIndex {
    ids: Vec<u32>,
    id_to_row: HashMap<u32, u32>,
    source_id_idx: Vec<u16>,
    source_lookup: HashMap<String, u16>,
    source_group_lookup: HashMap<String, Vec<u16>>,
    partition_index: Vec<u16>,
    dir_id: Vec<u32>,
    ext_id: Vec<u32>,
    magic_cat: Vec<u8>,
    sizes: Vec<u64>,
    flags: Vec<AtomicU8>,
    mutation_epoch: AtomicU64,

    /// Interned unique directories (exact string + lowercased string + exact lookup map).
    dirs_exact: Vec<String>,
    dirs_lower: Vec<String>,
    dir_lookup: HashMap<String, u32>,

    /// Interned unique lowercase extensions -> exact lookup map.
    ext_lookup: HashMap<String, u32>,

    /// Single contiguous allocation storing all lowercased file names.
    name_pool: String,
    /// `(byte_start, byte_len)` slice into `name_pool` per row.
    name_spans: Vec<(u32, u32)>,

    /// Sparse lowercased `recycle_orig_path` only for rows that have one (typically < 1%).
    recycle_orig_lower: HashMap<u32, String>,

    /// Pre-computed row-index permutations (zero runtime sorting).
    order_by_id: Vec<u32>,
    order_by_size_desc: Vec<u32>,
    order_by_mtime_desc: Vec<u32>,
    /// `mtime_rank[row_idx]` gives the rank in `order_by_mtime_desc` for O(1) Stage-2 merge.
    mtime_rank: Vec<u32>,
}

impl HotFileIndex {
    /// Loads a compact SoA metadata snapshot from an open read-only SQLite connection.
    ///
    /// Returns `Ok(None)` if the case has more than `HOT_INDEX_MAX_ROWS` rows or if `cancel_gen`
    /// changes during load (never blocks or fails catastrophically).
    pub fn load_from_conn(
        conn: &Connection,
        cancel_gen: Option<(&AtomicU64, u64)>,
    ) -> Result<Option<Self>, String> {
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
            .map_err(|e| format!("统计热索引行数失败: {e}"))?;
        let n = total.max(0) as usize;
        if n == 0 || n > HOT_INDEX_MAX_ROWS {
            return Ok(None);
        }

        let mut ids = Vec::with_capacity(n);
        let mut id_to_row = HashMap::with_capacity(n);
        let mut source_id_idx = Vec::with_capacity(n);
        let mut source_lookup: HashMap<String, u16> = HashMap::new();
        let mut source_group_lookup: HashMap<String, Vec<u16>> = HashMap::new();
        let mut source_to_group: HashMap<String, String> = HashMap::new();
        if let Ok(mut estmt) =
            conn.prepare("SELECT source_id, group_name FROM evidence_sources")
        {
            if let Ok(rows) =
                estmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            {
                for item in rows.flatten() {
                    source_to_group.insert(item.0, item.1);
                }
            }
        }
        let mut partition_index = Vec::with_capacity(n);
        let mut dir_id = Vec::with_capacity(n);
        let mut ext_id = Vec::with_capacity(n);
        let mut magic_cat = Vec::with_capacity(n);
        let mut sizes = Vec::with_capacity(n);
        let mut flags = Vec::with_capacity(n);

        let mut dirs_exact: Vec<String> = Vec::new();
        let mut dirs_lower: Vec<String> = Vec::new();
        let mut dir_lookup: HashMap<String, u32> = HashMap::new();

        let mut ext_lookup: HashMap<String, u32> = HashMap::new();

        let mut name_pool = String::with_capacity(n.saturating_mul(24));
        let mut name_spans = Vec::with_capacity(n);
        let mut recycle_orig_lower: HashMap<u32, String> = HashMap::new();
        let mut mtime_keys: Vec<(String, u32)> = Vec::with_capacity(n);

        // Scan in idx_files_hierarchy order so row index `0..n` IS `FileSortBy::Hierarchy` order!
        let mut stmt = conn
            .prepare(
                "SELECT id, partition_index, parent_dir, name, extension, size, mtime_utc,
                        is_deleted, is_hidden, is_ads, sig_mismatch, ioc_count, tag,
                        recycle_orig_path, header_magic_desc, has_visible_strings,
                        source_id
                 FROM files
                 ORDER BY partition_index ASC, parent_dir ASC, name ASC, id ASC",
            )
            .map_err(|e| format!("准备热索引加载查询失败: {e}"))?;

        let mut rows = stmt
            .query([])
            .map_err(|e| format!("执行热索引加载查询失败: {e}"))?;

        let mut row_idx = 0usize;
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("读取热索引行失败: {e}"))?
        {
            if row_idx % CANCEL_CHECK_STRIDE == 0 {
                if let Some((atom, expected)) = cancel_gen {
                    if atom.load(Ordering::Relaxed) != expected {
                        return Ok(None);
                    }
                }
            }

            let fid = r.get::<_, i64>(0).unwrap_or(0).max(0) as u32;
            let pidx = r.get::<_, i64>(1).unwrap_or(0).clamp(0, u16::MAX as i64) as u16;
            let pdir: String = r.get(2).unwrap_or_default();
            let name: String = r.get(3).unwrap_or_default();
            let ext: String = r.get(4).unwrap_or_default();
            let size = r.get::<_, i64>(5).unwrap_or(0).max(0) as u64;
            let mtime: String = r.get(6).unwrap_or_default();
            let is_del = r.get::<_, i64>(7).unwrap_or(0) != 0;
            let is_hid = r.get::<_, i64>(8).unwrap_or(0) != 0;
            let is_ads = r.get::<_, i64>(9).unwrap_or(0) != 0;
            let is_sig = r.get::<_, i64>(10).unwrap_or(0) != 0;
            let has_ioc = r.get::<_, i64>(11).unwrap_or(0) > 0;
            let is_tag = r.get::<_, i64>(12).unwrap_or(0) != 0;
            let recycle_orig: Option<String> = r.get(13).unwrap_or(None);
            let magic_desc: String = r.get(14).unwrap_or_default();
            let has_vis = r.get::<_, i64>(15).unwrap_or(0) != 0;
            let sid_raw: String = r.get(16).unwrap_or_else(|_| "src-001".to_string());
            let sid_norm = if sid_raw.trim().is_empty() {
                "src-001"
            } else {
                sid_raw.trim()
            };
            let sidx = if let Some(&existing) = source_lookup.get(sid_norm) {
                existing
            } else {
                let next = u16::try_from(source_lookup.len()).unwrap_or(u16::MAX);
                source_lookup.insert(sid_norm.to_string(), next);
                if let Some(grp) = source_to_group.get(sid_norm) {
                    if !grp.trim().is_empty() {
                        source_group_lookup.entry(grp.clone()).or_default().push(next);
                    }
                }
                next
            };

            let r_u32 = row_idx as u32;
            ids.push(fid);
            id_to_row.insert(fid, r_u32);
            source_id_idx.push(sidx);
            partition_index.push(pidx);
            magic_cat.push(classify_magic_category(&magic_desc, &ext, has_vis).to_u8());

            let did = if let Some(&existing) = dir_lookup.get(&pdir) {
                existing
            } else {
                let next = dirs_exact.len() as u32;
                dirs_lower.push(pdir.to_lowercase());
                dir_lookup.insert(pdir.clone(), next);
                dirs_exact.push(pdir);
                next
            };
            dir_id.push(did);

            let ext_norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            let eid = if let Some(&existing) = ext_lookup.get(&ext_norm) {
                existing
            } else {
                let next = ext_lookup.len() as u32;
                ext_lookup.insert(ext_norm, next);
                next
            };
            ext_id.push(eid);

            sizes.push(size);

            let mut bitmask = 0u8;
            if is_del {
                bitmask |= FLAG_DELETED;
            }
            if is_hid {
                bitmask |= FLAG_HIDDEN;
            }
            if is_ads {
                bitmask |= FLAG_ADS;
            }
            if is_sig {
                bitmask |= FLAG_SIG_MISMATCH;
            }
            if has_ioc {
                bitmask |= FLAG_HAS_IOCS;
            }
            if is_tag {
                bitmask |= FLAG_TAGGED;
            }
            flags.push(AtomicU8::new(bitmask));

            let name_lc = name.to_lowercase();
            let start = u32::try_from(name_pool.len()).unwrap_or(u32::MAX);
            let len = u32::try_from(name_lc.len()).unwrap_or(0);
            name_pool.push_str(&name_lc);
            name_spans.push((start, len));

            if let Some(orig) = recycle_orig.filter(|s| !s.trim().is_empty()) {
                recycle_orig_lower.insert(r_u32, orig.to_lowercase());
            }

            mtime_keys.push((mtime, r_u32));
            row_idx += 1;
        }
        drop(rows);
        drop(stmt);

        if let Some((atom, expected)) = cancel_gen {
            if atom.load(Ordering::Relaxed) != expected {
                return Ok(None);
            }
        }

        let actual_n = ids.len();
        let mut order_by_id: Vec<u32> = (0..actual_n as u32).collect();
        order_by_id.sort_unstable_by_key(|&r| ids[r as usize]);

        let mut order_by_size_desc: Vec<u32> = (0..actual_n as u32).collect();
        order_by_size_desc
            .sort_unstable_by_key(|&r| (std::cmp::Reverse(sizes[r as usize]), ids[r as usize]));

        mtime_keys.sort_unstable_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| ids[a.1 as usize].cmp(&ids[b.1 as usize]))
        });
        let mut order_by_mtime_desc = Vec::with_capacity(actual_n);
        let mut mtime_rank = vec![0u32; actual_n];
        for (rank, (_, r)) in mtime_keys.into_iter().enumerate() {
            order_by_mtime_desc.push(r);
            mtime_rank[r as usize] = rank as u32;
        }

        Ok(Some(Self {
            ids,
            id_to_row,
            source_id_idx,
            source_lookup,
            source_group_lookup,
            partition_index,
            dir_id,
            ext_id,
            magic_cat,
            sizes,
            flags,
            mutation_epoch: AtomicU64::new(1),
            dirs_exact,
            dirs_lower,
            dir_lookup,
            ext_lookup,
            name_pool,
            name_spans,
            recycle_orig_lower,
            order_by_id,
            order_by_size_desc,
            order_by_mtime_desc,
            mtime_rank,
        }))
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Lock-free in-place update when the investigator changes a file's `EvidenceTag`.
    pub fn update_tag_flag(&self, file_id: usize, is_tagged: bool) {
        if let Some(&row) = self.id_to_row.get(&(file_id as u32)) {
            let slot = &self.flags[row as usize];
            if is_tagged {
                slot.fetch_or(FLAG_TAGGED, Ordering::Relaxed);
            } else {
                slot.fetch_and(!FLAG_TAGGED, Ordering::Relaxed);
            }
            self.mutation_epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Lock-free in-place update when custom rule scan discovers new IOCs for a set of file IDs.
    pub fn mark_has_iocs_batch(&self, file_ids: &[usize]) {
        let mut changed = false;
        for &fid in file_ids {
            if let Some(&row) = self.id_to_row.get(&(fid as u32)) {
                let prev = self.flags[row as usize].fetch_or(FLAG_HAS_IOCS, Ordering::Relaxed);
                if (prev & FLAG_HAS_IOCS) == 0 {
                    changed = true;
                }
            }
        }
        if changed {
            self.mutation_epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn name_lower(&self, row: usize) -> &str {
        let (s, l) = self.name_spans[row];
        let start = s as usize;
        let end = start + l as usize;
        self.name_pool.get(start..end).unwrap_or("")
    }

    #[inline]
    fn matches_non_query_filters(
        &self,
        row: usize,
        c: ResolvedConstraints<'_>,
    ) -> bool {
        if c.req_flag != 0 && (self.flags[row].load(Ordering::Relaxed) & c.req_flag) == 0 {
            return false;
        }
        if let Some(s) = c.req_source {
            if self.source_id_idx[row] != s {
                return false;
            }
        }
        if let Some(grp_ids) = c.req_group {
            let s = self.source_id_idx[row];
            if !grp_ids.contains(&s) {
                return false;
            }
        }
        if let Some(p) = c.req_part {
            if self.partition_index[row] != p {
                return false;
            }
        }
        if let Some(d) = c.req_dir {
            if self.dir_id[row] != d {
                return false;
            }
        }
        if let Some(e) = c.req_ext {
            if self.ext_id[row] != e {
                return false;
            }
        }
        if let Some(m) = c.req_magic {
            if self.magic_cat[row] != m {
                return false;
            }
        }
        true
    }

    #[inline]
    fn matches_tokens_metadata(&self, row: usize, tokens: &[String], dir_match_bits: &[Vec<bool>]) -> bool {
        let name = self.name_lower(row);
        let did = self.dir_id[row] as usize;
        let orig = self.recycle_orig_lower.get(&(row as u32)).map(String::as_str);

        for (ti, tok) in tokens.iter().enumerate() {
            if dir_match_bits[ti][did] || name.contains(tok.as_str()) {
                continue;
            }
            if let Some(o) = orig {
                if o.contains(tok.as_str()) {
                    continue;
                }
            }
            // Handle cross-boundary token containing '/' such as "/素材/7134"
            if tok.contains('/') {
                let dir_s = &self.dirs_lower[did];
                let mut combined = String::with_capacity(dir_s.len() + 1 + name.len());
                combined.push_str(dir_s);
                if !dir_s.ends_with('/') {
                    combined.push('/');
                }
                combined.push_str(name);
                if combined.contains(tok.as_str()) {
                    continue;
                }
            }
            return false;
        }
        true
    }

    fn resolve_filter_constraints(
        &self,
        filter: &FileQueryFilter,
    ) -> Option<ResolvedConstraints<'_>> {
        let req_flag = match filter.pill {
            FileFilterPill::All => 0,
            FileFilterPill::HasIocs => FLAG_HAS_IOCS,
            FileFilterPill::Deleted => FLAG_DELETED,
            FileFilterPill::Hidden => FLAG_HIDDEN,
            FileFilterPill::Ads => FLAG_ADS,
            FileFilterPill::SigMismatch => FLAG_SIG_MISMATCH,
            FileFilterPill::Tagged => FLAG_TAGGED,
        };
        let req_part = filter.partition_index.map(|p| p.min(u16::MAX as usize) as u16);
        let req_dir = if let Some(dir) = filter
            .parent_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(*self.dir_lookup.get(dir)?)
        } else {
            None
        };
        let req_ext = if let Some(ext) = filter
            .extension
            .as_deref()
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            Some(*self.ext_lookup.get(&ext)?)
        } else {
            None
        };
        let req_magic = filter.magic_category.map(MagicCategory::to_u8);
        let req_source = if let Some(sid) = filter
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(*self.source_lookup.get(sid)?)
        } else {
            None
        };
        let req_group = if let Some(grp) = filter
            .group_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let slice = self.source_group_lookup.get(grp)?.as_slice();
            if slice.is_empty() {
                return None;
            }
            if let Some(s) = req_source {
                if !slice.contains(&s) {
                    return None;
                }
            }
            Some(slice)
        } else {
            None
        };
        Some(ResolvedConstraints {
            req_flag,
            req_part,
            req_dir,
            req_ext,
            req_magic,
            req_source,
            req_group,
        })
    }

    /// Runs Stage-1 in-memory metadata search (with prefix narrowing & multi-core parallelism).
    /// Returns `None` if cancelled via `cancel_gen`.
    pub fn search_metadata(
        &self,
        filter: &FileQueryFilter,
        cache: &mut PrefixSearchCache,
        cancel_gen: Option<(&AtomicU64, u64)>,
    ) -> Option<HotSearchOutcome> {
        let scope = BaseScopeKey::from_filter(filter);
        let tokens: Vec<String> = filter
            .search_query
            .split_whitespace()
            .map(|t| t.to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        let cur_epoch = self.mutation_epoch.load(Ordering::Relaxed);
        let self_ptr = self as *const Self as usize;

        let Some(constraints) = self.resolve_filter_constraints(filter) else {
            // Directory, extension, source, or group does not exist in this case -> instant 0 hits
            let empty = Arc::new(Vec::new());
            cache.index_ptr = self_ptr;
            cache.scope = Some(scope);
            cache.tokens_lower = tokens;
            cache.matched_rows = Arc::clone(&empty);
            cache.mutation_epoch = cur_epoch;
            return Some(HotSearchOutcome {
                matched_rows: Arc::clone(&empty),
                matched_ids: empty,
                narrowed_from_cache: false,
            });
        };

        // Check if we can incrementally narrow the previous cached result (fzf/nucleo optimization)
        let can_narrow = cache.index_ptr == self_ptr
            && cache.mutation_epoch == cur_epoch
            && cache.scope.as_ref() == Some(&scope)
            && !cache.tokens_lower.is_empty()
            && tokens.len() >= cache.tokens_lower.len()
            && cache
                .tokens_lower
                .iter()
                .all(|old_tok| tokens.iter().any(|new_tok| new_tok.contains(old_tok.as_str())));

        // Precompute per-directory token match table (O(num_unique_dirs) instead of O(num_files)!)
        let dir_match_bits: Vec<Vec<bool>> = tokens
            .iter()
            .map(|tok| {
                self.dirs_lower
                    .iter()
                    .map(|d| d.contains(tok.as_str()))
                    .collect()
            })
            .collect();

        let matched_rows: Vec<u32> = if can_narrow {
            let prev = Arc::clone(&cache.matched_rows);
            self.filter_candidate_slice(
                &prev,
                &tokens,
                &dir_match_bits,
                false,
                constraints,
                cancel_gen,
            )?
        } else {
            // Pick pre-sorted base order (zero runtime sorting!)
            let base_slice: Option<&[u32]> = match filter.sort_by {
                FileSortBy::Hierarchy => None, // implicit 0..N
                FileSortBy::Id => Some(&self.order_by_id),
                FileSortBy::SizeDesc => Some(&self.order_by_size_desc),
                FileSortBy::MtimeDesc => Some(&self.order_by_mtime_desc),
                FileSortBy::Path | FileSortBy::Relevance => None, // fallback sort below
            };

            let mut out = if let Some(order) = base_slice {
                if constraints.is_unfiltered() && tokens.is_empty() {
                    order.to_vec()
                } else {
                    self.filter_candidate_slice(
                        order,
                        &tokens,
                        &dir_match_bits,
                        true,
                        constraints,
                        cancel_gen,
                    )?
                }
            } else if constraints.is_unfiltered()
                && tokens.is_empty()
                && filter.sort_by == FileSortBy::Hierarchy
            {
                (0..self.ids.len() as u32).collect()
            } else {
                self.filter_full_hierarchy_range(
                    &tokens,
                    &dir_match_bits,
                    constraints,
                    cancel_gen,
                )?
            };

            if filter.sort_by == FileSortBy::Path {
                out.sort_unstable_by(|&a, &b| {
                    let da = &self.dirs_exact[self.dir_id[a as usize] as usize];
                    let db = &self.dirs_exact[self.dir_id[b as usize] as usize];
                    da.cmp(db)
                        .then_with(|| self.name_lower(a as usize).cmp(self.name_lower(b as usize)))
                        .then_with(|| self.ids[a as usize].cmp(&self.ids[b as usize]))
                });
            } else if filter.sort_by == FileSortBy::Relevance && !filter.search_query.trim().is_empty() {
                let q = filter.search_query.trim();
                out.sort_unstable_by_key(|&r| {
                    let ru = r as usize;
                    let dir = &self.dirs_exact[self.dir_id[ru] as usize];
                    let nm = self.name_lower(ru);
                    let path = if dir == "/" {
                        format!("/{nm}")
                    } else {
                        format!("{dir}/{nm}")
                    };
                    (
                        crate::case_sqlite::compute_search_relevance_score(nm, &path, q),
                        self.ids[ru],
                    )
                });
            }
            out
        };

        let matched_ids: Vec<u32> = matched_rows.iter().map(|&r| self.ids[r as usize]).collect();
        let rows_arc = Arc::new(matched_rows);
        let ids_arc = Arc::new(matched_ids);

        cache.index_ptr = self_ptr;
        cache.scope = Some(scope);
        cache.tokens_lower = tokens;
        cache.matched_rows = Arc::clone(&rows_arc);
        cache.mutation_epoch = cur_epoch;

        Some(HotSearchOutcome {
            matched_rows: rows_arc,
            matched_ids: ids_arc,
            narrowed_from_cache: can_narrow,
        })
    }

    fn filter_candidate_slice(
        &self,
        candidates: &[u32],
        tokens: &[String],
        dir_match_bits: &[Vec<bool>],
        check_scope: bool,
        constraints: ResolvedConstraints<'_>,
        cancel_gen: Option<(&AtomicU64, u64)>,
    ) -> Option<Vec<u32>> {
        let workers = std::thread::available_parallelism()
            .map(|p| p.get().min(8))
            .unwrap_or(1);

        if candidates.len() < PARALLEL_THRESHOLD || workers <= 1 {
            let mut out = Vec::with_capacity(candidates.len().min(4096));
            for (idx, &r) in candidates.iter().enumerate() {
                if idx % CANCEL_CHECK_STRIDE == 0 {
                    if let Some((atom, expected)) = cancel_gen {
                        if atom.load(Ordering::Relaxed) != expected {
                            return None;
                        }
                    }
                }
                let ru = r as usize;
                if check_scope && !self.matches_non_query_filters(ru, constraints) {
                    continue;
                }
                if !tokens.is_empty() && !self.matches_tokens_metadata(ru, tokens, dir_match_bits) {
                    continue;
                }
                out.push(r);
            }
            return Some(out);
        }

        let chunk_len = candidates.len().div_ceil(workers);
        let parts: Vec<Option<Vec<u32>>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for chunk in candidates.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    for (idx, &r) in chunk.iter().enumerate() {
                        if idx % CANCEL_CHECK_STRIDE == 0 {
                            if let Some((atom, expected)) = cancel_gen {
                                if atom.load(Ordering::Relaxed) != expected {
                                    return None;
                                }
                            }
                        }
                        let ru = r as usize;
                        if check_scope && !self.matches_non_query_filters(ru, constraints) {
                            continue;
                        }
                        if !tokens.is_empty()
                            && !self.matches_tokens_metadata(ru, tokens, dir_match_bits)
                        {
                            continue;
                        }
                        local.push(r);
                    }
                    Some(local)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        });

        let mut total_len = 0usize;
        for part in &parts {
            total_len += part.as_ref()?.len();
        }
        let mut merged = Vec::with_capacity(total_len);
        for part in parts {
            merged.extend(part?);
        }
        Some(merged)
    }

    fn filter_full_hierarchy_range(
        &self,
        tokens: &[String],
        dir_match_bits: &[Vec<bool>],
        constraints: ResolvedConstraints<'_>,
        cancel_gen: Option<(&AtomicU64, u64)>,
    ) -> Option<Vec<u32>> {
        let n = self.ids.len();
        let workers = std::thread::available_parallelism()
            .map(|p| p.get().min(8))
            .unwrap_or(1);

        if n < PARALLEL_THRESHOLD || workers <= 1 {
            let mut out = Vec::with_capacity(n.min(4096));
            for r in 0..n {
                if r % CANCEL_CHECK_STRIDE == 0 {
                    if let Some((atom, expected)) = cancel_gen {
                        if atom.load(Ordering::Relaxed) != expected {
                            return None;
                        }
                    }
                }
                if !self.matches_non_query_filters(r, constraints) {
                    continue;
                }
                if !tokens.is_empty() && !self.matches_tokens_metadata(r, tokens, dir_match_bits) {
                    continue;
                }
                out.push(r as u32);
            }
            return Some(out);
        }

        let chunk_len = n.div_ceil(workers);
        let parts: Vec<Option<Vec<u32>>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for w in 0..workers {
                let start = w * chunk_len;
                if start >= n {
                    break;
                }
                let end = (start + chunk_len).min(n);
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    for r in start..end {
                        if (r - start) % CANCEL_CHECK_STRIDE == 0 {
                            if let Some((atom, expected)) = cancel_gen {
                                if atom.load(Ordering::Relaxed) != expected {
                                    return None;
                                }
                            }
                        }
                        if !self.matches_non_query_filters(r, constraints) {
                            continue;
                        }
                        if !tokens.is_empty()
                            && !self.matches_tokens_metadata(r, tokens, dir_match_bits)
                        {
                            continue;
                        }
                        local.push(r as u32);
                    }
                    Some(local)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        });

        let mut total_len = 0usize;
        for part in &parts {
            total_len += part.as_ref()?.len();
        }
        let mut merged = Vec::with_capacity(total_len);
        for part in parts {
            merged.extend(part?);
        }
        Some(merged)
    }

    /// Merges Stage-2 SQLite body/IOC `file_id` hits into Stage-1 `base_rows` while strictly
    /// preserving `filter.sort_by` ordering and non-query filter constraints.
    ///
    /// Returns `None` if `extra_file_ids` added zero new rows (so UI avoids redundant reset).
    pub fn merge_stage2_file_ids(
        &self,
        filter: &FileQueryFilter,
        base_rows: &[u32],
        extra_file_ids: &[usize],
    ) -> Option<Arc<Vec<u32>>> {
        if extra_file_ids.is_empty() {
            return None;
        }
        let constraints = self.resolve_filter_constraints(filter)?;
        let existing: HashSet<u32> = base_rows.iter().copied().collect();
        let mut added_rows: Vec<u32> = Vec::new();
        let mut seen_added: HashSet<u32> = HashSet::new();

        for &fid in extra_file_ids {
            let Some(&row) = self.id_to_row.get(&(fid as u32)) else {
                continue;
            };
            if existing.contains(&row) || !seen_added.insert(row) {
                continue;
            }
            if !self.matches_non_query_filters(row as usize, constraints) {
                continue;
            }
            added_rows.push(row);
        }

        if added_rows.is_empty() {
            return None;
        }

        let mut combined = Vec::with_capacity(base_rows.len() + added_rows.len());
        combined.extend_from_slice(base_rows);
        combined.extend_from_slice(&added_rows);

        match filter.sort_by {
            FileSortBy::Hierarchy => combined.sort_unstable(),
            FileSortBy::Id => combined.sort_unstable_by_key(|&r| self.ids[r as usize]),
            FileSortBy::SizeDesc => combined
                .sort_unstable_by_key(|&r| (std::cmp::Reverse(self.sizes[r as usize]), self.ids[r as usize])),
            FileSortBy::MtimeDesc => combined.sort_unstable_by_key(|&r| self.mtime_rank[r as usize]),
            FileSortBy::Path => {
                combined.sort_unstable_by(|&a, &b| {
                    let da = &self.dirs_exact[self.dir_id[a as usize] as usize];
                    let db = &self.dirs_exact[self.dir_id[b as usize] as usize];
                    da.cmp(db)
                        .then_with(|| self.name_lower(a as usize).cmp(self.name_lower(b as usize)))
                        .then_with(|| self.ids[a as usize].cmp(&self.ids[b as usize]))
                });
            }
            FileSortBy::Relevance => {
                let q = filter.search_query.trim();
                combined.sort_unstable_by_key(|&r| {
                    let ru = r as usize;
                    let dir = &self.dirs_exact[self.dir_id[ru] as usize];
                    let nm = self.name_lower(ru);
                    let path = if dir == "/" {
                        format!("/{nm}")
                    } else {
                        format!("{dir}/{nm}")
                    };
                    (
                        crate::case_sqlite::compute_search_relevance_score(nm, &path, q),
                        self.ids[ru],
                    )
                });
            }
        }

        let ids: Vec<u32> = combined.into_iter().map(|r| self.ids[r as usize]).collect();
        Some(Arc::new(ids))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_sqlite::{
        open_read_connection_at, query_file_list_rows_on_conn,
        query_stage2_body_match_ids_on_conn, CaseSqliteStore,
    };
    use crate::types::{EvidenceTag, ForensicFileEntry};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn mk_entry(id: usize, name: &str, parent_dir: &str, ext: &str, size: u64) -> ForensicFileEntry {
        let mut e = ForensicFileEntry::default();
        e.id = id;
        e.name = name.to_string();
        e.parent_dir = parent_dir.to_string();
        e.path = if parent_dir == "/" {
            format!("/{name}")
        } else {
            format!("{parent_dir}/{name}")
        };
        e.extension = ext.to_string();
        e.size = size;
        e.mtime_utc = format!("2025-01-{:02} 10:00:00 UTC", (id % 28) + 1);
        e.partition_index = if id % 2 == 0 { 2 } else { 1 };
        e.fs_kind = if e.partition_index == 2 {
            "NTFS".to_string()
        } else {
            "FAT32".to_string()
        };
        e
    }

    #[test]
    fn hot_index_50k_short_cjk_prefix_narrowing_sorts_and_stage2_merge() {
        let tmp = TempDir::new().unwrap();
        let store = CaseSqliteStore::open_or_create(tmp.path()).unwrap();

        let mut batch = Vec::with_capacity(50_000);
        for i in 1..=50_000usize {
            let dir = match i % 4 {
                0 => "/logs",
                1 => "/素材",
                2 => "/docs",
                _ => "/",
            };
            let mut e = mk_entry(i, &format!("item_{i:06}.txt"), dir, "txt", (i * 17) as u64);
            if i == 42_123 {
                e.name = "三刀.txt".to_string();
                e.path = "/素材/三刀.txt".to_string();
                e.parent_dir = "/素材".to_string();
                e.is_deleted = true;
            } else if i == 31_000 {
                e.name = "$RFARRUB.jpg".to_string();
                e.path = "/$RECYCLE.BIN/S-1-5-21/$RFARRUB.jpg".to_string();
                e.parent_dir = "/$RECYCLE.BIN/S-1-5-21".to_string();
                e.extension = "jpg".to_string();
                e.recycle_orig_path = Some(r"G:\齐河.jpg".to_string());
            } else if i == 12_345 {
                e.name = "opaque_note.bin".to_string();
                e.path = "/logs/opaque_note.bin".to_string();
                e.parent_dir = "/logs".to_string();
                e.extension = "bin".to_string();
                e.strings_preview = "hidden payload 秘密暗语确认".to_string();
                e.searchable_text = "hidden payload 秘密暗语确认".to_string();
            }
            batch.push(e);
        }
        store.insert_files_batch(&batch).unwrap();

        let conn = open_read_connection_at(tmp.path()).unwrap();
        let t_load = Instant::now();
        let hot = HotFileIndex::load_from_conn(&conn, None)
            .unwrap()
            .expect("50k rows should fit into HotFileIndex");
        let load_ms = t_load.elapsed();
        assert_eq!(hot.len(), 50_000);

        // 1. Short 1-char -> 2-char CJK search with incremental PrefixSearchCache narrowing
        let mut cache = PrefixSearchCache::default();
        let f1 = FileQueryFilter {
            search_query: "三".to_string(),
            sort_by: FileSortBy::Hierarchy,
            ..Default::default()
        };
        let t1 = Instant::now();
        let out1 = hot.search_metadata(&f1, &mut cache, None).unwrap();
        let e1 = t1.elapsed();
        assert!(!out1.narrowed_from_cache);
        assert_eq!(out1.matched_ids.as_slice(), &[42_123]);

        let f2 = FileQueryFilter {
            search_query: "三刀".to_string(),
            sort_by: FileSortBy::Hierarchy,
            ..Default::default()
        };
        let t2 = Instant::now();
        let out2 = hot.search_metadata(&f2, &mut cache, None).unwrap();
        let e2 = t2.elapsed();
        assert!(out2.narrowed_from_cache);
        assert_eq!(out2.matched_ids.as_slice(), &[42_123]);
        eprintln!("[HotFileIndex-50k] load={load_ms:?}, cjk1={e1:?}, cjk2_narrowed={e2:?}");
        assert!(
            e1 < Duration::from_millis(200) && e2 < Duration::from_millis(50),
            "expected fast Stage-1 RAM search on 50k rows, got cjk1={e1:?}, cjk2={e2:?}"
        );

        // 2. Recycle bin original path search
        let rec_out = hot
            .search_metadata(
                &FileQueryFilter {
                    search_query: "齐河".to_string(),
                    ..Default::default()
                },
                &mut cache,
                None,
            )
            .unwrap();
        assert_eq!(rec_out.matched_ids.as_slice(), &[31_000]);

        // 3. Exact parity with SQLite across all 4 pre-sorted orders (first 50 rows)
        for sort_by in [
            FileSortBy::Hierarchy,
            FileSortBy::Id,
            FileSortBy::SizeDesc,
            FileSortBy::MtimeDesc,
        ] {
            let flt = FileQueryFilter {
                sort_by,
                ..Default::default()
            };
            let ram = hot.search_metadata(&flt, &mut cache, None).unwrap();
            let sql_rows = query_file_list_rows_on_conn(&conn, &flt, 0, 50, None).unwrap();
            let sql_ids: Vec<u32> = sql_rows.iter().map(|r| r.id as u32).collect();
            assert_eq!(
                &ram.matched_ids[..50],
                sql_ids.as_slice(),
                "sort order mismatch for {sort_by:?}"
            );
        }

        // 4. Lock-free in-place tag & IOC flag mutations invalidate cache and match immediately
        hot.update_tag_flag(42_123, true);
        let tagged = hot
            .search_metadata(
                &FileQueryFilter {
                    pill: FileFilterPill::Tagged,
                    ..Default::default()
                },
                &mut cache,
                None,
            )
            .unwrap();
        assert_eq!(tagged.matched_ids.as_slice(), &[42_123]);
        hot.update_tag_flag(42_123, false);
        let tagged_after = hot
            .search_metadata(
                &FileQueryFilter {
                    pill: FileFilterPill::Tagged,
                    ..Default::default()
                },
                &mut cache,
                None,
            )
            .unwrap();
        assert!(tagged_after.matched_ids.is_empty());

        hot.mark_has_iocs_batch(&[12_345, 31_000]);
        let ioc_rows = hot
            .search_metadata(
                &FileQueryFilter {
                    pill: FileFilterPill::HasIocs,
                    sort_by: FileSortBy::Id,
                    ..Default::default()
                },
                &mut cache,
                None,
            )
            .unwrap();
        assert_eq!(ioc_rows.matched_ids.as_slice(), &[12_345, 31_000]);

        // 5. Stage-2 FTS5 body search merges cleanly into Stage-1 results in exact sort order
        let body_filter = FileQueryFilter {
            search_query: "秘密暗语".to_string(),
            sort_by: FileSortBy::SizeDesc,
            ..Default::default()
        };
        let st1 = hot.search_metadata(&body_filter, &mut cache, None).unwrap();
        assert!(st1.matched_ids.is_empty(), "body-only query shouldn't match filename");
        let extra = query_stage2_body_match_ids_on_conn(&conn, &body_filter, 50_000).unwrap();
        assert_eq!(extra, vec![12_345]);
        let merged = hot
            .merge_stage2_file_ids(&body_filter, &st1.matched_rows, &extra)
            .expect("Stage-2 hit should merge");
        assert_eq!(merged.as_slice(), &[12_345]);
        // Tag persists in DB too
        store.update_file_tag(42_123, EvidenceTag::Notable).unwrap();
    }
}

use crate::{
    GraphArrowUiItem, GraphEdgeBadgeUiItem, GraphNodeUiItem, GraphSegmentUiItem,
};
use sea_tool::case_sqlite::CaseSqliteStore;
use sea_tool::mcp::telemetry::format_size_human;
use sea_tool::types::{CausalEdgeKind, EvidenceBookmark, EvidenceEdge, FindingRecord};
use slint::SharedString;
use std::collections::HashMap;

pub(crate) struct GraphNodeMeta {
    pub(crate) kind_code: i32,
    pub(crate) kind_label: &'static str,
    pub(crate) title: String,
    pub(crate) subtitle: String,
    pub(crate) detail_summary: String,
    pub(crate) can_jump: bool,
}

pub(crate) struct EvidenceGraphUiLayout {
    pub(crate) nodes: Vec<GraphNodeUiItem>,
    pub(crate) segments: Vec<GraphSegmentUiItem>,
    pub(crate) arrows: Vec<GraphArrowUiItem>,
    pub(crate) badges: Vec<GraphEdgeBadgeUiItem>,
    pub(crate) canvas_width: f32,
    pub(crate) canvas_height: f32,
}

pub(crate) fn causal_kind_visuals(kind: CausalEdgeKind) -> (i32, &'static str) {
    match kind {
        CausalEdgeKind::Corroborates => (0, "相互印证"),
        CausalEdgeKind::DerivedFrom => (1, "派生演化"),
        CausalEdgeKind::CarvedFrom => (2, "雕复提取"),
        CausalEdgeKind::TimestompContradicts => (3, "时序矛盾"),
    }
}

pub(crate) fn parse_sector_from_node_id(node_id: &str, sector_size: u64) -> Option<u64> {
    let (prefix, raw_val) = node_id.split_once(':')?;
    let val = raw_val.trim();
    match prefix.trim().to_ascii_lowercase().as_str() {
        "sector" | "lba" => val.parse::<u64>().ok(),
        "offset" => {
            let clean = val
                .strip_prefix("0x")
                .or_else(|| val.strip_prefix("0X"))
                .unwrap_or(val);
            let off = if val.starts_with("0x") || val.starts_with("0X") {
                u64::from_str_radix(clean, 16).ok()?
            } else {
                val.parse::<u64>().ok()?
            };
            Some(off / sector_size.max(512))
        }
        _ => None,
    }
}

pub(crate) fn resolve_graph_node_meta(
    node_id: &str,
    store: &CaseSqliteStore,
    bookmarks_map: &HashMap<u64, &EvidenceBookmark>,
    findings_map: &HashMap<u64, &FindingRecord>,
) -> GraphNodeMeta {
    let trimmed = node_id.trim();
    let Some((raw_prefix, raw_rest)) = trimmed.split_once(':') else {
        return GraphNodeMeta {
            kind_code: 4,
            kind_label: "线索",
            title: trimmed.to_string(),
            subtitle: "未知锚点".to_string(),
            detail_summary: trimmed.to_string(),
            can_jump: false,
        };
    };
    let prefix = raw_prefix.trim().to_ascii_lowercase();
    let rest = raw_rest.trim();

    match prefix.as_str() {
        "file" => {
            if let Ok(fid) = rest.parse::<usize>() {
                if let Ok(Some(entry)) = store.get_file_by_id(fid) {
                    let display_name = if !entry.name.trim().is_empty() {
                        entry.name.clone()
                    } else {
                        entry.path.clone()
                    };
                    let sec_text = entry
                        .first_sector
                        .map(|s| format!(" · LBA #{s}"))
                        .unwrap_or_default();
                    let subtitle = format!(
                        "P{} · {}{}",
                        entry.partition_index,
                        format_size_human(entry.size),
                        sec_text
                    );
                    let detail_summary = format!(
                        "{} · {} · {}{}",
                        entry.path,
                        format_size_human(entry.size),
                        entry.status_label,
                        sec_text
                    );
                    return GraphNodeMeta {
                        kind_code: 0,
                        kind_label: "文件",
                        title: display_name,
                        subtitle,
                        detail_summary,
                        can_jump: true,
                    };
                }
                if let Some(f) = findings_map
                    .values()
                    .find(|f| f.resolved_file_id == Some(fid))
                {
                    let sub = f
                        .resolved_sector
                        .map(|s| format!("跨分区 · LBA #{s}"))
                        .unwrap_or_else(|| "跨分区文件".to_string());
                    return GraphNodeMeta {
                        kind_code: 0,
                        kind_label: "文件",
                        title: f.title.clone(),
                        subtitle: sub,
                        detail_summary: format!("{} · {}", f.title, f.reasoning),
                        can_jump: f.resolved_sector.is_some() || f.resolved_byte_offset.is_some(),
                    };
                }
            }
            GraphNodeMeta {
                kind_code: 0,
                kind_label: "文件",
                title: format!("文件 #{rest}"),
                subtitle: "当前分区外记录".to_string(),
                detail_summary: format!("文件节点 {trimmed}（当前激活分区树未包含此记录）"),
                can_jump: false,
            }
        }
        "bm" => {
            if let Ok(bid) = rest.parse::<u64>() {
                if let Some(bm) = bookmarks_map.get(&bid) {
                    let sha_p: String = bm.anchor.region_sha256.chars().take(12).collect();
                    let subtitle = format!(
                        "LBA #{} · 0x{:X}",
                        bm.anchor.start_sector, bm.anchor.byte_offset
                    );
                    let detail_summary = format!(
                        "LBA #{} (0x{:X}) · SHA-256 {}…{}",
                        bm.anchor.start_sector,
                        bm.anchor.byte_offset,
                        sha_p,
                        if bm.note.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", bm.note)
                        }
                    );
                    return GraphNodeMeta {
                        kind_code: 1,
                        kind_label: "书签",
                        title: bm.title.clone(),
                        subtitle,
                        detail_summary,
                        can_jump: true,
                    };
                }
            }
            GraphNodeMeta {
                kind_code: 1,
                kind_label: "书签",
                title: format!("书签 #{rest}"),
                subtitle: trimmed.to_string(),
                detail_summary: format!("扇区书签 {trimmed}"),
                can_jump: false,
            }
        }
        "finding" => {
            if let Ok(fid) = rest.parse::<u64>() {
                if let Some(f) = findings_map.get(&fid) {
                    return GraphNodeMeta {
                        kind_code: 2,
                        kind_label: "结论",
                        title: f.title.clone(),
                        subtitle: format!("{} · {}", f.status.display_label(), f.evidence_anchor),
                        detail_summary: format!(
                            "[{}] {} · {}",
                            f.status.display_label(),
                            f.category.as_str(),
                            f.reasoning
                        ),
                        can_jump: true,
                    };
                }
            }
            GraphNodeMeta {
                kind_code: 2,
                kind_label: "结论",
                title: format!("结论 #{rest}"),
                subtitle: trimmed.to_string(),
                detail_summary: format!("证据篮结论 {trimmed}"),
                can_jump: false,
            }
        }
        "carved" => {
            if let Ok(cid) = rest.parse::<u64>() {
                if let Ok(Some(hit)) = store.get_carved_hit_by_id(cid) {
                    return GraphNodeMeta {
                        kind_code: 3,
                        kind_label: "雕复",
                        title: format!("{} (#{})", hit.signature_kind, hit.id),
                        subtitle: format!("LBA #{} · 0x{:X}", hit.sector, hit.disk_offset),
                        detail_summary: format!(
                            "{} · {} · {} · {}",
                            hit.signature_kind,
                            format_size_human(hit.estimated_size),
                            hit.completeness,
                            hit.note
                        ),
                        can_jump: true,
                    };
                }
            }
            GraphNodeMeta {
                kind_code: 3,
                kind_label: "雕复",
                title: format!("雕复 #{rest}"),
                subtitle: trimmed.to_string(),
                detail_summary: format!("雕复命中 {trimmed}"),
                can_jump: false,
            }
        }
        "sector" | "lba" | "offset" => {
            let can_jump = parse_sector_from_node_id(trimmed, 512).is_some();
            GraphNodeMeta {
                kind_code: 4,
                kind_label: "扇区",
                title: trimmed.to_string(),
                subtitle: format!("物理锚点 {rest}"),
                detail_summary: format!("磁盘物理位置 {trimmed}"),
                can_jump,
            }
        }
        _ => GraphNodeMeta {
            kind_code: 4,
            kind_label: "线索",
            title: if rest.is_empty() {
                trimmed.to_string()
            } else {
                rest.to_string()
            },
            subtitle: trimmed.to_string(),
            detail_summary: trimmed.to_string(),
            can_jump: false,
        },
    }
}

pub(crate) fn build_evidence_graph_layout<F>(edges: &[EvidenceEdge], mut resolver: F) -> EvidenceGraphUiLayout
where
    F: FnMut(&str) -> GraphNodeMeta,
{
    if edges.is_empty() {
        return EvidenceGraphUiLayout {
            nodes: Vec::new(),
            segments: Vec::new(),
            arrows: Vec::new(),
            badges: Vec::new(),
            canvas_width: 640.0,
            canvas_height: 280.0,
        };
    }

    const NODE_W: f32 = 228.0;
    const NODE_H: f32 = 68.0;
    const COL_GAP: f32 = 156.0;
    const ROW_PITCH: f32 = 92.0;
    const PAD_X: f32 = 36.0;
    const PAD_Y: f32 = 20.0;
    const COMP_GAP_Y: f32 = 28.0;
    const BADGE_W: f32 = 76.0;
    const BADGE_H: f32 = 22.0;

    let mut all_nodes: Vec<String> = Vec::new();
    let mut node_idx_map: HashMap<String, usize> = HashMap::new();
    let mut intern_node = |id: &str| -> usize {
        if let Some(&idx) = node_idx_map.get(id) {
            return idx;
        }
        let idx = all_nodes.len();
        all_nodes.push(id.to_string());
        node_idx_map.insert(id.to_string(), idx);
        idx
    };

    let mut edge_endpoints: Vec<(usize, usize)> = Vec::with_capacity(edges.len());
    for e in edges {
        let u = intern_node(e.from_node.trim());
        let v = intern_node(e.to_node.trim());
        edge_endpoints.push((u, v));
    }

    let n_total = all_nodes.len();
    let mut undir_adj: Vec<Vec<usize>> = vec![Vec::new(); n_total];
    for &(u, v) in &edge_endpoints {
        if u != v {
            undir_adj[u].push(v);
            undir_adj[v].push(u);
        }
    }

    let mut visited = vec![false; n_total];
    struct Component {
        nodes: Vec<usize>,
        edge_indices: Vec<usize>,
        first_edge_idx: usize,
    }
    let mut components: Vec<Component> = Vec::new();
    let mut node_to_comp = vec![0usize; n_total];

    for start in 0..n_total {
        if visited[start] {
            continue;
        }
        let comp_id = components.len();
        let mut stack = vec![start];
        visited[start] = true;
        let mut c_nodes = Vec::new();
        while let Some(u) = stack.pop() {
            c_nodes.push(u);
            node_to_comp[u] = comp_id;
            for &w in &undir_adj[u] {
                if !visited[w] {
                    visited[w] = true;
                    stack.push(w);
                }
            }
        }
        c_nodes.sort_unstable();
        components.push(Component {
            nodes: c_nodes,
            edge_indices: Vec::new(),
            first_edge_idx: usize::MAX,
        });
    }

    for (ei, &(u, _)) in edge_endpoints.iter().enumerate() {
        let cid = node_to_comp[u];
        if components[cid].first_edge_idx == usize::MAX {
            components[cid].first_edge_idx = ei;
        }
        components[cid].edge_indices.push(ei);
    }

    components.sort_by(|a, b| {
        b.edge_indices
            .len()
            .cmp(&a.edge_indices.len())
            .then_with(|| b.nodes.len().cmp(&a.nodes.len()))
            .then_with(|| a.first_edge_idx.cmp(&b.first_edge_idx))
    });

    let mut out_nodes: Vec<GraphNodeUiItem> = Vec::with_capacity(n_total);
    let mut out_segments: Vec<GraphSegmentUiItem> = Vec::new();
    let mut out_arrows: Vec<GraphArrowUiItem> = Vec::with_capacity(edges.len());
    let mut out_badges: Vec<GraphEdgeBadgeUiItem> = Vec::with_capacity(edges.len());

    let mut placed_node_boxes: Vec<(f32, f32, f32, f32)> = Vec::with_capacity(n_total);
    let mut placed_badges: Vec<(f32, f32)> = Vec::with_capacity(edges.len());
    let mut cursor_y = PAD_Y;
    let mut max_canvas_x: f32 = 640.0;

    let push_h = |segments: &mut Vec<GraphSegmentUiItem>,
                  edge_id: i32,
                  from: &str,
                  to: &str,
                  tone: i32,
                  x1: f32,
                  x2: f32,
                  y: f32| {
        let lx = x1.min(x2);
        let rx = x1.max(x2);
        segments.push(GraphSegmentUiItem {
            edge_id,
            from_node: SharedString::from(from),
            to_node: SharedString::from(to),
            tone,
            x: lx,
            y: y - 1.0,
            w: (rx - lx).max(2.0),
            h: 2.0,
        });
    };
    let push_v = |segments: &mut Vec<GraphSegmentUiItem>,
                  edge_id: i32,
                  from: &str,
                  to: &str,
                  tone: i32,
                  x: f32,
                  y1: f32,
                  y2: f32| {
        let ty = y1.min(y2);
        let by = y1.max(y2);
        segments.push(GraphSegmentUiItem {
            edge_id,
            from_node: SharedString::from(from),
            to_node: SharedString::from(to),
            tone,
            x: x - 1.0,
            y: ty - 1.0,
            w: 2.0,
            h: (by - ty).max(0.0) + 2.0,
        });
    };

    for comp in &components {
        let k = comp.nodes.len();
        let mut local_of: HashMap<usize, usize> = HashMap::with_capacity(k);
        for (li, &gi) in comp.nodes.iter().enumerate() {
            local_of.insert(gi, li);
        }

        let mut dir_out: Vec<Vec<(usize, usize)>> = vec![Vec::new(); k];
        let mut raw_indeg = vec![0usize; k];
        for &ei in &comp.edge_indices {
            let (gu, gv) = edge_endpoints[ei];
            let lu = local_of[&gu];
            let lv = local_of[&gv];
            dir_out[lu].push((ei, lv));
            if lu != lv {
                raw_indeg[lv] += 1;
            }
        }

        // Cycle breaking via DFS back-edge detection (seed roots first for stable chains)
        let mut dfs_order: Vec<usize> = (0..k).filter(|&u| raw_indeg[u] == 0).collect();
        for u in 0..k {
            if raw_indeg[u] != 0 {
                dfs_order.push(u);
            }
        }
        let mut dfs_state = vec![0u8; k];
        let mut is_back: HashMap<usize, bool> = HashMap::with_capacity(comp.edge_indices.len());
        fn mark_back_edges(
            u: usize,
            dir_out: &[Vec<(usize, usize)>],
            state: &mut [u8],
            is_back: &mut HashMap<usize, bool>,
        ) {
            state[u] = 1;
            for &(ei, v) in &dir_out[u] {
                if u == v || state[v] == 1 {
                    is_back.insert(ei, true);
                } else {
                    is_back.entry(ei).or_insert(false);
                    if state[v] == 0 {
                        mark_back_edges(v, dir_out, state, is_back);
                    }
                }
            }
            state[u] = 2;
        }
        for root in dfs_order {
            if dfs_state[root] == 0 {
                mark_back_edges(root, &dir_out, &mut dfs_state, &mut is_back);
            }
        }

        // Longest-path column assignment on non-back edges
        let mut dag_out: Vec<Vec<usize>> = vec![Vec::new(); k];
        let mut dag_in: Vec<Vec<usize>> = vec![Vec::new(); k];
        let mut dag_indeg = vec![0usize; k];
        for &ei in &comp.edge_indices {
            if *is_back.get(&ei).unwrap_or(&false) {
                continue;
            }
            let (gu, gv) = edge_endpoints[ei];
            let lu = local_of[&gu];
            let lv = local_of[&gv];
            dag_out[lu].push(lv);
            dag_in[lv].push(lu);
            dag_indeg[lv] += 1;
        }

        let mut queue: Vec<usize> = (0..k).filter(|&u| dag_indeg[u] == 0).collect();
        let mut q_head = 0usize;
        let mut col = vec![0usize; k];
        while q_head < queue.len() {
            let u = queue[q_head];
            q_head += 1;
            for &v in &dag_out[u] {
                if col[v] < col[u] + 1 {
                    col[v] = col[u] + 1;
                }
                dag_indeg[v] = dag_indeg[v].saturating_sub(1);
                if dag_indeg[v] == 0 {
                    queue.push(v);
                }
            }
        }
        // Pull pure sources rightward to stay close to their earliest target column
        for u in 0..k {
            if dag_in[u].is_empty() && !dag_out[u].is_empty() {
                if let Some(min_succ) = dag_out[u].iter().map(|&v| col[v]).min() {
                    col[u] = min_succ.saturating_sub(1);
                }
            }
        }
        let min_c = *col.iter().min().unwrap_or(&0);
        for c in &mut col {
            *c -= min_c;
        }
        let max_c = *col.iter().max().unwrap_or(&0);

        // Group columns and minimize crossings with 2 barycenter sweeps
        let mut cols: Vec<Vec<usize>> = vec![Vec::new(); max_c + 1];
        for (lu, &c) in col.iter().enumerate() {
            cols[c].push(lu);
        }
        let mut row_rank = vec![0usize; k];
        let refresh_ranks = |cols: &[Vec<usize>], ranks: &mut [usize]| {
            for col_nodes in cols {
                for (r, &lu) in col_nodes.iter().enumerate() {
                    ranks[lu] = r;
                }
            }
        };
        refresh_ranks(&cols, &mut row_rank);

        let mut prev_neighbors: Vec<Vec<usize>> = vec![Vec::new(); k];
        let mut next_neighbors: Vec<Vec<usize>> = vec![Vec::new(); k];
        for &ei in &comp.edge_indices {
            let (gu, gv) = edge_endpoints[ei];
            let lu = local_of[&gu];
            let lv = local_of[&gv];
            if col[lu] < col[lv] {
                prev_neighbors[lv].push(lu);
                next_neighbors[lu].push(lv);
            } else if col[lv] < col[lu] {
                prev_neighbors[lu].push(lv);
                next_neighbors[lv].push(lu);
            }
        }
        for _sweep in 0..2 {
            for c in 1..=max_c {
                cols[c].sort_by(|&a, &b| {
                    let avg = |u: usize| -> f32 {
                        let ns: Vec<usize> = prev_neighbors[u]
                            .iter()
                            .copied()
                            .filter(|&p| col[p] < c)
                            .collect();
                        if ns.is_empty() {
                            row_rank[u] as f32 + 1000.0
                        } else {
                            ns.iter().map(|&p| row_rank[p] as f32).sum::<f32>() / ns.len() as f32
                        }
                    };
                    avg(a)
                        .partial_cmp(&avg(b))
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.cmp(&b))
                });
                refresh_ranks(&cols, &mut row_rank);
            }
            for c in (0..max_c).rev() {
                cols[c].sort_by(|&a, &b| {
                    let avg = |u: usize| -> f32 {
                        let ns: Vec<usize> = next_neighbors[u]
                            .iter()
                            .copied()
                            .filter(|&n| col[n] > c)
                            .collect();
                        if ns.is_empty() {
                            row_rank[u] as f32 + 1000.0
                        } else {
                            ns.iter().map(|&n| row_rank[n] as f32).sum::<f32>() / ns.len() as f32
                        }
                    };
                    avg(a)
                        .partial_cmp(&avg(b))
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.cmp(&b))
                });
                refresh_ranks(&cols, &mut row_rank);
            }
        }

        // Compute node coordinates (shorter columns vertically centered)
        let max_rows = cols.iter().map(|c| c.len()).max().unwrap_or(1);
        let comp_body_h = (max_rows.saturating_sub(1) as f32) * ROW_PITCH + NODE_H;
        let mut pos = vec![(0.0f32, 0.0f32); k];
        for (c, col_nodes) in cols.iter().enumerate() {
            let m = col_nodes.len();
            let col_h = (m.saturating_sub(1) as f32) * ROW_PITCH + NODE_H;
            let top_off = (comp_body_h - col_h) * 0.5;
            let nx = PAD_X + (c as f32) * (NODE_W + COL_GAP);
            for (r, &lu) in col_nodes.iter().enumerate() {
                let ny = cursor_y + top_off + (r as f32) * ROW_PITCH;
                pos[lu] = (nx, ny);
                max_canvas_x = max_canvas_x.max(nx + NODE_W + PAD_X);
                placed_node_boxes.push((nx, ny, NODE_W, NODE_H));
            }
        }
        let mut comp_bottom_y = cursor_y + comp_body_h;

        // Assign port offsets per node side ordered by opposite endpoint y
        let mut right_ports: Vec<Vec<(usize, f32)>> = vec![Vec::new(); k];
        let mut left_ports: Vec<Vec<(usize, f32)>> = vec![Vec::new(); k];
        let mut adj_gap_edges: Vec<Vec<usize>> = vec![Vec::new(); max_c.max(1)];
        let mut bypass_edges: Vec<usize> = Vec::new();
        let mut fan_in_cnt = vec![0usize; k];
        let mut fan_out_cnt = vec![0usize; k];

        for &ei in &comp.edge_indices {
            let (gu, gv) = edge_endpoints[ei];
            let lu = local_of[&gu];
            let lv = local_of[&gv];
            right_ports[lu].push((ei, pos[lv].1));
            left_ports[lv].push((ei, pos[lu].1));
            if !*is_back.get(&ei).unwrap_or(&false) && col[lv] == col[lu] + 1 {
                adj_gap_edges[col[lu]].push(ei);
                fan_out_cnt[lu] += 1;
                fan_in_cnt[lv] += 1;
            } else {
                bypass_edges.push(ei);
            }
        }

        let mut port_sy = vec![0.0f32; edges.len()];
        let mut port_ty = vec![0.0f32; edges.len()];
        let calc_port_off = |idx: usize, len: usize| -> f32 {
            if len <= 1 {
                0.0
            } else {
                ((idx as f32 - (len as f32 - 1.0) * 0.5) * 14.0).clamp(-20.0, 20.0)
            }
        };
        for lu in 0..k {
            right_ports[lu].sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.cmp(&b.0))
            });
            let len = right_ports[lu].len();
            for (idx, &(ei, _)) in right_ports[lu].iter().enumerate() {
                port_sy[ei] = pos[lu].1 + NODE_H * 0.5 + calc_port_off(idx, len);
            }
        }
        for lv in 0..k {
            left_ports[lv].sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.cmp(&b.0))
            });
            let len = left_ports[lv].len();
            for (idx, &(ei, _)) in left_ports[lv].iter().enumerate() {
                port_ty[ei] = pos[lv].1 + NODE_H * 0.5 + calc_port_off(idx, len);
            }
        }

        let place_badge = |ideal_cx: f32,
                           ideal_cy: f32,
                           min_x: f32,
                           max_x: f32,
                           placed_badges: &mut Vec<(f32, f32)>,
                           node_boxes: &[(f32, f32, f32, f32)]|
         -> (f32, f32) {
            let eff_max_x = max_x.max(min_x);
            let base_x = (ideal_cx - BADGE_W * 0.5).clamp(min_x, eff_max_x);
            let base_y = (ideal_cy - BADGE_H * 0.5).max(4.0);
            let overlaps = |bx: f32, by: f32| -> bool {
                for &(px, py) in placed_badges.iter() {
                    if bx < px + BADGE_W + 4.0
                        && bx + BADGE_W + 4.0 > px
                        && by < py + BADGE_H + 4.0
                        && by + BADGE_H + 4.0 > py
                    {
                        return true;
                    }
                }
                for &(nx, ny, nw, nh) in node_boxes {
                    if bx < nx + nw + 2.0
                        && bx + BADGE_W + 2.0 > nx
                        && by < ny + nh + 2.0
                        && by + BADGE_H + 2.0 > ny
                    {
                        return true;
                    }
                }
                false
            };

            let y_offs = [0.0f32, -26.0, 26.0, -52.0, 52.0, -78.0, 78.0, 104.0];
            let x_offs = [0.0f32, -16.0, 16.0, -32.0, 32.0];
            let mut chosen = (base_x, base_y);
            'outer: for dy in y_offs {
                for dx in x_offs {
                    let cx = (base_x + dx).clamp(min_x, eff_max_x);
                    let cy = (base_y + dy).max(4.0);
                    if !overlaps(cx, cy) {
                        chosen = (cx, cy);
                        break 'outer;
                    }
                }
            }
            placed_badges.push(chosen);
            chosen
        };

        // Route adjacent forward edges cleanly
        for gap_edges in &mut adj_gap_edges {
            gap_edges.sort_by(|&a, &b| {
                let min_a = port_sy[a].min(port_ty[a]);
                let min_b = port_sy[b].min(port_ty[b]);
                min_a
                    .partial_cmp(&min_b)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.cmp(&b))
            });
            let gap_count = gap_edges.len();
            for (rank, &ei) in gap_edges.iter().enumerate() {
                let edge = &edges[ei];
                let (gu, gv) = edge_endpoints[ei];
                let lu = local_of[&gu];
                let lv = local_of[&gv];
                let (tone, rel_label) = causal_kind_visuals(edge.kind);
                let sx = pos[lu].0 + NODE_W;
                let tx = pos[lv].0;
                let sy = port_sy[ei];
                let ty = port_ty[ei];
                let gap_end = tx - 8.0;

                let mut bend_x = if fan_in_cnt[lv] > 1 && fan_out_cnt[lu] <= 1 {
                    gap_end - 22.0 - (rank as f32) * 8.0
                } else if fan_out_cnt[lu] > 1 && fan_in_cnt[lv] <= 1 {
                    sx + 22.0 + (rank as f32) * 8.0
                } else {
                    let spread = (rank as f32 - (gap_count as f32 - 1.0) * 0.5) * 10.0;
                    (sx + gap_end) * 0.5 + spread
                };
                bend_x = bend_x.clamp(sx + 12.0, (gap_end - 12.0).max(sx + 12.0));

                push_h(
                    &mut out_segments,
                    edge.id as i32,
                    &edge.from_node,
                    &edge.to_node,
                    tone,
                    sx,
                    bend_x,
                    sy,
                );
                if (sy - ty).abs() > 0.5 {
                    push_v(
                        &mut out_segments,
                        edge.id as i32,
                        &edge.from_node,
                        &edge.to_node,
                        tone,
                        bend_x,
                        sy,
                        ty,
                    );
                }
                push_h(
                    &mut out_segments,
                    edge.id as i32,
                    &edge.from_node,
                    &edge.to_node,
                    tone,
                    bend_x,
                    gap_end,
                    ty,
                );

                out_arrows.push(GraphArrowUiItem {
                    edge_id: edge.id as i32,
                    from_node: SharedString::from(&edge.from_node),
                    to_node: SharedString::from(&edge.to_node),
                    tone,
                    x: gap_end,
                    y: ty - 5.0,
                });

                let left_len = bend_x - sx;
                let right_len = gap_end - bend_x;
                let (ideal_cx, ideal_cy, min_bx, max_bx) = if left_len >= right_len {
                    (
                        (sx + bend_x) * 0.5,
                        sy,
                        sx + 4.0,
                        (bend_x - BADGE_W - 4.0).max(sx + 4.0),
                    )
                } else {
                    (
                        (bend_x + gap_end) * 0.5,
                        ty,
                        bend_x + 4.0,
                        (gap_end - BADGE_W - 4.0).max(bend_x + 4.0),
                    )
                };
                let (bx, by) = place_badge(
                    ideal_cx,
                    ideal_cy,
                    min_bx,
                    max_bx,
                    &mut placed_badges,
                    &placed_node_boxes,
                );
                comp_bottom_y = comp_bottom_y.max(by + BADGE_H + 6.0);

                out_badges.push(GraphEdgeBadgeUiItem {
                    edge_id: edge.id as i32,
                    from_node: SharedString::from(&edge.from_node),
                    to_node: SharedString::from(&edge.to_node),
                    tone,
                    label: SharedString::from(rel_label),
                    header_text: SharedString::from(format!(
                        "关联 #{} · {} ─[{}]→ {}",
                        edge.id, edge.from_node, rel_label, edge.to_node
                    )),
                    rationale: SharedString::from(if edge.rationale.trim().is_empty() {
                        format!("{:?} · {}", edge.kind, edge.created_at_utc)
                    } else {
                        edge.rationale.clone()
                    }),
                    x: bx,
                    y: by,
                });
            }
        }

        // Route skip-column, backward, and self-loop edges along dedicated bottom bypass lanes
        let bypass_base_y = comp_bottom_y.max(cursor_y + comp_body_h) + 24.0;
        for (lane_idx, &ei) in bypass_edges.iter().enumerate() {
            let edge = &edges[ei];
            let (gu, gv) = edge_endpoints[ei];
            let lu = local_of[&gu];
            let lv = local_of[&gv];
            let (tone, rel_label) = causal_kind_visuals(edge.kind);

            let lane_y = bypass_base_y + (lane_idx as f32) * 30.0;
            let sx = pos[lu].0 + NODE_W;
            let sy = port_sy[ei];
            let tx = pos[lv].0;
            let ty = port_ty[ei];
            let lane_bump = ((lane_idx % 4) as f32) * 6.0;
            let exit_x = sx + 16.0 + lane_bump;
            let entry_x = (tx - 20.0 - lane_bump).max(6.0);
            let gap_end = tx - 8.0;

            push_h(
                &mut out_segments,
                edge.id as i32,
                &edge.from_node,
                &edge.to_node,
                tone,
                sx,
                exit_x,
                sy,
            );
            push_v(
                &mut out_segments,
                edge.id as i32,
                &edge.from_node,
                &edge.to_node,
                tone,
                exit_x,
                sy,
                lane_y,
            );
            push_h(
                &mut out_segments,
                edge.id as i32,
                &edge.from_node,
                &edge.to_node,
                tone,
                exit_x,
                entry_x,
                lane_y,
            );
            push_v(
                &mut out_segments,
                edge.id as i32,
                &edge.from_node,
                &edge.to_node,
                tone,
                entry_x,
                lane_y,
                ty,
            );
            push_h(
                &mut out_segments,
                edge.id as i32,
                &edge.from_node,
                &edge.to_node,
                tone,
                entry_x,
                gap_end,
                ty,
            );

            out_arrows.push(GraphArrowUiItem {
                edge_id: edge.id as i32,
                from_node: SharedString::from(&edge.from_node),
                to_node: SharedString::from(&edge.to_node),
                tone,
                x: gap_end,
                y: ty - 5.0,
            });

            max_canvas_x = max_canvas_x.max(exit_x + PAD_X);
            let span_min = exit_x.min(entry_x) + 4.0;
            let span_max = (exit_x.max(entry_x) - BADGE_W - 4.0).max(span_min);
            let (bx, by) = place_badge(
                (exit_x + entry_x) * 0.5,
                lane_y,
                span_min,
                span_max,
                &mut placed_badges,
                &placed_node_boxes,
            );
            comp_bottom_y = comp_bottom_y.max(lane_y + 20.0).max(by + BADGE_H + 8.0);

            out_badges.push(GraphEdgeBadgeUiItem {
                edge_id: edge.id as i32,
                from_node: SharedString::from(&edge.from_node),
                to_node: SharedString::from(&edge.to_node),
                tone,
                label: SharedString::from(rel_label),
                header_text: SharedString::from(format!(
                    "关联 #{} · {} ─[{}]→ {}",
                    edge.id, edge.from_node, rel_label, edge.to_node
                )),
                rationale: SharedString::from(if edge.rationale.trim().is_empty() {
                    format!("{:?} · {}", edge.kind, edge.created_at_utc)
                } else {
                    edge.rationale.clone()
                }),
                x: bx,
                y: by,
            });
        }

        // Emit styled node cards
        for (lu, &gi) in comp.nodes.iter().enumerate() {
            let nid = &all_nodes[gi];
            let meta = resolver(nid);
            let (nx, ny) = pos[lu];
            out_nodes.push(GraphNodeUiItem {
                node_id: SharedString::from(nid.as_str()),
                kind_code: meta.kind_code,
                kind_label: SharedString::from(meta.kind_label),
                title: SharedString::from(meta.title),
                subtitle: SharedString::from(meta.subtitle),
                detail_summary: SharedString::from(meta.detail_summary),
                can_jump: meta.can_jump,
                x: nx,
                y: ny,
                w: NODE_W,
                h: NODE_H,
            });
        }

        cursor_y = comp_bottom_y + COMP_GAP_Y;
    }

    let canvas_height = (cursor_y - COMP_GAP_Y + PAD_Y).max(240.0);
    EvidenceGraphUiLayout {
        nodes: out_nodes,
        segments: out_segments,
        arrows: out_arrows,
        badges: out_badges,
        canvas_width: max_canvas_x.max(640.0),
        canvas_height,
    }
}

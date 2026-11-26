//! Pure-Rust 可扩展规则引擎（TOML + 纯 Rust YARA 编译）与六大高精度校验器 + PII 脱敏引擎

use crate::strings_ioc::{is_noise_namespace_url, is_valid_bank_card};
use crate::types::{IocHitRecord, IocScope};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use arc_swap::ArcSwap;
use base64::{engine::general_purpose::URL_SAFE, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::NaiveDate;
use regex::bytes::{Regex as BytesRegex, RegexSet as BytesRegexSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

/// PII / 内网地址脱敏模式（供 MCP 与报告导出共用）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    Masked,
    Hashed,
    Raw,
}

impl Default for RedactionMode {
    fn default() -> Self {
        Self::Masked
    }
}

/// TOML 自定义规则配置
#[derive(Debug, Clone, Deserialize)]
struct TomlRuleFile {
    #[serde(default)]
    rules: Vec<TomlRuleDef>,
}

#[derive(Debug, Clone, Deserialize)]
struct TomlRuleDef {
    id: String,
    category: String,
    pattern: String,
    #[serde(default)]
    case_insensitive: bool,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    min_entropy: Option<f64>,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Clone)]
struct CompiledTomlRule {
    id: String,
    category: String,
    scope: IocScope,
    min_entropy: f64,
    note: String,
    regex: BytesRegex,
}

// ============================================================================
// Pure-Rust YARA Parser & Compiler (over AhoCorasick + regex::bytes::RegexSet)
// ============================================================================

#[derive(Debug, Clone)]
enum YaraMatcherKind {
    AcExact(usize),
    AcNocase(usize),
    Regex(usize),
}

#[derive(Debug, Clone)]
struct YaraStringDef {
    var_name: String,
    fullword: bool,
    matchers: Vec<YaraMatcherKind>,
}

#[derive(Debug, Clone)]
enum YaraExpr {
    Bool(bool),
    Int(u64),
    Filesize,
    VarBool(String),
    VarCount(String),
    VarOffset(String, usize),
    OfThem { min_required: Option<usize>, all: bool, none: bool },
    OfList { vars: Vec<String>, min_required: Option<usize>, all: bool, none: bool },
    Not(Box<YaraExpr>),
    And(Box<YaraExpr>, Box<YaraExpr>),
    Or(Box<YaraExpr>, Box<YaraExpr>),
    Cmp(YaraCmpOp, Box<YaraExpr>, Box<YaraExpr>),
}

#[derive(Debug, Clone, Copy)]
enum YaraCmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Debug, Clone)]
struct CompiledYaraRule {
    name: String,
    meta: HashMap<String, String>,
    strings: Vec<YaraStringDef>,
    condition: YaraExpr,
}

/// 规则包：支持通过 `arc_swap::ArcSwap` 实现无锁热切换
#[derive(Debug)]
pub struct RulesBundle {
    pub version: u64,
    toml_rules: Vec<CompiledTomlRule>,
    toml_regex_set: Option<BytesRegexSet>,
    yara_rules: Vec<CompiledYaraRule>,
    yara_ac_exact: Option<AhoCorasick>,
    yara_ac_nocase: Option<AhoCorasick>,
    yara_regexes: Vec<BytesRegex>,
    yara_regex_set: Option<BytesRegexSet>,
}

impl Default for RulesBundle {
    fn default() -> Self {
        Self {
            version: 1,
            toml_rules: Vec::new(),
            toml_regex_set: None,
            yara_rules: Vec::new(),
            yara_ac_exact: None,
            yara_ac_nocase: None,
            yara_regexes: Vec::new(),
            yara_regex_set: None,
        }
    }
}

/// 支持无锁热加载的规则引擎包装器
#[derive(Debug)]
pub struct RulesEngine {
    bundle: ArcSwap<RulesBundle>,
    toml_source: ArcSwap<String>,
    yara_source: ArcSwap<String>,
}

impl Default for RulesEngine {
    fn default() -> Self {
        Self::new_default()
    }
}

impl RulesEngine {
    /// 创建内置六大高精度校验器的默认规则引擎
    pub fn new_default() -> Self {
        Self {
            bundle: ArcSwap::from_pointee(RulesBundle::default()),
            toml_source: ArcSwap::from_pointee(String::new()),
            yara_source: ArcSwap::from_pointee(String::new()),
        }
    }

    pub fn version(&self) -> u64 {
        self.bundle.load().version
    }

    pub fn snapshot(&self) -> Arc<RulesBundle> {
        self.bundle.load_full()
    }

    /// 无锁热加载 TOML 自定义规则（保留当前已加载的 YARA 规则）
    pub fn reload_toml(&self, toml_src: &str) -> Result<(), String> {
        let cur_yara = self.yara_source.load_full();
        let next_ver = self.bundle.load().version + 1;
        let compiled = RulesBundle::compile(next_ver, toml_src, &cur_yara)?;
        self.toml_source.store(Arc::new(toml_src.to_string()));
        self.bundle.store(Arc::new(compiled));
        Ok(())
    }

    /// 无锁热加载纯 Rust YARA 规则（保留当前已加载的 TOML 规则）
    pub fn reload_yara(&self, yara_src: &str) -> Result<(), String> {
        let cur_toml = self.toml_source.load_full();
        let next_ver = self.bundle.load().version + 1;
        let compiled = RulesBundle::compile(next_ver, &cur_toml, yara_src)?;
        self.yara_source.store(Arc::new(yara_src.to_string()));
        self.bundle.store(Arc::new(compiled));
        Ok(())
    }

    /// 扫描字节切片并返回经过确定性校验的 `IocHitRecord`
    pub fn scan_bytes(
        &self,
        data: &[u8],
        file_id: Option<usize>,
        base_disk_offset: Option<u64>,
    ) -> Vec<IocHitRecord> {
        self.bundle
            .load()
            .scan_bytes_with_context(data, file_id, base_disk_offset)
    }
}

impl RulesBundle {
    pub fn compile(version: u64, toml_src: &str, yara_src: &str) -> Result<Self, String> {
        let mut bundle = Self {
            version,
            ..Default::default()
        };
        if !toml_src.trim().is_empty() {
            let parsed: TomlRuleFile =
                toml::from_str(toml_src).map_err(|e| format!("TOML 规则解析失败: {e}"))?;
            let mut patterns = Vec::with_capacity(parsed.rules.len());
            for def in parsed.rules {
                let pat = if def.case_insensitive {
                    format!("(?i-u){}", def.pattern)
                } else {
                    format!("(?-u){}", def.pattern)
                };
                let regex = BytesRegex::new(&pat)
                    .map_err(|e| format!("TOML 规则 `{}` 正则无效: {e}", def.id))?;
                let scope = match def.scope.as_deref() {
                    Some("PublicRoutable") => IocScope::PublicRoutable,
                    Some("PrivateOrReserved") => IocScope::PrivateOrReserved,
                    Some("LocalArtifact") => IocScope::LocalArtifact,
                    _ => IocScope::Unknown,
                };
                patterns.push(pat);
                bundle.toml_rules.push(CompiledTomlRule {
                    id: def.id,
                    category: def.category,
                    scope,
                    min_entropy: def.min_entropy.unwrap_or(0.0),
                    note: def.note,
                    regex,
                });
            }
            if !patterns.is_empty() {
                bundle.toml_regex_set = Some(
                    BytesRegexSet::new(&patterns)
                        .map_err(|e| format!("TOML RegexSet 编译失败: {e}"))?,
                );
            }
        }

        if !yara_src.trim().is_empty() {
            let compiled_yara = compile_yara_ruleset(yara_src)?;
            bundle.yara_rules = compiled_yara.rules;
            if !compiled_yara.ac_exact_patterns.is_empty() {
                bundle.yara_ac_exact = Some(
                    AhoCorasickBuilder::new()
                        .match_kind(MatchKind::Standard)
                        .build(&compiled_yara.ac_exact_patterns)
                        .map_err(|e| format!("YARA AhoCorasick 构建失败: {e}"))?,
                );
            }
            if !compiled_yara.ac_nocase_patterns.is_empty() {
                bundle.yara_ac_nocase = Some(
                    AhoCorasickBuilder::new()
                        .ascii_case_insensitive(true)
                        .match_kind(MatchKind::Standard)
                        .build(&compiled_yara.ac_nocase_patterns)
                        .map_err(|e| format!("YARA nocase AhoCorasick 构建失败: {e}"))?,
                );
            }
            if !compiled_yara.regex_patterns.is_empty() {
                bundle.yara_regex_set = Some(
                    BytesRegexSet::new(&compiled_yara.regex_patterns)
                        .map_err(|e| format!("YARA RegexSet 编译失败: {e}"))?,
                );
                bundle.yara_regexes = compiled_yara.regex_compiled;
            }
        }
        Ok(bundle)
    }

    /// 兼容 Wave 1 骨架签名：扫描原始字节切片
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<IocHitRecord> {
        self.scan_bytes_with_context(data, None, None)
    }

    /// 扫描原始字节切片（包含六大确定性校验器 + UTF-16LE 窗口扫描 + TOML 规则 + YARA 规则）
    pub fn scan_bytes_with_context(
        &self,
        data: &[u8],
        file_id: Option<usize>,
        base_disk_offset: Option<u64>,
    ) -> Vec<IocHitRecord> {
        let mut out = Vec::new();
        let mut seen: HashSet<(String, String, u64)> = HashSet::new();

        let mut push_hit = |category: &str,
                            value: String,
                            scope: IocScope,
                            rule_id: Option<String>,
                            file_offset: u64,
                            validator_note: String| {
            let key = (category.to_string(), value.clone(), file_offset);
            if !seen.insert(key) {
                return;
            }
            let value_sha256 = sha256_hex(value.as_bytes());
            let disk_offset = base_disk_offset.map(|b| b.saturating_add(file_offset));
            let id = (out.len() + 1) as u64;
            out.push(IocHitRecord {
                id,
                source_id: String::new(),
                file_id,
                category: category.to_string(),
                value,
                value_sha256,
                scope,
                rule_id,
                file_offset,
                disk_offset,
                validator_note,
            });
        };

        // 1. 直接对原始字节中的 ASCII/UTF-8 连续可见块运行六大确定性校验器（精确偏移保真）
        for (chunk_start, text_chunk) in extract_ascii_utf8_chunks(data) {
            run_builtin_validators(text_chunk, chunk_start as u64, 1, &mut push_hit);
        }

        // 2. 对 UTF-16LE 编码 ASCII 片段运行六大确定性校验器（映射回双字节原始偏移）
        for (chunk_start, utf16_text) in extract_utf16le_ascii_chunks(data) {
            run_builtin_validators(&utf16_text, chunk_start as u64, 2, &mut push_hit);
        }

        // 3. TOML 自定义正则规则
        if let Some(ref set) = self.toml_regex_set {
            let matched = set.matches(data);
            for rule_idx in matched.iter() {
                let rule = &self.toml_rules[rule_idx];
                for m in rule.regex.find_iter(data) {
                    if rule.min_entropy > 0.0 && shannon_entropy(m.as_bytes()) < rule.min_entropy {
                        continue;
                    }
                    let val = String::from_utf8_lossy(m.as_bytes()).to_string();
                    let note = if rule.note.is_empty() {
                        format!("TOML rule {}", rule.id)
                    } else {
                        rule.note.clone()
                    };
                    push_hit(
                        &rule.category,
                        val,
                        rule.scope,
                        Some(format!("toml.{}", rule.id)),
                        m.start() as u64,
                        note,
                    );
                }
            }
        }

        // 4. 纯 Rust YARA 规则评估
        if !self.yara_rules.is_empty() {
            self.evaluate_yara(data, &mut push_hit);
        }

        out.sort_by_key(|h| (h.file_offset, h.id));
        for (idx, h) in out.iter_mut().enumerate() {
            h.id = (idx + 1) as u64;
        }
        out
    }

    fn evaluate_yara<F>(&self, data: &[u8], push_hit: &mut F)
    where
        F: FnMut(&str, String, IocScope, Option<String>, u64, String),
    {
        let mut ac_exact_hits: HashMap<usize, Vec<(u64, usize)>> = HashMap::new();
        if let Some(ref ac) = self.yara_ac_exact {
            for m in ac.find_overlapping_iter(data) {
                ac_exact_hits
                    .entry(m.pattern().as_usize())
                    .or_default()
                    .push((m.start() as u64, m.end() - m.start()));
            }
        }

        let mut ac_nocase_hits: HashMap<usize, Vec<(u64, usize)>> = HashMap::new();
        if let Some(ref ac) = self.yara_ac_nocase {
            for m in ac.find_overlapping_iter(data) {
                ac_nocase_hits
                    .entry(m.pattern().as_usize())
                    .or_default()
                    .push((m.start() as u64, m.end() - m.start()));
            }
        }

        let mut regex_hits: HashMap<usize, Vec<(u64, usize)>> = HashMap::new();
        if let Some(ref set) = self.yara_regex_set {
            for idx in set.matches(data).iter() {
                let re = &self.yara_regexes[idx];
                let list = regex_hits.entry(idx).or_default();
                for m in re.find_iter(data) {
                    list.push((m.start() as u64, m.end() - m.start()));
                }
            }
        }

        for rule in &self.yara_rules {
            let mut var_offsets: HashMap<String, Vec<u64>> = HashMap::new();
            let mut earliest: Option<(u64, usize, String)> = None;
            for sdef in &rule.strings {
                let mut offsets = Vec::new();
                for mkind in &sdef.matchers {
                    let raw_list = match mkind {
                        YaraMatcherKind::AcExact(idx) => ac_exact_hits.get(idx),
                        YaraMatcherKind::AcNocase(idx) => ac_nocase_hits.get(idx),
                        YaraMatcherKind::Regex(idx) => regex_hits.get(idx),
                    };
                    if let Some(list) = raw_list {
                        for &(off, len) in list {
                            let ok_fw = if sdef.fullword {
                                is_fullword_match(data, off as usize, len)
                            } else {
                                true
                            };
                            if ok_fw {
                                offsets.push(off);
                                if earliest.as_ref().map(|e| off < e.0).unwrap_or(true) {
                                    let preview = &data[off as usize..(off as usize + len).min(data.len())];
                                    let preview_s = String::from_utf8_lossy(preview).to_string();
                                    earliest = Some((off, len, preview_s));
                                }
                            }
                        }
                    }
                }
                offsets.sort_unstable();
                offsets.dedup();
                var_offsets.insert(sdef.var_name.clone(), offsets);
            }

            if eval_yara_condition(&rule.condition, data.len() as u64, &rule.strings, &var_offsets) {
                let (off, _len, val) = earliest.unwrap_or((0, 0, rule.name.clone()));
                let category = rule
                    .meta
                    .get("category")
                    .cloned()
                    .unwrap_or_else(|| "YARA".to_string());
                let scope = match rule.meta.get("scope").map(|s| s.as_str()) {
                    Some("PublicRoutable") => IocScope::PublicRoutable,
                    Some("PrivateOrReserved") => IocScope::PrivateOrReserved,
                    _ => IocScope::LocalArtifact,
                };
                let desc = rule
                    .meta
                    .get("description")
                    .cloned()
                    .unwrap_or_else(|| format!("YARA rule `{}` matched", rule.name));
                push_hit(
                    &category,
                    val,
                    scope,
                    Some(format!("yara.{}", rule.name)),
                    off,
                    desc,
                );
            }
        }
    }
}

fn is_fullword_match(data: &[u8], start: usize, len: usize) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let prev_ok = start == 0 || !is_word(data[start - 1]);
    let end = start + len;
    let next_ok = end >= data.len() || !is_word(data[end]);
    prev_ok && next_ok
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// 计算字节切片的香农信息熵（bits/byte，范围 0.0..=8.0）
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Defang 危险 URL / 域名，防止 Markdown 或 AI 上下文直接渲染为可点击外链
pub fn defang_url(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    let (scheme_defanged, rest) = if lower.starts_with("https://") {
        ("hxxps://", &url[8..])
    } else if lower.starts_with("http://") {
        ("hxxp://", &url[7..])
    } else if lower.starts_with("ftp://") {
        ("fxp://", &url[6..])
    } else {
        ("", url)
    };
    if let Some(slash_idx) = rest.find(['/', '?', '#']) {
        let host = &rest[..slash_idx];
        let tail = &rest[slash_idx..];
        format!("{scheme_defanged}{}{tail}", host.replace('.', "[.]"))
    } else {
        format!("{scheme_defanged}{}", rest.replace('.', "[.]"))
    }
}

// ============================================================================
// Six Deterministic High-Precision Validators
// ============================================================================

/// 校验中国大陆 18 位身份证号：行政区划前2位 + `chrono::NaiveDate` 历法合法性 + ISO 7064 Mod 11-2 校验码
pub fn is_valid_cn_national_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 18 {
        return false;
    }
    if !b[..17].iter().all(|x| x.is_ascii_digit()) {
        return false;
    }
    let last = b[17].to_ascii_uppercase();
    if !last.is_ascii_digit() && last != b'X' {
        return false;
    }
    const VALID_PROVINCES: &[&str] = &[
        "11", "12", "13", "14", "15", "21", "22", "23", "31", "32", "33", "34", "35", "36", "37",
        "41", "42", "43", "44", "45", "46", "50", "51", "52", "53", "54", "61", "62", "63", "64",
        "65", "71", "81", "82", "91",
    ];
    if !VALID_PROVINCES.contains(&&id[0..2]) {
        return false;
    }
    let year: i32 = match id[6..10].parse() {
        Ok(y) if (1900..=2099).contains(&y) => y,
        _ => return false,
    };
    let month: u32 = match id[10..12].parse() {
        Ok(m) => m,
        _ => return false,
    };
    let day: u32 = match id[12..14].parse() {
        Ok(d) => d,
        _ => return false,
    };
    if NaiveDate::from_ymd_opt(year, month, day).is_none() {
        return false;
    }
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK_CODES: [u8; 11] = [b'1', b'0', b'X', b'9', b'8', b'7', b'6', b'5', b'4', b'3', b'2'];
    let sum: u32 = b[..17]
        .iter()
        .enumerate()
        .map(|(i, &ch)| (ch - b'0') as u32 * WEIGHTS[i])
        .sum();
    CHECK_CODES[(sum % 11) as usize] == last
}

pub fn classify_ipv4_scope(ip: Ipv4Addr) -> IocScope {
    let o = ip.octets();
    let is_private_or_reserved = o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] >= 224;
    if is_private_or_reserved {
        IocScope::PrivateOrReserved
    } else {
        IocScope::PublicRoutable
    }
}

pub fn classify_ipv6_scope(ip: Ipv6Addr) -> IocScope {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
    {
        IocScope::PrivateOrReserved
    } else {
        IocScope::PublicRoutable
    }
}

fn classify_url_scope(url: &str) -> IocScope {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("ftp://"))
        .unwrap_or(&lower);
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host.ends_with(".corp")
    {
        return IocScope::PrivateOrReserved;
    }
    if let Ok(v4) = Ipv4Addr::from_str(host) {
        return classify_ipv4_scope(v4);
    }
    if let Ok(v6) = Ipv6Addr::from_str(host) {
        return classify_ipv6_scope(v6);
    }
    IocScope::PublicRoutable
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = vec![0u8; 0];
    for ch in s.bytes() {
        let val = ALPHABET.iter().position(|&x| x == ch)? as u32;
        let mut carry = val;
        for b in bytes.iter_mut().rev() {
            let acc = (*b as u32) * 58 + carry;
            *b = (acc & 0xFF) as u8;
            carry = acc >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; leading_zeros];
    out.extend_from_slice(&bytes);
    Some(out)
}

fn verify_base58check(s: &str, expected_versions: &[u8]) -> Option<u8> {
    let raw = base58_decode(s)?;
    if raw.len() != 25 || !expected_versions.contains(&raw[0]) {
        return None;
    }
    let first = Sha256::digest(&raw[..21]);
    let second = Sha256::digest(&first);
    if second[..4] == raw[21..25] {
        Some(raw[0])
    } else {
        None
    }
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn verify_btc_bech32(addr: &str) -> Option<&'static str> {
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lower = addr.to_ascii_lowercase();
    let sep = lower.rfind('1')?;
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    if hrp != "bc" || data_part.len() < 7 {
        return None;
    }
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let idx = CHARSET.iter().position(|&c| c == b)? as u8;
        data.push(idx);
    }
    let mut hrp_exp = Vec::with_capacity(hrp.len() * 2 + 1 + data.len());
    for b in hrp.bytes() {
        hrp_exp.push(b >> 5);
    }
    hrp_exp.push(0);
    for b in hrp.bytes() {
        hrp_exp.push(b & 31);
    }
    hrp_exp.extend_from_slice(&data);
    let polymod = bech32_polymod(&hrp_exp);
    let witver = data[0];
    let prog_bits = (data.len() - 7) * 5;
    let prog_bytes = prog_bits / 8;
    let rem_bits = prog_bits % 8;
    if rem_bits >= 5 {
        return None;
    }
    if witver == 0 && polymod == 1 && (prog_bytes == 20 || prog_bytes == 32) {
        Some("BTC Bech32 (SegWit v0)")
    } else if (1..=16).contains(&witver)
        && polymod == 0x2bc830a3
        && (2..=40).contains(&prog_bytes)
    {
        Some("BTC Bech32m (Taproot)")
    } else {
        None
    }
}

/// 纯 Rust Keccak-256（用于以太坊 EIP-55 混合大小写校验）
fn keccak256(input: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    let mut state = [0u64; 25];
    const RATE: usize = 136; // 1088 bits
    let mut padded = input.to_vec();
    padded.push(0x01);
    while padded.len() % RATE != 0 {
        padded.push(0x00);
    }
    *padded.last_mut().unwrap() |= 0x80;

    for block in padded.chunks_exact(RATE) {
        for (i, chunk) in block.chunks_exact(8).enumerate() {
            state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    state[x + y * 5] ^= d;
                }
            }
            let mut current = state[1];
            for i in 0..24 {
                let next_idx = PI[i];
                let tmp = state[next_idx];
                state[next_idx] = current.rotate_left(RHO[i]);
                current = tmp;
            }
            for y in 0..5 {
                let base = y * 5;
                let t = [
                    state[base],
                    state[base + 1],
                    state[base + 2],
                    state[base + 3],
                    state[base + 4],
                ];
                for x in 0..5 {
                    state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
                }
            }
            state[0] ^= rc;
        }
    }
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn verify_eth_address(addr: &str) -> Option<&'static str> {
    let hex_part = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X"))?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let has_lower = hex_part.bytes().any(|b| (b'a'..=b'f').contains(&b));
    let has_upper = hex_part.bytes().any(|b| (b'A'..=b'F').contains(&b));
    if !has_lower || !has_upper {
        return Some("ETH (unchecksummed)");
    }
    let lower = hex_part.to_ascii_lowercase();
    let hash = keccak256(lower.as_bytes());
    for (i, b) in hex_part.bytes().enumerate() {
        if b.is_ascii_digit() {
            continue;
        }
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0F
        };
        let expect_upper = nibble >= 8;
        if expect_upper != b.is_ascii_uppercase() {
            return None;
        }
    }
    Some("ETH (EIP-55 verified)")
}

fn verify_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(h), Some(_p), Some(_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let decoded = URL_SAFE_NO_PAD
        .decode(h)
        .or_else(|_| URL_SAFE.decode(h));
    let Ok(bytes) = decoded else {
        return false;
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    json.as_object()
        .map(|obj| obj.contains_key("alg"))
        .unwrap_or(false)
}

fn extract_ascii_utf8_chunks(data: &[u8]) -> Vec<(usize, &str)> {
    let mut chunks = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let mut start = i;
        while start < data.len() && data[start] == 0 {
            start += 1;
        }
        if start >= data.len() {
            break;
        }
        let mut end = start;
        while end < data.len() {
            let b = data[end];
            if (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') {
                end += 1;
            } else if b >= 0xC2 && end + 2 <= data.len() {
                let max_l = (data.len() - end).min(4);
                let mut advanced = 0;
                for l in 2..=max_l {
                    if std::str::from_utf8(&data[end..end + l]).is_ok() {
                        advanced = l;
                        break;
                    }
                }
                if advanced > 0 {
                    end += advanced;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if end > start {
            if let Ok(s) = std::str::from_utf8(&data[start..end]) {
                if s.len() >= 4 {
                    chunks.push((start, s));
                }
            }
            i = end;
        } else {
            i = start + 1;
        }
    }
    chunks
}

fn extract_utf16le_ascii_chunks(data: &[u8]) -> Vec<(usize, String)> {
    let mut chunks = Vec::new();
    for align in [0usize, 1usize] {
        let mut idx = align;
        while idx + 1 < data.len() {
            if data[idx + 1] == 0x00 && ((0x20..=0x7E).contains(&data[idx]) || data[idx] == b'\t') {
                let start = idx;
                let mut s = String::new();
                while idx + 1 < data.len()
                    && data[idx + 1] == 0x00
                    && ((0x20..=0x7E).contains(&data[idx]) || data[idx] == b'\t')
                {
                    s.push(data[idx] as char);
                    idx += 2;
                }
                if s.len() >= 6 {
                    chunks.push((start, s));
                }
            } else {
                idx += 2;
            }
        }
    }
    chunks
}

struct ValidatorRegexes {
    ipv4: Regex,
    ipv6: Regex,
    email: Regex,
    url: Regex,
    jwt: Regex,
    aksk: Regex,
    pem: Regex,
    kv_secret: Regex,
    eth: Regex,
    btc_b58: Regex,
    btc_bech32: Regex,
    tron: Regex,
}

fn validator_regexes() -> &'static ValidatorRegexes {
    static RE: OnceLock<ValidatorRegexes> = OnceLock::new();
    RE.get_or_init(|| ValidatorRegexes {
        ipv4: Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b",
        )
        .unwrap(),
        ipv6: Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}").unwrap(),
        email: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
        url: Regex::new(
            r#"(?i)\b(?:https?://|ftp://)[^\s"'<>]+|\b(?:[a-z0-9-]+\.)+(?:org|com|net|cn|io|gov)\b"#,
        )
        .unwrap(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
            .unwrap(),
        aksk: Regex::new(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,24}|gh[pousr]_[A-Za-z0-9_]{20,}|sk-(?:proj-|ant-|cp-|live-|test-)?[A-Za-z0-9_-]{16,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b",
        )
        .unwrap(),
        pem: Regex::new(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,4096}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
        )
        .unwrap(),
        kv_secret: Regex::new(
            r"(?i)\b(password|passwd|pwd|ftp_login|api_key|secret_key|access_key|token|secret)\s*([:=])\s*([^\s,;\x22\x27]+)",
        )
        .unwrap(),
        eth: Regex::new(r"\b0[xX][0-9a-fA-F]{40}\b").unwrap(),
        btc_b58: Regex::new(r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b").unwrap(),
        btc_bech32: Regex::new(r"(?i)\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}\b").unwrap(),
        tron: Regex::new(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b").unwrap(),
    })
}

fn is_forensic_ipv6_candidate(s: &str, ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || s.len() < 7 {
        return false;
    }
    // Reject degenerate shorthand stubs like `98::`, `::ce`, `::99` commonly produced by random binary entropy
    if s.starts_with("::") || s.ends_with("::") {
        return false;
    }
    let colons = s.matches(':').count();
    let non_empty_groups = s.split(':').filter(|g| !g.is_empty()).count();
    if non_empty_groups < 2 {
        return false;
    }
    if s.contains("::") {
        if colons >= 3 {
            return true;
        }
        // Two-colon compressed IPv6 (e.g. `fe80::1`, `fd00::1`, `2001::1`) must start with a 4-hex assigned prefix
        let first = s.split(':').next().unwrap_or("");
        if first.len() != 4 {
            return false;
        }
        let Ok(prefix) = u16::from_str_radix(first, 16) else {
            return false;
        };
        matches!(prefix, 0x2000..=0x3FFF | 0xFC00..=0xFDFF | 0xFE80..=0xFEBF | 0xFF00..=0xFFFF)
    } else {
        colons == 7 && non_empty_groups == 8
    }
}

fn run_builtin_validators<F>(text: &str, chunk_offset: u64, stride: u64, push_hit: &mut F)
where
    F: FnMut(&str, String, IocScope, Option<String>, u64, String),
{
    let re = validator_regexes();
    let bytes = text.as_bytes();
    let byte_off = |pos: usize| chunk_offset.saturating_add((pos as u64) * stride);

    // 1. IPv4 / IPv6
    for m in re.ipv4.find_iter(text) {
        let prev_bad = m.start() > 0 && (bytes[m.start() - 1] == b'.' || bytes[m.start() - 1] == b'v' || bytes[m.start() - 1] == b'V');
        let next_bad = m.end() < bytes.len()
            && (bytes[m.end()] == b'.' || bytes[m.end()].is_ascii_digit());
        if prev_bad || next_bad {
            continue;
        }
        let ip_only = m.as_str().split(':').next().unwrap_or("");
        if let Ok(ip) = Ipv4Addr::from_str(ip_only) {
            let scope = classify_ipv4_scope(ip);
            let note = match scope {
                IocScope::PrivateOrReserved => "IPv4 (PrivateOrReserved RFC1918/Loopback/LinkLocal)",
                _ => "IPv4 (PublicRoutable)",
            };
            push_hit(
                "IP",
                m.as_str().to_string(),
                scope,
                Some("builtin.ipv4".to_string()),
                byte_off(m.start()),
                note.to_string(),
            );
        }
    }

    for m in re.ipv6.find_iter(text) {
        let s = m.as_str();
        if s.len() < 7 || s.matches(':').count() < 2 {
            continue;
        }
        let prev_bad = m.start() > 0
            && (bytes[m.start() - 1].is_ascii_alphanumeric()
                || matches!(bytes[m.start() - 1], b':' | b'.' | b'_'));
        let next_bad = m.end() < bytes.len()
            && (bytes[m.end()].is_ascii_alphanumeric()
                || matches!(bytes[m.end()], b':' | b'.' | b'_'));
        if prev_bad || next_bad {
            continue;
        }
        if let Ok(ip) = Ipv6Addr::from_str(s) {
            if !is_forensic_ipv6_candidate(s, ip) {
                continue;
            }
            let scope = classify_ipv6_scope(ip);
            let note = match scope {
                IocScope::PrivateOrReserved => "IPv6 (PrivateOrReserved)",
                _ => "IPv6 (PublicRoutable)",
            };
            push_hit(
                "IP",
                s.to_string(),
                scope,
                Some("builtin.ipv6".to_string()),
                byte_off(m.start()),
                note.to_string(),
            );
        }
    }

    // 2. 邮箱
    let mut email_ranges = Vec::new();
    for m in re.email.find_iter(text) {
        email_ranges.push((m.start(), m.end()));
        push_hit(
            "邮箱",
            m.as_str().to_string(),
            IocScope::PublicRoutable,
            Some("builtin.email".to_string()),
            byte_off(m.start()),
            "Email address".to_string(),
        );
    }

    // 3. URL / 域名（过滤 XML/OOXML 命名空间并附带 Defang）
    for m in re.url.find_iter(text) {
        let overlaps_email = email_ranges
            .iter()
            .any(|&(es, ee)| m.start() >= es && m.end() <= ee);
        let preceded_by_at = m.start() > 0 && bytes[m.start() - 1] == b'@';
        if overlaps_email || preceded_by_at {
            continue;
        }
        let cleaned = m
            .as_str()
            .trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')' | ']' | '"' | '\''));
        if !cleaned.is_empty() && !is_noise_namespace_url(cleaned) {
            let scope = classify_url_scope(cleaned);
            let defanged = defang_url(cleaned);
            push_hit(
                "URL",
                cleaned.to_string(),
                scope,
                Some("builtin.url".to_string()),
                byte_off(m.start()),
                format!("defanged: {defanged}"),
            );
        }
    }

    // 4. 连续数字/字母数字边界扫描：手机号、银行卡 (Luhn+IIN)、18 位身份证 (省+历法+ISO7064)
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let prev_alnum = start > 0 && bytes[start - 1].is_ascii_alphanumeric();
        // 检查是否可能是 18 位身份证末尾带 X/x
        if !prev_alnum
            && i - start == 17
            && i < bytes.len()
            && matches!(bytes[i], b'X' | b'x')
            && (i + 1 >= bytes.len() || !bytes[i + 1].is_ascii_alphanumeric())
        {
            let id_candidate = &text[start..i + 1];
            if is_valid_cn_national_id(id_candidate) {
                push_hit(
                    "身份证",
                    id_candidate.to_string(),
                    IocScope::LocalArtifact,
                    Some("builtin.cn_national_id".to_string()),
                    byte_off(start),
                    "18-digit CN ID (Region + NaiveDate + ISO 7064 Mod 11-2)".to_string(),
                );
            }
            i += 1;
            continue;
        }

        let next_alnum = i < bytes.len() && bytes[i].is_ascii_alphanumeric();
        if prev_alnum || next_alnum {
            continue;
        }
        let run = &text[start..i];
        let rb = run.as_bytes();
        if rb.len() == 11 && rb[0] == b'1' && (b'3'..=b'9').contains(&rb[1]) {
            push_hit(
                "手机号",
                run.to_string(),
                IocScope::LocalArtifact,
                Some("builtin.cn_mobile".to_string()),
                byte_off(start),
                "CN mobile 11-digit".to_string(),
            );
        } else if is_valid_bank_card(run) {
            push_hit(
                "银行卡",
                run.to_string(),
                IocScope::LocalArtifact,
                Some("builtin.bank_card_luhn".to_string()),
                byte_off(start),
                "Bank card (Luhn Mod-10 + IIN)".to_string(),
            );
        } else if rb.len() == 18 && is_valid_cn_national_id(run) {
            push_hit(
                "身份证",
                run.to_string(),
                IocScope::LocalArtifact,
                Some("builtin.cn_national_id".to_string()),
                byte_off(start),
                "18-digit CN ID (Region + NaiveDate + ISO 7064 Mod 11-2)".to_string(),
            );
        }
    }

    // 5. 加密货币钱包地址（BTC Base58Check / Bech32, ETH EIP-55, TRON Base58Check）
    for m in re.btc_b58.find_iter(text) {
        if verify_base58check(m.as_str(), &[0x00, 0x05]).is_some() {
            push_hit(
                "加密钱包",
                m.as_str().to_string(),
                IocScope::PublicRoutable,
                Some("builtin.btc_base58".to_string()),
                byte_off(m.start()),
                "BTC Base58Check (double-SHA256 verified)".to_string(),
            );
        }
    }
    for m in re.btc_bech32.find_iter(text) {
        if let Some(note) = verify_btc_bech32(m.as_str()) {
            push_hit(
                "加密钱包",
                m.as_str().to_string(),
                IocScope::PublicRoutable,
                Some("builtin.btc_bech32".to_string()),
                byte_off(m.start()),
                note.to_string(),
            );
        }
    }
    for m in re.eth.find_iter(text) {
        if let Some(note) = verify_eth_address(m.as_str()) {
            push_hit(
                "加密钱包",
                m.as_str().to_string(),
                IocScope::PublicRoutable,
                Some("builtin.eth".to_string()),
                byte_off(m.start()),
                note.to_string(),
            );
        }
    }
    for m in re.tron.find_iter(text) {
        if verify_base58check(m.as_str(), &[0x41]).is_some() {
            push_hit(
                "加密钱包",
                m.as_str().to_string(),
                IocScope::PublicRoutable,
                Some("builtin.tron".to_string()),
                byte_off(m.start()),
                "TRON Base58Check (0x41 + double-SHA256 verified)".to_string(),
            );
        }
    }

    // 6. JWT / Cloud AKSK / PEM 私钥 / 高熵凭据（H >= 3.5 降噪）
    for m in re.jwt.find_iter(text) {
        if verify_jwt(m.as_str()) {
            push_hit(
                "凭据",
                m.as_str().to_string(),
                IocScope::LocalArtifact,
                Some("builtin.jwt".to_string()),
                byte_off(m.start()),
                "JWT (Base64URL JSON header with alg)".to_string(),
            );
        }
    }
    for m in re.aksk.find_iter(text) {
        let ent = shannon_entropy(m.as_str().as_bytes());
        if ent >= 3.5 {
            push_hit(
                "凭据",
                m.as_str().to_string(),
                IocScope::LocalArtifact,
                Some("builtin.cloud_aksk".to_string()),
                byte_off(m.start()),
                format!("Cloud AKSK/Token (H={ent:.2} >= 3.5)"),
            );
        }
    }
    for m in re.pem.find_iter(text) {
        let body: Vec<u8> = m
            .as_str()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .flat_map(|l| l.trim().as_bytes().iter().copied())
            .collect();
        let ent = shannon_entropy(&body);
        if ent >= 3.5 {
            push_hit(
                "凭据",
                m.as_str().to_string(),
                IocScope::LocalArtifact,
                Some("builtin.pem_private_key".to_string()),
                byte_off(m.start()),
                format!("PEM Private Key (H={ent:.2} >= 3.5)"),
            );
        }
    }
    for cap in re.kv_secret.captures_iter(text) {
        let full = cap.get(0).unwrap();
        let key = cap.get(1).unwrap().as_str().to_ascii_lowercase();
        let val = cap.get(3).unwrap().as_str();
        let ent = shannon_entropy(val.as_bytes());
        let is_high_entropy_only = matches!(
            key.as_str(),
            "api_key" | "secret_key" | "access_key" | "token" | "secret"
        );
        if is_high_entropy_only && ent < 3.5 {
            continue;
        }
        push_hit(
            "凭据",
            full.as_str().to_string(),
            IocScope::LocalArtifact,
            Some("builtin.credential_kv".to_string()),
            byte_off(full.start()),
            format!("Credential key={key} (H={ent:.2})"),
        );
    }
}

// ============================================================================
// PII & RFC1918 Redaction (`redact_pii_text`)
// ============================================================================

/// 单条脱敏规则命中统计与安全前后对比摘要（不包含明文完整值）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionRuleAudit {
    pub rule_label: &'static str,
    pub count: usize,
    pub before_sample: String,
    pub after_sample: String,
}

/// Generates a non-sensitive abbreviated summary of a redacted token (e.g. `"138…78 (11B)"`).
pub fn abbreviate_sensitive_token(raw: &str) -> String {
    let char_cnt = raw.chars().count();
    let byte_len = raw.len();
    if char_cnt <= 6 {
        format!("<{byte_len}B>")
    } else {
        let head: String = raw.chars().take(3).collect();
        let tail: String = raw
            .chars()
            .rev()
            .take(2)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail} ({byte_len}B)")
    }
}

/// 判断 `[start..end)` 范围内的 11 位连续数字是否处于磁盘字节大小、扇区或物理偏移语境中，
/// 避免把诸如 `16231199162 字节`、`size=16231199162` 误脱敏为国内手机号。
fn is_numeric_measurement_context(text: &str, start: usize, end: usize) -> bool {
    let suffix = &text[end..];
    let trimmed_suffix = suffix.trim_start_matches(' ');
    let has_space_after = suffix.len() > trimmed_suffix.len();

    if trimmed_suffix.starts_with("字节") || trimmed_suffix.starts_with("扇区") {
        return true;
    }

    let suffix_lower = trimmed_suffix
        .chars()
        .take(10)
        .collect::<String>()
        .to_ascii_lowercase();
    for unit in [
        "bytes", "byte", "sectors", "sector", "kib", "mib", "gib", "tib", "kb", "mb", "gb", "tb",
    ] {
        if let Some(rest) = suffix_lower.strip_prefix(unit) {
            if rest.chars().next().is_none_or(|c| !c.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    if has_space_after && trimmed_suffix.starts_with('B') {
        if trimmed_suffix
            .as_bytes()
            .get(1)
            .is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            return true;
        }
    }

    let prefix = &text[..start];
    let after_sep = prefix.trim_end_matches(|c: char| matches!(c, ' ' | '\t' | '=' | ':' | '#'));
    if after_sep.len() < prefix.len() {
        let key_tail = after_sep
            .trim_end_matches(|c: char| matches!(c, '"' | '\'' | '`'))
            .to_ascii_lowercase();
        for kw in [
            "total_bytes",
            "logical_size",
            "size_bytes",
            "file_size",
            "byte_offset",
            "disk_offset",
            "start_sector",
            "sector_count",
            "sectors",
            "sector",
            "lba",
            "offset",
            "bytes",
            "size",
            "字节数",
            "字节",
            "物理规模",
            "大小",
            "偏移",
            "扇区",
        ] {
            if let Some(head_len) = key_tail.len().checked_sub(kw.len()) {
                if key_tail.ends_with(kw) {
                    let prev_ok = head_len == 0
                        || !key_tail.as_bytes()[head_len - 1].is_ascii_alphanumeric();
                    if prev_ok {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// 对任意输出文本执行 PII、凭据、RFC1918 私网 IP 及公网 URL 脱敏，返回脱敏文本与规则计数及对比摘要
pub fn redact_pii_text_with_audit(
    text: &str,
    mode: RedactionMode,
) -> (String, Vec<RedactionRuleAudit>) {
    if mode == RedactionMode::Raw || text.is_empty() {
        return (text.to_string(), Vec::new());
    }
    let re = validator_regexes();
    let bytes = text.as_bytes();
    let mut replacements: Vec<(usize, usize, String, &'static str)> = Vec::new();

    let hash_token = |val: &str| format!("[SHA256:{}]", &sha256_hex(val.as_bytes())[..16]);

    // 1. PEM 私钥块（最高优先级长区间）
    for m in re.pem.find_iter(text) {
        let rep = match mode {
            RedactionMode::Masked => "[REDACTED_PRIVATE_KEY]".to_string(),
            RedactionMode::Hashed => hash_token(m.as_str()),
            RedactionMode::Raw => unreachable!(),
        };
        replacements.push((m.start(), m.end(), rep, "PEM 私钥块"));
    }

    // 2. JWT
    for m in re.jwt.find_iter(text) {
        if verify_jwt(m.as_str()) {
            let rep = match mode {
                RedactionMode::Masked => "[REDACTED_JWT]".to_string(),
                RedactionMode::Hashed => hash_token(m.as_str()),
                RedactionMode::Raw => unreachable!(),
            };
            replacements.push((m.start(), m.end(), rep, "JWT 认证令牌"));
        }
    }

    // 3. Cloud AKSK
    for m in re.aksk.find_iter(text) {
        let s = m.as_str();
        let rep = match mode {
            RedactionMode::Masked => {
                if s.len() > 8 {
                    format!("{}****{}", &s[..4], &s[s.len() - 4..])
                } else {
                    "[REDACTED_AKSK]".to_string()
                }
            }
            RedactionMode::Hashed => hash_token(s),
            RedactionMode::Raw => unreachable!(),
        };
        replacements.push((m.start(), m.end(), rep, "云访问密钥 (AK/SK)"));
    }

    // 4. Key=Value 凭据（全部遮蔽 value，避免泄漏弱口令）
    for cap in re.kv_secret.captures_iter(text) {
        let key = cap.get(1).unwrap();
        let sep = cap.get(2).unwrap();
        let val = cap.get(3).unwrap();
        let full = cap.get(0).unwrap();
        let rep = match mode {
            RedactionMode::Masked => format!("{}{}[REDACTED_SECRET]", key.as_str(), sep.as_str()),
            RedactionMode::Hashed => {
                format!("{}{}{}", key.as_str(), sep.as_str(), hash_token(val.as_str()))
            }
            RedactionMode::Raw => unreachable!(),
        };
        replacements.push((full.start(), full.end(), rep, "口令/密钥凭据"));
    }

    // 5. 银行卡 / 手机号 / 18 位身份证
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let prev_alnum = start > 0 && bytes[start - 1].is_ascii_alphanumeric();
        if !prev_alnum
            && i - start == 17
            && i < bytes.len()
            && matches!(bytes[i], b'X' | b'x')
            && (i + 1 >= bytes.len() || !bytes[i + 1].is_ascii_alphanumeric())
        {
            let id_cand = &text[start..i + 1];
            if is_valid_cn_national_id(id_cand) {
                let rep = match mode {
                    RedactionMode::Masked => {
                        format!("{}********{}", &id_cand[..6], &id_cand[14..])
                    }
                    RedactionMode::Hashed => hash_token(id_cand),
                    RedactionMode::Raw => unreachable!(),
                };
                replacements.push((start, i + 1, rep, "18位身份证号"));
            }
            i += 1;
            continue;
        }
        let next_alnum = i < bytes.len() && bytes[i].is_ascii_alphanumeric();
        if prev_alnum || next_alnum {
            continue;
        }
        let run = &text[start..i];
        let rb = run.as_bytes();
        if rb.len() == 11
            && rb[0] == b'1'
            && (b'3'..=b'9').contains(&rb[1])
            && !is_numeric_measurement_context(text, start, i)
        {
            let rep = match mode {
                RedactionMode::Masked => format!("{}****{}", &run[..3], &run[7..]),
                RedactionMode::Hashed => hash_token(run),
                RedactionMode::Raw => unreachable!(),
            };
            replacements.push((start, i, rep, "国内手机号码"));
        } else if is_valid_bank_card(run) {
            let rep = match mode {
                RedactionMode::Masked => {
                    format!("{}{}{}", &run[..4], "*".repeat(run.len() - 8), &run[run.len() - 4..])
                }
                RedactionMode::Hashed => hash_token(run),
                RedactionMode::Raw => unreachable!(),
            };
            replacements.push((start, i, rep, "银行卡号 (Luhn)"));
        } else if rb.len() == 18 && is_valid_cn_national_id(run) {
            let rep = match mode {
                RedactionMode::Masked => format!("{}********{}", &run[..6], &run[14..]),
                RedactionMode::Hashed => hash_token(run),
                RedactionMode::Raw => unreachable!(),
            };
            replacements.push((start, i, rep, "18位身份证号"));
        }
    }

    // 6. RFC1918 / Loopback / Link-Local 私网 IP 替换为 `[RFC1918_PRIVATE]`
    for m in re.ipv4.find_iter(text) {
        let prev_bad = m.start() > 0 && (bytes[m.start() - 1] == b'.' || bytes[m.start() - 1] == b'v' || bytes[m.start() - 1] == b'V');
        let next_bad = m.end() < bytes.len()
            && (bytes[m.end()] == b'.' || bytes[m.end()].is_ascii_digit());
        if prev_bad || next_bad {
            continue;
        }
        let raw_ip_port = m.as_str();
        let (ip_only, port_suffix) = match raw_ip_port.find(':') {
            Some(idx) => (&raw_ip_port[..idx], &raw_ip_port[idx..]),
            None => (raw_ip_port, ""),
        };
        if let Ok(ip) = Ipv4Addr::from_str(ip_only) {
            let o = ip.octets();
            let is_special_non_host_ip = ip.is_unspecified()
                || ip.is_broadcast()
                || matches!(o, [255, 0, 0, 0] | [255, 255, 0, 0] | [255, 255, 255, 0]);
            if !is_special_non_host_ip && classify_ipv4_scope(ip) == IocScope::PrivateOrReserved {
                let rep = match mode {
                    RedactionMode::Masked => format!("[RFC1918_PRIVATE]{port_suffix}"),
                    RedactionMode::Hashed => {
                        format!("[RFC1918_PRIVATE:{}]{port_suffix}", &sha256_hex(ip_only.as_bytes())[..12])
                    }
                    RedactionMode::Raw => unreachable!(),
                };
                replacements.push((m.start(), m.end(), rep, "RFC1918 私网地址"));
            }
        }
    }

    // 7. URL 处理：私网 IP URL 遮蔽私网 IP；公网 URL 执行 Defang
    let mut email_ranges = Vec::new();
    for m in re.email.find_iter(text) {
        email_ranges.push((m.start(), m.end()));
    }
    for m in re.url.find_iter(text) {
        let overlaps_email = email_ranges
            .iter()
            .any(|&(es, ee)| m.start() >= es && m.end() <= ee);
        let preceded_by_at = m.start() > 0 && bytes[m.start() - 1] == b'@';
        if overlaps_email || preceded_by_at {
            continue;
        }
        let raw_url = m.as_str();
        let trimmed = raw_url.trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')' | ']' | '"' | '\''));
        if trimmed.is_empty() || is_noise_namespace_url(trimmed) {
            continue;
        }
        let url_end = m.start() + trimmed.len();
        if classify_url_scope(trimmed) == IocScope::PublicRoutable {
            let rep = match mode {
                RedactionMode::Masked => defang_url(trimmed),
                RedactionMode::Hashed => hash_token(trimmed),
                RedactionMode::Raw => unreachable!(),
            };
            replacements.push((m.start(), url_end, rep, "公网 URL 降维 (Defang)"));
        }
    }

    // 合并区间：按 start 升序、较长区间优先
    replacements.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0))));

    let mut out = String::with_capacity(text.len() + 64);
    let mut cursor = 0usize;
    let mut audits: Vec<RedactionRuleAudit> = Vec::new();
    for (s, e, rep, rule_label) in replacements {
        if s < cursor {
            continue;
        }
        let orig_slice = &text[s..e];
        out.push_str(&text[cursor..s]);
        out.push_str(&rep);
        cursor = e;
        if let Some(existing) = audits.iter_mut().find(|a| a.rule_label == rule_label) {
            existing.count += 1;
        } else {
            audits.push(RedactionRuleAudit {
                rule_label,
                count: 1,
                before_sample: abbreviate_sensitive_token(orig_slice),
                after_sample: rep,
            });
        }
    }
    out.push_str(&text[cursor..]);
    (out, audits)
}

/// 对任意输出文本执行 PII、凭据、RFC1918 私网 IP 及公网 URL 脱敏，并返回各脱敏规则命中计数
pub fn redact_pii_text_with_counts(
    text: &str,
    mode: RedactionMode,
) -> (String, Vec<(&'static str, usize)>) {
    let (out, audits) = redact_pii_text_with_audit(text, mode);
    let counts = audits.into_iter().map(|a| (a.rule_label, a.count)).collect();
    (out, counts)
}

/// 对任意输出文本执行 PII、凭据、RFC1918 私网 IP 及公网 URL 脱敏（供 MCP 窗口读取与报告共用）
pub fn redact_pii_text(text: &str, mode: RedactionMode) -> String {
    redact_pii_text_with_audit(text, mode).0
}

// ============================================================================
// Pure-Rust YARA Parser & Compiler Implementation
// ============================================================================

struct CompiledYaraSet {
    rules: Vec<CompiledYaraRule>,
    ac_exact_patterns: Vec<Vec<u8>>,
    ac_nocase_patterns: Vec<Vec<u8>>,
    regex_patterns: Vec<String>,
    regex_compiled: Vec<BytesRegex>,
}

fn strip_yara_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                } else if c == b'"' {
                    break;
                }
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn compile_yara_ruleset(src: &str) -> Result<CompiledYaraSet, String> {
    let clean = strip_yara_comments(src);
    let mut set = CompiledYaraSet {
        rules: Vec::new(),
        ac_exact_patterns: Vec::new(),
        ac_nocase_patterns: Vec::new(),
        regex_patterns: Vec::new(),
        regex_compiled: Vec::new(),
    };

    let mut pos = 0usize;
    let bytes = clean.as_bytes();
    let skip_ws = |p: &mut usize| {
        while *p < bytes.len() && bytes[*p].is_ascii_whitespace() {
            *p += 1;
        }
    };
    let read_ident = |p: &mut usize| -> String {
        let start = *p;
        while *p < bytes.len() && (bytes[*p].is_ascii_alphanumeric() || bytes[*p] == b'_') {
            *p += 1;
        }
        clean[start..*p].to_string()
    };

    loop {
        skip_ws(&mut pos);
        if pos >= bytes.len() {
            break;
        }
        let mut kw = read_ident(&mut pos);
        while matches!(kw.as_str(), "private" | "global") {
            skip_ws(&mut pos);
            kw = read_ident(&mut pos);
        }
        if kw != "rule" {
            return Err(format!("YARA 语法错误：期望 `rule`，实际 `{kw}`"));
        }
        skip_ws(&mut pos);
        let rule_name = read_ident(&mut pos);
        if rule_name.is_empty() {
            return Err("YARA 语法错误：规则名称为空".to_string());
        }
        // 跳过可选的 `: tag1 tag2` 直至 `{`
        while pos < bytes.len() && bytes[pos] != b'{' {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(format!("YARA 规则 `{rule_name}` 缺少 `{{`"));
        }
        pos += 1; // skip '{'
        let body_start = pos;
        let body_end = find_matching_brace(&clean, body_start)
            .ok_or_else(|| format!("YARA 规则 `{rule_name}` 缺少闭合 `}}`"))?;
        let body = &clean[body_start..body_end];
        pos = body_end + 1;

        let rule = parse_yara_rule_body(&rule_name, body, &mut set)?;
        set.rules.push(rule);
    }

    Ok(set)
}

fn find_matching_brace(s: &str, after_open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut i = after_open;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'/' => {
                // 仅当其可能是正则字面量时注意转义，简单保护：若前一个非空字符是 '=' 或 '(' 或 ',' 则为正则
                i += 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn find_section_offsets(body: &str) -> Vec<(&str, usize, usize)> {
    // 识别顶层 `meta:`, `strings:`, `condition:` 段落
    let mut sections = Vec::new();
    let mut i = 0usize;
    let bytes = body.as_bytes();
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if brace_depth == 0 && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_') {
            for kw in ["meta", "strings", "condition"] {
                if body[i..].starts_with(kw) {
                    let after = i + kw.len();
                    let mut j = after;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        sections.push((kw, i, j + 1));
                        i = j + 1;
                        break;
                    }
                }
            }
        }
        i += 1;
    }
    sections
}

fn parse_yara_rule_body(
    rule_name: &str,
    body: &str,
    set: &mut CompiledYaraSet,
) -> Result<CompiledYaraRule, String> {
    let sections = find_section_offsets(body);
    let mut meta = HashMap::new();
    let mut strings = Vec::new();
    let mut condition_src = None;

    for idx in 0..sections.len() {
        let (kw, _, content_start) = sections[idx];
        let content_end = if idx + 1 < sections.len() {
            sections[idx + 1].1
        } else {
            body.len()
        };
        let slice = body[content_start..content_end].trim();
        match kw {
            "meta" => parse_yara_meta(slice, &mut meta),
            "strings" => strings = parse_yara_strings(slice, set)?,
            "condition" => condition_src = Some(slice),
            _ => {}
        }
    }

    let cond_str = condition_src
        .ok_or_else(|| format!("YARA 规则 `{rule_name}` 缺少 `condition:` 段落"))?;
    let condition = parse_yara_condition(cond_str)?;

    Ok(CompiledYaraRule {
        name: rule_name.to_string(),
        meta,
        strings,
        condition,
    })
}

fn parse_yara_meta(src: &str, out: &mut HashMap<String, String>) {
    for line in src.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').to_string();
            out.insert(key, val);
        }
    }
}

fn parse_yara_strings(
    src: &str,
    set: &mut CompiledYaraSet,
) -> Result<Vec<YaraStringDef>, String> {
    let mut defs = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let skip_ws = |p: &mut usize| {
        while *p < bytes.len() && bytes[*p].is_ascii_whitespace() {
            *p += 1;
        }
    };

    while i < bytes.len() {
        skip_ws(&mut i);
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'$' {
            return Err(format!("YARA strings 段期望 `$var`，位置 `{}`", &src[i..src.len().min(i + 20)]));
        }
        let var_start = i;
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let var_name = src[var_start..i].to_string();
        skip_ws(&mut i);
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(format!("YARA `{var_name}` 缺少 `=`"));
        }
        i += 1;
        skip_ws(&mut i);
        if i >= bytes.len() {
            return Err(format!("YARA `{var_name}` 缺少模式体"));
        }

        match bytes[i] {
            b'"' => {
                i += 1;
                let lit_bytes = parse_yara_quoted_string(src, &mut i)?;
                let (ascii, wide, nocase, fullword) = parse_yara_modifiers(src, &mut i);
                let use_ascii = ascii || !wide;
                let mut matchers = Vec::new();
                if use_ascii {
                    if nocase {
                        let idx = set.ac_nocase_patterns.len();
                        set.ac_nocase_patterns.push(lit_bytes.clone());
                        matchers.push(YaraMatcherKind::AcNocase(idx));
                    } else {
                        let idx = set.ac_exact_patterns.len();
                        set.ac_exact_patterns.push(lit_bytes.clone());
                        matchers.push(YaraMatcherKind::AcExact(idx));
                    }
                }
                if wide {
                    let wide_bytes = encode_utf16le_bytes(&lit_bytes);
                    if nocase {
                        let idx = set.ac_nocase_patterns.len();
                        set.ac_nocase_patterns.push(wide_bytes);
                        matchers.push(YaraMatcherKind::AcNocase(idx));
                    } else {
                        let idx = set.ac_exact_patterns.len();
                        set.ac_exact_patterns.push(wide_bytes);
                        matchers.push(YaraMatcherKind::AcExact(idx));
                    }
                }
                defs.push(YaraStringDef {
                    var_name,
                    fullword,
                    matchers,
                });
            }
            b'{' => {
                i += 1;
                let end = src[i..]
                    .find('}')
                    .map(|off| i + off)
                    .ok_or_else(|| format!("YARA `{var_name}` Hex 模式缺少 `}}`"))?;
                let hex_body = &src[i..end];
                i = end + 1;
                let (_, _, _, fullword) = parse_yara_modifiers(src, &mut i);
                let matcher = compile_yara_hex_pattern(hex_body, set)?;
                defs.push(YaraStringDef {
                    var_name,
                    fullword,
                    matchers: vec![matcher],
                });
            }
            b'/' => {
                i += 1;
                let (pat, inline_i, inline_s) = parse_yara_regex_literal(src, &mut i)?;
                let (_ascii, _wide, mod_nocase, fullword) = parse_yara_modifiers(src, &mut i);
                let flags = match (inline_i || mod_nocase, inline_s) {
                    (true, true) => "(?is-u)",
                    (true, false) => "(?i-u)",
                    (false, true) => "(?s-u)",
                    (false, false) => "(?-u)",
                };
                let full_pat = format!("{flags}{pat}");
                let compiled = BytesRegex::new(&full_pat)
                    .map_err(|e| format!("YARA `{var_name}` 正则 `{full_pat}` 无效: {e}"))?;
                let idx = set.regex_patterns.len();
                set.regex_patterns.push(full_pat);
                set.regex_compiled.push(compiled);
                defs.push(YaraStringDef {
                    var_name,
                    fullword,
                    matchers: vec![YaraMatcherKind::Regex(idx)],
                });
            }
            other => {
                return Err(format!("YARA `{var_name}` 不支持的模式起始字符 `{}`", other as char));
            }
        }
    }
    Ok(defs)
}

fn parse_yara_quoted_string(src: &str, pos: &mut usize) -> Result<Vec<u8>, String> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        if b == b'"' {
            return Ok(out);
        }
        if b == b'\\' {
            if *pos >= bytes.len() {
                return Err("YARA 字符串未闭合的转义".to_string());
            }
            let esc = bytes[*pos];
            *pos += 1;
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' => {
                    if *pos + 2 > bytes.len() {
                        return Err("YARA \\xHH 转义过短".to_string());
                    }
                    let hex_str = &src[*pos..*pos + 2];
                    let val = u8::from_str_radix(hex_str, 16)
                        .map_err(|_| format!("YARA 无效十六进制转义 \\x{hex_str}"))?;
                    out.push(val);
                    *pos += 2;
                }
                other => out.push(other),
            }
        } else {
            out.push(b);
        }
    }
    Err("YARA 字符串缺少闭合引号".to_string())
}

fn parse_yara_regex_literal(src: &str, pos: &mut usize) -> Result<(String, bool, bool), String> {
    let bytes = src.as_bytes();
    let mut pat = String::new();
    let mut closed = false;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'\\' {
            pat.push('\\');
            *pos += 1;
            if *pos < bytes.len() {
                let ch = src[*pos..].chars().next().unwrap();
                pat.push(ch);
                *pos += ch.len_utf8();
            }
        } else if b == b'/' {
            *pos += 1;
            closed = true;
            break;
        } else {
            let ch = src[*pos..].chars().next().unwrap();
            pat.push(ch);
            *pos += ch.len_utf8();
        }
    }
    if !closed {
        return Err("YARA 正则字面量缺少闭合 `/`".to_string());
    }
    let mut flag_i = false;
    let mut flag_s = false;
    while *pos < bytes.len() && bytes[*pos].is_ascii_alphabetic() {
        match bytes[*pos] {
            b'i' => flag_i = true,
            b's' => flag_s = true,
            _ => break,
        }
        *pos += 1;
    }
    Ok((pat, flag_i, flag_s))
}

fn parse_yara_modifiers(src: &str, pos: &mut usize) -> (bool, bool, bool, bool) {
    let bytes = src.as_bytes();
    let mut ascii = false;
    let mut wide = false;
    let mut nocase = false;
    let mut fullword = false;
    loop {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        let rem = &src[*pos..];
        let mut matched = false;
        for (kw, slot) in [
            ("ascii", &mut ascii),
            ("wide", &mut wide),
            ("nocase", &mut nocase),
            ("fullword", &mut fullword),
        ] {
            if rem.starts_with(kw)
                && rem
                    .as_bytes()
                    .get(kw.len())
                    .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                    .unwrap_or(true)
            {
                *slot = true;
                *pos += kw.len();
                matched = true;
                break;
            }
        }
        if !matched {
            break;
        }
    }
    (ascii, wide, nocase, fullword)
}

fn encode_utf16le_bytes(raw: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(raw);
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn compile_yara_hex_pattern(
    hex_body: &str,
    set: &mut CompiledYaraSet,
) -> Result<YaraMatcherKind, String> {
    let tokens = tokenize_yara_hex(hex_body)?;
    if tokens.iter().all(|t| matches!(t, HexTok::Exact(_))) {
        let literal: Vec<u8> = tokens
            .iter()
            .filter_map(|t| match t {
                HexTok::Exact(b) => Some(*b),
                _ => None,
            })
            .collect();
        let idx = set.ac_exact_patterns.len();
        set.ac_exact_patterns.push(literal);
        return Ok(YaraMatcherKind::AcExact(idx));
    }

    let mut pat = String::from("(?s-u)");
    for tok in tokens {
        match tok {
            HexTok::Exact(b) => pat.push_str(&format!("\\x{b:02X}")),
            HexTok::AnyByte => pat.push('.'),
            HexTok::HighNibble(hi) => pat.push_str(&format!("[\\x{:02X}-\\x{:02X}]", hi << 4, (hi << 4) | 0x0F)),
            HexTok::LowNibble(lo) => {
                pat.push('[');
                for hi in 0..16u8 {
                    pat.push_str(&format!("\\x{:02X}", (hi << 4) | lo));
                }
                pat.push(']');
            }
            HexTok::Jump(min, max) => match (min, max) {
                (0, None) => pat.push_str(".*?"),
                (a, Some(b)) if a == b => pat.push_str(&format!(".{{{a}}}")),
                (a, Some(b)) => pat.push_str(&format!(".{{{a},{b}}}")),
                (a, None) => pat.push_str(&format!(".{{{a},}}")),
            },
            HexTok::OpenGroup => pat.push_str("(?:"),
            HexTok::Pipe => pat.push('|'),
            HexTok::CloseGroup => pat.push(')'),
        }
    }
    let compiled =
        BytesRegex::new(&pat).map_err(|e| format!("YARA Hex 正则编译失败 `{pat}`: {e}"))?;
    let idx = set.regex_patterns.len();
    set.regex_patterns.push(pat);
    set.regex_compiled.push(compiled);
    Ok(YaraMatcherKind::Regex(idx))
}

enum HexTok {
    Exact(u8),
    AnyByte,
    HighNibble(u8),
    LowNibble(u8),
    Jump(usize, Option<usize>),
    OpenGroup,
    Pipe,
    CloseGroup,
}

fn tokenize_yara_hex(src: &str) -> Result<Vec<HexTok>, String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(HexTok::OpenGroup);
                i += 1;
            }
            b'|' => {
                out.push(HexTok::Pipe);
                i += 1;
            }
            b')' => {
                out.push(HexTok::CloseGroup);
                i += 1;
            }
            b'[' => {
                i += 1;
                let end = src[i..]
                    .find(']')
                    .map(|off| i + off)
                    .ok_or_else(|| "YARA Hex 跳转缺少 `]`".to_string())?;
                let inner = src[i..end].trim();
                i = end + 1;
                if inner == "*" {
                    out.push(HexTok::Jump(0, None));
                } else if let Some((a, b)) = inner.split_once('-') {
                    let min = if a.trim().is_empty() {
                        0
                    } else {
                        a.trim().parse::<usize>().map_err(|_| "无效 Hex 跳转下界")?
                    };
                    let max = if b.trim().is_empty() {
                        None
                    } else {
                        Some(b.trim().parse::<usize>().map_err(|_| "无效 Hex 跳转上界")?)
                    };
                    out.push(HexTok::Jump(min, max));
                } else {
                    let n = inner.parse::<usize>().map_err(|_| "无效 Hex 固定跳转")?;
                    out.push(HexTok::Jump(n, Some(n)));
                }
            }
            _ => {
                if i + 1 >= bytes.len() {
                    return Err("YARA Hex 存在孤立半字节".to_string());
                }
                let c0 = bytes[i] as char;
                let c1 = bytes[i + 1] as char;
                i += 2;
                match (c0, c1) {
                    ('?', '?') => out.push(HexTok::AnyByte),
                    (h, '?') if h.is_ascii_hexdigit() => {
                        let n = u8::from_str_radix(&h.to_string(), 16).unwrap();
                        out.push(HexTok::HighNibble(n));
                    }
                    ('?', l) if l.is_ascii_hexdigit() => {
                        let n = u8::from_str_radix(&l.to_string(), 16).unwrap();
                        out.push(HexTok::LowNibble(n));
                    }
                    (h, l) if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => {
                        let pair = format!("{h}{l}");
                        let val = u8::from_str_radix(&pair, 16).unwrap();
                        out.push(HexTok::Exact(val));
                    }
                    _ => return Err(format!("YARA Hex 非法字节 `{c0}{c1}`")),
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CondTok {
    Ident(String),
    Var(String),
    CountVar(String),
    AtVar(String),
    Num(u64),
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Star,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

fn tokenize_condition(src: &str) -> Result<Vec<CondTok>, String> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                toks.push(CondTok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(CondTok::RParen);
                i += 1;
            }
            b'[' => {
                toks.push(CondTok::LBracket);
                i += 1;
            }
            b']' => {
                toks.push(CondTok::RBracket);
                i += 1;
            }
            b',' => {
                toks.push(CondTok::Comma);
                i += 1;
            }
            b'*' => {
                toks.push(CondTok::Star);
                i += 1;
            }
            b'<' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Le);
                i += 2;
            }
            b'<' => {
                toks.push(CondTok::Lt);
                i += 1;
            }
            b'>' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Ge);
                i += 2;
            }
            b'>' => {
                toks.push(CondTok::Gt);
                i += 1;
            }
            b'=' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Eq);
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Ne);
                i += 2;
            }
            b'$' | b'#' | b'@' => {
                let prefix = b;
                i += 1;
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'*')
                {
                    i += 1;
                }
                let name = format!("${}", &src[start..i]);
                match prefix {
                    b'$' => toks.push(CondTok::Var(name)),
                    b'#' => toks.push(CondTok::CountVar(name)),
                    b'@' => toks.push(CondTok::AtVar(name)),
                    _ => unreachable!(),
                }
            }
            b'0'..=b'9' => {
                let start = i;
                if bytes[i] == b'0' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'x' | b'X') {
                    i += 2;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    let v = u64::from_str_radix(&src[start + 2..i], 16)
                        .map_err(|_| "无效十六进制数值")?;
                    toks.push(CondTok::Num(v));
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let mut v = src[start..i]
                        .parse::<u64>()
                        .map_err(|_| "无效十进制数值")?;
                    if src[i..].starts_with("KB") {
                        v = v.saturating_mul(1024);
                        i += 2;
                    } else if src[i..].starts_with("MB") {
                        v = v.saturating_mul(1024 * 1024);
                        i += 2;
                    }
                    toks.push(CondTok::Num(v));
                }
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                toks.push(CondTok::Ident(src[start..i].to_string()));
            }
            other => {
                return Err(format!("YARA condition 非法字符 `{}`", other as char));
            }
        }
    }
    Ok(toks)
}

struct CondParser {
    toks: Vec<CondTok>,
    pos: usize,
}

impl CondParser {
    fn peek(&self) -> Option<&CondTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<CondTok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Result<YaraExpr, String> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("or")) {
            self.next();
            let rhs = self.parse_and()?;
            lhs = YaraExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<YaraExpr, String> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("and")) {
            self.next();
            let rhs = self.parse_not()?;
            lhs = YaraExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<YaraExpr, String> {
        if matches!(self.peek(), Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("not")) {
            self.next();
            let inner = self.parse_not()?;
            return Ok(YaraExpr::Not(Box::new(inner)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Result<YaraExpr, String> {
        let lhs = self.parse_primary()?;
        let op = match self.peek() {
            Some(CondTok::Lt) => Some(YaraCmpOp::Lt),
            Some(CondTok::Le) => Some(YaraCmpOp::Le),
            Some(CondTok::Gt) => Some(YaraCmpOp::Gt),
            Some(CondTok::Ge) => Some(YaraCmpOp::Ge),
            Some(CondTok::Eq) => Some(YaraCmpOp::Eq),
            Some(CondTok::Ne) => Some(YaraCmpOp::Ne),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let rhs = self.parse_primary()?;
            return Ok(YaraExpr::Cmp(op, Box::new(lhs), Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> Result<YaraExpr, String> {
        // 检测 `<quantifier> of them | (<vars>)`
        let is_quant_of = matches!(
            (self.toks.get(self.pos), self.toks.get(self.pos + 1)),
            (Some(CondTok::Ident(_)) | Some(CondTok::Num(_)), Some(CondTok::Ident(of))) if of.eq_ignore_ascii_case("of")
        );
        if is_quant_of {
            let quant = self.next().unwrap();
            self.next(); // consume "of"
            let (min_required, all, none) = match quant {
                CondTok::Ident(s) if s.eq_ignore_ascii_case("any") => (Some(1), false, false),
                CondTok::Ident(s) if s.eq_ignore_ascii_case("all") => (None, true, false),
                CondTok::Ident(s) if s.eq_ignore_ascii_case("none") => (None, false, true),
                CondTok::Num(n) => (Some(n as usize), false, false),
                other => return Err(format!("YARA condition 非法量词 `{other:?}`")),
            };
            return match self.next() {
                Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("them") => Ok(YaraExpr::OfThem {
                    min_required,
                    all,
                    none,
                }),
                Some(CondTok::LParen) => {
                    let mut vars = Vec::new();
                    loop {
                        match self.next() {
                            Some(CondTok::Var(v)) => vars.push(v),
                            Some(CondTok::RParen) => break,
                            Some(CondTok::Comma) => continue,
                            other => return Err(format!("YARA of(...) 变量列表错误: `{other:?}`")),
                        }
                    }
                    Ok(YaraExpr::OfList {
                        vars,
                        min_required,
                        all,
                        none,
                    })
                }
                other => Err(format!("YARA `of` 后期望 `them` 或 `(...)`, 实际 `{other:?}`")),
            };
        }

        match self.next() {
            Some(CondTok::LParen) => {
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(CondTok::RParen)) {
                    return Err("YARA condition 缺少闭合 `)`".to_string());
                }
                Ok(inner)
            }
            Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("true") => Ok(YaraExpr::Bool(true)),
            Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("false") => Ok(YaraExpr::Bool(false)),
            Some(CondTok::Ident(s)) if s.eq_ignore_ascii_case("filesize") => Ok(YaraExpr::Filesize),
            Some(CondTok::Num(n)) => Ok(YaraExpr::Int(n)),
            Some(CondTok::Var(v)) => Ok(YaraExpr::VarBool(v)),
            Some(CondTok::CountVar(v)) => Ok(YaraExpr::VarCount(v)),
            Some(CondTok::AtVar(v)) => {
                let idx = if matches!(self.peek(), Some(CondTok::LBracket)) {
                    self.next();
                    let n = match self.next() {
                        Some(CondTok::Num(n)) => n.saturating_sub(1) as usize,
                        _ => return Err("YARA `@var[idx]` 期望正整数索引".to_string()),
                    };
                    if !matches!(self.next(), Some(CondTok::RBracket)) {
                        return Err("YARA `@var[idx]` 缺少 `]`".to_string());
                    }
                    n
                } else {
                    0
                };
                Ok(YaraExpr::VarOffset(v, idx))
            }
            other => Err(format!("YARA condition 语法错误: `{other:?}`")),
        }
    }
}

fn parse_yara_condition(src: &str) -> Result<YaraExpr, String> {
    let toks = tokenize_condition(src)?;
    if toks.is_empty() {
        return Err("YARA condition 为空".to_string());
    }
    let mut parser = CondParser { toks, pos: 0 };
    let expr = parser.parse_or()?;
    if parser.pos < parser.toks.len() {
        return Err(format!(
            "YARA condition 存在未消费后缀 `{:?}`",
            &parser.toks[parser.pos..]
        ));
    }
    Ok(expr)
}

fn eval_yara_int(
    expr: &YaraExpr,
    filesize: u64,
    var_offsets: &HashMap<String, Vec<u64>>,
) -> Option<u64> {
    match expr {
        YaraExpr::Int(n) => Some(*n),
        YaraExpr::Filesize => Some(filesize),
        YaraExpr::VarCount(v) => Some(var_offsets.get(v).map(|x| x.len() as u64).unwrap_or(0)),
        YaraExpr::VarOffset(v, idx) => var_offsets.get(v).and_then(|x| x.get(*idx).copied()),
        _ => None,
    }
}

fn match_var_pattern(pat: &str, name: &str) -> bool {
    if let Some(prefix) = pat.strip_suffix('*') {
        name.starts_with(prefix)
    } else {
        name == pat
    }
}

fn eval_yara_condition(
    expr: &YaraExpr,
    filesize: u64,
    defs: &[YaraStringDef],
    var_offsets: &HashMap<String, Vec<u64>>,
) -> bool {
    match expr {
        YaraExpr::Bool(b) => *b,
        YaraExpr::Int(n) => *n != 0,
        YaraExpr::Filesize => filesize > 0,
        YaraExpr::VarBool(v) => var_offsets.get(v).map(|x| !x.is_empty()).unwrap_or(false),
        YaraExpr::VarCount(v) => var_offsets.get(v).map(|x| !x.is_empty()).unwrap_or(false),
        YaraExpr::VarOffset(v, idx) => var_offsets.get(v).and_then(|x| x.get(*idx)).is_some(),
        YaraExpr::OfThem {
            min_required,
            all,
            none,
        } => {
            let total = defs.len();
            let matched = defs
                .iter()
                .filter(|d| var_offsets.get(&d.var_name).map(|v| !v.is_empty()).unwrap_or(false))
                .count();
            if *none {
                matched == 0
            } else if *all {
                total > 0 && matched == total
            } else {
                matched >= min_required.unwrap_or(1)
            }
        }
        YaraExpr::OfList {
            vars,
            min_required,
            all,
            none,
        } => {
            let selected: Vec<&str> = defs
                .iter()
                .map(|d| d.var_name.as_str())
                .filter(|name| vars.iter().any(|pat| match_var_pattern(pat, name)))
                .collect();
            let total = selected.len();
            let matched = selected
                .iter()
                .filter(|&&name| var_offsets.get(name).map(|v| !v.is_empty()).unwrap_or(false))
                .count();
            if *none {
                matched == 0
            } else if *all {
                total > 0 && matched == total
            } else {
                matched >= min_required.unwrap_or(1)
            }
        }
        YaraExpr::Not(inner) => !eval_yara_condition(inner, filesize, defs, var_offsets),
        YaraExpr::And(l, r) => {
            eval_yara_condition(l, filesize, defs, var_offsets)
                && eval_yara_condition(r, filesize, defs, var_offsets)
        }
        YaraExpr::Or(l, r) => {
            eval_yara_condition(l, filesize, defs, var_offsets)
                || eval_yara_condition(r, filesize, defs, var_offsets)
        }
        YaraExpr::Cmp(op, l, r) => {
            let Some(lv) = eval_yara_int(l, filesize, var_offsets) else {
                return false;
            };
            let Some(rv) = eval_yara_int(r, filesize, var_offsets) else {
                return false;
            };
            match op {
                YaraCmpOp::Lt => lv < rv,
                YaraCmpOp::Le => lv <= rv,
                YaraCmpOp::Gt => lv > rv,
                YaraCmpOp::Ge => lv >= rv,
                YaraCmpOp::Eq => lv == rv,
                YaraCmpOp::Ne => lv != rv,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_validators_precision_and_offsets() {
        let engine = RulesEngine::new_default();
        let valid_id = "11010519491231002X";
        let bad_date_id = "110105199902300018"; // Feb 30 invalid
        let bad_chk_id = "110105194912310021";
        let valid_btc_bech32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let valid_eth = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let bad_eth_mixed = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD";
        let jwt_ok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let aksk_ok = "AKIAIOSFODNN7EXAMPLE";
        let aksk_low_ent = "AKIA0000000000000000";

        let payload = format!(
            "id={valid_id} bad1={bad_date_id} bad2={bad_chk_id} \
             card1=6222021900047712880 card2=6222021900047712889 \
             priv=192.168.10.5 pub=198.51.100.42 \
             v6ok1=2001:db8::1 v6ok2=fe80::1 v6bad1=98:: v6bad2=::ce v6bad3=::99 v6bad4=a::b v6bad5=01::23 \
             ns=http://schemas.openxmlformats.org/drawingml/2006/main \
             c2=https://evil.example.cn/drop.bin \
             btc={valid_btc_bech32} eth1={valid_eth} eth2={bad_eth_mixed} \
             jwt={jwt_ok} ak={aksk_ok} low={aksk_low_ent}"
        );

        let hits = engine.scan_bytes(payload.as_bytes(), Some(7), Some(4096));

        let ids: Vec<&str> = hits
            .iter()
            .filter(|h| h.category == "身份证")
            .map(|h| h.value.as_str())
            .collect();
        assert_eq!(ids, vec![valid_id]);

        let cards: Vec<&str> = hits
            .iter()
            .filter(|h| h.category == "银行卡")
            .map(|h| h.value.as_str())
            .collect();
        assert_eq!(cards, vec!["6222021900047712880"]);

        let priv_hit = hits.iter().find(|h| h.value == "192.168.10.5").unwrap();
        assert_eq!(priv_hit.scope, IocScope::PrivateOrReserved);
        let pub_hit = hits.iter().find(|h| h.value == "198.51.100.42").unwrap();
        assert_eq!(pub_hit.scope, IocScope::PublicRoutable);

        let ip_vals: Vec<&str> = hits
            .iter()
            .filter(|h| h.category == "IP")
            .map(|h| h.value.as_str())
            .collect();
        assert!(ip_vals.contains(&"2001:db8::1"));
        assert!(ip_vals.contains(&"fe80::1"));
        for noise in ["98::", "::ce", "::99", "a::b", "01::23"] {
            assert!(!ip_vals.contains(&noise), "must reject noisy IPv6 stub {noise}");
        }

        let urls: Vec<&str> = hits
            .iter()
            .filter(|h| h.category == "URL")
            .map(|h| h.value.as_str())
            .collect();
        assert_eq!(urls, vec!["https://evil.example.cn/drop.bin"]);

        let crypto: Vec<&str> = hits
            .iter()
            .filter(|h| h.category == "加密钱包")
            .map(|h| h.value.as_str())
            .collect();
        assert!(crypto.contains(&valid_btc_bech32));
        assert!(crypto.contains(&valid_eth));
        assert!(!crypto.contains(&bad_eth_mixed));

        let creds: Vec<&str> = hits
            .iter()
            .filter(|h| h.category == "凭据")
            .map(|h| h.value.as_str())
            .collect();
        assert!(creds.contains(&jwt_ok));
        assert!(creds.contains(&aksk_ok));
        assert!(!creds.contains(&aksk_low_ent));

        assert_eq!(priv_hit.file_id, Some(7));
        assert_eq!(
            priv_hit.disk_offset,
            Some(4096 + priv_hit.file_offset)
        );
    }

    #[test]
    fn yara_and_toml_hot_reload_works() {
        let engine = RulesEngine::new_default();
        let yara = r#"
            rule DropperPayload {
                meta:
                    category = "Malware"
                    description = "Detect wide + hex + regex dropper"
                strings:
                    $a = "EvilDropper" wide nocase
                    $b = { DE AD ?? BE }
                    $c = /cmd\.exe\s+\/c/i
                condition:
                    2 of them and filesize < 4KB
            }
        "#;
        engine.reload_yara(yara).unwrap();
        let toml_rules = r#"
            [[rules]]
            id = "ctf_flag"
            category = "Flag"
            pattern = 'flag\{[A-Za-z0-9_=-]{4,64}\}'
            scope = "LocalArtifact"
            note = "CTF Flag"
        "#;
        engine.reload_toml(toml_rules).unwrap();

        let mut buf = Vec::new();
        for u in "evildropper".encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&[0xDE, 0xAD, 0x99, 0xBE]);
        buf.extend_from_slice(b" flag{sea_tool_p2_ok}");

        let hits = engine.scan_bytes(&buf, None, None);
        assert!(hits.iter().any(|h| h.rule_id.as_deref() == Some("yara.DropperPayload")));
        assert!(hits.iter().any(|h| h.rule_id.as_deref() == Some("toml.ctf_flag")));
    }

    #[test]
    fn redact_pii_masks_and_hashes_correctly() {
        let raw = "card=6222021900047712880 phone=13812345678 id=11010519491231002X \
                   priv=192.168.10.5:8080 pub=8.8.8.8 url=https://c2.evil.cn/a.exe password=TopSecret99!";
        let masked = redact_pii_text(raw, RedactionMode::Masked);
        assert!(masked.contains("6222***********2880"));
        assert!(masked.contains("138****5678"));
        assert!(masked.contains("110105********002X"));
        assert!(masked.contains("[RFC1918_PRIVATE]:8080"));
        assert!(masked.contains("8.8.8.8"));
        assert!(masked.contains("hxxps://c2[.]evil[.]cn/a.exe"));
        assert!(masked.contains("password=[REDACTED_SECRET]"));
        assert!(!masked.contains("TopSecret99!"));
        assert!(!masked.contains("192.168.10.5"));

        let hashed = redact_pii_text(raw, RedactionMode::Hashed);
        assert!(hashed.contains("[SHA256:"));
        assert!(hashed.contains("[RFC1918_PRIVATE:"));
        assert!(!hashed.contains("6222021900047712880"));
        assert!(!hashed.contains("13812345678"));

        assert_eq!(redact_pii_text(raw, RedactionMode::Raw), raw);

        // Numeric byte sizes / offsets must NOT be falsely masked as 11-digit CN mobile numbers
        let size_ctx = "物理规模 16231199162 字节 | size=16231199162 | 16231199162 B | phone=13800138000 | 13812345678";
        let masked_size = redact_pii_text(size_ctx, RedactionMode::Masked);
        assert!(masked_size.contains("16231199162 字节"), "{masked_size}");
        assert!(masked_size.contains("size=16231199162"), "{masked_size}");
        assert!(masked_size.contains("16231199162 B"), "{masked_size}");
        assert!(!masked_size.contains("162****9162"), "{masked_size}");
        assert!(masked_size.contains("138****8000"), "{masked_size}");
        assert!(masked_size.contains("138****5678"), "{masked_size}");

        let sk_raw = "token_hdr=Bearer sk-cp-AbCdEf1234567890XyZ987";
        let sk_masked = redact_pii_text(sk_raw, RedactionMode::Masked);
        assert!(!sk_masked.contains("sk-cp-AbCdEf1234567890XyZ987"), "{sk_masked}");
    }
}

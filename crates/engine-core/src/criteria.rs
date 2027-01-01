//! Unified WASMS Criterion validator and evaluator (`simple`, `regex`, `jsonpath`, `xpath`).
//! Unsupported or malformed expressions fail fast at validation time rather than silently dropping.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock, RwLock};

use regex::Regex;
use serde_json::Value as JsonValue;

use crate::{Criterion, CriterionKind, EngineError, ExchangeMetrics, WireResponse};

/// How many compiled patterns are kept. A job has a few, so this is only a limit for a daemon that runs for long.
const MOST_COMPILED: usize = 1024;

/// The compiled pattern. Compiling takes hundreds of times longer than matching, and the patterns of a job are
/// matched against every response, so each is compiled once and kept. It is shared and not cloned, because a clone
/// of a `Regex` starts with empty scratch memory and fills it again at its first match.
pub fn compiled_regex(pattern: &str) -> Result<Arc<Regex>, regex::Error> {
    static COMPILED: OnceLock<RwLock<HashMap<String, Arc<Regex>>>> = OnceLock::new();
    let compiled = COMPILED.get_or_init(Default::default);
    if let Some(re) = compiled.read().ok().and_then(|c| c.get(pattern).cloned()) {
        return Ok(re);
    }
    let re = Arc::new(Regex::new(pattern)?);
    if let Ok(mut c) = compiled.write() {
        if c.len() >= MOST_COMPILED {
            c.clear();
        }
        c.insert(pattern.to_string(), re.clone());
    }
    Ok(re)
}

/// Evaluation context passed to `evaluate_criterion`.
pub struct EvalContext<'a> {
    pub response: Option<&'a WireResponse>,
    pub metrics: &'a ExchangeMetrics,
    pub vars: &'a BTreeMap<String, String>,
}

/// Validate that a `Criterion` is syntactically well-formed and supported by the engine.
pub fn validate_criterion(c: &Criterion) -> Result<(), EngineError> {
    let cond = c.condition.trim();
    if cond.is_empty() {
        return Err(EngineError::Parse("criterion condition must not be empty".into()));
    }
    match c.kind {
        CriterionKind::Simple => {
            let tokens = tokenize_simple(cond)?;
            let mut parser = SimpleParser::new(&tokens);
            let _ = parser.parse_or()?;
            if parser.pos < parser.tokens.len() {
                return Err(EngineError::Parse(format!(
                    "unexpected trailing token in simple criterion: '{}'",
                    cond
                )));
            }
            Ok(())
        }
        CriterionKind::Regex => {
            if c.context.as_deref().unwrap_or("").trim().is_empty() {
                return Err(EngineError::Parse(
                    "regex criterion requires a non-empty `context`".into(),
                ));
            }
            compiled_regex(cond)
                .map_err(|e| EngineError::Parse(format!("invalid regex criterion '{cond}': {e}")))?;
            Ok(())
        }
        CriterionKind::JsonPath => {
            let (path, _cmp) = split_path_comparison(cond)?;
            if !path.starts_with('$') {
                return Err(EngineError::Parse(format!(
                    "jsonpath criterion must start with '$': '{cond}'"
                )));
            }
            parse_jsonpath_segments(path)?;
            Ok(())
        }
        CriterionKind::XPath => {
            let (path, _cmp) = split_path_comparison(cond)?;
            if !path.starts_with('/') {
                return Err(EngineError::Parse(format!(
                    "xpath criterion must start with '/': '{cond}'"
                )));
            }
            Ok(())
        }
    }
}

/// Evaluate all criteria with logical AND (empty list evaluates to `true`).
pub fn evaluate_all_criteria(
    criteria: &[Criterion],
    ctx: &EvalContext<'_>,
) -> Result<bool, EngineError> {
    for c in criteria {
        if !evaluate_criterion(c, ctx)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn evaluate_criterion(c: &Criterion, ctx: &EvalContext<'_>) -> Result<bool, EngineError> {
    let cond = c.condition.trim();
    match c.kind {
        CriterionKind::Simple => {
            let tokens = tokenize_simple(cond)?;
            let mut parser = SimpleParser::new(&tokens);
            let expr = parser.parse_or()?;
            Ok(eval_simple(&expr, ctx))
        }
        CriterionKind::Regex => {
            let re = compiled_regex(cond)
                .map_err(|e| EngineError::Parse(format!("invalid regex '{cond}': {e}")))?;
            let target = resolve_context_string(c.context.as_deref().unwrap_or("$response.body"), ctx);
            Ok(re.is_match(&target))
        }
        CriterionKind::JsonPath => {
            let target = resolve_context_string(c.context.as_deref().unwrap_or("$response.body"), ctx);
            let Ok(doc) = serde_json::from_str::<JsonValue>(&target) else {
                return Ok(false);
            };
            let (path, cmp) = split_path_comparison(cond)?;
            let segs = parse_jsonpath_segments(path)?;
            let Some(found) = lookup_jsonpath(&doc, &segs) else {
                return Ok(false);
            };
            match cmp {
                None => Ok(!found.is_null()),
                Some((op, rhs)) => Ok(compare_json_value(found, op, rhs)),
            }
        }
        CriterionKind::XPath => {
            let target = resolve_context_string(c.context.as_deref().unwrap_or("$response.body"), ctx);
            let (path, cmp) = split_path_comparison(cond)?;
            let Some(text) = eval_simple_xpath(&target, path) else {
                return Ok(false);
            };
            match cmp {
                None => Ok(true),
                Some((op, rhs)) => Ok(compare_string_or_num(&text, op, &unquote(rhs))),
            }
        }
    }
}

/// Public helper to resolve a JSONPath value from a JSON document (used by `FlowSpec` extractors).
pub fn extract_jsonpath(doc: &JsonValue, path: &str) -> Result<Option<JsonValue>, EngineError> {
    let segs = parse_jsonpath_segments(path.trim())?;
    Ok(lookup_jsonpath(doc, &segs).cloned())
}

/// Public helper to extract text via simplified XPath (used by `FlowSpec` extractors & Criteria).
pub fn eval_simple_xpath(xml: &str, xpath: &str) -> Option<String> {
    // Support `//*[local-name()='faultcode']` and `/Envelope/Body/GetInvoice/invoiceNumber`
    if let Some(local) = extract_local_name_predicate(xpath) {
        return find_xml_element_text(xml, &[local]);
    }
    let parts: Vec<&str> = xpath
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    find_xml_element_text(xml, &parts)
}

fn extract_local_name_predicate(xpath: &str) -> Option<&str> {
    let marker = "local-name()=";
    let pos = xpath.find(marker)?;
    let rest = &xpath[pos + marker.len()..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    Some(&inner[..end])
}

/// Find inner text of an XML element matching a local-name path (namespace-prefix agnostic).
pub fn find_xml_element_text(xml: &str, path: &[&str]) -> Option<String> {
    let (start, end) = find_xml_element_inner_span(xml, path)?;
    Some(xml[start..end].to_string())
}

/// Find byte span `(inner_start, inner_end)` of an XML element matching a local-name path.
pub fn find_xml_element_inner_span(xml: &str, path: &[&str]) -> Option<(usize, usize)> {
    let mut region_start = 0usize;
    let mut region_end = xml.len();

    for &target_local in path {
        let slice = &xml[region_start..region_end];
        let mut cursor = 0usize;
        let mut found = None;

        while let Some(rel_lt) = slice[cursor..].find('<') {
            let tag_start = cursor + rel_lt;
            let after_lt = &slice[tag_start + 1..];
            if after_lt.starts_with('/') || after_lt.starts_with('?') || after_lt.starts_with('!') {
                let rel_gt = after_lt.find('>')?;
                cursor = tag_start + 1 + rel_gt + 1;
                continue;
            }
            let rel_gt = after_lt.find('>')?;
            let tag_content = &after_lt[..rel_gt];
            let self_closing = tag_content.trim_end().ends_with('/');
            let full_name = tag_content
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            let local = full_name.rsplit(':').next().unwrap_or(full_name);

            let open_end = tag_start + 1 + rel_gt + 1;
            if local == target_local && !self_closing {
                // Find matching closing tag for `full_name` (or matching local name).
                let close_pat_exact = format!("</{full_name}>");
                if let Some(rel_close) = slice[open_end..].find(&close_pat_exact) {
                    found = Some((region_start + open_end, region_start + open_end + rel_close));
                    break;
                }
            }
            cursor = open_end;
        }

        let (inner_s, inner_e) = found?;
        region_start = inner_s;
        region_end = inner_e;
    }

    Some((region_start, region_end))
}

fn resolve_context_string(context: &str, ctx: &EvalContext<'_>) -> String {
    let c = context.trim();
    if c == "$response.body" {
        return ctx
            .response
            .map(|r| r.body_text_lossy().into_owned())
            .unwrap_or_default();
    }
    if c == "$response.statusLine" {
        return ctx
            .response
            .map(|r| String::from_utf8_lossy(&r.raw_status_line).into_owned())
            .unwrap_or_default();
    }
    if c == "$statusCode" {
        return ctx
            .metrics
            .status_code
            .map(|s| s.to_string())
            .unwrap_or_default();
    }
    if let Some(hname) = c.strip_prefix("$response.header.") {
        return ctx
            .response
            .and_then(|r| r.header(hname.as_bytes()))
            .map(|h| h.value_str_lossy().into_owned())
            .unwrap_or_default();
    }
    if let Some(var_name) = c.strip_prefix("$vars.") {
        return ctx.vars.get(var_name).cloned().unwrap_or_default();
    }
    if let Some(val) = ctx.vars.get(c.trim_start_matches('$')) {
        return val.clone();
    }
    String::new()
}

// --- JSONPath subset ---

#[derive(Clone, Debug)]
enum JpSegment {
    Key(String),
    Index(usize),
}

fn parse_jsonpath_segments(path: &str) -> Result<Vec<JpSegment>, EngineError> {
    let mut rest = path.strip_prefix('$').ok_or_else(|| {
        EngineError::Parse(format!("jsonpath must start with '$': '{path}'"))
    })?;
    let mut segs = Vec::new();
    while !rest.is_empty() {
        if let Some(after_dot) = rest.strip_prefix('.') {
            let end = after_dot
                .find(['.', '['])
                .unwrap_or(after_dot.len());
            let key = &after_dot[..end];
            if key.is_empty() {
                return Err(EngineError::Parse(format!("empty segment in jsonpath '{path}'")));
            }
            segs.push(JpSegment::Key(key.to_string()));
            rest = &after_dot[end..];
        } else if let Some(after_br) = rest.strip_prefix('[') {
            let close = after_br.find(']').ok_or_else(|| {
                EngineError::Parse(format!("unclosed '[' in jsonpath '{path}'"))
            })?;
            let inner = after_br[..close].trim();
            if (inner.starts_with('\'') && inner.ends_with('\''))
                || (inner.starts_with('"') && inner.ends_with('"'))
            {
                segs.push(JpSegment::Key(inner[1..inner.len() - 1].to_string()));
            } else {
                let idx = inner.parse::<usize>().map_err(|_| {
                    EngineError::Parse(format!("unsupported jsonpath bracket '{inner}' in '{path}'"))
                })?;
                segs.push(JpSegment::Index(idx));
            }
            rest = &after_br[close + 1..];
        } else {
            return Err(EngineError::Parse(format!(
                "unexpected character in jsonpath '{path}' at '{rest}'"
            )));
        }
    }
    Ok(segs)
}

fn lookup_jsonpath<'a>(doc: &'a JsonValue, segs: &[JpSegment]) -> Option<&'a JsonValue> {
    let mut cur = doc;
    for seg in segs {
        cur = match seg {
            JpSegment::Key(k) => cur.as_object()?.get(k)?,
            JpSegment::Index(i) => cur.as_array()?.get(*i)?,
        };
    }
    Some(cur)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

type PathComparison<'a> = (&'a str, Option<(CmpOp, &'a str)>);

fn split_path_comparison(cond: &str) -> Result<PathComparison<'_>, EngineError> {
    // Find comparison operator outside single/double quotes and brackets.
    let bytes = cond.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut bracket_depth = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b'[' {
                bracket_depth += 1;
            } else if b == b']' {
                bracket_depth = bracket_depth.saturating_sub(1);
            } else if bracket_depth == 0 {
                let two = bytes.get(i..i + 2);
                let op_match = match two {
                    Some(b"==") => Some((CmpOp::Eq, 2)),
                    Some(b"!=") => Some((CmpOp::Ne, 2)),
                    Some(b"<=") => Some((CmpOp::Le, 2)),
                    Some(b">=") => Some((CmpOp::Ge, 2)),
                    _ => match b {
                        b'=' => Some((CmpOp::Eq, 1)),
                        b'<' => Some((CmpOp::Lt, 1)),
                        b'>' => Some((CmpOp::Gt, 1)),
                        _ => None,
                    },
                };
                if let Some((op, len)) = op_match {
                    let lhs = cond[..i].trim();
                    let rhs = cond[i + len..].trim();
                    if lhs.is_empty() || rhs.is_empty() {
                        return Err(EngineError::Parse(format!(
                            "incomplete comparison in criterion '{cond}'"
                        )));
                    }
                    return Ok((lhs, Some((op, rhs))));
                }
            }
        }
        i += 1;
    }

    Ok((cond.trim(), None))
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn compare_json_value(found: &JsonValue, op: CmpOp, rhs: &str) -> bool {
    let rhs_trim = rhs.trim();
    match found {
        JsonValue::String(s) => compare_string_or_num(s, op, &unquote(rhs_trim)),
        JsonValue::Number(n) => {
            if let (Some(a), Ok(b)) = (n.as_f64(), rhs_trim.parse::<f64>()) {
                compare_f64(a, op, b)
            } else {
                compare_string_or_num(&n.to_string(), op, &unquote(rhs_trim))
            }
        }
        JsonValue::Bool(b) => {
            let rhs_b = rhs_trim.eq_ignore_ascii_case("true");
            match op {
                CmpOp::Eq => *b == rhs_b,
                CmpOp::Ne => *b != rhs_b,
                _ => false,
            }
        }
        JsonValue::Null => match op {
            CmpOp::Eq => rhs_trim == "null",
            CmpOp::Ne => rhs_trim != "null",
            _ => false,
        },
        other => compare_string_or_num(&other.to_string(), op, &unquote(rhs_trim)),
    }
}

fn compare_f64(a: f64, op: CmpOp, b: f64) -> bool {
    match op {
        CmpOp::Eq => (a - b).abs() < f64::EPSILON,
        CmpOp::Ne => (a - b).abs() >= f64::EPSILON,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
    }
}

fn compare_string_or_num(lhs: &str, op: CmpOp, rhs: &str) -> bool {
    if let (Ok(a), Ok(b)) = (lhs.parse::<f64>(), rhs.parse::<f64>()) {
        return compare_f64(a, op, b);
    }
    match op {
        CmpOp::Eq => lhs == rhs,
        CmpOp::Ne => lhs != rhs,
        CmpOp::Lt => lhs < rhs,
        CmpOp::Le => lhs <= rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Ge => lhs >= rhs,
    }
}

// --- Simple Criterion expression parser ---

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(f64),
    Bool(bool),
    And,
    Or,
    Not,
    LParen,
    RParen,
    Cmp(CmpOp),
}

fn tokenize_simple(input: &str) -> Result<Vec<Tok>, EngineError> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            out.push(Tok::LParen);
            i += 1;
        } else if b == b')' {
            out.push(Tok::RParen);
            i += 1;
        } else if bytes.get(i..i + 2) == Some(b"&&") {
            out.push(Tok::And);
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"||") {
            out.push(Tok::Or);
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"==") {
            out.push(Tok::Cmp(CmpOp::Eq));
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"!=") {
            out.push(Tok::Cmp(CmpOp::Ne));
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b"<=") {
            out.push(Tok::Cmp(CmpOp::Le));
            i += 2;
        } else if bytes.get(i..i + 2) == Some(b">=") {
            out.push(Tok::Cmp(CmpOp::Ge));
            i += 2;
        } else if b == b'<' {
            out.push(Tok::Cmp(CmpOp::Lt));
            i += 1;
        } else if b == b'>' {
            out.push(Tok::Cmp(CmpOp::Gt));
            i += 1;
        } else if b == b'!' {
            out.push(Tok::Not);
            i += 1;
        } else if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(EngineError::Parse(format!(
                    "unterminated string literal in '{input}'"
                )));
            }
            out.push(Tok::Str(input[start..i].to_string()));
            i += 1;
        } else if b.is_ascii_digit() || (b == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let num: f64 = input[start..i].parse().map_err(|_| {
                EngineError::Parse(format!("invalid number '{}' in '{input}'", &input[start..i]))
            })?;
            out.push(Tok::Num(num));
        } else if b == b'$' || b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'.'
                    || bytes[i] == b'-')
            {
                i += 1;
            }
            let ident = &input[start..i];
            match ident {
                "true" => out.push(Tok::Bool(true)),
                "false" => out.push(Tok::Bool(false)),
                _ => out.push(Tok::Ident(ident.to_string())),
            }
        } else {
            return Err(EngineError::Parse(format!(
                "unexpected character '{}' in simple criterion '{input}'",
                b as char
            )));
        }
    }
    Ok(out)
}

#[derive(Debug)]
enum SimpleExpr {
    Or(Box<SimpleExpr>, Box<SimpleExpr>),
    And(Box<SimpleExpr>, Box<SimpleExpr>),
    Not(Box<SimpleExpr>),
    Cmp(SimpleVal, CmpOp, SimpleVal),
    BoolLit(bool),
}

#[derive(Debug)]
enum SimpleVal {
    Ident(String),
    Str(String),
    Num(f64),
    Bool(bool),
}

struct SimpleParser<'a> {
    tokens: &'a [Tok],
    pos: usize,
}

impl<'a> SimpleParser<'a> {
    fn new(tokens: &'a [Tok]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> Result<SimpleExpr, EngineError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Tok::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = SimpleExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<SimpleExpr, EngineError> {
        let mut lhs = self.parse_unary()?;
        while matches!(self.peek(), Some(Tok::And)) {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = SimpleExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<SimpleExpr, EngineError> {
        if matches!(self.peek(), Some(Tok::Not)) {
            self.pos += 1;
            let inner = self.parse_unary()?;
            return Ok(SimpleExpr::Not(Box::new(inner)));
        }
        if matches!(self.peek(), Some(Tok::LParen)) {
            self.pos += 1;
            let inner = self.parse_or()?;
            if !matches!(self.peek(), Some(Tok::RParen)) {
                return Err(EngineError::Parse("missing closing ')' in simple criterion".into()));
            }
            self.pos += 1;
            return Ok(inner);
        }
        let lhs = self.parse_val()?;
        if let Some(Tok::Cmp(op)) = self.peek().cloned() {
            self.pos += 1;
            let rhs = self.parse_val()?;
            Ok(SimpleExpr::Cmp(lhs, op, rhs))
        } else if let SimpleVal::Bool(b) = lhs {
            Ok(SimpleExpr::BoolLit(b))
        } else {
            Err(EngineError::Parse(
                "expected comparison operator in simple criterion".into(),
            ))
        }
    }

    fn parse_val(&mut self) -> Result<SimpleVal, EngineError> {
        let tok = self
            .tokens
            .get(self.pos)
            .ok_or_else(|| EngineError::Parse("unexpected end of simple criterion".into()))?
            .clone();
        self.pos += 1;
        match tok {
            Tok::Ident(s) => Ok(SimpleVal::Ident(s)),
            Tok::Str(s) => Ok(SimpleVal::Str(s)),
            Tok::Num(n) => Ok(SimpleVal::Num(n)),
            Tok::Bool(b) => Ok(SimpleVal::Bool(b)),
            other => Err(EngineError::Parse(format!(
                "expected value, found {other:?}"
            ))),
        }
    }
}

enum RuntimeVal {
    Num(f64),
    Str(String),
    Bool(bool),
    Null,
}

fn resolve_simple_val(v: &SimpleVal, ctx: &EvalContext<'_>) -> RuntimeVal {
    match v {
        SimpleVal::Num(n) => RuntimeVal::Num(*n),
        SimpleVal::Str(s) => RuntimeVal::Str(s.clone()),
        SimpleVal::Bool(b) => RuntimeVal::Bool(*b),
        SimpleVal::Ident(id) => match id.as_str() {
            "$statusCode" => ctx
                .metrics
                .status_code
                .map(|c| RuntimeVal::Num(c as f64))
                .unwrap_or(RuntimeVal::Null),
            "$metrics.ttfb_ms" => ctx
                .metrics
                .timings
                .ttfb
                .map(|d| RuntimeVal::Num(d.as_secs_f64() * 1000.0))
                .unwrap_or(RuntimeVal::Null),
            "$metrics.total_ms" => RuntimeVal::Num(ctx.metrics.timings.total.as_secs_f64() * 1000.0),
            "$metrics.body_bytes" => RuntimeVal::Num(ctx.metrics.response_body_decoded_bytes as f64),
            "$metrics.header_count" => RuntimeVal::Num(ctx.metrics.response_header_count as f64),
            "$response.body" => RuntimeVal::Str(resolve_context_string("$response.body", ctx)),
            other => {
                let s = resolve_context_string(other, ctx);
                if s.is_empty() {
                    RuntimeVal::Null
                } else {
                    RuntimeVal::Str(s)
                }
            }
        },
    }
}

fn eval_simple(expr: &SimpleExpr, ctx: &EvalContext<'_>) -> bool {
    match expr {
        SimpleExpr::BoolLit(b) => *b,
        SimpleExpr::Not(inner) => !eval_simple(inner, ctx),
        SimpleExpr::And(a, b) => eval_simple(a, ctx) && eval_simple(b, ctx),
        SimpleExpr::Or(a, b) => eval_simple(a, ctx) || eval_simple(b, ctx),
        SimpleExpr::Cmp(lhs, op, rhs) => {
            let l = resolve_simple_val(lhs, ctx);
            let r = resolve_simple_val(rhs, ctx);
            match (l, r) {
                (RuntimeVal::Num(a), RuntimeVal::Num(b)) => compare_f64(a, *op, b),
                (RuntimeVal::Str(a), RuntimeVal::Str(b)) => compare_string_or_num(&a, *op, &b),
                (RuntimeVal::Str(a), RuntimeVal::Num(b)) => {
                    compare_string_or_num(&a, *op, &b.to_string())
                }
                (RuntimeVal::Num(a), RuntimeVal::Str(b)) => {
                    compare_string_or_num(&a.to_string(), *op, &b)
                }
                (RuntimeVal::Bool(a), RuntimeVal::Bool(b)) => match op {
                    CmpOp::Eq => a == b,
                    CmpOp::Ne => a != b,
                    _ => false,
                },
                (RuntimeVal::Null, RuntimeVal::Null) => matches!(op, CmpOp::Eq),
                (RuntimeVal::Null, _) | (_, RuntimeVal::Null) => matches!(op, CmpOp::Ne),
                _ => false,
            }
        }
    }
}

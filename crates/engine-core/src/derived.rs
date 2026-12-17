use std::collections::BTreeMap;

use base64::Engine as _;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{EngineError, InsertionPoint, WireRequest};

type HmacSha256Mac = Hmac<Sha256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestFormat {
    #[default]
    HexLower,
    Base64,
    Base64UrlNoPad,
}

/// Declarative per-request value computed AFTER payload insertion (e.g., request HMAC signing,
/// timestamps, UUIDs, unique emails, PKCE challenges).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedField {
    pub target: InsertionPoint,
    pub function: DerivedFunction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fn", rename_all = "snake_case")]
pub enum DerivedFunction {
    NowUnixSeconds,
    NowIso8601,
    UuidV4,
    RandomHex {
        bytes: usize,
    },
    UniqueEmail {
        domain: String,
    },
    Sha256 {
        input_expr: String,
        #[serde(default)]
        output: DigestFormat,
    },
    HmacSha256 {
        key_expr: String,
        message_expr: String,
        #[serde(default)]
        output: DigestFormat,
    },
    PkceS256 {
        verifier_expr: String,
    },
    Template {
        template: String,
    },
}

/// Runtime variable context used while evaluating `DerivedField`s.
#[derive(Clone, Debug, Default)]
pub struct MaterializeContext {
    pub slot_vars: BTreeMap<String, String>,
    pub run_vars: BTreeMap<String, String>,
    pub job_vars: BTreeMap<String, String>,
}

fn format_digest(bytes: &[u8], fmt: DigestFormat) -> Vec<u8> {
    match fmt {
        DigestFormat::HexLower => hex::encode(bytes).into_bytes(),
        DigestFormat::Base64 => base64::engine::general_purpose::STANDARD
            .encode(bytes)
            .into_bytes(),
        DigestFormat::Base64UrlNoPad => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(bytes)
            .into_bytes(),
    }
}

fn resolve_expr(expr: &str, req: &WireRequest, ctx: &MaterializeContext) -> Result<Vec<u8>, EngineError> {
    if expr == "$request.body" {
        return match req {
            WireRequest::Structured { body, .. } => Ok(body.to_vec()),
            WireRequest::RawBytes { bytes } => Ok(bytes.to_vec()),
            WireRequest::RawFrames { .. } => Ok(Vec::new()),
        };
    }
    if expr == "$request.target" {
        return Ok(req.target_bytes().unwrap_or_default().to_vec());
    }
    if expr == "$request.method" {
        return Ok(req.method_bytes().unwrap_or_default().to_vec());
    }
    if let Some(header_name) = expr.strip_prefix("$request.header.") {
        if let WireRequest::Structured { headers, .. } = req {
            if let Some(h) = headers
                .iter()
                .find(|h| h.name_eq_ignore_ascii_case(header_name.as_bytes()))
            {
                return Ok(h.value.to_vec());
            }
        }
        return Ok(Vec::new());
    }
    if let Some(k) = expr.strip_prefix("$slot.") {
        return ctx
            .slot_vars
            .get(k)
            .map(|v| v.as_bytes().to_vec())
            .ok_or_else(|| EngineError::DerivedField(format!("missing $slot.{k}")));
    }
    if let Some(k) = expr.strip_prefix("$run.") {
        return ctx
            .run_vars
            .get(k)
            .map(|v| v.as_bytes().to_vec())
            .ok_or_else(|| EngineError::DerivedField(format!("missing $run.{k}")));
    }
    if let Some(k) = expr.strip_prefix("$job.") {
        return ctx
            .job_vars
            .get(k)
            .map(|v| v.as_bytes().to_vec())
            .ok_or_else(|| EngineError::DerivedField(format!("missing $job.{k}")));
    }

    // Support inline template expansion `{$...}` within literals as well.
    expand_template(expr, req, ctx)
}

fn expand_template(
    template: &str,
    req: &WireRequest,
    ctx: &MaterializeContext,
) -> Result<Vec<u8>, EngineError> {
    let mut out = Vec::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{$") {
        out.extend_from_slice(&rest.as_bytes()[..start]);
        let after = &rest[start + 1..];
        let end = after.find('}').ok_or_else(|| {
            EngineError::DerivedField(format!("unclosed template expression in '{template}'"))
        })?;
        let inner_expr = &after[..end];
        let val = resolve_expr(inner_expr, req, ctx)?;
        out.extend_from_slice(&val);
        rest = &after[end + 1..];
    }
    out.extend_from_slice(rest.as_bytes());
    Ok(out)
}

/// Apply declarative `DerivedField`s in order against the post-insertion `WireRequest`.
pub fn apply_derived_fields(
    mut req: WireRequest,
    fields: &[DerivedField],
    ctx: &MaterializeContext,
) -> Result<WireRequest, EngineError> {
    for field in fields {
        let computed: Vec<u8> = match &field.function {
            DerivedFunction::NowUnixSeconds => Utc::now().timestamp().to_string().into_bytes(),
            DerivedFunction::NowIso8601 => Utc::now().to_rfc3339().into_bytes(),
            DerivedFunction::UuidV4 => Uuid::new_v4().to_string().into_bytes(),
            DerivedFunction::RandomHex { bytes } => {
                let mut buf = vec![0u8; *bytes];
                rand::thread_rng().fill_bytes(&mut buf);
                hex::encode(buf).into_bytes()
            }
            DerivedFunction::UniqueEmail { domain } => {
                let id = Uuid::new_v4().simple().to_string();
                format!("scan-{id}@{domain}").into_bytes()
            }
            DerivedFunction::Sha256 { input_expr, output } => {
                let input = resolve_expr(input_expr, &req, ctx)?;
                let digest = Sha256::digest(&input);
                format_digest(&digest, *output)
            }
            DerivedFunction::HmacSha256 {
                key_expr,
                message_expr,
                output,
            } => {
                let key = resolve_expr(key_expr, &req, ctx)?;
                let msg = resolve_expr(message_expr, &req, ctx)?;
                let mut mac = HmacSha256Mac::new_from_slice(&key)
                    .map_err(|e| EngineError::DerivedField(format!("invalid HMAC key: {e}")))?;
                mac.update(&msg);
                let result = mac.finalize().into_bytes();
                format_digest(&result, *output)
            }
            DerivedFunction::PkceS256 { verifier_expr } => {
                let verifier = resolve_expr(verifier_expr, &req, ctx)?;
                let digest = Sha256::digest(&verifier);
                format_digest(&digest, DigestFormat::Base64UrlNoPad)
            }
            DerivedFunction::Template { template } => expand_template(template, &req, ctx)?,
        };

        req = req.apply_insertions(&[(&field.target, &computed)])?;
    }
    Ok(req)
}

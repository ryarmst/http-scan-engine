//! Declarative multi-step `FlowSpec` runner:
//! extractors (Regex, JSON Pointer/Path, XPath, Header, Cookie, Status, Metrics),
//! value transforms, variable scopes, mixed Send/Pinned/Gate steps, unified `Criterion`
//! branching, and guaranteed `teardown`.

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use base64::Engine as _;
use engine_core::{
    eval_simple_xpath, evaluate_all_criteria, extract_jsonpath, ConnectOptions, CookieJarMode,
    EngineError, EvalContext, ExchangeRecord, ExtractSource, ExtractTarget, Extractor, FlowSpec,
    FlowStep, HashAlg, InsertionPoint, LocatorStep, MetricField, RunOutcome, StepAction,
    TransitionAction, ValueTransform, VarScope,
};
use hmac::{Hmac, Mac};
use engine_core::compiled_regex;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};

use crate::expand::PayloadList;
use crate::job_runner::ScanContext;
use crate::pinned::PinnedConnection;
use crate::session::parse_set_cookie_pair;

type HmacSha256 = Hmac<Sha256>;

/// Expand `{$key}` placeholders against a flat variable map (supports `$run.x`, `$job.x`,
/// `$slot.x`, `$steps.id.name`, `$payload.x`).
pub fn expand_var_template(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{$") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str("{$");
            rest = after;
            break;
        };
        let key = &after[..end];
        if let Some(val) = vars.get(key) {
            out.push_str(val);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

pub fn apply_transforms(
    input: &str,
    transforms: &[ValueTransform],
    vars: &BTreeMap<String, String>,
) -> Result<String, EngineError> {
    let mut cur = input.to_string();
    for t in transforms {
        cur = match t {
            ValueTransform::Trim => cur.trim().to_string(),
            ValueTransform::Lowercase => cur.to_lowercase(),
            ValueTransform::Uppercase => cur.to_uppercase(),
            ValueTransform::UrlEncode => {
                let encoded = engine_core::apply_encodings(
                    cur.as_bytes(),
                    &[engine_core::EncodingStep::UrlEncode],
                );
                String::from_utf8_lossy(&encoded).into_owned()
            }
            ValueTransform::UrlDecode => {
                let mut out = Vec::with_capacity(cur.len());
                let bytes = cur.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'+' {
                        out.push(b' ');
                        i += 1;
                    } else if bytes[i] == b'%' && i + 2 < bytes.len() {
                        if let (Some(hi), Some(lo)) = (
                            (bytes[i + 1] as char).to_digit(16),
                            (bytes[i + 2] as char).to_digit(16),
                        ) {
                            out.push(((hi << 4) | lo) as u8);
                            i += 3;
                            continue;
                        }
                        out.push(bytes[i]);
                        i += 1;
                    } else {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                String::from_utf8_lossy(&out).into_owned()
            }
            ValueTransform::Base64Encode => {
                base64::engine::general_purpose::STANDARD.encode(cur.as_bytes())
            }
            ValueTransform::Base64Decode => {
                let b = base64::engine::general_purpose::STANDARD
                    .decode(cur.as_bytes())
                    .map_err(|e| EngineError::DerivedField(format!("base64 decode failed: {e}")))?;
                String::from_utf8_lossy(&b).into_owned()
            }
            ValueTransform::HexEncode => hex::encode(cur.as_bytes()),
            ValueTransform::HexDecode => {
                let b = hex::decode(cur.as_bytes())
                    .map_err(|e| EngineError::DerivedField(format!("hex decode failed: {e}")))?;
                String::from_utf8_lossy(&b).into_owned()
            }
            ValueTransform::RegexReplace {
                pattern,
                replacement,
            } => {
                let re = compiled_regex(pattern)
                    .map_err(|e| EngineError::DerivedField(format!("bad regex '{pattern}': {e}")))?;
                re.replace_all(&cur, replacement.as_str()).into_owned()
            }
            ValueTransform::Substring { start, len } => {
                let chars: Vec<char> = cur.chars().collect();
                if *start >= chars.len() {
                    String::new()
                } else {
                    let end = len
                        .map(|l| (*start + l).min(chars.len()))
                        .unwrap_or(chars.len());
                    chars[*start..end].iter().collect()
                }
            }
            ValueTransform::Prefix { value } => format!("{value}{cur}"),
            ValueTransform::Suffix { value } => format!("{cur}{value}"),
            ValueTransform::Hash { alg } => match alg {
                HashAlg::Sha256 => hex::encode(Sha256::digest(cur.as_bytes())),
            },
            ValueTransform::Hmac { alg, key_expr } => {
                let key = expand_var_template(key_expr, vars);
                match alg {
                    HashAlg::Sha256 => {
                        let mut mac = HmacSha256::new_from_slice(key.as_bytes())
                            .map_err(|e| EngineError::DerivedField(format!("HMAC key err: {e}")))?;
                        mac.update(cur.as_bytes());
                        hex::encode(mac.finalize().into_bytes())
                    }
                }
            }
            ValueTransform::IntAdd { delta } => {
                let n: i64 = cur.trim().parse().map_err(|e| {
                    EngineError::DerivedField(format!("int_add failed on '{cur}': {e}"))
                })?;
                (n + delta).to_string()
            }
        };
    }
    Ok(cur)
}

pub fn run_extractor(
    ext: &Extractor,
    rec: &ExchangeRecord,
    vars: &BTreeMap<String, String>,
) -> Result<Option<String>, EngineError> {
    let raw: Option<String> = match &ext.source {
        ExtractSource::Regex {
            target,
            pattern,
            group,
        } => {
            let re = compiled_regex(pattern)
                .map_err(|e| EngineError::Parse(format!("invalid extractor regex '{pattern}': {e}")))?;
            let haystack = match (target, &rec.response) {
                (ExtractTarget::Body, Some(r)) => r.body_text_lossy().into_owned(),
                (ExtractTarget::StatusLine, Some(r)) => {
                    String::from_utf8_lossy(&r.raw_status_line).into_owned()
                }
                (ExtractTarget::HeadersRaw, Some(r)) => r
                    .headers
                    .iter()
                    .map(|h| {
                        format!(
                            "{}: {}",
                            String::from_utf8_lossy(&h.name),
                            h.value_str_lossy()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\r\n"),
                (ExtractTarget::RawWire, Some(r)) => r
                    .raw_wire
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default(),
                (_, None) => String::new(),
            };
            re.captures(&haystack)
                .and_then(|c| c.get(*group))
                .map(|m| m.as_str().to_string())
        }
        ExtractSource::JsonPointer { pointer } => rec.response.as_ref().and_then(|r| {
            let doc: JsonValue = serde_json::from_slice(&r.body).ok()?;
            let val = doc.pointer(pointer)?;
            Some(json_val_to_string(val))
        }),
        ExtractSource::JsonPath { path } => match &rec.response {
            Some(r) => match serde_json::from_slice::<JsonValue>(&r.body) {
                Ok(doc) => extract_jsonpath(&doc, path)?.map(|v| json_val_to_string(&v)),
                Err(_) => None,
            },
            None => None,
        },
        ExtractSource::XPath { path } => rec
            .response
            .as_ref()
            .and_then(|r| eval_simple_xpath(&r.body_text_lossy(), path)),
        ExtractSource::Header { name, occurrence } => rec.response.as_ref().and_then(|r| {
            let idx = occurrence.unwrap_or(0);
            r.headers_named(name.as_bytes())
                .nth(idx)
                .map(|h| h.value_str_lossy().into_owned())
        }),
        ExtractSource::Cookie { name } => rec.response.as_ref().and_then(|r| {
            r.headers_named(b"set-cookie")
                .filter_map(|h| parse_set_cookie_pair(&h.value_str_lossy()))
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
        }),
        ExtractSource::StatusCode => rec.metrics.status_code.map(|c| c.to_string()),
        ExtractSource::BodyRaw => rec
            .response
            .as_ref()
            .map(|r| r.body_text_lossy().into_owned()),
        ExtractSource::Metric { field } => Some(match field {
            MetricField::StatusCode => rec.metrics.status_code.unwrap_or(0).to_string(),
            MetricField::TtfbMs => rec
                .metrics
                .timings
                .ttfb
                .map(|d| format!("{:.3}", d.as_secs_f64() * 1000.0))
                .unwrap_or_else(|| "0".into()),
            MetricField::TotalMs => format!("{:.3}", rec.metrics.timings.total.as_secs_f64() * 1000.0),
            MetricField::ResponseBodyBytes => rec.metrics.response_body_decoded_bytes.to_string(),
            MetricField::ResponseLineCount => rec.metrics.response_line_count.to_string(),
            MetricField::ResponseWordCount => rec.metrics.response_word_count.to_string(),
        }),
    };

    let resolved = raw.or_else(|| ext.default.clone());
    match resolved {
        Some(v) => Ok(Some(apply_transforms(&v, &ext.transforms, vars)?)),
        None if ext.required => Err(EngineError::Parse(format!(
            "required extractor '{}' matched nothing",
            ext.name
        ))),
        None => Ok(None),
    }
}

fn json_val_to_string(val: &JsonValue) -> String {
    match val {
        JsonValue::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// How a run ended. A teardown that failed doesn't hide why the steps did.
#[derive(Debug)]
pub struct FlowRun {
    pub steps: Result<RunOutcome, EngineError>,
    pub teardown: Result<(), EngineError>,
}

/// Execute a single run of `steps` (followed by guaranteed `teardown`), sharing `run_vars`
/// and optional per-run cookies / pinned connections.
#[allow(clippy::too_many_arguments)]
pub async fn execute_flow_steps(
    ctx: &ScanContext,
    steps: &[FlowStep],
    teardown: &[FlowStep],
    cookie_mode: CookieJarMode,
    max_steps: usize,
    run_id: &str,
    payload_vars: &BTreeMap<String, String>,
    initial_vars: &BTreeMap<String, String>,
    is_baseline: bool,
) -> FlowRun {
    let mut run_vars: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in initial_vars {
        run_vars.insert(format!("run.{k}"), v.clone());
    }
    for (k, v) in payload_vars {
        run_vars.insert(format!("payload.{k}"), v.clone());
    }

    let mut run_cookies: BTreeMap<String, String> = BTreeMap::new();
    let mut pinned: HashMap<String, Box<dyn PinnedConnection>> = HashMap::new();

    let steps_ended = run_step_list(
        ctx,
        steps,
        cookie_mode,
        max_steps,
        run_id,
        is_baseline,
        &mut run_vars,
        &mut run_cookies,
        &mut pinned,
    )
    .await;

    // Guaranteed teardown execution (even if main steps ended early or errored).
    let mut torn_down = Ok(());
    if !teardown.is_empty() {
        torn_down = run_step_list(
            ctx,
            teardown,
            cookie_mode,
            teardown.len().max(8),
            run_id,
            is_baseline,
            &mut run_vars,
            &mut run_cookies,
            &mut pinned,
        )
        .await
        .map(|_| ());
    }

    FlowRun { steps: steps_ended, teardown: torn_down }
}

#[allow(clippy::too_many_arguments)]
async fn run_step_list(
    ctx: &ScanContext,
    steps: &[FlowStep],
    cookie_mode: CookieJarMode,
    max_steps: usize,
    run_id: &str,
    is_baseline: bool,
    run_vars: &mut BTreeMap<String, String>,
    run_cookies: &mut BTreeMap<String, String>,
    pinned: &mut HashMap<String, Box<dyn PinnedConnection>>,
) -> Result<RunOutcome, EngineError> {
    if steps.is_empty() {
        return Ok(RunOutcome::Completed);
    }

    let id_to_idx: HashMap<&str, usize> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();

    let mut idx = 0usize;
    let mut executed = 0usize;
    let mut retries: HashMap<usize, u32> = HashMap::new();

    while idx < steps.len() {
        ctx.checkpoint().await?;
        executed += 1;
        if executed > max_steps.max(1) {
            return Ok(RunOutcome::Aborted);
        }

        let step = &steps[idx];
        // Build merged view of job + run + payload + step vars for template expansion & criteria.
        let mut merged_vars = ctx.vars_snapshot().await;
        for (k, v) in run_vars.iter() {
            merged_vars.insert(k.clone(), v.clone());
        }

        let last_record: Option<ExchangeRecord> = match &step.action {
            StepAction::Sleep { duration } => {
                tokio::time::sleep(*duration).await;
                None
            }
            StepAction::SetVar {
                scope,
                name,
                value_expr,
                transforms,
            } => {
                let expanded = expand_var_template(value_expr, &merged_vars);
                let val = apply_transforms(&expanded, transforms, &merged_vars)?;
                store_scoped_var(ctx, *scope, &step.id, name, val, run_vars).await;
                None
            }
            StepAction::Send {
                plan,
                bindings,
                pin_connection_alias,
            } => {
                let mut req_plan = plan.clone();
                req_plan.attribution.run_id = Some(run_id.to_string());
                req_plan.attribution.step_id = Some(step.id.clone());
                req_plan.attribution.is_baseline = is_baseline;
                if step.session_slot.is_some() {
                    req_plan.options.session_slot = step.session_slot.clone();
                }

                // Apply per-run cookie jar if enabled.
                if cookie_mode == CookieJarMode::PerRun && !run_cookies.is_empty() {
                    for (cname, cval) in run_cookies.iter() {
                        let ip = InsertionPoint::simple(
                            format!("run-cookie-{cname}"),
                            LocatorStep::CookieValue {
                                name: cname.clone(),
                            },
                        );
                        req_plan.request = req_plan
                            .request
                            .apply_insertions(&[(&ip, cval.as_bytes())])?;
                    }
                }

                // Apply step bindings via InsertionPoints.
                for b in bindings {
                    let val = expand_var_template(&b.value_expr, &merged_vars);
                    req_plan.request = req_plan
                        .request
                        .apply_insertions(&[(&b.target, val.as_bytes())])?;
                }

                let rec = if let Some(alias) = pin_connection_alias {
                    if !pinned.contains_key(alias) {
                        ctx.checkpoint().await?;
                        let started = Instant::now();
                        let connected = match ctx.check(&req_plan) {
                            Err(err) => Err(err),
                            Ok(()) => ctx.connect(
                                &req_plan.target,
                                ConnectOptions {
                                    timeouts: req_plan.options.timeouts.clone(),
                                    tls_profile: req_plan.options.tls_profile.clone(),
                                    http2_profile: req_plan
                                        .options
                                        .client_fingerprint
                                        .as_ref()
                                        .map(|f| f.http2.clone()),
                                    http3_profile: req_plan
                                        .options
                                        .client_fingerprint
                                        .as_ref()
                                        .map(|f| f.http3.clone()),
                                    proxy: req_plan.options.proxy.clone(),
                                    socket_opts: req_plan.options.socket_opts.clone(),
                                },
                            ).await,
                        };
                        let conn = match connected {
                            Ok(conn) => conn,
                            Err(err) => {
                                let took = started.elapsed();
                                ctx.record_failure(&req_plan, Vec::new(), &err, took).await?;
                                ctx.unanswered(&err, &req_plan.options).await;
                                return Err(err);
                            }
                        };
                        pinned.insert(alias.clone(), conn);
                    }
                    let conn = pinned.get_mut(alias).unwrap();
                    let started = Instant::now();
                    let mut options = req_plan.options.clone();
                    ctx.want_whole(&mut options);
                    let sent = conn
                        .send(req_plan.request.clone(), options)
                        .await;
                    let r = match sent {
                        Ok(r) => r,
                        Err(err) if err.is_request_limit() => {
                            ctx.stop_at_limit().await;
                            return Err(err);
                        }
                        Err(err) => {
                            let took = started.elapsed();
                            ctx.record_failure(&req_plan, Vec::new(), &err, took).await?;
                            ctx.unanswered(&err, &req_plan.options).await;
                            return Err(err);
                        }
                    };
                    ctx.record_external_exchange(r.clone(), &req_plan).await?;
                    r
                } else {
                    ctx.send_with_run_vars(req_plan, run_vars).await?
                };

                if cookie_mode == CookieJarMode::PerRun {
                    if let Some(resp) = &rec.response {
                        for h in resp.headers_named(b"set-cookie") {
                            if let Some((k, v)) = parse_set_cookie_pair(&h.value_str_lossy()) {
                                run_cookies.insert(k, v);
                            }
                        }
                    }
                }
                Some(rec)
            }
            StepAction::Gate { strategy, items } => {
                let mut prepared_plans = Vec::with_capacity(items.len());
                for item in items {
                    let mut req_plan = item.plan.clone();
                    req_plan.attribution.run_id = Some(run_id.to_string());
                    req_plan.attribution.step_id = Some(step.id.clone());
                    req_plan.attribution.is_baseline = is_baseline;
                    if step.session_slot.is_some() {
                        req_plan.options.session_slot = step.session_slot.clone();
                    }
                    if cookie_mode == CookieJarMode::PerRun && !run_cookies.is_empty() {
                        for (cname, cval) in run_cookies.iter() {
                            let ip = InsertionPoint::simple(
                                format!("run-cookie-{cname}"),
                                LocatorStep::CookieValue {
                                    name: cname.clone(),
                                },
                            );
                            req_plan.request = req_plan
                                .request
                                .apply_insertions(&[(&ip, cval.as_bytes())])?;
                        }
                    }
                    for b in &item.bindings {
                        let val = expand_var_template(&b.value_expr, &merged_vars);
                        req_plan.request = req_plan
                            .request
                            .apply_insertions(&[(&b.target, val.as_bytes())])?;
                    }
                    // Apply session slot placements before staging the gate.
                    let prepared = ctx.prepare_plan_for_gate(req_plan, run_vars).await?;
                    prepared_plans.push(prepared);
                }
                ctx.release_plans(strategy.clone(), prepared_plans)
                    .await?
                    .exchanges
                    .pop()
            }
        };

        // Run extractors against the step's exchange.
        if let Some(rec) = &last_record {
            for ext in &step.extract {
                if let Some(val) = run_extractor(ext, rec, &merged_vars)? {
                    store_scoped_var(ctx, ext.scope, &step.id, &ext.name, val.clone(), run_vars)
                        .await;
                    merged_vars.insert(format!("steps.{}.{}", step.id, ext.name), val.clone());
                    merged_vars.insert(format!("run.{}", ext.name), val);
                }
            }
        }

        // Evaluate TransitionRules in order using unified WASMS Criteria.
        let mut next_idx = idx + 1;
        for rule in &step.transitions {
            let matched = if rule.when.is_empty() {
                true
            } else if let Some(rec) = &last_record {
                let eval_ctx = EvalContext {
                    response: rec.response.as_ref(),
                    metrics: &rec.metrics,
                    vars: &merged_vars,
                };
                evaluate_all_criteria(&rule.when, &eval_ctx)?
            } else {
                let dummy = engine_core::ExchangeMetrics::default();
                let eval_ctx = EvalContext {
                    response: None,
                    metrics: &dummy,
                    vars: &merged_vars,
                };
                evaluate_all_criteria(&rule.when, &eval_ctx)?
            };

            if matched {
                match &rule.action {
                    TransitionAction::Next => {
                        next_idx = idx + 1;
                    }
                    TransitionAction::Goto { step_id } => {
                        next_idx = *id_to_idx.get(step_id.as_str()).ok_or_else(|| {
                            EngineError::Parse(format!("goto target step '{step_id}' not found"))
                        })?;
                    }
                    TransitionAction::Retry {
                        max_attempts,
                        delay,
                    } => {
                        let count = retries.entry(idx).or_insert(0);
                        if *count < *max_attempts {
                            *count += 1;
                            if !delay.is_zero() {
                                tokio::time::sleep(*delay).await;
                            }
                            next_idx = idx;
                        } else {
                            return Ok(RunOutcome::Aborted);
                        }
                    }
                    TransitionAction::EndRun { outcome } => {
                        return Ok(*outcome);
                    }
                    TransitionAction::TagAndContinue { tag, pin_evidence } => {
                        if let Some(rec) = &last_record {
                            ctx.emit_tag(rec.exchange_id, tag, *pin_evidence).await;
                        }
                        continue; // continue evaluating subsequent rules or advance sequentially
                    }
                    TransitionAction::PauseSlot {
                        slot_id,
                        reason,
                        trigger_id,
                    } => {
                        let effective_slot = slot_id.clone().or_else(|| step.session_slot.clone());
                        ctx.pause_slot_or_job(effective_slot, reason.clone(), trigger_id.clone())
                            .await;
                        next_idx = idx;
                    }
                }
                break;
            }
        }

        idx = next_idx;
    }

    Ok(RunOutcome::Completed)
}

async fn store_scoped_var(
    ctx: &ScanContext,
    scope: VarScope,
    step_id: &str,
    name: &str,
    val: String,
    run_vars: &mut BTreeMap<String, String>,
) {
    match scope {
        VarScope::StepOutput => {
            run_vars.insert(format!("steps.{step_id}.{name}"), val);
        }
        VarScope::Run => {
            run_vars.insert(format!("run.{name}"), val);
        }
        VarScope::Job => {
            ctx.set_job_var(name.to_string(), val).await;
        }
        VarScope::Slot => {
            run_vars.insert(format!("slot.{name}"), val);
        }
    }
}

/// Public helper to execute a `FlowSpec` (single run or iterated over payloads + optional baseline).
///
/// With payloads, a run that fails ends only itself. The others go on, unless the job is stopped. Such a run is not
/// repeated, because nobody knows what its last request did. The job fails if every run did.
pub async fn execute_flow_spec(
    ctx: &ScanContext,
    spec: &FlowSpec,
    payload_sets: &BTreeMap<String, PayloadList>,
) -> Result<(), EngineError> {
    let run = |run_id: String, payload: BTreeMap<String, String>, baseline: bool| async move {
        execute_flow_steps(
            ctx,
            &spec.steps,
            &spec.teardown,
            spec.cookie_jar,
            spec.max_steps_per_run,
            &run_id,
            &payload,
            &spec.initial_vars,
            baseline,
        )
        .await
    };
    if let Some(base_pol) = &spec.baseline {
        for b in 0..base_pol.initial_samples {
            let run_id = format!("baseline-{b}");
            let ended = run(run_id.clone(), BTreeMap::new(), true).await;
            ctx.note_run(&run_id, None, &ended).await;
            ended.steps?;
        }
    }

    let Some(iter_spec) = &spec.iterate_payloads else {
        let ended = run("run-0".into(), BTreeMap::new(), false).await;
        ctx.note_run("run-0", None, &ended).await;
        return ended.steps.map(|_| ());
    };
    let payloads = payload_sets
        .get(&iter_spec.payload_set_ref)
        .ok_or_else(|| {
            EngineError::InvalidTarget(format!(
                "flow payload_set_ref '{}' not found",
                iter_spec.payload_set_ref
            ))
        })?;
    let mut failed = 0;
    let mut first = None;
    for i in 0..payloads.len() {
        ctx.checkpoint().await?;
        let run_id = format!("iter-{i}");
        let payload = BTreeMap::from([(iter_spec.var_name.clone(), payloads.get(i))]);
        let ended = run(run_id.clone(), payload, false).await;
        // What a cancelled job leaves behind isn't the payload's fault.
        ctx.still_going()?;
        ctx.note_run(&run_id, Some(i), &ended).await;
        if let Err(e) = ended.steps {
            failed += 1;
            first.get_or_insert(e);
        }
    }
    match first {
        Some(e) if failed == payloads.len() => Err(EngineError::Batch(format!("all {failed} runs failed, the first with: {e}"))),
        _ => Ok(()),
    }
}

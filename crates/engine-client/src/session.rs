//! Multi-actor `SessionSlotManager`: per-slot credential placements, cookie jars,
//! proactive TTL checks, single-flight `verify_session` verification, and slot-scoped pausing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use engine_core::{
    evaluate_all_criteria, EngineError, EvalContext, ExchangeMetrics, InsertionPoint,
    LocatorStep, MaterializeContext, RequestPlan, SessionPlacement, SessionSlotSpec,
    SessionSlotState, SessionSlotUpdate, SlotCookie, Target, WireRequest, WireResponse,
};
use tokio::sync::{Mutex, Notify};

use crate::cookies::{cookies_for, receive};
use crate::engine::DefaultHttpEngine;
use crate::HttpEngine;

#[derive(Debug, PartialEq, Eq)]
pub enum SlotObserveOutcome {
    /// Session is valid; record exchange normally.
    Ok,
    /// Session expired and slot is now paused; caller should hold & retry after slot resumes.
    ExpiredRetry {
        reason: String,
        newly_paused: bool,
        state_id: Option<String>,
    },
}

struct SlotInner {
    spec: SessionSlotSpec,
    placements: Vec<SessionPlacement>,
    vars: BTreeMap<String, String>,
    cookies: Vec<SlotCookie>,
    established_at: Instant,
    generation: u64,
    paused: bool,
    pause_reason: Option<String>,
}

/// Puts the values of a session into a request. Doing it twice changes nothing more.
pub(crate) fn dress(
    placements: &[SessionPlacement],
    cookies: &[SlotCookie],
    target: &Target,
    req: WireRequest,
) -> Result<WireRequest, EngineError> {
    let req = place(placements, target, req)?;
    let url = target.url_of(&req);
    add_cookies(cookies, target, &url, req)
}

/// The same for a request that `change` puts payloads into afterwards. A payload can lead to another
/// path, and the cookies are those for the path that the request ends up with.
pub(crate) fn dress_and_change(
    placements: &[SessionPlacement],
    cookies: &[SlotCookie],
    target: &Target,
    req: WireRequest,
    change: impl Fn(WireRequest) -> Result<WireRequest, EngineError>,
) -> Result<WireRequest, EngineError> {
    let placed = place(placements, target, req)?;
    let before = target.url_of(&placed);
    let sent = change(add_cookies(cookies, target, &before, placed.clone())?)?;
    let after = target.url_of(&sent);
    if after == before {
        return Ok(sent);
    }
    change(add_cookies(cookies, target, &after, placed)?)
}

/// Placements for an origin that can't be read would never be used, and nothing would say so.
pub(crate) fn check_origins(placements: &[SessionPlacement]) -> Result<(), EngineError> {
    for origin in placements.iter().flat_map(|p| &p.origins) {
        Target::from_url(origin).map_err(|e| {
            EngineError::InvalidTarget(format!("the origin '{origin}' of a session placement can't be read: {e}"))
        })?;
    }
    Ok(())
}

fn place(placements: &[SessionPlacement], target: &Target, mut req: WireRequest) -> Result<WireRequest, EngineError> {
    for p in placements {
        let mut to = p.origins.iter().filter_map(|o| Target::from_url(o).ok());
        if p.origins.is_empty() || to.any(|(t, _)| t.origin_url().eq_ignore_ascii_case(&target.origin_url())) {
            req = req.apply_insertions(&[(&p.target, &p.value)])?;
        }
    }
    Ok(req)
}

fn add_cookies(cookies: &[SlotCookie], target: &Target, url: &str, mut req: WireRequest) -> Result<WireRequest, EngineError> {
    for c in cookies_for(cookies, target, url) {
        let ip = InsertionPoint::simple(
            format!("slot-cookie-{}", c.name),
            LocatorStep::CookieValue { name: c.name.clone() },
        );
        req = req.apply_insertions(&[(&ip, c.value.as_bytes())])?;
    }
    Ok(req)
}

/// A request with a session, and the values it got.
pub struct WithSession {
    pub request: WireRequest,
    pub generation: u64,
    placements: Vec<SessionPlacement>,
    cookies: Vec<SlotCookie>,
}

impl WithSession {
    /// `req` as it was before it got the session, with the session and then with `change`.
    pub(crate) fn changed_by(
        &self,
        target: &Target,
        req: WireRequest,
        change: impl Fn(WireRequest) -> Result<WireRequest, EngineError>,
    ) -> Result<WireRequest, EngineError> {
        dress_and_change(&self.placements, &self.cookies, target, req, change)
    }

    /// Whether `req` has another value where the slot put its own, because a payload changed it.
    /// Its response says nothing about the real session.
    pub fn is_changed_in(&self, target: &Target, req: &WireRequest) -> bool {
        dress(&self.placements, &self.cookies, target, req.clone()).is_ok_and(|own| own != *req)
    }
}

struct SlotHandle {
    state: Mutex<SlotInner>,
    /// Serializes `verify_session` so 16 concurrent 401s trigger only ONE check.
    verify_lock: Mutex<()>,
    resumed_notify: Notify,
}

#[derive(Clone, Default)]
pub struct SessionSlotManager {
    slots: Arc<HashMap<String, Arc<SlotHandle>>>,
}

impl SessionSlotManager {
    pub fn new(specs: Vec<SessionSlotSpec>) -> Self {
        let mut map = HashMap::with_capacity(specs.len());
        for spec in specs {
            let id = spec.slot_id.clone();
            let placements = spec.placements.clone();
            let vars = spec.vars.clone();
            let cookies = spec.cookies.clone();
            map.insert(
                id,
                Arc::new(SlotHandle {
                    state: Mutex::new(SlotInner {
                        spec,
                        placements,
                        vars,
                        cookies,
                        established_at: Instant::now(),
                        generation: 0,
                        paused: false,
                        pause_reason: None,
                    }),
                    verify_lock: Mutex::new(()),
                    resumed_notify: Notify::new(),
                }),
            );
        }
        Self {
            slots: Arc::new(map),
        }
    }

    pub fn has_slot(&self, slot_id: &str) -> bool {
        self.slots.contains_key(slot_id)
    }

    pub async fn paused_slots(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (id, handle) in self.slots.iter() {
            if handle.state.lock().await.paused {
                out.push(id.clone());
            }
        }
        out.sort();
        out
    }

    pub async fn max_auth_retries(&self, slot_id: &str) -> u8 {
        match self.slots.get(slot_id) {
            Some(h) => h.state.lock().await.spec.max_auth_retries,
            None => 0,
        }
    }

    /// Wait until `slot_id` is unpaused (or return immediately if unknown/unpaused).
    pub async fn wait_until_active(&self, slot_id: &str) {
        let Some(handle) = self.slots.get(slot_id) else {
            return;
        };
        loop {
            let notified = handle.resumed_notify.notified();
            if !handle.state.lock().await.paused {
                return;
            }
            notified.await;
        }
    }

    /// Apply slot placements, slot cookies, and slot variables to `req` and `ctx`.
    /// The `generation` shows later whether the slot was refreshed while the request was in flight.
    pub async fn apply_slot(
        &self,
        slot_id: &str,
        target: &Target,
        req: WireRequest,
        ctx: &mut MaterializeContext,
    ) -> Result<WithSession, EngineError> {
        let Some(handle) = self.slots.get(slot_id) else {
            return Err(EngineError::InvalidTarget(format!(
                "unknown session_slot '{slot_id}'"
            )));
        };

        self.wait_until_active(slot_id).await;

        let (placements, cookies, vars, generation) = {
            let st = handle.state.lock().await;
            (st.placements.clone(), st.cookies.clone(), st.vars.clone(), st.generation)
        };
        for (k, v) in vars {
            ctx.slot_vars.insert(k, v);
        }
        let request = dress(&placements, &cookies, target, req)?;
        Ok(WithSession { request, generation, placements, cookies })
    }

    /// What the slot holds now, also after the job has ended.
    pub async fn state(&self, slot_id: &str) -> Option<SessionSlotState> {
        let st = self.slots.get(slot_id)?.state.lock().await;
        Some(SessionSlotState {
            placements: st.placements.clone(),
            vars: st.vars.clone(),
            cookies: st.cookies.clone(),
            paused: st.paused.then(|| st.pause_reason.clone().unwrap_or_default()),
        })
    }

    /// Inspect a response received on `slot_id`:
    /// 1. Updates slot CookieJar from `Set-Cookie`.
    /// 2. Checks proactive TTL expiry or `suspect_expired` criteria.
    /// 3. Runs single-flight `verify_session` check before pausing the slot.
    ///
    /// `changed` says that a payload replaced a value of the slot. The cookies that come back then
    /// belong to nobody.
    #[allow(clippy::too_many_arguments)]
    pub async fn observe_response(
        &self,
        slot_id: &str,
        sent_generation: u64,
        sent: &RequestPlan,
        changed: bool,
        resp: &WireResponse,
        metrics: &ExchangeMetrics,
        engine: &DefaultHttpEngine,
    ) -> Result<SlotObserveOutcome, EngineError> {
        let Some(handle) = self.slots.get(slot_id) else {
            return Ok(SlotObserveOutcome::Ok);
        };

        let (suspect_rules, verify_cfg, state_id, ttl_expired, vars_snap) = {
            let mut st = handle.state.lock().await;
            // A response that was on its way during a renewal belongs to the old session.
            if st.spec.cookie_jar && !changed && st.generation == sent_generation {
                let url = sent.effective_url();
                for h in resp.headers_named(b"set-cookie") {
                    receive(&mut st.cookies, &sent.target, &url, &h.value_str_lossy());
                }
            }
            let ttl_expired = match st.spec.expires_after_secs {
                Some(ttl) => {
                    let margin = st.spec.refresh_margin_secs.unwrap_or(0);
                    let effective = ttl.saturating_sub(margin);
                    st.established_at.elapsed() >= Duration::from_secs(effective)
                }
                None => false,
            };
            (
                st.spec.suspect_expired.clone(),
                st.spec.verify_session.clone(),
                st.spec.state_id.clone(),
                ttl_expired,
                st.vars.clone(),
            )
        };

        let suspect_matched = if !suspect_rules.is_empty() {
            let eval_ctx = EvalContext {
                response: Some(resp),
                metrics,
                vars: &vars_snap,
            };
            evaluate_all_criteria(&suspect_rules, &eval_ctx)?
        } else {
            false
        };

        if !suspect_matched && !ttl_expired {
            return Ok(SlotObserveOutcome::Ok);
        }

        // Single-flight verification lock so N concurrent failures trigger only ONE check!
        let _guard = handle.verify_lock.lock().await;

        {
            let st = handle.state.lock().await;
            // Already refreshed to a newer generation while we were in flight -> just retry!
            if st.generation > sent_generation {
                return Ok(SlotObserveOutcome::ExpiredRetry {
                    reason: "slot already refreshed concurrently".into(),
                    newly_paused: false,
                    state_id,
                });
            }
            // Already paused by another worker -> wait & retry without re-emitting alert.
            if st.paused {
                return Ok(SlotObserveOutcome::ExpiredRetry {
                    reason: st
                        .pause_reason
                        .clone()
                        .unwrap_or_else(|| "slot paused for auth refresh".into()),
                    newly_paused: false,
                    state_id,
                });
            }
        }

        // If a `verify_session` check is configured, run it to distinguish genuine expiry
        // from an expected 401/403 authorization denial!
        if let Some(verify) = verify_cfg {
            let mut verify_plan = verify.request.clone();
            let (placements, cookies, vars) = {
                let st = handle.state.lock().await;
                (st.placements.clone(), st.cookies.clone(), st.vars.clone())
            };
            verify_plan.request = dress(&placements, &cookies, &verify_plan.target, verify_plan.request)?;

            let (target, url) = (verify_plan.target.clone(), verify_plan.effective_url());
            let checked = engine.send(verify_plan).await;
            // A check that the limit of the job has cut short doesn't say whether the session has ended.
            let whole = checked.as_ref().is_ok_and(|rec| rec.metrics.redirect_refused.is_none());
            if let Some(most) = engine.request_limit_reached().filter(|_| !whole) {
                return Err(EngineError::RequestLimit(most));
            }
            if let Ok(vrec) = checked {
                if let Some(vresp) = &vrec.response {
                    let mut st = handle.state.lock().await;
                    if st.spec.cookie_jar && st.generation == sent_generation {
                        for h in vresp.headers_named(b"set-cookie") {
                            receive(&mut st.cookies, &target, &url, &h.value_str_lossy());
                        }
                    }
                    drop(st);
                    let vctx = EvalContext {
                        response: Some(vresp),
                        metrics: &vrec.metrics,
                        vars: &vars,
                    };
                    if evaluate_all_criteria(&verify.valid_criteria, &vctx).unwrap_or(false) {
                        // Session is genuinely alive! The 401/403 was a normal authorization denial.
                        return Ok(SlotObserveOutcome::Ok);
                    }
                }
            }
        }

        // Confirmed expired: pause ONLY this slot!
        let reason = if ttl_expired {
            format!("session slot '{slot_id}' reached proactive TTL refresh window")
        } else {
            format!(
                "session slot '{slot_id}' confirmed expired (status={:?})",
                metrics.status_code
            )
        };
        {
            let mut st = handle.state.lock().await;
            st.paused = true;
            st.pause_reason = Some(reason.clone());
        }

        Ok(SlotObserveOutcome::ExpiredRetry {
            reason,
            newly_paused: true,
            state_id,
        })
    }

    /// Manually pause a single slot (e.g. from `FlowSpec` `TransitionAction::PauseSlot`).
    pub async fn pause_slot(&self, slot_id: &str, reason: String) -> Option<Option<String>> {
        let handle = self.slots.get(slot_id)?;
        let mut st = handle.state.lock().await;
        st.paused = true;
        st.pause_reason = Some(reason);
        Some(st.spec.state_id.clone())
    }

    /// Refresh a slot's credentials/cookies/vars and optionally resume its waiting queue.
    pub async fn update_slot(
        &self,
        slot_id: &str,
        update: SessionSlotUpdate,
        auto_resume: bool,
    ) -> Result<(), EngineError> {
        let handle = self.slots.get(slot_id).ok_or_else(|| {
            EngineError::InvalidTarget(format!("unknown session_slot '{slot_id}'"))
        })?;
        check_origins(update.placements.as_deref().unwrap_or_default())?;

        {
            let mut st = handle.state.lock().await;
            if let Some(placements) = update.placements {
                st.placements = placements;
            }
            if let Some(vars) = update.vars {
                for (k, v) in vars {
                    st.vars.insert(k, v);
                }
            }
            if let Some(cookies) = update.cookies {
                st.cookies = cookies;
            }
            if let Some(ttl) = update.reset_ttl_secs {
                st.spec.expires_after_secs = Some(ttl);
            }
            st.established_at = Instant::now();
            st.generation += 1;
            if auto_resume {
                st.paused = false;
                st.pause_reason = None;
            }
        }

        if auto_resume {
            handle.resumed_notify.notify_waiters();
        }
        Ok(())
    }

    /// Resume all paused slots (used during job cancel so waiting tasks exit cleanly).
    pub async fn unblock_all_for_cancel(&self) {
        for handle in self.slots.values() {
            handle.state.lock().await.paused = false;
            handle.resumed_notify.notify_waiters();
        }
    }
}

/// Extract `(cookie_name, cookie_value)` from a `Set-Cookie` header value.
pub fn parse_set_cookie_pair(raw: &str) -> Option<(String, String)> {
    let first = raw.split(';').next()?.trim();
    let (name, val) = first.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), val.trim().to_string()))
}

/// Helper to create a header-based `SessionPlacement`.
pub fn header_placement(header_name: &'static [u8], value: impl Into<Bytes>) -> SessionPlacement {
    SessionPlacement {
        target: InsertionPoint::simple(
            format!("slot-hdr-{}", String::from_utf8_lossy(header_name)),
            LocatorStep::HeaderValue {
                name: Bytes::from_static(header_name),
                occurrence: None,
            },
        ),
        value: value.into(),
        origins: Vec::new(),
    }
}

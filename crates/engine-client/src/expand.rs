//! Turns the workload of a job into requests. Each is built when its turn comes, so the memory that a job needs
//! doesn't depend on how many it has.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use engine_core::{
    AppliedPayload, BaselinePolicy, CombinatorMode, EngineError, InsertionPoint, PayloadSource, RequestPlan,
    ScanJobSpec, SessionSlotSpec, SkippedTarget, TemplateTarget, WireRequest, WorkloadSpec,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::rate::PayloadStore;
use crate::session::{dress, dress_and_change};

/// The most requests that a job may have, unless the engine was built with another limit.
pub const DEFAULT_MAX_JOB_REQUESTS: u64 = 10_000_000;
/// How many requests can be built without sending them.
pub const MAX_EXPANDED_REQUESTS: u64 = 100_000;

/// The payloads of a set, by position. A range isn't written out.
#[derive(Clone, Debug)]
pub enum PayloadList {
    Items(Arc<Vec<String>>),
    Range { start: i64, step: i64, len: u64 },
}

impl PayloadList {
    fn range(start: i64, end: i64, step: i64) -> Self {
        let step = step.max(1);
        let len = match end >= start {
            true => u64::try_from((end as i128 - start as i128) / step as i128 + 1).unwrap_or(u64::MAX),
            false => 0,
        };
        Self::Range { start, step, len }
    }

    pub fn len(&self) -> u64 {
        match self {
            Self::Items(items) => items.len() as u64,
            Self::Range { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The payload at a position below `len`.
    pub fn get(&self, index: u64) -> String {
        match self {
            Self::Items(items) => items[index as usize].clone(),
            Self::Range { start, step, .. } => (*start as i128 + index as i128 * *step as i128).to_string(),
        }
    }
}

pub(crate) type PayloadSets = BTreeMap<String, PayloadList>;

pub(crate) async fn resolve_payload_sets(sets: &BTreeMap<String, PayloadSource>, store: &PayloadStore) -> Result<PayloadSets, EngineError> {
    let mut out = BTreeMap::new();
    for (name, src) in sets {
        let list = match src {
            PayloadSource::Inline { items, .. } => PayloadList::Items(Arc::new(items.clone())),
            PayloadSource::ContentAddressed { sha256 } => PayloadList::Items(store.get(sha256).await.ok_or_else(|| {
                EngineError::InvalidTarget(format!(
                    "content-addressed payload set '{sha256}' not found in PayloadStore. It has to be uploaded again after a restart"
                ))
            })?),
            PayloadSource::IntRange { start, end, step } => PayloadList::range(*start, *end, *step),
        };
        out.insert(name.clone(), list);
    }
    Ok(out)
}

/// The requests of a job as they are sent, except for derived fields and for what changes in the
/// session slots while the job runs.
#[derive(Clone, Debug, Serialize)]
pub struct ExpandedJob {
    /// In the order in which the job sends them. `attribution.payload_index` has the payload.
    pub requests: Vec<RequestPlan>,
    pub skipped_targets: Vec<SkippedTarget>,
}

/// Payloads with their places. They go into a request after its session, which would replace them.
pub(crate) type Payloads = Vec<(Arc<InsertionPoint>, Bytes)>;

pub(crate) fn applied(payloads: &Payloads) -> Vec<AppliedPayload> {
    let one = |(point, payload): &(Arc<InsertionPoint>, Bytes)| AppliedPayload {
        insertion_point_id: point.id.clone(),
        payload: payload.clone(),
    };
    payloads.iter().map(one).collect()
}

pub(crate) fn insert(mut request: WireRequest, payloads: &Payloads) -> Result<WireRequest, EngineError> {
    for (point, payload) in payloads {
        request = request.apply_insertions(&[(point, payload)])?;
    }
    Ok(request)
}

fn slot_of<'a>(plan: &RequestPlan, slots: &'a [SessionSlotSpec]) -> Option<&'a SessionSlotSpec> {
    let id = plan.options.session_slot.as_ref()?;
    slots.iter().find(|s| s.slot_id == *id)
}

/// The request as it is sent while the slot has its first values.
fn with_payloads(
    plan: &RequestPlan,
    payloads: &Payloads,
    slot: Option<&SessionSlotSpec>,
) -> Result<WireRequest, EngineError> {
    let Some(slot) = slot else {
        return insert(plan.request.clone(), payloads);
    };
    let own = |r| dress(&slot.placements, &slot.cookies, &plan.target, r);
    let request = dress_and_change(&slot.placements, &slot.cookies, &plan.target, plan.request.clone(), |r| insert(r, payloads))?;
    if !slot.suspect_expired.is_empty() && slot.verify_session.is_none() && !payloads.is_empty() && own(request.clone())? != request {
        return Err(EngineError::Insertion(format!(
            "the payload changes a value of the session slot '{}', which needs verify_session to tell a refused payload from an expired session",
            slot.slot_id
        )));
    }
    Ok(request)
}

/// A template with its payloads.
struct Filled {
    base: RequestPlan,
    points: Vec<Arc<InsertionPoint>>,
    sets: Vec<(String, PayloadList)>,
    mode: CombinatorMode,
    baseline: Option<BaselinePolicy>,
    /// Requests with a payload.
    filled: u64,
}

impl Filled {
    fn new(t: &TemplateTarget, payload_sets: &PayloadSets, baseline: Option<&BaselinePolicy>) -> Result<Self, EngineError> {
        let sets = t
            .payload_set_refs
            .iter()
            .map(|r| {
                let list = payload_sets.get(r).ok_or_else(|| EngineError::InvalidTarget(format!("payload_set_ref '{r}' not found")))?;
                Ok((r.clone(), list.clone()))
            })
            .collect::<Result<Vec<_>, EngineError>>()?;
        let mut out = Self {
            base: t.base.clone(),
            points: t.insertion_points.iter().cloned().map(Arc::new).collect(),
            sets,
            mode: t.attack_mode,
            baseline: baseline.cloned(),
            filled: 0,
        };
        let first = out.sets.first().map_or(0, |(_, s)| s.len());
        let points = out.points.len() as u64;
        out.filled = match t.attack_mode {
            CombinatorMode::Sniper => first.checked_mul(points),
            // Without a place for a payload, these would send the same request again and again.
            _ if out.pairs() == 0 => Some(0),
            CombinatorMode::BatteringRam => Some(first),
            // A set without a point doesn't count.
            CombinatorMode::Pitchfork => out.sets[..out.pairs()].iter().map(|(_, s)| s.len()).min(),
            // An empty set first, because the others can already be too many together.
            CombinatorMode::ClusterBomb if out.sets[..out.pairs()].iter().any(|(_, s)| s.is_empty()) => Some(0),
            CombinatorMode::ClusterBomb => out.sets[..out.pairs()].iter().try_fold(1u64, |n, (_, s)| n.checked_mul(s.len())),
        }
        .ok_or_else(too_many)?;
        Ok(out)
    }

    /// How many points have a set of their own.
    fn pairs(&self) -> usize {
        self.points.len().min(self.sets.len())
    }

    fn total(&self) -> Option<u64> {
        let Some(b) = &self.baseline else { return Some(self.filled) };
        let between = match b.every_n_requests {
            Some(n) if n > 0 && self.filled > 0 => (self.filled - 1) / n as u64,
            _ => 0,
        };
        self.filled.checked_add(between)?.checked_add(b.initial_samples as u64)
    }

    /// Which payload goes where in the request at a position: point, set, and position in the set.
    fn places(&self, at: u64) -> Vec<(usize, usize, u64)> {
        match self.mode {
            CombinatorMode::Sniper => {
                let len = self.sets[0].1.len();
                vec![((at / len) as usize, 0, at % len)]
            }
            CombinatorMode::BatteringRam => (0..self.points.len()).map(|p| (p, 0, at)).collect(),
            CombinatorMode::Pitchfork => (0..self.pairs()).map(|i| (i, i, at)).collect(),
            CombinatorMode::ClusterBomb => {
                // Like the digits of a number: the last set changes with every request.
                let mut rest = at;
                let mut out: Vec<_> = (0..self.pairs())
                    .rev()
                    .map(|i| {
                        let len = self.sets[i].1.len();
                        let index = rest % len;
                        rest /= len;
                        (i, i, index)
                    })
                    .collect();
                out.reverse();
                out
            }
        }
    }

    fn payloads(&self, places: &[(usize, usize, u64)]) -> Payloads {
        places.iter().map(|&(point, set, index)| (self.points[point].clone(), Bytes::from(self.sets[set].1.get(index)))).collect()
    }

    /// Tries every payload without keeping the requests. Nobody is there to ask once the job runs.
    fn check(&self, slot: Option<&SessionSlotSpec>) -> Result<(), EngineError> {
        for at in 0..self.filled {
            with_payloads(&self.base, &self.payloads(&self.places(at)), slot)?;
        }
        Ok(())
    }

    fn request(&self, at: u64) -> (RequestPlan, Payloads) {
        let places = self.places(at);
        let payloads = self.payloads(&places);
        let mut plan = self.base.clone();
        for (&(point, set, index), (_, payload)) in places.iter().zip(&payloads) {
            let point = &self.points[point];
            let to = &mut plan.attribution;
            if to.parameter_name.is_none() {
                to.parameter_name = point.parameter_name.clone().or_else(|| Some(point.id.clone()));
            }
            to.payload_set_id = Some(self.sets[set].0.clone());
            to.payload_index = Some(index);
            to.payload_hash = Some(format!("sha256:{}", hex::encode(Sha256::digest(payload))));
        }
        (plan, payloads)
    }

    fn normal(&self) -> (RequestPlan, Payloads) {
        let mut plan = self.base.clone();
        plan.attribution.is_baseline = true;
        (plan, Vec::new())
    }

    fn requests(&self) -> impl Iterator<Item = (RequestPlan, Payloads)> + Send + '_ {
        let samples = self.baseline.as_ref().map_or(0, |b| b.initial_samples);
        let every = self.baseline.as_ref().and_then(|b| b.every_n_requests).unwrap_or(0) as u64;
        let filled = (0..self.filled).flat_map(move |at| {
            let normal = (every > 0 && at > 0 && at.is_multiple_of(every)).then(|| self.normal());
            normal.into_iter().chain(std::iter::once_with(move || self.request(at)))
        });
        (0..samples).map(|_| self.normal()).chain(filled)
    }
}

fn too_many() -> EngineError {
    EngineError::InvalidTarget("the job has more requests than can be counted".into())
}

/// Every request of a job, if they are known before it runs. Checked, but not built yet.
pub(crate) struct Expansion {
    spec: Arc<ScanJobSpec>,
    /// Empty for a list of requests.
    targets: Vec<Filled>,
    pub total: u64,
    pub skipped_targets: Vec<SkippedTarget>,
}

impl Expansion {
    /// `None` for a workload whose requests depend on responses.
    pub async fn new(spec: Arc<ScanJobSpec>, sets: PayloadSets, limit: u64) -> Result<Option<Self>, EngineError> {
        // Checking a million payloads takes seconds, and other jobs have to go on meanwhile.
        tokio::task::spawn_blocking(move || Self::build(spec, &sets, limit))
            .await
            .unwrap_or_else(|e| Err(EngineError::Batch(format!("expansion panicked: {e}"))))
    }

    fn build(spec: Arc<ScanJobSpec>, sets: &PayloadSets, limit: u64) -> Result<Option<Self>, EngineError> {
        let single;
        let (templates, baseline, may_skip) = match &spec.workload {
            WorkloadSpec::Requests { items } => {
                let total = items.len() as u64;
                within(total, limit)?;
                return Ok(Some(Self { spec, targets: Vec::new(), total, skipped_targets: Vec::new() }));
            }
            WorkloadSpec::Templated { base, insertion_points, payload_set_refs, attack_mode, baseline } => {
                single = [TemplateTarget {
                    base: base.clone(),
                    insertion_points: insertion_points.clone(),
                    payload_set_refs: payload_set_refs.clone(),
                    attack_mode: *attack_mode,
                }];
                (&single[..], baseline.as_ref(), false)
            }
            WorkloadSpec::MultiTemplated { targets, baseline } => (&targets[..], baseline.as_ref(), true),
            _ => return Ok(None),
        };

        // Counted before any is tried, so that a job which is far too large is refused at once.
        let filled: Vec<_> = templates.iter().map(|t| Filled::new(t, sets, baseline)).collect();
        within(count(filled.iter().flatten())?, limit)?;

        let mut targets = Vec::with_capacity(templates.len());
        let mut skipped_targets = Vec::new();
        for (index, (template, target)) in templates.iter().zip(filled).enumerate() {
            let checked = target.and_then(|t| t.check(slot_of(&t.base, &spec.session_slots)).map(|()| t));
            match checked {
                Ok(t) => targets.push(t),
                Err(e) if !may_skip => return Err(e),
                Err(e) => skipped_targets.push(SkippedTarget {
                    index,
                    interaction_id: template.base.attribution.interaction_id.clone(),
                    error: e.to_string(),
                }),
            }
        }
        if !skipped_targets.is_empty() && (targets.is_empty() || !spec.execution.skip_invalid_targets) {
            let list: Vec<String> = skipped_targets
                .iter()
                .map(|t| match &t.interaction_id {
                    Some(id) => format!("target {} ({id}): {}", t.index, t.error),
                    None => format!("target {}: {}", t.index, t.error),
                })
                .collect();
            return Err(EngineError::Insertion(format!(
                "{} of {} targets can't be built: {}",
                list.len(),
                templates.len(),
                list.join("; ")
            )));
        }
        let total = count(targets.iter())?;
        Ok(Some(Self { spec, targets, total, skipped_targets }))
    }

    /// Builds the requests one after the other, in the order in which the job sends them.
    pub fn requests(&self) -> impl Iterator<Item = (RequestPlan, Payloads)> + Send + '_ {
        let listed = match &self.spec.workload {
            WorkloadSpec::Requests { items } => &items[..],
            _ => &[],
        };
        listed.iter().map(|p| (p.clone(), Vec::new())).chain(self.targets.iter().flat_map(Filled::requests))
    }

    /// All requests with their payloads in place, for a client that wants to check them.
    pub fn written_out(self) -> Result<ExpandedJob, EngineError> {
        let requests = self
            .requests()
            .map(|(mut plan, payloads)| {
                plan.request = with_payloads(&plan, &payloads, slot_of(&plan, &self.spec.session_slots))?;
                Ok(plan)
            })
            .collect::<Result<_, EngineError>>()?;
        Ok(ExpandedJob { requests, skipped_targets: self.skipped_targets })
    }
}

fn count<'a>(mut targets: impl Iterator<Item = &'a Filled>) -> Result<u64, EngineError> {
    targets.try_fold(0u64, |n, t| n.checked_add(t.total()?)).ok_or_else(too_many)
}

fn within(total: u64, limit: u64) -> Result<(), EngineError> {
    match total <= limit {
        true => Ok(()),
        false => Err(EngineError::InvalidTarget(format!("the job has {total} requests, and at most {limit} are allowed"))),
    }
}

# Design review: http-engine against WASMS

Reviewer: Claude (Opus 5.5), 2026-12-17. Scope: every document in `http-engine/docs/` and the README, read against the WASMS 0.6 model as merged on `main` (schemas, `@wasms/core`, the four examples, ADRs 0017, 0019 and 0022).

## Summary

The transport half of the design is sound and suits its purpose: the non-lossy `WireRequest`, sans-IO codecs, synchronized gates, streaming per-exchange metrics, the safe-scan monitor and the execution/analysis boundary all hold up. None of the findings below question them.

The gaps are at the seam between WASMS and the engine. A `ScanJobSpec` describes either a fixed list of finished requests or one base request with insertion points. A WASMS Interaction describes a request whose values depend on things that only exist at run time:

- which State is acting, and that State's live session (`State.request.inputs`, `$session.*`);
- values computed per request (`computed`: HMAC over the body, timestamps, PKCE), generated per request (`generated`: unique emails) or extracted from an earlier response (CSRF tokens, `$steps.*`);
- earlier steps that must run first (`Workflow.steps`, `bindings`, `teardown`);
- the Principal that owns the target object (`roleRelative`, `Principal.owns`).

The engine cannot express any of these, so the Orchestrator would have to resolve them, which means either pre-computing every request (impossible for per-request values) or making a round trip per request (which loses throughput and timing fidelity). Findings 1 to 5 are about this seam and should be settled before Milestone 3 freezes `ScanJobSpec`. Findings 6 to 10 matter once real scans run. Findings 11 to 14 can wait but affect choices made now.

The recommendations keep ADR 0019's boundary: the engine still never parses a WASMS graph. It gains generic run-time concepts (session slots, derived values, sequences, criteria) that the Orchestrator compiles WASMS into.

## Blocking for WASMS-driven scans

### 1. Sessions are job-global, but WASMS scans are multi-State

`SessionOverrides` and `jobs.updateSession` replace headers and cookies for a whole job, and `trigger_pause` pauses the whole job. WASMS's central test is the authorization matrix: the same Interaction sent as several States (`wasms matrix`, the `roleRelative: other` IDOR probe in the Acme Store example). A job that covers one Interaction across three States needs three live sessions at once.

Further problems with a single override set:

- **Where credentials go.** WASMS State inputs can sit in a header, cookie, query parameter, body field or SOAP header (`State.request.inputs[].location`). Overrides only cover headers and cookies.
- **Rotation.** Many applications rotate the session cookie or CSRF token in `Set-Cookie` on ordinary responses. The engine has no cookie jar, so later requests in the job send stale values.
- **Concurrent refresh.** With 16 requests in flight, an expiry is seen 16 times. Refresh must happen once per session, and the other in-flight requests must be held and retried, not recorded as failures.
- **Proactive refresh.** WASMS records `State.session.expiresAfterSeconds` and `refreshWorkflowRef`. A long job should refresh before expiry rather than wait for failures.

**Recommendation.** Add *session slots* to `ScanJobSpec`: named, per-job credential sets, each with its own placements (any location), cookie jar, refresh policy and pause state. Every `RequestPlan` names its slot. Pausing for refresh pauses only that slot's queue, re-queues the request that detected expiry, and refreshes once. The Orchestrator maps one WASMS State to one slot.

### 2. Session-expiry detection conflicts with authorization testing

The design's expiry trigger is a response rule such as `status == 401 && body ~= 'token_expired'`. In an authorization scan, 401 and 403 are expected results: they are how a denied IDOR probe looks. A rule broad enough to catch a real expiry also fires on every correct denial and pauses the job. A rule narrow enough to avoid that depends on an application-specific body string.

WASMS cannot help yet. Its dispositions (`allowed`, `denied`, `not-found`, `invalid`, …) have no "not authenticated" value, so a 401 from an expired session and a 403 from a correct denial are both `denied`. There is no per-AuthScheme check that tells the two apart.

**Recommendation.**

- *WASMS:* add a session check to `AuthScheme` (an Interaction plus Criteria that succeed for any valid session, for example `GET /me` returns 200), and an `unauthenticated` disposition, or a default `unauthenticated` entry in `Interface.defaultSignatures`.
- *Engine:* when a response matches the "possibly unauthenticated" rule, run the slot's session-check request before deciding. Only a failed check pauses the slot; otherwise the response is recorded as a denial.

### 3. Values that must be computed per request after insertion

`WorkloadSpec::Templated` applies payload bytes at insertion points, then `FixupPolicy` fixes `Content-Length`. WASMS models values that depend on the final request:

- `computed`: `hmac` over `$request.body`, `sha256`, `now`, `uuid`, `random` (`registry/computed-functions.json`). Fuzzing a signed API's body without re-signing gets every request rejected at the signature check, so the fuzz never reaches the parameter.
- `generated`: a unique email per registration request; reused values hit uniqueness checks.
- extraction: a CSRF token taken from an earlier response (`computed.fn: extract`, Observation `outputs`).

`EngineHook::before_request` could do this, but only in-process Rust. It is not reachable through `ScanJobSpec` or JSON-RPC, which is how the Orchestrator drives the engine.

**Recommendation.** Add a declarative per-request pipeline to the job spec: apply insertions → compute derived values (a small built-in function set matching the WASMS registry, plus extraction from earlier responses into slot variables) → apply fixups → send. The order matters and should be fixed in the spec.

### 4. No multi-step sequences inside a job

WASMS Workflows are steps with bindings between them, plus `teardown`. The engine leaves "multi-step login workflows" to the Orchestrator, which works for an occasional login. It does not work when the step under test needs fresh prerequisites on every iteration:

- one-time values: a password-reset token, an OAuth `code` (the OAuth example), a single-use coupon;
- state the test consumes: a cart that checkout empties, a record that a delete test removes;
- race tests: a single-packet gate on "redeem coupon" needs login, add to cart and apply coupon first, per round.

Running those through the Orchestrator means a round trip per payload, and for gated tests the preparation and the release would no longer share the engine's connections and timing.

**Recommendation.** Add `WorkloadSpec::Sequence`: prerequisite steps (with extraction into slot variables) → the templated or gated target request(s) → teardown steps, repeated per iteration or per round. The Orchestrator compiles a WASMS Workflow into it. `Batched` should accept the same prerequisites per round.

### 5. Nothing yet compiles WASMS into `RequestPlan`s

The README places this in the Orchestrator ("Compiles WASMS + Cases into ScanJobSpecs"), but the pieces are not specified:

- `@wasms/rest-transformer` produces raw HTTP text with readable placeholders (`${name}`, `{$session.token}`, `§name§`). The engine needs a structured `WireRequest`, a map from each WASMS parameter to an `InsertionLocator`, and the list of slots and derived values still to fill at run time.
- There is no compiler for `graphql` or `soap` Interactions; the transformer covers `rest` and `document` only.
- The insertion point a check targets is a WASMS concept (parameter name, Shape kind, `semantic`, `hints.doNotFuzz`), while `InsertionLocator` is a wire concept. The mapping between them belongs in the compiler and needs to be lossless enough for results to be written back (finding 10).

**Recommendation.** Define the compiled form ("scan IR") as a versioned schema shared by the Orchestrator and the engine before Milestone 3, and extend the transformer, or a new compiler package, to emit it for all four request protocols. Decide early whether the compiler is TypeScript (beside `@wasms/core`) or Rust (beside the engine); everything else depends on that choice.

## Significant once real scans run

### 6. The insertion model is single-level and replace-only

`InsertionLocator` finds one location, and `EncodingStep` encodes the payload. WASMS values are often nested (`Shape.encodings`, `jwt`, `delimited-list`, `urlencoded-form` and `json-object` kinds): a JSON field inside a base64 cookie, a claim inside a JWT, an item in a comma-separated list. Reaching those needs a chain: locate → decode → locate inside → insert → re-encode outward. The current types cannot express that chain.

Other gaps:

- SOAP parameters are located by `elementPath` and need an XML locator; `RegexGroup` is fragile for XML.
- GraphQL arguments written inline in the query document, rather than as variables, need a GraphQL-aware locator.
- Checks need more operations than "replace with bytes": append, prepend, delete the parameter, duplicate it (parameter pollution), inject into the parameter *name*, and type-aware JSON insertion (a numeric fuzz list into a JSON number must choose between `1 OR 1=1` as a string and raw unquoted text).

**Recommendation.** Make the locator a path of steps, each optionally decoding a layer, and add an insertion operation enum. Add XML and GraphQL locators before SOAP and GraphQL scanning.

### 7. Trigger rules cannot express WASMS Criteria

WASMS signatures are Criteria of type `simple` (comparisons over expressions), `regex`, `jsonpath` or `xpath`, each with a `context` expression. They are used for denied responses, `Control.blockSignature`, rate-limit `enforcementSignature` and Observation signatures. `TriggerRule` supports status, header and body substring or regex. GraphQL denials and many WAF blocks come back as HTTP 200 with a JSON error, which only `jsonpath` expresses (the GraphQL example's denied signature is `$.errors[0].extensions.code == 'FORBIDDEN'`).

**Recommendation.** Implement the WASMS Criterion grammar, or a declared subset, in the engine, and make the Orchestrator reject any WASMS criterion it cannot compile rather than drop it. With a TypeScript and a Rust implementation of the same grammar, publish shared test vectors so the two cannot drift.

### 8. Rate limits, scope and safety need engine-wide, keyed enforcement

- **Rate limits are per job; target limits are not.** Two jobs against one host share the host's limiter. WASMS `Control.rateLimits` are keyed by `ip`, `principal`, `session`, `parameter` or `global`. The engine needs budgets that span jobs, per host and per session slot, which the Orchestrator can seed from observed WASMS rate limits.
- **Scope is deny-only.** `SafetyPolicy` has `scope_excludes`; the monitor table promises a "hard target allowlist", but no field holds it. A WASMS `TargetScope` is primarily an allowlist (`urlRegex`) with `excludes`. Add an allowlist and check it before every socket write, including redirect targets.
- **No safety classes.** WASMS marks each Interaction `safe`, `state-changing`, `destructive` or `external-side-effect` (ADR 0017). As defence in depth, a `RequestPlan` should carry its class and a job its maximum allowed class, and the engine should refuse anything above it.
- **Latency baselines are per job.** A job mixing a 5 ms endpoint with a 2 s report endpoint has no meaningful single baseline. The monitor also works against time-based checks: a true positive (`SLEEP(5)`) looks like drift and pauses the job. Key baselines by Interaction, and let a check declare an expected delay so those requests are judged against it rather than against the drift rule.

### 9. Workloads have no baseline or control requests

Response diffing needs the unmodified request, sent as the same State, close in time to the fuzzed ones. Without it the Analyzer cannot tell a payload effect from caching, a data change or a session change. Timing checks need interleaved baseline samples. Only `SyncStrategy::Paced` interleaves, and only inside a batch.

**Recommendation.** Give templated and sequence workloads a baseline policy (send the base request first and every N requests, tagged as baseline) so each fuzzed exchange has a comparable control in the same job.

### 10. Results lack the attribution needed to write back to WASMS

Correlation rides on free-form `tags` and `metadata` maps (`wasms.interactionRef`, `testCaseId`). To write an Observation or Finding back, the Analyzer needs, per exchange: Interaction, base Observation, State, Contexts, the WASMS parameter, test case, payload identity (which payload set and entry, not only the bytes) and whether the exchange was a baseline. Free-form maps will drift in spelling and go missing.

**Recommendation.** Make the attribution a typed struct on `RequestPlan` and `ExchangeRecord`, carried into every sink and the HAR export.

## Later, but affecting choices now

### 11. Evidence fidelity and hashing

- HAR 1.2 cannot represent what makes some findings provable: raw request bytes for smuggling and malformed-request findings, HTTP/2 frame sequences, pipelining, and a gate's send spread for race findings. WASMS evidence is HAR-only today. Plan a WASMS extension (an optional wire-bytes attachment and batch timing, referenced by hash) rather than losing this at export.
- `HarSink` promises hashes that match WASMS `evidence/<hash>.json`. The canonical form (timing fields removed, keys sorted, retention applied before hashing, `truncated` recorded) is implemented in `@wasms/core` in TypeScript. A Rust copy will differ unless both are tested against shared vectors.
- Redaction: since ADR 0022 WASMS stores evidence as captured unless asked. `results.exportHar`'s `redact` option matches that, and should accept the same rule shape as `toExchange`.

### 12. Protocol and client coverage

- GraphQL and SOAP over HTTP need only compilers (finding 5). WebSocket arrives in Milestone 6, and GraphQL subscriptions depend on it.
- The `document` protocol's client-side facts (DOM sinks, `postMessage` listeners, CSP) and the `js-challenge` and `captcha` client traits are beyond any raw HTTP engine. A browser-based executor will be needed eventually. Keep the Orchestrator's executor interface generic enough to add one.
- Until Milestone 5, targets whose Controls list `tls-fingerprint` or `http2-fingerprint` in `requiredClientTraits` cannot be scanned faithfully. The Orchestrator should compare those traits with `engine.capabilities` and skip or flag rather than scan and misread blocks as results.
- Connection-bound authentication (`ntlm` is in the WASMS registry) requires a session slot to own its connections.

### 13. Job granularity, scale and reproducibility

- `Templated` has one base request. "Apply the numeric fuzz list to every integer parameter" over 200 Interactions and three States becomes 600 jobs, or one `Requests` job with every payload pre-expanded in memory. A workload that holds many templates sharing payload sets, generated lazily, fits the Orchestrator's use better.
- `PayloadSource` file paths live on the engine host, so a job spec is not portable or reproducible. Content-address payload sets, so a Finding can cite the exact job spec and payloads that produced it.
- Pause and resume are in-memory. Decide whether a long job survives a daemon restart (checkpointed sequence position) before the SQLite sink's schema is fixed.

### 14. Smaller points

- The behaviour of the exchange that triggered a pause (retried or recorded) and of requests in flight at that moment should be specified.
- Streaming decompression to compute metrics needs a decoded-size cap, since a hostile target can return a decompression bomb.
- `RedirectPolicy` defaults to `FollowNone`, which suits scanners. When redirects are followed, the scope allowlist (finding 8) must apply to every hop.

## Suggested order of work

1. **Before Milestone 3:** define the scan IR (finding 5) with session slots (1), the derived-value pipeline (3), sequences (4), typed attribution (10) and safety classes and allowlist (8). These shape `ScanJobSpec`, the job runner and the SQLite schema, which are hard to change later.
2. **WASMS changes to propose:** an AuthScheme session check and an `unauthenticated` disposition (2); a wire-bytes evidence extension (11); shared test vectors for Criteria and evidence hashing (7, 11).
3. **With Milestone 3:** criteria support (7), keyed rate budgets and per-Interaction baselines (8), baseline requests (9), and the locator chain and operations (6).
4. **Later:** browser executor, multi-template workloads and job persistence (12, 13).

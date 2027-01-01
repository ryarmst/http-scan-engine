# Flows, SessionSlots & Sandboxed Luau Scripting

When simple single-request fuzzing isn't enough—CSRF tokens, rotating cookies, HMAC-signed bodies, OAuth PKCE handshakes, or conditional retries—`http-engine` offers **three composable levels** that all share the same `ScanContext`, safety guardrails, rate limits, and sinks:

1. **Declarative `FlowSpec`** (JSON/YAML serializable in Scan IR v1)
2. **Sandboxed Luau Scripting** (`engine-script`, Turbo Intruder-style)
3. **Native Rust `ScanProgram`** (full async Rust access to `ScanContext`)

---

## Deterministic Per-Request Materialization Pipeline

Every request inside a job passes through a strict pipeline in order:

1. **`SessionSlot` injection** — injects cookies/headers/query params for the named actor (`alice`, `bob`, `admin`, etc.).
2. **Chained `InsertionPoint`s** — drills through arbitrary nested encodings/structures (e.g., `QueryParam("filter") -> DecodeLayer(Base64) -> JsonPointer("/category")`, or `XmlElementPath`, or `GraphQlInlineArg`) and applies `InsertionOp` (`Replace`, `Prefix`, `Suffix`, `Json`, `Remove`, etc.).
3. **Post-insertion `DerivedField`s** — recomputes dependent values *after* payloads are inserted (e.g., `HmacSha256` request signatures, `PkceS256` code challenges, `Sha256` body hashes, UUIDs/ULIDs, RFC 3339/Unix timestamps).
4. **`FixupPolicy` & `ClientFingerprintProfile`** — computes `Content-Length`, injects `Host`, and applies browser header order (skipped in `verbatim()` mode).
5. **`ScopeGuardrail` & `SafetyClass`** — verifies URL allowlist/excludes and safety ceiling before any byte touches the wire.

---

## Named Multi-Actor `SessionSlot`s & Single-Flight `verify_session`

To prevent false auth-expiry pauses (for example, an expected `403 Forbidden` during an IDOR check vs. an actual `401` expired session):

- Define named `SessionSlotSpec` entries on `ScanJobSpec` (each with its own placements, `CookieJar`, optional `SlotOwned` connection affinity, and TTL).
- Attach `suspect_expired` criteria (using unified WASMS `Criterion`: `Simple`, `Regex`, `JsonPath`, or `XPath`) and a cheap `verify_session` probe (e.g., `GET /api/me`).
- When a worker hits a suspect response, `SessionSlotManager` runs a **single-flight** `verify_session` check:
  - If the probe still succeeds → the `403` was a real authorization denial; the scan continues uninterrupted.
  - If the probe fails → **only that slot** pauses (`EngineEvent::SlotAuthExpired`), other actors keep running, and once the caller supplies fresh credentials via `update_session_slot`, all held requests transparently retry.

---

## Sandboxed Luau Scripting (`engine-script`)

`LuauRuntime` runs user scripts inside an isolated Luau VM (`mlua` with `lua.sandbox(true)`):

- **Zero raw OS/FS/network access:** `io`, `os`, `package`, and `require` are stripped.
- **Hard memory ceiling** (`ScriptLimits::max_memory_bytes`) and **VM interrupt timeout** (`ScriptLimits::timeout_ms`, cleanly halting `while true do end` infinite loops).
- **Scoped execution:** Every `ctx:send(...)` and `ctx:open_gate(...)` routes through `ScanContext`, inheriting `ScopeGuardrail`, `RateBudgetManager`, `HealthMonitor`, and `ExchangeSink`.

### Luau Helper API

| Module | Functions |
| :--- | :--- |
| `http` | `http.get(url)`, `http.post(url, body)`, `http.request(method, url)` returning fluent builders (`:header(k, v)`, `:body(s)`, `:protocol("h2")`, `:slot("alice")`) |
| `extract` | `extract.regex(text, pattern, group?)`, `extract.jsonpath(json_str, expr)`, `extract.xpath(xml_str, expr)` |
| `crypto` | `crypto.sha256_hex(data)`, `crypto.hmac_sha256_hex(key, msg)`, `crypto.base64_encode(s)`, `crypto.base64_decode(s)`, `crypto.uuid()`, `crypto.ulid()` |
| `ctx` | `ctx:send(req)`, `ctx:queue(gate_name, req)`, `ctx:open_gate(gate_name, strategy?)`, `ctx:tag(exchange_id, label, pin?)`, `ctx:set_var(k, v)`, `ctx:payload(set, index)`, `ctx:payload_count(set)`, `ctx:log(msg)` |

### Example Luau Script

```lua
-- Fetch a CSRF token, sign a request with HMAC-SHA256, and fire a 10-way H2 gate
local form = ctx:send(http.get("https://target.local/form"))
local csrf = extract.regex(form.body, 'name="_csrf" value="([^"]+)"', 1)

for i = 1, 10 do
    local payload = '{"attempt":' .. tostring(i) .. '}'
    local sig = crypto.hmac_sha256_hex("shared-secret", payload)
    local req = http.post("https://target.local/redeem", payload)
        :header("Content-Type", "application/json")
        :header("X-CSRF-Token", csrf)
        :header("X-Signature", sig)
    ctx:queue("redeem-race", req)
end

local results = ctx:open_gate("redeem-race", "h2_single_packet")
for _, rec in ipairs(results) do
    if rec.status == 200 then
        ctx:tag(rec.exchange_id, "race-winner", true)
    end
end
```

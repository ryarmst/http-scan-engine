//! Sandboxed embedded scripting runtime (`Luau` via `mlua`) executing Turbo Intruder-style
//! multi-step scripts directly against `engine-client`'s `ScanContext`.
//!
//! Security & isolation guarantees:
//! - `lua.sandbox(true)`: read-only globals, no filesystem (`io`), no shell (`os.execute`),
//!   no dynamic library loading, no raw sockets.
//! - Hard memory ceiling (`ScriptLimits::max_memory_bytes`).
//! - Hard CPU/wall-clock timeout (`ScriptLimits::timeout_ms`) enforced via Luau VM interrupt hook
//!   (stops infinite `while true do end` loops cleanly) + Tokio async timeout.
//! - Every network call routes through `ScanContext`, automatically inheriting `ScopeGuardrail`,
//!   `SafetyClass` ceiling, `RateBudgetManager`, `SessionSlotManager`, `HealthMonitor`, and `ExchangeSink`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use engine_client::{PayloadList, ScanContext, ScanProgram};
use engine_core::{
    eval_simple_xpath, extract_jsonpath, EngineError, ExchangeId, ExchangeRecord,
    ProtocolPreference, RequestPlan, ScriptLanguage, ScriptSpec, SyncStrategy, Target, WireRequest,
};
use hmac::{Hmac, Mac};
use mlua::{
    Function, Lua, LuaOptions, LuaSerdeExt, StdLib, Table, UserData, UserDataMethods,
    Value as LuaValue, VmState,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use ulid::Ulid;

type HmacSha256 = Hmac<Sha256>;

/// Pluggable script runtime trait (Luau implemented; JS/QuickJS can plug in later).
pub trait ScriptRuntime: Send + Sync {
    fn language(&self) -> ScriptLanguage;
    fn validate(&self, spec: &ScriptSpec) -> Result<(), EngineError>;
    fn compile(&self, spec: ScriptSpec) -> Result<Arc<dyn ScanProgram>, EngineError>;
}

/// Default sandboxed Luau runtime.
#[derive(Clone, Debug, Default)]
pub struct LuauRuntime;

impl LuauRuntime {
    pub fn new() -> Self {
        Self
    }
}

fn new_sandboxed_luau() -> Result<Lua, EngineError> {
    let safe_libs =
        StdLib::TABLE | StdLib::STRING | StdLib::UTF8 | StdLib::BIT | StdLib::MATH | StdLib::BUFFER;
    let lua = Lua::new_with(safe_libs, LuaOptions::default())
        .map_err(|e| EngineError::Parse(format!("Luau VM init failed: {e}")))?;
    // Ensure no module-loading or OS globals leak into user scripts.
    let g = lua.globals();
    let _ = g.set("package", LuaValue::Nil);
    let _ = g.set("require", LuaValue::Nil);
    let _ = g.set("io", LuaValue::Nil);
    let _ = g.set("os", LuaValue::Nil);
    Ok(lua)
}

impl ScriptRuntime for LuauRuntime {
    fn language(&self) -> ScriptLanguage {
        ScriptLanguage::Luau
    }

    fn validate(&self, spec: &ScriptSpec) -> Result<(), EngineError> {
        if spec.language != ScriptLanguage::Luau {
            return Err(EngineError::UnsupportedProtocol(format!(
                "script language {:?} not supported by LuauRuntime",
                spec.language
            )));
        }
        let lua = new_sandboxed_luau()?;
        lua.sandbox(true)
            .map_err(|e| EngineError::Parse(format!("Luau sandbox init failed: {e}")))?;
        lua.load(&spec.source)
            .into_function()
            .map_err(|e| EngineError::Parse(format!("Luau syntax error: {e}")))?;
        Ok(())
    }

    fn compile(&self, spec: ScriptSpec) -> Result<Arc<dyn ScanProgram>, EngineError> {
        self.validate(&spec)?;
        Ok(Arc::new(LuauScanProgram { spec }))
    }
}

/// Compiled Luau script implementing `engine_client::ScanProgram`.
pub struct LuauScanProgram {
    spec: ScriptSpec,
}

#[async_trait]
impl ScanProgram for LuauScanProgram {
    async fn run(&self, ctx: ScanContext) -> Result<(), EngineError> {
        let lua = new_sandboxed_luau()?;
        install_host_globals(&lua)?;
        lua.sandbox(true)
            .map_err(|e| EngineError::Parse(format!("Luau sandbox failed: {e}")))?;
        if self.spec.limits.max_memory_bytes > 0 {
            lua.set_memory_limit(self.spec.limits.max_memory_bytes)
                .map_err(|e| EngineError::Parse(format!("Luau set_memory_limit failed: {e}")))?;
        }

        let timeout = Duration::from_millis(self.spec.limits.timeout_ms.max(100));
        let deadline = Instant::now() + timeout;
        lua.set_interrupt(move |_lua| {
            if Instant::now() >= deadline {
                return Err(mlua::Error::RuntimeError(
                    "script exceeded execution timeout".into(),
                ));
            }
            Ok(VmState::Continue)
        });

        // Load user script chunk and fetch its `run(ctx, args)` entrypoint.
        lua.load(&self.spec.source)
            .exec_async()
            .await
            .map_err(|e| EngineError::Parse(format!("Luau script load error: {e}")))?;

        let run_fn: Function = lua
            .globals()
            .get("run")
            .map_err(|_| EngineError::Parse("Luau script must define global `function run(ctx, args)`".into()))?;

        let lua_ctx = LuaScanContext { ctx };
        let lua_args = lua
            .to_value(&self.spec.args)
            .map_err(|e| EngineError::Serialization(format!("args to Lua failed: {e}")))?;

        tokio::time::timeout(timeout, run_fn.call_async::<LuaValue>((lua_ctx, lua_args)))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "script",
                detail: format!("Luau script timed out after {}ms", self.spec.limits.timeout_ms),
            })?
            .map_err(|e| EngineError::Parse(format!("Luau runtime error: {e}")))?;

        Ok(())
    }
}

/// Fluent HTTP request builder userdata exposed to Luau scripts (`http.get(...)`, `http.post(...)`).
#[derive(Clone)]
struct LuaRequest {
    plan: RequestPlan,
}

impl mlua::FromLua for LuaRequest {
    fn from_lua(value: LuaValue, _lua: &Lua) -> mlua::Result<Self> {
        match value {
            LuaValue::UserData(ud) => Ok(ud.borrow::<Self>()?.clone()),
            other => Err(mlua::Error::FromLuaConversionError {
                from: other.type_name(),
                to: "LuaRequest".into(),
                message: Some("expected an http.* request object".into()),
            }),
        }
    }
}

impl UserData for LuaRequest {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("with_header", |_, this, (name, val): (String, String)| {
            let mut next = this.clone();
            next.plan.request = next.plan.request.with_header(name, val);
            Ok(next)
        });
        methods.add_method("with_body", |_, this, body: String| {
            let mut next = this.clone();
            next.plan.request = next.plan.request.with_body(body);
            Ok(next)
        });
        methods.add_method("with_json", |lua, this, val: LuaValue| {
            let json_val: serde_json::Value = lua.from_value(val)?;
            let serialized = serde_json::to_vec(&json_val)
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            let mut next = this.clone();
            next.plan.request = next
                .plan
                .request
                .with_replaced_header("Content-Type", "application/json")
                .with_body(Bytes::from(serialized));
            Ok(next)
        });
        methods.add_method("with_slot", |_, this, slot: String| {
            let mut next = this.clone();
            next.plan.options.session_slot = Some(slot);
            Ok(next)
        });
        methods.add_method("with_protocol", |_, this, proto: String| {
            let pref = match proto.to_ascii_lowercase().as_str() {
                "h1" | "http1" | "http/1.1" => ProtocolPreference::Http1Only,
                "h2" | "http2" | "http/2" => ProtocolPreference::Http2Only,
                "h2c" => ProtocolPreference::Http2PriorKnowledge,
                _ => ProtocolPreference::Auto,
            };
            let mut next = this.clone();
            next.plan.options.protocol = Some(pref);
            next.plan.target.protocol = pref;
            Ok(next)
        });
        methods.add_method("with_tag", |_, this, (k, v): (String, String)| {
            let mut next = this.clone();
            next.plan = next.plan.with_tag(k, v);
            Ok(next)
        });
    }
}

/// Host `ScanContext` userdata exposed as `ctx` in `function run(ctx, args)`.
#[derive(Clone)]
struct LuaScanContext {
    ctx: ScanContext,
}

impl LuaScanContext {
    fn payload_set(&self, name: &str) -> mlua::Result<&PayloadList> {
        self.ctx.payload_set(name).ok_or_else(|| mlua::Error::RuntimeError(format!("the job has no payload set '{name}'")))
    }
}

impl UserData for LuaScanContext {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_async_method("send", |lua, this, req: LuaRequest| async move {
            let rec = this
                .ctx
                .send(req.plan)
                .await
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            exchange_to_lua_table(&lua, &rec)
        });

        methods.add_async_method(
            "queue",
            |_lua, this, (req, gate): (LuaRequest, String)| async move {
                this.ctx
                    .queue(req.plan, &gate)
                    .await
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                Ok(())
            },
        );

        methods.add_async_method(
            "open_gate",
            |lua, this, (gate, opts): (String, Option<Table>)| async move {
                let strategy = parse_lua_sync_strategy(opts)?;
                let batch = this
                    .ctx
                    .open_gate(&gate, strategy)
                    .await
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;

                let tbl = lua.create_table()?;
                tbl.set("batch_id", batch.batch_id.prefixed())?;
                tbl.set("send_spread_ms", batch.send_spread.as_secs_f64() * 1000.0)?;
                let list = lua.create_table()?;
                for (i, ex) in batch.exchanges.iter().enumerate() {
                    list.set(i + 1, exchange_to_lua_table(&lua, ex)?)?;
                }
                tbl.set("exchanges", list)?;
                Ok(tbl)
            },
        );

        methods.add_async_method(
            "emit_tag",
            |_lua, this, (ex_id, tag, pin): (String, String, Option<bool>)| async move {
                let raw_ulid = ex_id.strip_prefix("ex_").unwrap_or(&ex_id);
                let ulid = Ulid::from_string(raw_ulid)
                    .map_err(|e| mlua::Error::RuntimeError(format!("invalid exchange_id: {e}")))?;
                this.ctx
                    .emit_tag(ExchangeId(ulid), &tag, pin.unwrap_or(false))
                    .await;
                Ok(())
            },
        );

        methods.add_async_method(
            "set_var",
            |_lua, this, (key, val): (String, String)| async move {
                this.ctx.set_job_var(key, val).await;
                Ok(())
            },
        );

        methods.add_async_method("get_var", |_lua, this, key: String| async move {
            let snap = this.ctx.vars_snapshot().await;
            Ok(snap.get(&format!("job.{key}")).cloned())
        });

        // One payload at a time, counted from 1 like everything in Luau. `nil` after the last one.
        methods.add_method("payload", |_lua, this, (name, index): (String, u64)| {
            let set = this.payload_set(&name)?;
            Ok((1..=set.len()).contains(&index).then(|| set.get(index - 1)))
        });
        methods.add_method("payload_count", |_lua, this, name: String| Ok(this.payload_set(&name)?.len()));

        methods.add_async_method("sleep_ms", |_lua, this, ms: u64| async move {
            this.ctx
                .checkpoint()
                .await
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(())
        });

        methods.add_async_method("checkpoint", |_lua, this, ()| async move {
            this.ctx
                .checkpoint()
                .await
                .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            Ok(())
        });
    }
}

fn parse_lua_sync_strategy(opts: Option<Table>) -> mlua::Result<SyncStrategy> {
    let Some(t) = opts else {
        return Ok(SyncStrategy::h1_last_byte_sync());
    };
    let name: String = t
        .get::<Option<String>>("strategy")?
        .unwrap_or_else(|| "http1_last_byte_sync".into());
    match name.as_str() {
        "concurrent" => {
            let max: usize = t.get::<Option<usize>>("max_in_flight")?.unwrap_or(16);
            Ok(SyncStrategy::Concurrent { max_in_flight: max })
        }
        "http2_single_packet" => {
            let warm_ping = t.get::<Option<bool>>("warm_ping")?.unwrap_or(true);
            let use_tcp_cork = t.get::<Option<bool>>("use_tcp_cork")?.unwrap_or(true);
            let split = t
                .get::<Option<usize>>("final_frame_split_bytes")?
                .unwrap_or(1);
            Ok(SyncStrategy::Http2SinglePacket {
                warm_ping,
                use_tcp_cork,
                final_frame_split_bytes: split,
            })
        }
        _ => {
            let tail = t.get::<Option<usize>>("tail_bytes")?.unwrap_or(1);
            let delay_ms = t.get::<Option<u64>>("inter_stage_delay_ms")?.unwrap_or(5);
            Ok(SyncStrategy::Http1LastByteSync {
                tail_bytes: tail,
                warmup_connections: true,
                disable_nagle_on_flush: true,
                inter_stage_delay: Duration::from_millis(delay_ms),
            })
        }
    }
}

fn exchange_to_lua_table(lua: &Lua, rec: &ExchangeRecord) -> mlua::Result<Table> {
    let tbl = lua.create_table()?;
    tbl.set("exchange_id", rec.exchange_id.prefixed())?;
    tbl.set("status_code", rec.metrics.status_code)?;
    tbl.set(
        "ttfb_ms",
        rec.metrics
            .timings
            .ttfb
            .map(|d| d.as_secs_f64() * 1000.0),
    )?;
    tbl.set("total_ms", rec.metrics.timings.total.as_secs_f64() * 1000.0)?;
    tbl.set("body_sha256", hex::encode(rec.metrics.body_sha256))?;

    if let Some(resp) = &rec.response {
        tbl.set("body", resp.body_text_lossy().into_owned())?;
        let hdrs = lua.create_table()?;
        for h in &resp.headers {
            let k = String::from_utf8_lossy(&h.name).to_ascii_lowercase();
            hdrs.set(k, h.value_str_lossy().into_owned())?;
        }
        tbl.set("headers", hdrs)?;
    } else {
        tbl.set("body", "")?;
    }

    if let Some(err) = &rec.error {
        tbl.set("error", err.message.clone())?;
    }
    Ok(tbl)
}

fn install_host_globals(lua: &Lua) -> Result<(), EngineError> {
    // 1. `http` builder table
    let http_tbl = lua
        .create_table()
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let mk_req = |method: &'static str| {
        lua.create_function(move |_, url: String| {
            let (target, req_target) =
                Target::from_url(&url).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            Ok(LuaRequest {
                plan: RequestPlan::new(target, WireRequest::method(method, req_target)),
            })
        })
    };

    http_tbl
        .set("get", mk_req("GET").map_err(|e| EngineError::Parse(e.to_string()))?)
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    http_tbl
        .set("post", mk_req("POST").map_err(|e| EngineError::Parse(e.to_string()))?)
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    http_tbl
        .set("put", mk_req("PUT").map_err(|e| EngineError::Parse(e.to_string()))?)
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    http_tbl
        .set("delete", mk_req("DELETE").map_err(|e| EngineError::Parse(e.to_string()))?)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let req_fn = lua
        .create_function(|_, (method, url): (String, String)| {
            let (target, req_target) =
                Target::from_url(&url).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            Ok(LuaRequest {
                plan: RequestPlan::new(target, WireRequest::method(method, req_target)),
            })
        })
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    http_tbl
        .set("request", req_fn)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let raw_fn = lua
        .create_function(|_, (url, raw_wire): (String, String)| {
            let (target, _) =
                Target::from_url(&url).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            Ok(LuaRequest {
                plan: RequestPlan::new(target, WireRequest::raw(raw_wire)),
            })
        })
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    http_tbl
        .set("raw", raw_fn)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    // 2. `extract` helper table
    let extract_tbl = lua
        .create_table()
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let regex_fn = lua
        .create_function(|_, (text, pat, group): (String, String, Option<usize>)| {
            let re = Regex::new(&pat).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            let g = group.unwrap_or(1);
            Ok(re
                .captures(&text)
                .and_then(|c| c.get(g))
                .map(|m| m.as_str().to_string()))
        })
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    extract_tbl
        .set("regex", regex_fn)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let jp_fn = lua
        .create_function(|_, (json_str, pointer): (String, String)| {
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(&json_str) else {
                return Ok(None::<String>);
            };
            Ok(doc.pointer(&pointer).map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            }))
        })
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    extract_tbl
        .set("json_pointer", jp_fn)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let jpath_fn = lua
        .create_function(|_, (json_str, path): (String, String)| {
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(&json_str) else {
                return Ok(None::<String>);
            };
            let found =
                extract_jsonpath(&doc, &path).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            Ok(found.map(|v| match v {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            }))
        })
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    extract_tbl
        .set("json_path", jpath_fn)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let xpath_fn = lua
        .create_function(|_, (xml_str, xpath): (String, String)| {
            Ok(eval_simple_xpath(&xml_str, &xpath))
        })
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    extract_tbl
        .set("xpath", xpath_fn)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    // 3. `crypto` helper table
    let crypto_tbl = lua
        .create_table()
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    crypto_tbl
        .set(
            "sha256_hex",
            lua.create_function(|_, data: String| Ok(hex::encode(Sha256::digest(data.as_bytes()))))
                .map_err(|e| EngineError::Parse(e.to_string()))?,
        )
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    crypto_tbl
        .set(
            "hmac_sha256_hex",
            lua.create_function(|_, (key, data): (String, String)| {
                let mut mac = HmacSha256::new_from_slice(key.as_bytes())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                mac.update(data.as_bytes());
                Ok(hex::encode(mac.finalize().into_bytes()))
            })
            .map_err(|e| EngineError::Parse(e.to_string()))?,
        )
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    crypto_tbl
        .set(
            "base64_encode",
            lua.create_function(|_, data: String| {
                Ok(base64::engine::general_purpose::STANDARD.encode(data.as_bytes()))
            })
            .map_err(|e| EngineError::Parse(e.to_string()))?,
        )
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    crypto_tbl
        .set(
            "base64_decode",
            lua.create_function(|_, data: String| {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(data.as_bytes())
                    .map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            })
            .map_err(|e| EngineError::Parse(e.to_string()))?,
        )
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    let globals = lua.globals();
    globals
        .set("http", http_tbl)
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    globals
        .set("extract", extract_tbl)
        .map_err(|e| EngineError::Parse(e.to_string()))?;
    globals
        .set("crypto", crypto_tbl)
        .map_err(|e| EngineError::Parse(e.to_string()))?;

    Ok(())
}

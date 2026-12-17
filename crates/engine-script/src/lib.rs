//! Placeholder `ScriptRuntime` trait for optional sandboxed scripting (Luau / JS, Milestone 4).

use async_trait::async_trait;
use engine_core::EngineError;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptLanguage {
    Luau,
    Js,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptLimits {
    pub max_memory_bytes: usize,
    pub timeout_ms: u64,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 64 * 1024 * 1024,
            timeout_ms: 60_000,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptSpec {
    pub language: ScriptLanguage,
    pub source: String,
    #[serde(default)]
    pub args: serde_json::Value,
    #[serde(default)]
    pub limits: ScriptLimits,
}

#[async_trait]
pub trait ScriptRuntime: Send + Sync {
    fn language(&self) -> ScriptLanguage;
    fn validate(&self, spec: &ScriptSpec) -> Result<(), EngineError>;
}

//! ratchet-io: everything impure. `git` children (read-only, exec
//! form, `GIT_OPTIONAL_LOCKS=0`), the state directory, the event log, session
//! records, the unified 9-harness hook adapter registry (`harness`), per-harness
//! hook adapters (`settings`, `antigravity`, `codex`, `cursor`, `gemini`, `amp`,
//! `copilot`, `opencode`, `windsurf`, `hermes`), guidance discovery (`skills`), opt-in
//! user-wide guidance (`user_guidance`), plan
//! loading, transcript backtesting, and the watchdog.
#![forbid(unsafe_code)]

pub mod amp;
pub mod antigravity;
pub mod backtest;
pub mod codex;
pub mod copilot;
pub mod cursor;
pub mod gemini;
pub mod git;
pub mod githook;
pub mod harness;
pub mod hermes;
pub mod opencode;
pub mod paths;
pub mod plan;
pub mod settings;
pub mod skills;
pub mod state;
pub mod transcript;
pub mod user_guidance;
pub mod watchdog;
pub mod windsurf;

#[cfg(test)]
mod testutil;

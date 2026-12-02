//! ratchet-hook: hook entry points with the exit discipline.
//!
//! The handlers speak Claude Code's contract. `--harness antigravity`
//! (module `antigravity`) translates that harness's payload into the same
//! event types and the outcome back into its own output contract.
//!
//! Exit discipline (plan section 7):
//! - any internal error, panic, unknown event or payload: exit 0, stdout and
//!   stderr empty;
//! - a deny is JSON on stdout with exit 0 (`HookOutput::deny`);
//! - user-only lines are `{"systemMessage": ...}` on exit 0;
//! - an `--async` handler (shadow-only) prints nothing at all: the harness
//!   would hand its output to the model on the next turn;
//! - an invalid `checks.yaml` is a configuration state, not an internal
//!   error: one user line per session, never a breaker count;
//! - a Stop block is exit 2 with the message on stderr;
//! - no other exit code is ever used.
#![forbid(unsafe_code)]

pub mod amp;
pub mod antigravity;
pub mod codex;
pub mod copilot;
pub mod cursor;
pub mod gemini;
pub mod hermes;
pub mod opencode;
pub mod windsurf;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ratchet_core::stop::{decide_stop_with_retries, StopContext};
use ratchet_core::types::{
    parse_post_tool_use_fast, ArtifactCheck, ChangeSet, Decision, Event, EventKind, Finding,
    HookEvent, HookEventName, HookOutput, HookToolInput, Kind, Level, OpaquePolicy, Plan,
    PostToolUseFailureInput, PostToolUseInput, PreToolUseInput, SessionEntry, SessionRecord,
    SessionStartInput, SessionState, SimpleCommand, StopInput, StopOutcome, StopRecord, ToolCall,
    DENY_MAX_BYTES, MAX_CHANGED_FILES_AT_STOP, STOP_MAX_BYTES,
};
use ratchet_core::{action, artifact, freshness, render};
use ratchet_io::harness::HarnessId;
use ratchet_io::{git, paths, plan, settings, state, watchdog};
use serde::Deserialize;

/// Stdin larger than this is not parsed (fail open).
pub const MAX_STDIN_BYTES: usize = 4 * 1024 * 1024;

/// Internal deadline per event, after which the watchdog exits 0:
/// SessionStart 200 ms, PreToolUse 100 ms, PostToolUse(Failure) 500 ms,
/// Stop 1 s.
pub fn deadline_for(event: HookEventName) -> Duration {
    match event {
        HookEventName::SessionStart => Duration::from_millis(200),
        HookEventName::PreToolUse => Duration::from_millis(100),
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => Duration::from_millis(500),
        HookEventName::Stop => Duration::from_millis(1000),
    }
}

/// Default slow-hook latency threshold per event (half of `deadline_for`):
/// hooks that finish without timing out yet exceed this threshold record an
/// `EventKind::SlowHook` event surfaced by `ratchet doctor` and `ratchet status`.
pub fn slow_threshold_for(event: HookEventName) -> Duration {
    match event {
        HookEventName::SessionStart => Duration::from_millis(100),
        HookEventName::PreToolUse => Duration::from_millis(50),
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => Duration::from_millis(250),
        HookEventName::Stop => Duration::from_millis(500),
    }
}

fn deadline_scale() -> u32 {
    std::env::var("RATCHET_DEADLINE_SCALE")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| (1..=100).contains(n))
        .unwrap_or(1)
}

/// `deadline_for`, stretched by `$RATCHET_DEADLINE_SCALE` (an integer from
/// 1 to 100). The published deadlines assume a release build on an idle
/// machine; the knob exists for debug builds, loaded CI runners and
/// `ratchet doctor` experiments. It can only lengthen a deadline, and the
/// harness `timeout` still bounds the process.
fn effective_deadline(event: HookEventName) -> Duration {
    deadline_for(event) * deadline_scale()
}

/// Optional explicit slow-hook threshold override via `$RATCHET_SLOW_HOOK_MS`:
/// `0` or `off` disables recording; a positive integer overrides the threshold
/// in milliseconds (capped at 60 s).
fn slow_hook_env_override() -> Option<Option<Duration>> {
    let raw = std::env::var("RATCHET_SLOW_HOOK_MS").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "0" || trimmed.eq_ignore_ascii_case("off") {
        return Some(None);
    }
    let ms = trimmed.parse::<u64>().ok()?;
    Some(Some(Duration::from_millis(ms.min(60_000))))
}

fn effective_slow_threshold(event: HookEventName) -> Option<Duration> {
    if let Some(ov) = slow_hook_env_override() {
        return ov;
    }
    Some(slow_threshold_for(event) * deadline_scale())
}

fn cmd_slow_threshold(timeout_secs: u32) -> Option<Duration> {
    if let Some(ov) = slow_hook_env_override() {
        return ov;
    }
    let base_ms = (u64::from(timeout_secs).saturating_mul(500)).min(1_000);
    Some(Duration::from_millis(base_ms) * deadline_scale())
}

/// Where a fail-open of the running invocation is recorded.
#[derive(Debug, Clone)]
struct FailTarget {
    state_dir: PathBuf,
    session_id: String,
    surface: &'static str,
    /// `tool_use_id`: several handlers failing on one call count once.
    call: Option<String>,
}

impl FailTarget {
    fn record(&self, reason: &str) {
        state::record_fail_open(&self.state_dir, &self.session_id, self.surface, reason, self.call.as_deref());
    }
}

/// The arguments after `ratchet hook <event>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// `--stamp <s>`: the `checks.yaml` hash the hooks block was written for.
    pub stamp: Option<String>,
    /// `--pattern <p>`: the program (`Bash(<p> *)`) or glob (`Edit(<p>)`) of
    /// the handler's `if` filter. The process reports only findings of that
    /// pattern, so two handlers matching one call do not report twice.
    pub pattern: Option<String>,
    /// `--async`: the handler runs in the background. Nothing is printed
    /// and no once-per-session line is used up.
    pub quiet: bool,
    /// `--harness <name>`: whose payload is on stdin and whose output
    /// contract is answered (`claude`, `antigravity`, `codex`, `cursor`,
    /// `gemini`, `amp`, `copilot`, `opencode`, `windsurf`, `hermes`, or aliases).
    pub harness: Harness,
}

/// The agent harness that started the hook.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Harness {
    #[default]
    Claude,
    Antigravity,
    Codex,
    Cursor,
    Gemini,
    Amp,
    Copilot,
    OpenCode,
    Windsurf,
    Hermes,
}

impl Harness {
    /// Converts from the unified `ratchet_io::harness::HarnessId`.
    pub const fn from_id(id: HarnessId) -> Self {
        match id {
            HarnessId::Claude => Self::Claude,
            HarnessId::Antigravity => Self::Antigravity,
            HarnessId::Codex => Self::Codex,
            HarnessId::Cursor => Self::Cursor,
            HarnessId::Gemini => Self::Gemini,
            HarnessId::Amp => Self::Amp,
            HarnessId::Copilot => Self::Copilot,
            HarnessId::OpenCode => Self::OpenCode,
            HarnessId::Windsurf => Self::Windsurf,
            HarnessId::Hermes => Self::Hermes,
        }
    }

    /// Converts to the unified `ratchet_io::harness::HarnessId`.
    pub const fn id(self) -> HarnessId {
        match self {
            Self::Claude => HarnessId::Claude,
            Self::Antigravity => HarnessId::Antigravity,
            Self::Codex => HarnessId::Codex,
            Self::Cursor => HarnessId::Cursor,
            Self::Gemini => HarnessId::Gemini,
            Self::Amp => HarnessId::Amp,
            Self::Copilot => HarnessId::Copilot,
            Self::OpenCode => HarnessId::OpenCode,
            Self::Windsurf => HarnessId::Windsurf,
            Self::Hermes => HarnessId::Hermes,
        }
    }

    /// Parses a harness name or alias via `HarnessId::parse`.
    pub fn parse(s: &str) -> Option<Self> {
        HarnessId::parse(s).map(Self::from_id)
    }

    /// True when this harness's `PreToolUse` hook contract supports a native
    /// interactive `"ask"` prompt (`permissionDecision: "ask"` / `permission: "ask"`).
    /// Other harnesses fall back to `deny` + `ratchet approve`.
    pub const fn supports_native_ask(self) -> bool {
        matches!(self, Self::Claude | Self::Cursor)
    }
}

impl Options {
    pub fn parse(args: &[String]) -> Options {
        let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
        let harness = value("--harness")
            .as_deref()
            .and_then(Harness::parse)
            .unwrap_or(Harness::Claude);
        Options { stamp: value("--stamp"), pattern: value("--pattern"), quiet: args.iter().any(|a| a == "--async"), harness }
    }
}

/// The fail-open target of this process, for the watchdog thread (which
/// cannot see `handle`'s locals). Set once the state directory is known.
static WATCHDOG_TARGET: Mutex<Option<FailTarget>> = Mutex::new(None);
/// Ensures the watchdog OS thread is spawned at most once per process.
static WATCHDOG_ARMED: AtomicBool = AtomicBool::new(false);
/// True once a loaded plan opts into `fail_closed: true` on any active non-shadow rule.
static WATCHDOG_FAIL_CLOSED: AtomicBool = AtomicBool::new(false);
/// Active `(event, harness)` for formatting watchdog fail-closed output.
static WATCHDOG_CONTEXT: Mutex<(HookEventName, Harness)> =
    Mutex::new((HookEventName::PreToolUse, Harness::Claude));

fn translate_harness_output(harness: Harness, event: HookEventName, claude: &HookOutput) -> HookOutput {
    match harness {
        Harness::Claude => claude.clone(),
        Harness::Antigravity => antigravity::translate_output(event, claude),
        Harness::Codex => codex::translate_output(event, claude),
        Harness::Cursor => cursor::translate_output(event, claude),
        Harness::Gemini => gemini::translate_output(event, claude),
        Harness::Amp => amp::translate_output(event, claude),
        Harness::Copilot => copilot::translate_output(event, claude),
        Harness::OpenCode => opencode::translate_output(event, claude),
        Harness::Windsurf => windsurf::translate_output(event, claude),
        Harness::Hermes => hermes::translate_output(event, claude),
    }
}

/// Builds a fail-closed deny (`PreToolUse`) or stop block (`Stop`) output in
/// `harness`'s output contract. Non-blocking events stay silent.
pub(crate) fn fail_closed_output(event: HookEventName, harness: Harness, reason: &str) -> HookOutput {
    let clean = render::sanitize(reason);
    let claude = match event {
        HookEventName::PreToolUse => {
            let msg = format!(
                "ratchet: blocked (fail-closed: {clean})\n  why    A rule opts into `fail_closed: true` and hook evaluation failed. Fix the error or run `ratchet doctor`."
            );
            HookOutput::deny(clip(&msg, DENY_MAX_BYTES))
        }
        HookEventName::Stop => {
            let msg = format!(
                "ratchet: stop blocked (fail-closed: {clean})\nA rule opts into `fail_closed: true` and stop evaluation failed. Fix the error or run `ratchet doctor`."
            );
            HookOutput::stop_block(clip(&msg, STOP_MAX_BYTES))
        }
        HookEventName::SessionStart | HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
            return HookOutput::silent();
        }
    };
    translate_harness_output(harness, event, &claude)
}

/// Best-effort check whether the repository at `hint_cwd` (or `current_dir`)
/// has an active non-shadow rule with `fail_closed: true`. Returns `false`
/// when there is no repo, no Ratchet config, or Ratchet is disabled.
pub(crate) fn repo_has_fail_closed(hint_cwd: Option<&Path>) -> bool {
    let cwd = match hint_cwd {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => match std::env::current_dir() {
            Ok(p) => p,
            Err(_) => return false,
        },
    };
    let Some(root) = paths::repo_root(&cwd) else { return false };
    let state_dir = paths::state_dir(&root);
    if state::disabled(&state_dir) {
        return false;
    }
    let cached = match plan::read_cache(&root, &state_dir).or_else(|| plan::build_cache(&root).ok()) {
        Some(c) => c,
        None => return false,
    };
    let plan::CachedPlan::Ready { plan, .. } = cached.result else {
        return false;
    };
    let overrides = state::load_overrides(&state_dir);
    let mut plan = plan.with_overrides(&overrides.wrong);
    if let Some(level) = overrides.force_level {
        plan = plan.with_forced_level(level);
    }
    plan.has_fail_closed()
}

/// Copies write-content fields (`content`, `new_string`, `new_source`, `edits`)
/// from a harness's `tool_input` JSON into a Claude-shaped `tool_input` object
/// so `when: write` `content_pattern` rules work across all harnesses.
pub(crate) fn copy_write_content(dst: &mut serde_json::Value, src: &serde_json::Value) {
    let Some(dst_obj) = dst.as_object_mut() else { return };
    for (src_key, dst_key) in [
        ("content", "content"),
        ("Content", "content"),
        ("CodeContent", "content"),
        ("code", "content"),
        ("new_string", "new_string"),
        ("newString", "new_string"),
        ("new_str", "new_string"),
        ("newText", "new_string"),
        ("ReplacementContent", "new_string"),
        ("Replacement", "new_string"),
        ("new_source", "new_source"),
    ] {
        if !dst_obj.contains_key(dst_key) {
            if let Some(s) = src.get(src_key).and_then(serde_json::Value::as_str) {
                if !s.is_empty() {
                    dst_obj.insert(dst_key.to_owned(), serde_json::Value::String(s.to_owned()));
                }
            }
        }
    }
    if !dst_obj.contains_key("edits") {
        if let Some(edits @ serde_json::Value::Array(_)) = src.get("edits") {
            dst_obj.insert("edits".to_owned(), edits.clone());
        }
    }
}

/// Returns `Some(fail_closed_output)` if `stdin` failed to parse as JSON and
/// the repo opts into `fail_closed: true`; returns `None` otherwise (fail open).
pub(crate) fn fail_closed_on_corrupt(
    event: HookEventName,
    harness: Harness,
    stdin: &[u8],
    reason: &str,
) -> Option<HookOutput> {
    if repo_has_fail_closed(peek_cwd(stdin).as_deref()) {
        Some(fail_closed_output(event, harness, reason))
    } else {
        None
    }
}

fn arm_watchdog_if_needed(enable: bool, event: HookEventName, harness: Harness, started: Instant) {
    if let Ok(mut ctx) = WATCHDOG_CONTEXT.try_lock() {
        *ctx = (event, harness);
    }
    if !enable || WATCHDOG_ARMED.swap(true, Ordering::SeqCst) {
        return;
    }
    let remaining = effective_deadline(event).saturating_sub(started.elapsed());
    watchdog::arm_with_exit(
        remaining,
        Box::new(move || {
            // `try_lock`: never wait on a main thread that is stuck.
            if let Ok(guard) = WATCHDOG_TARGET.try_lock() {
                if let Some(target) = guard.as_ref() {
                    target.record("internal deadline exceeded");
                }
            }
            let fc = WATCHDOG_FAIL_CLOSED.load(Ordering::SeqCst)
                || catch_unwind(AssertUnwindSafe(|| repo_has_fail_closed(None))).unwrap_or(false);
            if !fc {
                return 0;
            }
            let (ev, h) = WATCHDOG_CONTEXT.try_lock().map(|g| *g).unwrap_or((event, harness));
            let out = fail_closed_output(ev, h, "internal deadline exceeded");
            if !out.stdout.is_empty() {
                let mut w = std::io::stdout();
                let _ = w.write_all(out.stdout.as_bytes());
                let _ = w.flush();
            }
            if !out.stderr.is_empty() {
                let mut w = std::io::stderr();
                let _ = w.write_all(out.stderr.as_bytes());
                let _ = w.flush();
            }
            if out.exit_code == 2 { 2 } else { 0 }
        }),
    );
}

/// The process entry for `ratchet hook <event> [--stamp <s>]`. Never
/// returns and never exits with a code other than 0 or 2.
///
/// Order: `RATCHET=0` exits 0 before reading stdin; parse the event name
/// (unknown: exit 0); arm the watchdog immediately for git-spawning events
/// (`SessionStart`, `Stop`) and lazily on cache miss or git spawn for hot
/// paths (`PreToolUse`, `PostToolUse`); read stdin (capped); run `handle`
/// inside `catch_unwind` with the panic hook silenced; on error or panic
/// record a fail-open and exit 0 silently (or fail closed when an active
/// rule sets `fail_closed: true`); otherwise write `HookOutput` and
/// exit with its code.
pub fn main_entry(event: &str, args: &[String]) -> ! {
    if std::env::var_os("RATCHET").is_some_and(|v| v == "0") {
        std::process::exit(0);
    }
    // A panic must not print: stderr is part of the contract.
    std::panic::set_hook(Box::new(|_| {}));
    let output = catch_unwind(AssertUnwindSafe(|| run_entry(event, args))).unwrap_or_else(|_| {
        catch_unwind(AssertUnwindSafe(|| {
            let options = Options::parse(args);
            if let Some(ev) = parse_harness_event(options.harness, event) {
                if repo_has_fail_closed(None) {
                    return fail_closed_output(ev, options.harness, "panic in hook runtime");
                }
            }
            HookOutput::silent()
        }))
        .unwrap_or_default()
    });
    watchdog::disarm();
    let code = if output.exit_code == 2 { 2 } else { 0 };
    if !output.stdout.is_empty() {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(output.stdout.as_bytes());
        let _ = out.flush();
    }
    if !output.stderr.is_empty() {
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(output.stderr.as_bytes());
        let _ = err.flush();
    }
    std::process::exit(code);
}

/// True when stdin is a regular file (so `read_to_end` cannot block forever
/// waiting on a peer writer). Pipes, FIFOs, sockets, ttys, and errors return
/// `false` so the watchdog is armed before reading stdin.
fn stdin_is_regular_file() -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata("/dev/stdin").is_ok_and(|m| m.is_file())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn parse_harness_event(harness: Harness, event: &str) -> Option<HookEventName> {
    match harness {
        Harness::Claude | Harness::Antigravity => HookEventName::parse(event),
        Harness::Codex => codex::parse_event(event),
        Harness::Cursor => cursor::parse_event(event),
        Harness::Gemini => gemini::parse_event(event),
        Harness::Amp => amp::parse_event(event),
        Harness::Copilot => copilot::parse_event(event),
        Harness::OpenCode => opencode::parse_event(event),
        Harness::Windsurf => windsurf::parse_event(event),
        Harness::Hermes => hermes::parse_event(event),
    }
}

fn run_entry(event: &str, args: &[String]) -> HookOutput {
    let started = Instant::now();
    let options = Options::parse(args);

    if options.harness == Harness::Antigravity && antigravity::is_post_invocation(event) {
        if !stdin_is_regular_file() {
            arm_watchdog_if_needed(true, HookEventName::PreToolUse, options.harness, started);
        }
        let mut stdin = Vec::new();
        let read = std::io::stdin().lock().take(MAX_STDIN_BYTES as u64 + 1).read_to_end(&mut stdin);
        if read.is_err() || stdin.len() > MAX_STDIN_BYTES {
            return HookOutput::silent();
        }
        return antigravity::handle_post_invocation(&stdin);
    }

    let Some(event) = parse_harness_event(options.harness, event) else { return HookOutput::silent() };
    // Arm immediately when stdin is not a regular file (a pipe that never
    // closes must still hit the watchdog deadline) or for git-spawning events
    // (`SessionStart`, `Stop`). On regular-file stdin, defer spawning the
    // watchdog thread on warm PreToolUse/PostToolUse until cache miss or git.
    if matches!(event, HookEventName::SessionStart | HookEventName::Stop) || !stdin_is_regular_file() {
        arm_watchdog_if_needed(true, event, options.harness, started);
    }

    let mut stdin = Vec::new();
    let read = std::io::stdin().lock().take(MAX_STDIN_BYTES as u64 + 1).read_to_end(&mut stdin);
    if read.is_err() || stdin.len() > MAX_STDIN_BYTES {
        if repo_has_fail_closed(None) {
            return fail_closed_output(event, options.harness, "unreadable or oversized hook payload");
        }
        return HookOutput::silent();
    }
    let mut output = handle_with_entry(event, &stdin, &options, true, started);
    // Copilot treats any non-zero exit code as fail-closed (deny). Guarantee
    // exit 0 across every Copilot path, including fail-open / fallback paths.
    if options.harness == Harness::Copilot {
        output.exit_code = 0;
    }
    output
}

/// Handles one event from raw stdin bytes without exiting (testable).
/// Internal errors are returned as `HookOutput::silent()` after recording a
/// fail-open. Checks the `disabled` marker and the session breaker first
/// (one `stat` each), finds the repo root from the payload's `cwd`, loads
/// the plan with overrides, and dispatches to the handlers below.
/// `stamp` is the `--stamp` argument, if given.
pub fn handle(event: HookEventName, stdin: &[u8], stamp: Option<&str>) -> HookOutput {
    handle_with(event, stdin, &Options { stamp: stamp.map(str::to_owned), ..Options::default() })
}

/// `handle` with every command-line option.
pub fn handle_with(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_with_entry(event, stdin, options, false, Instant::now())
}

/// Dispatches by raw event name string (including harness-specific events
/// such as Antigravity's `PostInvocation`, Cursor's `beforeShellExecution`,
/// Gemini's `BeforeTool`, Amp's `tool.call`, Copilot's `agentStop`,
/// OpenCode's `tool.execute.before`, Windsurf's `pre_run_command`) without
/// exiting.
pub fn handle_event(event: &str, stdin: &[u8], options: &Options) -> HookOutput {
    if options.harness == Harness::Antigravity && antigravity::is_post_invocation(event) {
        return antigravity::handle_post_invocation(stdin);
    }
    let Some(event) = parse_harness_event(options.harness, event) else { return HookOutput::silent() };
    handle_with(event, stdin, options)
}

fn handle_with_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    match options.harness {
        Harness::Claude => handle_claude_entry(event, stdin, options, arm_watchdog, started),
        Harness::Antigravity => antigravity::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Codex => codex::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Cursor => cursor::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Gemini => gemini::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Amp => amp::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Copilot => copilot::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::OpenCode => opencode::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Windsurf => windsurf::handle_entry(event, stdin, options, arm_watchdog, started),
        Harness::Hermes => hermes::handle_entry(event, stdin, options, arm_watchdog, started),
    }
}

/// One event in Claude Code's shapes (stdin and `HookOutput`).
pub(crate) fn handle_claude_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    let mut target: Option<FailTarget> = None;
    let mut fail_closed = false;
    let result = catch_unwind(AssertUnwindSafe(|| {
        dispatch(event, stdin, options, arm_watchdog, started, &mut target, &mut fail_closed)
    }));
    let reason = match result {
        // An async handler's output would reach the model: print nothing.
        Ok(Ok(_)) if options.quiet => return HookOutput::silent(),
        Ok(Ok(output)) => return output,
        Ok(Err(err)) => format!("{err:#}"),
        Err(panic) => {
            let text = panic
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            format!("panic: {text}")
        }
    };
    if let Some(target) = &target {
        // Recording must not turn into a failure of its own.
        let _ = catch_unwind(AssertUnwindSafe(|| target.record(&reason)));
    }
    let should_fail_closed = !options.quiet
        && (fail_closed
            || catch_unwind(AssertUnwindSafe(|| repo_has_fail_closed(peek_cwd(stdin).as_deref())))
                .unwrap_or(false));
    if should_fail_closed {
        return fail_closed_output(event, Harness::Claude, &reason);
    }
    HookOutput::silent()
}

/// Best-effort zero-alloc peek of `"cwd"` near the start of a JSON payload
/// so `PostToolUse` can consult the warm `plan.cache.json` before streaming
/// past a multi-megabyte `tool_response`.
fn peek_cwd(stdin: &[u8]) -> Option<PathBuf> {
    let window = &stdin[..stdin.len().min(8192)];
    let needle = b"\"cwd\"";
    let mut pos = 0;
    while let Some(rel) = window[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut i = pos + rel + needle.len();
        while i < window.len() && window[i].is_ascii_whitespace() {
            i += 1;
        }
        if window.get(i) == Some(&b':') {
            i += 1;
            while i < window.len() && window[i].is_ascii_whitespace() {
                i += 1;
            }
            if window.get(i) == Some(&b'"') {
                let start = i;
                i += 1;
                while i < window.len() {
                    match window[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            if let Ok(s) = serde_json::from_slice::<String>(&window[start..=i]) {
                                if !s.is_empty() {
                                    return Some(PathBuf::from(s));
                                }
                            }
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
        }
        pos += rel + needle.len();
    }
    None
}

/// Loads the session plan, reusing a preloaded warm `PlanCache` when available
/// and arming the watchdog before any cache-miss rebuild.
fn load_session_plan_deferred(
    root: &Path,
    state_dir: &Path,
    event: HookEventName,
    harness: Harness,
    arm_watchdog: bool,
    started: Instant,
    preloaded: Option<plan::PlanCache>,
) -> anyhow::Result<(plan::SessionPlan, bool)> {
    let cached = match preloaded.or_else(|| plan::read_cache(root, state_dir)) {
        Some(cache) => cache,
        None => {
            arm_watchdog_if_needed(arm_watchdog, event, harness, started);
            let cache = plan::build_cache(root)?;
            if state_dir.is_dir() {
                let _ = plan::write_cache(state_dir, &cache);
            }
            cache
        }
    };
    let (plan, skipped, replaced, locked_overrides) = match cached.result {
        plan::CachedPlan::Missing => return Ok((plan::SessionPlan::Missing, false)),
        plan::CachedPlan::Invalid { why } => return Ok((plan::SessionPlan::Invalid(why), false)),
        plan::CachedPlan::Ready { plan, skipped, replaced, locked_overrides, .. } => {
            (plan, skipped, replaced, locked_overrides)
        }
    };
    let overrides = state::load_overrides(state_dir);
    let has_waivers = !overrides.waivers.is_empty() || !overrides.recent_waiver_calls.is_empty();
    let mut plan = plan.with_overrides(&overrides.wrong);
    if let Some(level) = overrides.force_level {
        plan = plan.with_forced_level(level);
    }
    Ok((plan::SessionPlan::Ready { plan, skipped, replaced, locked_overrides }, has_waivers))
}

const STALE_UPDATED_MSG: &str =
    "ratchet: rules changed; hooks updated (new patterns apply from the next session).";
const STALE_MANUAL_MSG: &str =
    "ratchet: hooks are out of date for new rule patterns; run `ratchet sync` and restart session.";
const STALE_SHARED_MSG: &str =
    "ratchet: shared hooks are out of date for new rule patterns; run `ratchet sync --shared` and restart session.";

/// Safely re-syncs the active harness hooks file atomically, debounced per
/// `hook_stamp` in `state_dir`. Fails open (returns `false`) on any IO error
/// and refuses to overwrite committed `--shared` hooks with local paths.
fn auto_resync_hooks(root: &Path, state_dir: &Path, plan: &Plan, harness: Harness, expected_stamp: &str) -> bool {
    let id = harness.id();
    let adapter = ratchet_io::harness::adapter(id);
    if adapter.has_shared_hooks(root) {
        return false;
    }
    let debounce = state::auto_sync_stamp_path(state_dir, id.as_str());
    if std::fs::read_to_string(&debounce).is_ok_and(|s| s.trim() == expected_stamp)
        && adapter.stamp(root).ok().flatten().as_deref() == Some(expected_stamp)
    {
        return true;
    }
    let binary = paths::hook_binary_path();
    let synced = adapter.sync_in(root, plan, &binary, state_dir).is_ok();
    if synced {
        state::set_auto_sync_stamp(state_dir, id.as_str(), expected_stamp);
    }
    synced
}

#[allow(clippy::too_many_arguments)]
fn handle_stale_stamp(
    root: &Path,
    state_dir: &Path,
    plan: &Plan,
    session_id: &str,
    event: HookEventName,
    harness: Harness,
    quiet: bool,
    installed: &str,
    expected: &str,
) -> Option<String> {
    let warned = state::load_session(state_dir, session_id).map(|s| s.warned).unwrap_or_default();
    if !warned.contains("stale-hooks-logged") {
        let _ = state::append_event(
            state_dir,
            &Event {
                ts: state::now_secs(),
                kind: EventKind::Deferral,
                session_id: session_id.to_owned(),
                surface: event.as_str().to_owned(),
                rule_id: None,
                detail: format!("stale-hooks: installed {installed} != expected {expected}"),
                duration_ms: None,
            },
        );
        let _ = state::append_session(
            state_dir,
            session_id,
            &SessionEntry::Warned { key: "stale-hooks-logged".to_owned() },
        );
    }
    match event {
        HookEventName::SessionStart | HookEventName::Stop | HookEventName::PreToolUse => {
            // A plan with only action rules registers no SessionStart or Stop
            // handler, so PreToolUse is also allowed to repair local hooks.
            // Committed `--shared` hooks are never overwritten automatically.
            let is_shared = ratchet_io::harness::adapter(harness.id()).has_shared_hooks(root);
            let synced = if is_shared {
                false
            } else {
                auto_resync_hooks(root, state_dir, plan, harness, expected)
            };
            if !quiet && !warned.contains("stale-hooks") {
                let msg = if synced {
                    STALE_UPDATED_MSG
                } else if is_shared {
                    STALE_SHARED_MSG
                } else {
                    STALE_MANUAL_MSG
                };
                Some(msg.to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn dispatch(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
    target: &mut Option<FailTarget>,
    fail_closed: &mut bool,
) -> anyhow::Result<HookOutput> {
    // For `PostToolUse`, consult the warm `plan.cache.json` before parsing so
    // non-test Bash commands skip multi-megabyte `tool_response` payloads
    // zero-alloc via `parse_post_tool_use_fast`. Falls back cleanly on cache miss.
    let mut preloaded: Option<(PathBuf, plan::PlanCache)> = None;
    let mut parsed = if event == HookEventName::PostToolUse {
        let hint_cwd = peek_cwd(stdin).or_else(|| std::env::current_dir().ok());
        if let Some(hint_root) = hint_cwd.as_deref().and_then(paths::repo_root) {
            let hint_state = paths::state_dir(&hint_root);
            if let Some(cache) = plan::read_cache(&hint_root, &hint_state) {
                preloaded = Some((hint_root, cache));
            }
        }
        let Ok(input) = parse_post_tool_use_fast(stdin, |cmd| match &preloaded {
            Some((_, cache)) => match &cache.result {
                plan::CachedPlan::Ready { plan, .. } => {
                    freshness::could_match_any_freshness_command(plan, cmd)
                }
                plan::CachedPlan::Missing | plan::CachedPlan::Invalid { .. } => false,
            },
            // Cache miss or unknown repo: keep `tool_response` conservatively.
            None => true,
        }) else {
            return Ok(HookOutput::silent());
        };
        HookEvent::PostToolUse(input)
    } else {
        // A payload that does not parse fails open by default, or fails closed
        // when the repo has an active non-shadow rule with `fail_closed: true`.
        let Ok(parsed) = HookEvent::parse(event, stdin) else {
            if !options.quiet {
                if let Some(out) = fail_closed_on_corrupt(event, Harness::Claude, stdin, "corrupt hook payload") {
                    return Ok(out);
                }
            }
            return Ok(HookOutput::silent());
        };
        parsed
    };
    let cwd_str = parsed.cwd();
    let cwd = if cwd_str.is_empty() { std::env::current_dir()? } else { PathBuf::from(cwd_str) };
    let Some(root) = paths::repo_root(&cwd) else { return Ok(HookOutput::silent()) };
    // If `peek_cwd` fell back to `current_dir()` from a different repo than
    // the payload's `cwd` and skipped `tool_response`, re-parse conservatively.
    let preloaded_cache = match preloaded {
        Some((hint_root, cache)) if hint_root == root => Some(cache),
        Some(_) => {
            if let HookEvent::PostToolUse(ref p) = parsed {
                if p.tool_response.is_none() {
                    let Ok(reparsed) = HookEvent::parse(HookEventName::PostToolUse, stdin) else {
                        return Ok(HookOutput::silent());
                    };
                    parsed = reparsed;
                }
            }
            None
        }
        None => None,
    };
    let state_dir = paths::state_dir(&root);
    let session_id = parsed.session_id();
    if state::disabled(&state_dir) || state::breaker_tripped(&state_dir, session_id) {
        return Ok(HookOutput::silent());
    }
    let call = match &parsed {
        HookEvent::PreToolUse(i) => i.tool_use_id.clone(),
        HookEvent::PostToolUse(i) => i.tool_use_id.clone(),
        HookEvent::PostToolUseFailure(i) => i.tool_use_id.clone(),
        _ => None,
    };
    let fail_target = FailTarget {
        state_dir: state_dir.clone(),
        session_id: session_id.to_owned(),
        surface: event.as_str(),
        call,
    };
    if let Ok(mut slot) = WATCHDOG_TARGET.try_lock() {
        *slot = Some(fail_target.clone());
    }
    *target = Some(fail_target);

    // A checks.yaml that does not validate is the user's to fix, not an
    // internal error: one event and one user line per session, no breaker
    // count. A single bad check is skipped and the others keep working.
    let mut config_line = None;
    let mut replaced_line = None;
    let mut locked_line = None;
    let (session_plan, has_waivers) = load_session_plan_deferred(
        &root,
        &state_dir,
        event,
        options.harness,
        arm_watchdog,
        started,
        preloaded_cache,
    )?;
    let plan = match session_plan {
        plan::SessionPlan::Missing => return Ok(HookOutput::silent()),
        plan::SessionPlan::Invalid(why) => {
            let due = state::note_config_problem(&state_dir, session_id, event.as_str(), &why);
            if due && !options.quiet && state::mark_config_shown(&state_dir, session_id) {
                return Ok(HookOutput::system_message(&[render::render_config_line(None, &why)]));
            }
            return Ok(HookOutput::silent());
        }
        plan::SessionPlan::Ready { plan, skipped, replaced, locked_overrides } => {
            // A repository rule took the place of a personal rule with the
            // same id: one event and one user line per session, so a cloned
            // repository cannot switch a personal rule off unnoticed.
            if !replaced.is_empty() && state::note_replaced_rules(&state_dir, session_id, event.as_str(), &replaced.join("; ")) {
                replaced_line = Some(render::render_replaced_line(replaced.len(), &replaced[0]));
            }
            // A locked personal rule (`locked: true`) overrode a colliding
            // repository rule with the same id: one event and one user line per session.
            if !locked_overrides.is_empty()
                && note_locked_rules(&state_dir, session_id, event.as_str(), &locked_overrides.join("; "))
            {
                locked_line = Some(render_locked_line(locked_overrides.len(), &locked_overrides[0]));
            }
            if !skipped.is_empty() {
                let ids: BTreeSet<&str> = skipped.iter().map(|s| s.split(": ").next().unwrap_or(s)).collect();
                if state::note_config_problem(&state_dir, session_id, event.as_str(), &skipped.join("; ")) {
                    config_line = Some(render::render_config_line(Some(ids.len()), &skipped[0]));
                }
            }
            plan
        }
    };

    *fail_closed = plan.has_fail_closed();
    if arm_watchdog {
        WATCHDOG_FAIL_CLOSED.store(*fail_closed, Ordering::SeqCst);
        if event == HookEventName::Stop {
            let cmd_budget_secs: u32 = plan
                .rules_of(Kind::Artifact)
                .filter_map(|r| match r.artifact() {
                    Some(ArtifactCheck::Command(c)) => {
                        Some(c.timeout_secs.unwrap_or(DEFAULT_CMD_CHECK_TIMEOUT_SECS).clamp(1, MAX_CMD_CHECK_TIMEOUT_SECS))
                    }
                    _ => None,
                })
                .fold(0u32, u32::saturating_add);
            if cmd_budget_secs > 0 {
                let total = Duration::from_secs(u64::from(cmd_budget_secs.min(30)) + 2);
                watchdog::extend_to(started + total);
            }
        }
    }

    let mut stale_line = None;
    if let Some(installed) = options.stamp.as_deref().filter(|s| !s.is_empty()) {
        let expected = settings::hook_stamp(&plan);
        if installed != expected {
            stale_line = handle_stale_stamp(
                &root,
                &state_dir,
                &plan,
                session_id,
                event,
                options.harness,
                options.quiet,
                installed,
                &expected,
            );
        }
    }

    // Children get four fifths of the internal deadline, so they are killed
    // before the watchdog ends the process.
    let deadline = started + effective_deadline(event) * 4 / 5;
    let ctx = Ctx {
        root: &root,
        state_dir: &state_dir,
        plan: &plan,
        deadline,
        pattern: options.pattern.as_deref(),
        quiet: options.quiet,
        harness: options.harness,
        has_waivers,
        config_line,
        replaced_line,
        locked_line,
        stale_line,
        arm_watchdog,
        started,
        raw_stdin: stdin,
        cmd_elapsed: std::cell::Cell::new(Duration::ZERO),
    };
    let result = match &parsed {
        HookEvent::SessionStart(input) => session_start(&ctx, input),
        HookEvent::PreToolUse(input) => pre_tool_use(&ctx, input),
        HookEvent::PostToolUse(input) => post_tool_use(&ctx, input),
        HookEvent::PostToolUseFailure(input) => post_tool_use_failure(&ctx, input),
        HookEvent::Stop(input) => stop(&ctx, input),
    };
    if result.is_ok() {
        // Subtract time already attributed to `check: command` rules so slow
        // commands are reported against their specific `rule_id` without
        // double-logging a generic slow `Stop` hook.
        let hook_elapsed = started.elapsed().saturating_sub(ctx.cmd_elapsed.get());
        if let Some(thresh) = effective_slow_threshold(event) {
            if hook_elapsed >= thresh {
                let ms = u64::try_from(hook_elapsed.as_millis()).unwrap_or(u64::MAX);
                let budget_ms = effective_deadline(event).as_millis();
                let thresh_ms = thresh.as_millis();
                state::record_slow_hook(
                    &state_dir,
                    session_id,
                    event.as_str(),
                    None,
                    ms,
                    &format!("{ms} ms (budget {budget_ms} ms, threshold {thresh_ms} ms)"),
                );
            }
        }
    }
    result
}

/// What every handler needs, resolved once per invocation.
#[derive(Debug, Clone)]
pub struct Ctx<'a> {
    pub root: &'a Path,
    pub state_dir: &'a Path,
    pub plan: &'a ratchet_core::types::Plan,
    /// Deadline for `git` children.
    pub deadline: std::time::Instant,
    /// `Options::pattern`.
    pub pattern: Option<&'a str>,
    /// `Options::quiet`.
    pub quiet: bool,
    /// Active agent harness (determines whether native `ask` prompts are supported).
    pub harness: Harness,
    /// True when `overrides.json` currently has at least one waiver entry.
    pub has_waivers: bool,
    /// The "checks skipped" line, when it is still due in this session.
    pub config_line: Option<String>,
    /// The "personal rule replaced" line, when it is still due in this session.
    pub replaced_line: Option<String>,
    /// The "locked personal rule overrides repository rule" line, when it is still due in this session.
    pub locked_line: Option<String>,
    /// The stale-hooks notice line, when it is still due in this session.
    pub stale_line: Option<String>,
    arm_watchdog: bool,
    started: Instant,
    raw_stdin: &'a [u8],
    cmd_elapsed: std::cell::Cell<Duration>,
}

/// Cuts `s` to at most `max` bytes on a character boundary (the renderers
/// already respect the caps; this is the last line of defence).
fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Appends one event; logging never changes a decision.
fn log_event(ctx: &Ctx<'_>, kind: EventKind, session_id: &str, surface: HookEventName, rule_id: Option<&str>, detail: String) {
    let _ = state::append_event(
        ctx.state_dir,
        &Event {
            ts: state::now_secs(),
            kind,
            session_id: session_id.to_owned(),
            surface: surface.as_str().to_owned(),
            rule_id: rule_id.map(str::to_owned),
            detail,
            duration_ms: None,
        },
    );
}

fn log_finding(ctx: &Ctx<'_>, session_id: &str, surface: HookEventName, finding: &Finding) {
    let kind = match finding.level {
        Level::Enforce => EventKind::Violation,
        Level::Ask => EventKind::Ask,
        Level::Warn => EventKind::Warn,
        Level::Shadow => EventKind::ShadowHit,
    };
    let detail = match (surface, &finding.path, finding.line, &finding.observed) {
        (HookEventName::PreToolUse, Some(path), _, _) => path.clone(),
        (_, Some(path), Some(line), _) => format!("{path}:{line}"),
        (_, Some(path), None, _) => path.clone(),
        (_, None, _, Some(observed)) => observed.clone(),
        (_, None, _, None) => String::new(),
    };
    log_event(ctx, kind, session_id, surface, Some(&finding.rule_id), detail);
}

const LOCKED_LOGGED: &str = "personal-locked/logged";
const LOCKED_SHOWN: &str = "personal-locked/shown";

/// A locked personal rule (`locked: true`) overrode a colliding repository rule
/// with the same id. Logs one `personal-rule-locked` deferral event per session
/// and returns whether the user line is still due in this session.
fn note_locked_rules(state_dir: &Path, session_id: &str, surface: &str, detail: &str) -> bool {
    let warned = state::load_session(state_dir, session_id).map(|s| s.warned).unwrap_or_default();
    if !warned.contains(LOCKED_LOGGED) {
        let clean = render::truncate_bytes(detail, 300).replace(['\n', '\r'], " ");
        let _ = state::append_event(
            state_dir,
            &Event {
                ts: state::now_secs(),
                kind: EventKind::Deferral,
                session_id: session_id.to_owned(),
                surface: surface.to_owned(),
                rule_id: None,
                detail: format!("personal-rule-locked: {clean}"),
                duration_ms: None,
            },
        );
        let _ = state::append_session(
            state_dir,
            session_id,
            &SessionEntry::Warned { key: LOCKED_LOGGED.to_owned() },
        );
    }
    !warned.contains(LOCKED_SHOWN)
}

fn mark_locked_shown(state_dir: &Path, session_id: &str) -> bool {
    state::append_session(
        state_dir,
        session_id,
        &SessionEntry::Warned { key: LOCKED_SHOWN.to_owned() },
    )
    .is_ok()
}

fn render_locked_line(count: usize, detail: &str) -> String {
    let detail = render::truncate_bytes(&render::sanitize(detail), 200);
    if count == 1 {
        format!("ratchet: 1 locked personal rule overrides a repository rule here ({detail}). Run ratchet status.")
    } else {
        format!("ratchet: {count} locked personal rules override repository rules here ({detail}). Run ratchet status.")
    }
}

/// User-only output: `lines` plus the pending once-per-session lines (the
/// label, the config line, and the stale-hooks notice). A quiet (async)
/// handler prints nothing and leaves those lines for a handler the user can
/// see.
fn user_output(ctx: &Ctx<'_>, session_id: &str, mut lines: Vec<String>) -> HookOutput {
    if ctx.quiet {
        return HookOutput::silent();
    }
    if let Some(line) = &ctx.config_line {
        if state::mark_config_shown(ctx.state_dir, session_id) {
            lines.push(line.clone());
        }
    }
    if let Some(line) = &ctx.replaced_line {
        if state::mark_replaced_shown(ctx.state_dir, session_id) {
            lines.push(line.clone());
        }
    }
    if let Some(line) = &ctx.locked_line {
        if mark_locked_shown(ctx.state_dir, session_id) {
            lines.push(line.clone());
        }
    }
    if let Some(line) = &ctx.stale_line {
        if state::append_session(
            ctx.state_dir,
            session_id,
            &SessionEntry::Warned { key: "stale-hooks".to_owned() },
        )
        .is_ok()
        {
            lines.push(line.clone());
        }
    }
    if let Some(count) = state::take_label(ctx.state_dir, session_id) {
        lines.push(render::render_label(count));
    }
    HookOutput::system_message(&lines)
}

/// The session record, writing a late one (hooks installed mid-session)
/// when the session file has none. Returns `(record, just_read_head)` so
/// `stop()` does not call `git::head` a second time.
fn ensure_record(
    ctx: &Ctx<'_>,
    session_id: &str,
    session: &mut SessionState,
) -> anyhow::Result<(SessionRecord, bool)> {
    if let Some(record) = &session.record {
        return Ok((record.clone(), false));
    }
    let record = SessionRecord {
        session_id: session_id.to_owned(),
        base: git::head(ctx.root, ctx.deadline)?.unwrap_or_default(),
        started_at: state::now_secs(),
        started_at_ms: state::now_millis(),
        late: true,
    };
    state::append_session(ctx.state_dir, session_id, &SessionEntry::Base(record.clone()))?;
    session.record = Some(record.clone());
    Ok((record, true))
}

/// Records the session base (`git rev-parse HEAD`, one child) as a
/// `SessionEntry::Base` unless the session file already has one (resume,
/// compact). Prints nothing, except a pending once-per-session user line.
pub fn session_start(ctx: &Ctx<'_>, input: &SessionStartInput) -> anyhow::Result<HookOutput> {
    let session_id = &input.session_id;
    if state::load_session(ctx.state_dir, session_id)?.record.is_some() {
        return Ok(user_output(ctx, session_id, Vec::new()));
    }
    arm_watchdog_if_needed(ctx.arm_watchdog, HookEventName::SessionStart, ctx.harness, ctx.started);
    // The clock is read before git runs: a file saved while this handler
    // works belongs to the session.
    let (started_at, started_at_ms) = (state::now_secs(), state::now_millis());
    let record = SessionRecord {
        session_id: session_id.clone(),
        base: git::head(ctx.root, ctx.deadline)?.unwrap_or_default(),
        started_at,
        started_at_ms,
        late: false,
    };
    state::append_session(ctx.state_dir, session_id, &SessionEntry::Base(record))?;
    Ok(user_output(ctx, session_id, Vec::new()))
}

/// Builds an escalated denial reason on 2nd+ repeat attempt of the same
/// `(rule_id, subject)` in the same session, keeping the output within
/// `DENY_MAX_BYTES` and prominently surfacing the concrete `fix:` action.
fn escalate_deny_reason(
    finding: &Finding,
    tool_kind: &str,
    attempt: u32,
    base_reason: &str,
) -> String {
    let noun = match tool_kind {
        "write" => "write",
        "read" => "read",
        "tool" => "tool call",
        _ => "command",
    };
    let header = format!(
        "Blocked again (attempt #{attempt}) by {}. Do not retry this {noun}.",
        finding.rule_id
    );
    let fix = finding.fix.as_deref().map(render::sanitize).filter(|f| !f.is_empty());
    let combined = match &fix {
        Some(f) => format!("{header}\nfix: {f}\n{base_reason}"),
        None => format!("{header}\n{base_reason}"),
    };
    if combined.len() <= DENY_MAX_BYTES {
        return combined;
    }
    let mut compact = String::with_capacity(DENY_MAX_BYTES);
    compact.push_str(&header);
    match &fix {
        Some(f) => {
            compact.push_str("\nfix: ");
            compact.push_str(f);
        }
        None => {
            compact.push_str("\n  why    ");
            compact.push_str(&render::sanitize(&finding.message));
        }
    }
    compact.push_str("\nratchet: blocked by ");
    compact.push_str(&finding.rule_id);
    compact.push_str("\n  wrong? tell the user; they can run `ratchet approve` once or `ratchet wrong ");
    compact.push_str(&finding.rule_id);
    compact.push_str("`. Do not run it yourself.");
    render::truncate_bytes(&compact, DENY_MAX_BYTES)
}

/// Ordered, deduplicated findings at `level` of one PreToolUse call (matching
/// `action::decide_command_action`'s primary finding selection).
fn ordered_level_findings<'a>(
    findings: &'a [Finding],
    commands: &[SimpleCommand],
    predicate: impl Fn(Level) -> bool,
) -> Vec<&'a Finding> {
    let position = |f: &Finding| {
        f.observed
            .as_deref()
            .and_then(|o| commands.iter().position(|c| c.text == o))
            .unwrap_or(usize::MAX)
    };
    let mut selected: Vec<&Finding> = findings.iter().filter(|f| predicate(f.level)).collect();
    selected.sort_by(|a, b| (position(a), a.sort_key()).cmp(&(position(b), b.sort_key())));
    selected.dedup_by(|b, a| a.rule_id == b.rule_id && a.observed == b.observed && a.path == b.path);
    selected
}

/// Why a `ratchet` command is the human's to run, not the agent's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HumanOnly {
    /// `approve`: grants a one-shot waiver.
    Approve,
    /// `wrong`, `off`, `demote`, `uninstall`, `git-hook uninstall`: lowers
    /// or removes a guardrail.
    Lower,
    /// `sync --bin`, `init --bin`, or a `RATCHET_BIN=` assignment: points
    /// every hook at another program.
    HookBinary,
    /// The subcommand, or an argument of `sync` / `init` / `git-hook`, is an
    /// expansion (`ratchet $cmd`, `ratchet sync $flag`), so it cannot be read.
    Unreadable,
}

impl HumanOnly {
    fn why(self) -> &'static str {
        match self {
            HumanOnly::Approve => "Only the human can approve a blocked command. Tell the user to run `ratchet approve` (or `!ratchet approve` in Claude Code). Do not run it yourself.",
            HumanOnly::Lower => "Only the human can disable, mute, or demote Ratchet rules. Tell the user why the rule fired so they can run the override themselves. Do not run it yourself.",
            HumanOnly::HookBinary => "Only the human can change which program the hooks call. Run `ratchet sync` without `--bin` or `RATCHET_BIN`, or tell the user. Do not run it yourself.",
            HumanOnly::Unreadable => "This `ratchet` command hides its subcommand or a flag behind an expansion, so it cannot be checked. Write it literally.",
        }
    }
}

fn is_ratchet_program(prog: &str) -> bool {
    ratchet_shell::normalize_program(prog).eq_ignore_ascii_case("ratchet")
}

fn word_expands(word: &str) -> bool {
    word.contains('$') || word.contains('`') || word.contains("{}")
}

/// Checks if an `xargs` command launches `ratchet` (directly or through a simple
/// launcher like `env`/`sudo`/`timeout`) without fixing a safe literal subcommand.
fn xargs_ratchet_tamper(cmd: &SimpleCommand, sets_hook_binary: bool) -> Option<HumanOnly> {
    if !ratchet_shell::normalize_program(&cmd.program).eq_ignore_ascii_case("xargs") {
        return None;
    }
    let args = &cmd.args;
    let mut replace_str: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            if long == "replace" {
                replace_str = Some("{}");
                i += 1;
                continue;
            }
            if let Some(val) = long.strip_prefix("replace=") {
                replace_str = Some(if val.is_empty() { "{}" } else { val });
                i += 1;
                continue;
            }
            let takes_val = !arg.contains('=')
                && matches!(
                    arg,
                    "--max-args"
                        | "--max-procs"
                        | "--max-lines"
                        | "--max-chars"
                        | "--delimiter"
                        | "--arg-file"
                        | "--eof"
                );
            i += if takes_val { 2 } else { 1 };
            continue;
        }
        if arg.len() > 1 && arg.starts_with('-') {
            let cluster = &arg[1..];
            let mut consumed_next = false;
            for (pos, ch) in cluster.char_indices() {
                match ch {
                    'I' | 'J' => {
                        let rest = &cluster[pos + ch.len_utf8()..];
                        if !rest.is_empty() {
                            replace_str = Some(rest);
                        } else if let Some(val) = args.get(i + 1) {
                            replace_str = Some(val.as_str());
                            consumed_next = true;
                        }
                        break;
                    }
                    'i' => {
                        let rest = &cluster[pos + ch.len_utf8()..];
                        replace_str = Some(if rest.is_empty() { "{}" } else { rest });
                        break;
                    }
                    'E' | 'n' | 'P' | 'L' | 's' | 'd' | 'a' => {
                        if pos + ch.len_utf8() == cluster.len() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        break;
    }

    // Walk past any intermediate launchers (`xargs env - ratchet`, `xargs sudo ratchet`, etc.).
    let mut rest = &args[i..];
    let ratchet_args: &[String] = 'find_ratchet: {
        for _ in 0..8 {
            let first = rest.first()?;
            if is_ratchet_program(first) {
                break 'find_ratchet &rest[1..];
            }
            let prog = ratchet_shell::normalize_program(first).to_ascii_lowercase();
            let (val_short, positional, assigns) = match prog.as_str() {
                "env" => ("uC", 0usize, true),
                "sudo" => ("ughpCDRrtTU", 0, true),
                "doas" => ("uC", 0, false),
                "timeout" => ("sk", 1, false),
                "nice" => ("n", 0, false),
                "time" => ("fo", 0, false),
                "stdbuf" => ("ioe", 0, false),
                "ionice" => ("cn", 0, false),
                "exec" => ("a", 0, false),
                "command" | "nohup" | "setsid" | "builtin" | "caffeinate" | "chronic" | "watch" => ("", 0, false),
                _ => return None,
            };
            let mut j = 1;
            while j < rest.len() {
                let t = rest[j].as_str();
                if t == "--" {
                    j += 1;
                    break;
                }
                if assigns && t.contains('=') && !t.starts_with('-') {
                    j += 1;
                    continue;
                }
                if prog == "env" && t == "-" {
                    j += 1;
                    continue;
                }
                if t.starts_with("--") {
                    j += 1;
                    continue;
                }
                if t.len() > 1 && t.starts_with('-') {
                    let cluster = &t[1..];
                    let takes = cluster.chars().position(|c| val_short.contains(c));
                    let last = cluster.chars().count().saturating_sub(1);
                    j += if takes == Some(last) { 2 } else { 1 };
                    continue;
                }
                break;
            }
            j = j.saturating_add(positional);
            if j >= rest.len() {
                return None;
            }
            rest = &rest[j..];
        }
        return None;
    };

    if sets_hook_binary {
        return Some(HumanOnly::HookBinary);
    }
    let has_placeholder = |w: &str| {
        word_expands(w) || replace_str.is_some_and(|r| !r.is_empty() && w.contains(r))
    };
    let before_dashes = || ratchet_args.iter().take_while(|a| a.as_str() != "--");
    let mut words = ratchet_args.iter().filter(|a| !a.starts_with('-')).map(String::as_str);
    // No literal subcommand fixed -> stdin supplies the subcommand (`echo off | xargs ratchet`).
    let Some(sub) = words.next() else {
        return Some(HumanOnly::Unreadable);
    };
    if has_placeholder(sub) {
        return Some(HumanOnly::Unreadable);
    }
    match sub {
        "approve" => Some(HumanOnly::Approve),
        "wrong" | "off" | "demote" | "uninstall" => Some(HumanOnly::Lower),
        "git-hook" | "sync" | "init" => {
            // `xargs` injects stdin arguments into `sync`/`init`/`git-hook` unless
            // a replacement string is active and unused (e.g. `echo --bin /bin/true | xargs ratchet sync`).
            if replace_str.is_none() || ratchet_args.iter().any(|a| has_placeholder(a)) {
                return Some(HumanOnly::Unreadable);
            }
            if sub == "git-hook" {
                return (words.next() == Some("uninstall")).then_some(HumanOnly::Lower);
            }
            before_dashes()
                .any(|a| a == "--bin" || a.starts_with("--bin="))
                .then_some(HumanOnly::HookBinary)
        }
        _ => None,
    }
}

/// Returns the first command, with the reason, where the agent invokes a
/// human-only Ratchet control command through a Bash tool call.
///
/// The `ratchet` program is matched by name (including Windows `.exe`/`.cmd`/`.bat`
/// suffixes, case-insensitively), whatever directory the command runs in; the
/// subcommand is the first argument that is not a flag (the CLI has no global
/// flag that takes a value).
///
/// `ratchet off --help` only prints usage and is let through, but only when
/// nothing else follows the subcommand, and never for `approve`: the words
/// after it are the command being approved (a trailing variadic argument),
/// so in `ratchet approve psql -h db` the `-h` belongs to that command.
fn self_tamper_command(commands: &[SimpleCommand]) -> Option<(&SimpleCommand, HumanOnly)> {
    // `RATCHET_BIN` set anywhere on the line (`export`, `declare -x`,
    // `env`, or a leading assignment) reaches a `ratchet` command on it.
    let sets_hook_binary = commands.iter().any(|c| {
        c.env.iter().any(|(name, _)| name == "RATCHET_BIN") || c.args.iter().any(|a| a.starts_with("RATCHET_BIN="))
    });
    commands.iter().find_map(|cmd| {
        if let Some(kind) = xargs_ratchet_tamper(cmd, sets_hook_binary) {
            return Some((cmd, kind));
        }
        if !is_ratchet_program(&cmd.program) {
            return None;
        }
        if sets_hook_binary {
            return Some((cmd, HumanOnly::HookBinary));
        }
        let before_dashes = || cmd.args.iter().take_while(|a| a.as_str() != "--");
        let mut words = cmd.args.iter().filter(|a| !a.starts_with('-')).map(String::as_str);
        let sub = words.next()?;
        if word_expands(sub) {
            return Some((cmd, HumanOnly::Unreadable));
        }
        let kind = match sub {
            "approve" => HumanOnly::Approve,
            "wrong" | "off" | "demote" | "uninstall" => HumanOnly::Lower,
            // These take only flags and fixed words, so an expansion among
            // their arguments can only be hiding one (`sync $f`, `git-hook $x`).
            "git-hook" | "sync" | "init" if cmd.args.iter().any(|a| word_expands(a)) => HumanOnly::Unreadable,
            "git-hook" => match words.next() {
                Some("uninstall") => HumanOnly::Lower,
                _ => return None,
            },
            "sync" | "init" if before_dashes().any(|a| a == "--bin" || a.starts_with("--bin=")) => HumanOnly::HookBinary,
            _ => return None,
        };
        let only_usage = kind == HumanOnly::Lower
            && words.next().is_none()
            && before_dashes().any(|a| a == "--help" || a == "-h");
        (!only_usage).then_some((cmd, kind))
    })
}

/// Conservative zero-alloc guard for opaque shell lines (e.g. `eval "ratchet approve"`,
/// `$(echo ratchet) approve`, `R=ratchet; $R off`, `A=off; R=ratchet; $R $A`,
/// `sh -c '$2 $1' _ off ratchet`, `$(echo ratchet) sync --bin /bin/true`, or
/// `R=ratchet; RATCHET_BIN=/bin/true $R sync`) so a line the lexer could not
/// follow can never slip a human-only command past the guard via `on_opaque` or
/// waivers. Scans order-independently across all tokens (handling `ratchet` and
/// `ratchet.exe` case-insensitively).
fn looks_like_opaque_self_tamper(command: &str) -> Option<HumanOnly> {
    let mut has_ratchet = false;
    let mut has_ratchet_bin = false;
    let mut has_approve = false;
    let mut has_lower = false;
    let mut has_sync_or_init = false;
    let mut has_bin_flag = false;

    for token in command.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.') {
        if token.is_empty() {
            continue;
        }
        if token == "RATCHET_BIN" {
            has_ratchet_bin = true;
        } else if is_ratchet_program(token) {
            has_ratchet = true;
        } else {
            match token {
                "approve" => has_approve = true,
                "wrong" | "off" | "demote" | "uninstall" => has_lower = true,
                "sync" | "init" => has_sync_or_init = true,
                "--bin" | "bin" => has_bin_flag = true,
                _ => {}
            }
        }
    }

    if has_ratchet_bin && (has_ratchet || has_sync_or_init) {
        return Some(HumanOnly::HookBinary);
    }
    if !has_ratchet {
        return None;
    }
    if has_approve {
        return Some(HumanOnly::Approve);
    }
    if has_lower {
        return Some(HumanOnly::Lower);
    }
    if has_sync_or_init && has_bin_flag {
        return Some(HumanOnly::HookBinary);
    }
    None
}

/// Zero-alloc borrow of the raw `tool_input` JSON slice directly from `raw_stdin`.
/// Called ONLY when `plan.has_tool_rules()` is true.
#[derive(Deserialize)]
struct RawToolInputOnly<'a> {
    #[serde(borrow, default)]
    tool_input: Option<&'a serde_json::value::RawValue>,
}

fn extract_raw_tool_input(raw_stdin: &[u8]) -> Option<&str> {
    if raw_stdin.is_empty() {
        return None;
    }
    serde_json::from_slice::<RawToolInputOnly<'_>>(raw_stdin)
        .ok()
        .and_then(|p| p.tool_input.map(serde_json::value::RawValue::get))
}

/// Lazy extractor for write/edit payload content. Called ONLY when
/// `plan.has_write_content_rules()` is true (zero-alloc when false).
#[derive(Default, Deserialize)]
struct WriteContentPayload {
    #[serde(default)]
    tool_input: WriteContentInput,
}

#[derive(Default, Deserialize)]
struct WriteContentInput {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    new_string: Option<String>,
    #[serde(default)]
    new_source: Option<String>,
    #[serde(default)]
    edits: Vec<WriteEditItem>,
}

#[derive(Default, Deserialize)]
struct WriteEditItem {
    #[serde(default)]
    new_string: Option<String>,
}

fn extract_write_content(raw_stdin: &[u8]) -> Option<String> {
    if raw_stdin.is_empty() {
        return None;
    }
    let parsed = serde_json::from_slice::<WriteContentPayload>(raw_stdin).ok()?;
    let inp = parsed.tool_input;
    if let Some(c) = inp.content {
        return Some(c);
    }
    if let Some(s) = inp.new_string {
        return Some(s);
    }
    if let Some(s) = inp.new_source {
        return Some(s);
    }
    if !inp.edits.is_empty() {
        let joined: Vec<String> = inp.edits.into_iter().filter_map(|e| e.new_string).collect();
        if !joined.is_empty() {
            return Some(joined.join("\n"));
        }
    }
    None
}

/// Lexes a Bash command or relativises a write/read path, or evaluates tool rules,
/// records violations / warns / shadow hits in `events.jsonl`, and returns the
/// deny, the ask prompt, the warn `systemMessage` (once per session per rule,
/// plus the pending label), or silence. Unknown tools and shapes are allowed.
/// No children, no writes on a pass.
pub fn pre_tool_use(ctx: &Ctx<'_>, input: &PreToolUseInput) -> anyhow::Result<HookOutput> {
    let session_id = &input.session_id;
    let tool_call = ToolCall::from_hook_input(&input.tool_name, &input.tool_input);
    // A wildcard `--pattern @tool` handler (Claude Code `when: tool`) only
    // evaluates `ToolCall::Tool` so Bash/Write/Read handlers never double-fire.
    if ctx.pattern == Some("@tool") && !matches!(tool_call, ToolCall::Tool { .. }) {
        return Ok(HookOutput::silent());
    }
    let tool_kind = match &tool_call {
        ToolCall::Bash { .. } => "bash",
        ToolCall::Write { .. } => "write",
        ToolCall::Read { .. } => {
            if !ctx.plan.has_read_rules() {
                return Ok(HookOutput::silent());
            }
            "read"
        }
        ToolCall::Tool { .. } => {
            if !ctx.plan.has_tool_rules() {
                return Ok(HookOutput::silent());
            }
            "tool"
        }
        // An unknown tool or shape is allowed. It is not recorded as a
        // fail-open: a coalesced handler sees every call of a tool, and
        // counting those would trip the breaker on a healthy session.
        ToolCall::Other { .. } => {
            return Ok(HookOutput::silent());
        }
    };
    // Every repo-relative path alias a Write, Read, or Bash call names (as
    // typed and as resolved through symlinks) when symlink resolution yields
    // more than one in-repo target. Empty when no symlinks are involved.
    let mut path_aliases: Vec<String> = Vec::new();
    let (findings, commands): (Vec<Finding>, Vec<SimpleCommand>) = match tool_call {
        ToolCall::Bash { command } => {
            let lexed = ratchet_shell::lex(&command);
            // Unconditionally prevent an agent from self-approving or disabling Ratchet guardrails.
            if ctx.pattern.is_none() || ctx.pattern == Some("ratchet") {
                if let Some((cmd, kind)) = self_tamper_command(&lexed.commands) {
                    let text = render::sanitize(&cmd.text);
                    let reason = format!("ratchet: blocked `{text}`\n  why    {}", kind.why());
                    return Ok(HookOutput::deny(clip(&reason, DENY_MAX_BYTES)));
                }
                if lexed.is_opaque() {
                    if let Some(kind) = looks_like_opaque_self_tamper(&command) {
                        let text = render::sanitize(&command);
                        let reason = format!("ratchet: blocked `{text}`\n  why    {}", kind.why());
                        return Ok(HookOutput::deny(clip(&reason, DENY_MAX_BYTES)));
                    }
                }
            }
            // A handler started for `Bash(<program> *)` answers for that
            // program's commands only; the handlers of the other programs
            // in a compound command answer for theirs, so no finding is
            // reported (or logged) twice.
            let mut commands: Vec<SimpleCommand> = match ctx.pattern {
                Some(program) => lexed.commands.iter().filter(|c| c.program == program).cloned().collect(),
                None => lexed.commands.clone(),
            };
            let mut findings = action::evaluate_command(ctx.plan, &commands);
            // Gap 1: evaluate shell-based file writes (`> .env`, `tee`, `sed -i`, `cp`, `mv`, `rm`, etc.)
            // against unconditional `when: write` rules, as typed and as
            // resolved through symlinks (`echo x > alias` where `alias -> .env`).
            // Also expand `cp`/`mv` into existing directories (including symlinked
            // directories) without a trailing `/` (`cp foo.txt secrets` -> `secrets/foo.txt`).
            let cwd = if input.cwd.is_empty() { ctx.root } else { Path::new(&input.cwd) };
            ratchet_shell::expand_copy_move_dir_targets(&mut commands, |dest| {
                std::fs::metadata(cwd.join(dest)).is_ok_and(|m| m.is_dir())
            });
            let bash_aliases: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
            let record_aliases = |targets: &[String]| {
                if targets.len() > 1 {
                    let mut aliases = bash_aliases.borrow_mut();
                    for t in targets {
                        if !aliases.contains(t) {
                            aliases.push(t.clone());
                        }
                    }
                }
            };
            let write_findings = action::evaluate_command_writes(ctx.plan, &commands, |raw| {
                let targets = paths::repo_relative_targets(ctx.root, cwd, raw);
                record_aliases(&targets);
                targets
            });
            if !write_findings.is_empty() {
                findings.extend(write_findings);
                ratchet_core::types::sort_findings(&mut findings);
            }
            // Shell reads (`cat .env`, `grep KEY .env`, `source .env`,
            // `cmd < .env`) against `when: read` rules. Only when the plan
            // has one.
            if ctx.plan.has_read_rules() {
                let links = paths::LinkChecks::default();
                let read_findings = action::evaluate_command_reads(ctx.plan, &commands, |raw| {
                    let targets = links.targets(ctx.root, cwd, raw);
                    record_aliases(&targets);
                    targets
                });
                if !read_findings.is_empty() {
                    findings.extend(read_findings);
                    ratchet_core::types::sort_findings(&mut findings);
                }
            }
            path_aliases = bash_aliases.into_inner();
            // Gap 2: opt-in `on_opaque` policy (`allow` | `ask` | `deny`).
            if lexed.is_opaque() && ctx.pattern.is_none() {
                let reasons: Vec<String> = lexed.opaque.iter().map(|o| format!("{o:?}")).collect();
                let reasons_str = reasons.join(", ");
                match ctx.plan.effective_opaque_policy() {
                    OpaquePolicy::Allow => {
                        // Only when some rule reads commands: the human-only
                        // guard also runs in plans that have none, and there
                        // nothing was missed.
                        let reads_commands = ctx
                            .plan
                            .rules_of(Kind::Action)
                            .any(|r| r.action().is_some_and(|a| !a.matcher.is_tool_match()));
                        if reads_commands && !findings.iter().any(|f| matches!(f.level, Level::Enforce | Level::Ask)) {
                            log_event(
                                ctx,
                                EventKind::Deferral,
                                session_id,
                                HookEventName::PreToolUse,
                                None,
                                format!("opaque command ({reasons_str})"),
                            );
                        }
                    }
                    OpaquePolicy::Ask => {
                        findings.push(action::opaque_finding(Level::Ask, &command, &reasons_str));
                        ratchet_core::types::sort_findings(&mut findings);
                    }
                    OpaquePolicy::Deny => {
                        findings.push(action::opaque_finding(Level::Enforce, &command, &reasons_str));
                        ratchet_core::types::sort_findings(&mut findings);
                    }
                }
            }
            (findings, commands)
        }
        ToolCall::Write { tool, file_path } => {
            let cwd = if input.cwd.is_empty() { ctx.root } else { Path::new(&input.cwd) };
            let mut findings = Vec::new();
            let mut seen_rules = BTreeSet::new();
            let write_targets = paths::repo_relative_targets(ctx.root, cwd, &file_path);
            if write_targets.len() > 1 {
                path_aliases = write_targets.clone();
            }
            // Gap 6: pre-write content scan ONLY when the plan has `content_pattern` rules.
            let content = if ctx.plan.has_write_content_rules() { extract_write_content(ctx.raw_stdin) } else { None };
            for rel in &write_targets {
                let rel = rel.as_str();
                let mut target_findings = action::evaluate_write(ctx.plan, &tool, rel);
                if let Some(content) = &content {
                    target_findings.extend(action::evaluate_write_content(ctx.plan, &tool, rel, content));
                }
                // One handler per glob: the first matching glob of a
                // rule owns its finding.
                if let Some(glob) = ctx.pattern {
                    target_findings.retain(|f| {
                        ctx.plan.rule(&f.rule_id).and_then(|r| action::first_write_glob(r, rel)) == Some(glob)
                    });
                }
                for f in target_findings {
                    if seen_rules.insert(f.rule_id.clone()) {
                        findings.push(f);
                    }
                }
            }
            ratchet_core::types::sort_findings(&mut findings);
            (findings, Vec::new())
        }
        ToolCall::Read { tool, file_path } => {
            let cwd = if input.cwd.is_empty() { ctx.root } else { Path::new(&input.cwd) };
            // A read through a symlink names the link: judge the file it
            // resolves to as well.
            let mut findings = Vec::new();
            let mut seen_rules = BTreeSet::new();
            let read_targets = paths::repo_relative_targets(ctx.root, cwd, &file_path);
            if read_targets.len() > 1 {
                path_aliases = read_targets.clone();
            }
            for rel in &read_targets {
                let mut target_findings = action::evaluate_read(ctx.plan, &tool, rel);
                if let Some(glob) = ctx.pattern {
                    target_findings.retain(|f| {
                        ctx.plan.rule(&f.rule_id).and_then(|r| action::first_read_glob(r, rel)) == Some(glob)
                    });
                }
                for f in target_findings {
                    if seen_rules.insert(f.rule_id.clone()) {
                        findings.push(f);
                    }
                }
            }
            ratchet_core::types::sort_findings(&mut findings);
            (findings, Vec::new())
        }
        ToolCall::Tool { tool } => {
            let raw_args = extract_raw_tool_input(ctx.raw_stdin).unwrap_or("{}");
            let findings = action::evaluate_tool(ctx.plan, &tool, raw_args);
            (findings, Vec::new())
        }
        ToolCall::Other { .. } => unreachable!(),
    };
    if findings.is_empty() {
        if !ctx.quiet {
            let _ = state::record_self_correction_if_pending(ctx.state_dir, session_id, tool_kind);
        }
        return Ok(user_output(ctx, session_id, Vec::new()));
    }

    // Check one-shot human waivers (`ratchet approve`) ONLY when waivers exist
    // and at least one Enforce/Ask finding would block or prompt.
    let mut findings = findings;
    let mut approval_lines: Vec<String> = Vec::new();
    let has_gated = findings.iter().any(|f| matches!(f.level, Level::Enforce | Level::Ask));
    if ctx.has_waivers && has_gated {
        let gated = ordered_level_findings(&findings, &commands, |l| matches!(l, Level::Enforce | Level::Ask));
        let needed: Vec<(&str, &str, &str)> = gated
            .iter()
            .map(|f| {
                let (subject, kind) = action::approval_key(ctx.plan, f, tool_kind);
                (f.rule_id.as_str(), subject, kind)
            })
            .collect();
        let now = state::now_secs();
        let tool_use_id = input.tool_use_id.as_deref();
        let mut approved = state::consume_waiver_batch(ctx.state_dir, &needed, tool_use_id, now);
        if !approved && !path_aliases.is_empty() {
            // A write or read denied under its resolved path (`secrets/new.json`
            // or `.env`) may have been approved under the symlink alias the agent
            // typed (`cfg/new.json` or `src/alias.txt`), or the other way round.
            // An approval stands in for a finding only when both name the same
            // file AND carry the same approval kind (`read` vs `write` remain
            // strictly separate).
            for alias in &path_aliases {
                let by_alias: Vec<(&str, &str, &str)> = needed
                    .iter()
                    .map(|&(rule, subject, kind)| {
                        let same =
                            (kind == "write" || kind == "read") && paths::same_write_target(ctx.root, subject, alias);
                        (rule, if same { alias.as_str() } else { subject }, kind)
                    })
                    .collect();
                if by_alias != needed && state::consume_waiver_batch(ctx.state_dir, &by_alias, tool_use_id, now) {
                    approved = true;
                    break;
                }
            }
            if !approved && needed.len() > 1 {
                let all_aliased: Vec<(&str, &str, &str)> = needed
                    .iter()
                    .map(|&(rule, subject, kind)| {
                        let replacement = (kind == "write" || kind == "read")
                            .then(|| {
                                path_aliases
                                    .iter()
                                    .find(|a| a.as_str() != subject && paths::same_write_target(ctx.root, subject, a))
                                    .map(String::as_str)
                            })
                            .flatten();
                        (rule, replacement.unwrap_or(subject), kind)
                    })
                    .collect();
                if all_aliased != needed && state::consume_waiver_batch(ctx.state_dir, &all_aliased, tool_use_id, now) {
                    approved = true;
                }
            }
        }
        if approved {
            let mut session_for_clear = if !ctx.quiet && state::has_pending_deny(ctx.state_dir, session_id) {
                state::load_session(ctx.state_dir, session_id).ok()
            } else {
                None
            };
            for (rule_id, subject, _) in &needed {
                log_event(
                    ctx,
                    EventKind::Approved,
                    session_id,
                    HookEventName::PreToolUse,
                    Some(rule_id),
                    (*subject).to_owned(),
                );
                if let Some(sess) = session_for_clear.as_mut() {
                    let norm = ratchet_core::types::normalize_deny_subject(subject);
                    sess.clear_pending_on_approval(rule_id, &norm);
                    let _ = state::append_session(
                        ctx.state_dir,
                        session_id,
                        &SessionEntry::Approved {
                            rule_id: (*rule_id).to_owned(),
                            subject: norm,
                            tool_kind: tool_kind.to_owned(),
                            ts: now,
                        },
                    );
                }
            }
            if let Some(sess) = &session_for_clear {
                state::clear_pending_deny_if_empty(ctx.state_dir, session_id, sess);
            }
            if let Some(&(rule_id, subject, _)) = needed.first() {
                approval_lines.push(format!(
                    "ratchet: allowed once via approval ({rule_id}): `{}`",
                    render::sanitize(subject)
                ));
            }
            findings.retain(|f| !matches!(f.level, Level::Enforce | Level::Ask));
        }
    }

    if findings.is_empty() {
        return Ok(user_output(ctx, session_id, approval_lines));
    }

    let has_warn = findings.iter().any(|f| f.level == Level::Warn);
    let has_enforce = findings.iter().any(|f| f.level == Level::Enforce);
    // Load the session file at most once, and only when needed (a warn line,
    // an enforce deny repeat check, or a pending deny awaiting self-correction).
    let needs_session =
        has_warn || has_enforce || (!ctx.quiet && approval_lines.is_empty() && state::has_pending_deny(ctx.state_dir, session_id));
    let mut session = if needs_session && state::session_exists(ctx.state_dir, session_id) {
        state::load_session(ctx.state_dir, session_id).unwrap_or_default()
    } else {
        SessionState::default()
    };
    let decision = action::decide_command_action(&findings, &session.warned, &commands);
    for finding in &findings {
        log_finding(ctx, session_id, HookEventName::PreToolUse, finding);
    }
    if !ctx.quiet && matches!(decision, Decision::Deny { .. } | Decision::Ask { .. }) {
        let gated = ordered_level_findings(&findings, &commands, |l| matches!(l, Level::Enforce | Level::Ask));
        let items: Vec<(&str, &str, &str)> = gated
            .iter()
            .map(|f| {
                let (subject, kind) = action::approval_key(ctx.plan, f, tool_kind);
                (f.rule_id.as_str(), subject, kind)
            })
            .collect();
        if let Some(last_logged) = findings.iter().rev().find(|f| matches!(f.level, Level::Enforce | Level::Ask)) {
            let last_detail = last_logged.path.as_deref().or(last_logged.observed.as_deref()).unwrap_or("");
            let _ = state::record_last_blocked(
                ctx.state_dir,
                session_id,
                input.tool_use_id.as_deref(),
                state::now_secs(),
                Some(&last_logged.rule_id),
                last_detail,
                &items,
            );
        }
    }
    Ok(match decision {
        Decision::Deny { reason } => {
            let mut final_reason = reason;
            if !ctx.quiet {
                let enforce = ordered_level_findings(&findings, &commands, |l| l == Level::Enforce);
                let ts = state::now_secs();
                let mut primary_attempt = 1u32;
                for (idx, f) in enforce.iter().enumerate() {
                    let subject = f.path.as_deref().or(f.observed.as_deref()).unwrap_or("");
                    let norm = ratchet_core::types::normalize_deny_subject(subject);
                    let attempt = session.record_deny(&f.rule_id, &norm, tool_kind);
                    let _ = state::append_session(
                        ctx.state_dir,
                        session_id,
                        &SessionEntry::Deny {
                            rule_id: f.rule_id.clone(),
                            subject: norm,
                            tool_kind: tool_kind.to_owned(),
                            ts,
                        },
                    );
                    if idx == 0 {
                        primary_attempt = attempt;
                    }
                }
                if primary_attempt >= 2 {
                    if let Some(primary) = enforce.first() {
                        final_reason = escalate_deny_reason(primary, tool_kind, primary_attempt, &final_reason);
                    }
                }
            }
            HookOutput::deny(clip(&final_reason, DENY_MAX_BYTES))
        }
        Decision::Ask { reason } => {
            if ctx.harness.supports_native_ask() {
                HookOutput::ask(clip(&reason, DENY_MAX_BYTES))
            } else {
                let ask = ordered_level_findings(&findings, &commands, |l| l == Level::Ask);
                let fallback = render::render_ask_fallback_all(&ask);
                HookOutput::deny(clip(&fallback, DENY_MAX_BYTES))
            }
        }
        // Not shown, so not used up: a handler the user sees warns later.
        Decision::Warn { .. } if ctx.quiet => HookOutput::silent(),
        Decision::Warn { mut lines } => {
            let newly: BTreeSet<&str> = findings
                .iter()
                .filter(|f| f.level == Level::Warn && !session.warned.contains(&f.rule_id))
                .map(|f| f.rule_id.as_str())
                .collect();
            for id in newly {
                let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: id.to_owned() });
            }
            if approval_lines.is_empty() && session.has_pending_correction(tool_kind) {
                session.mark_self_corrected(tool_kind);
                let _ = state::append_session(
                    ctx.state_dir,
                    session_id,
                    &SessionEntry::SelfCorrected { tool_kind: tool_kind.to_owned(), ts: state::now_secs() },
                );
                state::clear_pending_deny_if_empty(ctx.state_dir, session_id, &session);
            }
            approval_lines.append(&mut lines);
            user_output(ctx, session_id, approval_lines)
        }
        Decision::Allow => {
            if !ctx.quiet && approval_lines.is_empty() && session.has_pending_correction(tool_kind) {
                session.mark_self_corrected(tool_kind);
                let _ = state::append_session(
                    ctx.state_dir,
                    session_id,
                    &SessionEntry::SelfCorrected { tool_kind: tool_kind.to_owned(), ts: state::now_secs() },
                );
                state::clear_pending_deny_if_empty(ctx.state_dir, session_id, &session);
            }
            user_output(ctx, session_id, approval_lines)
        }
    })
}

/// Full Bash `tool_response`, deserialized ONLY for masked test runs.
#[derive(Debug, Default, Deserialize)]
struct BashToolResponse {
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    interrupted: bool,
}

/// Zero-alloc `interrupted` extractor for unmasked test runs (skips `stdout`/`stderr`).
#[derive(Debug, Default, Deserialize)]
struct BashInterruptedOnly {
    #[serde(default)]
    interrupted: bool,
}

/// Evidence for one finished Bash call, when it ran a test command of a
/// freshness rule. `tool_response` is parsed lazily ONLY when `classify_test_run`
/// matches (and `stdout`/`stderr` are parsed ONLY when `run.masked` is true).
fn record_evidence(
    ctx: &Ctx<'_>,
    event: HookEventName,
    session_id: &str,
    tool_name: &str,
    tool_input: &HookToolInput,
    raw_response: Option<&serde_json::value::RawValue>,
    failure: bool,
) -> anyhow::Result<HookOutput> {
    let ToolCall::Bash { command } = ToolCall::from_hook_input(tool_name, tool_input) else {
        return Ok(HookOutput::silent());
    };
    // A background launch reports success before the command has finished.
    if tool_input.run_in_background == Some(true) {
        return Ok(HookOutput::silent());
    }
    // Fast pre-parse filter: avoid shell parsing and response parsing unless
    // the command could match at least one freshness rule.
    if !freshness::could_match_any_freshness_command(ctx.plan, &command) {
        return Ok(HookOutput::silent());
    }
    let families: Vec<String> = ctx
        .plan
        .rules_of(Kind::Freshness)
        .filter_map(|r| r.freshness())
        .flat_map(|f| f.commands.iter().cloned())
        .collect();
    if families.is_empty() {
        return Ok(HookOutput::silent());
    }
    let commands = ratchet_shell::parse(&command);
    let Some(primary_run) = freshness::classify_test_run(&commands, &families) else {
        return Ok(HookOutput::silent());
    };

    // About to spawn git: arm the deferred watchdog now.
    arm_watchdog_if_needed(ctx.arm_watchdog, event, ctx.harness, ctx.started);

    let needs_streams = !failure
        && (primary_run.masked
            || ctx.plan.rules_of(Kind::Freshness).any(|r| {
                r.freshness()
                    .and_then(|spec| freshness::classify_test_run(&commands, &spec.commands))
                    .is_some_and(|run| run.masked && !run.may_not_run)
            }));

    let (success, stdout, stderr) = if failure {
        (false, String::new(), String::new())
    } else if needs_streams {
        let parsed = raw_response
            .and_then(|raw| serde_json::from_str::<BashToolResponse>(raw.get()).ok())
            .unwrap_or_default();
        (!parsed.interrupted, parsed.stdout, parsed.stderr)
    } else {
        // Unmasked test run: skip stdout/stderr zero-alloc; only check `interrupted`.
        let interrupted = raw_response
            .and_then(|raw| serde_json::from_str::<BashInterruptedOnly>(raw.get()).ok())
            .is_some_and(|r| r.interrupted);
        (!interrupted, String::new(), String::new())
    };
    let streams: [&str; 2] = [stdout.as_str(), stderr.as_str()];
    let stream_slice: &[&str] = if needs_streams { &streams } else { &[] };

    let mut session = state::load_session(ctx.state_dir, session_id)?;
    let (record, _) = ensure_record(ctx, session_id, &mut session)?;
    let changes = git::session_changes(ctx.root, &record.base, Some(record.started_ms()), ctx.deadline)?;
    if let Some(evidence) =
        freshness::evidence_with_output(ctx.plan, &commands, success, stream_slice, &changes, state::now_secs())
    {
        state::append_session(ctx.state_dir, session_id, &SessionEntry::Evidence(evidence))?;
    }
    Ok(HookOutput::silent())
}

/// Evidence after a successful Bash call: when the command contains a test
/// command of a freshness rule, appends one `SessionEntry::Evidence`
/// (`success: true`; for a piped or masked run, what `tool_response.stdout`
/// and `stderr` show). Never blocks, prints nothing.
pub fn post_tool_use(ctx: &Ctx<'_>, input: &PostToolUseInput) -> anyhow::Result<HookOutput> {
    record_evidence(
        ctx,
        HookEventName::PostToolUse,
        &input.session_id,
        &input.tool_name,
        &input.tool_input,
        input.tool_response.as_deref(),
        false,
    )
}

/// Evidence after a failed Bash call (`success: false`). Never blocks,
/// prints nothing.
pub fn post_tool_use_failure(
    ctx: &Ctx<'_>,
    input: &PostToolUseFailureInput,
) -> anyhow::Result<HookOutput> {
    record_evidence(
        ctx,
        HookEventName::PostToolUseFailure,
        &input.session_id,
        &input.tool_name,
        &input.tool_input,
        None,
        true,
    )
}

/// One deferral line per session and reason; the event is recorded with it.
fn defer_once(
    ctx: &Ctx<'_>,
    session_id: &str,
    session: &SessionState,
    reason_key: &str,
    what: &str,
    reason: &str,
    lines: &mut Vec<String>,
) {
    let key = format!("deferral:{reason_key}");
    if session.warned.contains(&key) {
        return;
    }
    if ctx.quiet {
        // The line cannot be shown from here; a later sync handler shows
        // (and records) it. The event is logged once all the same.
        let logged = format!("deferral-logged:{reason_key}");
        if !session.warned.contains(&logged)
            && state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: logged }).is_ok()
        {
            log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, None, format!("{what}: {reason}"));
        }
        return;
    }
    if !session.warned.contains(&format!("deferral-logged:{reason_key}")) {
        log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, None, format!("{what}: {reason}"));
    }
    if state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key }).is_ok() {
        lines.push(render::render_deferral_line(what, reason));
    }
}

/// Default timeout (seconds) for `ArtifactCheck::Command` at `Stop`.
const DEFAULT_CMD_CHECK_TIMEOUT_SECS: u32 = 10;
/// Hard upper timeout cap (seconds) for `ArtifactCheck::Command` at `Stop`.
const MAX_CMD_CHECK_TIMEOUT_SECS: u32 = 10;
/// Maximum bytes captured per stream (`stdout` / `stderr`) for command checks.
const MAX_CMD_CAPTURE_BYTES: usize = 4096;
/// Maximum bytes of diagnostic output snippet attached to a Stop finding.
const MAX_CMD_SNIPPET_BYTES: usize = 200;

enum CmdCheckOutcome {
    Passed,
    Failed { code: Option<i32>, snippet: String },
    TimedOut(u32),
    SpawnError(String),
}

fn spawn_bounded_reader<R: Read + Send + 'static>(mut reader: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if captured.len() < MAX_CMD_CAPTURE_BYTES {
                        let take = (MAX_CMD_CAPTURE_BYTES - captured.len()).min(n);
                        captured.extend_from_slice(&chunk[..take]);
                    }
                }
            }
        }
        let _ = tx.send(captured);
    });
    rx
}

fn format_cmd_snippet(stdout: &[u8], stderr: &[u8]) -> String {
    let pick = |raw: &[u8]| -> Option<String> {
        let s = String::from_utf8_lossy(raw);
        let clean = render::sanitize(s.trim());
        (!clean.is_empty()).then(|| render::truncate_bytes(&clean, MAX_CMD_SNIPPET_BYTES))
    };
    pick(stderr).or_else(|| pick(stdout)).unwrap_or_default()
}

fn run_bounded_command(root: &Path, command: &str, timeout_secs: u32) -> CmdCheckOutcome {
    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(command);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command]);
        c
    };
    let mut child = match cmd
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return CmdCheckOutcome::SpawnError(e.to_string()),
    };
    let out_rx = child.stdout.take().map(spawn_bounded_reader);
    let err_rx = child.stderr.take().map(spawn_bounded_reader);
    let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return CmdCheckOutcome::TimedOut(timeout_secs);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return CmdCheckOutcome::SpawnError(e.to_string());
            }
        }
    };
    if status.success() {
        return CmdCheckOutcome::Passed;
    }
    let drain_wait = Duration::from_millis(50);
    let stdout = out_rx.and_then(|rx| rx.recv_timeout(drain_wait).ok()).unwrap_or_default();
    let stderr = err_rx.and_then(|rx| rx.recv_timeout(drain_wait).ok()).unwrap_or_default();
    CmdCheckOutcome::Failed { code: status.code(), snippet: format_cmd_snippet(&stdout, &stderr) }
}

fn evaluate_artifact_commands(ctx: &Ctx<'_>, session_id: &str, changes: &ChangeSet) -> Vec<Finding> {
    let mut findings = Vec::new();
    let plan_fail_closed = ctx.plan.has_fail_closed();
    for rule in ctx.plan.rules_of(Kind::Artifact) {
        let Some(ArtifactCheck::Command(check)) = rule.artifact() else { continue };
        // Respect rule scope when configured.
        if !rule.scope.paths.is_empty()
            && !changes.files.iter().any(|f| artifact::scope_matches(&rule.scope, &f.path))
        {
            continue;
        }
        if rule.scope.paths.is_empty()
            && !rule.scope.exclude.is_empty()
            && !changes.files.is_empty()
            && !changes.files.iter().any(|f| artifact::scope_matches(&rule.scope, &f.path))
        {
            continue;
        }
        let timeout_secs = check
            .timeout_secs
            .unwrap_or(DEFAULT_CMD_CHECK_TIMEOUT_SECS)
            .clamp(1, MAX_CMD_CHECK_TIMEOUT_SECS);
        let cmd_started = Instant::now();
        let outcome = run_bounded_command(ctx.root, &check.command, timeout_secs);
        let cmd_elapsed = cmd_started.elapsed();
        ctx.cmd_elapsed.set(ctx.cmd_elapsed.get().saturating_add(cmd_elapsed));
        if matches!(outcome, CmdCheckOutcome::Passed | CmdCheckOutcome::Failed { .. }) {
            if let Some(thresh) = cmd_slow_threshold(timeout_secs) {
                if cmd_elapsed >= thresh {
                    let ms = u64::try_from(cmd_elapsed.as_millis()).unwrap_or(u64::MAX);
                    state::record_slow_hook(
                        ctx.state_dir,
                        session_id,
                        HookEventName::Stop.as_str(),
                        Some(&rule.id),
                        ms,
                        &format!("command check took {ms} ms (timeout {timeout_secs}s): {}", check.command),
                    );
                }
            }
        }
        let mut vars: BTreeMap<&str, String> = BTreeMap::new();
        vars.insert("command", check.command.clone());
        match outcome {
            CmdCheckOutcome::Passed => {}
            CmdCheckOutcome::Failed { code, snippet } => {
                if let Some(c) = code {
                    vars.insert("exit_code", c.to_string());
                }
                if !snippet.is_empty() {
                    vars.insert("output", snippet.clone());
                }
                let mut msg = render::render_template(&rule.message, &vars);
                if !snippet.is_empty() && !msg.contains(&snippet) {
                    if msg.ends_with('.') || msg.ends_with('!') || msg.ends_with('?') {
                        msg.push(' ');
                    } else {
                        msg.push_str(": ");
                    }
                    msg.push_str(&snippet);
                } else if snippet.is_empty() {
                    if let Some(c) = code {
                        let tag = format!("(exit {c})");
                        if !msg.contains(&tag) {
                            msg.push(' ');
                            msg.push_str(&tag);
                        }
                    }
                }
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    kind: Kind::Artifact,
                    level: rule.level,
                    message: msg,
                    fix: rule.fix.as_deref().map(|f| render::render_template(f, &vars)),
                    source: rule.from.source.clone(),
                    source_line: rule.from.line,
                    quote: rule.from.quote.clone(),
                    path: None,
                    line: None,
                    observed: Some(check.command.clone()),
                    heuristic: false,
                });
            }
            CmdCheckOutcome::TimedOut(secs) => {
                let detail = format!("command check `{}` timed out after {secs}s", check.command);
                if (rule.fail_closed || plan_fail_closed) && rule.level > Level::Shadow {
                    let base = render::render_template(&rule.message, &vars);
                    findings.push(Finding {
                        rule_id: rule.id.clone(),
                        kind: Kind::Artifact,
                        level: rule.level.max(Level::Enforce),
                        message: format!("{base} (fail-closed: timed out after {secs}s)"),
                        fix: rule.fix.as_deref().map(|f| render::render_template(f, &vars)),
                        source: rule.from.source.clone(),
                        source_line: rule.from.line,
                        quote: rule.from.quote.clone(),
                        path: None,
                        line: None,
                        observed: Some(check.command.clone()),
                        heuristic: false,
                    });
                } else {
                    log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, Some(&rule.id), detail);
                }
            }
            CmdCheckOutcome::SpawnError(err) => {
                let detail = format!("command check `{}` failed to start: {err}", check.command);
                if (rule.fail_closed || plan_fail_closed) && rule.level > Level::Shadow {
                    let base = render::render_template(&rule.message, &vars);
                    findings.push(Finding {
                        rule_id: rule.id.clone(),
                        kind: Kind::Artifact,
                        level: rule.level.max(Level::Enforce),
                        message: format!("{base} (fail-closed: failed to run command: {err})"),
                        fix: rule.fix.as_deref().map(|f| render::render_template(f, &vars)),
                        source: rule.from.source.clone(),
                        source_line: rule.from.line,
                        quote: rule.from.quote.clone(),
                        path: None,
                        line: None,
                        observed: Some(check.command.clone()),
                        heuristic: false,
                    });
                } else {
                    log_event(ctx, EventKind::Deferral, session_id, HookEventName::Stop, Some(&rule.id), detail);
                }
            }
        }
    }
    findings
}

/// The finish check: ensures a session record (writing a late one if
/// missing), computes the session changes, skips when the digest equals the
/// last Stop's and nothing blocked, evaluates artifact and freshness rules,
/// applies `stop::decide_stop`, records events and one `SessionEntry::Stop`
/// (plus `Warned` entries), and returns the block (exit 2, stderr), the
/// user lines (`systemMessage`), or silence. More than
/// `MAX_CHANGED_FILES_AT_STOP` changed files: deferred with one line.
pub fn stop(ctx: &Ctx<'_>, input: &StopInput) -> anyhow::Result<HookOutput> {
    arm_watchdog_if_needed(ctx.arm_watchdog, HookEventName::Stop, ctx.harness, ctx.started);
    let session_id = &input.session_id;
    let mut session = state::load_session(ctx.state_dir, session_id)?;
    let (record, just_read_head) = ensure_record(ctx, session_id, &mut session)?;
    let mut lines: Vec<String> = Vec::new();

    // Re-baseline when the session base is no longer in HEAD's history
    // (rebase, reset, branch switch): the agent is not blamed for that
    // range, which pre-push and CI still check.
    // TODO(slice): also re-baseline when the range contains a commit that
    // is already on a remote-tracking ref (a pull).
    let mut base = record.base.clone();
    if !base.is_empty() && !just_read_head {
        let head = git::head(ctx.root, ctx.deadline)?.unwrap_or_default();
        if !head.is_empty() && base != head && !git::is_ancestor(ctx.root, &base, &head, ctx.deadline)? {
            state::append_session(
                ctx.state_dir,
                session_id,
                &SessionEntry::Rebase { base: head.clone(), ts: state::now_secs() },
            )?;
            base = head;
            defer_once(
                ctx,
                session_id,
                &session,
                "rebase",
                "commits before the branch moved",
                "the session base is no longer in the history",
                &mut lines,
            );
        }
    }

    let changes = git::session_changes(ctx.root, &base, Some(record.started_ms()), ctx.deadline)?;
    if changes.files.len() > MAX_CHANGED_FILES_AT_STOP {
        defer_once(
            ctx,
            session_id,
            &session,
            "too-many-files",
            "the finish check",
            &format!("more than {MAX_CHANGED_FILES_AT_STOP} changed files"),
            &mut lines,
        );
        return Ok(user_output(ctx, session_id, lines));
    }

    let digest = freshness::scope_digest(&changes, &[], &[]);
    let same_digest = session.last_stop_digest() == Some(digest.as_str());
    if same_digest {
        // Nothing changed since the last Stop. If that Stop left nothing
        // open (no warn or enforce finding), its result stands.
        let open = session.stops.last().is_some_and(|last| {
            last.blocked
                || last.rule_ids.iter().any(|id| ctx.plan.rule(id).is_some_and(|r| r.level != Level::Shadow))
        });
        if !open {
            return Ok(user_output(ctx, session_id, lines));
        }
    }

    let mut findings = artifact::evaluate_artifacts(ctx.plan, &changes);
    findings.extend(evaluate_artifact_commands(ctx, session_id, &changes));
    findings.extend(freshness::evaluate_freshness(ctx.plan, &changes, &session.evidence));
    ratchet_core::types::sort_findings(&mut findings);

    // The block key of a rule comes from the changes in ITS scope: an edit
    // to README.md must not make an old tests-fresh finding block again.
    let mut rule_digests: BTreeMap<String, String> = BTreeMap::new();
    for finding in findings.iter().filter(|f| f.level == Level::Enforce) {
        if rule_digests.contains_key(&finding.rule_id) {
            continue;
        }
        let Some(rule) = ctx.plan.rule(&finding.rule_id) else { continue };
        let scoped = match rule.freshness() {
            Some(spec) => freshness::scope_digest(&changes, &spec.changed, &[]),
            None => freshness::scope_digest(&changes, &rule.scope.paths, &rule.scope.exclude),
        };
        rule_digests.insert(finding.rule_id.clone(), scoped);
    }

    // Count how many times each `(rule, scope_digest)` key has already blocked
    // in this session, and detect freshness keys that recorded new failing test
    // evidence since the last stop so we block up to `MAX_BLOCKS_PER_KEY` times
    // instead of letting the agent finish red on the 2nd stop.
    let mut block_counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in session.stops.iter().filter(|s| s.blocked) {
        for key in &s.block_keys {
            *block_counts.entry(key.clone()).or_insert(0) += 1;
        }
    }
    let mut retry_keys: BTreeSet<String> = BTreeSet::new();
    let mut fail_evidence_markers: Vec<String> = Vec::new();
    if !ctx.quiet {
        for finding in findings.iter().filter(|f| f.level == Level::Enforce && f.kind == ratchet_core::types::Kind::Freshness) {
            let scoped = rule_digests.get(&finding.rule_id).map(String::as_str).unwrap_or(digest.as_str());
            let key = format!("{}@{scoped}", finding.rule_id);
            let latest_for_scope = session
                .evidence
                .iter()
                .rev()
                .find(|e| e.digests.get(&finding.rule_id).map(String::as_str) == Some(scoped));
            if latest_for_scope.is_some_and(|e| !e.success) {
                let fail_count = session
                    .evidence
                    .iter()
                    .filter(|e| !e.success && e.digests.get(&finding.rule_id).map(String::as_str) == Some(scoped))
                    .count();
                let marker = format!("stop-fail-evidence:{key}:{fail_count}");
                if !session.warned.contains(&marker) {
                    retry_keys.insert(key);
                    fail_evidence_markers.push(marker);
                }
            }
        }
    }

    let mut decision = decide_stop_with_retries(
        &findings,
        &StopContext {
            // An async handler cannot block; it only observes.
            stop_hook_active: input.stop_hook_active || ctx.quiet,
            digest: &digest,
            rule_digests: &rule_digests,
            blocked_keys: &session.blocked_keys,
            warned: &session.warned,
            last_assistant_message: input.last_assistant_message.as_deref(),
        },
        &block_counts,
        &retry_keys,
    );
    let blocked = matches!(decision.outcome, StopOutcome::Block { .. });

    // Hits are recorded once per digest, plus the findings of a block.
    for finding in &findings {
        if !same_digest || (blocked && finding.level == Level::Enforce) {
            log_finding(ctx, session_id, HookEventName::Stop, finding);
        }
    }

    let rule_ids: BTreeSet<String> = findings.iter().map(|f| f.rule_id.clone()).collect();
    // The record carries the block key. If it cannot be written, the same
    // findings could block again, so the error fails open instead.
    state::append_session(
        ctx.state_dir,
        session_id,
        &SessionEntry::Stop(StopRecord {
            ts: state::now_secs(),
            digest: digest.clone(),
            rule_ids: rule_ids.into_iter().collect(),
            blocked,
            block_key: decision.block_key.clone(),
            block_keys: decision.block_keys.clone(),
        }),
    )?;
    if blocked {
        for marker in fail_evidence_markers {
            let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: marker });
        }
    }
    if ctx.quiet {
        // Nothing is shown from an async handler, so nothing is used up.
        decision.newly_warned.clear();
        decision.user_lines.clear();
    }
    state::note_healthy(ctx.state_dir, &state::load_overrides(ctx.state_dir));

    match decision.outcome {
        // A block goes to the model on stderr; user lines cannot ride along,
        // so warn lines are not marked as shown and come back next time.
        StopOutcome::Block { message } => Ok(HookOutput::stop_block(clip(&message, STOP_MAX_BYTES))),
        StopOutcome::Allow => {
            for id in &decision.newly_warned {
                let _ = state::append_session(ctx.state_dir, session_id, &SessionEntry::Warned { key: id.clone() });
            }
            lines.extend(decision.user_lines);
            Ok(user_output(ctx, session_id, lines))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_repo(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ratchet-hook-unit-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join("src/a.ts"), "export const a = 1;\n").unwrap();
        std::fs::create_dir_all(dir.join(".ratchet")).unwrap();
        std::fs::write(
            dir.join(".ratchet/checks.yaml"),
            "ratchet: 1\nchecks:\n  - id: tests-fresh\n    kind: freshness\n    from: { source: SKILL.md, quote: run tests }\n    level: enforce\n    when: { changed: [\"src/**\"] }\n    require: { commands: [\"pnpm test\"] }\n    message: \"Files changed after the last passing `pnpm test` ({{stale_files}}). Run `pnpm test`.\"\n    tests:\n      - { trace: [{ edit: src/a.ts }, { run: pnpm test, exit: 0 }, { stop: {} }], expect: pass }\n      - { trace: [{ edit: src/a.ts }, { stop: {} }], expect: fail }\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn stop_blocks_up_to_three_times_when_tests_keep_failing() {
        let dir = temp_repo("retry-fail");
        let start = serde_json::json!({ "session_id": "s1", "cwd": dir, "hook_event_name": "SessionStart" });
        handle(HookEventName::SessionStart, start.to_string().as_bytes(), None);

        std::fs::write(dir.join("src/a.ts"), "export const a = 2;\n").unwrap();

        let fail_test = || {
            let ev = serde_json::json!({
                "session_id": "s1",
                "cwd": dir,
                "hook_event_name": "PostToolUseFailure",
                "tool_name": "Bash",
                "tool_input": { "command": "pnpm test" },
                "error": "Exit code 1",
            });
            handle(HookEventName::PostToolUseFailure, ev.to_string().as_bytes(), None);
        };
        let stop_ev = |active: bool| {
            let ev = serde_json::json!({
                "session_id": "s1",
                "cwd": dir,
                "hook_event_name": "Stop",
                "stop_hook_active": active,
                "last_assistant_message": "Done.",
            });
            handle(HookEventName::Stop, ev.to_string().as_bytes(), None)
        };

        // 1st failing test + Stop #1 -> blocks with tailored failure message.
        fail_test();
        let s1 = stop_ev(false);
        assert_eq!(s1.exit_code, 2, "{s1:?}");
        assert!(s1.stderr.contains("the last `pnpm test` run failed"), "{}", s1.stderr);

        // Stopping immediately without re-running tests -> loop protection allows.
        let s_loop = stop_ev(true);
        assert_eq!(s_loop.exit_code, 0, "{s_loop:?}");
        assert!(!s_loop.stdout.contains("CI will check"), "{}", s_loop.stdout);

        // Re-running tests (still failing) -> Stop #2 blocks even with stop_hook_active=true.
        fail_test();
        let s2 = stop_ev(true);
        assert_eq!(s2.exit_code, 2, "{s2:?}");
        assert!(s2.stderr.contains("the last `pnpm test` run failed"), "{}", s2.stderr);

        // Re-running tests (still failing) -> Stop #3 blocks (3rd and final block).
        fail_test();
        let s3 = stop_ev(true);
        assert_eq!(s3.exit_code, 2, "{s3:?}");

        // Re-running tests (still failing) -> Stop #4 hits the 3-block cap and allows without false CI claim.
        fail_test();
        let s4 = stop_ev(true);
        assert_eq!(s4.exit_code, 0, "{s4:?}");
        assert!(s4.stdout.contains("still open (tests-fresh). Not blocking again."), "{}", s4.stdout);
        assert!(!s4.stdout.contains("CI will check"), "{}", s4.stdout);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

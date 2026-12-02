//! Unified 9-harness adapter registry (`HarnessId`, `HarnessCapabilities`,
//! `HarnessAdapter`).
//!
//! Dispatches hook sync, sandbox sync, removal, stamp/binary inspection, and
//! repository marker detection uniformly across all 9 supported coding agent
//! harnesses without duplicating per-harness match ladders in downstream
//! crates (`ratchet-cli`, `ratchet-hook`, `ratchet-modeltest`).

use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HandlerSpec, HookEventName, Plan};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::settings::{handlers_for, hook_stamp, SyncReport};
use crate::{amp, antigravity, codex, copilot, cursor, gemini, hermes, opencode, paths, settings, state, windsurf};

/// Every coding-agent harness supported by Ratchet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HarnessId {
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

/// Lifecycle hook capabilities supported natively by a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HarnessCapabilities {
    /// Can intercept and block/warn before a tool executes.
    pub pre_tool_use: bool,
    /// Can observe tool completion for freshness evidence.
    pub post_tool_use: bool,
    /// Can synchronously block/continue at agent stop/finish.
    pub stop_block: bool,
    /// Supports a synchronous session-start hook.
    pub session_start: bool,
}

impl HarnessId {
    /// All supported harnesses in canonical order.
    pub const ALL: [HarnessId; 10] = [
        HarnessId::Claude,
        HarnessId::Antigravity,
        HarnessId::Codex,
        HarnessId::Cursor,
        HarnessId::Gemini,
        HarnessId::Amp,
        HarnessId::Copilot,
        HarnessId::OpenCode,
        HarnessId::Windsurf,
        HarnessId::Hermes,
    ];

    /// Canonical lowercase CLI identifier (`--harness <id>`).
    pub const fn as_str(self) -> &'static str {
        match self {
            HarnessId::Claude => "claude",
            HarnessId::Antigravity => "antigravity",
            HarnessId::Codex => "codex",
            HarnessId::Cursor => "cursor",
            HarnessId::Gemini => "gemini",
            HarnessId::Amp => "amp",
            HarnessId::Copilot => "copilot",
            HarnessId::OpenCode => "opencode",
            HarnessId::Windsurf => "windsurf",
            HarnessId::Hermes => "hermes",
        }
    }

    /// Human-readable display name for CLI output.
    pub const fn display_name(self) -> &'static str {
        match self {
            HarnessId::Claude => "Claude Code",
            HarnessId::Antigravity => "Antigravity",
            HarnessId::Codex => "Codex CLI",
            HarnessId::Cursor => "Cursor",
            HarnessId::Gemini => "Gemini CLI",
            HarnessId::Amp => "Amp",
            HarnessId::Copilot => "GitHub Copilot CLI",
            HarnessId::OpenCode => "OpenCode",
            HarnessId::Windsurf => "Windsurf",
            HarnessId::Hermes => "Hermes Agent",
        }
    }

    /// Parses a harness name or common alias (case-insensitive).
    pub fn parse(s: &str) -> Option<HarnessId> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claudecode" => Some(HarnessId::Claude),
            "antigravity" | "agy" | "anti-gravity" => Some(HarnessId::Antigravity),
            "codex" | "codex-cli" | "openai-codex" => Some(HarnessId::Codex),
            "cursor" | "cursor-agent" | "cursor-cli" => Some(HarnessId::Cursor),
            "gemini" | "gemini-cli" => Some(HarnessId::Gemini),
            "amp" | "ampcode" | "amp-cli" => Some(HarnessId::Amp),
            "copilot" | "github-copilot" | "copilot-cli" | "gh-copilot" => Some(HarnessId::Copilot),
            "opencode" | "open-code" => Some(HarnessId::OpenCode),
            "windsurf" | "cascade" | "codeium" => Some(HarnessId::Windsurf),
            "hermes" | "hermes-agent" | "hermesagent" => Some(HarnessId::Hermes),
            _ => None,
        }
    }

    /// Parses `"all"` or a comma-separated list of harness names/aliases into
    /// a deduplicated list preserving input order.
    pub fn parse_list(s: &str) -> Result<Vec<HarnessId>> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            bail!(
                "empty harness list; expected `all` or a comma-separated list of: {}",
                Self::ALL.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(", ")
            );
        }
        let mut out = Vec::new();
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("all") {
                // `all` means the repo-scoped harnesses. A user-wide harness
                // edits a file outside the repo, so it must be named.
                for id in Self::ALL {
                    if !id.is_user_wide() && !out.contains(&id) {
                        out.push(id);
                    }
                }
                continue;
            }
            let Some(id) = Self::parse(token) else {
                bail!(
                    "unknown harness `{token}`; expected `all` or one of: {}",
                    Self::ALL.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(", ")
                );
            };
            if !out.contains(&id) {
                out.push(id);
            }
        }
        if out.is_empty() {
            bail!(
                "empty harness list; expected `all` or a comma-separated list of: {}",
                Self::ALL.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(", ")
            );
        }
        Ok(out)
    }

    /// True when the hooks live in a user-level file, not in the repo. `all`
    /// does not select such a harness; `--harness <id>` does.
    pub const fn is_user_wide(self) -> bool {
        matches!(self, HarnessId::Hermes)
    }

    /// Repo-relative path to this harness's hooks config or plugin file.
    /// For a user-wide harness (see [`HarnessId::is_user_wide`]) this is a
    /// display path, not a path inside the repo.
    pub fn hooks_rel_path(self) -> &'static str {
        adapter(self).hooks_rel_path()
    }

    /// Repo-relative file/directory markers indicating this harness is used in a repo.
    pub fn repo_markers(self) -> &'static [&'static str] {
        adapter(self).repo_markers()
    }

    /// Executable names checked on `PATH` for this harness.
    pub fn path_binaries(self) -> &'static [&'static str] {
        adapter(self).path_binaries()
    }

    /// Lifecycle hook capabilities of this harness.
    pub fn capabilities(self) -> HarnessCapabilities {
        adapter(self).capabilities()
    }

    /// Which of `repo_markers()` are present in `root`.
    pub fn detect_in_repo(self, root: &Path) -> Vec<&'static str> {
        adapter(self).detect_in_repo(root)
    }

    /// Syncs hooks for `plan` into `root` using an explicit `state_dir`.
    pub fn sync_in(self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        adapter(self).sync_in(root, plan, bin, state_dir)
    }

    /// Syncs hooks for a model-test sandbox, guaranteeing a synchronous
    /// `SessionStart` hook whenever the harness supports `session_start`.
    pub fn sync_for_sandbox(self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        adapter(self).sync_for_sandbox(root, plan, bin, state_dir)
    }

    /// Removes Ratchet's hooks for this harness from `root` using `state_dir`.
    pub fn remove_in(self, root: &Path, state_dir: &Path) -> Result<bool> {
        adapter(self).remove_in(root, state_dir)
    }

    /// Installed hook stamp in `root`, if present.
    pub fn stamp(self, root: &Path) -> Result<Option<String>> {
        adapter(self).stamp(root)
    }

    /// Binary paths referenced by installed Ratchet hooks in `root`.
    pub fn installed_binaries(self, root: &Path) -> Vec<String> {
        adapter(self).installed_binaries(root)
    }

    /// True when Ratchet created the hooks file in `root`.
    pub fn created_by_ratchet(self, root: &Path) -> bool {
        adapter(self).created_by_ratchet(root)
    }

    /// Optional informational note shown after syncing this harness.
    pub fn post_sync_note(self) -> Option<&'static str> {
        adapter(self).post_sync_note()
    }

    /// Repo-relative path to the team-shared hooks file, if `--shared` is supported.
    pub fn shared_hooks_rel_path(self) -> Option<&'static str> {
        adapter(self).shared_hooks_rel_path()
    }

    /// Syncs team-shared hooks (with graceful missing-binary fallback) into `root`.
    /// Returns `Ok(None)` when this harness does not support `--shared`.
    pub fn sync_shared(self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        adapter(self).sync_shared(root, plan)
    }

    /// True when committed `--shared` Ratchet hooks are currently active for this harness.
    pub fn has_shared_hooks(self, root: &Path) -> bool {
        adapter(self).has_shared_hooks(root)
    }
}

impl fmt::Display for HarnessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Uniform adapter interface implemented for every harness.
pub trait HarnessAdapter: Sync {
    fn id(&self) -> HarnessId;
    fn hooks_rel_path(&self) -> &'static str;
    fn repo_markers(&self) -> &'static [&'static str];
    fn path_binaries(&self) -> &'static [&'static str];
    fn capabilities(&self) -> HarnessCapabilities;
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str>;
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport>;
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport>;
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool>;
    fn stamp(&self, root: &Path) -> Result<Option<String>>;
    fn installed_binaries(&self, root: &Path) -> Vec<String>;
    fn created_by_ratchet(&self, root: &Path) -> bool;
    fn post_sync_note(&self) -> Option<&'static str> {
        None
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        None
    }
    fn sync_shared(&self, _root: &Path, _plan: &Plan) -> Result<Option<SyncReport>> {
        Ok(None)
    }
    fn has_shared_hooks(&self, _root: &Path) -> bool {
        false
    }
}

/// Returns the static adapter for `id`.
pub fn adapter(id: HarnessId) -> &'static dyn HarnessAdapter {
    match id {
        HarnessId::Claude => &CLAUDE_ADAPTER,
        HarnessId::Antigravity => &ANTIGRAVITY_ADAPTER,
        HarnessId::Codex => &CODEX_ADAPTER,
        HarnessId::Cursor => &CURSOR_ADAPTER,
        HarnessId::Gemini => &GEMINI_ADAPTER,
        HarnessId::Amp => &AMP_ADAPTER,
        HarnessId::Copilot => &COPILOT_ADAPTER,
        HarnessId::OpenCode => &OPENCODE_ADAPTER,
        HarnessId::Windsurf => &WINDSURF_ADAPTER,
        HarnessId::Hermes => &HERMES_ADAPTER,
    }
}

/// All harness adapters in canonical order.
pub fn all() -> &'static [&'static dyn HarnessAdapter] {
    &ALL_ADAPTERS
}

// ---------------------------------------------------------------------------
// Marker helper & shared JSON/sandbox helpers for Claude / Antigravity / Codex
// ---------------------------------------------------------------------------

fn detect_markers(root: &Path, markers: &[(&'static str, bool)]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for &(marker, is_dir) in markers {
        let p = root.join(marker);
        let hit = if is_dir { p.is_dir() } else { p.is_file() };
        if hit {
            found.push(marker);
        }
    }
    found
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn read_json_object(path: &Path) -> Result<Option<(String, Value)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let val = if text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON; fix or remove it", path.display()))?
    };
    if !val.is_object() {
        bail!("{} is not a JSON object; fix or remove it", path.display());
    }
    Ok(Some((text, val)))
}

fn render_json(val: &Value) -> Result<String> {
    let mut text = serde_json::to_string_pretty(val)?;
    text.push('\n');
    Ok(text)
}

fn json_contains_shared_hook(val: &Value) -> bool {
    match val {
        Value::String(s) => settings::is_shared_hook_command(s),
        Value::Array(arr) => arr.iter().any(json_contains_shared_hook),
        Value::Object(map) => map.values().any(json_contains_shared_hook),
        _ => false,
    }
}

fn file_has_shared_hooks(path: &Path) -> bool {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    read_json_object(&path)
        .ok()
        .flatten()
        .is_some_and(|(_, doc)| json_contains_shared_hook(&doc))
}

fn claude_installed_binaries(root: &Path) -> Vec<String> {
    let path = paths::settings_local_path(root);
    let path = path.canonicalize().unwrap_or(path);
    let Ok(Some((_, doc))) = read_json_object(&path) else { return Vec::new() };
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else { return Vec::new() };
    let mut out: Vec<String> = hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| entry.get("hooks")?.as_array())
        .flatten()
        .filter_map(|h| {
            let args = h.get("args")?.as_array()?;
            if h.get("type")?.as_str()? == "command"
                && args.first()?.as_str()? == "hook"
                && args.iter().any(|a| a.as_str() == Some("--stamp"))
            {
                h.get("command")?.as_str().map(str::to_owned)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn claude_remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    if state_dir == paths::state_dir(root) {
        return settings::remove_hooks(root);
    }
    let path = paths::settings_local_path(root);
    let path = path.canonicalize().unwrap_or(path);
    let Some((old_text, old_value)) = read_json_object(&path)? else { return Ok(false) };
    let new_value = settings::strip_hooks_block(&old_value);
    if new_value == old_value {
        return Ok(false);
    }
    let marker = state_dir.join("settings-created");
    let empty = new_value.as_object().is_some_and(Map::is_empty);
    if empty && marker.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        let _ = std::fs::remove_file(&marker);
        let dir_marker = state_dir.join("settings-dir-created");
        if dir_marker.exists() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            let _ = std::fs::remove_file(&dir_marker);
        }
        return Ok(true);
    }
    let backup = state_dir.join("settings.orig");
    if let Ok(original) = std::fs::read_to_string(&backup) {
        let original_value = if original.trim().is_empty() {
            Some(Value::Object(Map::new()))
        } else {
            serde_json::from_str::<Value>(&original).ok()
        };
        if original_value.as_ref() == Some(&new_value) {
            if original != old_text {
                state::write_atomic(&path, original.as_bytes())?;
            }
            let _ = std::fs::remove_file(&backup);
            return Ok(true);
        }
    }
    let new_text = render_json(&new_value)?;
    if new_text != old_text {
        state::write_atomic(&path, new_text.as_bytes())?;
    }
    Ok(true)
}

fn claude_sync_for_sandbox(root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
    let mut report = settings::sync_hooks_in(root, plan, bin, state_dir)?;
    let mut handlers = handlers_for(plan);
    let already_sync_start = handlers
        .iter()
        .any(|h| h.event == HookEventName::SessionStart && !h.is_async);
    if already_sync_start {
        return Ok(report);
    }
    handlers.retain(|h| h.event != HookEventName::SessionStart);
    handlers.push(HandlerSpec {
        event: HookEventName::SessionStart,
        matcher: None,
        if_filter: None,
        is_async: false,
        timeout_secs: 2,
    });
    handlers.sort();
    handlers.dedup();

    let path = paths::settings_local_path(root);
    let path = path.canonicalize().unwrap_or(path);
    let existing = read_json_object(&path)?;
    let old_value = existing.as_ref().map(|(_, v)| v.clone()).unwrap_or_else(|| json!({}));
    if existing.is_none() {
        let parent_missing = path.parent().is_some_and(|p| !p.exists());
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if std::fs::create_dir_all(state_dir).is_ok() {
            let _ = std::fs::write(state_dir.join("settings-created"), b"");
            if parent_missing {
                let _ = std::fs::write(state_dir.join("settings-dir-created"), b"");
            }
        }
    }
    let stamp = hook_stamp(plan);
    let updated = settings::apply_hooks_block(&old_value, &handlers, &bin.to_string_lossy(), &stamp);
    let new_text = render_json(&updated)?;
    if existing.as_ref().map(|(t, _)| t.as_str()) != Some(new_text.as_str()) {
        state::write_atomic(&path, new_text.as_bytes())?;
        report.changed = true;
    }
    report.handlers = handlers.len();
    report.sync_handlers = handlers.iter().filter(|h| !h.is_async).count();
    Ok(report)
}

fn antigravity_remove_in(root: &Path, state_dir: &Path) -> Result<bool> {
    if state_dir == paths::state_dir(root) {
        return antigravity::remove_hooks(root);
    }
    let path = antigravity::hooks_path(root);
    let path = path.canonicalize().unwrap_or(path);
    let Some((old_text, old_value)) = read_json_object(&path)? else { return Ok(false) };
    if old_value.get(antigravity::HOOK_NAME).is_none() {
        return Ok(false);
    }
    let new_value = antigravity::apply_entry(&old_value, None);
    let marker = state_dir.join("agy-hooks-created");
    if new_value.as_object().is_some_and(Map::is_empty) && marker.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        let _ = std::fs::remove_file(&marker);
        let dir_marker = state_dir.join("agy-hooks-dir-created");
        if dir_marker.exists() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
            let _ = std::fs::remove_file(&dir_marker);
        }
        return Ok(true);
    }
    let backup = state_dir.join("agy-hooks.orig");
    if let Ok(original) = std::fs::read_to_string(&backup) {
        let original_value = if original.trim().is_empty() {
            Some(Value::Object(Map::new()))
        } else {
            serde_json::from_str::<Value>(&original).ok()
        };
        if original_value.as_ref() == Some(&new_value) {
            if original != old_text {
                state::write_atomic(&path, original.as_bytes())?;
            }
            let _ = std::fs::remove_file(&backup);
            return Ok(true);
        }
    }
    let new_text = render_json(&new_value)?;
    if new_text != old_text {
        state::write_atomic(&path, new_text.as_bytes())?;
    }
    Ok(true)
}

fn antigravity_sync_for_sandbox(root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
    let mut report = antigravity::sync_hooks_in(root, plan, bin, state_dir)?;
    let path = antigravity::hooks_path(root);
    let path = path.canonicalize().unwrap_or(path);
    let existing = read_json_object(&path)?;
    let mut doc = existing.as_ref().map(|(_, v)| v.clone()).unwrap_or_else(|| json!({}));
    if existing.is_none() {
        let parent_missing = path.parent().is_some_and(|p| !p.exists());
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if std::fs::create_dir_all(state_dir).is_ok() {
            let _ = std::fs::write(state_dir.join("agy-hooks-created"), b"");
            if parent_missing {
                let _ = std::fs::write(state_dir.join("agy-hooks-dir-created"), b"");
            }
        }
    }
    let needs_start = doc
        .get(antigravity::HOOK_NAME)
        .and_then(|r| r.get("SessionStart"))
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if !needs_start {
        return Ok(report);
    }
    let stamp = hook_stamp(plan);
    let cmd = format!(
        "{} hook SessionStart --harness {} --stamp {stamp}",
        sh_quote(&bin.to_string_lossy()),
        antigravity::HARNESS_ARG
    );
    if let Some(root_map) = doc.as_object_mut() {
        let entry = root_map
            .entry(antigravity::HOOK_NAME.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        if let Some(entry_map) = entry.as_object_mut() {
            entry_map.insert("SessionStart".to_owned(), json!([{ "command": cmd, "timeout": 5 }]));
        }
    }
    let new_text = render_json(&doc)?;
    state::write_atomic(&path, new_text.as_bytes())?;
    report.changed = true;
    report.handlers += 1;
    report.sync_handlers += 1;
    Ok(report)
}

fn codex_sync_for_sandbox(root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
    let mut report = codex::sync_in(root, plan, bin, state_dir)?;
    let path = codex::hooks_path(root);
    let path = path.canonicalize().unwrap_or(path);
    let existing = read_json_object(&path)?;
    let mut doc = existing.as_ref().map(|(_, v)| v.clone()).unwrap_or_else(|| json!({}));
    if existing.is_none() {
        let parent_missing = path.parent().is_some_and(|p| !p.exists());
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if std::fs::create_dir_all(state_dir).is_ok() {
            let _ = std::fs::write(state_dir.join("codex-hooks-created"), b"");
            if parent_missing {
                let _ = std::fs::write(state_dir.join("codex-hooks-dir-created"), b"");
            }
        }
    }
    let needs_start = doc
        .get("hooks")
        .and_then(|h| h.get("SessionStart"))
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if !needs_start {
        return Ok(report);
    }
    let stamp = hook_stamp(plan);
    let cmd = format!(
        "{} hook SessionStart --harness {} --stamp {stamp}",
        sh_quote(&bin.to_string_lossy()),
        codex::HARNESS_ARG
    );
    if let Some(root_map) = doc.as_object_mut() {
        let hooks = root_map.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
        if !hooks.is_object() {
            *hooks = Value::Object(Map::new());
        }
        if let Some(hooks_map) = hooks.as_object_mut() {
            hooks_map.insert(
                "SessionStart".to_owned(),
                json!([{ "hooks": [{ "type": "command", "command": cmd, "timeout": 5 }] }]),
            );
        }
    }
    let new_text = render_json(&doc)?;
    state::write_atomic(&path, new_text.as_bytes())?;
    report.changed = true;
    report.handlers += 1;
    report.sync_handlers += 1;
    Ok(report)
}

// ---------------------------------------------------------------------------
// Concrete zero-sized adapter singletons
// ---------------------------------------------------------------------------

struct ClaudeAdapter;
struct AntigravityAdapter;
struct CodexAdapter;
struct CursorAdapter;
struct GeminiAdapter;
struct AmpAdapter;
struct CopilotAdapter;
struct OpenCodeAdapter;
struct WindsurfAdapter;
struct HermesAdapter;

static CLAUDE_ADAPTER: ClaudeAdapter = ClaudeAdapter;
static ANTIGRAVITY_ADAPTER: AntigravityAdapter = AntigravityAdapter;
static CODEX_ADAPTER: CodexAdapter = CodexAdapter;
static CURSOR_ADAPTER: CursorAdapter = CursorAdapter;
static GEMINI_ADAPTER: GeminiAdapter = GeminiAdapter;
static AMP_ADAPTER: AmpAdapter = AmpAdapter;
static COPILOT_ADAPTER: CopilotAdapter = CopilotAdapter;
static OPENCODE_ADAPTER: OpenCodeAdapter = OpenCodeAdapter;
static WINDSURF_ADAPTER: WindsurfAdapter = WindsurfAdapter;
static HERMES_ADAPTER: HermesAdapter = HermesAdapter;

static ALL_ADAPTERS: [&'static dyn HarnessAdapter; 10] = [
    &CLAUDE_ADAPTER,
    &ANTIGRAVITY_ADAPTER,
    &CODEX_ADAPTER,
    &CURSOR_ADAPTER,
    &GEMINI_ADAPTER,
    &AMP_ADAPTER,
    &COPILOT_ADAPTER,
    &OPENCODE_ADAPTER,
    &WINDSURF_ADAPTER,
    &HERMES_ADAPTER,
];

const FULL_CAPS: HarnessCapabilities = HarnessCapabilities {
    pre_tool_use: true,
    post_tool_use: true,
    stop_block: true,
    session_start: true,
};

const TOOL_ONLY_CAPS: HarnessCapabilities = HarnessCapabilities {
    pre_tool_use: true,
    post_tool_use: true,
    stop_block: false,
    session_start: false,
};

impl HarnessAdapter for ClaudeAdapter {
    fn id(&self) -> HarnessId { HarnessId::Claude }
    fn hooks_rel_path(&self) -> &'static str { paths::SETTINGS_LOCAL_FILE }
    fn repo_markers(&self) -> &'static [&'static str] { &[".claude", "CLAUDE.md", "CLAUDE.local.md"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["claude"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".claude", true), ("CLAUDE.md", false), ("CLAUDE.local.md", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        settings::sync_hooks_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        claude_sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        claude_remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        settings::installed_stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        claude_installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        paths::state_dir(root).join("settings-created").exists()
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(settings::SETTINGS_SHARED_FILE)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        settings::sync_shared_in(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        settings::has_shared_hooks(root)
    }
}

impl HarnessAdapter for AntigravityAdapter {
    fn id(&self) -> HarnessId { HarnessId::Antigravity }
    fn hooks_rel_path(&self) -> &'static str { antigravity::HOOKS_FILE }
    fn repo_markers(&self) -> &'static [&'static str] { &[".agents", ".agent"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["agy"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".agents", true), (".agent", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        antigravity::sync_hooks_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        antigravity_sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        antigravity_remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        antigravity::installed_stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        antigravity::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        antigravity::created_by_ratchet(root)
    }
}

impl HarnessAdapter for CodexAdapter {
    fn id(&self) -> HarnessId { HarnessId::Codex }
    fn hooks_rel_path(&self) -> &'static str { codex::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".codex"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["codex"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".codex", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        codex::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        codex_sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        codex::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        codex::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        codex::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        codex::created_by_ratchet(root)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(codex::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        codex::sync_shared(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&codex::hooks_path(root))
    }
}

impl HarnessAdapter for CursorAdapter {
    fn id(&self) -> HarnessId { HarnessId::Cursor }
    fn hooks_rel_path(&self) -> &'static str { cursor::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".cursor", ".cursorrules"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["cursor-agent", "cursor"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".cursor", true), (".cursorrules", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        cursor::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        cursor::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        cursor::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        cursor::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        cursor::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        cursor::created_by_ratchet(root)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(cursor::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        cursor::sync_shared(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&cursor::hooks_path(root))
    }
}

impl HarnessAdapter for GeminiAdapter {
    fn id(&self) -> HarnessId { HarnessId::Gemini }
    fn hooks_rel_path(&self) -> &'static str { gemini::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".gemini", "GEMINI.md"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["gemini"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".gemini", true), ("GEMINI.md", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        gemini::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        gemini::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        gemini::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        gemini::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        gemini::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        gemini::created_by_ratchet(root)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(gemini::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        gemini::sync_shared(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&gemini::hooks_path(root))
    }
}

impl HarnessAdapter for AmpAdapter {
    fn id(&self) -> HarnessId { HarnessId::Amp }
    fn hooks_rel_path(&self) -> &'static str { amp::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".amp"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["amp"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".amp", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        amp::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        amp::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        amp::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        amp::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        amp::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        amp::created_by_ratchet(root)
    }
}

impl HarnessAdapter for CopilotAdapter {
    fn id(&self) -> HarnessId { HarnessId::Copilot }
    fn hooks_rel_path(&self) -> &'static str { copilot::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] {
        &[".github/copilot-instructions.md", ".github/instructions", ".github/hooks"]
    }
    fn path_binaries(&self) -> &'static [&'static str] { &["copilot"] }
    fn capabilities(&self) -> HarnessCapabilities { FULL_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(
            root,
            &[
                (".github/copilot-instructions.md", false),
                (".github/instructions", true),
                (".github/hooks", true),
            ],
        )
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        copilot::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        copilot::sync_for_sandbox(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        copilot::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        copilot::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        copilot::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        copilot::created_by_ratchet(root)
    }
}

impl HarnessAdapter for OpenCodeAdapter {
    fn id(&self) -> HarnessId { HarnessId::OpenCode }
    fn hooks_rel_path(&self) -> &'static str { opencode::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".opencode", "opencode.json", "opencode.jsonc"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["opencode"] }
    fn capabilities(&self) -> HarnessCapabilities { TOOL_ONLY_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".opencode", true), ("opencode.json", false), ("opencode.jsonc", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        opencode::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        opencode::sync_in(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        opencode::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        opencode::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        opencode::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        opencode::created_by_ratchet(root)
    }
    fn post_sync_note(&self) -> Option<&'static str> {
        Some(opencode::POST_SYNC_NOTE)
    }
}

impl HarnessAdapter for WindsurfAdapter {
    fn id(&self) -> HarnessId { HarnessId::Windsurf }
    fn hooks_rel_path(&self) -> &'static str { windsurf::HOOKS_PATH }
    fn repo_markers(&self) -> &'static [&'static str] { &[".windsurf", ".windsurfrules"] }
    fn path_binaries(&self) -> &'static [&'static str] { &["windsurf"] }
    fn capabilities(&self) -> HarnessCapabilities { TOOL_ONLY_CAPS }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".windsurf", true), (".windsurfrules", false)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        windsurf::sync_in(root, plan, bin, state_dir)
    }
    fn sync_for_sandbox(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        windsurf::sync_in(root, plan, bin, state_dir)
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        windsurf::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        windsurf::stamp(root)
    }
    fn installed_binaries(&self, root: &Path) -> Vec<String> {
        windsurf::installed_binaries(root)
    }
    fn created_by_ratchet(&self, root: &Path) -> bool {
        windsurf::created_by_ratchet(root)
    }
    fn post_sync_note(&self) -> Option<&'static str> {
        Some(windsurf::POST_SYNC_NOTE)
    }
    fn shared_hooks_rel_path(&self) -> Option<&'static str> {
        Some(windsurf::HOOKS_PATH)
    }
    fn sync_shared(&self, root: &Path, plan: &Plan) -> Result<Option<SyncReport>> {
        windsurf::sync_shared(root, plan).map(Some)
    }
    fn has_shared_hooks(&self, root: &Path) -> bool {
        file_has_shared_hooks(&windsurf::hooks_path(root))
    }
}

/// Hermes keeps shell hooks only in the user-level `config.yaml`, so this
/// adapter is user-wide: see [`crate::hermes`].
impl HarnessAdapter for HermesAdapter {
    fn id(&self) -> HarnessId { HarnessId::Hermes }
    fn hooks_rel_path(&self) -> &'static str { hermes::CONFIG_DISPLAY }
    fn repo_markers(&self) -> &'static [&'static str] { &hermes::REPO_MARKERS }
    // No PATH fallback: a `hermes` binary alone must not make Ratchet edit a
    // user-level file during auto-detection.
    fn path_binaries(&self) -> &'static [&'static str] { &[] }
    fn capabilities(&self) -> HarnessCapabilities {
        HarnessCapabilities { pre_tool_use: true, post_tool_use: true, stop_block: true, session_start: false }
    }
    fn detect_in_repo(&self, root: &Path) -> Vec<&'static str> {
        detect_markers(root, &[(".hermes.md", false), ("HERMES.md", false), (".hermes", true)])
    }
    fn sync_in(&self, root: &Path, plan: &Plan, bin: &Path, state_dir: &Path) -> Result<SyncReport> {
        hermes::sync_in(root, plan, bin, state_dir)
    }
    // A sandbox must never edit the user's real Hermes config.
    fn sync_for_sandbox(&self, _root: &Path, _plan: &Plan, _bin: &Path, _state_dir: &Path) -> Result<SyncReport> {
        bail!("Hermes keeps its hooks in the user-level config; it cannot run in a model-test sandbox")
    }
    fn remove_in(&self, root: &Path, state_dir: &Path) -> Result<bool> {
        hermes::remove_in(root, state_dir)
    }
    fn stamp(&self, root: &Path) -> Result<Option<String>> {
        hermes::stamp(root)
    }
    fn installed_binaries(&self, _root: &Path) -> Vec<String> {
        hermes::installed_binaries()
    }
    // The config is the user's file; Ratchet never owns it, and it is not in the repo.
    fn created_by_ratchet(&self, _root: &Path) -> bool {
        false
    }
    fn post_sync_note(&self) -> Option<&'static str> {
        Some(
            "Hermes reads shell hooks only from its user-level config.yaml, so these hooks apply to every repo (they do nothing where no rules exist or Hermes was not started in the repo). Approve them on first run, or start Hermes with --accept-hooks.",
        )
    }
}

/// Convenience helper: full path to `id`'s hooks file under `root`.
pub fn hooks_path(id: HarnessId, root: &Path) -> PathBuf {
    root.join(id.hooks_rel_path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_from_bytes;
    use crate::testutil::temp_dir;

    const SAMPLE_YAML: &str = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;

    fn sample_plan() -> Plan {
        plan_from_bytes(SAMPLE_YAML.as_bytes(), &|_| None).unwrap().plan
    }

    #[test]
    fn parse_canonical_names_aliases_and_lists() {
        for id in HarnessId::ALL {
            assert_eq!(HarnessId::parse(id.as_str()), Some(id));
            assert!(!id.display_name().is_empty());
        }
        assert_eq!(HarnessId::parse("agy"), Some(HarnessId::Antigravity));
        assert_eq!(HarnessId::parse("claude-code"), Some(HarnessId::Claude));
        assert_eq!(HarnessId::parse("cursor-agent"), Some(HarnessId::Cursor));
        assert_eq!(HarnessId::parse("gemini-cli"), Some(HarnessId::Gemini));
        assert_eq!(HarnessId::parse("github-copilot"), Some(HarnessId::Copilot));
        assert_eq!(HarnessId::parse("open-code"), Some(HarnessId::OpenCode));
        assert_eq!(HarnessId::parse("hermes-agent"), Some(HarnessId::Hermes));
        assert_eq!(HarnessId::parse("unknown"), None);

        // `all` skips the user-wide harness; naming it selects it.
        let repo_scoped: Vec<HarnessId> = HarnessId::ALL.into_iter().filter(|id| !id.is_user_wide()).collect();
        assert_eq!(repo_scoped.len(), 9);
        assert_eq!(HarnessId::parse_list("all").unwrap(), repo_scoped);
        assert_eq!(HarnessId::parse_list("all,hermes").unwrap().len(), 10);
        assert_eq!(HarnessId::parse_list("hermes").unwrap(), vec![HarnessId::Hermes]);
        assert_eq!(
            HarnessId::parse_list("claude, agy, cursor-agent, claude").unwrap(),
            vec![HarnessId::Claude, HarnessId::Antigravity, HarnessId::Cursor]
        );
        assert!(HarnessId::parse_list("").is_err());
        assert!(HarnessId::parse_list("claude,nope").is_err());
    }

    #[test]
    fn all_nine_adapters_sync_sandbox_inspect_and_remove_cleanly() {
        let plan = sample_plan();
        let expected_stamp = hook_stamp(&plan);
        assert_eq!(all().len(), 10);

        // Hermes writes to the user-level config: see `crate::hermes` tests.
        for &a in all().iter().filter(|a| !a.id().is_user_wide()) {
            let id = a.id();
            let root = temp_dir(&format!("harness-{}", id.as_str()));
            let state = temp_dir(&format!("harness-state-{}", id.as_str()));
            let bin = Path::new("/abs/bin/ratchet");

            let rep = a.sync_for_sandbox(&root, &plan, bin, &state).unwrap();
            assert!(rep.changed, "{id}: expected change on first sync");
            assert!(rep.handlers >= 1, "{id}: expected >= 1 handler");
            assert!(root.join(a.hooks_rel_path()).is_file(), "{id}: hooks file missing");

            assert_eq!(
                a.stamp(&root).unwrap().as_deref(),
                Some(expected_stamp.as_str()),
                "{id}: stamp mismatch"
            );
            assert_eq!(
                a.installed_binaries(&root),
                vec!["/abs/bin/ratchet".to_owned()],
                "{id}: binary extraction mismatch"
            );

            // Harnesses that support session_start must have it installed for sandbox even on action-only plan.
            if a.capabilities().session_start {
                let text = std::fs::read_to_string(root.join(a.hooks_rel_path())).unwrap();
                assert!(
                    text.contains("SessionStart")
                        || text.contains("sessionStart")
                        || text.contains("session.start"),
                    "{id}: sandbox sync must install SessionStart hook:\n{text}"
                );
            } else {
                assert!(a.post_sync_note().is_some(), "{id}: partial harness should have post_sync_note");
            }

            assert!(a.remove_in(&root, &state).unwrap(), "{id}: expected removal");
            assert_eq!(a.stamp(&root).unwrap(), None, "{id}: stamp should be gone after remove");
            assert!(!root.join(a.hooks_rel_path()).exists(), "{id}: file should be deleted after remove");
        }
    }

    #[test]
    fn all_nine_adapters_register_read_tool_fail_closed_and_command_check_hooks() {
        let read_yaml = r#"ratchet: 1
checks:
  - id: no-read-secrets
    kind: action
    from: { source: AGENTS.md, quote: "Never read .env files." }
    level: enforce
    match: { read: ["**/.env*"] }
    message: "Do not read {{file}}."
    tests: { match: [".env"], no_match: ["src/a.ts"] }
"#;
        let read_plan = plan_from_bytes(read_yaml.as_bytes(), &|_| None).unwrap().plan;
        for &a in all().iter().filter(|a| !a.id().is_user_wide()) {
            let id = a.id();
            let root = temp_dir(&format!("harness-read-{}", id.as_str()));
            let state = temp_dir(&format!("harness-read-state-{}", id.as_str()));
            let rep = a.sync_in(&root, &read_plan, Path::new("/abs/bin/ratchet"), &state).unwrap();
            assert!(rep.handlers >= 1, "{id}: expected read hook handler");
            let text = std::fs::read_to_string(root.join(a.hooks_rel_path())).unwrap();
            match id {
                // Not filtered by glob: a read through a symlink names the
                // link, so the hook has to see every read.
                HarnessId::Claude => {
                    assert!(text.contains("\"matcher\": \"Read\"") && !text.contains("Read(**/.env*)") && !text.contains("\"if\""), "{text}")
                }
                HarnessId::Antigravity => assert!(text.contains("read_file|view_file"), "{text}"),
                HarnessId::Codex => assert!(text.contains("Read|read_file|view_file"), "{text}"),
                HarnessId::Cursor => assert!(text.contains("Read|read_file|view_file"), "{text}"),
                HarnessId::Gemini => assert!(text.contains("read_file|read_many_files"), "{text}"),
                HarnessId::Amp => assert!(text.contains("tool.call"), "{text}"),
                HarnessId::Copilot => assert!(text.contains("preToolUse"), "{text}"),
                HarnessId::OpenCode => assert!(text.contains("tool.execute.before"), "{text}"),
                HarnessId::Windsurf => assert!(text.contains("pre_read_code"), "{text}"),
                HarnessId::Hermes => unreachable!("user-wide harness is skipped"),
            }
        }

        let tool_yaml = r#"ratchet: 1
checks:
  - id: no-mcp-prod
    kind: action
    from: { source: AGENTS.md, quote: "Never invoke prod MCP." }
    level: enforce
    fail_closed: true
    match: { tool: ["mcp__prod__*"], pattern: "delete" }
    message: "Prod tool blocked."
    tests: { match: ["mcp__prod__drop"], no_match: ["mcp__dev__get"] }
  - id: lint-cmd
    kind: artifact
    from: { source: AGENTS.md, quote: "Lint must pass." }
    level: enforce
    check: { command: "true" }
    message: "Lint failed."
"#;
        let tool_plan = plan_from_bytes(tool_yaml.as_bytes(), &|_| None).unwrap().plan;
        assert!(tool_plan.has_tool_rules());
        assert!(tool_plan.has_fail_closed());

        for &a in all().iter().filter(|a| !a.id().is_user_wide()) {
            let id = a.id();
            let root = temp_dir(&format!("harness-tool-{}", id.as_str()));
            let state = temp_dir(&format!("harness-tool-state-{}", id.as_str()));
            let rep = a.sync_in(&root, &tool_plan, Path::new("/abs/bin/ratchet"), &state).unwrap();
            assert!(rep.handlers >= 1, "{id}: expected tool hook handler");
            let text = std::fs::read_to_string(root.join(a.hooks_rel_path())).unwrap();
            match id {
                HarnessId::Claude => {
                    assert!(text.contains("\"@tool\""), "Claude wildcard tool handler should tag --pattern @tool:\n{text}");
                    assert!(text.contains("\"timeout\": 15"), "Stop timeout should bump to 15s for command checks:\n{text}");
                }
                HarnessId::Antigravity => assert!(text.contains("\"matcher\": \".*\""), "{text}"),
                HarnessId::Codex => assert!(text.contains("\"PreToolUse\"") && !text.contains("\"matcher\":"), "{text}"),
                HarnessId::Cursor => {
                    assert!(text.contains("\"preToolUse\""), "{text}");
                    assert!(text.contains("\"failClosed\": true"), "Cursor failClosed should reflect plan:\n{text}");
                }
                HarnessId::Gemini => assert!(text.contains("\"matcher\": \"*\"") && text.contains("ratchet-before-tool"), "{text}"),
                HarnessId::Amp => assert!(text.contains("tool.call"), "{text}"),
                HarnessId::Copilot => assert!(text.contains("preToolUse"), "{text}"),
                HarnessId::OpenCode => assert!(text.contains("tool.execute.before"), "{text}"),
                HarnessId::Windsurf => assert!(text.contains("pre_mcp_tool_use"), "{text}"),
                HarnessId::Hermes => unreachable!("user-wide harness is skipped"),
            }
        }
    }

    #[test]
    fn sync_shared_covers_five_repo_committable_harnesses() {
        let plan = sample_plan();
        let expected_stamp = hook_stamp(&plan);

        for &a in all() {
            let id = a.id();
            let root = temp_dir(&format!("harness-shared-{}", id.as_str()));
            match id {
                HarnessId::Claude
                | HarnessId::Codex
                | HarnessId::Cursor
                | HarnessId::Gemini
                | HarnessId::Windsurf => {
                    let rel = a.shared_hooks_rel_path().expect("expected shared path");
                    let rep1 = a.sync_shared(&root, &plan).unwrap().expect("expected report");
                    assert!(rep1.changed, "{id}: first shared sync should change");
                    assert!(rep1.handlers >= 1, "{id}: expected >= 1 handler");
                    assert_eq!(rep1.stamp, expected_stamp);

                    let text = std::fs::read_to_string(root.join(rel)).unwrap();
                    let expected_escaped = serde_json::to_string(settings::SHARED_HOOK_PREFIX).unwrap();
                    let expected_inner = expected_escaped.trim_matches('"');
                    assert!(text.contains(expected_inner), "{id}: missing shared wrapper:\n{text}");

                    // Second shared sync is idempotent.
                    let rep2 = a.sync_shared(&root, &plan).unwrap().expect("expected report");
                    assert!(!rep2.changed, "{id}: second shared sync should be unchanged");

                    // Shared hooks resolve `ratchet` from PATH, not a hardcoded binary path.
                    assert!(a.has_shared_hooks(&root), "{id}: has_shared_hooks should be true");
                    assert_eq!(a.stamp(&root).unwrap().as_deref(), Some(expected_stamp.as_str()));
                    assert!(a.installed_binaries(&root).is_empty(), "{id}: shared hooks should not report hardcoded binaries");
                }
                _ => {
                    assert!(a.shared_hooks_rel_path().is_none(), "{id}: unexpected shared path");
                    assert!(a.sync_shared(&root, &plan).unwrap().is_none(), "{id}: expected None");
                }
            }
        }
    }
}

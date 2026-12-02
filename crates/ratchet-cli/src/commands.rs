//! Command implementations.
//!
//! Exit codes: 0 success, 1 a negative answer (findings, failing fixtures,
//! doctor problems, nothing written), 2 usage or environment error (from
//! `main`), 3 `check` could not evaluate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use ratchet_core::skill::RuleOrigin;
use ratchet_core::types::{
    normalize_deny_subject, ArtifactCheck, ChangeSet, Event, EventKind, Expect, Finding, Fixtures, Kind, Level,
    OpaquePolicy, Plan, Rule, RuleSpec, Waiver, MAX_WAIVER_TTL_SECS,
};
use ratchet_core::{action, artifact, freshness, render};
use ratchet_io::harness::{self, HarnessId};
use ratchet_io::{backtest, git, githook, paths, plan as plan_io, settings, skills, state};
use ratchet_syntax::{checks, guidance, skill, weaken};
use serde::{Deserialize, Serialize};

use crate::catalogue::{self, LeftAsProse, Proposal};
use crate::detect;
use crate::{CiAction, Command, GitHookAction};

/// Writes to stdout; a closed pipe (`ratchet status | head -1`) ends the
/// process quietly with exit 0 instead of the panic `println!` raises.
fn out_str(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_all(text.as_bytes()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
}

/// `println!` through `out_str`.
macro_rules! outln {
    () => {
        out_str("\n")
    };
    ($($arg:tt)*) => {
        out_str(&format!("{}\n", format_args!($($arg)*)))
    };
}

/// `print!` through `out_str`.
macro_rules! out {
    ($($arg:tt)*) => {
        out_str(&format!($($arg)*))
    };
}

/// Session files older than this are pruned by CLI commands.
const SESSION_MAX_AGE_DAYS: u64 = 14;
/// Left-as-prose comments written into `checks.yaml`.
const MAX_PROSE_COMMENTS: usize = 30;
/// Rows of the init screen.
const MAX_SCREEN_ROWS: usize = 20;

/// Runs one CLI command and returns the process exit code.
pub fn run(command: Command) -> Result<i32> {
    match command {
        Command::Hook { event, rest } => ratchet_hook::main_entry(&event, &rest),
        Command::Init { yes, level, inline, dry_run, merge, no_hooks, harness, bin, git_hook, ci } => {
            init(InitOptions {
                yes,
                level: level.as_deref(),
                inline,
                dry_run,
                merge,
                no_hooks,
                harness: harness.as_deref(),
                bin: bin.as_deref(),
                git_hook,
                ci,
            })
        }
        Command::Setup { level, inline, git_hook, ci, harness, yes, dry_run } => setup(SetupOptions {
            level: level.as_deref(),
            inline,
            git_hook,
            ci,
            harness: harness.as_deref(),
            yes,
            dry_run,
        }),
        Command::Sync { harness, bin, shared } => sync(harness.as_deref(), bin.as_deref(), shared),
        Command::Audit { commits, no_sessions, json } => audit(commits, no_sessions, json),
        Command::Add { pack, list, level, inline, no_hooks, harness } => {
            add_pack(pack.as_deref(), list, level.as_deref(), inline.as_deref(), no_hooks, harness.as_deref())
        }
        Command::Propose { stdin, file, prompt, level, inline, dry_run, no_hooks, harness } => propose(ProposeOptions {
            stdin,
            file: file.as_deref(),
            prompt,
            level: level.as_deref(),
            inline,
            dry_run,
            no_hooks,
            harness: harness.as_deref(),
        }),
        Command::Try { write, content, read, tool, args, json, command } => try_cmd(TryOptions {
            write: write.as_deref(),
            content: content.as_deref(),
            read: read.as_deref(),
            tool: tool.as_deref(),
            args: args.as_deref(),
            json,
            command: &command,
        }),
        Command::Promote { id, to, suggested } => {
            if suggested {
                if id.is_some() {
                    bail!("cannot combine a check id with --suggested");
                }
                promote_suggested(to.as_deref())
            } else {
                let id = id.ok_or_else(|| anyhow!("specify a check id, or pass --suggested"))?;
                promote(&id, to.as_deref())
            }
        }
        Command::Demote { id, reason, to } => demote(&id, &reason, to.as_deref()),
        Command::Wrong { id } => wrong(&id),
        Command::Approve { write, read, tool, rule, ttl, uses, list, clear, json, command } => approve(ApproveOptions {
            write: write.as_deref(),
            read: read.as_deref(),
            tool: tool.as_deref(),
            rule: rule.as_deref(),
            ttl: &ttl,
            uses,
            list,
            clear,
            json,
            command: &command,
            literal: approve_has_double_dash(&std::env::args().collect::<Vec<_>>()),
        }),
        Command::Status { json, all, since } => status(json, all, since.as_deref()),
        Command::Log { rule, limit, json } => log_events(rule.as_deref(), limit, json),
        Command::Doctor { fix, json } => doctor(fix, json),
        Command::GitHook { action } => git_hook_cmd(action),
        Command::Ci { action } => ci_cmd(action),
        Command::Off => off(),
        Command::On => on(),
        Command::Uninstall { keep_rules } => uninstall(keep_rules),
        Command::Update { check, version, force, json } => crate::update::run(crate::update::UpdateOptions {
            check,
            version: version.as_deref(),
            force,
            json,
        }),
        Command::Lint { paths, json, strict, all, fix, rules, dry_run, root } => {
            lint_cmd(paths, json, strict, all, fix, rules, dry_run, root)
        }
        Command::Test { list_models: true, json, .. } => test_list_models(json),
        Command::Test { models, .. } if models.is_empty() => test(),
        Command::Test { models, list_models: _, runs, rule, scenario, enforce, jobs, timeout, keep, json } => {
            test_models(ratchet_modeltest::Options {
                root: find_root()?,
                ratchet_bin: paths::hook_binary_path(),
                models,
                runs,
                rule,
                scenario,
                enforce,
                jobs: jobs.max(1),
                timeout_secs: timeout,
                keep,
                json,
            })
        }
        Command::Check { ci, staged, json, base, head } => {
            Ok(check(ci, staged, json, base.as_deref(), head.as_deref()))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn find_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    paths::repo_root(&cwd).ok_or_else(|| anyhow!("not inside a git repository (no .git found above {})", cwd.display()))
}

fn load(root: &Path) -> Result<plan_io::Loaded> {
    plan_io::load_plan(root)?.ok_or_else(|| {
        anyhow!(
            "no rules here: no {} and no ```rule block in CLAUDE.md, AGENTS.md, GEMINI.md, \
             .claude/rules/*.md, .agents/rules/*.md, .agent/rules/*.md or a SKILL.md; \
             run `ratchet init` first, or add a rule block",
            paths::CHECKS_FILE
        )
    })
}

fn parse_level(s: &str) -> Result<Level> {
    Level::parse(s).ok_or_else(|| anyhow!("unknown level `{s}` (shadow, warn, ask, enforce)"))
}

fn unknown_rule(plan: &Plan, id: &str) -> anyhow::Error {
    let mut ids: Vec<&str> = plan.rules.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    anyhow!("no check named `{id}`. Known checks: {}", ids.join(", "))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("manifest.json")
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Persistent per-repo install facts in `<state_dir>/manifest.json` so
/// `on`, `promote`, `doctor`, and `uninstall` track exactly what Ratchet
/// installed across all 9 harnesses, while staying backwards-compatible with
/// pre-universal `manifest.json` files that stored boolean per-harness keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Manifest {
    #[serde(default)]
    harnesses: BTreeSet<HarnessId>,
    #[serde(default)]
    exclude_harnesses: BTreeSet<HarnessId>,
    // Legacy boolean fields read for backwards compatibility with older manifests.
    #[serde(default, skip_serializing_if = "is_false")]
    claude: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    antigravity: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    codex: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    cursor: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    antigravity_exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    codex_exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    cursor_exclude_line_added: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    git_hook_installed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    git_hook_created: bool,
}

impl Manifest {
    fn from_json(text: &str) -> Self {
        let mut m: Manifest = serde_json::from_str(text).unwrap_or_default();
        if m.harnesses.is_empty() {
            if m.claude {
                m.harnesses.insert(HarnessId::Claude);
            }
            if m.antigravity {
                m.harnesses.insert(HarnessId::Antigravity);
            }
            if m.codex {
                m.harnesses.insert(HarnessId::Codex);
            }
            if m.cursor {
                m.harnesses.insert(HarnessId::Cursor);
            }
        }
        if m.exclude_harnesses.is_empty() {
            if m.exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Claude);
            }
            if m.antigravity_exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Antigravity);
            }
            if m.codex_exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Codex);
            }
            if m.cursor_exclude_line_added {
                m.exclude_harnesses.insert(HarnessId::Cursor);
            }
        }
        // Normalize away legacy bools once hydrated so re-writes use the unified sets.
        m.claude = false;
        m.antigravity = false;
        m.codex = false;
        m.cursor = false;
        m.exclude_line_added = false;
        m.antigravity_exclude_line_added = false;
        m.codex_exclude_line_added = false;
        m.cursor_exclude_line_added = false;
        m
    }

    fn load(state_dir: &Path) -> Self {
        fs::read_to_string(manifest_path(state_dir))
            .ok()
            .map(|t| Self::from_json(&t))
            .unwrap_or_default()
    }

    fn save(&self, state_dir: &Path) {
        let _ = fs::create_dir_all(state_dir);
        if let Ok(mut text) = serde_json::to_string_pretty(self) {
            text.push('\n');
            let _ = state::write_atomic(&manifest_path(state_dir), text.as_bytes());
        }
    }

    fn has_harness(&self, id: HarnessId) -> bool {
        self.harnesses.contains(&id)
    }

    fn has_exclude(&self, id: HarnessId) -> bool {
        self.exclude_harnesses.contains(&id)
    }
}

/// Detected (or explicitly selected) harnesses mapped to why each was chosen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DetectedHarnesses {
    reasons: BTreeMap<HarnessId, Vec<&'static str>>,
}

impl DetectedHarnesses {
    fn targets(&self) -> BTreeSet<HarnessId> {
        self.reasons.keys().copied().collect()
    }

    fn contains(&self, id: HarnessId) -> bool {
        self.reasons.contains_key(&id)
    }

    fn names(&self) -> Vec<&'static str> {
        self.reasons.keys().map(|id| id.as_str()).collect()
    }

    fn describe(&self) -> String {
        if self.reasons.is_empty() {
            return "none".to_string();
        }
        self.reasons
            .iter()
            .map(|(id, reasons)| {
                if reasons.is_empty() {
                    id.as_str().to_string()
                } else {
                    format!("{} ({})", id.as_str(), reasons.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Formats repo directory markers with a trailing `/` for readable output.
fn display_repo_marker(marker: &'static str) -> &'static str {
    match marker {
        ".claude" => ".claude/",
        ".agents" => ".agents/",
        ".agent" => ".agent/",
        ".codex" => ".codex/",
        ".cursor" => ".cursor/",
        ".gemini" => ".gemini/",
        ".amp" => ".amp/",
        ".github/instructions" => ".github/instructions/",
        ".github/hooks" => ".github/hooks/",
        ".opencode" => ".opencode/",
        ".windsurf" => ".windsurf/",
        other => other,
    }
}

fn path_binary_reason(bin: &str) -> &'static str {
    match bin {
        "claude" => "claude on PATH",
        "agy" => "agy on PATH",
        "codex" => "codex on PATH",
        "cursor" => "cursor on PATH",
        "cursor-agent" => "cursor-agent on PATH",
        "gemini" => "gemini on PATH",
        "amp" => "amp on PATH",
        "copilot" => "copilot on PATH",
        "opencode" => "opencode on PATH",
        "windsurf" => "windsurf on PATH",
        _ => "on PATH",
    }
}

/// Pure filesystem check for an executable `name` on `PATH` (zero subprocesses).
fn binary_on_path_in(name: &str, path_env: Option<&std::ffi::OsStr>) -> bool {
    let Some(paths) = path_env else { return false };
    for dir in std::env::split_paths(paths) {
        let candidate = dir.join(name);
        let Ok(meta) = fs::metadata(&candidate) else { continue };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return true;
    }
    false
}

/// 3-tier smart harness auto-detection across all 9 adapters (pure filesystem
/// + `PATH` scan, zero subprocesses):
/// 1. Existing hooks / `manifest.json` (preserves prior user selection).
/// 2. Repo markers via `HarnessAdapter::detect_in_repo`.
/// 3. `PATH` binary fallback via `HarnessAdapter::path_binaries`, defaulting
///    cleanly to Claude when none is present.
fn detect_harnesses_with_path(root: &Path, path_env: Option<&std::ffi::OsStr>) -> DetectedHarnesses {
    let state_dir = paths::state_dir(root);
    let manifest = Manifest::load(&state_dir);

    let mut installed = BTreeMap::new();
    for &adapter in harness::all() {
        let id = adapter.id();
        if manifest.has_harness(id) || adapter.stamp(root).ok().flatten().is_some() {
            installed.insert(id, vec!["installed"]);
        }
    }
    if !installed.is_empty() {
        return DetectedHarnesses { reasons: installed };
    }

    let mut markers = BTreeMap::new();
    for &adapter in harness::all() {
        let found: Vec<&'static str> = adapter
            .detect_in_repo(root)
            .into_iter()
            .map(display_repo_marker)
            .collect();
        if !found.is_empty() {
            markers.insert(adapter.id(), found);
        }
    }
    if !markers.is_empty() {
        return DetectedHarnesses { reasons: markers };
    }

    let mut on_path = BTreeMap::new();
    for &adapter in harness::all() {
        if let Some(bin) = adapter
            .path_binaries()
            .iter()
            .copied()
            .find(|bin| binary_on_path_in(bin, path_env))
        {
            on_path.insert(adapter.id(), vec![path_binary_reason(bin)]);
        }
    }
    if !on_path.is_empty() {
        return DetectedHarnesses { reasons: on_path };
    }

    let mut fallback = BTreeMap::new();
    fallback.insert(HarnessId::Claude, vec!["default"]);
    DetectedHarnesses { reasons: fallback }
}

fn detect_harnesses(root: &Path) -> DetectedHarnesses {
    detect_harnesses_with_path(root, std::env::var_os("PATH").as_deref())
}

/// `--harness <id|all|id1,id2,...>`, or 3-tier auto-detection when omitted.
fn resolve_targets(root: &Path, harness_spec: Option<&str>) -> Result<DetectedHarnesses> {
    let Some(spec) = harness_spec else {
        return Ok(detect_harnesses(root));
    };
    let ids = HarnessId::parse_list(spec)?;
    let mut reasons = BTreeMap::new();
    for id in ids {
        reasons.insert(id, vec!["--harness"]);
    }
    Ok(DetectedHarnesses { reasons })
}

fn targets(root: &Path, harness_spec: Option<&str>) -> Result<BTreeSet<HarnessId>> {
    Ok(resolve_targets(root, harness_spec)?.targets())
}

fn resolve_hook_binary(bin_override: Option<&Path>) -> PathBuf {
    match bin_override {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => std::env::current_dir().map(|d| d.join(p)).unwrap_or_else(|_| p.to_path_buf()),
        None => paths::hook_binary_path(),
    }
}

fn same_binary_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ac), Ok(bc)) = (a.canonicalize(), b.canonicalize()) {
        if ac == bc {
            return true;
        }
    }
    false
}

/// Writes the hooks for the current plan across all selected harnesses.
/// Returns false (and says why, unless `quiet`) when Ratchet is switched off.
fn sync_now(
    root: &Path,
    plan: &Plan,
    selected: &BTreeSet<HarnessId>,
    bin_override: Option<&Path>,
    quiet: bool,
) -> Result<bool> {
    let state_dir = paths::state_dir(root);
    if state::load_overrides(&state_dir).disabled {
        if !quiet {
            outln!("Ratchet is off on this machine; hooks block not written. Run `ratchet on` to restore it.");
        }
        return Ok(false);
    }
    let binary = resolve_hook_binary(bin_override);
    let current = paths::hook_binary_path();
    let mut manifest = Manifest::load(&state_dir);
    let mut manifest_changed = false;

    for &id in selected {
        let adapter = harness::adapter(id);
        let report = adapter.sync_in(root, plan, &binary, &state_dir)?;
        // Keep the auto-sync debounce marker aligned with what was just synced
        // so manual `ratchet sync` can never leave a poisoned older stamp.
        state::set_auto_sync_stamp(&state_dir, id.as_str(), &report.stamp);
        if manifest.harnesses.insert(id) {
            manifest_changed = true;
        }
        // `.claude/settings.local.json` is always local; for other harnesses,
        // only exclude files Ratchet created (user-owned files stay theirs).
        let should_exclude = id == HarnessId::Claude || adapter.created_by_ratchet(root);
        if should_exclude
            && settings::ensure_exclude(root, adapter.hooks_rel_path())?
            && manifest.exclude_harnesses.insert(id)
        {
            manifest_changed = true;
        }
        if !quiet {
            let verb = if report.changed { "written" } else { "unchanged" };
            if id == HarnessId::Claude {
                let waiting = if report.sync_handlers == 0 {
                    "none can block or delay a call".to_string()
                } else {
                    format!("{} the harness waits for", report.sync_handlers)
                };
                outln!(
                    "Hooks block {verb}: {} in {} ({waiting}), stamp {}.",
                    plural(report.handlers, "handler", "handlers"),
                    adapter.hooks_rel_path(),
                    report.stamp,
                );
            } else {
                outln!(
                    "{} hooks {verb}: {} in {}, stamp {}.",
                    id.display_name(),
                    plural(report.handlers, "handler", "handlers"),
                    adapter.hooks_rel_path(),
                    report.stamp,
                );
            }
            if let Some(note) = adapter.post_sync_note() {
                outln!("Note: {note}");
            } else if id == HarnessId::Codex {
                outln!("Note: in Codex CLI, approve repo hooks via /hooks on first run.");
            }
        }
    }
    if manifest_changed {
        manifest.save(&state_dir);
    }
    let _ = state::prune_sessions(&state_dir, SESSION_MAX_AGE_DAYS);
    // Hooks are installed: compile the plan now, so their first call reads
    // the cache instead of parsing (docs/SKILL-FORMAT.md section 6).
    let _ = plan_io::warm_cache(root, &state_dir);
    if !quiet {
        if !binary.is_file() {
            outln!("Warning: the hook binary {} does not exist; hooks will do nothing.", binary.display());
        } else if paths::is_ephemeral_binary(&binary) {
            outln!(
                "Warning: hook binary {} is in an ephemeral path (target/ or /tmp/); install to a stable PATH location or pass --bin <PATH>.",
                binary.display()
            );
        }
        if bin_override.is_some() && !same_binary_path(&binary, &current) {
            outln!(
                "Warning: hook binary {} differs from the currently invoked binary {}.",
                binary.display(),
                current.display()
            );
        }
    }
    Ok(true)
}

/// Re-syncs every installed harness whose structural stamp differs from
/// `settings::hook_stamp(plan)`.
fn resync_if_stale(root: &Path, plan: &Plan, quiet: bool) -> Result<()> {
    let expected = settings::hook_stamp(plan);
    let mut stale = BTreeSet::new();
    for &adapter in harness::all() {
        if adapter.stamp(root)?.is_some_and(|stamp| stamp != expected) {
            stale.insert(adapter.id());
        }
    }
    if !stale.is_empty() {
        sync_now(root, plan, &stale, None, quiet)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Fixtures (`ratchet test`, promotion guard, init self-check)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixtureOutcome {
    /// The rule has no fixtures.
    None,
    /// The check type is not evaluated by this build.
    Skipped(String),
    Ran { total: usize, failures: Vec<String> },
}

fn lex(s: &str) -> Vec<ratchet_core::types::SimpleCommand> {
    ratchet_shell::parse(s)
}

fn action_example_hit(rule: &Rule, spec: &ratchet_core::types::ActionSpec, s: &str) -> bool {
    if spec.matcher.is_path_write() {
        action::rule_matches_write(rule, s)
    } else if spec.matcher.is_path_read() {
        action::rule_matches_read(rule, s)
    } else if spec.matcher.is_tool_match() {
        let (tool, args) = match s.split_once(char::is_whitespace) {
            Some((t, a)) => (t, a.trim()),
            None => (s, ""),
        };
        action::rule_matches_tool(rule, tool, args)
    } else {
        action::rule_matches_commands(rule, &lex(s))
    }
}

/// Runs a rule's inline fixtures through the same matchers the hooks use.
pub fn run_fixtures(rule: &Rule) -> FixtureOutcome {
    if let RuleSpec::Artifact(ArtifactCheck::Unsupported { check_type }) = &rule.spec {
        return FixtureOutcome::Skipped(format!("`{check_type}` checks are not evaluated by this build"));
    }
    let mut total = 0;
    let mut failures = Vec::new();
    let mut expect = |hit: bool, want_hit: bool, what: String| {
        total += 1;
        if hit != want_hit {
            failures.push(format!("{what}: expected {}", if want_hit { "a hit" } else { "no hit" }));
        }
    };
    match (&rule.spec, &rule.tests) {
        (_, Fixtures::None) => return FixtureOutcome::None,
        (RuleSpec::Action(spec), Fixtures::Action { matching, no_match }) => {
            for s in matching {
                expect(action_example_hit(rule, spec, s), true, format!("match `{s}`"));
            }
            for s in no_match {
                expect(action_example_hit(rule, spec, s), false, format!("no_match `{s}`"));
            }
        }
        (RuleSpec::Artifact(ArtifactCheck::Line(_)), Fixtures::Snippets { invalid, valid }) => {
            for s in invalid {
                expect(artifact::line_rule_matches(rule, s), true, format!("invalid `{s}`"));
            }
            for s in valid {
                expect(artifact::line_rule_matches(rule, s), false, format!("valid `{s}`"));
            }
        }
        (RuleSpec::Artifact(ArtifactCheck::Diff(_)), Fixtures::Diff(fixtures)) => {
            for (i, f) in fixtures.iter().enumerate() {
                expect(artifact::diff_rule_fails(rule, f), f.expect == Expect::Fail, format!("diff fixture {}", i + 1));
            }
        }
        (RuleSpec::Freshness(_), Fixtures::Trace(fixtures)) => {
            for (i, f) in fixtures.iter().enumerate() {
                expect(freshness::trace_fails(rule, f, &lex), f.expect == Expect::Fail, format!("trace fixture {}", i + 1));
            }
        }
        _ => {
            return FixtureOutcome::Ran { total: 1, failures: vec!["the `tests:` shape does not fit this kind of check".to_string()] }
        }
    }
    FixtureOutcome::Ran { total, failures }
}

/// Does `rule` catch this one example? The single-example form of
/// `run_fixtures`, for `ratchet lint` (E003, E004, E005), through the same
/// matchers the hooks use. `example` is a command line (`when: run`), a
/// repo-relative path (`when: write` / `when: read`), a tool name (and
/// optional JSON args) for `when: tool`, one line of a file (`when: commit`),
/// or a trace in arrow form (`when: finish`, see
/// `ratchet_syntax::skill::parse_trace`). `None` when the example cannot
/// be evaluated: an unsupported check type, a diff/command check (its fixtures
/// are not single strings), or a trace that does not parse.
pub fn example_hit(rule: &Rule, example: &str) -> Option<bool> {
    match &rule.spec {
        RuleSpec::Action(spec) => Some(action_example_hit(rule, spec, example)),
        RuleSpec::Artifact(ArtifactCheck::Line(_)) => Some(artifact::line_rule_matches(rule, example)),
        RuleSpec::Artifact(_) => None,
        RuleSpec::Freshness(_) => {
            let trace = ratchet_syntax::skill::parse_trace(example).ok()?;
            let fixture = ratchet_core::types::TraceFixture { trace, expect: Expect::Fail };
            Some(freshness::trace_fails(rule, &fixture, &lex))
        }
    }
}

/// `ratchet test --list-models [--json]`: displays built-in and custom
/// (`.ratchet/models.yaml`) harnesses, drivers, and aliases with PATH status.
fn test_list_models(json: bool) -> Result<i32> {
    use ratchet_modeltest::spec::{list_available_models, CatalogKind, ModelRegistry};

    let root = std::env::current_dir().ok().and_then(|d| paths::repo_root(&d));
    // Validate any present models.yaml so syntax errors are surfaced cleanly.
    let registry = ModelRegistry::load(root.as_deref())?;
    let entries = list_available_models(root.as_deref());

    if json {
        let config_files: Vec<String> = registry
            .loaded_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "config_files": config_files,
            "models": entries,
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(0);
    }

    let harnesses: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e.kind, CatalogKind::Harness | CatalogKind::CustomDriver))
        .collect();
    let aliases: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e.kind, CatalogKind::Alias | CatalogKind::CustomAlias))
        .collect();

    if !harnesses.is_empty() {
        outln!("Harnesses & drivers:");
        let name_w = harnesses.iter().map(|e| e.name.len()).max().unwrap_or(4).max(7);
        let cli_w = harnesses.iter().map(|e| e.cli.len()).max().unwrap_or(3).max(3);
        let hook_w = harnesses
            .iter()
            .map(|e| e.hook_target.as_deref().unwrap_or("none").len())
            .max()
            .unwrap_or(5)
            .max(5);
        outln!(
            "  {:name_w$}  {:7}  {:cli_w$}  {:hook_w$}  status",
            "harness",
            "source",
            "cli",
            "hooks",
        );
        for e in &harnesses {
            let src = if e.kind == CatalogKind::CustomDriver { "custom" } else { "builtin" };
            let hooks = e.hook_target.as_deref().unwrap_or("none");
            let status = if e.available { "installed" } else { "not on PATH" };
            outln!(
                "  {:name_w$}  {:7}  {:cli_w$}  {:hook_w$}  {status}",
                e.name,
                src,
                e.cli,
                hooks,
            );
        }
    }

    if !aliases.is_empty() {
        outln!();
        outln!("Aliases:");
        let name_w = aliases.iter().map(|e| e.name.len()).max().unwrap_or(5).max(5);
        let target_w = aliases.iter().map(|e| e.target.len()).max().unwrap_or(6).max(6);
        outln!(
            "  {:name_w$}  {:7}  {:target_w$}  status",
            "alias",
            "source",
            "target",
        );
        for e in &aliases {
            let src = if e.kind == CatalogKind::CustomAlias { "custom" } else { "builtin" };
            let status = if e.available { "installed" } else { "not on PATH" };
            outln!(
                "  {:name_w$}  {:7}  {:target_w$}  {status}",
                e.name,
                src,
                e.target,
            );
        }
    }

    outln!();
    outln!("Spec syntax: <harness>[:<model>][@effort], alias, or cmd:<executable>");
    outln!("  examples: codex:gpt-5.4, claude:sonnet, amp:smart, gemini:gemini-2.5-pro,");
    outln!("            opencode:anthropic/claude-sonnet-4-5, cursor:sonnet-4, copilot:gpt-5");
    if registry.loaded_files.is_empty() {
        outln!("Custom aliases & drivers: .ratchet/models.yaml or ~/.config/ratchet/models.yaml");
    } else {
        let files: Vec<String> = registry
            .loaded_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        outln!("Loaded config: {}", files.join(", "));
    }
    Ok(0)
}

/// `ratchet test --models ...`: the scenarios against real agents
/// (`ratchet-modeltest`, docs/SKILL-FORMAT.md section 8).
fn test_models(options: ratchet_modeltest::Options) -> Result<i32> {
    let mut stdout = std::io::stdout().lock();
    ratchet_modeltest::run(&options, &mut stdout)
}

fn test() -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let width = loaded.plan.rules.iter().map(|r| r.id.len()).max().unwrap_or(0);
    let (mut passed, mut failed, mut without) = (0usize, 0usize, 0usize);
    for rule in &loaded.plan.rules {
        match run_fixtures(rule) {
            FixtureOutcome::None => {
                without += 1;
                outln!("none  {:width$}  no fixtures (cannot be promoted)", rule.id);
            }
            FixtureOutcome::Skipped(why) => {
                without += 1;
                outln!("skip  {:width$}  {why}", rule.id);
            }
            FixtureOutcome::Ran { total, failures } if failures.is_empty() => {
                passed += 1;
                outln!("ok    {:width$}  {}", rule.id, plural(total, "fixture", "fixtures"));
            }
            FixtureOutcome::Ran { total, failures } => {
                failed += 1;
                outln!("FAIL  {:width$}  {} of {} failed", rule.id, failures.len(), plural(total, "fixture", "fixtures"));
                for f in failures {
                    outln!("      {f}");
                }
            }
        }
    }
    outln!("{passed} passed · {failed} failed · {without} without runnable fixtures");
    Ok(if failed == 0 { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

fn short_source(source: &str, line: Option<u32>) -> String {
    match line {
        Some(n) => format!("{source}:{n}"),
        None => source.to_string(),
    }
}

struct InitOptions<'a> {
    yes: bool,
    level: Option<&'a str>,
    inline: bool,
    dry_run: bool,
    merge: bool,
    no_hooks: bool,
    harness: Option<&'a str>,
    bin: Option<&'a Path>,
    git_hook: bool,
    ci: bool,
}

/// Applies `requested` as the starting level for each rule while respecting
/// `max_level` (e.g., hedged rules capped at `warn`) and fixture-polarity rules
/// (rules without both `ok` and `bad` fixtures stay in `shadow` so generated
/// configs always validate cleanly).
fn effective_starting_level(rule: &Rule, requested: Level) -> Level {
    let cap = if !rule.is_supported() || !rule.tests.has_both_polarities() {
        Level::Shadow
    } else {
        rule.max_level.unwrap_or(Level::Enforce)
    };
    requested.min(cap)
}

fn apply_starting_level(rules: &mut [Rule], requested: Level) {
    for rule in rules {
        rule.level = effective_starting_level(rule, requested);
    }
}

fn next_starting_level(level: Level) -> Level {
    match level {
        Level::Enforce => Level::Ask,
        Level::Ask => Level::Warn,
        Level::Warn => Level::Shadow,
        Level::Shadow => Level::Enforce,
    }
}

fn format_level_counts(rules: &[Rule], fallback: Level) -> String {
    let enforce = rules.iter().filter(|r| r.level == Level::Enforce).count();
    let ask = rules.iter().filter(|r| r.level == Level::Ask).count();
    let warn = rules.iter().filter(|r| r.level == Level::Warn).count();
    let shadow = rules.iter().filter(|r| r.level == Level::Shadow).count();
    let mut parts = Vec::new();
    if enforce > 0 {
        parts.push(format!("{enforce} enforce"));
    }
    if ask > 0 {
        parts.push(format!("{ask} ask"));
    }
    if warn > 0 {
        parts.push(format!("{warn} warn"));
    }
    if shadow > 0 {
        parts.push(format!("{shadow} shadow"));
    }
    match parts.len() {
        0 => fallback.as_str().to_string(),
        1 => {
            if enforce > 0 {
                "enforce".to_string()
            } else if ask > 0 {
                "ask".to_string()
            } else if warn > 0 {
                "warn".to_string()
            } else {
                "shadow".to_string()
            }
        }
        _ => parts.join(", "),
    }
}

fn level_guidance_line(level: Level) -> &'static str {
    match level {
        Level::Enforce => "Enforcing by default. Downgrade any rule: `ratchet demote <id> --to warn|shadow --reason \"...\"` (or `ratchet wrong <id>` to mute locally).",
        Level::Ask => "Installed at ask (prompts interactively on Claude Code & Cursor; falls back to deny + `ratchet approve` elsewhere).",
        Level::Warn => "Installed at warn. Enforce anytime with `ratchet promote <id> --to enforce`, or silence with `ratchet demote <id> --to shadow --reason \"...\"`.",
        Level::Shadow => "Installed at shadow (observing silently). Run `ratchet status` to review hits and `ratchet promote <id> --to warn|ask|enforce` when ready.",
    }
}

/// Fast toolchain probe that skips the full-repo `find_migration_dirs` walk
/// unless `need_migrations` is true (saving a 20k-entry walk on large repos).
fn detect_toolchain_fast(root: &Path, need_migrations: bool) -> detect::Toolchain {
    if need_migrations {
        return detect::detect_toolchain(root);
    }
    let read_small = |path: &Path| -> Option<String> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            return None;
        }
        fs::read_to_string(path).ok()
    };
    let makefile_has_test = |dir: &Path| -> bool {
        for makefile in ["Makefile", "makefile", "GNUmakefile"] {
            if let Some(text) = read_small(&dir.join(makefile)) {
                if text.lines().any(|l| {
                    let t = l.trim_start();
                    if t.starts_with('#') || l.starts_with('\t') {
                        return false;
                    }
                    let Some((head, after)) = t.split_once(':') else { return false };
                    if after.starts_with('=') || head.contains('=') {
                        return false;
                    }
                    head.split_whitespace().any(|w| w == "test")
                }) {
                    return true;
                }
            }
        }
        false
    };
    let probe = |dir: &Path, rel_prefix: &str| -> detect::Toolchain {
        let exists = |p: &str| dir.join(p).is_file();
        let rel = |p: &str| if rel_prefix.is_empty() { p.to_string() } else { format!("{rel_prefix}/{p}") };
        let mut package_manager = None;
        let mut lockfile = None;
        for (file, pm) in detect::LOCKFILES {
            if exists(file) {
                package_manager = Some(pm.to_string());
                lockfile = Some(rel(file));
                break;
            }
        }
        let package_json = read_small(&dir.join("package.json"))
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        if package_manager.is_none() {
            if let Some(pm) = package_json
                .as_ref()
                .and_then(|v| v.get("packageManager"))
                .and_then(|v| v.as_str())
                .and_then(|s| s.split('@').next())
            {
                if ["pnpm", "yarn", "bun", "npm"].contains(&pm) {
                    package_manager = Some(pm.to_string());
                }
            }
        }
        if package_manager.is_none() && exists("Cargo.toml") {
            package_manager = Some("cargo".to_string());
        }
        let has_gradle = exists("build.gradle") || exists("build.gradle.kts");
        let has_maven = exists("pom.xml");
        let language = if package_json.is_some() {
            detect::Language::Node
        } else if exists("Cargo.toml") {
            detect::Language::Rust
        } else if exists("pyproject.toml") || exists("setup.py") || exists("requirements.txt") {
            detect::Language::Python
        } else if exists("go.mod") {
            detect::Language::Go
        } else if has_maven || has_gradle {
            detect::Language::Java
        } else {
            detect::Language::Unknown
        };
        let mut test_command = None;
        if let Some(script) = package_json
            .as_ref()
            .and_then(|v| v.get("scripts"))
            .and_then(|s| s.get("test"))
            .and_then(|t| t.as_str())
        {
            if !script.trim().is_empty() && !script.contains("no test specified") {
                let pm = package_manager
                    .as_deref()
                    .filter(|pm| matches!(*pm, "pnpm" | "yarn" | "bun" | "npm"))
                    .unwrap_or("npm");
                test_command = Some(format!("{pm} test"));
            }
        }
        if test_command.is_none() && exists("Cargo.toml") {
            test_command = Some("cargo test".to_string());
        }
        if test_command.is_none() && exists("pyproject.toml") {
            test_command = Some(match package_manager.as_deref() {
                Some("uv") => "uv run pytest".to_string(),
                Some("poetry") => "poetry run pytest".to_string(),
                _ => "pytest".to_string(),
            });
        }
        if test_command.is_none() && exists("go.mod") {
            test_command = Some("go test ./...".to_string());
        }
        if test_command.is_none() && has_gradle {
            test_command = Some(if exists("gradlew") { "./gradlew test" } else { "gradle test" }.to_string());
        }
        if test_command.is_none() && has_maven {
            test_command = Some(if exists("mvnw") { "./mvnw test" } else { "mvn test" }.to_string());
        }
        if test_command.is_none() && makefile_has_test(dir) {
            test_command = Some("make test".to_string());
        }
        detect::Toolchain {
            package_manager,
            lockfile,
            test_command,
            language,
            migration_dirs: Vec::new(),
        }
    };

    let mut tc = probe(root, "");
    if tc.language == detect::Language::Unknown {
        const SKIP: [&str; 14] = [
            ".git", ".hg", ".svn", "node_modules", "target", "dist", "build", "out", "vendor",
            ".venv", "venv", "__pycache__", ".next", ".ratchet",
        ];
        let collect_children = |parent: &Path, prefix: &str, out: &mut Vec<(PathBuf, String)>| {
            let Ok(read) = fs::read_dir(parent) else { return };
            let mut names: Vec<String> = read
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false))
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.starts_with('.') && !SKIP.contains(&n.as_str()))
                .collect();
            names.sort();
            for name in names {
                let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                out.push((parent.join(&name), rel));
            }
        };
        let mut level1 = Vec::new();
        collect_children(root, "", &mut level1);
        let mut subdirs = level1.clone();
        for (p, rel) in &level1 {
            collect_children(p, rel, &mut subdirs);
        }
        for (dir, rel) in subdirs {
            let sub = probe(&dir, &rel);
            if sub.language != detect::Language::Unknown {
                tc.language = sub.language;
                if tc.package_manager.is_none() {
                    tc.package_manager = sub.package_manager;
                }
                if tc.lockfile.is_none() {
                    tc.lockfile = sub.lockfile;
                }
                if tc.test_command.is_none() {
                    tc.test_command = sub.test_command;
                }
                break;
            }
        }
    }
    tc
}

/// Auto-proposes toolchain-relevant starter packs when no prose sentences matched.
fn starter_pack_fallback(tc: &detect::Toolchain) -> Vec<Proposal> {
    let mut pack_names: Vec<&'static str> = vec!["git-hygiene"];
    if tc
        .package_manager
        .as_deref()
        .is_some_and(|pm| matches!(pm, "pnpm" | "yarn" | "bun" | "npm" | "uv" | "poetry"))
    {
        pack_names.push("package-manager");
    }
    if tc.test_command.is_some() {
        pack_names.push("tests-before-done");
    }
    match tc.language {
        detect::Language::Node => pack_names.push("ts-hygiene"),
        detect::Language::Python => pack_names.push("py-hygiene"),
        detect::Language::Rust => pack_names.push("rust-hygiene"),
        detect::Language::Go => pack_names.push("go-hygiene"),
        detect::Language::Java | detect::Language::Unknown => {}
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for pack in pack_names {
        let Some(rules) = catalogue::build_starter_pack(pack, tc) else { continue };
        for rule in rules {
            if !seen.insert(rule.id.clone()) {
                continue;
            }
            if matches!(run_fixtures(&rule), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()) {
                continue;
            }
            out.push(Proposal { pack, rule, hedged: false });
        }
    }
    out
}

/// Parses 1-based toggle expressions like `"1,3"` or `"2-4"` into 0-based indices.
fn parse_toggle_indices(input: &str, max: usize) -> Option<Vec<usize>> {
    if max == 0 {
        return None;
    }
    let mut indices = BTreeSet::new();
    for token in input.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = token.split_once('-') {
            let start: usize = a.parse().ok()?;
            let end: usize = b.parse().ok()?;
            if start == 0 || end == 0 || start > end || end > max {
                return None;
            }
            for n in start..=end {
                indices.insert(n - 1);
            }
        } else {
            let n: usize = token.parse().ok()?;
            if n == 0 || n > max {
                return None;
            }
            indices.insert(n - 1);
        }
    }
    if indices.is_empty() {
        None
    } else {
        Some(indices.into_iter().collect())
    }
}

struct ScreenOpts<'a> {
    selected: &'a [bool],
    level: Level,
    inline: bool,
    no_hooks: bool,
    git_hook: bool,
    ci: bool,
    harnesses: &'a DetectedHarnesses,
    from_starter_packs: bool,
}

/// The one-screen summary. Deterministic for the same tree and binary.
fn render_screen(
    files: &[detect::GuidanceFile],
    tc: &detect::Toolchain,
    proposals: &[Proposal],
    left: &[LeftAsProse],
    opts: &ScreenOpts<'_>,
    backtest_report: Option<&backtest::BacktestReport>,
) -> String {
    let mut out = String::new();
    let mut head = format!(
        "Read {} ({})",
        plural(files.len(), "guidance file", "guidance files"),
        if files.is_empty() { "none found".to_string() } else { detect::describe_guidance(files) }
    );
    if let Some(pm) = &tc.package_manager {
        head.push_str(&format!(" · {pm}"));
    }
    if let Some(cmd) = &tc.test_command {
        head.push_str(&format!(" · `{cmd}`"));
    }
    out.push_str(&head);
    out.push('\n');
    if !opts.no_hooks {
        out.push_str(&format!("Harnesses: {}\n", opts.harnesses.describe()));
    }
    out.push('\n');
    let selected_count = proposals
        .iter()
        .enumerate()
        .filter(|(i, _)| opts.selected.get(*i).copied().unwrap_or(true))
        .count();
    let any_deselected = selected_count < proposals.len();
    let origin_note = if opts.from_starter_packs {
        " from toolchain starter packs"
    } else {
        ""
    };
    let level_banner = match opts.level {
        Level::Enforce => "ENFORCE by default (blocks violations with fix hints; downgrade anytime with --level warn|shadow or `ratchet demote`)",
        Level::Ask => "ASK (prompts for one-shot approval on Claude Code & Cursor; falls back to deny + `ratchet approve` elsewhere)",
        Level::Warn => "WARN (warns the agent with fix hints without blocking)",
        Level::Shadow => "SHADOW (observed in the background, never shown, never blocking)",
    };
    out.push_str(&format!(
        " {} proposed{origin_note}, {level_banner}\n",
        plural(proposals.len(), "check", "checks")
    ));
    let show_history = backtest_report.is_some_and(|bt| bt.total_hits() > 0);
    if !proposals.is_empty() {
        let id_w = proposals.iter().take(MAX_SCREEN_ROWS).map(|p| p.rule.id.len()).max().unwrap_or(2).max(2);
        let mark_hdr = if any_deselected { "    " } else { "" };
        if show_history {
            out.push_str(&format!("   {:>2}  {mark_hdr}{:id_w$}   {:9}   {:17}   {:10}   source\n", "#", "id", "kind", "pack", "history"));
        } else {
            out.push_str(&format!("   {:>2}  {mark_hdr}{:id_w$}   {:9}   {:17}   source\n", "#", "id", "kind", "pack"));
        }
        for (idx, p) in proposals.iter().take(MAX_SCREEN_ROWS).enumerate() {
            let r = &p.rule;
            let checked = opts.selected.get(idx).copied().unwrap_or(true);
            let mark = if any_deselected {
                if checked { "[x] " } else { "[ ] " }
            } else {
                ""
            };
            let hist_col = if show_history {
                let h = backtest_report.and_then(|bt| bt.hits_for(&r.id));
                match h {
                    Some(hits) => format!("{:<10}   ", plural(hits.count, "hit", "hits")),
                    None => format!("{:<10}   ", "0 hits"),
                }
            } else {
                String::new()
            };
            let example_note = if show_history {
                backtest_report
                    .and_then(|bt| bt.hits_for(&r.id))
                    .map(|h| {
                        let sample_part = h
                            .examples
                            .first()
                            .map(|ex| {
                                let sample: String = ex.sample.chars().take(50).collect();
                                format!(" (e.g. {}: {})", ex.where_str, sample)
                            })
                            .unwrap_or_default();
                        format!("  -> ready to promote{sample_part}")
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };
            out.push_str(&format!(
                "   {:>2}  {mark}{:id_w$}   {:9}   {:17}   {}{}{}{}\n",
                idx + 1,
                r.id,
                r.kind.as_str(),
                p.pack,
                hist_col,
                short_source(&r.from.source, r.from.line),
                if p.hedged { "  (hedged: at most warn)" } else { "" },
                example_note,
            ));
        }
        if proposals.len() > MAX_SCREEN_ROWS {
            out.push_str(&format!("   ... {} more\n", proposals.len() - MAX_SCREEN_ROWS));
        }
    }
    if let Some(bt) = backtest_report {
        if bt.total_hits() > 0 {
            out.push_str(&format!(
                " Backtest: {} across {} and {}\n",
                plural(bt.total_hits(), "historical hit", "historical hits"),
                plural(bt.commits_scanned, "commit", "commits"),
                plural(bt.sessions_scanned, "session", "sessions"),
            ));
        }
        if bt.shallow_repo {
            out.push_str(
                " Note: shallow git clone detected; commit history could not be scanned (run `git fetch --unshallow` for commit backtest).\n",
            );
        }
    }
    if !left.is_empty() || !opts.from_starter_packs {
        out.push_str(&format!(" {} left as prose (p)\n", plural(left.len(), "sentence", "sentences")));
    }
    out.push('\n');
    if selected_count == 0 {
        out.push_str(" Writes: nothing (no checks selected)\n");
    } else {
        let mut targets_desc: Vec<String> = Vec::new();
        if opts.inline {
            let mut inline_files: BTreeSet<&str> = BTreeSet::new();
            let mut has_fallback = false;
            for (idx, p) in proposals.iter().enumerate() {
                if !opts.selected.get(idx).copied().unwrap_or(true) {
                    continue;
                }
                if skills::is_guidance_path(&p.rule.from.source) {
                    inline_files.insert(&p.rule.from.source);
                } else {
                    has_fallback = true;
                }
            }
            if !inline_files.is_empty() {
                let list: Vec<&str> = inline_files.into_iter().collect();
                targets_desc.push(format!("inline ```rule blocks in {}", list.join(", ")));
            }
            if has_fallback {
                targets_desc.push(format!("{} (fallback)", paths::CHECKS_FILE));
            }
        } else {
            targets_desc.push(format!("{} (new, commit this)", paths::CHECKS_FILE));
        }
        if !opts.no_hooks {
            let hook_files: Vec<&'static str> = opts
                .harnesses
                .targets()
                .into_iter()
                .map(HarnessId::hooks_rel_path)
                .collect();
            if !hook_files.is_empty() {
                let hook_note = if opts.level == Level::Shadow {
                    "local, background observers"
                } else {
                    "local, pre-tool enforcement hooks"
                };
                targets_desc.push(format!("{} ({hook_note})", hook_files.join(" · ")));
            }
        }
        if opts.git_hook {
            targets_desc.push("git pre-commit hook".to_string());
        }
        if opts.ci {
            targets_desc.push(format!("{} (CI)", CI_WORKFLOW_FILE));
        }
        out.push_str(&format!(" Writes: {}\n", targets_desc.join(" · ")));
    }
    out
}

fn render_prose(left: &[LeftAsProse]) -> String {
    let mut out = String::new();
    for l in left {
        out.push_str(&format!("   {}:{}  {}\n      -> {}\n", l.source, l.line, l.text, l.reason));
    }
    out
}

fn prose_comments(left: &[LeftAsProse]) -> Vec<String> {
    let mut out: Vec<String> = left
        .iter()
        .take(MAX_PROSE_COMMENTS)
        .map(|l| format!("\"{}\" -> {} ({}:{})", l.text.replace('\n', " "), l.reason, l.source, l.line))
        .collect();
    if left.len() > MAX_PROSE_COMMENTS {
        out.push(format!("... and {} more sentences", left.len() - MAX_PROSE_COMMENTS));
    }
    out
}

type InlineWriteOutcome = (Vec<(String, usize)>, Vec<Rule>);

/// Inserts proposed rules inline as ```` ```rule ```` blocks into their source
/// markdown files. Returns `(files_written, fallback_rules)` where any rule
/// whose source is not a scanned guidance file (or failed safe insertion) is
/// returned in `fallback_rules`.
fn write_inline_proposals(root: &Path, rules: &[Rule]) -> Result<InlineWriteOutcome> {
    let mut by_file: BTreeMap<String, Vec<&Rule>> = BTreeMap::new();
    let mut fallback: Vec<Rule> = Vec::new();
    for r in rules {
        if skills::is_guidance_path(&r.from.source) && root.join(&r.from.source).is_file() {
            by_file.entry(r.from.source.clone()).or_default().push(r);
        } else {
            fallback.push(r.clone());
        }
    }

    let mut written: Vec<(String, usize)> = Vec::new();
    for (rel, file_rules) in by_file {
        let abs = root.join(&rel);
        let text = fs::read_to_string(&abs).with_context(|| format!("cannot read {}", abs.display()))?;
        let parsed = skill::parse_skill_file(&rel, &text);
        let mut insertions: Vec<(u32, String)> = Vec::with_capacity(file_rules.len());
        for r in &file_rules {
            let line = r.from.line.unwrap_or(1);
            let sec_idx = parsed
                .sections
                .iter()
                .position(|s| s.start_line <= line && line <= s.end_line)
                .unwrap_or_else(|| parsed.sections.len().saturating_sub(1));
            let heading_slug = parsed.heading_of(sec_idx).map(|h| h.slug.as_str());
            let block = skill::render_rule_block(r, heading_slug);
            insertions.push((line, block));
        }
        match skill::insert_rule_blocks(&text, &insertions) {
            Ok(updated) => {
                state::write_atomic(&abs, updated.as_bytes())
                    .with_context(|| format!("cannot write {}", abs.display()))?;
                written.push((rel, file_rules.len()));
            }
            Err(err) => {
                outln!("note: could not insert inline rule blocks into {rel} ({err}); falling back to {}.", paths::CHECKS_FILE);
                for r in file_rules {
                    fallback.push(r.clone());
                }
            }
        }
    }
    Ok((written, fallback))
}

/// Merges `new_rules` into `.ratchet/checks.yaml` (preserving any existing
/// sidecar rules), validating before atomic write.
fn write_or_merge_checks_yaml(root: &Path, new_rules: &[Rule], comments: &[String]) -> Result<usize> {
    let checks_file = paths::checks_path(root);
    let mut existing: Vec<Rule> = if checks_file.exists() {
        let bytes = fs::read(&checks_file).with_context(|| format!("cannot read {}", checks_file.display()))?;
        checks::parse_checks(&bytes)
            .map_err(|errs| {
                anyhow!(
                    "{} does not parse: {}",
                    paths::CHECKS_FILE,
                    errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")
                )
            })?
            .plan
            .rules
    } else {
        Vec::new()
    };
    let mut seen: BTreeSet<String> = existing.iter().map(|r| r.id.clone()).collect();
    let mut added = 0usize;
    for r in new_rules {
        if seen.insert(r.id.clone()) {
            existing.push(r.clone());
            added += 1;
        }
    }
    if added == 0 {
        return Ok(0);
    }
    let text = checks::render_checks(&existing, comments);
    if let Err(errors) = checks::parse_checks(text.as_bytes()) {
        let list: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
        bail!("internal error: the generated checks.yaml does not validate ({}); nothing written", list.join("; "));
    }
    if let Some(dir) = checks_file.parent() {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    state::write_atomic(&checks_file, text.as_bytes())
        .with_context(|| format!("cannot write {}", checks_file.display()))?;
    Ok(added)
}

fn init(opts: InitOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let det = resolve_targets(&root, opts.harness)?;
    let checks_file = paths::checks_path(&root);

    // Second machine, repo already configured: skip proposals unless `--merge`.
    // Load repository-only rules so personal rules (including `locked: true`
    // personal rules with the same id) neither make the repo configured nor
    // hide an existing repository rule id.
    let repo_loaded = plan_io::load_repo_plan(&root)?;
    let repo_ids: BTreeSet<String> = repo_loaded
        .as_ref()
        .map(|l| l.plan.rules.iter().map(|r| r.id.clone()).collect())
        .unwrap_or_default();
    let repo_configured = checks_file.exists() || !repo_ids.is_empty();
    if repo_configured && !opts.merge {
        let found = if checks_file.exists() {
            paths::CHECKS_FILE.to_string()
        } else {
            let files: BTreeSet<&str> = repo_loaded
                .as_ref()
                .into_iter()
                .flat_map(|l| l.origins.values())
                .map(|o| o.file())
                .collect();
            format!("rule blocks in {}", files.into_iter().collect::<Vec<_>>().join(", "))
        };
        outln!("Found {} ({}); proposals skipped.", found, plural(repo_ids.len(), "check", "checks"));
        if opts.dry_run {
            outln!("Dry run: no files written.");
            return Ok(0);
        }
        if !opts.no_hooks {
            let effective = load(&root)?;
            outln!("Harnesses: {}", det.describe());
            sync_now(&root, &effective.plan, &det.targets(), opts.bin, false)?;
        }
        if opts.git_hook {
            git_hook_install(&root, false)?;
        }
        if opts.ci {
            ci_init_in(&root, false, false, true)?;
        }
        return Ok(0);
    }

    let existing_ids = repo_ids;

    let files = detect::find_guidance(&root);
    let mut sentences = Vec::new();
    for f in &files {
        if let Ok(text) = fs::read_to_string(root.join(&f.path)) {
            sentences.extend(guidance::split_sentences(&f.path, &text));
        }
    }
    let need_migrations = sentences
        .iter()
        .any(|s| s.normative && s.text.to_ascii_lowercase().contains("migrat"));
    let tc = detect_toolchain_fast(&root, need_migrations);
    let mut proposed = catalogue::propose(&sentences, &tc);

    // A template whose own fixtures do not hold is a bug: never write it.
    let mut kept = Vec::new();
    for p in proposed.proposals {
        if existing_ids.contains(&p.rule.id) {
            continue;
        }
        match run_fixtures(&p.rule) {
            FixtureOutcome::Ran { failures, .. } if !failures.is_empty() => proposed.left_as_prose.push(LeftAsProse {
                source: p.rule.from.source.clone(),
                line: p.rule.from.line.unwrap_or(0),
                text: p.rule.from.quote.clone(),
                reason: format!("template `{}` failed its own fixtures in this build", p.rule.id),
            }),
            _ => kept.push(p),
        }
    }
    let left = proposed.left_as_prose;

    if repo_configured && kept.is_empty() {
        outln!(
            "No new checks found to merge ({} already configured).",
            plural(existing_ids.len(), "check", "checks")
        );
        if opts.dry_run {
            outln!("Dry run: no files written.");
            return Ok(0);
        }
        if !opts.no_hooks {
            let effective = load(&root)?;
            outln!("Harnesses: {}", det.describe());
            sync_now(&root, &effective.plan, &det.targets(), opts.bin, false)?;
        }
        if opts.git_hook {
            git_hook_install(&root, false)?;
        }
        if opts.ci {
            ci_init_in(&root, false, false, true)?;
        }
        return Ok(0);
    }

    // Zero-friction fallback on fresh repos with no matching prose rules.
    let mut from_starter_packs = false;
    if !repo_configured && kept.is_empty() {
        kept = starter_pack_fallback(&tc);
        from_starter_packs = !kept.is_empty();
    }

    let bt = if kept.is_empty() {
        None
    } else {
        let proposed_rules: Vec<Rule> = kept.iter().map(|p| p.rule.clone()).collect();
        Some(backtest::run_backtest(
            &root,
            &proposed_rules,
            &backtest::BacktestOptions {
                max_commits: backtest::DEFAULT_MAX_COMMITS,
                scan_sessions: true,
                transcript_dirs: None,
                timeout: Duration::from_secs(5),
            },
        ))
    };

    let mut selected = vec![true; kept.len()];
    let mut inline = opts.inline;
    let mut starting_level = match opts.level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };

    let make_screen = |sel: &[bool], inl: bool, lvl: Level| {
        render_screen(
            &files,
            &tc,
            &kept,
            &left,
            &ScreenOpts {
                selected: sel,
                level: lvl,
                inline: inl,
                no_hooks: opts.no_hooks,
                git_hook: opts.git_hook,
                ci: opts.ci,
                harnesses: &det,
                from_starter_packs,
            },
            bt.as_ref(),
        )
    };

    out!("{}", make_screen(&selected, inline, starting_level));
    if kept.is_empty() {
        outln!(" Nothing written. Add normative sentences (\"Never run npm\") to a guidance file, or write {} by hand.", paths::CHECKS_FILE);
        // Nothing of the repository's own, but any personal rules still need their hooks.
        if !opts.dry_run && !opts.no_hooks {
            if let Some(loaded) = plan_io::load_plan(&root)? {
                outln!("Harnesses: {}", det.describe());
                sync_now(&root, &loaded.plan, &det.targets(), opts.bin, false)?;
            }
        }
        return Ok(0);
    }

    if opts.dry_run {
        outln!("Dry run: no files written.");
        return Ok(0);
    }

    if !opts.yes {
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            outln!(
                " Not a terminal: nothing written. Re-run with --yes to accept all ({}) or --level warn|shadow to downgrade.",
                starting_level.as_str()
            );
            return Ok(1);
        }
        loop {
            let n_sel = selected.iter().filter(|&&b| b).count();
            let accept_label = if n_sel == kept.len() {
                format!("accept all ({})", starting_level.as_str())
            } else {
                format!("accept {n_sel}/{} ({})", kept.len(), starting_level.as_str())
            };
            let inline_label = if inline { "checks.yaml" } else { "inline blocks" };
            let next_lvl = next_starting_level(starting_level).as_str();
            out!(" [Enter] {accept_label}  [1,3] toggle  [l] level->{next_lvl}  [i] {inline_label}  [p] prose  [q] quit > ");
            std::io::stdout().flush().ok();
            let mut line = String::new();
            if stdin.lock().read_line(&mut line)? == 0 {
                outln!();
                return Ok(1);
            }
            let input = line.trim();
            match input {
                "" | "y" | "yes" => break,
                "l" => {
                    starting_level = next_starting_level(starting_level);
                    out!("\n{}", make_screen(&selected, inline, starting_level));
                }
                "i" => {
                    inline = !inline;
                    out!("\n{}", make_screen(&selected, inline, starting_level));
                }
                "p" => out!("{}", render_prose(&left)),
                "q" | "n" | "no" => {
                    outln!(" Nothing written.");
                    return Ok(1);
                }
                other => {
                    if let Some(indices) = parse_toggle_indices(other, kept.len()) {
                        for idx in indices {
                            selected[idx] = !selected[idx];
                        }
                        out!("\n{}", make_screen(&selected, inline, starting_level));
                    } else {
                        outln!(" Unknown option `{other}`. Use Enter, numbers like 1,3, l, i, p, or q.");
                    }
                }
            }
        }
    }

    let mut rules: Vec<Rule> = kept
        .iter()
        .enumerate()
        .filter(|(i, _)| selected[*i])
        .map(|(_, p)| p.rule.clone())
        .collect();
    if rules.is_empty() {
        outln!(" No checks selected; nothing written.");
        return Ok(1);
    }
    apply_starting_level(&mut rules, starting_level);
    let level_label = format_level_counts(&rules, starting_level);

    outln!();
    if inline {
        let (written_files, fallback_rules) = write_inline_proposals(&root, &rules)?;
        for (rel, count) in &written_files {
            outln!("Inserted {} inline into {rel} ({level_label}).", plural(*count, "check", "checks"));
        }
        if !fallback_rules.is_empty() {
            let comments = if !repo_configured { prose_comments(&left) } else { Vec::new() };
            let added = write_or_merge_checks_yaml(&root, &fallback_rules, &comments)?;
            if added > 0 {
                let fb_label = format_level_counts(&fallback_rules, starting_level);
                outln!(
                    "Note: {} could not be placed inline (source is not a scanned markdown guidance file); wrote to {} ({fb_label}).",
                    plural(added, "check", "checks"),
                    paths::CHECKS_FILE,
                );
            }
        }
    } else if repo_configured {
        let added = write_or_merge_checks_yaml(&root, &rules, &[])?;
        outln!(
            "Merged {} into {} ({level_label}). Commit this file.",
            plural(added, "new check", "new checks"),
            paths::CHECKS_FILE,
        );
    } else {
        let comments = prose_comments(&left);
        write_or_merge_checks_yaml(&root, &rules, &comments)?;
        outln!("Wrote {} ({}, {level_label}). Commit this file.", paths::CHECKS_FILE, plural(rules.len(), "check", "checks"));
    }

    if !opts.no_hooks {
        let loaded = load(&root)?;
        sync_now(&root, &loaded.plan, &det.targets(), opts.bin, false)?;
    }
    if opts.git_hook {
        git_hook_install(&root, false)?;
    }
    if opts.ci {
        ci_init_in(&root, false, false, true)?;
    }
    outln!("{}", level_guidance_line(starting_level));
    Ok(0)
}

// ---------------------------------------------------------------------------
// setup, propose, try
// ---------------------------------------------------------------------------

struct SetupOptions<'a> {
    level: Option<&'a str>,
    inline: bool,
    git_hook: bool,
    ci: bool,
    harness: Option<&'a str>,
    yes: bool,
    dry_run: bool,
}

fn setup(opts: SetupOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let det = resolve_targets(&root, opts.harness)?;
    let checks_file = paths::checks_path(&root);
    // Load repository-only rules so personal rules (including `locked: true`
    // personal rules with the same id) neither make the repository configured
    // nor hide an existing repository rule id.
    let configured = plan_io::load_repo_plan(&root)?;
    let existing_ids: BTreeSet<String> = configured
        .as_ref()
        .map(|l| l.plan.rules.iter().map(|r| r.id.clone()).collect())
        .unwrap_or_default();
    let repo_configured = checks_file.exists() || !existing_ids.is_empty();

    // 1. Discover guidance, sentences, and toolchain.
    let files = detect::find_guidance(&root);
    let mut sentences = Vec::new();
    for f in &files {
        if let Ok(text) = fs::read_to_string(root.join(&f.path)) {
            sentences.extend(guidance::split_sentences(&f.path, &text));
        }
    }
    let need_migrations = sentences
        .iter()
        .any(|s| s.normative && s.text.to_ascii_lowercase().contains("migrat"));
    let tc = detect_toolchain_fast(&root, need_migrations);

    // 2. Propose rules (or toolchain starter packs on fresh repos).
    let proposed = catalogue::propose(&sentences, &tc);
    let mut kept = Vec::new();
    for p in proposed.proposals {
        if existing_ids.contains(&p.rule.id) {
            continue;
        }
        if matches!(run_fixtures(&p.rule), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()) {
            continue;
        }
        kept.push(p);
    }
    let left = proposed.left_as_prose;
    let mut from_starter_packs = false;
    if !repo_configured && kept.is_empty() {
        kept = starter_pack_fallback(&tc);
        from_starter_packs = !kept.is_empty();
    }

    // 3. Quick bounded audit across existing + proposed rules.
    // The repository's rules only: personal rules are not installed into the repo.
    let mut audit_rules: Vec<Rule> = configured
        .as_ref()
        .map(|l| l.plan.rules.clone())
        .unwrap_or_default();
    audit_rules.extend(kept.iter().map(|p| p.rule.clone()));

    let bt = if audit_rules.is_empty() {
        None
    } else {
        Some(backtest::run_backtest(
            &root,
            &audit_rules,
            &backtest::BacktestOptions {
                max_commits: backtest::DEFAULT_MAX_COMMITS,
                scan_sessions: true,
                transcript_dirs: None,
                timeout: Duration::from_secs(5),
            },
        ))
    };

    let mut tc_parts = Vec::new();
    if let Some(pm) = &tc.package_manager {
        tc_parts.push(pm.clone());
    }
    if let Some(cmd) = &tc.test_command {
        tc_parts.push(format!("`{cmd}`"));
    }
    outln!(
        "Detected: {} · {} · harnesses: {}",
        plural(files.len(), "guidance file", "guidance files"),
        if tc_parts.is_empty() { "generic".to_string() } else { tc_parts.join(" · ") },
        det.describe(),
    );
    if let Some(bt) = &bt {
        outln!(
            "Audit: {} across {} and {}.",
            plural(bt.total_hits(), "historical hit", "historical hits"),
            plural(bt.commits_scanned, "commit", "commits"),
            plural(bt.sessions_scanned, "session", "sessions"),
        );
    }

    let harness_list = det.names().join(", ");

    let mut starting_level = match opts.level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };

    if opts.dry_run {
        let mut fixtures_passed = 0usize;
        for r in &audit_rules {
            if let FixtureOutcome::Ran { total, failures } = run_fixtures(r) {
                if failures.is_empty() {
                    fixtures_passed += total;
                }
            }
        }
        outln!(
            "Dry run: would install {} ({}, {} total), {} passed, sync hooks for {}{}{}.",
            plural(kept.len(), "new rule", "new rules"),
            starting_level.as_str(),
            plural(audit_rules.len(), "rule", "rules"),
            plural(fixtures_passed, "fixture", "fixtures"),
            harness_list,
            if opts.git_hook { ", install git pre-commit hook" } else { "" },
            if opts.ci { ", generate CI workflow" } else { "" },
        );
        return Ok(0);
    }

    if !opts.yes {
        let stdin = std::io::stdin();
        if !stdin.is_terminal() {
            outln!(
                "Not a terminal: nothing written. Re-run with --yes to run setup non-interactively ({}) or pass --level warn|shadow.",
                starting_level.as_str()
            );
            return Ok(1);
        }
        outln!(
            "Install {} ({}) and sync hooks for {}?",
            plural(kept.len(), "new rule", "new rules"),
            starting_level.as_str(),
            harness_list,
        );
        out!("  [Enter] {}  [w] warn  [s] shadow  [n] abort > ", starting_level.as_str());
        std::io::stdout().flush().ok();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            outln!();
            return Ok(1);
        }
        let ans = line.trim().to_ascii_lowercase();
        match ans.as_str() {
            "" | "y" | "yes" => {}
            "e" | "enforce" => starting_level = Level::Enforce,
            "w" | "warn" => starting_level = Level::Warn,
            "s" | "shadow" => starting_level = Level::Shadow,
            _ => {
                outln!("Aborted; nothing written.");
                return Ok(1);
            }
        }
    }

    // 4. Write new rules (inline or checks.yaml).
    let mut new_rules: Vec<Rule> = kept.iter().map(|p| p.rule.clone()).collect();
    apply_starting_level(&mut new_rules, starting_level);
    let level_label = format_level_counts(&new_rules, starting_level);
    if !new_rules.is_empty() {
        if opts.inline {
            let (written_files, fallback_rules) = write_inline_proposals(&root, &new_rules)?;
            for (rel, count) in &written_files {
                outln!("Inserted {} inline into {rel} ({level_label}).", plural(*count, "rule", "rules"));
            }
            if !fallback_rules.is_empty() {
                let comments = if !repo_configured && !from_starter_packs {
                    prose_comments(&left)
                } else {
                    Vec::new()
                };
                let added = write_or_merge_checks_yaml(&root, &fallback_rules, &comments)?;
                if added > 0 {
                    let fb_label = format_level_counts(&fallback_rules, starting_level);
                    outln!("Wrote {} to {} ({fb_label}).", plural(added, "rule", "rules"), paths::CHECKS_FILE);
                }
            }
        } else {
            let comments = if !repo_configured && !from_starter_packs {
                prose_comments(&left)
            } else {
                Vec::new()
            };
            let added = write_or_merge_checks_yaml(&root, &new_rules, &comments)?;
            if added > 0 {
                outln!("Wrote {} to {} ({level_label}).", plural(added, "rule", "rules"), paths::CHECKS_FILE);
            }
        }
    } else if configured.is_none() && plan_io::load_plan(&root)?.is_none() {
        outln!("No rules discovered; nothing installed.");
        return Ok(0);
    }

    // 5. Sync hooks for all detected/selected harnesses.
    let loaded = load(&root)?;
    sync_now(&root, &loaded.plan, &det.targets(), None, false)?;

    // 6. Optional git pre-commit hook and CI workflow.
    if opts.git_hook {
        git_hook_install(&root, false)?;
    }
    if opts.ci {
        ci_init_in(&root, false, false, true)?;
    }

    // 7. Fixture self-test across all installed rules.
    let mut fixtures_passed = 0usize;
    let mut fixtures_failed = 0usize;
    for rule in &loaded.plan.rules {
        match run_fixtures(rule) {
            FixtureOutcome::Ran { total, failures } if failures.is_empty() => {
                fixtures_passed += total;
            }
            FixtureOutcome::Ran { total, failures } => {
                fixtures_passed += total.saturating_sub(failures.len());
                fixtures_failed += failures.len();
                for f in failures {
                    outln!("FAIL  {}  {f}", rule.id);
                }
            }
            FixtureOutcome::None | FixtureOutcome::Skipped(_) => {}
        }
    }

    let mut extras = Vec::new();
    if opts.git_hook {
        extras.push("git pre-commit hook installed");
    }
    if opts.ci {
        extras.push("CI workflow ready");
    }
    let extra_suffix = if extras.is_empty() {
        String::new()
    } else {
        format!(", {}", extras.join(", "))
    };
    outln!(
        "Setup complete: {} installed ({}), {} passed, hooks synced for {}{extra_suffix}.",
        plural(loaded.plan.rules.len(), "rule", "rules"),
        format_level_counts(&loaded.plan.rules, starting_level),
        plural(fixtures_passed, "fixture", "fixtures"),
        harness_list,
    );
    outln!("{}", level_guidance_line(starting_level));
    Ok(if fixtures_failed == 0 { 0 } else { 1 })
}

struct ProposeOptions<'a> {
    stdin: bool,
    file: Option<&'a Path>,
    prompt: bool,
    level: Option<&'a str>,
    inline: bool,
    dry_run: bool,
    no_hooks: bool,
    harness: Option<&'a str>,
}

const SYNTHETIC_PROPOSE_SOURCE: &str = "<propose>";
const MAX_PROMPT_CLAIMS: usize = 60;

/// Extracts the quoted sentence from a `W102` diagnostic message (`unchecked claim: "..."`).
fn extract_w102_quote(msg: &str) -> Option<&str> {
    let rest = msg.strip_prefix("unchecked claim: \"")?;
    rest.strip_suffix('"')
}

/// Generates a compact, self-contained, pipe-ready LLM prompt for turning
/// unchecked prose guidance into fixture-verified Ratchet rule blocks.
/// Works out of the box with zero API keys:
/// `ratchet propose --prompt | claude -p | ratchet propose --stdin`
fn propose_prompt(root: &Path) -> Result<i32> {
    let guidance_files = discover_audit_guidance(root);
    let tc = detect_toolchain_fast(root, false);

    // Collect existing rule IDs and verbatim quotes from checks.yaml + inline blocks.
    let mut existing_ids: BTreeSet<String> = BTreeSet::new();
    let mut existing_quotes: BTreeSet<String> = BTreeSet::new();
    // Repository rules only: personal rules (including `locked: true`) do not
    // hide repository rule ids or quotes.
    if let Ok(Some(loaded)) = plan_io::load_repo_plan(root) {
        for r in loaded.plan.rules {
            existing_ids.insert(r.id);
            let q = r.from.quote.trim();
            if !q.is_empty() {
                existing_quotes.insert(q.to_ascii_lowercase());
            }
        }
    }

    // Collect unchecked claims via `lint` (W102) plus uncovered normative sentences.
    let mut claims: Vec<(String, u32, String)> = Vec::new();
    let mut seen_claims: BTreeSet<(String, u32, String)> = BTreeSet::new();

    if let Ok(input) = crate::lint::collect(&crate::lint::LintOptions {
        paths: Vec::new(),
        json: false,
        strict: false,
        root: None,
    }) {
        for f in &input.files {
            for br in &f.compiled.rules {
                existing_ids.insert(br.rule.id.clone());
                let q = br.rule.from.quote.trim();
                if !q.is_empty() {
                    existing_quotes.insert(q.to_ascii_lowercase());
                }
            }
        }
        for rules in input.sidecars.values() {
            for r in rules {
                existing_ids.insert(r.id.clone());
                let q = r.from.quote.trim();
                if !q.is_empty() {
                    existing_quotes.insert(q.to_ascii_lowercase());
                }
            }
        }
        let report = crate::lint::lint(&input, &crate::lint::DiskFacts, false);
        for d in &report.diagnostics {
            if d.code == ratchet_core::skill::Code::W102 {
                let quote = extract_w102_quote(&d.message).unwrap_or(&d.message).trim();
                if !quote.is_empty() && !existing_quotes.contains(&quote.to_ascii_lowercase()) {
                    let key = (d.file.clone(), d.line, quote.to_string());
                    if seen_claims.insert(key.clone()) {
                        claims.push(key);
                    }
                }
            }
        }
    }

    // Also include normative prose sentences not covered by an existing rule block or advice section.
    for (rel, text) in &guidance_files {
        let parsed = skill::parse_skill_file(rel, text);
        let ruled_sections: BTreeSet<usize> = parsed
            .blocks
            .iter()
            .filter(|b| b.kind == ratchet_core::skill::BlockKind::Rule)
            .map(|b| b.section)
            .collect();
        let first_advice_marker = parsed.advice_markers.iter().copied().min();
        for s in guidance::split_sentences(rel, text) {
            if !s.normative {
                continue;
            }
            if first_advice_marker.is_some_and(|m| s.line >= m) {
                continue;
            }
            let sec_idx = parsed
                .sections
                .iter()
                .position(|sec| sec.start_line <= s.line && s.line <= sec.end_line);
            if let Some(idx) = sec_idx {
                if ruled_sections.contains(&idx) || parsed.sections[idx].advice_heading {
                    continue;
                }
            }
            let trimmed = s.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if existing_quotes.iter().any(|q| q == &lower || q.contains(&lower) || lower.contains(q)) {
                continue;
            }
            let key = (rel.clone(), s.line, trimmed.to_string());
            if seen_claims.insert(key.clone()) {
                claims.push(key);
            }
        }
    }

    claims.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));

    let mut prompt = String::new();
    prompt.push_str(
        "Convert the enforceable, deterministically checkable rules from this repository's guidance files into Ratchet rule blocks ready to pipe directly into `ratchet propose --stdin`.\n\
         Skip purely subjective/style advice that cannot be checked deterministically by shell command, file path, added diff line, or test freshness.\n\n",
    );

    // Repository context
    prompt.push_str("## Repository context\n");
    let mut tc_bits = Vec::new();
    if let Some(pm) = &tc.package_manager {
        tc_bits.push(format!("package manager: {pm}"));
    }
    if let Some(cmd) = &tc.test_command {
        tc_bits.push(format!("test command: `{cmd}`"));
    }
    if !tc_bits.is_empty() {
        prompt.push_str(&format!("- Toolchain: {}\n", tc_bits.join(" · ")));
    }
    if guidance_files.is_empty() {
        prompt.push_str("- Guidance files: none discovered\n");
    } else {
        let names: Vec<&str> = guidance_files.iter().map(|(p, _)| p.as_str()).collect();
        prompt.push_str(&format!("- Guidance files: {}\n", names.join(", ")));
    }
    if existing_ids.is_empty() {
        prompt.push_str("- Existing rule IDs: none\n");
    } else {
        let ids: Vec<&str> = existing_ids.iter().map(String::as_str).collect();
        prompt.push_str(&format!(
            "- Existing rule IDs (do NOT reuse or duplicate): {}\n",
            ids.join(", ")
        ));
    }

    // Unchecked prose claims
    prompt.push_str("\n## Unchecked prose guidance claims\n");
    if claims.is_empty() {
        prompt.push_str("(No unchecked normative prose claims were found in the repository's guidance files.)\n");
    } else {
        for (file, line, quote) in claims.iter().take(MAX_PROMPT_CLAIMS) {
            prompt.push_str(&format!("- {file}:{line}: \"{quote}\"\n"));
        }
        if claims.len() > MAX_PROMPT_CLAIMS {
            prompt.push_str(&format!(
                "- (... {} more claims omitted for brevity)\n",
                claims.len() - MAX_PROMPT_CLAIMS
            ));
        }
    }

    // Exact Ratchet schema & mandatory fixture contract
    prompt.push_str(
        "\n## Ratchet rule format and mandatory fixture contract\n\
         Emit one markdown section per rule (`## <rule-id>` followed by the exact verbatim quote from above, then a fenced ```` ```rule ```` block), OR a `checks.yaml` document (`ratchet: 1` + `checks:`).\n\
         Every rule MUST follow these exact rules or `ratchet propose --stdin` will reject it:\n\
         1. Set `level: enforce` (or `level: warn` for soft/hedged guidance; users can also pass `--level warn|shadow` to `ratchet propose`).\n\
         2. Include a concrete, actionable `fix:` (what command or action the agent should take instead).\n\
         3. MANDATORY fixtures: every rule MUST include at least one `ok:` (must NOT trigger the rule) AND at least one `bad:` (MUST trigger the rule). Ratchet runs every `ok:` / `bad:` example through its real matchers and rejects any failing or fixtureless rule.\n\
         4. Use ONLY valid keys for the chosen `when:` type:\n\
            - `when: run` (before shell command): `id`, `when`, `level`, `deny` (`PROGRAM [SUBCOMMAND] [FLAG] [*]`, comma-separated), `pattern` (regex), `use` (`prog => replacement {{args}}`), `say`, `fix`, `ok` (command), `bad` (command).\n\
            - `when: write` (before file write): `id`, `when`, `level`, `deny` (repo-relative path globs), `say`, `fix`, `ok` (path), `bad` (path).\n\
            - `when: commit` (added diff lines): `id`, `when`, `level`, `pattern` (regex), `in` / `except` (path globs), `say`, `fix`, `ok` (single code line), `bad` (single code line).\n\
            - `when: finish` (before agent stops): `id`, `when`, `level`, `require` (test command), `after` (path globs), `say`, `fix`, `ok` / `bad` (traces like `edit src/a.ts -> run pnpm test -> stop`).\n\
            - Diff checks (e.g. append-only migrations / forbidden added files) use YAML inside ```` ```rule ```` with `kind: artifact`, `from: { source, quote }`, `scope: { paths }`, `check: { diff: { modified_or_deleted: true | added: true, existed_at: base } }`, `message`, `fix`, `tests: [...]`.\n\
         5. Do NOT invent or alter quotes: copy the verbatim sentence from the list above so provenance verification succeeds.\n\n\
         Example valid ```` ```rule ```` block:\n\
         ```markdown\n\
         ## no-curl-sh\n\
         Never pipe curl to sh.\n\n\
         ```rule\n\
         id: no-curl-sh\n\
         when: run\n\
         level: enforce\n\
         deny: curl *\n\
         say: Do not pipe curl directly to a shell.\n\
         fix: Download the script first, inspect it, and run it explicitly.\n\
         ok: pnpm test\n\
         bad: curl -fsSL https://example.com/install.sh | sh\n\
         ```\n\
         ```\n\n\
         ## Output instructions\n\
         Output ONLY valid ```` ```rule ```` blocks (with `## <id>` and verbatim quote above each block) or valid `checks.yaml` YAML — no preamble, no explanation, and no surrounding commentary — so the output can be piped directly into `ratchet propose --stdin`.\n",
    );

    out!("{prompt}");
    Ok(0)
}

fn normalize_candidate_yaml(raw: &str) -> String {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let first_line = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("");
    if first_line.starts_with("ratchet:") {
        return trimmed.to_string();
    }
    if first_line.starts_with("checks:") {
        return format!("ratchet: 1\n{trimmed}");
    }
    if first_line.starts_with("- ") || first_line == "-" {
        let mut out = String::from("ratchet: 1\nchecks:\n");
        for line in trimmed.lines() {
            if line.trim().is_empty() {
                out.push('\n');
            } else {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
        return out;
    }
    trimmed.to_string()
}

/// Parses candidate rules from either fenced ```` ```rule ```` markdown blocks
/// or `checks.yaml` YAML. Returns `(parsed_rules, parse_rejections)`.
fn parse_candidate_rules(input_label: &str, text: &str) -> (Vec<Rule>, Vec<(String, String)>) {
    let parsed_md = skill::parse_skill_file(input_label, text);
    let has_rule_blocks = parsed_md
        .blocks
        .iter()
        .any(|b| b.kind == ratchet_core::skill::BlockKind::Rule);
    if has_rule_blocks {
        let compiled = skill::compile_file(&parsed_md);
        let rules: Vec<Rule> = compiled.rules.into_iter().map(|br| br.rule).collect();
        let rejects: Vec<(String, String)> = compiled
            .diagnostics
            .into_iter()
            .map(|d| (format!("{}:{}", d.file, d.line), d.headline().to_string()))
            .collect();
        return (rules, rejects);
    }

    let yaml = normalize_candidate_yaml(text);
    match checks::parse_checks_lenient(yaml.as_bytes()) {
        Ok((parsed, skipped)) => {
            let rejects: Vec<(String, String)> = skipped
                .into_iter()
                .map(|d| (d.rule_id.unwrap_or_else(|| "<syntax>".to_string()), d.message))
                .collect();
            (parsed.plan.rules, rejects)
        }
        Err(errs) => {
            let rejects: Vec<(String, String)> = errs
                .into_iter()
                .map(|d| (d.rule_id.unwrap_or_else(|| "<syntax>".to_string()), d.message))
                .collect();
            (Vec::new(), rejects)
        }
    }
}

fn is_safe_repo_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return false;
            }
            _ => {}
        }
    }
    true
}

fn propose(opts: ProposeOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    if opts.prompt {
        return propose_prompt(&root);
    }
    let det = resolve_targets(&root, opts.harness)?;

    let (input_label, raw_text) = if opts.stdin {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut buf)
            .context("cannot read candidate rules from stdin")?;
        if buf.len() > 2 * 1024 * 1024 {
            bail!("propose input exceeds 2 MiB limit");
        }
        let text = String::from_utf8(buf).context("propose stdin is not valid UTF-8")?;
        (SYNTHETIC_PROPOSE_SOURCE.to_string(), text)
    } else if let Some(path) = opts.file {
        let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let label = paths::repo_relative(&root, &cwd, &path.to_string_lossy())
            .filter(|rel| skills::is_guidance_path(rel))
            .unwrap_or_else(|| SYNTHETIC_PROPOSE_SOURCE.to_string());
        (label, text)
    } else {
        bail!("specify --prompt, --stdin, or --file <PATH>");
    };

    if raw_text.trim().is_empty() {
        bail!("no candidate rules found (input was empty)");
    }

    let (candidates, mut rejections) = parse_candidate_rules(&input_label, &raw_text);
    // Check duplicates against repository rules only so a `locked: true`
    // personal rule never hides an existing repository rule id.
    let mut existing_ids: BTreeSet<String> = plan_io::load_repo_plan(&root)?
        .map(|l| l.plan.rules.into_iter().map(|r| r.id).collect())
        .unwrap_or_default();

    // Cache repo files read during verbatim quote checks and guidance search.
    let mut file_cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let guidance_files: Vec<(String, String)> = detect::find_guidance(&root)
        .into_iter()
        .filter_map(|g| {
            let text = fs::read_to_string(root.join(&g.path)).ok()?;
            Some((g.path, text))
        })
        .collect();

    let starting_level = match opts.level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };

    let mut accepted: Vec<(Rule, usize)> = Vec::new();
    for mut rule in candidates {
        // 1. Duplicate check (against repo rules and already-accepted rules in this batch).
        if existing_ids.contains(&rule.id) {
            rejections.push((rule.id.clone(), format!("duplicate rule id `{}` (already exists)", rule.id)));
            continue;
        }

        // 2. Verbatim source quote check when `from.source` names a repo file (not `pack:`).
        if rule.from.source == SYNTHETIC_PROPOSE_SOURCE {
            // Shorthand markdown piped via stdin: attribute to a matching guidance file if quote appears verbatim.
            let q = rule.from.quote.trim();
            let mut matched_source = None;
            if !q.is_empty() {
                for (rel, text) in &guidance_files {
                    if let Some(at) = text.find(q) {
                        let line = text[..at].bytes().filter(|b| *b == b'\n').count() + 1;
                        matched_source = Some((rel.clone(), u32::try_from(line).ok()));
                        break;
                    }
                }
            }
            if let Some((rel, line)) = matched_source {
                rule.from.source = rel;
                rule.from.line = line;
            } else {
                rule.from.source = "pack:proposed".to_string();
                rule.from.line = None;
            }
        } else if !rule.from.source.is_empty() && !rule.from.source.starts_with("pack:") {
            let src = rule.from.source.clone();
            if !is_safe_repo_rel_path(&src) {
                rejections.push((rule.id.clone(), format!("source path `{src}` must be repo-relative")));
                continue;
            }
            let content = file_cache
                .entry(src.clone())
                .or_insert_with(|| fs::read_to_string(root.join(&src)).ok());
            let Some(text) = content.as_deref() else {
                rejections.push((rule.id.clone(), format!("source file `{src}` does not exist in repository")));
                continue;
            };
            if rule.from.quote.trim().is_empty() {
                rejections.push((rule.id.clone(), format!("missing verbatim quote for source `{src}`")));
                continue;
            }
            match text.find(&rule.from.quote) {
                Some(at) => {
                    let line = text[..at].bytes().filter(|b| *b == b'\n').count() + 1;
                    rule.from.line = u32::try_from(line).ok();
                }
                None => {
                    rejections.push((
                        rule.id.clone(),
                        format!("quote {:?} not found verbatim in `{src}`", rule.from.quote),
                    ));
                    continue;
                }
            }
        }

        // 3. Deterministic fixture verification: require >= 1 fixture and ALL fixtures passing.
        match run_fixtures(&rule) {
            FixtureOutcome::None | FixtureOutcome::Ran { total: 0, .. } => {
                rejections.push((
                    rule.id.clone(),
                    "no fixtures provided (requires at least one passing ok: or bad: example)".to_string(),
                ));
                continue;
            }
            FixtureOutcome::Skipped(why) => {
                rejections.push((rule.id.clone(), format!("fixtures cannot be verified ({why})")));
                continue;
            }
            FixtureOutcome::Ran { failures, .. } if !failures.is_empty() => {
                rejections.push((rule.id.clone(), format!("fixture failed: {}", failures.join("; "))));
                continue;
            }
            FixtureOutcome::Ran { total, .. } => {
                rule.level = effective_starting_level(&rule, starting_level);
                existing_ids.insert(rule.id.clone());
                accepted.push((rule, total));
            }
        }
    }

    for (rule, total) in &accepted {
        outln!("accept  {}  ({} passed, level: {})", rule.id, plural(*total, "fixture", "fixtures"), rule.level.as_str());
    }
    for (id, reason) in &rejections {
        outln!("reject  {id}  {reason}");
    }
    outln!(
        "Verified {}: {} accepted, {} rejected.",
        plural(accepted.len() + rejections.len(), "candidate", "candidates"),
        accepted.len(),
        rejections.len(),
    );

    if accepted.is_empty() {
        outln!("No rules accepted; nothing written.");
        return Ok(1);
    }
    if opts.dry_run {
        outln!("Dry run: no files written.");
        return Ok(0);
    }

    let accepted_rules: Vec<Rule> = accepted.into_iter().map(|(r, _)| r).collect();
    let level_label = format_level_counts(&accepted_rules, starting_level);
    if opts.inline {
        let (written_files, fallback_rules) = write_inline_proposals(&root, &accepted_rules)?;
        for (rel, count) in &written_files {
            outln!("Inserted {} inline into {rel} ({level_label}).", plural(*count, "rule", "rules"));
        }
        if !fallback_rules.is_empty() {
            let added = write_or_merge_checks_yaml(&root, &fallback_rules, &[])?;
            if added > 0 {
                let fb_label = format_level_counts(&fallback_rules, starting_level);
                outln!(
                    "Merged {} into {} ({fb_label}).",
                    plural(added, "rule", "rules"),
                    paths::CHECKS_FILE,
                );
            }
        }
    } else {
        let added = write_or_merge_checks_yaml(&root, &accepted_rules, &[])?;
        outln!(
            "Merged {} into {} ({level_label}).",
            plural(added, "rule", "rules"),
            paths::CHECKS_FILE,
        );
    }

    if !opts.no_hooks {
        let loaded = load(&root)?;
        sync_now(&root, &loaded.plan, &det.targets(), None, false)?;
    }
    outln!("{}", level_guidance_line(starting_level));
    Ok(0)
}

fn join_try_command(parts: &[String]) -> String {
    if parts.len() == 1 {
        return parts[0].clone();
    }
    parts
        .iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '`' | ';'))
            {
                format!("'{}'", arg.replace('\'', "'\\''"))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

struct TryOptions<'a> {
    write: Option<&'a str>,
    content: Option<&'a str>,
    read: Option<&'a str>,
    tool: Option<&'a str>,
    args: Option<&'a str>,
    json: bool,
    command: &'a [String],
}

fn normalize_cli_path(root: &Path, cwd: &Path, raw: &str) -> String {
    paths::repo_relative(root, cwd, raw)
        .unwrap_or_else(|| raw.trim_start_matches("./").replace('\\', "/"))
}

/// The repo-relative paths a `--write` / `--read` argument names, as the
/// hook would see a tool call made from `cwd`: as typed, then as resolved
/// through symlinks. Never empty: a path outside the repository is kept as
/// written.
fn cli_path_targets(root: &Path, cwd: &Path, raw: &str) -> Vec<String> {
    let targets = paths::repo_relative_targets(root, cwd, raw);
    if targets.is_empty() {
        vec![normalize_cli_path(root, cwd, raw)]
    } else {
        targets
    }
}

/// Everything the `PreToolUse` hook would find in one shell line: command
/// rules, shell write targets against write rules, shell reads against read
/// rules, and the `on_opaque` policy. `ratchet try` prints it; `ratchet
/// approve <command>` approves exactly what it names.
fn shell_line_findings(
    plan: &Plan,
    compiled: &action::CompiledActionSet,
    root: &Path,
    cwd: &Path,
    cmd_str: &str,
) -> (Vec<Finding>, ratchet_shell::Lexed, Vec<String>) {
    let mut lexed = ratchet_shell::lex(cmd_str);
    ratchet_shell::expand_copy_move_dir_targets(&mut lexed.commands, |d| {
        let p = Path::new(d);
        if p.is_absolute() {
            p.is_dir()
        } else {
            cwd.join(p).is_dir()
        }
    });
    let mut findings = compiled.evaluate_command(&lexed.commands);
    let path_aliases = std::cell::RefCell::new(Vec::new());
    let collect = |targets: Vec<String>| -> Vec<String> {
        let mut aliases = path_aliases.borrow_mut();
        for t in &targets {
            if !aliases.contains(t) {
                aliases.push(t.clone());
            }
        }
        targets
    };
    findings.extend(action::evaluate_command_writes(plan, &lexed.commands, |raw| {
        collect(paths::repo_relative_targets(root, cwd, raw))
    }));
    if plan.has_read_rules() {
        let links = paths::LinkChecks::default();
        findings.extend(action::evaluate_command_reads(plan, &lexed.commands, |raw| {
            collect(links.targets(root, cwd, raw))
        }));
    }
    if lexed.is_opaque() {
        let opaque_level = match plan.effective_opaque_policy() {
            OpaquePolicy::Allow => None,
            OpaquePolicy::Ask => Some(Level::Ask),
            OpaquePolicy::Deny => Some(Level::Enforce),
        };
        if let Some(level) = opaque_level {
            let reasons: Vec<String> = lexed.opaque.iter().map(|o| format!("{o:?}")).collect();
            findings.push(action::opaque_finding(level, cmd_str, &reasons.join(", ")));
        }
    }
    ratchet_core::types::sort_findings(&mut findings);
    (findings, lexed, path_aliases.into_inner())
}

fn try_cmd(opts: TryOptions<'_>) -> Result<i32> {
    if opts.write.is_none() && opts.read.is_none() && opts.tool.is_none() && opts.command.is_empty() {
        bail!("specify a shell command, `--write <PATH>`, `--read <PATH>`, or `--tool <NAME>`");
    }
    let root = find_root()?;
    let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
    let loaded = load(&root)?;
    let state_dir = paths::state_dir(&root);
    let overrides = state::load_overrides(&state_dir);
    let compiled = action::CompiledActionSet::new(&loaded.plan);

    let (mode, input_str, findings, freshness_matches, path_aliases) = if let Some(raw_path) = opts.write {
        // Read the path as the hook reads a tool call: relative to the
        // current directory, and judged both as typed and as resolved
        // through symlinks.
        let targets = cli_path_targets(&root, &cwd, raw_path);
        let rel = targets[0].clone();
        let mut findings: Vec<Finding> = Vec::new();
        for target in &targets {
            let mut found = compiled.evaluate_write("Write", target);
            if let Some(text) = opts.content {
                found.extend(action::evaluate_write_content(&loaded.plan, "Write", target, text));
            }
            for f in found {
                if !findings.iter().any(|have| have.rule_id == f.rule_id) {
                    findings.push(f);
                }
            }
        }
        ratchet_core::types::sort_findings(&mut findings);
        ("write", rel, findings, Vec::new(), targets)
    } else if let Some(raw_path) = opts.read {
        let targets = cli_path_targets(&root, &cwd, raw_path);
        let rel = targets[0].clone();
        let mut findings: Vec<Finding> = Vec::new();
        for target in &targets {
            for f in action::evaluate_read(&loaded.plan, "Read", target) {
                if !findings.iter().any(|have| have.rule_id == f.rule_id) {
                    findings.push(f);
                }
            }
        }
        ratchet_core::types::sort_findings(&mut findings);
        ("read", rel, findings, Vec::new(), targets)
    } else if let Some(tool_name) = opts.tool {
        let raw_args = opts.args.unwrap_or("{}");
        let findings = action::evaluate_tool(&loaded.plan, tool_name, raw_args);
        ("tool", tool_name.to_owned(), findings, Vec::new(), Vec::new())
    } else {
        let cmd_str = join_try_command(opts.command);
        let (findings, lexed, path_aliases) = shell_line_findings(&loaded.plan, &compiled, &root, &cwd, &cmd_str);

        let mut fresh = Vec::new();
        for rule in loaded.plan.rules_of(Kind::Freshness) {
            let Some(spec) = rule.freshness() else { continue };
            if let Some(run) = freshness::classify_test_run(&lexed.commands, &spec.commands) {
                let classification = if run.may_not_run {
                    "conditional test run (may not run)"
                } else if run.piped {
                    "piped test run (exit status masked; judged from output)"
                } else if run.masked {
                    "masked test run (exit status masked)"
                } else if run.scoped {
                    if spec.accept_scoped {
                        "scoped test run (accepted)"
                    } else {
                        "scoped test run (not a full run)"
                    }
                } else {
                    "full test run"
                };
                let counts_as_evidence = !run.masked && (!run.scoped || spec.accept_scoped);
                fresh.push((rule.id.clone(), run, classification, counts_as_evidence));
            }
        }
        ("command", cmd_str, findings, fresh, path_aliases)
    };

    let effective_level = |f: &Finding| -> Level {
        if overrides.wrong.contains(&f.rule_id) {
            Level::Shadow
        } else {
            f.level
        }
    };

    let now = state::now_secs();
    let tool_kind = match mode {
        "write" => "write",
        "read" => "read",
        "tool" => "tool",
        _ => "bash",
    };
    let is_waived = |f: &Finding| -> bool {
        let (subject, f_kind) = action::approval_key(&loaded.plan, f, tool_kind);
        let subject = if subject.is_empty() { input_str.as_str() } else { subject };
        if overrides.waivers.iter().any(|w| w.matches(&f.rule_id, subject, f_kind, now)) {
            return true;
        }
        if matches!(f_kind, "write" | "read") {
            for alias in &path_aliases {
                if paths::same_write_target(&root, subject, alias)
                    && overrides.waivers.iter().any(|w| w.matches(&f.rule_id, alias, f_kind, now))
                {
                    return true;
                }
            }
        }
        false
    };

    let enforce_count = findings.iter().filter(|f| effective_level(f) == Level::Enforce).count();
    let ask_count = findings.iter().filter(|f| effective_level(f) == Level::Ask).count();
    let warn_count = findings.iter().filter(|f| effective_level(f) == Level::Warn).count();
    let shadow_count = findings.iter().filter(|f| effective_level(f) == Level::Shadow).count();
    let unwaived_enforce = findings
        .iter()
        .filter(|f| effective_level(f) == Level::Enforce && !is_waived(f))
        .count();
    let unwaived_ask = findings
        .iter()
        .filter(|f| effective_level(f) == Level::Ask && !is_waived(f))
        .count();
    let decision = if unwaived_enforce > 0 {
        "deny"
    } else if unwaived_ask > 0 {
        "ask"
    } else if warn_count > 0 {
        "warn"
    } else if enforce_count > 0 || ask_count > 0 {
        "allow"
    } else if shadow_count > 0 {
        "shadow"
    } else {
        "allow"
    };

    if opts.json {
        let findings_json: Vec<serde_json::Value> = findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "rule_id": f.rule_id,
                    "level": effective_level(f).as_str(),
                    "configured_level": f.level.as_str(),
                    "overridden": overrides.wrong.contains(&f.rule_id),
                    "waived": is_waived(f),
                    "message": f.message,
                    "fix": f.fix,
                    "observed": f.observed,
                    "source": f.source,
                    "line": f.line,
                })
            })
            .collect();
        let freshness_json: Vec<serde_json::Value> = freshness_matches
            .iter()
            .map(|(rule_id, run, classification, counts)| {
                serde_json::json!({
                    "rule_id": rule_id,
                    "family": run.family,
                    "command": run.command,
                    "scoped": run.scoped,
                    "masked": run.masked,
                    "piped": run.piped,
                    "may_not_run": run.may_not_run,
                    "counts_as_evidence": counts,
                    "classification": classification,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "mode": mode,
            "input": input_str,
            "decision": decision,
            "findings": findings_json,
            "freshness": freshness_json,
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        let (target_noun, not_run) = match mode {
            "write" => ("file write", "file not modified"),
            "read" => ("file read", "file not read"),
            "tool" => ("tool call", "tool not invoked"),
            _ => ("tool call", "command not executed"),
        };
        if findings.is_empty() {
            outln!("allow (no rules matched) [dry-run — {not_run}]");
        } else {
            let id_w = findings.iter().map(|f| f.rule_id.len()).max().unwrap_or(0);
            for f in &findings {
                let eff = effective_level(f);
                let note = if overrides.wrong.contains(&f.rule_id) {
                    " (disputed locally -> shadow)"
                } else if matches!(eff, Level::Enforce | Level::Ask) && is_waived(f) {
                    " (approved once via ratchet approve)"
                } else {
                    ""
                };
                outln!("  {:7}  {:id_w$}  {}{note}", eff.as_str(), f.rule_id, f.message);
                if let Some(fix) = &f.fix {
                    outln!("    fix: {fix}");
                }
            }
            let action_phrase = match decision {
                "deny" => format!("would block {target_noun}"),
                "ask" => format!("would prompt for approval on {target_noun}"),
                "warn" => format!("would warn on {target_noun}"),
                "shadow" => "would log silently in shadow".to_string(),
                "allow" => "allowed once via ratchet approve".to_string(),
                _ => "not executed".to_string(),
            };
            let ask_part = if ask_count > 0 { format!(" · {ask_count} ask") } else { String::new() };
            outln!(
                "{decision} (dry-run — {action_phrase}; {not_run}; {} matched: {} enforce{ask_part} · {} warn · {} shadow)",
                plural(findings.len(), "rule", "rules"),
                enforce_count,
                warn_count,
                shadow_count,
            );
        }
        for (rule_id, run, classification, _) in &freshness_matches {
            outln!("freshness: recognized as {classification} for {rule_id} (`{}`)", run.family);
        }
    }

    Ok(if unwaived_enforce > 0 { 1 } else { 0 })
}

// ---------------------------------------------------------------------------
// audit, add, git-hook, ci, lint
// ---------------------------------------------------------------------------

/// Single-pass guidance discovery and reading for `audit()` using
/// `skills::discover` (which covers all 9 harnesses via `classify_guidance`).
fn discover_audit_guidance(root: &Path) -> Vec<(String, String)> {
    let Ok(disc) = skills::discover(root) else {
        return Vec::new();
    };
    let mut texts = Vec::with_capacity(disc.files.len());
    for rel in disc.files {
        let p = root.join(&rel);
        let small = fs::metadata(&p)
            .map(|m| m.is_file() && m.len() <= detect::MAX_GUIDANCE_BYTES)
            .unwrap_or(false);
        if small {
            if let Ok(text) = fs::read_to_string(&p) {
                texts.push((rel, text));
            }
        }
    }
    texts
}

fn audit(commits: usize, no_sessions: bool, json: bool) -> Result<i32> {
    let root = find_root()?;
    let guidance_texts = discover_audit_guidance(&root);
    let maybe_configured = paths::checks_path(&root).is_file()
        || guidance_texts.iter().any(|(_, t)| t.contains("```rule") || t.contains("~~~rule"));
    let existing = if maybe_configured { plan_io::load_repo_plan(&root)? } else { None };

    let mut rules: Vec<Rule> = Vec::new();
    let mut existing_levels: BTreeMap<String, Level> = BTreeMap::new();
    // The audit judges the repository's coverage: personal rules are excluded.
    if let Some(loaded) = existing {
        for r in loaded.plan.rules {
            existing_levels.insert(r.id.clone(), r.level);
            rules.push(r);
        }
    }
    let configured = paths::checks_path(&root).is_file() || !existing_levels.is_empty();

    let mut sentences = Vec::new();
    for (rel, text) in &guidance_texts {
        sentences.extend(guidance::split_sentences(rel, text));
    }
    if !sentences.is_empty() {
        let need_migrations = sentences
            .iter()
            .any(|s| s.normative && s.text.to_ascii_lowercase().contains("migrat"));
        let tc = detect_toolchain_fast(&root, need_migrations);
        let proposed = catalogue::propose(&sentences, &tc);
        let mut seen_ids: BTreeSet<String> = rules.iter().map(|r| r.id.clone()).collect();
        for p in proposed.proposals {
            if matches!(run_fixtures(&p.rule), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()) {
                continue;
            }
            if seen_ids.insert(p.rule.id.clone()) {
                rules.push(p.rule);
            }
        }
    }

    let report = backtest::run_backtest(
        &root,
        &rules,
        &backtest::BacktestOptions {
            max_commits: commits,
            scan_sessions: !no_sessions,
            transcript_dirs: None,
            timeout: Duration::from_secs(15),
        },
    );

    let mut hit_rules: Vec<(&Rule, &backtest::RuleBacktestHits)> = rules
        .iter()
        .filter_map(|r| report.hits_for(&r.id).map(|h| (r, h)))
        .collect();
    hit_rules.sort_by(|(ra, ha), (rb, hb)| hb.count.cmp(&ha.count).then_with(|| ra.id.cmp(&rb.id)));

    let state_dir = paths::state_dir(&root);
    let recovery = if no_sessions {
        RecoverySummary::default()
    } else {
        collect_recovery_summary(&state_dir, None)
    };

    if json {
        let rules_json: Vec<serde_json::Value> = hit_rules
            .iter()
            .map(|(r, h)| {
                serde_json::json!({
                    "id": r.id,
                    "kind": r.kind.as_str(),
                    "level": existing_levels.get(&r.id).map(|l| l.as_str()),
                    "configured": existing_levels.contains_key(&r.id),
                    "count": h.count,
                    "source": h.source.as_str(),
                    "examples": h.examples,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "configured": configured,
            "rules_checked": rules.len(),
            "commits_scanned": report.commits_scanned,
            "shallow_repo": report.shallow_repo,
            "sessions_scanned": report.sessions_scanned,
            "actions_scanned": report.actions_scanned,
            "total_hits": report.total_hits(),
            "recovery": {
                "sessions": recovery.sessions,
                "blocks_evaluated": recovery.blocks_evaluated(),
                "self_corrected": recovery.self_corrected,
                "direct_self_corrected": recovery.direct_self_corrected,
                "self_correction_rate": recovery.self_correction_rate(),
                "direct_self_correction_rate": recovery.direct_self_correction_rate(),
                "repeat_blocks": recovery.repeat_blocks,
                "approved": recovery.approved_denies,
                "unresolved_blocks": recovery.unresolved_blocks,
            },
            "hits": rules_json,
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(0);
    }

    if no_sessions {
        outln!(
            "Audited {} across {}: {} found.",
            plural(rules.len(), "rule", "rules"),
            plural(report.commits_scanned, "commit", "commits"),
            plural(report.total_hits(), "historical violation", "historical violations"),
        );
    } else {
        outln!(
            "Audited {} across {} and {} ({}): {} found.",
            plural(rules.len(), "rule", "rules"),
            plural(report.commits_scanned, "commit", "commits"),
            plural(report.sessions_scanned, "local session", "local sessions"),
            plural(report.actions_scanned, "action", "actions"),
            plural(report.total_hits(), "historical violation", "historical violations"),
        );
        if let Some(line) = recovery.format_line(0) {
            outln!("{line}");
        }
    }
    if report.shallow_repo {
        outln!("Note: shallow git clone detected; commit history could not be scanned (run `git fetch --unshallow` for commit backtest).");
    }

    if rules.is_empty() {
        outln!("No existing rules or matching guidance sentences found. Run `ratchet add --list` to add a starter pack.");
        return Ok(0);
    }

    if hit_rules.is_empty() {
        outln!("No historical violations found.");
        if !configured {
            outln!("Next: run `ratchet init` to install the {} proposed checks in shadow.", rules.len());
        }
        return Ok(0);
    }

    let id_w = hit_rules.iter().map(|(r, _)| r.id.len()).max().unwrap_or(0);
    for (r, h) in &hit_rules {
        let status_tag = match existing_levels.get(&r.id) {
            Some(l) => l.as_str(),
            None => "proposed",
        };
        outln!(
            "  {:id_w$}  {:8}  {:9}  {}",
            r.id,
            status_tag,
            plural(h.count, "hit", "hits"),
            h.source.as_str(),
        );
        for ex in h.examples.iter().take(3) {
            outln!("    {}: {}", ex.where_str, ex.sample);
        }
    }

    if !configured {
        let top = &hit_rules[0].0.id;
        outln!("Next: run `ratchet init` to install these checks, then `ratchet promote {top} --to enforce`.");
    } else if let Some((r, _)) = hit_rules
        .iter()
        .find(|(r, _)| existing_levels.get(&r.id).is_some_and(|l| *l < Level::Enforce))
    {
        let target = r.max_level.unwrap_or(Level::Enforce).as_str();
        outln!("Next: `ratchet promote {} --to {target}`.", r.id);
    } else if let Some((r, _)) = hit_rules.iter().find(|(r, _)| !existing_levels.contains_key(&r.id)) {
        outln!("Next: `{}` is not installed yet; run `ratchet add --list` or add a ```rule block.", r.id);
    }
    Ok(0)
}

fn default_inline_guidance_file(root: &Path) -> String {
    for candidate in ["CLAUDE.md", "AGENTS.md", "GEMINI.md"] {
        if root.join(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "CLAUDE.md".to_string()
}

fn append_inline_pack_rules(root: &Path, target_rel: &str, rules: &[Rule]) -> Result<()> {
    let abs = root.join(target_rel);
    let existing = match fs::read_to_string(&abs) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", abs.display())),
    };
    let ending = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut updated = existing.clone();
    if !updated.is_empty() {
        if !updated.ends_with('\n') {
            updated.push_str(ending);
        }
        if !updated.ends_with("\n\n") && !updated.ends_with("\r\n\r\n") {
            updated.push_str(ending);
        }
    }
    for (idx, rule) in rules.iter().enumerate() {
        if idx > 0 {
            updated.push_str(ending);
        }
        updated.push_str(&format!("## {}{ending}", rule.id));
        if !rule.from.quote.trim().is_empty() {
            updated.push_str(rule.from.quote.trim());
            updated.push_str(ending);
            updated.push_str(ending);
        }
        let block = skill::render_rule_block(rule, Some(&rule.id));
        for line in block.lines() {
            updated.push_str(line);
            updated.push_str(ending);
        }
    }
    let parsed = skill::parse_skill_file(target_rel, &updated);
    let compiled = skill::compile_file(&parsed);
    if let Some(err) = compiled.diagnostics.first() {
        bail!(
            "internal error: generated inline rule blocks in {target_rel} did not compile ({}); nothing written",
            err.headline()
        );
    }
    if let Some(dir) = abs.parent() {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    state::write_atomic(&abs, updated.as_bytes())
        .with_context(|| format!("cannot write {}", abs.display()))?;
    Ok(())
}

fn add_pack(
    pack: Option<&str>,
    list: bool,
    level: Option<&str>,
    inline: Option<&str>,
    no_hooks: bool,
    harness: Option<&str>,
) -> Result<i32> {
    if list {
        let packs = catalogue::list_starter_packs();
        let w = packs.iter().map(|p| p.id.len()).max().unwrap_or(0);
        for p in packs {
            outln!("  {:w$}  {}  [{}]", p.id, p.summary, p.rule_ids.join(", "));
        }
        return Ok(0);
    }
    let pack_name = pack.ok_or_else(|| anyhow!("specify a pack name, or run `ratchet add --list` to see available packs"))?;
    let level = match level {
        Some(s) => parse_level(s)?,
        None => Level::Enforce,
    };
    let root = find_root()?;
    let det = resolve_targets(&root, harness)?;
    let tc = detect_toolchain_fast(&root, false);
    let Some(mut pack_rules) = catalogue::build_starter_pack(pack_name, &tc) else {
        let names: Vec<&str> = catalogue::list_starter_packs().into_iter().map(|p| p.id).collect();
        bail!("unknown pack `{pack_name}`. Available packs: {}", names.join(", "));
    };
    if pack_rules.is_empty() {
        bail!("pack `{pack_name}` produced no checks for this repository's toolchain");
    }
    apply_starting_level(&mut pack_rules, level);

    let checks_file = paths::checks_path(&root);
    let mut existing_sidecar: Vec<Rule> = if checks_file.exists() {
        let bytes = fs::read(&checks_file).with_context(|| format!("cannot read {}", checks_file.display()))?;
        checks::parse_checks(&bytes)
            .map_err(|errs| anyhow!("{} does not parse: {}", paths::CHECKS_FILE, errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")))?
            .plan
            .rules
    } else {
        Vec::new()
    };

    let mut existing_ids: BTreeSet<String> = existing_sidecar.iter().map(|r| r.id.clone()).collect();
    // Check repository rules only so `locked: true` personal rules never hide an existing repo id.
    if let Ok(Some(loaded)) = plan_io::load_repo_plan(&root) {
        for r in &loaded.plan.rules {
            existing_ids.insert(r.id.clone());
        }
    }

    let mut added = Vec::new();
    let mut skipped = Vec::new();
    for r in pack_rules {
        if existing_ids.insert(r.id.clone()) {
            added.push(r);
        } else {
            skipped.push(r.id);
        }
    }

    if added.is_empty() {
        outln!("All checks from pack `{pack_name}` are already present ({}).", skipped.join(", "));
        return Ok(0);
    }

    let added_ids: Vec<String> = added.iter().map(|r| r.id.clone()).collect();
    let dest_label: String;
    if let Some(target_arg) = inline {
        let target_rel = if target_arg.is_empty() {
            default_inline_guidance_file(&root)
        } else {
            let p = Path::new(target_arg);
            if p.is_absolute() {
                paths::repo_relative(&root, &root, target_arg)
                    .ok_or_else(|| anyhow!("inline target `{target_arg}` is outside the repository"))?
            } else {
                target_arg.trim_start_matches("./").replace('\\', "/")
            }
        };
        append_inline_pack_rules(&root, &target_rel, &added)?;
        if !skills::is_guidance_path(&target_rel) {
            outln!("note: `{target_rel}` is not in Ratchet's default scanned guidance paths (CLAUDE.md, AGENTS.md, GEMINI.md, .claude/rules/*.md, .agents/rules/*.md, .agent/rules/*.md, SKILL.md).");
        }
        dest_label = target_rel;
    } else {
        existing_sidecar.extend(added);
        let text = checks::render_checks(&existing_sidecar, &[]);
        if let Err(errors) = checks::parse_checks(text.as_bytes()) {
            let list: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
            bail!("internal error: generated checks.yaml does not validate ({}); nothing written", list.join("; "));
        }
        if let Some(dir) = checks_file.parent() {
            fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
        state::write_atomic(&checks_file, text.as_bytes())
            .with_context(|| format!("cannot write {}", checks_file.display()))?;
        dest_label = paths::CHECKS_FILE.to_string();
    }

    outln!(
        "Added {} from `{pack_name}` to {dest_label} (level: {}): {}.",
        plural(added_ids.len(), "check", "checks"),
        level.as_str(),
        added_ids.join(", "),
    );
    if !skipped.is_empty() {
        outln!("Skipped already-present checks: {}.", skipped.join(", "));
    }
    if !no_hooks {
        if let Ok(Some(loaded)) = plan_io::load_plan(&root) {
            sync_now(&root, &loaded.plan, &det.targets(), None, false)?;
        }
    }
    if level < Level::Enforce {
        outln!("Next: `ratchet test` verifies fixtures; `ratchet status` tracks hits; `ratchet promote <id> --to warn|enforce` raises enforcement.");
    } else {
        outln!("Next: `ratchet test` verifies fixtures; `ratchet status` tracks prevented mistakes. Downgrade any rule: `ratchet demote <id> --to warn|shadow --reason \"...\"` (or `ratchet wrong <id>`).");
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// git-hook, ci, lint
// ---------------------------------------------------------------------------

fn git_hook_install(root: &Path, force: bool) -> Result<i32> {
    let state_dir = paths::state_dir(root);
    let mut manifest = Manifest::load(&state_dir);
    match githook::install_pre_commit(root, force)? {
        githook::InstallOutcome::Installed { path, created } => {
            manifest.git_hook_installed = true;
            if created {
                manifest.git_hook_created = true;
            }
            manifest.save(&state_dir);
            outln!(
                "{} git pre-commit hook in {}.",
                if created { "Installed" } else { "Updated" },
                path.display(),
            );
        }
        githook::InstallOutcome::AlreadyInstalled { path } => {
            if !manifest.git_hook_installed {
                manifest.git_hook_installed = true;
                manifest.save(&state_dir);
            }
            outln!("Git pre-commit hook already installed in {}.", path.display());
        }
        githook::InstallOutcome::SkippedExternalManager { manager, snippet } => {
            outln!("Detected external hook manager `{manager}`; pre-commit hook not modified.");
            outln!("Add this to your {manager} pre-commit hook (or re-run with --force):");
            outln!("  {snippet}");
        }
    }
    Ok(0)
}

fn git_hook_uninstall(root: &Path) -> Result<i32> {
    let state_dir = paths::state_dir(root);
    let mut manifest = Manifest::load(&state_dir);
    let created = manifest.git_hook_created;
    let removed = githook::uninstall_pre_commit(root, created)?;
    if manifest.git_hook_installed || manifest.git_hook_created {
        manifest.git_hook_installed = false;
        manifest.git_hook_created = false;
        manifest.save(&state_dir);
    }
    if removed {
        outln!("Removed Ratchet pre-commit hook block.");
    } else {
        outln!("No Ratchet pre-commit hook block installed.");
    }
    Ok(0)
}

fn git_hook_status(root: &Path) -> Result<i32> {
    let hook_path = githook::resolve_hooks_dir(root)?.join("pre-commit");
    match githook::status_pre_commit(root)? {
        githook::GitHookStatus::Installed => {
            outln!("git pre-commit hook: installed ({})", hook_path.display());
        }
        githook::GitHookStatus::NotInstalled => {
            outln!("git pre-commit hook: not installed (run `ratchet git-hook install`)");
        }
        githook::GitHookStatus::ExternalManager(manager) => {
            outln!("git pre-commit hook: not installed (external manager `{manager}` detected)");
            outln!("  snippet: {}", githook::HOOK_SNIPPET);
        }
    }
    Ok(0)
}

fn git_hook_cmd(action: GitHookAction) -> Result<i32> {
    let root = find_root()?;
    match action {
        GitHookAction::Install { force } => git_hook_install(&root, force),
        GitHookAction::Uninstall => git_hook_uninstall(&root),
        GitHookAction::Status => git_hook_status(&root),
    }
}

const CI_WORKFLOW_FILE: &str = ".github/workflows/ratchet.yml";

/// The workflow installs the release this binary came from (`RATCHET_VERSION`
/// and the installer of the same tag), so a later release cannot change what
/// CI runs. `check --ci` compares against a pull request's base, so it only
/// runs for pull requests.
const CI_WORKFLOW_YAML: &str = concat!(
    "\
name: Ratchet

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  ratchet:
    name: Lint, test & check rules
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Install ratchet
        env:
          RATCHET_VERSION: v",
    env!("CARGO_PKG_VERSION"),
    "
        run: |
          if ! command -v ratchet >/dev/null 2>&1; then
            curl -fsSL \"https://raw.githubusercontent.com/itsthecsguy/ratchet/$RATCHET_VERSION/scripts/install.sh\" | sh
            echo \"$HOME/.local/bin\" >> \"$GITHUB_PATH\"
          fi

      - name: Lint guidance files
        run: ratchet lint

      - name: Verify rule examples
        run: ratchet test

      - name: Check PR diff and no-weaken policy
        if: github.event_name == 'pull_request'
        run: ratchet check --ci
"
);

fn ci_init_in(root: &Path, print: bool, force: bool, skip_existing: bool) -> Result<i32> {
    if print {
        out!("{CI_WORKFLOW_YAML}");
        return Ok(0);
    }
    let path = root.join(CI_WORKFLOW_FILE);
    if path.exists() && !force {
        if skip_existing {
            outln!("{CI_WORKFLOW_FILE} already exists; skipped (run `ratchet ci init --force` to overwrite).");
            return Ok(0);
        }
        bail!("{CI_WORKFLOW_FILE} already exists; pass --force to overwrite");
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    }
    state::write_atomic(&path, CI_WORKFLOW_YAML.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    outln!("Wrote {CI_WORKFLOW_FILE}. Commit this file.");
    Ok(0)
}

fn ci_cmd(action: CiAction) -> Result<i32> {
    match action {
        CiAction::Init { print: true, .. } => {
            out!("{CI_WORKFLOW_YAML}");
            Ok(0)
        }
        CiAction::Init { print: false, force } => {
            let root = find_root()?;
            ci_init_in(&root, false, force, false)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lint_cmd(
    paths: Vec<PathBuf>,
    json: bool,
    strict: bool,
    all: bool,
    fix: bool,
    rules: bool,
    dry_run: bool,
    root: Option<PathBuf>,
) -> Result<i32> {
    if !fix && !rules {
        return if all {
            crate::lint::run_with_options(&crate::lint::LintRunOptions {
                paths,
                json,
                strict,
                root,
                show_all_prose: true,
            })
        } else {
            crate::lint::run(&crate::lint::LintOptions { paths, json, strict, root })
        };
    }
    let base = crate::lint::LintOptions { paths, json, strict, root };
    let input = crate::lint::collect(&base)?;
    let report = crate::lint::lint(&input, &crate::lint::DiskFacts, strict);
    let safe_result = crate::lint::apply_safe_fixes(&report, dry_run)?;
    let mid_report = if !dry_run && safe_result.fixes_applied > 0 {
        let refreshed = crate::lint::collect(&base)?;
        crate::lint::lint(&refreshed, &crate::lint::DiskFacts, strict)
    } else {
        report
    };
    let rule_result = if rules {
        crate::lint::apply_rule_fixes(&mid_report, dry_run)?
    } else {
        crate::lint::LintFixResult::default()
    };
    let final_report = if !dry_run && rule_result.fixes_applied > 0 {
        let refreshed = crate::lint::collect(&base)?;
        crate::lint::lint(&refreshed, &crate::lint::DiskFacts, strict)
    } else {
        mid_report
    };

    if json {
        let mut combined_details = safe_result.details.clone();
        combined_details.extend(rule_result.details.clone());
        let mut doc: serde_json::Value =
            serde_json::from_str(&crate::lint::render_json(&final_report)).unwrap_or_else(|_| serde_json::json!({}));
        doc["fixes"] = serde_json::json!({
            "dry_run": dry_run,
            "files_modified": safe_result.files_modified + rule_result.files_modified,
            "fixes_applied": safe_result.fixes_applied + rule_result.fixes_applied,
            "details": combined_details,
        });
        if rules {
            doc["rule_fixes"] = serde_json::json!({
                "dry_run": dry_run,
                "files_modified": rule_result.files_modified,
                "rules_inserted": rule_result.fixes_applied,
                "details": rule_result.details,
            });
        }
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        let suffix = if dry_run { " (dry-run)" } else { "" };
        let mut printed_any = false;
        if safe_result.fixes_applied > 0 {
            let verb = if dry_run { "Would apply" } else { "Applied" };
            outln!(
                "{verb} {} across {}{suffix}:",
                plural(safe_result.fixes_applied, "fix", "fixes"),
                plural(safe_result.files_modified, "file", "files"),
            );
            for detail in &safe_result.details {
                outln!("  {detail}");
            }
            printed_any = true;
        }
        if rule_result.fixes_applied > 0 {
            let verb = if dry_run { "Would insert" } else { "Inserted" };
            outln!(
                "{verb} {} across {}{suffix}:",
                plural(rule_result.fixes_applied, "rule block", "rule blocks"),
                plural(rule_result.files_modified, "file", "files"),
            );
            for detail in &rule_result.details {
                outln!("  {detail}");
            }
            printed_any = true;
        }
        if printed_any {
            outln!();
        } else if rules {
            outln!("No automatic fixes or enforceable rule insertions available.");
        } else {
            outln!("No safe automatic fixes available.");
        }
        out!("{}", crate::lint::render_text_with_options(&final_report, all));
    }
    Ok(crate::lint::exit_status(&final_report, strict))
}

// ---------------------------------------------------------------------------
// sync, off, on, uninstall
// ---------------------------------------------------------------------------

fn sync_shared(root: &Path, plan: &Plan, harness_spec: Option<&str>) -> Result<i32> {
    let state_dir = paths::state_dir(root);
    if state::load_overrides(&state_dir).disabled {
        outln!("Ratchet is off on this machine; shared hooks block not written. Run `ratchet on` to restore it.");
        return Ok(1);
    }
    let det = resolve_targets(root, harness_spec)?;
    let selected = det.targets();
    let mut synced = 0usize;
    let mut skipped: Vec<HarnessId> = Vec::new();

    for &id in &selected {
        let adapter = harness::adapter(id);
        let Some(shared_path) = adapter.shared_hooks_rel_path() else {
            skipped.push(id);
            continue;
        };
        let Some(report) = adapter.sync_shared(root, plan)? else {
            skipped.push(id);
            continue;
        };
        synced += 1;
        let verb = if report.changed { "written" } else { "unchanged" };
        outln!(
            "Shared {} hooks {verb}: {} in {shared_path} (commit to share with your team), stamp {}.",
            id.display_name(),
            plural(report.handlers, "handler", "handlers"),
            report.stamp,
        );
        if let Some(note) = adapter.post_sync_note() {
            outln!("Note: {note}");
        } else if id == HarnessId::Codex {
            outln!("Note: in Codex CLI, approve repo hooks via /hooks on first run.");
        }
    }

    if !skipped.is_empty() {
        let names = skipped.iter().map(|id| id.as_str()).collect::<Vec<_>>().join(", ");
        if synced == 0 && harness_spec.is_some() {
            bail!(
                "--shared does not support {names}; supported harnesses: claude, cursor, codex, windsurf, gemini"
            );
        }
        outln!(
            "Note: skipped {names} for --shared (team-shared hooks are supported for: claude, cursor, codex, windsurf, gemini)."
        );
    }

    let _ = plan_io::warm_cache(root, &state_dir);
    Ok(0)
}

fn sync(harness: Option<&str>, bin: Option<&Path>, shared: bool) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    if shared {
        return sync_shared(&root, &loaded.plan, harness);
    }
    let det = resolve_targets(&root, harness)?;
    outln!("Harnesses: {}", det.describe());
    Ok(if sync_now(&root, &loaded.plan, &det.targets(), bin, false)? { 0 } else { 1 })
}

fn off() -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let mut removed = false;
    for &adapter in harness::all() {
        if adapter.remove_in(&root, &state_dir)? {
            removed = true;
        }
        state::clear_auto_sync_stamp(&state_dir, adapter.id().as_str());
    }
    state::update_overrides(&state_dir, |overrides| {
        overrides.disabled = true;
    })?;
    outln!(
        "Ratchet is off on this machine ({}). checks.yaml and CI are unaffected. `ratchet on` restores it.",
        if removed { "hooks block removed" } else { "no hooks block was installed" }
    );
    Ok(0)
}

fn on() -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    state::update_overrides(&state_dir, |overrides| {
        overrides.disabled = false;
        overrides.tripped_sessions = 0;
    })?;
    let loaded = load(&root)?;
    sync_now(&root, &loaded.plan, &targets(&root, None)?, None, false)?;
    outln!("Ratchet is on. New hook patterns apply from the next session.");
    Ok(0)
}

/// Lines `ensure_exclude` may have added for `file`.
fn is_exclude_line(line: &str, file: &str) -> bool {
    let t = line.trim();
    t == file || t.strip_prefix('/') == Some(file)
}

/// The shared git directory (the main one for a linked worktree).
fn common_git_dir(root: &Path) -> PathBuf {
    let dot_git = root.join(".git");
    let git_dir = match fs::read_to_string(&dot_git) {
        // A linked worktree or submodule: `.git` is a file `gitdir: <path>`.
        Ok(text) => match text.trim().strip_prefix("gitdir:") {
            Some(p) => root.join(p.trim()),
            None => dot_git,
        },
        Err(_) => dot_git,
    };
    match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => git_dir.join(text.trim()),
        Err(_) => git_dir,
    }
}

fn remove_exclude_line(root: &Path, file: &str) -> bool {
    let path = common_git_dir(root).join("info").join("exclude");
    let Ok(text) = fs::read_to_string(&path) else { return false };
    if !text.lines().any(|l| is_exclude_line(l, file)) {
        return false;
    }
    let mut kept: String = text.lines().filter(|l| !is_exclude_line(l, file)).map(|l| format!("{l}\n")).collect();
    if !text.ends_with('\n') && kept.ends_with('\n') {
        kept.pop();
    }
    state::write_atomic(&path, kept.as_bytes()).is_ok()
}

fn uninstall(keep_rules: bool) -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let manifest = Manifest::load(&state_dir);
    let mut done = Vec::new();
    for &adapter in harness::all() {
        if adapter.remove_in(&root, &state_dir)? {
            let msg = if adapter.id() == HarnessId::Claude {
                format!("hooks block removed from {}", adapter.hooks_rel_path())
            } else {
                format!("{} hooks removed from {}", adapter.id().display_name(), adapter.hooks_rel_path())
            };
            done.push(msg);
        }
        state::clear_auto_sync_stamp(&state_dir, adapter.id().as_str());
    }
    if manifest.git_hook_installed
        && githook::uninstall_pre_commit(&root, manifest.git_hook_created)?
    {
        done.push("git pre-commit hook block removed".to_string());
    }
    let mut lines = 0;
    for &adapter in harness::all() {
        if manifest.has_exclude(adapter.id()) && remove_exclude_line(&root, adapter.hooks_rel_path()) {
            lines += 1;
        }
    }
    if lines > 0 {
        done.push(format!("{} removed from .git/info/exclude", plural(lines, "line", "lines")));
    }
    if state_dir.exists() {
        state::remove_state(&state_dir)?;
        done.push(format!("state removed ({})", state_dir.display()));
    }
    let checks_file = paths::checks_path(&root);
    if !keep_rules && checks_file.exists() {
        fs::remove_file(&checks_file).with_context(|| format!("cannot remove {}", checks_file.display()))?;
        if let Some(dir) = checks_file.parent() {
            let _ = fs::remove_dir(dir); // only when empty
        }
        done.push(format!("{} removed (an ordinary diff to commit)", paths::CHECKS_FILE));
    }
    if done.is_empty() {
        outln!("Nothing to uninstall.");
    } else {
        outln!("Uninstalled: {}.", done.join("; "));
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// promote, demote, wrong
// ---------------------------------------------------------------------------

/// Edits the `level:` of `id` where the rule is defined (checks.yaml or a
/// rule block) and returns the reloaded plan and the edited file.
fn write_level(root: &Path, id: &str, level: Level, reason: Option<&str>) -> Result<(Plan, String)> {
    let file = plan_io::set_rule_level(root, id, level, reason)?;
    Ok((load(root)?.plan, file))
}

fn promote(id: &str, to: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let target = match to {
        Some(s) => parse_level(s)?,
        None => rule.level.stricter(),
    };
    let state_dir = paths::state_dir(&root);

    // Withdrawing a local `ratchet wrong` dispute on a rule already at `target`
    // (including `enforce` rules where `rule.level.stricter() == rule.level`).
    if target == rule.level
        && state::load_overrides(&state_dir).wrong.contains(id)
        && state::update_overrides(&state_dir, |o| o.wrong.remove(id))?
    {
        outln!("{id}: local `ratchet wrong` dispute withdrawn (back to {} on this machine).", rule.level.as_str());
        return Ok(0);
    }

    // A check made from a hedged sentence ("try to avoid ...") is capped.
    if let Some(cap) = rule.max_level.filter(|cap| target > *cap) {
        bail!(
            "`{id}` cannot go above {cap} (`max_level: {cap}` in {file}): its sentence allows exceptions: \"{quote}\" ({source}). \
             Make the sentence firm and remove the `max_level` line to promote it further.",
            cap = cap.as_str(),
            file = loaded.origins.get(id).map_or(paths::CHECKS_FILE, |o| o.file()),
            quote = rule.from.quote,
            source = short_source(&rule.from.source, rule.from.line),
        );
    }
    if target <= rule.level {
        bail!("`{id}` is already at {}; `ratchet demote {id} --reason \"...\"` lowers a level", rule.level.as_str());
    }
    // A check that speaks or blocks must be tested.
    match run_fixtures(rule) {
        FixtureOutcome::Ran { failures, .. } if failures.is_empty() => {}
        FixtureOutcome::Ran { failures, .. } => {
            bail!("`{id}` fails its own fixtures and stays at {}: {}", rule.level.as_str(), failures.join("; "))
        }
        FixtureOutcome::None => bail!("`{id}` has no examples; add a matching and a non-matching one (`bad:` / `ok:` in its rule block, `tests:` in checks.yaml) before promoting"),
        FixtureOutcome::Skipped(why) => bail!("`{id}` cannot be promoted: {why}"),
    }
    let from = rule.level;
    let (plan, file) = write_level(&root, id, target, None)?;

    // Promoting is also how a local `ratchet wrong` is withdrawn.
    if state::load_overrides(&state_dir).wrong.contains(id) {
        let _ = state::update_overrides(&state_dir, |o| o.wrong.remove(id))?;
    }
    outln!("{id}: {} -> {} in {} (an ordinary diff to commit).", from.as_str(), target.as_str(), file);
    sync_now(&root, &plan, &targets(&root, None)?, None, false)?;
    outln!("Level changes on an already-hooked pattern apply on the next call; new patterns from the next session.");
    Ok(0)
}

fn promote_suggested(to: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    let requested = match to {
        Some(s) => Some(parse_level(s)?),
        None => None,
    };
    let state_dir = paths::state_dir(&root);
    let overrides = state::load_overrides(&state_dir);
    let events = state::read_events(&state_dir).unwrap_or_default();
    let hits = aggregate_events(&events).hits;
    let candidates = suggested_promotions(&loaded.plan, &hits, &overrides, requested);
    if candidates.is_empty() {
        outln!("No checks qualify for suggested promotion (need recorded hits and 0 disputes).");
        return Ok(0);
    }

    let mut latest_plan = loaded.plan.clone();
    let mut promoted_ids = Vec::new();
    for (id, from, target, _) in &candidates {
        let (plan, file) = write_level(&root, id, *target, None)?;
        latest_plan = plan;
        promoted_ids.push(id.clone());
        outln!("{id}: {} -> {} in {} (an ordinary diff to commit).", from.as_str(), target.as_str(), file);
    }
    if promoted_ids.iter().any(|id| overrides.wrong.contains(id)) {
        state::update_overrides(&state_dir, |o| {
            for id in &promoted_ids {
                o.wrong.remove(id);
            }
        })?;
    }
    sync_now(&root, &latest_plan, &targets(&root, None)?, None, false)?;
    outln!("Promoted {}.", plural(candidates.len(), "suggested check", "suggested checks"));
    Ok(0)
}

fn demote(id: &str, reason: &str, to: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    print_warnings(&loaded.warnings);
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let reason = reason.trim();
    if reason.is_empty() {
        bail!("--reason must not be empty: it is what lets the no-weaken check pass");
    }
    let target = match to {
        Some(s) => parse_level(s)?,
        None => rule.level.weaker(),
    };
    if target >= rule.level {
        if to.is_some() {
            bail!(
                "`{id}` is at {}; `--to {}` is not lower (demote lowers a level; `ratchet promote {id}` raises one)",
                rule.level.as_str(),
                target.as_str()
            );
        }
        bail!("`{id}` is at {}; nothing lower to demote to (use `ratchet promote` to raise)", rule.level.as_str());
    }
    let from = rule.level;
    let (plan, file) = write_level(&root, id, target, Some(reason))?;
    outln!("{id}: {} -> {} in {}, reason recorded.", from.as_str(), target.as_str(), file);
    sync_now(&root, &plan, &targets(&root, None)?, None, false)?;
    Ok(0)
}

fn wrong(id: &str) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let rule = loaded.plan.rule(id).ok_or_else(|| unknown_rule(&loaded.plan, id))?;
    let state_dir = paths::state_dir(&root);
    let new = state::update_overrides(&state_dir, |o| o.wrong.insert(id.to_string()))?;
    state::append_event(
        &state_dir,
        &Event {
            ts: state::now_secs(),
            kind: EventKind::Dispute,
            session_id: String::new(),
            surface: "wrong".to_string(),
            rule_id: Some(id.to_string()),
            detail: format!("was {}", rule.level.as_str()),
            duration_ms: None,
        },
    )?;
    outln!(
        "{id} is {} shadow on this machine (it was {} in {}). Dispute recorded.",
        if new { "now" } else { "already" },
        rule.level.as_str(),
        loaded.origins.get(id).map_or("checks.yaml", |o| if matches!(o, RuleOrigin::Sidecar) { "checks.yaml" } else { o.file() })
    );
    outln!("CI still runs it. For the team: `ratchet demote {id} --reason \"...\"`. To withdraw: `ratchet promote {id}`.");
    Ok(0)
}

struct ApproveOptions<'a> {
    write: Option<&'a str>,
    read: Option<&'a str>,
    tool: Option<&'a str>,
    rule: Option<&'a str>,
    ttl: &'a str,
    uses: u32,
    list: bool,
    clear: bool,
    json: bool,
    command: &'a [String],
    /// A `--` came before the command: every word after it is the command.
    literal: bool,
}

/// True when `ratchet approve` was given `--` before its first command word
/// (clap drops the `--`, so the raw arguments are read).
pub fn approve_has_double_dash(raw_args: &[String]) -> bool {
    let Some(at) = raw_args.iter().position(|a| a == "approve") else { return false };
    let mut i = at + 1;
    while let Some(arg) = raw_args.get(i) {
        match arg.as_str() {
            "--" => return true,
            "--write" | "--read" | "--tool" | "--rule" | "--ttl" | "--uses" => i += 2,
            a if a.starts_with('-') => i += 1,
            _ => return false,
        }
    }
    false
}

/// Ratchet's own flags written after a quoted command.
#[derive(Default)]
struct TrailingApproveFlags {
    ttl: Option<String>,
    uses: Option<u32>,
    rule: Option<String>,
    json: bool,
}

/// `ratchet approve "git push origin main" --uses 1 --ttl 2m`: clap hands
/// over every word after the first as part of the command. When the command
/// came as one quoted argument (it contains a space) and everything after it
/// is one of Ratchet's flags, those are flags. In every other shape the
/// words are the command, so its own flags survive
/// (`approve prettier --write a.ts`, `approve eslint src --rule 'quotes: 2'`),
/// as they do after `--`.
fn split_trailing_approve_flags(command: &[String], literal: bool) -> Result<(&[String], TrailingApproveFlags)> {
    let mut flags = TrailingApproveFlags::default();
    let Some((first, rest)) = command.split_first() else { return Ok((command, flags)) };
    if literal || rest.is_empty() || !first.contains(char::is_whitespace) {
        return Ok((command, flags));
    }
    let mut i = 0;
    while i < rest.len() {
        let (name, inline) = match rest[i].split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (rest[i].as_str(), None),
        };
        if name == "--json" && inline.is_none() {
            flags.json = true;
            i += 1;
            continue;
        }
        if matches!(name, "--list" | "--clear") {
            // Ours, but they take no command (clap refuses them before one).
            bail!("`{name}` cannot be used with a command; run `ratchet approve {name}` on its own");
        }
        if !matches!(name, "--ttl" | "--uses" | "--rule") {
            // Not ours: the words belong to the command after all.
            return Ok((command, TrailingApproveFlags::default()));
        }
        let value = match inline {
            Some(v) => v,
            None => {
                i += 1;
                rest.get(i).cloned().ok_or_else(|| anyhow!("`{name}` after the command needs a value"))?
            }
        };
        match name {
            "--ttl" => flags.ttl = Some(value),
            "--rule" => flags.rule = Some(value),
            _ => {
                let n: u32 = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=100).contains(n))
                    .ok_or_else(|| anyhow!("--uses must be a number from 1 to 100 (got `{value}`)"))?;
                flags.uses = Some(n);
            }
        }
        i += 1;
    }
    Ok((&command[..1], flags))
}

fn format_remaining_secs(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m{s}s")
        }
    } else {
        format!("{secs}s")
    }
}

fn approve(opts: ApproveOptions<'_>) -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let now = state::now_secs();

    if opts.clear {
        let cleared = state::clear_waivers(&state_dir)?;
        if opts.json {
            outln!("{}", serde_json::to_string_pretty(&serde_json::json!({ "cleared": cleared }))?);
        } else if cleared == 0 {
            outln!("No active one-shot approvals to clear.");
        } else {
            outln!("Cleared {} active one-shot {}.", cleared, if cleared == 1 { "approval" } else { "approvals" });
        }
        return Ok(0);
    }

    if opts.list {
        let active = state::active_waivers(&state_dir, now);
        if opts.json {
            let items: Vec<serde_json::Value> = active
                .iter()
                .map(|w| {
                    serde_json::json!({
                        "rule_id": w.rule_id,
                        "subject": w.subject,
                        "tool_kind": if w.tool_kind.is_empty() { None } else { Some(&w.tool_kind) },
                        "remaining": w.remaining,
                        "expires_at": w.expires_at,
                        "expires_in_secs": w.expires_at.saturating_sub(now),
                    })
                })
                .collect();
            outln!("{}", serde_json::to_string_pretty(&serde_json::json!({ "waivers": items }))?);
        } else if active.is_empty() {
            outln!("No active one-shot approvals.");
        } else {
            outln!("Active one-shot approvals ({}):", active.len());
            for w in &active {
                let rule = w.rule_id.as_deref().unwrap_or("*");
                let rem = format_remaining_secs(w.expires_at.saturating_sub(now));
                outln!(
                    "  rule={rule}  uses={}  expires_in={rem}  `{}`",
                    w.remaining,
                    w.subject
                );
            }
        }
        return Ok(0);
    }

    let (command, trailing) = split_trailing_approve_flags(opts.command, opts.literal)?;
    let opts = ApproveOptions {
        ttl: trailing.ttl.as_deref().unwrap_or(opts.ttl),
        uses: trailing.uses.unwrap_or(opts.uses),
        rule: trailing.rule.as_deref().or(opts.rule),
        json: opts.json || trailing.json,
        command,
        ..opts
    };
    let ttl_secs = parse_duration_secs(opts.ttl)?;
    if ttl_secs == 0 || ttl_secs > MAX_WAIVER_TTL_SECS {
        bail!("--ttl must be between 1s and 24h (got `{}`)", opts.ttl);
    }

    if let Some(rule_id) = opts.rule {
        if rule_id != "opaque-command" {
            if let Ok(loaded) = load(&root) {
                if loaded.plan.rule(rule_id).is_none() {
                    return Err(unknown_rule(&loaded.plan, rule_id));
                }
            }
        }
    }

    // What to approve: one `(rule_id, subject, tool kind)` per blocked thing,
    // in the exact form the hook will look it up (`action::approval_key`).
    let mut note: Option<String> = None;
    let keys: Vec<(Option<String>, String, String)> = if let Some(raw_path) = opts.write {
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let rel = normalize_cli_path(&root, &cwd, raw_path);
        if rel.trim().is_empty() {
            bail!("--write path must not be empty");
        }
        vec![(opts.rule.map(str::to_owned), normalize_deny_subject(&rel), "write".to_owned())]
    } else if let Some(raw_path) = opts.read {
        let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
        let rel = normalize_cli_path(&root, &cwd, raw_path);
        if rel.trim().is_empty() {
            bail!("--read path must not be empty");
        }
        vec![(opts.rule.map(str::to_owned), normalize_deny_subject(&rel), "read".to_owned())]
    } else if let Some(raw_tool) = opts.tool {
        let norm = normalize_deny_subject(raw_tool);
        if norm.is_empty() {
            bail!("--tool name must not be empty");
        }
        let subject = if norm.starts_with("tool:") { norm } else { format!("tool:{norm}") };
        vec![(opts.rule.map(str::to_owned), subject, "tool".to_owned())]
    } else if !opts.command.is_empty() {
        let joined = join_try_command(opts.command);
        if normalize_deny_subject(&joined).is_empty() {
            bail!("command to approve must not be empty");
        }
        // Ask the rules what this command is blocked for, as the hook will.
        // The blocked thing is often not the line as typed: one command of a
        // compound line, a word with its quotes removed, or the file a
        // redirect writes.
        let mut keys: Vec<(Option<String>, String, String)> = Vec::new();
        if let Ok(loaded) = load(&root) {
            let cwd = std::env::current_dir().unwrap_or_else(|_| root.clone());
            let compiled = action::CompiledActionSet::new(&loaded.plan);
            let (findings, _, _) = shell_line_findings(&loaded.plan, &compiled, &root, &cwd, &joined);
            for f in findings.iter().filter(|f| matches!(f.level, Level::Ask | Level::Enforce)) {
                if opts.rule.is_some_and(|only| only != f.rule_id) {
                    continue;
                }
                let (subject, kind) = action::approval_key(&loaded.plan, f, "bash");
                let key = (opts.rule.map(str::to_owned), normalize_deny_subject(subject), kind.to_owned());
                if !key.1.is_empty() && !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        if keys.is_empty() {
            note = Some(format!(
                "note: no rule blocks `{}` as written, so this approval only matches that exact text. If words after the command were meant as Ratchet's flags, quote the command or put the flags first.",
                render::sanitize(&joined)
            ));
            keys.push((opts.rule.map(str::to_owned), normalize_deny_subject(&joined), "bash".to_owned()));
        }
        keys
    } else {
        let Some(last) = state::last_blocked_call(&state_dir)? else {
            bail!(
                "no recently blocked command or file write found; pass one explicitly, e.g. `ratchet approve \"npm install lodash\"`, `ratchet approve --write .env`, `ratchet approve --read .env`, or `ratchet approve --tool mcp__prod__sql`"
            );
        };
        if !last.targets.is_empty() {
            let mut targets: Vec<(Option<String>, String, String)> = last
                .targets
                .iter()
                .filter(|t| opts.rule.is_none() || t.rule_id.is_none() || t.rule_id.as_deref() == opts.rule)
                .map(|t| {
                    (
                        opts.rule.map(str::to_owned).or_else(|| t.rule_id.clone()),
                        normalize_deny_subject(&t.subject),
                        t.tool_kind.clone(),
                    )
                })
                .filter(|(_, s, _)| !s.is_empty())
                .collect();
            if targets.is_empty() {
                let subject = normalize_deny_subject(&last.detail);
                let kind = opts
                    .rule
                    .and_then(|r| load(&root).ok().and_then(|l| action::approval_kind_of_rule(&l.plan, r)))
                    .unwrap_or("")
                    .to_owned();
                targets.push((opts.rule.map(str::to_owned), subject, kind));
            }
            targets
        } else {
            // Legacy fallback when only `events.jsonl` is present: keep the
            // approval to the kind of call that was blocked last.
            let mut kind = String::new();
            if let Ok(loaded) = load(&root) {
                if let Some(last_kind) =
                    last.last_rule.as_deref().and_then(|rule| action::approval_kind_of_rule(&loaded.plan, rule))
                {
                    kind = last_kind.to_owned();
                }
            }
            let resolved_rule = opts.rule.map(str::to_owned).or(last.rule_id);
            let subject = normalize_deny_subject(&last.detail);
            vec![(resolved_rule, subject, kind)]
        }
    };

    let mut waivers: Vec<Waiver> = Vec::new();
    for (rule_id, subject, tool_kind) in keys {
        let waiver = Waiver {
            rule_id,
            subject,
            tool_kind,
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            remaining: opts.uses,
        };
        state::add_waiver(&state_dir, waiver.clone())?;
        waivers.push(waiver);
    }
    let waiver = waivers[0].clone();

    if opts.json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "approved": true,
                "rule_id": waiver.rule_id,
                "subject": waiver.subject,
                "tool_kind": if waiver.tool_kind.is_empty() { None } else { Some(&waiver.tool_kind) },
                "remaining": waiver.remaining,
                "expires_at": waiver.expires_at,
                "ttl_secs": ttl_secs,
                "subjects": waivers.iter().map(|w| w.subject.as_str()).collect::<Vec<_>>(),
            }))?
        );
    } else {
        let ttl_label = format_remaining_secs(ttl_secs);
        let uses_label = if waiver.remaining == 1 {
            "once".to_string()
        } else {
            format!("{} times", waiver.remaining)
        };
        outln!("Approved {uses_label} (expires in {ttl_label}):");
        if let Some(id) = &waiver.rule_id {
            outln!("  rule     {id}");
        }
        for w in &waivers {
            outln!("  subject  {}", w.subject);
        }
        if let Some(note) = &note {
            outln!("{note}");
        }
        outln!("Next: tell your agent to retry; Ratchet will allow this without disabling the rule.");
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// status, doctor
// ---------------------------------------------------------------------------

fn print_warnings(warnings: &[checks::Diagnostic]) {
    for w in warnings {
        outln!("note: {}", ratchet_core::render::sanitize(&w.to_string()));
    }
}

#[derive(Default, Clone)]
struct Hits {
    blocked: usize,
    asked: usize,
    approved: usize,
    warned: usize,
    would_block: usize,
    disputed: usize,
    last: Option<String>,
}

fn hook_state_line(root: &Path, plan: &Plan, disabled: bool) -> String {
    if disabled {
        return "hooks: off on this machine (`ratchet on` restores them)".to_string();
    }
    let expected = settings::hook_stamp(plan);
    let state_dir = paths::state_dir(root);
    let manifest = Manifest::load(&state_dir);
    let det = detect_harnesses(root);
    let mut lines = Vec::new();

    for &adapter in harness::all() {
        let id = adapter.id();
        let stamp = adapter.stamp(root);
        let wanted = det.contains(id)
            || manifest.has_harness(id)
            || (id != HarnessId::Claude && !adapter.detect_in_repo(root).is_empty());
        if !wanted && matches!(stamp, Ok(None)) {
            continue;
        }
        let label = if id == HarnessId::Claude {
            "hooks".to_string()
        } else {
            format!("{} hooks", id.as_str())
        };
        let is_shared = adapter.has_shared_hooks(root);
        match stamp {
            Ok(Some(s)) if s == expected && is_shared => {
                lines.push(format!("{label}: in sync (shared, stamp {s})"))
            }
            Ok(Some(s)) if s == expected => lines.push(format!("{label}: in sync (stamp {s})")),
            Ok(Some(s)) if is_shared => lines.push(format!(
                "{label}: out of date (shared, stamp {s}, rules {expected}); run `ratchet sync --shared`"
            )),
            Ok(Some(s)) => {
                lines.push(format!("{label}: out of date (stamp {s}, rules {expected}); run `ratchet sync`"))
            }
            Ok(None) if id == HarnessId::Claude => {
                lines.push("hooks: not installed on this machine; run `ratchet sync`".to_string())
            }
            Ok(None) => lines.push(format!(
                "{label}: not installed; run `ratchet sync --harness {}`",
                id.as_str()
            )),
            Err(e) => lines.push(format!("{label}: {} cannot be read ({e})", adapter.hooks_rel_path())),
        }
    }

    lines.join("\n")
}

fn parse_duration_secs(spec: &str) -> Result<u64> {
    let s = spec.trim();
    if s.len() < 2 {
        bail!("invalid duration `{spec}` (expected e.g. 30m, 24h, 7d, 2w)");
    }
    let (num, unit) = s.split_at(s.len() - 1);
    let n: u64 = num
        .parse()
        .map_err(|_| anyhow!("invalid duration `{spec}` (expected e.g. 30m, 24h, 7d, 2w)"))?;
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => bail!("invalid duration unit `{unit}` in `{spec}` (use s, m, h, d, or w)"),
    };
    n.checked_mul(mult).ok_or_else(|| anyhow!("duration `{spec}` is too large"))
}

fn format_utc_ts(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    // Howard Hinnant's civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02} {h:02}:{m:02}:{s:02}Z")
}

fn event_kind_label(kind: EventKind) -> &'static str {
    match kind {
        EventKind::Violation => "violation",
        EventKind::Ask => "ask",
        EventKind::Warn => "warn",
        EventKind::ShadowHit => "shadow",
        EventKind::Approved => "approved",
        EventKind::Dispute => "dispute",
        EventKind::FailOpen => "fail-open",
        EventKind::Deferral => "deferral",
        EventKind::SlowHook => "slow-hook",
    }
}

struct EventSummary {
    hits: BTreeMap<String, Hits>,
    fail_open: usize,
    deferrals: usize,
    slow_hooks: usize,
    max_slow_hook_ms: Option<u64>,
}

fn aggregate_events(events: &[Event]) -> EventSummary {
    let mut hits: BTreeMap<String, Hits> = BTreeMap::new();
    let (mut fail_open, mut deferrals, mut slow_hooks) = (0usize, 0usize, 0usize);
    let mut max_slow_hook_ms: Option<u64> = None;
    for e in events {
        match e.kind {
            EventKind::FailOpen => fail_open += 1,
            EventKind::Deferral => deferrals += 1,
            EventKind::SlowHook => {
                slow_hooks += 1;
                if let Some(ms) = e.duration_ms {
                    max_slow_hook_ms = Some(max_slow_hook_ms.map_or(ms, |cur| cur.max(ms)));
                }
            }
            _ => {}
        }
        if matches!(e.kind, EventKind::FailOpen | EventKind::Deferral | EventKind::SlowHook) {
            continue;
        }
        let Some(id) = &e.rule_id else { continue };
        let h = hits.entry(id.clone()).or_default();
        match e.kind {
            EventKind::Violation => h.blocked += 1,
            EventKind::Ask => h.asked += 1,
            EventKind::Approved => h.approved += 1,
            EventKind::Warn => h.warned += 1,
            EventKind::ShadowHit => h.would_block += 1,
            EventKind::Dispute => h.disputed += 1,
            EventKind::FailOpen | EventKind::Deferral | EventKind::SlowHook => {}
        }
        if e.kind != EventKind::Dispute && !e.detail.is_empty() {
            h.last = Some(e.detail.clone());
        }
    }
    EventSummary { hits, fail_open, deferrals, slow_hooks, max_slow_hook_ms }
}

/// Shadow/warn rules with hits and 0 disputes that pass their fixtures and can be promoted.
/// Returns `(rule_id, current_level, target_level, hit_count)`.
fn suggested_promotions(
    plan: &Plan,
    hits: &BTreeMap<String, Hits>,
    overrides: &ratchet_core::types::Overrides,
    requested_to: Option<Level>,
) -> Vec<(String, Level, Level, usize)> {
    let mut out = Vec::new();
    for rule in &plan.rules {
        if rule.level >= Level::Enforce || !rule.is_supported() || overrides.wrong.contains(&rule.id) {
            continue;
        }
        let Some(h) = hits.get(&rule.id) else { continue };
        let qualifying_hits = h.would_block + h.warned;
        if qualifying_hits == 0 || h.disputed > 0 {
            continue;
        }
        let desired = requested_to.unwrap_or(Level::Enforce);
        let target = match rule.max_level {
            Some(cap) if desired > cap => cap,
            _ => desired,
        };
        if target <= rule.level {
            continue;
        }
        if !matches!(run_fixtures(rule), FixtureOutcome::Ran { ref failures, .. } if failures.is_empty()) {
            continue;
        }
        out.push((rule.id.clone(), rule.level, target, qualifying_hits));
    }
    out
}

/// Rules with high dispute rates (or currently overridden via `ratchet wrong`) that may need demotion.
fn suggested_demotions(
    plan: &Plan,
    hits: &BTreeMap<String, Hits>,
    overrides: &ratchet_core::types::Overrides,
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for rule in &plan.rules {
        if rule.level <= Level::Shadow {
            continue;
        }
        let h = hits.get(&rule.id).cloned().unwrap_or_default();
        let high_dispute = h.disputed > 0
            && (overrides.wrong.contains(&rule.id)
                || h.disputed >= 2
                || h.disputed * 2 >= (h.blocked + h.asked + h.warned + h.disputed));
        if high_dispute {
            out.push((rule.id.clone(), h.disputed));
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
struct RecoverySummary {
    sessions: usize,
    self_corrected: u64,
    direct_self_corrected: u64,
    unresolved_blocks: u64,
    repeat_blocks: u64,
    approved_denies: u64,
}

impl RecoverySummary {
    fn blocks_evaluated(&self) -> u64 {
        self.self_corrected.saturating_add(self.unresolved_blocks)
    }

    fn round3(num: u64, den: u64) -> Option<f64> {
        if den == 0 {
            return None;
        }
        Some(((num as f64 / den as f64) * 1000.0).round() / 1000.0)
    }

    fn self_correction_rate(&self) -> Option<f64> {
        Self::round3(self.self_corrected, self.blocks_evaluated())
    }

    fn direct_self_correction_rate(&self) -> Option<f64> {
        Self::round3(self.direct_self_corrected, self.blocks_evaluated())
    }

    fn format_line(&self, approved_once: usize) -> Option<String> {
        let evaluated = self.blocks_evaluated();
        if evaluated == 0 && self.self_corrected == 0 && self.repeat_blocks == 0 && approved_once == 0 {
            return None;
        }
        let mut parts = Vec::new();
        if let Some(pct) = (self.self_corrected * 100 + evaluated / 2).checked_div(evaluated) {
            parts.push(format!(
                "{} self-corrected ({pct}% of {evaluated}; {} direct)",
                self.self_corrected, self.direct_self_corrected
            ));
        } else if self.self_corrected > 0 {
            parts.push(format!("{} self-corrected", self.self_corrected));
        }
        if self.repeat_blocks > 0 {
            parts.push(format!(
                "{} escalated",
                plural(self.repeat_blocks as usize, "repeat block", "repeat blocks")
            ));
        }
        if approved_once > 0 {
            parts.push(format!("{approved_once} approved once"));
        }
        Some(format!("Recovery: {}", parts.join(" · ")))
    }
}

fn collect_recovery_summary(state_dir: &Path, min_ts: Option<u64>) -> RecoverySummary {
    let session_ids = state::list_sessions(state_dir).unwrap_or_default();
    let mut out = RecoverySummary { sessions: session_ids.len(), ..Default::default() };
    for id in &session_ids {
        if let Ok(sess) = state::load_session_since(state_dir, id, min_ts) {
            out.self_corrected = out.self_corrected.saturating_add(sess.self_corrected);
            out.direct_self_corrected = out.direct_self_corrected.saturating_add(sess.direct_self_corrected);
            out.unresolved_blocks = out.unresolved_blocks.saturating_add(sess.unresolved_blocks());
            out.repeat_blocks = out.repeat_blocks.saturating_add(sess.repeat_blocks);
            out.approved_denies = out.approved_denies.saturating_add(sess.approved_denies);
        }
    }
    out
}

fn status(json: bool, show_all: bool, since: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let loaded = load(&root)?;
    let plan = &loaded.plan;
    let state_dir = paths::state_dir(&root);
    let overrides = state::load_overrides(&state_dir);
    if !overrides.disabled {
        resync_if_stale(&root, plan, json)?;
    }
    let _ = state::prune_sessions(&state_dir, SESSION_MAX_AGE_DAYS);
    let all_events = state::read_events(&state_dir).unwrap_or_default();
    let cutoff = match since {
        Some(spec) => {
            let secs = parse_duration_secs(spec)?;
            Some(state::now_secs().saturating_sub(secs))
        }
        None => None,
    };
    let events: Vec<Event> = match cutoff {
        Some(min_ts) => all_events.into_iter().filter(|e| e.ts >= min_ts).collect(),
        None => all_events,
    };
    let recovery = collect_recovery_summary(&state_dir, cutoff);
    let sessions = recovery.sessions;
    let self_corrected = recovery.self_corrected;
    let repeat_blocks = recovery.repeat_blocks;

    let EventSummary { hits, fail_open, deferrals, slow_hooks, max_slow_hook_ms } = aggregate_events(&events);
    let prevented: usize = hits.values().map(|h| h.blocked).sum();
    let asked: usize = hits.values().map(|h| h.asked).sum();
    let approved_once: usize = hits.values().map(|h| h.approved).sum();
    let shadow_hits: usize = hits.values().map(|h| h.would_block).sum();
    let warns: usize = hits.values().map(|h| h.warned).sum();
    let disputes: usize = hits.values().map(|h| h.disputed).sum();
    let now = state::now_secs();
    let active_waivers: Vec<_> = overrides.waivers.iter().filter(|w| w.is_active(now)).collect();
    let promote_suggestions = suggested_promotions(plan, &hits, &overrides, None);
    let demote_suggestions = suggested_demotions(plan, &hits, &overrides);
    let count = |l: Level| plan.rules.iter().filter(|r| r.level == l).count();

    if json {
        let rules_json: Vec<serde_json::Value> = plan
            .rules
            .iter()
            .map(|rule| {
                let h = hits.get(&rule.id).cloned().unwrap_or_default();
                serde_json::json!({
                    "id": rule.id,
                    "level": rule.level.as_str(),
                    "kind": rule.kind.as_str(),
                    "blocked": h.blocked,
                    "asked": h.asked,
                    "approved": h.approved,
                    "warned": h.warned,
                    "would_block": h.would_block,
                    "disputed": h.disputed,
                    "last": h.last,
                    "wrong_override": overrides.wrong.contains(&rule.id),
                    "supported": rule.is_supported(),
                })
            })
            .collect();
        let promote_json: Vec<serde_json::Value> = promote_suggestions
            .iter()
            .map(|(id, from, target, count)| {
                serde_json::json!({
                    "id": id,
                    "from": from.as_str(),
                    "to": target.as_str(),
                    "hits": count,
                    "command": format!("ratchet promote {id} --to {}", target.as_str()),
                })
            })
            .collect();
        let demote_json: Vec<serde_json::Value> = demote_suggestions
            .iter()
            .map(|(id, disputed)| {
                serde_json::json!({
                    "id": id,
                    "disputes": disputed,
                    "command": format!("ratchet demote {id} --reason \"...\""),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "since": since,
            "roi": {
                "prevented": prevented,
                "asked": asked,
                "approved": approved_once,
                "shadow_hits": shadow_hits,
                "warns": warns,
                "disputes": disputes,
                "sessions": sessions,
                "self_corrected": self_corrected,
                "direct_self_corrected": recovery.direct_self_corrected,
                "blocks_evaluated": recovery.blocks_evaluated(),
                "unresolved_blocks": recovery.unresolved_blocks,
                "self_correction_rate": recovery.self_correction_rate(),
                "direct_self_correction_rate": recovery.direct_self_correction_rate(),
                "repeat_blocks": repeat_blocks,
                "fail_open": fail_open,
                "deferrals": deferrals,
                "slow_hooks": slow_hooks,
                "max_slow_hook_ms": max_slow_hook_ms,
            },
            "summary": {
                "total": plan.rules.len(),
                "shadow": count(Level::Shadow),
                "warn": count(Level::Warn),
                "ask": count(Level::Ask),
                "enforce": count(Level::Enforce),
            },
            "active_waivers": active_waivers.len(),
            "hooks": hook_state_line(&root, plan, overrides.disabled),
            "rules": rules_json,
            "suggestions": {
                "promote": promote_json,
                "demote": demote_json,
            },
            // The `note:` lines the text output prints (a replaced or broken personal rule).
            "notes": loaded.warnings.iter().map(|w| w.to_string()).collect::<Vec<_>>(),
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(0);
    }

    let window_suffix = since.map(|s| format!(" (last {s})")).unwrap_or_default();
    outln!(
        "{} prevented · {} · {} · {}{window_suffix}",
        plural(prevented, "agent mistake", "agent mistakes"),
        plural(shadow_hits, "shadow hit", "shadow hits"),
        plural(disputes, "dispute", "disputes"),
        plural(sessions, "session", "sessions"),
    );
    if let Some(line) = recovery.format_line(approved_once) {
        outln!("{line}");
    }
    let ask_count = count(Level::Ask);
    let ask_part = if ask_count > 0 { format!(" · {ask_count} ask") } else { String::new() };
    outln!(
        "{} · {} shadow · {} warn{ask_part} · {} enforce",
        plural(plan.rules.len(), "check", "checks"),
        count(Level::Shadow),
        count(Level::Warn),
        count(Level::Enforce),
    );
    outln!("{}", hook_state_line(&root, plan, overrides.disabled));
    if slow_hooks > 0 {
        let max_part = max_slow_hook_ms.map(|ms| format!(" (max {ms} ms)")).unwrap_or_default();
        outln!(
            "Slow hooks: {} recorded{max_part}; run `ratchet doctor` for details",
            plural(slow_hooks, "slow hook", "slow hooks"),
        );
    }
    if !active_waivers.is_empty() {
        outln!(
            "Pending one-shot approvals: {} (run `ratchet approve --list` or `--clear`)",
            active_waivers.len()
        );
    }

    let id_w = plan.rules.iter().map(|r| r.id.len()).max().unwrap_or(0);
    let mut quiet = 0usize;
    for rule in &plan.rules {
        let h = hits.get(&rule.id).cloned().unwrap_or_default();
        let overridden = overrides.wrong.contains(&rule.id);
        let unsupported = !rule.is_supported();
        let total = h.blocked + h.asked + h.approved + h.warned + h.would_block + h.disputed;
        if !show_all && total == 0 && !overridden && !unsupported && rule.level == Level::Shadow {
            quiet += 1;
            continue;
        }
        let mut parts = Vec::new();
        if h.blocked > 0 {
            parts.push(format!("{} blocked", h.blocked));
        }
        if h.asked > 0 {
            parts.push(format!("{} asked", h.asked));
        }
        if h.approved > 0 {
            parts.push(format!("{} approved", h.approved));
        }
        if h.warned > 0 {
            parts.push(format!("{} warned", h.warned));
        }
        if h.would_block > 0 {
            parts.push(format!("{} would-block", h.would_block));
        }
        if h.disputed > 0 {
            parts.push(format!("{} disputed", h.disputed));
        }
        if parts.is_empty() {
            parts.push("0 hits".to_string());
        }
        let mut line = format!("  {:id_w$}  {:7}  {:9}  {}", rule.id, rule.level.as_str(), rule.kind.as_str(), parts.join(" · "));
        if let Some(last) = &h.last {
            let short: String = last.chars().take(60).collect();
            line.push_str(&format!("   last: {}", short.replace('\n', " ")));
        }
        if overridden {
            line.push_str("   (shadow on this machine: ratchet wrong)");
        }
        if unsupported {
            line.push_str("   (not evaluated by this build)");
        }
        outln!("{line}");
    }
    if quiet > 0 {
        outln!("  {:id_w$}  shadow   0 hits (pass --all to list)", plural(quiet, "check", "checks"));
    }
    if fail_open + deferrals > 0 {
        outln!("{fail_open} fail-open · {deferrals} deferred (see `ratchet doctor`)");
    }
    for (id, _, target, count) in &promote_suggestions {
        outln!(
            "Suggested: ratchet promote {id} --to {}  ({}, 0 disputes)",
            target.as_str(),
            plural(*count, "hit", "hits"),
        );
    }
    if promote_suggestions.len() > 1 {
        outln!("  (run `ratchet promote --suggested` to promote all {})", promote_suggestions.len());
    }
    for (id, disputed) in &demote_suggestions {
        outln!(
            "Disputed: ratchet demote {id} --reason \"...\"  ({})",
            plural(*disputed, "dispute", "disputes"),
        );
    }
    print_warnings(&loaded.warnings);
    Ok(0)
}

fn log_events(rule_filter: Option<&str>, limit: usize, json: bool) -> Result<i32> {
    let root = find_root()?;
    let state_dir = paths::state_dir(&root);
    let events = state::read_events(&state_dir).unwrap_or_default();
    let filtered: Vec<&Event> = events
        .iter()
        .filter(|e| match rule_filter {
            Some(id) => e.rule_id.as_deref() == Some(id),
            None => true,
        })
        .rev()
        .take(limit)
        .collect();

    if json {
        let items: Vec<serde_json::Value> = filtered
            .iter()
            .map(|e| {
                serde_json::json!({
                    "ts": e.ts,
                    "time": format_utc_ts(e.ts),
                    "kind": event_kind_label(e.kind),
                    "rule_id": e.rule_id,
                    "surface": e.surface,
                    "session_id": e.session_id,
                    "detail": e.detail,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "rule": rule_filter,
            "count": items.len(),
            "events": items,
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(0);
    }

    if filtered.is_empty() {
        match rule_filter {
            Some(id) => outln!("No events recorded for `{id}`."),
            None => outln!("No events recorded."),
        }
        return Ok(0);
    }

    let id_w = filtered
        .iter()
        .map(|e| e.rule_id.as_deref().unwrap_or("-").len())
        .max()
        .unwrap_or(1);
    for e in filtered {
        let id = e.rule_id.as_deref().unwrap_or("-");
        let detail: String = e.detail.chars().take(100).collect();
        outln!(
            "{}  {:9}  {:id_w$}  {:14}  {}",
            format_utc_ts(e.ts),
            event_kind_label(e.kind),
            id,
            e.surface,
            detail.replace('\n', " "),
        );
    }
    Ok(0)
}

fn managed_settings_note() -> Option<String> {
    for path in ["/etc/claude-code/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.json"] {
        let Ok(text) = fs::read_to_string(path) else { continue };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        for key in ["disableAllHooks", "allowManagedHooksOnly"] {
            if value.get(key).and_then(|v| v.as_bool()) == Some(true) {
                return Some(format!("{path} sets {key}: local hooks are suppressed; only CI checks apply"));
            }
        }
    }
    None
}

fn doctor(fix: bool, json: bool) -> Result<i32> {
    let mut problems = 0usize;
    let mut warnings = 0usize;
    let mut checks_out: Vec<serde_json::Value> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut fixes_applied: Vec<String> = Vec::new();

    let mut record = |status: &'static str, text: String| {
        if status == "error" {
            problems += 1;
        } else if status == "warn" {
            warnings += 1;
        }
        checks_out.push(serde_json::json!({ "status": status, "message": text }));
        if !json {
            let prefix = match status {
                "ok" => "ok ",
                "warn" => "wn ",
                _ => "!! ",
            };
            outln!("{prefix} {text}");
        }
    };
    let mut note = |text: String| {
        notes.push(text.clone());
        if !json {
            outln!("    {text}");
        }
    };

    if !json {
        outln!("ratchet {}", env!("CARGO_PKG_VERSION"));
    }
    let root = match find_root() {
        Ok(root) => root,
        Err(e) => {
            record("error", e.to_string());
            if json {
                let doc = serde_json::json!({
                    "version": 1,
                    "ratchet_version": env!("CARGO_PKG_VERSION"),
                    "ok": false,
                    "problems": problems,
                    "warnings": warnings,
                    "fixes_applied": fixes_applied,
                    "checks": checks_out,
                    "notes": notes,
                    "state_dir": null,
                });
                outln!("{}", serde_json::to_string_pretty(&doc)?);
            }
            return Ok(1);
        }
    };
    record("ok", format!("repo root {}", root.display()));

    if std::env::var("RATCHET").as_deref() == Ok("0") {
        record("error", "RATCHET=0 is set in this shell: hooks started from it exit at once".to_string());
    }

    let binary = paths::hook_binary_path();
    record(if binary.is_file() { "ok" } else { "error" }, format!("hook binary {}", binary.display()));
    if binary.is_file() && paths::is_ephemeral_binary(&binary) {
        record(
            "warn",
            format!(
                "hook binary {} is in an ephemeral path (target/ or /tmp/); install to a stable PATH location or pass --bin <PATH>",
                binary.display()
            ),
        );
    }

    let state_dir = paths::state_dir(&root);
    // Check cache freshness BEFORE `load_plan` refreshes it.
    let cache_path = plan_io::cache_path(&state_dir);
    let cache_existed_before = cache_path.exists();
    let cache_fresh_before = plan_io::read_cache(&root, &state_dir).is_some();

    let mut overrides = state::load_overrides(&state_dir);
    let loaded_plan = plan_io::load_plan(&root);

    // Repair pass when `--fix` is requested.
    if fix {
        if overrides.tripped_sessions > 0 {
            overrides.tripped_sessions = 0;
            if state::save_overrides(&state_dir, &overrides).is_ok() {
                fixes_applied.push("cleared tripped circuit breaker (tripped_sessions -> 0)".to_string());
            }
        }
        if let Ok(Some(ref loaded)) = loaded_plan {
            let plan = &loaded.plan;
            let expected = settings::hook_stamp(plan);
            let det = detect_harnesses(&root);
            let mut manifest = Manifest::load(&state_dir);
            let mut manifest_changed = false;

            for &adapter in harness::all() {
                let id = adapter.id();
                if adapter.has_shared_hooks(&root) {
                    continue;
                }
                let hooks_file = harness::hooks_path(id, &root);
                if hooks_file.is_file() && (id == HarnessId::Claude || adapter.created_by_ratchet(&root)) {
                    if let Ok(true) = settings::ensure_exclude(&root, adapter.hooks_rel_path()) {
                        if manifest.exclude_harnesses.insert(id) {
                            manifest_changed = true;
                        }
                        fixes_applied.push(format!(
                            "repaired .git/info/exclude for {}",
                            adapter.hooks_rel_path()
                        ));
                    }
                }
            }
            if manifest_changed {
                manifest.save(&state_dir);
            }

            if !overrides.disabled {
                let bin_stale = |cmds: &[String]| {
                    cmds.is_empty()
                        || cmds.iter().any(|c| {
                            let p = Path::new(c);
                            !p.is_file()
                                || !same_binary_path(p, &binary)
                                || (paths::is_ephemeral_binary(p) && !paths::is_ephemeral_binary(&binary))
                        })
                };
                let mut sync_targets = BTreeSet::new();
                let mut shared_sync_targets = BTreeSet::new();
                for &adapter in harness::all() {
                    let id = adapter.id();
                    let is_shared = adapter.has_shared_hooks(&root);
                    if !det.contains(id) && !is_shared {
                        continue;
                    }
                    if is_shared {
                        if adapter.stamp(&root).ok().flatten().as_deref() != Some(expected.as_str()) {
                            shared_sync_targets.insert(id);
                        }
                        continue;
                    }
                    let cmds = adapter.installed_binaries(&root);
                    let needs_sync = adapter.stamp(&root).ok().flatten().as_deref() != Some(expected.as_str())
                        || bin_stale(&cmds);
                    if needs_sync {
                        sync_targets.insert(id);
                    }
                }
                if !sync_targets.is_empty() && sync_now(&root, plan, &sync_targets, None, true).is_ok() {
                    fixes_applied.push("re-synced harness hooks".to_string());
                }
                for id in &shared_sync_targets {
                    if matches!(id.sync_shared(&root, plan), Ok(Some(rep)) if rep.changed) {
                        fixes_applied.push(format!("re-synced shared {} hooks", id.as_str()));
                    }
                }
            }

            if !cache_fresh_before && plan_io::warm_cache(&root, &state_dir).is_ok() {
                fixes_applied.push("rebuilt plan.cache.json".to_string());
            }
        }
    }

    let plan = match loaded_plan {
        Ok(Some(loaded)) => {
            // The repository's own rule blocks; personal rules are not among them.
            let blocks = loaded.origins.values().filter(|o| matches!(o, RuleOrigin::Block { .. })).count();
            let what = match (paths::checks_path(&root).exists(), blocks) {
                (true, 0) => format!("{} parses", paths::CHECKS_FILE),
                (false, 0) => format!("no {} and no rule block; personal rules parse", paths::CHECKS_FILE),
                (true, n) => format!("{} and {} parse", paths::CHECKS_FILE, plural(n, "rule block", "rule blocks")),
                (false, n) => format!("{} (no {})", plural(n, "rule block parses", "rule blocks parse"), paths::CHECKS_FILE),
            };
            record("ok", format!("{what} ({})", plural(loaded.plan.rules.len(), "check", "checks")));
            for w in &loaded.warnings {
                note(format!("note: {}", ratchet_core::render::sanitize(&w.to_string())));
            }
            Some(loaded.plan)
        }
        Ok(None) => {
            record("error", format!("{} not found and no ```rule block in a guidance file; run `ratchet init`", paths::CHECKS_FILE));
            None
        }
        Err(e) => {
            record("error", format!("the rules do not load: {e:#}"));
            None
        }
    };

    if let Some(plan) = &plan {
        let expected = settings::hook_stamp(plan);
        let det = detect_harnesses(&root);
        let manifest = Manifest::load(&state_dir);
        let mut hooks_installed = false;

        if overrides.disabled {
            record(
                "error",
                "Ratchet is off on this machine (`ratchet off` or the circuit breaker); `ratchet on` restores it"
                    .to_string(),
            );
        }

        for &adapter in harness::all() {
            let id = adapter.id();
            let stamp = adapter.stamp(&root);
            if matches!(stamp, Ok(Some(_))) {
                hooks_installed = true;
            }
            let wanted = det.contains(id)
                || manifest.has_harness(id)
                || (id != HarnessId::Claude && !adapter.detect_in_repo(&root).is_empty());

            if !overrides.disabled && (wanted || !matches!(stamp, Ok(None))) {
                let prefix = if id == HarnessId::Claude {
                    "hooks block".to_string()
                } else {
                    format!("{} hooks", id.as_str())
                };
                let is_shared = adapter.has_shared_hooks(&root);
                let hooks_file_label = if is_shared {
                    adapter.shared_hooks_rel_path().unwrap_or(adapter.hooks_rel_path())
                } else {
                    adapter.hooks_rel_path()
                };
                match &stamp {
                    Ok(Some(s)) if *s == expected => {
                        if is_shared {
                            record("ok", format!("{prefix} in sync (shared, stamp {s}, {hooks_file_label})"));
                        } else if id == HarnessId::Claude {
                            record("ok", format!("hooks block in sync (stamp {s})"));
                        } else {
                            record("ok", format!("{prefix} in sync (stamp {s}, {})", adapter.hooks_rel_path()));
                        }
                    }
                    Ok(Some(s)) if is_shared => record(
                        "error",
                        format!(
                            "{prefix} out of date (shared, stamp {s}, rules {expected}); run `ratchet sync --shared` or `ratchet doctor --fix`"
                        ),
                    ),
                    Ok(Some(s)) => record(
                        "error",
                        format!(
                            "{prefix} out of date (stamp {s}, rules {expected}); run `ratchet sync` or `ratchet doctor --fix`"
                        ),
                    ),
                    Ok(None) if id == HarnessId::Claude => record(
                        "error",
                        format!("no hooks block in {}; run `ratchet sync` or `ratchet doctor --fix`", adapter.hooks_rel_path()),
                    ),
                    Ok(None) => record(
                        "error",
                        format!("no {prefix} in {}; run `ratchet sync --harness {}`", adapter.hooks_rel_path(), id.as_str()),
                    ),
                    Err(e) => record("error", format!("{} cannot be read: {e:#}", adapter.hooks_rel_path())),
                }
                for command in adapter.installed_binaries(&root) {
                    let cmd_path = Path::new(&command);
                    let exists = cmd_path.is_file();
                    let verb = if id == HarnessId::Claude { "names" } else { "name" };
                    record(if exists { "ok" } else { "error" }, format!("{prefix} {verb} {command}"));
                    if exists && paths::is_ephemeral_binary(cmd_path) {
                        record("warn", format!("{prefix} binary {command} is in an ephemeral path (target/ or /tmp/)"));
                    }
                    if exists && !same_binary_path(cmd_path, &binary) {
                        record(
                            "warn",
                            format!("{prefix} binary {command} differs from current binary {}", binary.display()),
                        );
                    }
                }
            }
        }

        // Claude-specific check: `disableAllHooks: true` in `.claude/settings.local.json`.
        if let Ok(text) = fs::read_to_string(paths::settings_local_path(&root)) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                if value.get("disableAllHooks").and_then(|v| v.as_bool()) == Some(true) {
                    record("error", format!("{} sets disableAllHooks", paths::SETTINGS_LOCAL_FILE));
                }
            }
        }

        // Plan cache health.
        let cache_ok = if fix {
            plan_io::read_cache(&root, &state_dir).is_some()
        } else {
            cache_fresh_before || !hooks_installed
        };
        if hooks_installed || cache_existed_before {
            record(
                if cache_ok { "ok" } else { "error" },
                if cache_ok {
                    "plan cache is fresh".to_string()
                } else {
                    "plan.cache.json was missing or corrupt; run `ratchet doctor --fix`".to_string()
                },
            );
        }

        let failing: Vec<&str> = plan
            .rules
            .iter()
            .filter(|r| matches!(run_fixtures(r), FixtureOutcome::Ran { ref failures, .. } if !failures.is_empty()))
            .map(|r| r.id.as_str())
            .collect();
        record(
            if failing.is_empty() { "ok" } else { "error" },
            if failing.is_empty() {
                "all fixtures pass".to_string()
            } else {
                format!("fixtures fail: {} (`ratchet test`)", failing.join(", "))
            },
        );
    }

    if let Some(m_note) = managed_settings_note() {
        record("error", m_note);
    }
    if !overrides.wrong.is_empty() {
        let ids: Vec<&str> = overrides.wrong.iter().map(String::as_str).collect();
        note(format!("local overrides (ratchet wrong): {}", ids.join(", ")));
    }
    let active_waivers = overrides.waivers.iter().filter(|w| w.is_active(state::now_secs())).count();
    if active_waivers > 0 {
        note(format!("active one-shot approvals (ratchet approve): {active_waivers}"));
    }
    record(
        if overrides.tripped_sessions == 0 { "ok" } else { "error" },
        format!("circuit breaker: tripped in {} consecutive session(s)", overrides.tripped_sessions),
    );
    if !fixes_applied.is_empty() {
        note(format!("fixes applied: {}", fixes_applied.join("; ")));
    }
    note(format!("state directory {}", state_dir.display()));

    let events = state::read_events(&state_dir).unwrap_or_default();
    let recent: Vec<&Event> =
        events.iter().filter(|e| matches!(e.kind, EventKind::FailOpen | EventKind::Deferral)).rev().take(20).collect();
    if recent.is_empty() {
        note("no fail-open or deferral events recorded".to_string());
    } else {
        note(format!("last {} fail-open and deferral events (newest first):", recent.len()));
        for e in recent {
            let kind = if e.kind == EventKind::FailOpen { "fail-open" } else { "deferral" };
            let detail: String = e.detail.chars().take(100).collect();
            note(format!("  {} {kind:9} {:18} {}", e.ts, e.surface, detail.replace('\n', " ")));
        }
    }

    let slow_events: Vec<&Event> = events.iter().filter(|e| e.kind == EventKind::SlowHook).collect();
    let max_slow_ms = slow_events.iter().filter_map(|e| e.duration_ms).max();
    if slow_events.is_empty() {
        note("no slow-hook events recorded".to_string());
    } else {
        let slowest = slow_events
            .iter()
            .max_by_key(|e| e.duration_ms.unwrap_or(0))
            .copied();
        let slowest_summary = match slowest {
            Some(e) => {
                let ms_part = e.duration_ms.map(|m| format!("{m} ms on ")).unwrap_or_default();
                let rule_part = e.rule_id.as_deref().map(|r| format!(" ({r})")).unwrap_or_default();
                format!("max {ms_part}{}{rule_part}", e.surface)
            }
            None => String::new(),
        };
        record(
            "warn",
            format!(
                "{} recorded ({slowest_summary}); check plan cache or slow `check: command` rules",
                plural(slow_events.len(), "slow hook", "slow hooks"),
            ),
        );
        let recent_slow: Vec<&Event> = slow_events.iter().rev().take(10).copied().collect();
        note(format!("last {} slow-hook events (newest first):", recent_slow.len()));
        for e in &recent_slow {
            let ms_label = e.duration_ms.map(|m| format!("{m}ms")).unwrap_or_else(|| "-".to_string());
            let rule_label = e.rule_id.as_deref().map(|r| format!("[{r}] ")).unwrap_or_default();
            let detail: String = e.detail.chars().take(100).collect();
            note(format!("  {} slow-hook {:12} {:7} {rule_label}{}", e.ts, e.surface, ms_label, detail.replace('\n', " ")));
        }
    }

    if json {
        let recent_slow_json: Vec<serde_json::Value> = slow_events
            .iter()
            .rev()
            .take(10)
            .map(|e| {
                serde_json::json!({
                    "ts": e.ts,
                    "surface": e.surface,
                    "rule_id": e.rule_id,
                    "duration_ms": e.duration_ms,
                    "detail": e.detail,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "version": 1,
            "ratchet_version": env!("CARGO_PKG_VERSION"),
            "ok": problems == 0,
            "problems": problems,
            "warnings": warnings,
            "fixes_applied": fixes_applied,
            "checks": checks_out,
            "notes": notes,
            "slow_hooks": {
                "count": slow_events.len(),
                "max_ms": max_slow_ms,
                "recent": recent_slow_json,
            },
            "state_dir": state_dir.display().to_string(),
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    }
    Ok(if problems == 0 { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

const EXIT_CLEAN: i32 = 0;
const EXIT_FINDINGS: i32 = 1;
const EXIT_COULD_NOT_EVALUATE: i32 = 3;

fn check(ci: bool, staged: bool, json: bool, base: Option<&str>, head: Option<&str>) -> i32 {
    match check_inner(ci, staged, json, base, head) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ratchet check: could not evaluate: {e:#}");
            EXIT_COULD_NOT_EVALUATE
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn is_zero_sha(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b == b'0')
}

/// Candidate base revisions, most specific first.
fn base_candidates(explicit: Option<&str>) -> Vec<String> {
    if let Some(b) = explicit {
        return vec![b.to_string()];
    }
    let mut out = Vec::new();
    if let Some(sha) = env_nonempty("CI_MERGE_REQUEST_DIFF_BASE_SHA") {
        out.push(sha);
    }
    for var in ["GITHUB_BASE_REF", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "BUILDKITE_PULL_REQUEST_BASE_BRANCH"] {
        if let Some(branch) = env_nonempty(var) {
            out.push(format!("origin/{branch}"));
            out.push(branch);
        }
    }
    for var in ["GITHUB_EVENT_BEFORE", "CI_COMMIT_BEFORE_SHA"] {
        if let Some(sha) = env_nonempty(var).filter(|s| !is_zero_sha(s.trim())) {
            out.push(sha);
        }
    }
    out.extend(["origin/HEAD", "origin/main", "origin/master", "main", "master"].map(String::from));
    out
}

fn short_rev(rev: &str) -> &str {
    if rev.len() >= 40 && rev.chars().all(|c| c.is_ascii_hexdigit()) {
        &rev[..12]
    } else {
        rev
    }
}

fn gh_escape(s: &str, property: bool) -> String {
    let mut out = s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    if property {
        out = out.replace(':', "%3A").replace(',', "%2C");
    }
    out
}

fn finding_to_json(f: &Finding) -> serde_json::Value {
    serde_json::json!({
        "rule_id": f.rule_id,
        "level": f.level.as_str(),
        "path": f.path,
        "line": f.line,
        "message": f.message,
        "observed": f.observed,
    })
}

fn print_finding(f: &Finding, annotate: bool) {
    let place = match (&f.path, f.line) {
        (Some(p), Some(l)) => format!("{p}:{l}"),
        (Some(p), None) => p.clone(),
        _ => "-".to_string(),
    };
    let message = f.message.replace('\n', " ");
    outln!("  {:7}  {}  {}  {}", f.level.as_str(), f.rule_id, place, message);
    if annotate {
        let command = match f.level {
            Level::Enforce => "error",
            Level::Ask | Level::Warn => "warning",
            Level::Shadow => "notice",
        };
        let mut props = Vec::new();
        if let Some(p) = &f.path {
            props.push(format!("file={}", gh_escape(p, true)));
        }
        if let Some(l) = f.line {
            props.push(format!("line={l}"));
        }
        props.push(format!("title={}", gh_escape(&format!("ratchet {} ({})", f.rule_id, f.level.as_str()), true)));
        outln!("::{command} {}::{}", props.join(","), gh_escape(&f.message, false));
    }
}

const DEFAULT_CMD_CHECK_TIMEOUT_SECS: u32 = 30;
const MAX_CMD_CHECK_TIMEOUT_SECS: u32 = 300;
const MAX_CMD_CHECK_OUTPUT: usize = 4096;
const MAX_CMD_SNIPPET_BYTES: usize = 240;

fn read_bounded(reader: &mut dyn Read, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max {
                    let take = n.min(max - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    out
}

fn format_cmd_snippet(stdout: &[u8], stderr: &[u8]) -> String {
    let pick = |raw: &[u8]| -> String {
        let text = String::from_utf8_lossy(raw);
        let clean = render::sanitize(&text);
        clean.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let err = pick(stderr);
    let out = pick(stdout);
    let combined = match (err.is_empty(), out.is_empty()) {
        (false, false) => format!("{err} | {out}"),
        (false, true) => err,
        (true, false) => out,
        (true, true) => return String::new(),
    };
    render::truncate_bytes(&combined, MAX_CMD_SNIPPET_BYTES)
}

fn evaluate_command_checks(root: &Path, plan: &Plan, changes: &ChangeSet, deadline: Instant) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in plan.rules_of(Kind::Artifact) {
        let Some(ArtifactCheck::Command(check)) = rule.artifact() else { continue };
        let in_scope = if rule.scope.paths.is_empty() && rule.scope.exclude.is_empty() {
            true
        } else {
            changes.files.iter().any(|f| artifact::scope_matches(&rule.scope, &f.path))
        };
        if !in_scope {
            continue;
        }
        let timeout_secs = check.timeout_secs.unwrap_or(DEFAULT_CMD_CHECK_TIMEOUT_SECS).clamp(1, MAX_CMD_CHECK_TIMEOUT_SECS);
        let cmd_deadline = (Instant::now() + Duration::from_secs(u64::from(timeout_secs))).min(deadline);
        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.arg("/C").arg(&check.command);
            c
        } else {
            let mut c = std::process::Command::new("sh");
            c.arg("-c").arg(&check.command);
            c
        };
        cmd.current_dir(root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                findings.push(command_check_finding(
                    rule,
                    format!("failed to run `{}`: {e}", check.command),
                    format!("{} (spawn error: {e})", check.command),
                ));
                continue;
            }
        };
        let (out_tx, out_rx) = std::sync::mpsc::channel();
        if let Some(mut r) = child.stdout.take() {
            std::thread::spawn(move || {
                let _ = out_tx.send(read_bounded(&mut r, MAX_CMD_CHECK_OUTPUT));
            });
        } else {
            let _ = out_tx.send(Vec::new());
        }
        let (err_tx, err_rx) = std::sync::mpsc::channel();
        if let Some(mut r) = child.stderr.take() {
            std::thread::spawn(move || {
                let _ = err_tx.send(read_bounded(&mut r, MAX_CMD_CHECK_OUTPUT));
            });
        } else {
            let _ = err_tx.send(Vec::new());
        }

        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() < cmd_deadline => std::thread::sleep(Duration::from_millis(5)),
                Ok(None) => {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let drain_budget = Duration::from_millis(50);
        let stdout = out_rx.recv_timeout(drain_budget).unwrap_or_default();
        let stderr = err_rx.recv_timeout(drain_budget).unwrap_or_default();
        let snippet = format_cmd_snippet(&stdout, &stderr);

        if timed_out {
            let detail = if snippet.is_empty() {
                format!("timed out after {timeout_secs}s")
            } else {
                format!("timed out after {timeout_secs}s: {snippet}")
            };
            findings.push(command_check_finding(
                rule,
                detail.clone(),
                format!("{} ({detail})", check.command),
            ));
            continue;
        }
        let Some(status) = status else {
            findings.push(command_check_finding(
                rule,
                format!("failed while waiting for `{}`", check.command),
                format!("{} (wait error)", check.command),
            ));
            continue;
        };
        if status.success() {
            continue;
        }
        let exit_label = match status.code() {
            Some(code) => format!("exit {code}"),
            None => "killed by signal".to_string(),
        };
        let detail = if snippet.is_empty() {
            exit_label
        } else {
            format!("{exit_label}: {snippet}")
        };
        findings.push(command_check_finding(
            rule,
            detail.clone(),
            format!("{} ({detail})", check.command),
        ));
    }
    findings
}

fn command_check_finding(rule: &Rule, detail: String, observed: String) -> Finding {
    let base = rule.message.trim();
    let message = if base.is_empty() {
        detail
    } else {
        format!("{base} ({detail})")
    };
    Finding {
        rule_id: rule.id.clone(),
        kind: Kind::Artifact,
        level: rule.level,
        message,
        fix: rule.fix.clone(),
        source: rule.from.source.clone(),
        source_line: rule.from.line,
        quote: rule.from.quote.clone(),
        path: None,
        line: None,
        observed: Some(observed),
        heuristic: false,
    }
}

fn check_inner(ci: bool, staged: bool, json: bool, base: Option<&str>, head: Option<&str>) -> Result<i32> {
    let root = find_root()?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let annotate = ci && !json && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true");

    if staged {
        return check_staged(&root, json, deadline);
    }
    if !ci {
        return check_worktree(&root, base, json, deadline);
    }

    let head = head.unwrap_or("HEAD");
    let mut merge_base = None;
    let mut tried = Vec::new();
    for candidate in base_candidates(base) {
        match git::merge_base(&root, &candidate, head, deadline) {
            Ok(mb) if !mb.trim().is_empty() => {
                merge_base = Some((candidate, mb.trim().to_string()));
                break;
            }
            _ => tried.push(candidate),
        }
    }
    let Some((base_name, mb)) = merge_base else {
        let shallow_hint = if common_git_dir(&root).join("shallow").exists() {
            " (this is a shallow clone: set `fetch-depth: 0` in actions/checkout)"
        } else {
            " (in CI shallow clones, set `fetch-depth: 0` in actions/checkout)"
        };
        bail!("no base revision found (tried {}); pass --base <rev>{shallow_hint}", tried.join(", "));
    };

    let read_at_base = |path: &str| -> Option<String> {
        git::show_file(&root, &mb, path, deadline).ok().flatten().and_then(|b| String::from_utf8(b).ok())
    };
    let read_at_head = |path: &str| -> Option<String> {
        git::show_file(&root, head, path, deadline).ok().flatten().and_then(|b| String::from_utf8(b).ok())
    };
    // The plan of a commit is its checks.yaml plus the rule blocks of its
    // guidance files (`plan_io::load_plan_at`); where a rule lives makes no
    // difference below.
    let base_loaded = plan_io::load_plan_at(&root, &mb, &read_at_base, deadline).context("the rules at the base commit")?;
    let head_loaded = plan_io::load_plan_at(&root, head, &read_at_head, deadline);

    // Rules come from the base commit, so a change cannot choose its own rules.
    // `head_for_weaken` is the head plan (or why it does not load) when
    // there are base rules to compare it with.
    let (plan, base_origins, rules_from, warnings, head_for_weaken) = match (base_loaded, head_loaded) {
        (Some(loaded), head_loaded) => (loaded.plan, loaded.origins, "base commit", loaded.warnings, Some(head_loaded)),
        (None, Ok(Some(loaded))) => {
            (loaded.plan, loaded.origins, "head commit: the rules are new in this range", loaded.warnings, None)
        }
        (None, Err(e)) => return Err(e.context("the rules at the head commit")),
        (None, Ok(None)) => {
            if json {
                outln!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "version": 1,
                        "mode": "ci",
                        "base": mb,
                        "head": head,
                        "findings": [],
                        "weakenings": [],
                        "summary": { "enforce": 0, "warn": 0, "shadow": 0, "undeclared_weakenings": 0 },
                    }))?
                );
            } else {
                outln!(
                    "ratchet check: no rules ({} or rule blocks) at {} or {}; nothing to check.",
                    paths::CHECKS_FILE,
                    short_rev(&mb),
                    head
                );
            }
            return Ok(EXIT_CLEAN);
        }
    };

    let changes = git::range_changes(&root, &mb, head, deadline)?;
    if !json {
        outln!(
            "ratchet check: {}..{} (base {}) · {} from the {} · {} changed",
            short_rev(&mb),
            short_rev(head),
            base_name,
            plural(plan.rules_of(Kind::Artifact).count(), "artifact rule", "artifact rules"),
            rules_from,
            plural(changes.files.len(), "file", "files"),
        );
        for w in &warnings {
            outln!("  note: {}", ratchet_core::render::sanitize(&w.to_string()));
        }
    }

    let mut findings = artifact::evaluate_artifacts(&plan, &changes);
    findings.extend(evaluate_command_checks(&root, &plan, &changes, deadline));
    ratchet_core::types::sort_findings(&mut findings);
    if !json {
        for f in &findings {
            print_finding(f, annotate);
        }
    }
    let enforce = findings.iter().filter(|f| f.level == Level::Enforce).count();
    let warn = findings.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)).count();
    let shadow = findings.iter().filter(|f| f.level == Level::Shadow).count();

    // In CI every committed enforce artifact rule is evaluated, or the job fails.
    let unevaluated: Vec<&str> = plan
        .rules
        .iter()
        .filter(|r| r.kind == Kind::Artifact && !r.is_supported() && r.level == Level::Enforce)
        .map(|r| r.id.as_str())
        .collect();

    // No-weaken: compare the head rules with the base rules.
    let mut undeclared = 0usize;
    let mut weakenings_json = Vec::new();
    if let Some(head_loaded) = head_for_weaken {
        let (head_plan, head_origins) = match head_loaded {
            Ok(None) => (None, BTreeMap::new()),
            Ok(Some(loaded)) => (Some(loaded.plan), loaded.origins),
            Err(e) => {
                if !json {
                    outln!("  no-weaken: the rules at the head commit do not load: {e:#}");
                    if annotate {
                        outln!("::error file={},title=ratchet no-weaken::the rules at the head commit do not load", paths::CHECKS_FILE);
                    }
                }
                weakenings_json.push(serde_json::json!({
                    "rule_id": null,
                    "file": paths::CHECKS_FILE,
                    "what": format!("the rules at the head commit do not load: {e:#}"),
                    "declared": false,
                }));
                undeclared += 1;
                (Some(plan.clone()), BTreeMap::new())
            }
        };
        let origin_file = |rule_id: &str| -> &str {
            head_origins
                .get(rule_id)
                .or_else(|| base_origins.get(rule_id))
                .map_or(paths::CHECKS_FILE, |o| o.file())
        };
        let mut weakenings = weaken::weakenings(&plan, head_plan.as_ref());
        // A rewritten pattern with a swapped fixture has the same fixture
        // counts: run the base commit's fixtures against the head rule.
        if let Some(head_plan) = &head_plan {
            for was in plan.rules.iter().filter(|r| r.level == Level::Enforce) {
                let Some(now) = head_plan.rule(&was.id) else { continue };
                if std::mem::discriminant(&now.spec) != std::mem::discriminant(&was.spec)
                    || (now.spec == was.spec && now.scope == was.scope)
                {
                    continue;
                }
                let mut probe = now.clone();
                probe.tests = was.tests.clone();
                if let FixtureOutcome::Ran { failures, .. } = run_fixtures(&probe) {
                    if let Some(lost) = failures.iter().find(|f| f.ends_with("expected a hit")) {
                        let what = lost.trim_end_matches(": expected a hit");
                        weakenings.push(weaken::Weakening {
                            rule_id: was.id.clone(),
                            what: format!("no longer catches a fixture it caught at the base commit ({what})"),
                            declared: now.demote_reason.is_some(),
                        });
                    }
                }
            }
            weakenings.sort();
        }
        for w in weakenings {
            let file = origin_file(&w.rule_id);
            weakenings_json.push(serde_json::json!({
                "rule_id": w.rule_id,
                "file": file,
                "what": w.what,
                "declared": w.declared,
            }));
            if w.declared {
                if !json {
                    outln!("  no-weaken: {} {} (declared with a reason; for human review)", w.rule_id, w.what);
                    if annotate {
                        outln!(
                            "::notice file={},title=ratchet declared weakening::{}",
                            gh_escape(file, true),
                            gh_escape(&format!("{} {}", w.rule_id, w.what), false)
                        );
                    }
                }
            } else {
                undeclared += 1;
                if !json {
                    outln!("  no-weaken: {} {} without a recorded reason (use `ratchet demote {} --reason \"...\"`)", w.rule_id, w.what, w.rule_id);
                    if annotate {
                        outln!(
                            "::error file={},title=ratchet no-weaken::{}",
                            gh_escape(file, true),
                            gh_escape(&format!("{} {} without a recorded reason", w.rule_id, w.what), false)
                        );
                    }
                }
            }
        }
    }

    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "ci",
            "base": mb,
            "head": head,
            "files_changed": changes.files.len(),
            "findings": findings.iter().map(finding_to_json).collect::<Vec<_>>(),
            "weakenings": weakenings_json,
            "summary": {
                "enforce": enforce,
                "warn": warn,
                "shadow": shadow,
                "undeclared_weakenings": undeclared,
            },
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        outln!(
            "Result: {} enforce · {} warn · {} shadow · {}",
            plural(enforce, "finding", "findings"),
            warn,
            shadow,
            plural(undeclared, "undeclared weakening", "undeclared weakenings"),
        );
    }
    if enforce > 0 || undeclared > 0 {
        return Ok(EXIT_FINDINGS);
    }
    if !unevaluated.is_empty() {
        eprintln!(
            "ratchet check: could not evaluate enforce rule(s) {}: their check type is not built in this version",
            unevaluated.join(", ")
        );
        return Ok(EXIT_COULD_NOT_EVALUATE);
    }
    Ok(EXIT_CLEAN)
}

/// `ratchet check --staged`: staged changes only (for git pre-commit hooks).
fn check_staged(root: &Path, json: bool, deadline: Instant) -> Result<i32> {
    let Some(loaded) = plan_io::load_plan(root)? else {
        if json {
            let doc = serde_json::json!({
                "version": 1,
                "mode": "staged",
                "files_changed": 0,
                "findings": [],
                "summary": { "enforce": 0, "warn": 0, "shadow": 0 },
            });
            outln!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            outln!("ratchet check: no rules; nothing to check.");
        }
        return Ok(EXIT_CLEAN);
    };
    let changes = git::staged_changes(root, deadline)?;
    let mut findings = artifact::evaluate_artifacts(&loaded.plan, &changes);
    findings.extend(evaluate_command_checks(root, &loaded.plan, &changes, deadline));
    ratchet_core::types::sort_findings(&mut findings);
    let enforce = findings.iter().filter(|f| f.level == Level::Enforce).count();
    let warn = findings.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)).count();
    let shadow = findings.iter().filter(|f| f.level == Level::Shadow).count();
    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "staged",
            "files_changed": changes.files.len(),
            "findings": findings.iter().map(finding_to_json).collect::<Vec<_>>(),
            "summary": { "enforce": enforce, "warn": warn, "shadow": shadow },
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        outln!(
            "ratchet check: staged changes · {} · {} staged",
            plural(loaded.plan.rules_of(Kind::Artifact).count(), "artifact rule", "artifact rules"),
            plural(changes.files.len(), "file", "files"),
        );
        for f in &findings {
            print_finding(f, false);
        }
        outln!(
            "Result: {} enforce · {} warn · {} shadow",
            plural(enforce, "finding", "findings"),
            warn,
            shadow,
        );
    }
    Ok(if enforce > 0 { EXIT_FINDINGS } else { EXIT_CLEAN })
}

/// `ratchet check` without `--ci` or `--staged`: the working tree (and untracked files)
/// against `--base` (default `HEAD`), with the rules in the working tree.
fn check_worktree(root: &Path, base: Option<&str>, json: bool, deadline: Instant) -> Result<i32> {
    let loaded = load(root)?;
    let base = match base {
        Some(b) => b.to_string(),
        None => git::head(root, deadline)?.unwrap_or_default(),
    };
    let changes = git::session_changes(root, &base, None, deadline)?;
    let mut findings = artifact::evaluate_artifacts(&loaded.plan, &changes);
    findings.extend(evaluate_command_checks(root, &loaded.plan, &changes, deadline));
    ratchet_core::types::sort_findings(&mut findings);
    let enforce = findings.iter().filter(|f| f.level == Level::Enforce).count();
    let warn = findings.iter().filter(|f| matches!(f.level, Level::Warn | Level::Ask)).count();
    let shadow = findings.iter().filter(|f| f.level == Level::Shadow).count();
    if json {
        let doc = serde_json::json!({
            "version": 1,
            "mode": "worktree",
            "base": if base.is_empty() { None } else { Some(&base) },
            "files_changed": changes.files.len(),
            "findings": findings.iter().map(finding_to_json).collect::<Vec<_>>(),
            "summary": { "enforce": enforce, "warn": warn, "shadow": shadow },
        });
        outln!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        outln!(
            "ratchet check: working tree against {} · {} · {} changed",
            if base.is_empty() { "the empty tree" } else { short_rev(&base) },
            plural(loaded.plan.rules_of(Kind::Artifact).count(), "artifact rule", "artifact rules"),
            plural(changes.files.len(), "file", "files"),
        );
        for f in &findings {
            print_finding(f, false);
        }
        outln!(
            "Result: {} enforce · {} warn · {} shadow",
            plural(enforce, "finding", "findings"),
            warn,
            shadow,
        );
    }
    Ok(if enforce > 0 { EXIT_FINDINGS } else { EXIT_CLEAN })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{GuidanceFile, GuidanceKind, Language, Toolchain};

    /// `example_hit` answers per example what `run_fixtures` answers per rule.
    #[test]
    fn single_examples_use_the_hook_matchers() {
        let text = "ratchet: 1\nchecks:\n  - id: pnpm-only\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { program: [npm, npx] }\n    message: m\n  - id: lockfile\n    kind: action\n    from: { source: A.md, quote: q }\n    level: shadow\n    match: { write: [\"**/pnpm-lock.yaml\"] }\n    message: m\n  - id: no-skip\n    kind: artifact\n    from: { source: A.md, quote: q }\n    level: shadow\n    scope: { paths: [\"test/**\"] }\n    check: { line: { pattern: \"\\\\.skip\\\\(\" } }\n    message: m\n";
        let plan = checks::parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")).plan;
        let rule = |id: &str| plan.rule(id).unwrap();
        assert_eq!(example_hit(rule("pnpm-only"), "sh -c 'npx tsc'"), Some(true));
        assert_eq!(example_hit(rule("pnpm-only"), "pnpm add ms"), Some(false));
        assert_eq!(example_hit(rule("lockfile"), "packages/a/pnpm-lock.yaml"), Some(true));
        assert_eq!(example_hit(rule("lockfile"), "package.json"), Some(false));
        assert_eq!(example_hit(rule("no-skip"), "test.skip('x', () => {})"), Some(true));
        assert_eq!(example_hit(rule("no-skip"), "test('x', () => {})"), Some(false));
    }

    #[test]
    fn exclude_lines_are_recognised() {
        let file = HarnessId::Claude.hooks_rel_path();
        assert!(is_exclude_line(".claude/settings.local.json", file));
        assert!(is_exclude_line("/.claude/settings.local.json  ", file));
        assert!(!is_exclude_line("# .claude/settings.local.json", file));
        assert!(!is_exclude_line(".claude/settings.json", file));
        assert!(is_exclude_line("/.agents/hooks.json", HarnessId::Antigravity.hooks_rel_path()));
        assert!(!is_exclude_line("/.agents/hooks.json", file));
    }

    #[test]
    fn base_candidates_prefer_the_explicit_revision() {
        assert_eq!(base_candidates(Some("abc")), ["abc"]);
        let inferred = base_candidates(None);
        assert!(inferred.ends_with(&["origin/HEAD".to_string(), "origin/main".into(), "origin/master".into(), "main".into(), "master".into()]));
    }

    #[test]
    fn github_escaping() {
        assert_eq!(gh_escape("a,b:c\n50%", true), "a%2Cb%3Ac%0A50%25");
        assert_eq!(gh_escape("a,b:c", false), "a,b:c");
    }

    #[test]
    fn short_rev_only_shortens_full_hashes() {
        assert_eq!(short_rev("0123456789abcdef0123456789abcdef01234567"), "0123456789ab");
        assert_eq!(short_rev("origin/main"), "origin/main");
    }

    fn sentence(line: u32, text: &str) -> guidance::Sentence {
        guidance::Sentence { source: "CLAUDE.md".into(), line, text: text.into(), heading: None, normative: true, hedged: false }
    }

    fn all_toolchain_proposals() -> Vec<(&'static str, catalogue::Proposals)> {
        let texts = [
            "Never run npm, npx, yarn or pip.",
            "Never commit with --no-verify.",
            "Never force-push.",
            "Tests must pass before you finish.",
            "Never hand-edit the lockfile.",
            "Never edit a migration that has shipped.",
            "Never add .only or .skip to tests.",
            "Do not add @ts-ignore, noqa or other lint suppressions.",
            "Don't use vi.mock or jest.mock.",
            "Never edit .env files.",
            "Never run `terraform apply`.",
            "Never run `docker compose down -v`.",
            "Never run `git reset --hard`.",
        ];
        let sentences: Vec<_> = texts.iter().enumerate().map(|(i, t)| sentence(i as u32 + 1, t)).collect();
        let toolchains = [
            ("pnpm", "pnpm-lock.yaml", "pnpm test", Language::Node),
            ("yarn", "yarn.lock", "yarn test", Language::Node),
            ("npm", "package-lock.json", "npm test", Language::Node),
            ("bun", "bun.lock", "bun test", Language::Node),
            ("uv", "uv.lock", "uv run pytest", Language::Python),
            ("poetry", "poetry.lock", "poetry run pytest", Language::Python),
            ("cargo", "Cargo.lock", "cargo test", Language::Rust),
            ("cargo", "Cargo.lock", "make test", Language::Unknown),
        ];
        toolchains
            .into_iter()
            .map(|(pm, lock, test_cmd, language)| {
                let tc = Toolchain {
                    package_manager: Some(pm.into()),
                    lockfile: Some(lock.into()),
                    test_command: Some(test_cmd.into()),
                    language,
                    migration_dirs: vec![],
                };
                (pm, catalogue::propose(&sentences, &tc))
            })
            .collect()
    }

    /// Every template the catalogue can emit must pass its own fixtures
    /// through the real matchers.
    #[test]
    fn catalogue_fixtures_hold_for_every_toolchain() {
        for (pm, p) in all_toolchain_proposals() {
            assert!(p.proposals.len() >= 10, "{pm}: {} proposals", p.proposals.len());
            for prop in &p.proposals {
                match run_fixtures(&prop.rule) {
                    FixtureOutcome::Ran { failures, total } => {
                        assert!(failures.is_empty(), "{pm} / {}: {failures:?}", prop.rule.id);
                        assert!(total >= 2, "{pm} / {}", prop.rule.id);
                    }
                    other => panic!("{pm} / {}: {other:?}", prop.rule.id),
                }
            }
        }
    }

    /// Every proposal survives the write/parse round trip and can be promoted.
    #[test]
    fn catalogue_round_trips_through_checks_yaml() {
        for (pm, p) in all_toolchain_proposals() {
            let rules: Vec<Rule> = p.proposals.iter().map(|p| p.rule.clone()).collect();
            let text = checks::render_checks(&rules, &prose_comments(&p.left_as_prose));
            let parsed = checks::parse_checks(text.as_bytes()).unwrap_or_else(|e| panic!("{pm}: {e:?}\n{text}"));
            assert_eq!(parsed.plan.rules.len(), rules.len());
            for (written, read) in rules.iter().zip(&parsed.plan.rules) {
                let mut written = written.clone();
                written.from.line = None;
                assert_eq!(&written, read, "{pm} / {} round trip", written.id);
            }
            // Promotable: fixtures of both polarities survive the round trip.
            let mut promoted = text.clone();
            for r in &rules {
                promoted = checks::set_level(&promoted, &r.id, Level::Enforce, None).unwrap_or_else(|e| panic!("{pm} / {}: {e}", r.id));
            }
            assert!(checks::parse_checks(promoted.as_bytes()).is_ok(), "{pm}");
        }
    }

    fn real_sentences(text: &str) -> Vec<guidance::Sentence> {
        guidance::split_sentences("CLAUDE.md", text)
    }

    fn cargo_toolchain() -> Toolchain {
        Toolchain {
            package_manager: Some("cargo".into()),
            lockfile: None,
            test_command: Some("cargo test".into()),
            language: Language::Rust,
            migration_dirs: vec![],
        }
    }

    /// Review findings: a check from a hedged sentence carries a cap that
    /// is stored, validated and survives the round trip; and every sentence
    /// the splitter recognises ends as a proposal or as prose.
    #[test]
    fn hedged_sentences_are_capped_and_none_is_dropped() {
        let text = "We generally prefer pnpm over npm when possible.\nYou might want to run tests before finishing, if time permits.\nTry to avoid --no-verify unless necessary.\nConsider using cargo fmt.\n";
        let sentences = real_sentences(text);
        assert_eq!(sentences.len(), 4);
        assert!(sentences.iter().all(|s| s.hedged && s.normative), "{sentences:?}");
        let p = catalogue::propose(&sentences, &cargo_toolchain());
        // Every recognised sentence is quoted by a proposal or listed as prose.
        for s in &sentences {
            let proposed = p.proposals.iter().any(|x| x.rule.from.quote == s.text);
            let prose = p.left_as_prose.iter().any(|x| x.text == s.text);
            assert!(proposed || prose, "dropped: {}", s.text);
        }
        let no_verify = p.proposals.iter().find(|x| x.rule.id == "no-verify").expect("no-verify proposed");
        assert!(no_verify.hedged);
        assert_eq!(no_verify.rule.max_level, Some(Level::Warn));
        let fresh = p.proposals.iter().find(|x| x.rule.id == "tests-fresh").expect("tests-fresh proposed");
        assert_eq!(fresh.rule.max_level, Some(Level::Warn));

        let rules: Vec<Rule> = p.proposals.iter().map(|x| x.rule.clone()).collect();
        let yaml = checks::render_checks(&rules, &[]);
        assert!(yaml.contains("    level: shadow\n    max_level: warn\n"), "{yaml}");
        let parsed = checks::parse_checks(yaml.as_bytes()).unwrap();
        assert_eq!(parsed.plan.rule("no-verify").unwrap().max_level, Some(Level::Warn));
        // warn is allowed, enforce is refused by validation.
        let warn = checks::set_level(&yaml, "no-verify", Level::Warn, None).unwrap();
        let err = checks::set_level(&warn, "no-verify", Level::Enforce, None).unwrap_err();
        assert!(err.message.contains("above `max_level: warn`"), "{err}");

        // A firm sentence has no cap.
        let firm = catalogue::propose(&real_sentences("Never commit with --no-verify.\n"), &cargo_toolchain());
        assert_eq!(firm.proposals[0].rule.max_level, None);
    }

    /// Review findings on generated git rules and fix lines.
    #[test]
    fn generated_git_rules_fit_their_sentence() {
        let hit = |rule: &Rule, command: &str| action::rule_matches_commands(rule, &lex(command));
        let p = catalogue::propose(
            &real_sentences("Never force-push to main.\nNEVER use `git add -A`.\nNever commit with --no-verify.\n"),
            &cargo_toolchain(),
        );
        let rule = |id: &str| p.proposals.iter().find(|x| x.rule.id == id).unwrap_or_else(|| panic!("{id}")).rule.clone();
        for r in p.proposals.iter().map(|x| &x.rule) {
            assert!(matches!(run_fixtures(r), FixtureOutcome::Ran { ref failures, .. } if failures.is_empty()), "{}: {:?}", r.id, run_fixtures(r));
        }

        // Only the named branch is protected, in every spelling of a force push.
        let force = rule("no-force-push");
        for command in [
            "git push -f origin main",
            "git push --force origin main",
            "git push origin main --force",
            "git push origin +main",
            "git push origin +HEAD:main",
            "git push --force-with-lease origin main",
            "git push -f origin HEAD:refs/heads/main",
            "git push -f",
            "git push --force origin",
            "git -C sub push -f",
        ] {
            assert!(hit(&force, command), "{command}");
        }
        for command in [
            "git push origin main",
            "git push",
            "git push -u origin main",
            "git push -f origin my-feature",
            "git push origin my-feature --force-with-lease",
            "git push origin +my-feature",
            "git push -f origin maintenance",
            "git commit -m 'git push -f origin main'",
            "echo git push -f origin main",
        ] {
            assert!(!hit(&force, command), "{command}");
        }

        // The other spelling of a quoted flag is covered too.
        let add = rule("no-git-add-a");
        for command in ["git add -A", "git add --all", "git add -Av"] {
            assert!(hit(&add, command), "{command}");
        }
        assert!(!hit(&add, "git add src"));

        // Option values are not flags.
        let verify = rule("no-verify");
        for command in ["git commit -mnew", "git commit -uno -m x", "git commit -Cnotes", "git commit -m -n"] {
            assert!(!hit(&verify, command), "{command}");
        }
        assert!(hit(&verify, "git commit -nm x"));

        // Without a branch in the sentence, every force push is covered.
        let any = catalogue::propose(&real_sentences("Never force-push.\n"), &cargo_toolchain());
        let force = &any.proposals[0].rule;
        assert!(hit(force, "git push -f origin my-feature"));
        assert!(!hit(force, "git push -of origin main"));
    }

    #[test]
    fn package_manager_fix_lines_are_real_commands() {
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: None,
            language: Language::Node,
            migration_dirs: vec![],
        };
        let p = catalogue::propose(&real_sentences("Always use pnpm, never npm.\n"), &tc);
        let mut rule = p.proposals[0].rule.clone();
        rule.level = Level::Enforce;
        let plan = Plan { version: 1, rules: vec![rule.clone()], source_hash: String::new(), replaces_personal: false };
        let fix = |command: &str| action::evaluate_command(&plan, &lex(command)).first().and_then(|f| f.fix.clone());
        assert_eq!(fix("npm ci").as_deref(), Some("pnpm install --frozen-lockfile"));
        assert_eq!(fix("npm install zod").as_deref(), Some("pnpm install zod"));
        assert_eq!(fix("npx tsc").as_deref(), Some("pnpm dlx tsc"));
        // Read-only questions about the tool are not the rule's business.
        for command in ["npm --version", "npx --version", "npm -v", "npm install --help"] {
            assert_eq!(fix(command), None, "{command}");
            assert!(!action::rule_matches_commands(&rule, &lex(command)), "{command}");
        }
    }

    #[test]
    fn init_screen_is_stable() {
        let files = vec![GuidanceFile { path: ".claude/skills/ts/SKILL.md".into(), kind: GuidanceKind::Skill }];
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            language: Language::Node,
            migration_dirs: vec![],
        };
        let sentences = vec![
            guidance::Sentence {
                source: ".claude/skills/ts/SKILL.md".into(),
                line: 7,
                text: "Never run npm, npx or yarn.".into(),
                heading: None,
                normative: true,
                hedged: false,
            },
            guidance::Sentence {
                source: ".claude/skills/ts/SKILL.md".into(),
                line: 9,
                text: "Name classes after the domain, never the framework.".into(),
                heading: None,
                normative: true,
                hedged: false,
            },
        ];
        let p = catalogue::propose(&sentences, &tc);
        let selected = vec![true; p.proposals.len()];
        let claude_det = DetectedHarnesses {
            reasons: BTreeMap::from([(HarnessId::Claude, vec![".claude/"])]),
        };
        let screen = render_screen(
            &files,
            &tc,
            &p.proposals,
            &p.left_as_prose,
            &ScreenOpts {
                selected: &selected,
                level: Level::Enforce,
                inline: false,
                no_hooks: false,
                git_hook: false,
                ci: false,
                harnesses: &claude_det,
                from_starter_packs: false,
            },
            None,
        );
        let expected = "\
Read 1 guidance file (1 skill) · pnpm · `pnpm test`
Harnesses: claude (.claude/)

 2 checks proposed, ENFORCE by default (blocks violations with fix hints; downgrade anytime with --level warn|shadow or `ratchet demote`)
    #  id                   kind        pack                source
    1  pnpm-only            action      package-manager     .claude/skills/ts/SKILL.md:7
    2  no-second-lockfile   artifact    package-manager     .claude/skills/ts/SKILL.md:7
 1 sentence left as prose (p)

 Writes: .ratchet/checks.yaml (new, commit this) · .claude/settings.local.json (local, pre-tool enforcement hooks)
";
        assert_eq!(screen, expected);
        assert_eq!(
            prose_comments(&p.left_as_prose),
            ["\"Name classes after the domain, never the framework.\" -> no matching check template (.claude/skills/ts/SKILL.md:9)"]
        );

        // Antigravity-only screen names .agents/hooks.json, not .claude/settings.local.json.
        let agy_det = DetectedHarnesses {
            reasons: BTreeMap::from([(HarnessId::Antigravity, vec![".agents/"])]),
        };
        let agy_screen = render_screen(
            &files,
            &tc,
            &p.proposals,
            &p.left_as_prose,
            &ScreenOpts {
                selected: &selected,
                level: Level::Shadow,
                inline: false,
                no_hooks: false,
                git_hook: false,
                ci: false,
                harnesses: &agy_det,
                from_starter_packs: false,
            },
            None,
        );
        assert!(agy_screen.contains(".agents/hooks.json"));
        assert!(agy_screen.contains("SHADOW (observed in the background"));
        assert!(!agy_screen.contains(".claude/settings.local.json"));
    }

    #[test]
    fn toggle_indices_and_harness_detection() {
        assert_eq!(parse_toggle_indices("1", 5), Some(vec![0]));
        assert_eq!(parse_toggle_indices("1,3", 5), Some(vec![0, 2]));
        assert_eq!(parse_toggle_indices("2-4", 5), Some(vec![1, 2, 3]));
        assert_eq!(parse_toggle_indices("0", 5), None);
        assert_eq!(parse_toggle_indices("6", 5), None);
        assert_eq!(parse_toggle_indices("bad", 5), None);

        let dir = std::env::temp_dir().join(format!("ratchet-harness-detect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".agents")).unwrap();
        let det = detect_harnesses_with_path(&dir, None);
        assert_eq!(det.targets(), BTreeSet::from([HarnessId::Antigravity]));
        assert_eq!(det.reasons.get(&HarnessId::Antigravity), Some(&vec![".agents/"]));

        let dir2 = std::env::temp_dir().join(format!("ratchet-harness-gemini-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).unwrap();
        fs::write(dir2.join("GEMINI.md"), "# rules\n").unwrap();
        let det2 = detect_harnesses_with_path(&dir2, None);
        assert_eq!(det2.targets(), BTreeSet::from([HarnessId::Gemini]));
        assert_eq!(det2.reasons.get(&HarnessId::Gemini), Some(&vec!["GEMINI.md"]));

        let dir3 = std::env::temp_dir().join(format!("ratchet-harness-both-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir3);
        fs::create_dir_all(&dir3).unwrap();
        fs::write(dir3.join("CLAUDE.md"), "# rules\n").unwrap();
        fs::write(dir3.join("GEMINI.md"), "# rules\n").unwrap();
        fs::create_dir_all(dir3.join(".amp")).unwrap();
        fs::write(dir3.join(".windsurfrules"), "rules\n").unwrap();
        let det3 = detect_harnesses_with_path(&dir3, None);
        assert_eq!(
            det3.targets(),
            BTreeSet::from([HarnessId::Claude, HarnessId::Gemini, HarnessId::Amp, HarnessId::Windsurf])
        );

        let dir4 = std::env::temp_dir().join(format!("ratchet-harness-codex-cursor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir4);
        fs::create_dir_all(dir4.join(".codex")).unwrap();
        fs::write(dir4.join(".cursorrules"), "Use pnpm.\n").unwrap();
        let det4 = detect_harnesses_with_path(&dir4, None);
        assert_eq!(det4.targets(), BTreeSet::from([HarnessId::Codex, HarnessId::Cursor]));
        assert_eq!(det4.reasons.get(&HarnessId::Codex), Some(&vec![".codex/"]));
        assert_eq!(det4.reasons.get(&HarnessId::Cursor), Some(&vec![".cursorrules"]));

        // Comma-separated & `all` --harness resolution across all 9 harnesses.
        let combo = resolve_targets(&dir4, Some("claude,cursor,amp,opencode")).unwrap();
        assert_eq!(
            combo.targets(),
            BTreeSet::from([HarnessId::Claude, HarnessId::Cursor, HarnessId::Amp, HarnessId::OpenCode])
        );
        let all_t = resolve_targets(&dir4, Some("all")).unwrap();
        assert_eq!(all_t.targets().len(), 9);
        for id in HarnessId::ALL.into_iter().filter(|id| !id.is_user_wide()) {
            assert!(all_t.contains(id), "missing {id}");
        }
        // Hermes edits a user-level file, so `all` leaves it out and naming it selects it.
        assert!(!all_t.contains(HarnessId::Hermes));
        assert_eq!(
            resolve_targets(&dir4, Some("hermes")).unwrap().targets(),
            BTreeSet::from([HarnessId::Hermes])
        );
        fs::write(dir4.join(".hermes.md"), "Use pnpm.
").unwrap();
        assert!(detect_harnesses_with_path(&dir4, None).targets().contains(&HarnessId::Hermes));
        assert!(resolve_targets(&dir4, Some("claude,bogus")).is_err());

        // Legacy manifest.json backwards compatibility.
        let legacy = Manifest::from_json(r#"{"claude": true, "codex": true, "exclude_line_added": true}"#);
        assert_eq!(legacy.harnesses, BTreeSet::from([HarnessId::Claude, HarnessId::Codex]));
        assert_eq!(legacy.exclude_harnesses, BTreeSet::from([HarnessId::Claude]));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir3);
        let _ = fs::remove_dir_all(&dir4);
    }

    #[test]
    fn starter_pack_fallback_proposes_valid_rules() {
        let tc = Toolchain {
            package_manager: Some("pnpm".into()),
            lockfile: Some("pnpm-lock.yaml".into()),
            test_command: Some("pnpm test".into()),
            language: Language::Node,
            migration_dirs: vec![],
        };
        let props = starter_pack_fallback(&tc);
        assert!(props.iter().any(|p| p.rule.id == "no-verify"), "{props:?}");
        assert!(props.iter().any(|p| p.rule.id == "pnpm-only"), "{props:?}");
        assert!(props.iter().any(|p| p.rule.id == "tests-fresh"), "{props:?}");
        assert!(props.iter().any(|p| p.rule.id == "no-skipped-tests"), "{props:?}");
    }

    #[test]
    fn duration_and_utc_helpers() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
        assert!(parse_duration_secs("7x").is_err());
        assert!(parse_duration_secs("d").is_err());
        assert_eq!(format_utc_ts(0), "1970-01-01 00:00:00Z");
        assert_eq!(format_utc_ts(1_700_000_000), "2023-11-14 22:13:20Z");
    }
}

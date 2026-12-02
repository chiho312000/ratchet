//! The Hermes Agent shell hooks, in `<Hermes home>/config.yaml`
//! (`$HERMES_HOME`, else `~/.hermes`, or `%LOCALAPPDATA%\hermes` on Windows).
//! Only the default profile is covered.
//!
//! Hermes reads shell hooks only from the user-level config, never from the
//! repo. So this adapter is user-wide, unlike the other harnesses:
//!
//! - One `hooks:` entry for each of `pre_tool_call`, `post_tool_call` and
//!   `pre_verify` runs `ratchet hook <event> --harness hermes`. The payload
//!   carries `cwd` (the working directory of the Hermes process), so Ratchet
//!   finds the repo and its rules at run time. It does nothing in a repo
//!   without rules, or when Hermes was not started inside the repo.
//! - The entries are shared by every repo. `ratchet off` / `uninstall` in a
//!   repo forgets that repo; the entries go when the last repo is removed.
//!   (The hook also checks each repo's own `disabled` marker.)
//! - Ratchet edits only its own entries. A handler is Ratchet's when its
//!   `command` invokes `hook <event> ... --harness hermes`. Every other key
//!   and hook stays as Ratchet found it.
//! - The commands carry no `--stamp`: one global entry cannot match the rules
//!   hash of every repo. The per-repo stamp is kept in the repo's state
//!   directory instead (`hermes-stamp`).
//! - The file is parsed and written again, so YAML comments are lost. The
//!   first time Ratchet changes a file, it keeps a copy next to it
//!   (`config.yaml.ratchet-bak`). Removing restores that copy when nothing
//!   else changed.
//! - Hermes asks the user to approve each new hook command on first use.
//!   Ratchet never writes that approval for the user.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ratchet_core::types::{HookEventName, Plan};
use serde_yaml_ng::{Mapping, Value};

use crate::settings::{handlers_for, hook_stamp, SyncReport};
use crate::{paths, state};

/// The value of `--harness` in the hook commands.
pub const HARNESS_ARG: &str = "hermes";
/// Shown in messages in place of the real (user-specific) config path.
pub const CONFIG_DISPLAY: &str = "<Hermes home>/config.yaml";
/// Repo files and directories that mean "this repo is used with Hermes".
pub const REPO_MARKERS: [&str; 3] = [".hermes.md", "HERMES.md", ".hermes"];

/// File in the repo state directory that records the rules stamp of the last sync.
const STAMP_FILE: &str = "hermes-stamp";
/// Copy of the original config, kept next to it.
const BACKUP_SUFFIX: &str = ".ratchet-bak";

/// `(hermes event, tool-name regex, timeout in seconds)`.
const EVENTS: [(&str, Option<&str>, u32); 3] = [
    ("pre_tool_call", None, 5),
    ("post_tool_call", Some("terminal"), 5),
    ("pre_verify", None, 15),
];

fn env_path(name: &str) -> Option<PathBuf> {
    match std::env::var_os(name) {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => None,
    }
}

/// The Hermes home, resolved as Hermes does for its default profile:
/// `$HERMES_HOME`, else `%LOCALAPPDATA%\hermes` on Windows, else `~/.hermes`
/// (plus `$HERMES_DATA_DIR_SUFFIX`).
fn hermes_home() -> PathBuf {
    if let Some(home) = env_path("HERMES_HOME") {
        return home;
    }
    let suffix = std::env::var("HERMES_DATA_DIR_SUFFIX").unwrap_or_default();
    let user_home = || env_path("HOME").or_else(|| env_path("USERPROFILE")).unwrap_or_else(|| PathBuf::from("."));
    if cfg!(windows) {
        let base = env_path("LOCALAPPDATA").unwrap_or_else(|| user_home().join("AppData").join("Local"));
        return base.join(format!("hermes{suffix}"));
    }
    user_home().join(format!(".hermes{suffix}"))
}

/// `<Hermes home>/config.yaml`. Not created.
pub fn config_path() -> PathBuf {
    hermes_home().join("config.yaml")
}

/// Maps a Hermes event name to the matching Ratchet event, for the events
/// Hermes has. Ratchet's own names are accepted too.
pub fn parse_event(event: &str) -> Option<HookEventName> {
    match event {
        "pre_tool_call" => Some(HookEventName::PreToolUse),
        "post_tool_call" => Some(HookEventName::PostToolUse),
        "pre_verify" => Some(HookEventName::Stop),
        "on_session_start" => Some(HookEventName::SessionStart),
        other => HookEventName::parse(other),
    }
}

/// POSIX single-quoting. Hermes splits the command with `shlex.split`, so
/// single quotes keep spaces and backslashes in a path.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn command_line(binary: &str, event: &str) -> String {
    format!("{} hook {event} --harness {HARNESS_ARG}", sh_quote(binary))
}

/// True when `cmd` runs `ratchet hook ... --harness hermes`.
fn is_ratchet_command(cmd: &str) -> bool {
    let words: Vec<&str> = cmd.split_whitespace().collect();
    words.contains(&"hook") && words.windows(2).any(|w| w[0] == "--harness" && w[1] == HARNESS_ARG)
}

fn is_ratchet_entry(entry: &Value) -> bool {
    entry.get("command").and_then(Value::as_str).is_some_and(is_ratchet_command)
}

fn command_binary(cmd: &str) -> Option<String> {
    match cmd.strip_prefix('\'') {
        Some(rest) => rest.split_once("' hook ").map(|(bin, _)| bin.replace("'\\''", "'")),
        None => cmd.split_whitespace().next().map(str::to_owned),
    }
}

fn key(s: &str) -> Value {
    Value::String(s.to_owned())
}

/// Events (of [`EVENTS`]) that already have a Ratchet entry in `doc`.
fn installed_events(doc: &Value) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    let Some(hooks) = doc.get("hooks").and_then(Value::as_mapping) else { return out };
    for &(event, _, _) in &EVENTS {
        if hooks
            .get(event)
            .and_then(Value::as_sequence)
            .is_some_and(|list| list.iter().any(is_ratchet_entry))
        {
            out.insert(event);
        }
    }
    out
}

/// The Hermes events `plan` needs hooks for.
fn wanted_events(plan: &Plan) -> BTreeSet<&'static str> {
    let specs = handlers_for(plan);
    let has = |event: HookEventName| specs.iter().any(|h| h.event == event);
    let mut out = BTreeSet::new();
    if has(HookEventName::PreToolUse) {
        out.insert("pre_tool_call");
    }
    if has(HookEventName::PostToolUse) {
        out.insert("post_tool_call");
    }
    if has(HookEventName::Stop) {
        out.insert("pre_verify");
    }
    out
}

/// Pure: returns `doc` without any Ratchet Hermes entries. Foreign keys and
/// hooks (including `hooks.outbound`) stay as they were.
pub fn strip_hooks_block(doc: &Value) -> Value {
    let Some(root) = doc.as_mapping() else { return doc.clone() };
    let Some(hooks) = root.get("hooks").and_then(Value::as_mapping) else { return doc.clone() };
    let mut touched = false;
    let mut new_hooks = Mapping::new();
    for (event, entries) in hooks {
        let Some(list) = entries.as_sequence() else {
            new_hooks.insert(event.clone(), entries.clone());
            continue;
        };
        let kept: Vec<Value> = list.iter().filter(|e| !is_ratchet_entry(e)).cloned().collect();
        if kept.len() == list.len() {
            new_hooks.insert(event.clone(), entries.clone());
            continue;
        }
        touched = true;
        if !kept.is_empty() {
            new_hooks.insert(event.clone(), Value::Sequence(kept));
        }
    }
    if !touched {
        return doc.clone();
    }
    let mut new_root = Mapping::new();
    for (k, v) in root {
        if k.as_str() == Some("hooks") {
            if !new_hooks.is_empty() {
                new_root.insert(k.clone(), Value::Mapping(new_hooks.clone()));
            }
        } else {
            new_root.insert(k.clone(), v.clone());
        }
    }
    Value::Mapping(new_root)
}

/// Pure: returns `doc` with Ratchet's Hermes entries for `binary` and the
/// `wanted` events, plus the number of entries. Events that other repos
/// already installed stay installed.
pub fn apply_hooks_block(doc: &Value, binary: &str, wanted: &BTreeSet<&'static str>) -> (Value, usize) {
    let mut events = installed_events(doc);
    events.extend(wanted.iter().copied());
    let mut out = strip_hooks_block(doc);
    if events.is_empty() {
        return (out, 0);
    }
    if !out.is_mapping() {
        out = Value::Mapping(Mapping::new());
    }
    let Some(root) = out.as_mapping_mut() else { return (out, 0) };
    if !matches!(root.get("hooks"), Some(Value::Mapping(_))) {
        root.insert(key("hooks"), Value::Mapping(Mapping::new()));
    }
    let Some(Value::Mapping(hooks)) = root.get_mut("hooks") else { return (out, 0) };
    let mut count = 0usize;
    for &(event, matcher, timeout) in &EVENTS {
        if !events.contains(event) {
            continue;
        }
        let mut entry = Mapping::new();
        if let Some(m) = matcher {
            entry.insert(key("matcher"), key(m));
        }
        entry.insert(key("command"), key(&command_line(binary, event)));
        entry.insert(key("timeout"), Value::Number(timeout.into()));
        let mut list = match hooks.get(event) {
            Some(Value::Sequence(s)) => s.clone(),
            _ => Vec::new(),
        };
        list.push(Value::Mapping(entry));
        hooks.insert(key(event), Value::Sequence(list));
        count += 1;
    }
    (out, count)
}

/// Pure: binary paths named by Ratchet's Hermes entries, sorted and deduplicated.
pub fn find_binaries(doc: &Value) -> Vec<String> {
    let Some(hooks) = doc.get("hooks").and_then(Value::as_mapping) else { return Vec::new() };
    let mut out: Vec<String> = hooks
        .iter()
        .filter_map(|(_, entries)| entries.as_sequence())
        .flatten()
        .filter(|e| is_ratchet_entry(e))
        .filter_map(|e| e.get("command")?.as_str().and_then(command_binary))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn read_doc(path: &Path) -> Result<Option<(String, Value)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let value: Value = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("{} is not valid YAML; fix or remove it", path.display()))?;
    let value = if value.is_null() { Value::Mapping(Mapping::new()) } else { value };
    if !value.is_mapping() {
        bail!("{} is not a YAML mapping; fix or remove it", path.display());
    }
    Ok(Some((text, value)))
}

fn render(value: &Value) -> Result<String> {
    serde_yaml_ng::to_string(value).context("rendering the Hermes config")
}

fn backup_path(config: &Path) -> PathBuf {
    let mut name = config.as_os_str().to_owned();
    name.push(BACKUP_SUFFIX);
    PathBuf::from(name)
}

/// Writes Ratchet's Hermes hooks for `plan` into the user-level config.
/// `state_dir` is the repo's state directory, which gets the stamp record.
pub fn sync_in(_root: &Path, plan: &Plan, bin_path: &Path, state_dir: &Path) -> Result<SyncReport> {
    let path = config_path();
    let existing = read_doc(&path)?;
    let stamp = hook_stamp(plan);
    let wanted = wanted_events(plan);
    let old_value = existing.as_ref().map(|(_, v)| v.clone()).unwrap_or_else(|| Value::Mapping(Mapping::new()));
    let (new_value, handlers) = apply_hooks_block(&old_value, &bin_path.to_string_lossy(), &wanted);
    let mut report = SyncReport { changed: false, handlers, sync_handlers: handlers, stamp: stamp.clone() };
    if !wanted.is_empty() && std::fs::create_dir_all(state_dir).is_ok() {
        let _ = state::write_atomic(&state_dir.join(STAMP_FILE), stamp.as_bytes());
    }
    if handlers == 0 || (new_value == old_value && existing.is_some()) {
        return Ok(report);
    }
    if let Some((text, _)) = &existing {
        // Keep the newest copy that has none of Ratchet's entries.
        if installed_events(&old_value).is_empty() {
            let _ = std::fs::write(backup_path(&path), text.as_bytes());
        }
    } else if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let new_text = render(&new_value)?;
    if existing.as_ref().map(|(t, _)| t.as_str()) != Some(new_text.as_str()) {
        state::write_atomic(&path, new_text.as_bytes())?;
        report.changed = true;
    }
    Ok(report)
}

/// True when another repo (a sibling of `state_dir`) still has Hermes synced.
fn other_repos_synced(state_dir: &Path) -> bool {
    let Some(parent) = state_dir.parent() else { return false };
    let Ok(entries) = std::fs::read_dir(parent) else { return false };
    entries.flatten().any(|e| e.path() != state_dir && e.path().join(STAMP_FILE).is_file())
}

/// Forgets `state_dir`'s repo. The user-level entries are shared by every
/// repo, so they are removed only when no other repo still has Hermes synced.
pub fn remove_in(_root: &Path, state_dir: &Path) -> Result<bool> {
    let had_record = std::fs::remove_file(state_dir.join(STAMP_FILE)).is_ok();
    if other_repos_synced(state_dir) {
        return Ok(had_record);
    }
    let path = config_path();
    let Some((old_text, old_value)) = read_doc(&path)? else { return Ok(false) };
    let new_value = strip_hooks_block(&old_value);
    if new_value == old_value {
        return Ok(false);
    }
    let backup = backup_path(&path);
    if let Ok(original) = std::fs::read_to_string(&backup) {
        let original_value = serde_yaml_ng::from_str::<Value>(&original)
            .ok()
            .map(|v| if v.is_null() { Value::Mapping(Mapping::new()) } else { v });
        if original_value.as_ref() == Some(&new_value) {
            if original != old_text {
                state::write_atomic(&path, original.as_bytes())?;
            }
            let _ = std::fs::remove_file(&backup);
            return Ok(true);
        }
    }
    let new_text = render(&new_value)?;
    if new_text != old_text {
        state::write_atomic(&path, new_text.as_bytes())?;
    }
    Ok(true)
}

/// The rules stamp of the last sync of `root`, when Ratchet's entries are
/// still in the user-level config.
pub fn stamp(root: &Path) -> Result<Option<String>> {
    stamp_in(&paths::state_dir(root))
}

/// [`stamp`] with an explicit state directory (for tests).
pub fn stamp_in(state_dir: &Path) -> Result<Option<String>> {
    // The repo record comes first: a repo that never used Hermes must not
    // read, or fail on, the user's config.
    let Some(stamp) = std::fs::read_to_string(state_dir.join(STAMP_FILE))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let Some((_, doc)) = read_doc(&config_path())? else { return Ok(None) };
    Ok((!installed_events(&doc).is_empty()).then_some(stamp))
}

/// Binaries named by Ratchet's Hermes entries in the user-level config.
pub fn installed_binaries() -> Vec<String> {
    read_doc(&config_path())
        .ok()
        .flatten()
        .map(|(_, v)| find_binaries(&v))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_from_bytes;
    use crate::testutil::temp_dir;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    const PLAN_YAML: &str = r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
"#;

    fn plan() -> Plan {
        plan_from_bytes(PLAN_YAML.as_bytes(), &|_| None).unwrap().plan
    }

    fn yaml(text: &str) -> Value {
        serde_yaml_ng::from_str(text).unwrap()
    }

    fn all_events() -> BTreeSet<&'static str> {
        EVENTS.iter().map(|e| e.0).collect()
    }

    #[test]
    fn parse_event_maps_hermes_names() {
        assert_eq!(parse_event("pre_tool_call"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("post_tool_call"), Some(HookEventName::PostToolUse));
        assert_eq!(parse_event("pre_verify"), Some(HookEventName::Stop));
        assert_eq!(parse_event("PreToolUse"), Some(HookEventName::PreToolUse));
        assert_eq!(parse_event("on_session_end"), None);
    }

    #[test]
    fn apply_keeps_user_config_and_is_idempotent() {
        let doc = yaml(
            "model: x\nhooks:\n  pre_tool_call:\n    - command: ~/mine.sh\n  outbound:\n    - url: https://e.x\n      events: [on_session_end]\n",
        );
        let (once, n) = apply_hooks_block(&doc, "/opt/ratchet", &all_events());
        assert_eq!(n, 3);
        assert_eq!(once["model"], yaml("x"));
        assert_eq!(once["hooks"]["outbound"][0]["url"], yaml("https://e.x"));
        let pre = once["hooks"]["pre_tool_call"].as_sequence().unwrap();
        assert_eq!(pre.len(), 2);
        assert_eq!(pre[0]["command"], yaml("~/mine.sh"));
        assert_eq!(
            pre[1]["command"],
            Value::String("'/opt/ratchet' hook pre_tool_call --harness hermes".to_owned())
        );
        assert_eq!(once["hooks"]["post_tool_call"][0]["matcher"], yaml("terminal"));
        let (twice, _) = apply_hooks_block(&once, "/opt/ratchet", &all_events());
        assert_eq!(once, twice);
        assert_eq!(find_binaries(&once), vec!["/opt/ratchet".to_owned()]);
        assert_eq!(strip_hooks_block(&once), strip_hooks_block(&doc));
        assert_eq!(strip_hooks_block(&once)["hooks"]["pre_tool_call"].as_sequence().unwrap().len(), 1);
    }

    #[test]
    fn apply_keeps_events_installed_by_other_repos() {
        let (full, _) = apply_hooks_block(&Value::Null, "/b", &all_events());
        let only_pre = BTreeSet::from(["pre_tool_call"]);
        let (again, n) = apply_hooks_block(&full, "/b", &only_pre);
        assert_eq!(n, 3);
        assert_eq!(full, again);
    }

    #[test]
    fn strip_drops_empty_hooks_key_and_quotes_survive() {
        let (doc, _) = apply_hooks_block(&yaml("model: x\n"), "/odd 'path'/ratchet", &all_events());
        assert_eq!(find_binaries(&doc), vec!["/odd 'path'/ratchet".to_owned()]);
        let stripped = strip_hooks_block(&doc);
        assert_eq!(stripped, yaml("model: x\n"));
    }

    #[test]
    fn sync_stamp_and_remove_roundtrip_in_a_temp_home() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let home = temp_dir("hermes-home");
        let root = temp_dir("hermes-root");
        let state_root = temp_dir("hermes-state-root");
        let state = state_root.join("repo-a");
        std::env::set_var("HERMES_HOME", &home);
        let config = home.join("config.yaml");
        let original = "# my config\nmodel: x\n";
        std::fs::write(&config, original).unwrap();

        let plan = plan();
        let repo_state = state.clone();
        let rep = sync_in(&root, &plan, Path::new("/abs/bin/ratchet"), &repo_state).unwrap();
        assert!(rep.changed && rep.handlers >= 1);
        assert_eq!(stamp_in(&repo_state).unwrap().as_deref(), Some(hook_stamp(&plan).as_str()));
        assert_eq!(installed_binaries(), vec!["/abs/bin/ratchet".to_owned()]);
        assert!(!sync_in(&root, &plan, Path::new("/abs/bin/ratchet"), &repo_state).unwrap().changed);

        // Another repo has no stamp record, so it reads as not synced.
        let other = state_root.join("repo-b");
        assert_eq!(stamp_in(&other).unwrap(), None);

        // Two repos share the entries: removing the first keeps them.
        sync_in(&root, &plan, Path::new("/abs/bin/ratchet"), &other).unwrap();
        assert!(remove_in(&root, &repo_state).unwrap());
        assert_eq!(installed_binaries(), vec!["/abs/bin/ratchet".to_owned()]);
        assert_eq!(stamp_in(&repo_state).unwrap(), None);
        assert!(stamp_in(&other).unwrap().is_some());

        assert!(remove_in(&root, &other).unwrap());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), original, "backup restores comments");
        assert!(installed_binaries().is_empty());
        assert!(!remove_in(&root, &repo_state).unwrap());

        std::env::remove_var("HERMES_HOME");
    }
}

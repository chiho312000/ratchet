//! The Hermes Agent adapter: `ratchet hook <event> --harness hermes`.
//!
//! Hermes runs the command as a shell hook and pipes one JSON object to stdin:
//! `{hook_event_name, tool_name, tool_input, session_id, cwd, profile, extra}`.
//! `cwd` is the working directory of the Hermes process, not of the session:
//! a terminal call's absolute `workdir` is used instead when it has one.
//! `tool_name` and `tool_input` are `null` for events that are not tool calls.
//! `extra` holds the event-specific fields (`result`, `status` and `duration_ms`
//! for `post_tool_call`; `attempt` and `changed_paths` for `pre_verify`).
//!
//! Tool names: `terminal` (`command`), `write_file` (`path`, `content`),
//! `patch` (`path`, `new_string`; or a V4A `patch` body with
//! `*** Update File:` headers) and `read_file` (`path`).
//!
//! Out (exit 0 and JSON on stdout):
//! - `pre_tool_call` Deny -> `{"decision":"block","reason":"..."}`;
//! - `pre_verify` (the stop gate) Block -> `{"decision":"block","reason":"..."}`;
//! - Warn, notices, `Allow` and `post_tool_call` -> empty stdout. Hermes has
//!   no channel for a warning on these events.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use ratchet_core::types::{HookEventName, HookOutput};
use serde_json::{json, Value};

use crate::{copy_write_content, fail_closed_on_corrupt, handle_claude_entry, Harness, Options};

pub use ratchet_io::hermes::{parse_event, HARNESS_ARG};

const SHELL_TOOLS: [&str; 2] = ["terminal", "Bash"];
const WRITE_TOOLS: [&str; 2] = ["write_file", "Write"];
const PATCH_TOOLS: [&str; 2] = ["patch", "apply_patch"];
const READ_TOOLS: [&str; 2] = ["read_file", "Read"];

/// Handles one Hermes event from raw stdin bytes without exiting.
/// Anything that cannot be translated fails open to silence (exit 0).
pub fn handle(event: HookEventName, stdin: &[u8], options: &Options) -> HookOutput {
    handle_entry(event, stdin, options, false, Instant::now())
}

pub(crate) fn handle_entry(
    event: HookEventName,
    stdin: &[u8],
    options: &Options,
    arm_watchdog: bool,
    started: Instant,
) -> HookOutput {
    if serde_json::from_slice::<Value>(stdin).ok().is_none_or(|v| !v.is_object()) {
        // Already in this harness's output contract (see `fail_closed_output`).
        if let Some(out) = fail_closed_on_corrupt(event, Harness::Hermes, stdin, "corrupt hook payload") {
            return out;
        }
        return HookOutput::silent();
    }
    let translated = catch_unwind(AssertUnwindSafe(|| translate_inputs(event, stdin)))
        .ok()
        .unwrap_or_default();
    if translated.is_empty() {
        return HookOutput::silent();
    }
    // A `patch` can name several files: any one that is denied denies the call.
    let inner = Options {
        stamp: options.stamp.clone(),
        pattern: None,
        quiet: options.quiet,
        harness: Harness::Hermes,
    };
    let mut last = HookOutput::silent();
    for (inner_event, payload) in &translated {
        let output = handle_claude_entry(*inner_event, payload, &inner, arm_watchdog, started);
        let out = catch_unwind(AssertUnwindSafe(|| translate_output(event, &output))).unwrap_or_default();
        if !out.stdout.is_empty() {
            return out;
        }
        last = out;
    }
    last
}

fn non_empty_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn path_of(tool_input: &Value) -> Option<String> {
    ["path", "file_path"].iter().find_map(|k| non_empty_str(tool_input, k))
}

/// Target paths and added lines of a V4A `patch` body. Its headers have the
/// same `*** Update File:` form as Codex's `apply_patch`.
fn v4a_targets(tool_input: &Value) -> Option<(Vec<String>, Option<String>)> {
    let body = non_empty_str(tool_input, "patch")?;
    let paths = crate::codex::extract_apply_patch_paths(&body);
    if paths.is_empty() {
        return None;
    }
    let added: Vec<&str> = body
        .lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| &l[1..])
        .collect();
    Some((paths, (!added.is_empty()).then(|| added.join("\n"))))
}

/// Maps a Hermes tool call to Claude-shaped `(tool, tool_input)` pairs.
fn normalize_tools(tool_name: &str, tool_input: &Value) -> Vec<(String, Value)> {
    if SHELL_TOOLS.contains(&tool_name) {
        let Some(command) = non_empty_str(tool_input, "command") else { return Vec::new() };
        let mut input = json!({ "command": command });
        if let Some(bg) = tool_input.get("background").and_then(Value::as_bool) {
            input["run_in_background"] = json!(bg);
        }
        return vec![("Bash".to_owned(), input)];
    }
    if PATCH_TOOLS.contains(&tool_name) {
        if let Some((paths, added)) = v4a_targets(tool_input) {
            return paths
                .into_iter()
                .map(|file_path| {
                    let mut input = json!({ "file_path": file_path });
                    if let Some(c) = &added {
                        input["content"] = json!(c);
                    }
                    ("Write".to_owned(), input)
                })
                .collect();
        }
        return path_of(tool_input)
            .map(|file_path| {
                let mut input = json!({ "file_path": file_path });
                copy_write_content(&mut input, tool_input);
                vec![("Edit".to_owned(), input)]
            })
            .unwrap_or_default();
    }
    if WRITE_TOOLS.contains(&tool_name) {
        return path_of(tool_input)
            .map(|file_path| {
                let mut input = json!({ "file_path": file_path });
                copy_write_content(&mut input, tool_input);
                vec![("Write".to_owned(), input)]
            })
            .unwrap_or_default();
    }
    if READ_TOOLS.contains(&tool_name) {
        return path_of(tool_input)
            .map(|file_path| vec![("Read".to_owned(), json!({ "file_path": file_path }))])
            .unwrap_or_default();
    }
    // Other tools (MCP and the rest) keep their own name for `when: tool` rules.
    let input = if tool_input.is_object() { tool_input.clone() } else { json!({}) };
    vec![(tool_name.to_owned(), input)]
}

/// True when a `post_tool_call` result shows that the command failed.
fn post_failure(payload: &Value) -> Option<String> {
    let extra = payload.get("extra").unwrap_or(&Value::Null);
    if extra.get("status").and_then(Value::as_str).is_some_and(|s| s != "ok" && s != "success") {
        let why = non_empty_str(extra, "error_message").unwrap_or_else(|| "tool call failed".to_owned());
        return Some(why);
    }
    let result = extra.get("result").and_then(Value::as_str)?;
    let parsed: Value = serde_json::from_str(result).ok()?;
    let code = parsed.get("exit_code").or_else(|| parsed.get("returncode")).and_then(Value::as_i64)?;
    (code != 0).then(|| format!("Exit code {code}"))
}

fn translate_inputs(event: HookEventName, stdin: &[u8]) -> Vec<(HookEventName, Vec<u8>)> {
    let Ok(payload) = serde_json::from_slice::<Value>(stdin) else { return Vec::new() };
    if !payload.is_object() {
        return Vec::new();
    }
    // `cwd` is the Hermes process directory. A terminal call can name its own
    // absolute `workdir`, which is the better place to look for the repo.
    let workdir = payload
        .get("tool_input")
        .and_then(|t| non_empty_str(t, "workdir"))
        .filter(|w| std::path::Path::new(w).is_absolute());
    let cwd = workdir.or_else(|| non_empty_str(&payload, "cwd")).unwrap_or_default();
    let base = || {
        json!({
            "session_id": non_empty_str(&payload, "session_id").unwrap_or_default(),
            "cwd": cwd,
        })
    };
    let encode = |value: Value, inner: HookEventName| -> Vec<(HookEventName, Vec<u8>)> {
        let mut value = value;
        value["hook_event_name"] = json!(inner.as_str());
        serde_json::to_vec(&value).ok().map(|b| vec![(inner, b)]).unwrap_or_default()
    };
    let tool_name = non_empty_str(&payload, "tool_name");
    let tool_input = payload.get("tool_input").unwrap_or(&Value::Null);
    let tool_call_id = payload.get("extra").and_then(|e| non_empty_str(e, "tool_call_id"));

    match event {
        HookEventName::SessionStart => encode(base(), event),
        HookEventName::PreToolUse => {
            let Some(tool_name) = tool_name else { return Vec::new() };
            normalize_tools(&tool_name, tool_input)
                .into_iter()
                .flat_map(|(tool, input)| {
                    let mut out = base();
                    out["tool_name"] = json!(tool);
                    out["tool_input"] = input;
                    out["tool_use_id"] = json!(tool_call_id);
                    encode(out, event)
                })
                .collect()
        }
        HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
            let Some(tool_name) = tool_name else { return Vec::new() };
            if !SHELL_TOOLS.contains(&tool_name.as_str()) {
                return Vec::new();
            }
            let Some((tool, input)) = normalize_tools(&tool_name, tool_input).into_iter().next() else {
                return Vec::new();
            };
            let mut out = base();
            out["tool_name"] = json!(tool);
            out["tool_input"] = input;
            out["tool_use_id"] = json!(tool_call_id);
            match post_failure(&payload) {
                Some(err) => {
                    out["error"] = json!(err);
                    encode(out, HookEventName::PostToolUseFailure)
                }
                None => encode(out, HookEventName::PostToolUse),
            }
        }
        HookEventName::Stop => {
            let mut out = base();
            let extra = payload.get("extra").unwrap_or(&Value::Null);
            // `attempt` counts the nudges of this turn: after the first, the stop hook is active.
            let attempt = extra.get("attempt").and_then(Value::as_i64).unwrap_or(0);
            out["stop_hook_active"] = json!(attempt > 0);
            if let Some(msg) = non_empty_str(extra, "final_response") {
                out["last_assistant_message"] = json!(msg);
            }
            encode(out, event)
        }
    }
}

/// Translates a Claude-shaped `HookOutput` into the Hermes shell-hook contract.
pub fn translate_output(event: HookEventName, output: &HookOutput) -> HookOutput {
    let block = |reason: &str| HookOutput {
        exit_code: 0,
        stdout: json!({ "decision": "block", "reason": reason }).to_string(),
        stderr: String::new(),
    };
    match event {
        HookEventName::PreToolUse => {
            if let Ok(value) = serde_json::from_str::<Value>(&output.stdout) {
                let specific = &value["hookSpecificOutput"];
                if matches!(specific["permissionDecision"].as_str(), Some("deny" | "ask")) {
                    if let Some(reason) =
                        specific["permissionDecisionReason"].as_str().filter(|r| !r.trim().is_empty())
                    {
                        return block(reason);
                    }
                }
            }
            HookOutput::silent()
        }
        HookEventName::Stop => {
            if output.exit_code == 2 && !output.stderr.trim().is_empty() {
                return block(&output.stderr);
            }
            HookOutput::silent()
        }
        HookEventName::SessionStart | HookEventName::PostToolUse | HookEventName::PostToolUseFailure => {
            HookOutput::silent()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pre(payload: Value) -> Vec<(HookEventName, Value)> {
        translate_inputs(HookEventName::PreToolUse, payload.to_string().as_bytes())
            .into_iter()
            .map(|(e, b)| (e, serde_json::from_slice(&b).unwrap()))
            .collect()
    }

    #[test]
    fn terminal_becomes_bash() {
        let out = pre(json!({
            "hook_event_name": "pre_tool_call", "tool_name": "terminal",
            "tool_input": {"command": "npm install"}, "session_id": "s", "cwd": "/r"
        }));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1["tool_name"], "Bash");
        assert_eq!(out[0].1["tool_input"]["command"], "npm install");
        assert_eq!(out[0].1["cwd"], "/r");
    }

    #[test]
    fn absolute_terminal_workdir_wins_over_process_cwd() {
        let out = pre(json!({
            "tool_name": "terminal", "cwd": "/proc/dir",
            "tool_input": {"command": "ls", "workdir": "/repo"}
        }));
        assert_eq!(out[0].1["cwd"], "/repo");
        let rel = pre(json!({
            "tool_name": "terminal", "cwd": "/proc/dir",
            "tool_input": {"command": "ls", "workdir": "sub"}
        }));
        assert_eq!(rel[0].1["cwd"], "/proc/dir");
    }

    #[test]
    fn file_tools_map_to_write_edit_read() {
        let w = pre(json!({"tool_name": "write_file", "tool_input": {"path": "a.txt", "content": "hi"}}));
        assert_eq!(w[0].1["tool_name"], "Write");
        assert_eq!(w[0].1["tool_input"]["file_path"], "a.txt");
        assert_eq!(w[0].1["tool_input"]["content"], "hi");
        let e = pre(json!({"tool_name": "patch", "tool_input": {"path": "b.ts", "old_string": "x", "new_string": "y"}}));
        assert_eq!(e[0].1["tool_name"], "Edit");
        assert_eq!(e[0].1["tool_input"]["new_string"], "y");
        let r = pre(json!({"tool_name": "read_file", "tool_input": {"path": ".env"}}));
        assert_eq!(r[0].1["tool_name"], "Read");
        assert_eq!(r[0].1["tool_input"]["file_path"], ".env");
    }

    #[test]
    fn v4a_patch_checks_every_target() {
        let body = "*** Begin Patch\n*** Update File: a.ts\n+one\n*** Add File: pnpm-lock.yaml\n+two\n*** End Patch";
        let out = pre(json!({"tool_name": "patch", "tool_input": {"patch": body}}));
        let paths: Vec<&str> = out.iter().map(|(_, v)| v["tool_input"]["file_path"].as_str().unwrap()).collect();
        assert_eq!(paths, vec!["a.ts", "pnpm-lock.yaml"]);
    }

    #[test]
    fn unknown_tool_keeps_its_name_and_null_tool_fails_open() {
        let out = pre(json!({"tool_name": "mcp_prod_drop", "tool_input": {"table": "t"}}));
        assert_eq!(out[0].1["tool_name"], "mcp_prod_drop");
        assert!(pre(json!({"tool_name": null, "tool_input": null})).is_empty());
    }

    #[test]
    fn post_tool_call_reads_exit_code_from_result() {
        let run = |extra: Value| {
            let p = json!({"tool_name": "terminal", "tool_input": {"command": "pnpm test"}, "extra": extra});
            translate_inputs(HookEventName::PostToolUse, p.to_string().as_bytes())
        };
        assert_eq!(run(json!({"result": "{\"exit_code\": 0}"}))[0].0, HookEventName::PostToolUse);
        assert_eq!(run(json!({"result": "{\"exit_code\": 1}"}))[0].0, HookEventName::PostToolUseFailure);
        assert_eq!(run(json!({"status": "error"}))[0].0, HookEventName::PostToolUseFailure);
        let write = json!({"tool_name": "write_file", "tool_input": {"path": "a"}});
        assert!(translate_inputs(HookEventName::PostToolUse, write.to_string().as_bytes()).is_empty());
    }

    #[test]
    fn pre_verify_marks_stop_hook_active_after_first_nudge() {
        let run = |attempt: i64| {
            let p = json!({"extra": {"attempt": attempt}});
            let v = translate_inputs(HookEventName::Stop, p.to_string().as_bytes());
            serde_json::from_slice::<Value>(&v[0].1).unwrap()
        };
        assert_eq!(run(0)["stop_hook_active"], false);
        assert_eq!(run(1)["stop_hook_active"], true);
    }

    #[test]
    fn deny_becomes_block_and_everything_else_is_silent() {
        let deny = HookOutput {
            exit_code: 0,
            stdout: json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                "permissionDecision": "deny", "permissionDecisionReason": "use pnpm"}})
            .to_string(),
            stderr: String::new(),
        };
        let out = translate_output(HookEventName::PreToolUse, &deny);
        assert_eq!(out.exit_code, 0);
        let v: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(v["decision"], "block");
        assert_eq!(v["reason"], "use pnpm");

        let stop = HookOutput { exit_code: 2, stdout: String::new(), stderr: "run tests".to_owned() };
        let v: Value = serde_json::from_str(&translate_output(HookEventName::Stop, &stop).stdout).unwrap();
        assert_eq!(v["reason"], "run tests");

        assert!(translate_output(HookEventName::PreToolUse, &HookOutput::silent()).stdout.is_empty());
        assert!(translate_output(HookEventName::PostToolUse, &deny).stdout.is_empty());
    }
    fn temp_rule_repo(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ratchet-hermes-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ratchet")).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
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
        std::fs::write(
            dir.join(".ratchet/checks.yaml"),
            r#"ratchet: 1
checks:
  - id: pnpm-only
    kind: action
    from: { source: AGENTS.md, quote: "Never use npm." }
    level: enforce
    match: { program: [npm] }
    message: "Use pnpm."
    tests: { match: ["npm i"], no_match: ["pnpm i"] }
  - id: no-lockfile-edit
    kind: action
    from: { source: AGENTS.md, quote: "Do not hand-edit pnpm-lock.yaml" }
    level: enforce
    match: { write: ["pnpm-lock.yaml"] }
    message: "Do not hand-edit pnpm-lock.yaml."
    tests: { match: ["pnpm-lock.yaml"], no_match: ["src/a.ts"] }
"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn denies_forbidden_command_and_lockfile_patch_in_a_repo() {
        let dir = temp_rule_repo("deny");
        let opts = Options { harness: Harness::Hermes, ..Options::default() };
        let run = |tool: &str, input: Value| {
            let payload = json!({"session_id": "h1", "cwd": dir, "tool_name": tool, "tool_input": input});
            handle(HookEventName::PreToolUse, &serde_json::to_vec(&payload).unwrap(), &opts)
        };

        assert_eq!(run("terminal", json!({"command": "pnpm install"})), HookOutput::silent());
        let denied = run("terminal", json!({"command": "npm install"}));
        assert_eq!(denied.exit_code, 0, "{denied:?}");
        let v: Value = serde_json::from_str(&denied.stdout).unwrap();
        assert_eq!(v["decision"], "block");
        assert!(v["reason"].as_str().unwrap().contains("pnpm"), "{v}");

        let body = "*** Begin Patch
*** Update File: src/a.ts
+1
*** Update File: pnpm-lock.yaml
+2
*** End Patch";
        let v: Value = serde_json::from_str(&run("patch", json!({"patch": body})).stdout).unwrap();
        assert_eq!(v["decision"], "block");
        assert!(v["reason"].as_str().unwrap().contains("pnpm-lock.yaml"), "{v}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

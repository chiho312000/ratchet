//! The `ratchet` binary.
//!
//! `ratchet hook <event>` is dispatched before clap runs, so the hot path
//! pays for no argument parsing.
#![forbid(unsafe_code)]

mod catalogue;
mod commands;
mod detect;
mod lint;
mod update;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "ratchet",
    version,
    about = "Typecheck your skills.",
    after_help = "Typical workflow:\n  \
        1. ratchet setup [--level ask|warn|shadow]              One-command onboarding (enforces by default; downgrade anytime)\n  \
        2. ratchet try <cmd>                                    Dry-run a command, --write, --read, or --tool against loaded rules\n  \
        3. ratchet lint [--fix --rules]                         Static-check skills and insert enforced rule blocks\n  \
        4. ratchet status                                       Review prevented mistakes, shadow hits, and hook sync\n  \
        5. ratchet demote <id> --to warn|shadow --reason \"...\"  Lower a rule (or `ratchet wrong <id>` to mute locally)\n  \
        6. ratchet approve [cmd]                                Allow one blocked command once without disabling the rule"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
pub(crate) enum GitHookAction {
    /// Install Ratchet's pre-commit hook block (runs `ratchet check --staged`).
    Install {
        /// Install even if an external hook manager (husky, lefthook, pre-commit) is detected.
        #[arg(long)]
        force: bool,
    },
    /// Remove Ratchet's pre-commit hook block.
    Uninstall,
    /// Show whether Ratchet's pre-commit hook is installed.
    Status,
}

#[derive(Subcommand)]
pub(crate) enum CiAction {
    /// Generate a GitHub Actions workflow (.github/workflows/ratchet.yml).
    Init {
        /// Print the workflow YAML to stdout without writing a file.
        #[arg(long)]
        print: bool,
        /// Overwrite an existing .github/workflows/ratchet.yml.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Detect guidance and toolchain, propose checks (enforced by default; use --level warn|shadow to downgrade), and install hooks.
    Init {
        /// Accept all proposals without asking (non-interactive).
        #[arg(long)]
        yes: bool,
        /// Starting level for proposed checks: enforce (default), warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Write proposed rules inline as ```rule blocks in their source guidance files.
        #[arg(long)]
        inline: bool,
        /// Preview proposed rules and backtest hits without writing any files or hooks.
        #[arg(long)]
        dry_run: bool,
        /// On an already-configured repo, add newly discovered non-duplicate proposals.
        #[arg(long)]
        merge: bool,
        /// Write only rules, do not sync harness hooks.
        #[arg(long)]
        no_hooks: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        /// Default: auto-detected from existing hooks, repo markers, or PATH.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Explicit path to the ratchet binary to write into harness hooks.
        #[arg(long, value_name = "PATH")]
        bin: Option<PathBuf>,
        /// Also install Ratchet's Git pre-commit hook (`ratchet check --staged`).
        #[arg(long)]
        git_hook: bool,
        /// Also generate .github/workflows/ratchet.yml for CI checks.
        #[arg(long)]
        ci: bool,
    },
    /// Turnkey 1-command onboarding: audit, install rules (enforced by default), sync hooks, and run fixture self-test.
    Setup {
        /// Starting level for installed rules: enforce (default), warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Write proposed rules inline as ```rule blocks in their source guidance files.
        #[arg(long)]
        inline: bool,
        /// Also install Ratchet's Git pre-commit hook (`ratchet check --staged`).
        #[arg(long)]
        git_hook: bool,
        /// Also generate .github/workflows/ratchet.yml for CI checks.
        #[arg(long)]
        ci: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        /// Default: auto-detected from existing hooks, repo markers, or PATH.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Accept and install without interactive prompts.
        #[arg(long)]
        yes: bool,
        /// Preview setup steps and fixture checks without writing any files or hooks.
        #[arg(long)]
        dry_run: bool,
    },
    /// Write hooks for detected or selected harnesses (Claude, Antigravity, Codex, Cursor, Gemini, Amp, Copilot, OpenCode, Windsurf; Hermes only when named, since it edits the user-level Hermes config).
    Sync {
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        /// Default: auto-detected from existing hooks, repo markers, or PATH.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
        /// Explicit path to the ratchet binary to write into harness hooks.
        #[arg(long, value_name = "PATH", conflicts_with = "shared")]
        bin: Option<PathBuf>,
        /// Write team-shared Claude Code hooks into `.claude/settings.json` with a graceful fallback when `ratchet` is not installed.
        #[arg(long)]
        shared: bool,
    },
    /// Scan recent git commits and local agent sessions against rules (works before `ratchet init`).
    Audit {
        /// Maximum number of recent git commits to scan.
        #[arg(long, value_name = "N", default_value_t = ratchet_io::backtest::DEFAULT_MAX_COMMITS)]
        commits: usize,
        /// Skip scanning local agent session transcripts.
        #[arg(long)]
        no_sessions: bool,
        /// Print the audit report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add a curated starter pack of checks to .ratchet/checks.yaml or inline ```rule blocks.
    Add {
        /// Name of the starter pack to add (see --list).
        pack: Option<String>,
        /// List available starter packs.
        #[arg(long)]
        list: bool,
        /// Starting level for added checks: enforce (default), warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Append rules inline as ```rule blocks to FILE (default: existing CLAUDE.md/AGENTS.md/GEMINI.md).
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "FILE")]
        inline: Option<String>,
        /// Write only rules, do not sync harness hooks.
        #[arg(long)]
        no_hooks: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
    },
    /// Deterministically verify candidate rules from stdin or a file, or generate an LLM rule-authoring prompt.
    Propose {
        /// Read candidate ```rule markdown blocks or checks.yaml rules from stdin.
        #[arg(long, conflicts_with_all = ["file", "prompt"])]
        stdin: bool,
        /// Read candidate ```rule markdown blocks or checks.yaml rules from a file.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["stdin", "prompt"])]
        file: Option<PathBuf>,
        /// Print a compact, pipe-ready LLM prompt from unchecked guidance claims (pipe into an agent, then `ratchet propose --stdin`).
        #[arg(long, conflicts_with_all = ["stdin", "file"])]
        prompt: bool,
        /// Starting level for accepted rules: enforce (default), warn, or shadow.
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
        /// Insert accepted rules inline as ```rule blocks into their source markdown files.
        #[arg(long)]
        inline: bool,
        /// Verify and report accepted/rejected rules without writing any files or hooks.
        #[arg(long)]
        dry_run: bool,
        /// Write rules only, do not sync harness hooks.
        #[arg(long)]
        no_hooks: bool,
        /// Which harness gets hooks: claude, antigravity, codex, cursor, gemini, amp, copilot, opencode, windsurf, all, or comma-separated.
        #[arg(long, value_name = "NAME")]
        harness: Option<String>,
    },
    /// Instantly dry-run a shell command, file write/read, or tool call against loaded rules.
    Try {
        /// Test a file write path instead of a shell command.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "read", "tool"])]
        write: Option<String>,
        /// Content to scan against `when: write` rules with `pattern:` (requires --write).
        #[arg(long, value_name = "TEXT", requires = "write", conflicts_with_all = ["command", "read", "tool"])]
        content: Option<String>,
        /// Test a file read path (`when: read` rules).
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "write", "tool"])]
        read: Option<String>,
        /// Test an MCP or generic tool call (`when: tool` rules).
        #[arg(long, value_name = "NAME", conflicts_with_all = ["command", "write", "read"])]
        tool: Option<String>,
        /// JSON arguments for `--tool` (default: `{}`).
        #[arg(long, value_name = "JSON", requires = "tool", conflicts_with_all = ["command", "write", "read"])]
        args: Option<String>,
        /// Print the dry-run result as JSON.
        #[arg(long)]
        json: bool,
        /// Shell command to evaluate (quote as one string or pass words directly).
        #[arg(value_name = "COMMAND", trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Raise a check's level (shadow -> warn -> enforce).
    Promote {
        /// Check id to promote (omit when using --suggested).
        id: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Promote all qualifying shadow/warn checks that have hits and 0 disputes.
        #[arg(long)]
        suggested: bool,
    },
    /// Lower a check's level and record the reason in its rule block or checks.yaml.
    Demote {
        id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        to: Option<String>,
    },
    /// Dispute a check: set it to shadow on this machine at once.
    Wrong { id: String },
    /// Allow one blocked command, file write/read, or tool call once without turning the rule off.
    Approve {
        /// Approve a file write path instead of a shell command.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "read", "tool", "list", "clear"])]
        write: Option<String>,
        /// Approve a file read path instead of a shell command.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "write", "tool", "list", "clear"])]
        read: Option<String>,
        /// Approve an MCP or generic tool call instead of a shell command.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["command", "write", "read", "list", "clear"])]
        tool: Option<String>,
        /// Scope the one-shot approval to a single rule id.
        #[arg(long, value_name = "ID", conflicts_with_all = ["list", "clear"])]
        rule: Option<String>,
        /// How long the approval stays valid (default: 2m; e.g. 60s, 5m, 1h).
        #[arg(long, value_name = "DURATION", default_value = "2m", conflicts_with_all = ["list", "clear"])]
        ttl: String,
        /// Number of uses before expiring (default: 1).
        #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100), conflicts_with_all = ["list", "clear"])]
        uses: u32,
        /// List active one-shot approvals.
        #[arg(long, conflicts_with_all = ["clear", "command", "write", "read", "tool"])]
        list: bool,
        /// Revoke all pending one-shot approvals.
        #[arg(long, conflicts_with_all = ["list", "command", "write", "read", "tool"])]
        clear: bool,
        /// Print the approval result as JSON.
        #[arg(long)]
        json: bool,
        /// Shell command to approve once (omit to approve the most recently blocked call).
        #[arg(value_name = "COMMAND", trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Show checks, levels, ROI summary and recorded hits.
    Status {
        /// Print the status report as JSON.
        #[arg(long)]
        json: bool,
        /// Show all checks, including 0-hit shadow checks.
        #[arg(long)]
        all: bool,
        /// Only count events within this window (e.g. 24h, 7d, 30m).
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
    },
    /// Inspect recent events from events.jsonl.
    Log {
        /// Filter events to one rule id.
        #[arg(long, value_name = "ID")]
        rule: Option<String>,
        /// Maximum number of events to show (newest first).
        #[arg(long, value_name = "N", default_value_t = 50)]
        limit: usize,
        /// Print events as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Diagnose (and optionally repair with --fix) the installation.
    Doctor {
        /// Repair stale/missing/ephemeral hooks, plan cache, git exclude lines, and tripped circuit breaker.
        #[arg(long)]
        fix: bool,
        /// Print the doctor report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Install, check, or remove Ratchet's Git pre-commit hook.
    GitHook {
        #[command(subcommand)]
        action: GitHookAction,
    },
    /// Generate CI workflow files for Ratchet.
    Ci {
        #[command(subcommand)]
        action: CiAction,
    },
    /// Remove the hooks block (keeps rules and local state).
    Off,
    /// Restore the hooks block and clear the disabled marker.
    On,
    /// Remove hooks, git pre-commit block, and local state.
    Uninstall {
        /// Leave .ratchet/checks.yaml in place.
        #[arg(long)]
        keep_rules: bool,
    },
    /// Update ratchet to the latest (or a specified) GitHub release.
    Update {
        /// Check whether a newer version is available without installing it.
        #[arg(long)]
        check: bool,
        /// Install a specific release tag (e.g. v0.1.1 or 0.1.1).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Re-install even if already on the target version.
        #[arg(long)]
        force: bool,
        /// Print update status/result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Typecheck skills: block syntax, examples, conflicts, unchecked claims, stale references.
    Lint {
        /// Files or directories to lint. Default: the guidance files of this repository.
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Print the diagnostics and the summary as JSON.
        #[arg(long)]
        json: bool,
        /// Warnings fail too (exit 1), and W104 is always raised.
        #[arg(long)]
        strict: bool,
        /// Show all unchecked prose/judgment claims (by default only enforceable claims are listed).
        #[arg(long)]
        all: bool,
        /// Apply strictly deterministic, safe fixes (W103/W105 case mismatches, E001 indented fences).
        #[arg(long)]
        fix: bool,
        /// Also insert `level: enforce` ```rule blocks for enforceable W102 unchecked claims (requires --fix).
        #[arg(long, requires = "fix")]
        rules: bool,
        /// Preview `--fix` changes without modifying any files.
        #[arg(long, requires = "fix")]
        dry_run: bool,
        /// Check paths in guidance files that are in no git repository against DIR
        /// (a workspace folder that holds several repositories).
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
    },
    /// Run every rule's inline examples; with --models, run the scenarios against real agents.
    Test {
        /// Agents to test against: <harness>[:<model>][@effort] (claude, agy, codex, cursor,
        /// gemini, amp, copilot, opencode), cmd:<executable>, built-in aliases (opus, sonnet,
        /// haiku, neon, flash, pro, gpt5, amp-rush, ...), or custom aliases/drivers from
        /// .ratchet/models.yaml. Comma-separated.
        #[arg(long, value_delimiter = ',', value_name = "SPEC", group = "model_mode")]
        models: Vec<String>,
        /// List built-in and custom (.ratchet/models.yaml) harnesses, aliases, and installed agent CLIs.
        #[arg(
            long,
            group = "model_mode",
            conflicts_with_all = ["models", "runs", "rule", "scenario", "enforce", "jobs", "timeout", "keep"]
        )]
        list_models: bool,
        /// Runs per scenario, model and arm.
        #[arg(long, value_name = "N", default_value_t = ratchet_modeltest::DEFAULT_RUNS, requires = "models", value_parser = clap::value_parser!(u32).range(1..))]
        runs: u32,
        /// Only scenarios that target this rule.
        #[arg(long, value_name = "ID", requires = "models")]
        rule: Option<String>,
        /// Only the scenario with this name.
        #[arg(long, value_name = "NAME", requires = "models")]
        scenario: Option<String>,
        /// Also run an arm with every rule enforced, reported beside the prose-only arm.
        #[arg(long, requires = "models")]
        enforce: bool,
        /// Agent runs in flight at once.
        #[arg(long, value_name = "J", default_value_t = ratchet_modeltest::DEFAULT_JOBS, requires = "models")]
        jobs: usize,
        /// Seconds one agent run may take.
        #[arg(long, value_name = "SECONDS", default_value_t = ratchet_modeltest::DEFAULT_TIMEOUT_SECS, requires = "models")]
        timeout: u64,
        /// Keep the sandboxes and print their paths.
        #[arg(long, requires = "models")]
        keep: bool,
        /// Print the report (or --list-models catalog) as JSON.
        #[arg(long, requires = "model_mode")]
        json: bool,
    },
    /// Evaluate artifact rules over a commit range, working tree, or staged changes.
    Check {
        /// CI mode: rules from the base commit; exit 0 clean, 1 findings, 3 could not evaluate.
        #[arg(long)]
        ci: bool,
        /// Check only staged changes (for git pre-commit hooks).
        #[arg(long, conflicts_with = "ci")]
        staged: bool,
        /// Print findings as JSON.
        #[arg(long)]
        json: bool,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        head: Option<String>,
    },
    /// Hook entry (reads the hook JSON on stdin; `--harness <name>` for non-Claude harnesses).
    #[command(hide = true)]
    Hook {
        event: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
}

pub fn main_entry() {
    // Hot path first: no clap, exit discipline owned by ratchet-hook.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("hook") {
        let event = args.next().unwrap_or_default();
        let rest: Vec<String> = args.collect();
        ratchet_hook::main_entry(&event, &rest);
    }

    let cli = Cli::parse();
    let code = match commands::run(cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("ratchet: {err:#}");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("ratchet").chain(args.iter().copied()))
    }

    #[test]
    fn cli_definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn help_hides_hook_and_shows_workflow() {
        use clap::CommandFactory;
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Typical workflow:"), "{help}");
        assert!(help.contains("git-hook") && help.contains("ci"), "{help}");
        assert!(!help.contains("  hook "), "hook subcommand must be hidden:\n{help}");
    }

    #[test]
    fn test_flags() {
        match parse(&["test"]).unwrap().command {
            Command::Test { models, list_models, runs, enforce, .. } => {
                assert!(models.is_empty() && !list_models && !enforce);
                assert_eq!(runs, ratchet_modeltest::DEFAULT_RUNS);
            }
            _ => panic!("not test"),
        }
        match parse(&["test", "--list-models", "--json"]).unwrap().command {
            Command::Test { models, list_models, json, .. } => {
                assert!(models.is_empty() && list_models && json);
            }
            _ => panic!("not test"),
        }
        match parse(&["test", "--models", "opus,cmd:./fake.sh", "--runs", "8", "--enforce", "--rule", "pnpm-only", "--jobs", "4", "--timeout", "90", "--keep", "--json"]).unwrap().command {
            Command::Test { models, list_models, runs, rule, scenario, enforce, jobs, timeout, keep, json } => {
                assert_eq!(models, ["opus", "cmd:./fake.sh"]);
                assert!(!list_models);
                assert_eq!((runs, jobs, timeout), (8, 4, 90));
                assert_eq!(rule.as_deref(), Some("pnpm-only"));
                assert!(scenario.is_none() && enforce && keep && json);
            }
            _ => panic!("not test"),
        }
        // The model-test flags mean nothing without --models.
        assert!(parse(&["test", "--runs", "2"]).is_err());
        assert!(parse(&["test", "--enforce"]).is_err());
        assert!(parse(&["test", "--models", "opus", "--runs", "0"]).is_err());
        assert!(parse(&["test", "--list-models", "--models", "opus"]).is_err());
        assert!(parse(&["test", "--list-models", "--runs", "2"]).is_err());
    }

    #[test]
    fn lint_flags() {
        match parse(&["lint"]).unwrap().command {
            Command::Lint { paths, json, strict, all, fix, rules, dry_run, root } => {
                assert!(paths.is_empty() && !json && !strict && !all && !fix && !rules && !dry_run && root.is_none());
            }
            _ => panic!("not lint"),
        }
        match parse(&["lint", "CLAUDE.md", "skills", "--strict", "--json", "--all", "--fix", "--rules", "--dry-run", "--root", ".."]).unwrap().command {
            Command::Lint { paths, json, strict, all, fix, rules, dry_run, root } => {
                assert_eq!(paths.len(), 2);
                assert!(json && strict && all && fix && rules && dry_run);
                assert_eq!(root, Some(PathBuf::from("..")));
            }
            _ => panic!("not lint"),
        }
        assert!(parse(&["lint", "--dry-run"]).is_err());
        assert!(parse(&["lint", "--rules"]).is_err());
    }

    #[test]
    fn new_command_flags() {
        match parse(&["init", "--yes", "--inline", "--dry-run", "--merge", "--git-hook", "--ci", "--bin", "/usr/local/bin/ratchet"]).unwrap().command {
            Command::Init { yes, inline, dry_run, merge, git_hook, ci, bin, .. } => {
                assert!(yes && inline && dry_run && merge && git_hook && ci);
                assert_eq!(bin.as_deref(), Some(std::path::Path::new("/usr/local/bin/ratchet")));
            }
            _ => panic!("not init"),
        }
        match parse(&["sync", "--harness", "all", "--bin", "/opt/bin/ratchet"]).unwrap().command {
            Command::Sync { harness, bin, shared } => {
                assert_eq!(harness.as_deref(), Some("all"));
                assert_eq!(bin.as_deref(), Some(std::path::Path::new("/opt/bin/ratchet")));
                assert!(!shared);
            }
            _ => panic!("not sync"),
        }
        match parse(&["sync", "--shared"]).unwrap().command {
            Command::Sync { harness, bin, shared } => {
                assert!(harness.is_none() && bin.is_none() && shared);
            }
            _ => panic!("not sync"),
        }
        assert!(parse(&["sync", "--shared", "--bin", "/opt/bin/ratchet"]).is_err());
        match parse(&["audit", "--commits", "50", "--no-sessions", "--json"]).unwrap().command {
            Command::Audit { commits, no_sessions, json } => {
                assert_eq!(commits, 50);
                assert!(no_sessions && json);
            }
            _ => panic!("not audit"),
        }
        match parse(&["add", "--list"]).unwrap().command {
            Command::Add { pack, list, inline, .. } => assert!(pack.is_none() && list && inline.is_none()),
            _ => panic!("not add"),
        }
        match parse(&["add", "git-hygiene", "--level", "warn", "--no-hooks"]).unwrap().command {
            Command::Add { pack, list, level, inline, no_hooks, .. } => {
                assert_eq!(pack.as_deref(), Some("git-hygiene"));
                assert!(!list && no_hooks && inline.is_none());
                assert_eq!(level.as_deref(), Some("warn"));
            }
            _ => panic!("not add"),
        }
        match parse(&["add", "git-hygiene", "--inline"]).unwrap().command {
            Command::Add { pack, inline, .. } => {
                assert_eq!(pack.as_deref(), Some("git-hygiene"));
                assert_eq!(inline.as_deref(), Some(""));
            }
            _ => panic!("not add"),
        }
        match parse(&["add", "git-hygiene", "--inline", "AGENTS.md", "--level", "warn"]).unwrap().command {
            Command::Add { pack, inline, level, .. } => {
                assert_eq!(pack.as_deref(), Some("git-hygiene"));
                assert_eq!(inline.as_deref(), Some("AGENTS.md"));
                assert_eq!(level.as_deref(), Some("warn"));
            }
            _ => panic!("not add"),
        }
        match parse(&["doctor", "--fix", "--json"]).unwrap().command {
            Command::Doctor { fix, json } => assert!(fix && json),
            _ => panic!("not doctor"),
        }
        match parse(&["git-hook", "install", "--force"]).unwrap().command {
            Command::GitHook { action: GitHookAction::Install { force } } => assert!(force),
            _ => panic!("not git-hook install"),
        }
        match parse(&["git-hook", "uninstall"]).unwrap().command {
            Command::GitHook { action: GitHookAction::Uninstall } => {}
            _ => panic!("not git-hook uninstall"),
        }
        match parse(&["git-hook", "status"]).unwrap().command {
            Command::GitHook { action: GitHookAction::Status } => {}
            _ => panic!("not git-hook status"),
        }
        match parse(&["ci", "init", "--print", "--force"]).unwrap().command {
            Command::Ci { action: CiAction::Init { print, force } } => assert!(print && force),
            _ => panic!("not ci init"),
        }
        match parse(&["status", "--json", "--all", "--since", "7d"]).unwrap().command {
            Command::Status { json, all, since } => {
                assert!(json && all);
                assert_eq!(since.as_deref(), Some("7d"));
            }
            _ => panic!("not status"),
        }
        match parse(&["promote", "--suggested", "--to", "enforce"]).unwrap().command {
            Command::Promote { id, to, suggested } => {
                assert!(id.is_none() && suggested);
                assert_eq!(to.as_deref(), Some("enforce"));
            }
            _ => panic!("not promote"),
        }
        match parse(&["log", "--rule", "pnpm-only", "--limit", "10", "--json"]).unwrap().command {
            Command::Log { rule, limit, json } => {
                assert_eq!(rule.as_deref(), Some("pnpm-only"));
                assert_eq!(limit, 10);
                assert!(json);
            }
            _ => panic!("not log"),
        }
        match parse(&["check", "--staged", "--json"]).unwrap().command {
            Command::Check { ci, staged, json, .. } => assert!(!ci && staged && json),
            _ => panic!("not check"),
        }
        assert!(parse(&["check", "--ci", "--staged"]).is_err());

        match parse(&["setup", "--level", "warn", "--inline", "--git-hook", "--ci", "--harness", "claude,cursor", "--yes", "--dry-run"]).unwrap().command {
            Command::Setup { level, inline, git_hook, ci, harness, yes, dry_run } => {
                assert_eq!(level.as_deref(), Some("warn"));
                assert!(inline && git_hook && ci && yes && dry_run);
                assert_eq!(harness.as_deref(), Some("claude,cursor"));
            }
            _ => panic!("not setup"),
        }
        match parse(&["propose", "--stdin", "--level", "shadow", "--inline", "--dry-run", "--no-hooks"]).unwrap().command {
            Command::Propose { stdin, file, prompt, level, inline, dry_run, no_hooks, .. } => {
                assert!(stdin && file.is_none() && !prompt && inline && dry_run && no_hooks);
                assert_eq!(level.as_deref(), Some("shadow"));
            }
            _ => panic!("not propose"),
        }
        match parse(&["propose", "--file", "rules.md"]).unwrap().command {
            Command::Propose { stdin, file, prompt, .. } => {
                assert!(!stdin && !prompt);
                assert_eq!(file.as_deref(), Some(std::path::Path::new("rules.md")));
            }
            _ => panic!("not propose"),
        }
        match parse(&["propose", "--prompt"]).unwrap().command {
            Command::Propose { stdin, file, prompt, .. } => {
                assert!(!stdin && file.is_none() && prompt);
            }
            _ => panic!("not propose"),
        }
        assert!(parse(&["propose", "--stdin", "--file", "rules.md"]).is_err());
        assert!(parse(&["propose", "--prompt", "--stdin"]).is_err());
        assert!(parse(&["propose", "--prompt", "--file", "rules.md"]).is_err());
        match parse(&["try", "--json", "git", "commit", "--no-verify"]).unwrap().command {
            Command::Try { write, content, read, tool, args, json, command } => {
                assert!(write.is_none() && content.is_none() && read.is_none() && tool.is_none() && args.is_none() && json);
                assert_eq!(command, ["git", "commit", "--no-verify"]);
            }
            _ => panic!("not try"),
        }
        match parse(&["try", "--write", ".env", "--content", "SECRET=1", "--json"]).unwrap().command {
            Command::Try { write, content, read, tool, args, json, command } => {
                assert_eq!(write.as_deref(), Some(".env"));
                assert_eq!(content.as_deref(), Some("SECRET=1"));
                assert!(read.is_none() && tool.is_none() && args.is_none() && json && command.is_empty());
            }
            _ => panic!("not try"),
        }
        match parse(&["try", "--read", ".env", "--json"]).unwrap().command {
            Command::Try { write, read, tool, json, command, .. } => {
                assert!(write.is_none() && tool.is_none() && json && command.is_empty());
                assert_eq!(read.as_deref(), Some(".env"));
            }
            _ => panic!("not try"),
        }
        match parse(&["try", "--tool", "mcp__prod__sql", "--args", "{\"sql\":\"DROP TABLE\"}"]).unwrap().command {
            Command::Try { tool, args, .. } => {
                assert_eq!(tool.as_deref(), Some("mcp__prod__sql"));
                assert_eq!(args.as_deref(), Some("{\"sql\":\"DROP TABLE\"}"));
            }
            _ => panic!("not try"),
        }
        assert!(parse(&["try", "--write", ".env", "npm", "install"]).is_err());
        assert!(parse(&["try", "--read", ".env", "--write", ".env"]).is_err());
        assert!(parse(&["try", "--content", "abc", "npm", "install"]).is_err());
        assert!(parse(&["try", "--args", "{}", "npm", "install"]).is_err());

        match parse(&["approve", "--read", ".env", "--uses", "2", "--json"]).unwrap().command {
            Command::Approve { write, read, tool, uses, json, command, .. } => {
                assert!(write.is_none() && tool.is_none() && command.is_empty() && json);
                assert_eq!(read.as_deref(), Some(".env"));
                assert_eq!(uses, 2);
            }
            _ => panic!("not approve"),
        }
        match parse(&["approve", "--tool", "mcp__prod__sql"]).unwrap().command {
            Command::Approve { write, read, tool, command, .. } => {
                assert!(write.is_none() && read.is_none() && command.is_empty());
                assert_eq!(tool.as_deref(), Some("mcp__prod__sql"));
            }
            _ => panic!("not approve"),
        }
        assert!(parse(&["approve", "--read", ".env", "--write", ".env"]).is_err());
        assert!(parse(&["approve", "--read", ".env", "--tool", "mcp__prod__sql"]).is_err());
        assert!(parse(&["approve", "--read", ".env", "cat", ".env"]).is_err());
        assert!(parse(&["approve", "--tool", "mcp__prod__sql", "npm", "install"]).is_err());
        assert!(parse(&["approve", "--read", ".env", "--list"]).is_err());
        assert!(parse(&["approve", "--tool", "mcp__prod__sql", "--clear"]).is_err());
    }
}

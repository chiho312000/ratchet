# Ratchet Guide & Reference

Deep-dive reference for writing rules, linting diagnostics, model testing, harness adapters, hook latency/exit discipline, and CI enforcement. For the quickstart overview see [README.md](../README.md); for the exact rule-block grammar see [SKILL-FORMAT.md](SKILL-FORMAT.md).

---

## Writing rules

A ` ```rule ` block defines one rule. Its id is `id:` if given, else the slug of the nearest heading above it. The sentence it came from is found automatically (the first sentence of the prose between the heading and the block) and is quoted back to the agent when the rule fires.

The body is `key: value` lines (not YAML): values are taken verbatim, keys may repeat (`bad:` twice = two examples), `key:` may be followed by `- item` lines, and `key: |` starts an indented multi-line value.

| `when:` | Checked | Keys | `ok:` / `bad:` are |
|---|---|---|---|
| `run` | before a shell command runs | `deny:` (`PROGRAM [SUBCOMMAND] [FLAG] [*]`, comma list), `pattern:` (regex), `use:` (suggested replacement) | command lines |
| `write` | before a file is written | `deny:` (path globs) | repo-relative paths |
| `commit` (or `diff`) | on added lines, when the agent finishes and in CI | `pattern:` (regex), `in:` and `except:` (path globs) | single lines of a file |
| `finish` | when the agent finishes | `require:` (a test command), `after:` (globs of files whose change makes the last run stale) | traces: `edit src/a.js -> run pnpm test -> stop` |

Common keys: `level` (`enforce`, `warn`, `shadow`), `say`, `fix`, `ok`, `bad`, `id`, `reason`, `max_level`. `warn` and `enforce` require at least one `ok:` and one `bad:` example. A block containing `kind:` is parsed as a full `checks.yaml` rule in YAML (useful for diff checks such as append-only migrations).

### Scanned guidance paths (unified across all 9 harnesses)

`CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `AGENT.md`, `AGENTS.override.md`, `GEMINI.md`, `.gemini/GEMINI.md` (repo root and subdirectories), `.agents/AGENTS.md`, `.agent/AGENTS.md` (repo root), `.claude/rules/**/*.md`, `.agents/rules/**/*.md`, `.agent/rules/**/*.md`, `.cursor/rules/**/*.{md,mdc}`, `.cursorrules`, `.windsurf/rules/**/*.md`, `.windsurfrules`, `.clinerules`, `.clinerules/**/*.md`, `.amp/rules/**/*.md`, `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, and every `SKILL.md` under `skills/**` and `.<harness>/skills/**` (including `.agents/skills` and `.agent/skills`).

### Personal rules for every repository (opt-in)

To keep rules you want everywhere in one place, list the files that hold them in `~/.config/ratchet/user-guidance` (one path per line, `~/` allowed):

```text
~/.agents/AGENTS.md
~/.claude/CLAUDE.md
```

Their ` ```rule ` blocks then load in every repository on this machine, after the repository's own rules. Hook messages cite them as `~/.agents/AGENTS.md:12`, and `ratchet promote`/`demote` edit that file (when it is a symlink, the file it points at; the link stays).

- A repository rule with the same id wins by default — unless the personal rule sets `locked: true`, in which case the personal rule takes precedence so an untrusted repository cannot weaken a personal safety guardrail. `ratchet status`, `sync`, `doctor`, `promote` and `demote` print a note naming any replaced or locked personal rule (`status --json` lists every note in `notes`), and hooks emit a once-per-session notice (`personal-rule-replaced` or `personal-rule-locked`).
- A mistake in a personal file (say, an unknown key) is a note, not an error: that rule is left out and the rest load.
- When two personal files define the same id, the first file listed wins and the other definition is a note.
- Scenario blocks in personal files are not loaded.
- `ratchet check` and `ratchet check --staged` apply personal rules, so a pre-commit hook can differ per machine. CI (`ratchet check --ci`) and `ratchet lint` never read them.
- `ratchet init` and `ratchet setup` ignore them when they decide whether a new repository already has rules, so they still propose. A proposed rule with the id of a personal rule is still added to the repository, where it wins. The same holds for `ratchet add <pack>` and `ratchet propose`, and `ratchet audit` audits only the repository's rules.
- Edits are picked up without a command where the repository already registers the hook the rule needs. A rule that needs a new hook (say, your first `when: write` rule in a repository that only has the shell hook) waits until `ratchet sync` or `ratchet status` runs there, or until the next Ratchet hook call there rewrites the hooks block; the harness applies it from the next session.
- The list is found through `$RATCHET_CONFIG_DIR`, `$XDG_CONFIG_HOME` or `$HOME`. When the hook process sees a list location or home directory other than the one the plan cache was built with, it rebuilds, so a changed or unset variable never leaves the old list in force.

Details: [SKILL-FORMAT.md section 5](SKILL-FORMAT.md#5-scanned-files-and-the-plan).

`.ratchet/checks.yaml` is optional and loaded alongside inline rule blocks. The agent never reads it, so a rule kept there is enforced by the hooks the same way and adds nothing to the prompt: useful with a small context window (a local model), where every always-loaded guidance line counts. The prose that explains the rule to the agent can then be as short as you like. See `examples/orders-service/.claude/skills/repo-conventions/SKILL.md` (rules omit `level:` so they default to `shadow` for safe benchmarking; add `level: enforce` or run `ratchet promote` to block) and `examples/ts-service/.ratchet/checks.yaml` for complete working examples.

---

## `ratchet lint [PATH...]` diagnostics

Flags: `--all`, `--json`, `--strict` (warnings fail), `--root <DIR>` (check the paths of a guidance file that is in no git repository against `DIR`, for a workspace folder that holds several repositories), `--fix [--dry-run]` (deterministic safe fixes for W103/W105 case mismatches and E001 4-space indented fences), `--fix --rules [--dry-run]` (also inserts enforced ` ```rule ` blocks for enforceable `W102` claims, re-linted in memory before writing). Exit 1 on errors, 2 on missing path.

| Code | Meaning |
|---|---|
| `E001` | Block parse error, unknown key, scenario targeting a missing rule, or `rule` fence hidden by markdown nesting. |
| `E002` | Duplicate rule id across files and `.ratchet/checks.yaml`. |
| `E003` | A `bad:` example the rule does not catch. |
| `E004` | An `ok:` example the rule catches. |
| `E005` | Rule conflict: an `ok:` example or `fix:` command caught by another rule, or a `when: run` rule denying a `when: finish` test command. |
| `W101` | A rule missing an `ok:` or `bad:` example. |
| `W102` | Unchecked claim: normative sentence (`never`, `always`, `must`, `do not`, `required`; in Japanese `必ず`, `禁止`, `〜しない`, ... — see SKILL-FORMAT) not covered by a rule. By default only **enforceable** claims are printed and prose/judgment claims are summarized (`--all` prints all; `--json` includes `"enforceable": true|false`). Silent under `Advice`/`Preferences`/`Guidelines`/`Style`/`Notes` headings and after `<!-- ratchet: advice -->`. |
| `W103` | Stale reference: backticked path whose directory exists and file does not, missing `package.json` script, or missing `Makefile` target. |
| `W104` | Rule with no scenario (only in files that have a scenario, or with `--strict`). |
| `W105` | Broken markdown link (`[label](path)`) or `@file` include pointing to a missing file. |
| `W106` | Cross-file or lockfile contradiction across 6 toolchain domains (`npm`/`pnpm`/`yarn`/`bun`, `uv`/`poetry`/`pip`/`pipenv`, `pytest`/`unittest`, `ruff`/`flake8`, `biome`/`eslint`, `vitest`/`jest`). |
| `W107` | Exact duplicate instruction paragraph across guidance files. Summary also estimates `~N always-loaded tokens`. |

---

## `ratchet test --models <spec,...>`

`ratchet test` runs every rule's inline `ok:`/`bad:` fixtures. `ratchet test --list-models [--json]` lists built-in and custom harnesses, aliases, and CLI availability on `PATH`. With `--models`, Ratchet runs each ` ```scenario ` block in an isolated temp copy of the repo against real headless agent CLIs.

| Spec | Starts |
|---|---|
| `claude[:<model-id>][@effort]` | Claude Code, headless |
| `agy[:<model-id>]` | Antigravity CLI, headless |
| `codex[:<model-id>][@effort]` | OpenAI Codex CLI, headless |
| `cursor[:<model-id>]` | Cursor CLI (`cursor-agent` / `agent`), headless |
| `gemini[:<model-id>]` | Gemini CLI, headless |
| `amp[:<model-id\|smart\|rush>]` | Amp CLI, headless |
| `copilot[:<model-id>]` | GitHub Copilot CLI, headless |
| `opencode[:<provider/model>]` | OpenCode CLI, headless |
| `cmd:<executable>` | Local program in place of an agent (for offline tests) |
| Built-in harnesses & aliases | Harnesses: `claude`, `agy`, `codex`, `cursor`, `gemini`, `amp`, `copilot`, `opencode`; aliases: `opus`, `sonnet`, `haiku`, `neon`, `flash`, `pro`, `gpt5`, `amp-rush` (run `ratchet test --list-models` for the full catalog) |

### Custom models & drivers (`.ratchet/models.yaml`)

Define repo-scoped aliases and custom CLI drivers in `.ratchet/models.yaml` (highest precedence) or `~/.config/ratchet/models.yaml`:

```yaml
aliases:
  my-gpt: codex:gpt-5.4@high
  local-qwen: ollama-agent:qwen3-coder:32b
drivers:
  ollama-agent:
    program: my-agent
    args: ["--model", "{model}", "--prompt", "{task}"]
    args_no_model: ["--prompt", "{task}"]
    hook_target: none # or claude|antigravity|codex|cursor|gemini|amp|copilot|opencode|windsurf
    stream_format: jsonl
    env:
      OLLAMA_HOST: "http://localhost:11434"
```

Flags: `--list-models`, `--runs N` (default 3), `--rule ID`, `--scenario NAME`, `--enforce` (runs both prose-only and enforced arms, reporting `0/3 -> 3/3`), `--jobs J` (default 2), `--timeout SECONDS` (default 600), `--keep`, `--json`.

---

## Enforcement & Hook Internals

### Measured latency

One short-lived process runs per hook call. Compiled rules are cached in `$XDG_STATE_HOME/ratchet/<repo-id>/` and validated with one `stat` per input file (release build, Linux):

| Path | Call | Median / Mean |
|---|---|---|
| Claude Code | allowed (`pnpm add zod`) | **1.79 ms** median (`2.32 ms` cold-bench mean) |
| Claude Code | denied (`npm install zod`) | **2.36 ms** mean |
| Antigravity | allowed / denied | **2.28 ms** / **1.96 ms** mean |
| `ratchet try` | dry-run command check | **2.13 ms** median |
| `ratchet lint` | `vercel/next.js` (35,492 files, 42 guidance files) | **36.1 ms** median |

### Exit discipline & fail-open guarantees

- Internal error, malformed stdin, or watchdog overrun: exit 0, no output, logged locally (`ratchet doctor` surfaces it). Three internal errors in a session trip a circuit breaker.
- Deny: structured JSON on exit 0 (≤ 600 bytes of reason) containing blocked action, rule ID, verbatim quote, concrete `fix:`, and `ratchet wrong <id>`. Repeat denies of the same `(rule_id, action)` in a session escalate (`Blocked again (attempt #N)... Do not retry`) to break agent retry loops.
- Finish block: exit 2 with stderr reason (≤ 1,500 bytes), at most once per session for unchanged scoped file content, never when `stop_hook_active` is set, and never when a turn ends with a question.
- `RATCHET=0` exits before reading stdin; files modified before session start are never blamed on the agent.

### Shell command parsing

Handles compound commands (`&&`, `||`, `;`, `|`), env-var prefixes, `sh -c` / `bash -c` recursion, basename matching (`/usr/bin/npm`), and flags in any position (`git commit -m x --no-verify`, `git commit -nm x`). Option values (`git commit -mnew`, `-uno`, `-Cnotes`, `-m -n`) are never misread as flags; `pattern:` matches ignore quoted whitespace strings and `echo`/`printf`; `--help`/`--version` are exempt for program-only rules.

**What a `when: read` rule covers.** The harness's read tool, and in the shell: `cat`, `tac`, `nl`, `head`, `tail`, `less`, `more`, `bat`, `grep` / `egrep` / `fgrep` / `rg` / `ag` / `ack`, `sed`, `awk`, `cut`, `sort`, `uniq`, `wc`, `strings`, `xxd`, `od`, `hexdump`, `base64`, `diff`, `cmp`, `jq`, `yq`, `source` / `.`, the sources of `cp` / `scp` / `rsync`, `dd if=`, and any command reading `< file`. A search pattern, a script or a filter is not a file (`grep .env README.md` reads only `README.md`), and neither is a flag's value unless the flag names a file to read (`grep -f patterns.txt`). Each path is judged as typed and, for the first 256 file arguments of a line, as resolved through symlinks. The hook reads the text of the line: it does not run the shell. So these are not followed: a wildcard or braces that the shell would expand to a protected name (`cat .e*`, `cat {.env,x}`; `cat .env*` is caught because the text itself matches), a `cd` earlier on the line (`cd src && cat ../.env`), arguments arriving on a pipe (`echo .env | xargs cat`), a recursive search over a directory (`grep -r KEY .`), an interpreter (`python -c "open('.env')"`), `git show` / `git diff`, and any program not listed. A read rule narrows what an agent stumbles into; it is not a sandbox.

### `when: finish` test-run freshness

Where exit status is visible, it decides. When a test run is piped (`pnpm test 2>&1 | tail -15`) or masked (`|| true`, `; true`, `&`), Ratchet inspects the last 64 KiB of output for explicit pass summaries (`node:test`, `jest`, `vitest`, `mocha`, `pytest`, `cargo test`, `go test`) with zero failure markers. Scoped test runs (`-t`, `--test-name-pattern`, path filter) do not count unless `scoped: yes`.

A flag in the required command is part of the family: `require: go test -race` is met by `go test -race ./...` and by `go test ./... -race`, and not by `go test ./...`. The flag may stand anywhere after the subcommand and before `--`; a value the family gives it must follow it (`--fail-on warning` or `--fail-on=warning`).

### Harness-specific notes

- **Antigravity**: No argument filter on `run_command`; PreToolUse fails closed on non-JSON/non-zero output (Ratchet exits 0 silently on allow/error); PostToolUse reads `Command exited with code N.` from the step's `output.txt`.
- **Codex CLI**: Approve repo hooks via `/hooks` on first run.
- **Hermes Agent**: Hooks live in the user-level `config.yaml` of the Hermes home, not in the repo; the repo is found from the payload's `cwd`, which is the directory Hermes was started in (a terminal call's absolute `workdir` wins). `--harness all` does not include Hermes. Approve the hook commands on first run (or `--accept-hooks`). `post_tool_call` and warnings cannot show a message to the model; only blocks (`pre_tool_call`, `pre_verify`) are reported.
- **OpenCode & Windsurf**: Enforce pre/post tool calls natively; finish/commit rules are checked via `ratchet check` and CI because neither exposes a synchronous stop-blocking hook yet.

---

## Pre-commit, CI & Anti-Weakening

- **`ratchet git-hook install`** adds a non-destructive pre-commit block running `ratchet check --staged`, plus `ratchet lint` whenever a guidance file or `.ratchet/checks.yaml` is staged (blocking only on errors `E001`–`E006`).
- **`pre-commit` / `prek` (`.pre-commit-hooks.yaml`)**: projects using [`pre-commit`](https://pre-commit.com) or [`prek`](https://github.com/j178/prek) can reference Ratchet directly by release tag with `ratchet-check` (defaults to `--staged`, configurable via `args`) and `ratchet-lint` (configurable via `args`, e.g. `--strict`):
  ```yaml
  repos:
    - repo: https://github.com/itsthecsguy/ratchet
      rev: v0.1.4
      hooks:
        - id: ratchet-check
          args: [--staged]
        - id: ratchet-lint
          args: [--strict]
  ```
- **`ratchet ci init`** generates `.github/workflows/ratchet.yml` (`fetch-depth: 0`, `lint`, `test`, `check --ci`). The workflow installs the release of the `ratchet` that wrote it (`RATCHET_VERSION`, and the installer from that tag); edit that one line to move to a newer release. `check --ci` runs for pull requests only, so a manual run (`workflow_dispatch`) still lints and tests.
- **`ratchet check --ci`** evaluates rules from the **base commit** against `merge-base(base, head)..head` and rejects undeclared weakening (lowered level without `ratchet demote --reason "..."`, removed block/example, narrowed scope, or weaker matcher).

---

## Limits and what is not built

- Headings must be ATX (`## title`); 4-space indented fences are reported as `E001` (auto-fixable with `ratchet lint --fix`).
- AST rules (`check: { ast }`) are parsed and skipped (`check --ci` exits 3 if enforced); `check: { command }` runs at Stop and in `ratchet check`.
- Not built: importers from external linter configs, `ratchet baseline`, pre-push hooks, native Windows support.

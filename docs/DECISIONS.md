# Architectural & Engineering Decisions (`hardness`)

This log records non-obvious engineering choices made while hardening `hardness`'s
engine, template schema, and safety guarantees.

---

## 1. Split `templates/audit/` and `templates/fix/` by capability (not by phase)
- **Decision:** Keep audit-only checks (`detect` only) under `templates/audit/`, and keep remediation-capable templates (`detect` + `fix` + `rollback` together in one file) under `templates/fix/`.
- **Alternatives considered:** Splitting every check across two separate files (`audit/x.yaml` for detect, `fix/x.yaml` for fix+rollback) linked by `id`.
- **Reason:** `hardness fix` always runs `detect` before touching anything and re-runs `detect` after fixing to verify compliance. Keeping `detect`, `fix`, and `rollback` in one self-contained YAML file prevents detection logic and remediation logic from drifting out of sync, simplifies security review in PRs, and preserves strict duplicate-ID rejection.

## 2. `StatusSkip` and `if_missing: skip` defaults for optional services
- **Decision:** Introduce `actions.StatusSkip` (`"skip"`), a common `if_missing: skip|pass|fail|error` parameter across path-based and sysctl detectors, and default `ssh-directive` to `skip` when `sshd_config` is absent.
- **Alternatives considered:** Leaving missing files as `StatusError` or `StatusPass`.
- **Reason:** Reporting `ERROR` when `sshd`, `cron`, or `/etc/gshadow` does not exist on a host caused `hardness audit` to exit non-zero in CI and on minimal containers, hiding real failures behind false alarms. Treating absent optional components as `StatusSkip` keeps exit codes meaningful while distinguishing "not applicable" from "compliant."

## 3. Bound/comparison operators instead of strict equality
- **Decision:** Add comparison operators (`eq`, `le`, `ge`, `between`, `in`) to `ssh-directive` with optional `fix_value`, `max_mode` + principal lists (`owner`/`group`) to `file-permission`, and `op` + `mask_covers` to `config-value`.
- **Alternatives considered:** Checking exact equality (`MaxAuthTries == 4`, `mode == 0640`) or encoding numeric bounds inside regexes.
- **Reason:** Exact equality caused `hardness` to flag stricter configurations (e.g., RHEL `/etc/shadow` `0000 root:root`, `MaxAuthTries 3`, `ClientAliveInterval 120`, `UMASK 0027`) as failures and weaken them during `fix`. Clearing only disallowed permission bits (`current & max_mode`) guarantees a fix never loosens permissions.

## 4. Purpose-built `config-value` and `passwd-check` actions over complex regexes
- **Decision:** Implement typed `config-value` (for `KEY value` files like `/etc/login.defs`) and `passwd-check` (for `/etc/passwd` UID 0 verification) actions instead of encoding numeric ranges or username negation in `file-grep` regular expressions.
- **Alternatives considered:** Maintaining intricate RE2 regexes in YAML templates.
- **Reason:** Alternation tricks for "username not equal to root" are error-prone (and flagged UID != 0 / GID == 0 entries or missed `00`), while numeric regexes cannot detect conflicting duplicate key definitions or evaluate octal umask bitmasks cleanly.

## 5. `ssh-loglevel-verbose` targets `VERBOSE` (while noting CIS accepts `INFO`)
- **Decision:** Keep `ssh-loglevel-verbose` targeting `LogLevel VERBOSE` rather than `op: in, desired: [VERBOSE, INFO]`.
- **Alternatives considered:** Passing on OpenSSH's default `INFO`.
- **Reason:** `INFO` does not log the public-key fingerprint used to authenticate an SSH session; `VERBOSE` provides essential forensic attribution when key-only login is enforced. The template description explicitly notes that CIS benchmarks accept both `INFO` and `VERBOSE` so operators can evaluate the trade-off.

## 6. Engine-level `pass_message`/`fail_message` and separated `Detail`
- **Decision:** Add `DetectResult.Detail` for technical state (`current vs expected`, offending usernames, conflicting duplicates) and handle `pass_message`/`fail_message` overrides uniformly inside `engine.DetectWithParams`.
- **Alternatives considered:** Implementing custom message formatting separately inside every action implementation.
- **Reason:** Centralizing message overrides avoids duplicating parameter checks across 7 action files, guarantees raw regexes never surface as primary human messages, and preserves technical diagnostics for `--verbose` and JSON/JSONL consumers.

## 7. Strict schema decoding, action `ParamSpec`, and self-testing `examples:`
- **Decision:** Enable `yaml.Decoder.KnownFields(true)`, declare `Params []ParamSpec` and `PathParam` on every registered action with Levenshtein typo suggestions, and require runnable `examples:` fixtures on pattern/parser templates (`hardness lint`).
- **Alternatives considered:** Permissive YAML decoding and external-only unit tests.
- **Reason:** Silently ignoring a typo'd YAML field or broken regex in a community template creates false security confidence. Self-testing `examples:` inside the template itself catches edge cases (comments, tabs, CRLF, leading zeroes, stricter bounds) directly during `hardness lint --strict` and `go test`.

## 8. Post-fix verification, auto-revert, and shell-free `sshd -t`
- **Decision:** Re-run `Detect` immediately after every applied fix (rolling back and marking `reverted: true` in the manifest if not `PASS`), and invoke `sshd -t -f <file>` directly via `exec.Command` (stubbable via package variable) inside `ssh-directive` before accepting a config edit.
- **Alternatives considered:** Trusting write return codes alone or shelling out to `sshd`.
- **Reason:** If a fix fails to achieve compliance (e.g., an unhandled parser edge case or conflicting configuration), leaving partial changes on disk is worse than reverting cleanly. Direct `exec.Command` with fixed arguments avoids any shell injection surface while protecting remote SSH access against invalid `sshd_config` edits.

## 9. `Match`-aware SSH insertion, symlink rejection, and 12-bit POSIX modes
- **Decision:** Insert new directives in `ssh-directive` immediately before the first active `Match` block (rather than appending at EOF), reject symlinks in `file-permission`, check/mask full 12-bit `07777` POSIX modes (SUID/SGID/sticky), and isolate `syscall.Stat_t` behind `//go:build unix` + Windows stubs.
- **Alternatives considered:** Appending at EOF, following symlinks with `os.Chmod`, and using `.Perm()` (`0777`).
- **Reason:** Directives appended after `Match` become conditional rather than global; `os.Lstat` + `os.Chmod` mismatched on symlinks (`0777` vs target); `.Perm()` missed setuid/setgid bits on files like `/etc/shadow`; and `//go:build unix` enables `go vet`/`go test` on Windows development hosts.

## 10. `99-hardness-*` sysctl priority, collision-free run IDs, and `ActionType` rollback fallback
- **Decision:** Write persistent sysctl files to `/etc/sysctl.d/99-hardness-*.conf` atomically with SHA-256 tamper verification and conflict warnings against later configs/`/etc/sysctl.conf`; allocate backup run IDs with millisecond timestamps + random hex via `os.Mkdir`; save `manifest.json` atomically; and allow `hardness rollback` to fall back to `Backup.ActionType` while marking entries `rolled_back: true`.
- **Alternatives considered:** `90-hardness-*` naming, 1-second timestamp run IDs, and requiring `-t` to match during rollback.
- **Reason:** `90-hardness-*` could be silently overridden on reboot by `99-*.conf`; 1-second directories collide on fast consecutive runs; and storing `ActionType` in `manifest.json` enables rolling back custom `-t` runs even if `-t` is omitted during recovery.

## No telemetry: a reviewed bug report instead
- **Decision:** hardness never sends results. When a fix fails or a check can't run, it suggests `hardness bug-report`, which writes a redacted Markdown file the user reviews and attaches to a GitHub issue themselves.
- **Alternatives:** An opt-in prompt that uploads audit results; anonymous usage counters.
- **Reason:** Audit results are a list of a server's weaknesses, and next to a host name or IP they are a target list; collecting them would make a breach of the collection server a leak of vulnerable hosts and bring GDPR obligations. Many organizations forbid tools that phone home from production, and a prompt can hang scripts and CI. A user-reviewed report carries the information needed to fix a bug (versions, OS, template ID, stage, error) and opens a conversation, with no server to run. Opt-in anonymous counters can be reconsidered once there are enough users for aggregates to mean something; they would be off by default, never prompt non-interactively, and never include results or host names.

## Require `--include-high-risk` for `high-risk` fixes
- **Decision:** `hardness fix` skips templates tagged `high-risk` (such as disabling SSH password/keyboard-interactive authentication or disabling IP forwarding) unless `--include-high-risk` is explicitly passed.
- **Alternatives:** Relying on operators to remember `-etags high-risk` on `--all --yes`, or only prompting interactively while still allowing `--all --yes` to apply `high-risk` rules unattended.
- **Reason:** Unattended `hardness fix --all --yes` must never lock an administrator out of SSH or break container/router networking by default; explicit `--include-high-risk` ensures opt-in intent.

# `hardness` Template Authoring Standard

This guide defines the authoring standard for all templates under `templates/` and community template repositories. Follow these rules for every new or modified template.

---

## The 12 Rules

1. **One control per template, smallest blast radius.**
   - Name the file after the template `id` (`<id>.yaml` must match `id:`).
   - Place read-only checks in `templates/audit/<domain>/` and remediation-capable templates (`detect` + `fix` + `rollback`) in `templates/fix/<domain>/`.

2. **Compare, don't equate.**
   - Express bounds using comparison operators rather than strict equality so a fix **never weakens** an already-stricter configuration:
     - `ssh-directive`: use `op: le | ge | between | in` (with `fix_value` when needed).
     - `file-permission`: use `max_mode` (clears disallowed bits via `current & max_mode`) instead of `mode` whenever stricter modes (like `0000` on `/etc/shadow`) are acceptable.
     - `config-value`: use `le`, `ge`, `between`, or `mask_covers` (e.g., `UMASK` covering `027`).
   - Never encode numeric comparisons in regex.

3. **Always decide "not applicable".**
   - If a file or service might not exist on minimal servers or containers (`/etc/ssh/sshd_config`, `/etc/crontab`, `/etc/gshadow`, `/etc/login.defs`, optional kernel parameters), set `if_missing: skip` (default for `ssh-directive`).
   - A hardening audit must not report `ERROR` simply because optional software is absent.

4. **Be distro-portable.**
   - Avoid hardcoding single-distro assumptions. Accept principal lists like `group: [shadow, root]` (Debian/Ubuntu uses `shadow`, RHEL uses `root`) and note service-name differences (e.g., `ssh` on Debian/Ubuntu vs `sshd` on RHEL) in `post_fix_note` / `remediation`.

5. **Use the effective value, not a raw grep.**
   - Use `ssh-directive` for `sshd_config` (handles `Include`, first-wins ordering, `Match` exclusion, and OpenSSH defaults).
   - Use `config-value` for `KEY value` / `KEY=value` config files.
   - Use `file-grep` only for straightforward presence/absence checks, always anchored with `(?m)^\s*...`. When a setting may live in drop-in files, give `path` a glob or list the drop-ins in `extra_paths` (e.g. `/etc/sudoers.d/*`); `hardness lint` runs examples against the fixture only.

6. **No clever regex.**
   - If matching requires negation tricks or field parsing (such as "non-root UID 0 in `/etc/passwd`"), use or build a small purpose-built action (like `passwd-check`) instead of an unreadable regex.

7. **Idempotent and reversible.**
   - Compliant systems must produce `Changed: false` and `Backup: nil`.
   - Every `fix` must define a matching `rollback` of the same action type.
   - Fixes must never delete config lines (comment out conflicts instead), and rollback must restore byte-for-byte original contents.

8. **Risk tiers (`high-risk`).**
   - Any fix that can lock out administrators or disrupt workloads (`PasswordAuthentication no`, `ip_forward = 0` on Docker/Kubernetes hosts, strict `rp_filter = 1` on asymmetric routing) must carry the `high-risk` tag and a clear `post_fix_note` explaining how to verify connectivity safely.
   - If safe automation is uncertain, place the template under `templates/audit/`.

9. **Human messages (`pass_message`, `fail_message`, `remediation`).**
   - Set clear `pass_message` and `fail_message` on `detect` describing *what* passed or failed and *where*. Technical details (`current vs expected`, offending accounts) belong in `Detail` (shown with `--verbose` and in JSON).
   - Set actionable `remediation` on every template (mandatory for audit-only templates).

10. **Honest references and `classification`.**
    - Cite the benchmark name, version/edition, and section in `info.references`, and record identifiers in `info.classification`: `cwe: ["CWE-200"]` for weaknesses and a versioned key per benchmark, such as `cis-ubuntu-24.04: ["5.1.20"]` (supported keys: REFERENCE.md, "Standards"). Map a template to a control only when it checks the same setting at the same strictness; `hardness lint` rejects control numbers that do not exist in the benchmark.
    - Never invent or guess CIS section numbers. If a reference has not been verified against the upstream benchmark text, tag the template `unverified-ref` (which `hardness lint --strict` flags until verified).

11. **Self-testing (`examples:`).**
    - Every `file-grep`, `file-set-line`, `config-value`, `passwd-check`, and `ssh-directive` template **must** ship `examples:` with at least one `pass` and one `fail` case covering realistic edge cases:
      - Stricter-than-required values (`0027`, `90` for `<= 365`)
      - Comment-only lines (`# KEY val`)
      - Tabs and extra whitespace
      - Leading zeros (`0027` vs `027`, `00` UID)
      - Empty files and CRLF (`\r\n`) line endings
      - Missing files (`missing: true`, when testing `if_missing`)

12. **Pre-merge checklist.**
    - `./hardness lint --strict` passes with `0` errors and `0` warnings.
    - `templates/VERSION` is bumped (patch: fixes to existing templates; minor: new templates; major: changes that need a newer `hardness` binary). Publish with a `templates-vX.Y.Z` tag.
    - `go test -race ./...` is green.
    - Fix then rollback is tested on a real Linux container/VM (byte-identical restore).
    - `hardness audit` on a machine lacking the target component reports `SKIP`, not `ERROR`.
    - `info.description` explains the attack scenario and impact, not merely the parameter name.

---

## Worked Example: Authoring a Template Step-by-Step

1. **Pick one control:** Password aging maximum days (`PASS_MAX_DAYS` in `/etc/login.defs`).
2. **Read the benchmark text:** CIS recommends `PASS_MAX_DAYS` be `365` days or fewer, and `0` disables expiration—so the valid range is `1..365`.
3. **Decide detect semantics:** Use `config-value` with `op: between`, `desired: "1..365"` (not regex!), and `if_unset: fail`. This accepts `90` or `365`, rejects `0` and `99999`, and detects conflicting duplicate lines.
4. **Decide N/A behavior:** Minimal container images may lack `/etc/login.defs`, so set `if_missing: skip`.
5. **Decide audit vs fix:** Changing global password aging on an existing server can unexpectedly expire automation/service account passwords, so place it in `templates/audit/auth/auth-login-defs-pass-max-days.yaml` with clear `remediation` instructions (`chage --maxdays 365 <user>`).
6. **Decide risk tier & messages:** Severity `medium`; add `pass_message`, `fail_message`, `author`, `references`, and `classification: { cis: ["5.4.1.1"] }`.
7. **Write `examples:`:** Include `90` with tabs + inline `# comment` (`pass`), `365` (`pass`), `99999` (`fail`), `0` (`fail`), `# PASS_MAX_DAYS 90` (`fail`), and `missing: true` (`skip`).
8. **Lint & test end-to-end:** Run `hardness lint --strict -t templates/audit/auth/auth-login-defs-pass-max-days.yaml` and `hardness audit --verbose -id auth-login-defs-pass-max-days`.

---

## Backlog: How to Grow This Pro (Not Yet Implemented)

Future expansions should follow this guide and extend the typed action engine cleanly rather than adding shell execution:

* **SSH crypto policy checks:** `Ciphers`, `MACs`, `KexAlgorithms` in `ssh-directive` (needs list operators such as `must_not_include` / `subset_of`).
* **Privilege & PAM checks:** *(mostly done)* sudoers templates scan `/etc/sudoers` plus `/etc/sudoers.d/*` via `file-grep` `extra_paths`, and `auth-pam-faillock-enabled` / `auth-pam-pwquality-enabled` confirm the modules are in the PAM stack. Still needed: `pwquality.conf.d/*` precedence in `config-value`, and PAM module arguments that override the .conf files (e.g. `pam_faillock.so deny=10`).
* **System services & updates:** `auditd` presence/rules, `unattended-upgrades` status, firewall default-deny detection (`ufw` / `nftables`).
* **Kernel modules & filesystem:** *(partly done)* `modules-*-disabled` templates detect an `install <module> /bin/false|/bin/true` rule in any modprobe.d directory and write their own `/etc/modprobe.d/hardness-<module>.conf` when it is missing. Still needed: detecting whether the module is currently loaded (`/sys/module/<name>`), mount option audits (`/tmp` `noexec`, `nosuid`, `nodev` — audit-only), and SUID/world-writable file audits (requires a bounded `fs-scan` action with depth/time limits and path exclusions).
* **Service inspection:** Read-only `service-state` action querying systemd unit state without invoking arbitrary shell commands.
* **Targeting & profiles:** Distro-family `os:` filtering, compliance profiles (`level1` / `level2`), and an `--exclude` / `--exclude-id` flag.

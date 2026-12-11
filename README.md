# `hardness`

> **Template-driven Linux server hardening — audit, fix, and roll back with one static binary.**

> [!NOTE]
> **Beta status (`v0.1.0`):** `hardness` is currently in **beta**. Core engine safety checks, `audit`, `fix`, `rollback`, and `lint --strict` are tested, while new templates and platform coverage are still actively evolving. Always run `--dry-run` first and test fixes in a non-production environment before applying them to production servers.

`hardness` checks Linux hosts against reviewable, Nuclei-style YAML templates (`templates/audit/` + `templates/fix/`), applies surgical fixes **without running arbitrary shell commands**, verifies compliance immediately after every change, and records atomic rollback snapshots so any fix can be undone cleanly.

---

## Why `hardness`?

| Approach | Finds gaps | Fixes gaps | Safe rollback | Zero runtime deps |
|---|---|---|---|---|
| **Audit scanners** (e.g. Lynis) | ✅ | ❌ | ❌ | Sometimes |
| **Config management** (e.g. Ansible) | ✅ | ✅ | Manual | ❌ (Python + SSH + playbooks) |
| **Ad-hoc hardening bash scripts** | Fragile | Destructive | ❌ | ✅ |
| **`hardness`** | ✅ | ✅ | ✅ Automatic & manual | ✅ Single Go binary (`vendor/` included) |

### What makes `hardness` safe to run on real servers
1. **No arbitrary shell execution.** Templates can only invoke 7 narrow, typed Go actions (`file-grep`, `config-value`, `passwd-check`, `file-set-line`, `ssh-directive`, `file-permission`, `sysctl`). The only external binary ever called is fixed-argument `sshd -t -f` config validation (never via a shell).
2. **Every fix requires a rollback.** Enforced at template load time and by `hardness lint --strict`—a template with `fix` and no matching `rollback` fails to load.
3. **Never weakens an already-stricter configuration.**
   - `ssh-directive` supports `op: le | ge | between | in` (so `MaxAuthTries 3` stays `3`, never downgraded to `4`).
   - `file-permission` supports 12-bit POSIX `max_mode` (`07777` including SUID/SGID/sticky) and principal lists like `group: [shadow, root]` (so RHEL `/etc/shadow` at `0000 root:root` stays `0000`, never loosened to `0640`).
   - `config-value` supports `mask_covers` (so `UMASK 077` or `0027` passes `027`) and `sysctl` supports `op: ge` (so `kernel.kptr_restrict = 2` is not downgraded to `1`).
4. **Never deletes config lines & handles real `sshd` semantics.** `sshconf` parses `Include` globs, honors first-obtained-value-wins, excludes `Match` blocks from global scope, falls back to OpenSSH defaults, inserts new directives **before** the first `Match` block, comments out conflicts instead of deleting them, and validates with `sshd -t -f` before keeping the edit.
5. **Post-fix verification & auto-revert.** After every applied fix, `hardness fix` re-runs `detect`. If the check does not report `PASS`, it automatically rolls back and marks the manifest entry `reverted: true`.
6. **Atomic writes & tamper-protected rollback.** Writes use temp file + `fsync` + `rename`, backups store SHA-256 hashes (`AfterSHA`) and post-fix permission state, and `rollback` refuses to clobber files edited manually afterward unless `--force` is passed.
7. **Not-applicable checks report `SKIP`, not `ERROR`.** Services or files absent on minimal hosts (`sshd`, `cron`, `gshadow`, IPv6 sysctls) report `SKIP` and never break CI exit codes.

---

## Quick Start

### Option 1: Download prebuilt release binary (no Go required)

Prebuilt static `linux/amd64` and `linux/arm64` tarballs with SHA-256 checksums are published on the [GitHub Releases](https://github.com/haidersama/hardness/releases) page whenever a `v*` tag is pushed:

```bash
VERSION="0.1.0-beta.1"
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"

curl -fsSL -O "https://github.com/haidersama/hardness/releases/download/v${VERSION}/hardness_${VERSION}_linux_${ARCH}.tar.gz"
curl -fsSL -O "https://github.com/haidersama/hardness/releases/download/v${VERSION}/checksums.txt"

grep "hardness_${VERSION}_linux_${ARCH}.tar.gz" checksums.txt | sha256sum -c -
tar -xzf "hardness_${VERSION}_linux_${ARCH}.tar.gz"
sudo install -m 0755 "hardness_${VERSION}_linux_${ARCH}/hardness" /usr/local/bin/hardness
```

### Option 2: Install or build from source (offline-ready)

Requires **Go 1.22+**. Its only external dependency (`gopkg.in/yaml.v3`) is vendored in [vendor/](vendor/), so local builds require zero network access:

```bash
# Install directly with Go
go install github.com/haidersama/hardness@latest

# Or clone and build offline using vendored deps
git clone https://github.com/haidersama/hardness.git
cd hardness
go build -mod=vendor -o hardness .
```

### Run an audit (read-only)

```bash
./hardness audit                               # human table across all 123 built-in templates
./hardness audit --verbose                     # include technical detail under each check
./hardness audit -tags ssh -jsonl              # Nuclei-style JSONL output for SSH checks
./hardness audit -s critical,high              # only critical and high findings
./hardness audit -t ./templates/audit          # only read-only audit templates
```

Example output:

```text
PASS   auth-uid-zero-root-only              audit  critical only root has UID 0 in /etc/passwd
PASS   perm-etc-shadow                      fix    critical /etc/shadow permissions are 0640 or stricter
FAIL   ssh-root-login-disabled              fix    high     SSH PermitRootLogin allows direct root login
       -> Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.
SKIP   perm-etc-crontab                     fix    medium   /etc/crontab does not exist

Summary: 2 passed, 1 failed, 1 skipped, 0 errored (of 4 checks)
Findings: 0 critical, 1 high, 0 medium, 0 low
```

> `hardness audit` (human, `--json`, and `--jsonl`) exits `0` when all checks `PASS` or `SKIP`, and exits `1` if any check reports `FAIL` or `ERROR`—ready to use as a CI gate.

### Preview and apply fixes safely

```bash
sudo ./hardness fix --all --dry-run                    # preview non-high-risk changes without touching disk
sudo ./hardness fix --id ssh-root-login-disabled         # interactive [y/N] prompt before applying
sudo ./hardness fix --all --yes                          # apply non-high-risk fixes automatically (high-risk skipped)
sudo ./hardness fix --all --include-high-risk --yes      # opt in to high-risk rules (e.g. disabling SSH password auth)
```

### Roll back any run

```bash
sudo ./hardness rollback --last                        # undo the most recent fix run
sudo ./hardness rollback --run 20261206-153052.120-a1b2
sudo ./hardness rollback --last --id ssh-root-login-disabled
sudo ./hardness rollback --last --force                # override post-fix tamper protection
```

### Lint templates & run inline self-tests

```bash
./hardness lint --strict                               # validate all 123 built-in templates + examples:
./hardness lint --strict -t ./my-templates             # validate custom templates before deployment
```

---

## Architecture

```text
hardness/
├── main.go                     CLI dispatcher & exit-code handling
├── cmd/                        audit, fix, rollback, list, lint (validate alias), banner
├── templates/                  embedded into binary via templates/embed.go
│   ├── audit/                  read-only templates (detect only; fix disallowed)
│   └── fix/                    remediation templates (detect + fix + rollback)
├── internal/
│   ├── actions/                7 typed Go action engines + atomic fsutil + comparisons
│   ├── sshconf/                Include/Match/default-aware OpenSSH config parser
│   ├── rules/                  strict YAML schema (KnownFields), loader & filters
│   ├── engine/                 dispatch, pass/fail message overrides, OS matching
│   ├── lint/                   schema, metadata, and inline examples: test runner
│   ├── backup/                 collision-free JSON run manifests & revert tracking
│   ├── report/                 human, JSON, and Nuclei-style JSONL formatters
│   ├── banner/                 static logo + terminal forge animation (TTY-safe)
│   └── paths/                  root (/var/lib/hardness) vs user (~/.local/share/hardness) state
├── docs/
│   ├── TEMPLATE_GUIDE.md       12-rule template authoring standard + backlog
│   └── DECISIONS.md            architectural decision records
└── vendor/                     vendored gopkg.in/yaml.v3 (offline builds)
```

---

## Action Engines (v1)

| Action | Detect | Fix | Rollback | Purpose |
|---|:---:|:---:|:---:|---|
| `file-grep` | ✅ | – | – | Anchored regex presence/absence checks across one file, a glob, or extra paths (`extra_paths`, e.g. `/etc/sudoers.d/*`) |
| `config-value` | ✅ | – | – | Generic `KEY value` / `KEY=value` parser (`eq`, `le`, `ge`, `between`, `in`, `mask_covers`, duplicate conflict check) |
| `passwd-check` | ✅ | – | – | Safe colon-delimited `/etc/passwd` inspection (`uid0_only_root`) |
| `file-set-line` | ✅ | ✅ | ✅ | Line-oriented config enforcement (comments out conflicts, atomic write, SHA-verified rollback) |
| `ssh-directive` | ✅ | ✅ | ✅ | Effective `sshd_config` management (`Include`, `Match`-safe insertion, OpenSSH defaults, `sshd -t -f`) |
| `file-permission` | ✅ | ✅ | ✅ | 12-bit POSIX `mode`/`max_mode` (`07777`) and `owner`/`group` lists (rejects symlinks) |
| `sysctl` | ✅ | ✅ | ✅ | Single (`key`) or multi (`keys`) kernel checks via `/proc/sys` + atomic `/etc/sysctl.d/99-hardness-*.conf` |

---

## Writing Custom Templates

Templates follow a strict, Nuclei-inspired YAML format. See [docs/TEMPLATE_GUIDE.md](docs/TEMPLATE_GUIDE.md) for the complete authoring standard.

### Audit-only template (`templates/audit/...`)

```yaml
id: auth-login-defs-umask
info:
  name: Default user umask in /etc/login.defs covers 027
  author: hardness
  description: >
    A restrictive default UMASK (027, 0027, 037, or 077) prevents newly
    created user files from being world-readable or group-writable.
  severity: low
  remediation: >
    Set 'UMASK 027' (or '077') in /etc/login.defs.
  references:
    - "CIS Distribution Independent Linux Benchmark 5.4.4"
  classification:
    cis: ["5.4.4"]
  tags: [auth, permissions, cis, linux]

detect:
  type: config-value
  path: /etc/login.defs
  key: UMASK
  op: mask_covers
  desired: "027"
  if_missing: skip
  pass_message: "UMASK covers 027 in /etc/login.defs"
  fail_message: "UMASK in /etc/login.defs is looser than 027 or unset"

examples:
  - name: leading zero 0027 passes
    expect: pass
    content: "UMASK\t0027\n"
  - name: default 022 fails
    expect: fail
    content: "UMASK 022\n"
```

### Fixable template (`templates/fix/...`)

```yaml
id: ssh-max-auth-tries
info:
  name: SSH MaxAuthTries set to 4 or fewer
  author: hardness
  description: >
    Limits authentication attempts per SSH connection without weakening hosts
    configured to an even stricter value (<= 4).
  severity: medium
  remediation: >
    Set 'MaxAuthTries 4' (or lower) in /etc/ssh/sshd_config and reload sshd.
  references:
    - "CIS Distribution Independent Linux Benchmark 5.2.7"
  classification:
    cis: ["5.2.7"]
  tags: [ssh, auth, cis, linux]

detect:
  type: ssh-directive
  key: MaxAuthTries
  op: le
  desired: "4"
  pass_message: "SSH MaxAuthTries is 4 or fewer"
  fail_message: "SSH MaxAuthTries exceeds 4"

fix:
  type: ssh-directive
  key: MaxAuthTries
  op: le
  desired: "4"
  fix_value: "4"

rollback:
  type: ssh-directive
  key: MaxAuthTries
  desired: "4"

post_fix_note: "Run 'systemctl reload sshd' (or 'ssh' on Debian/Ubuntu) for this to take effect."

examples:
  - name: stricter value 3 passes
    expect: pass
    content: "MaxAuthTries 3\n"
  - name: default 6 fails
    expect: fail
    content: "Port 22\n"
  - name: missing sshd config skips
    expect: skip
    missing: true
    content: ""
```

---

## Built-in Templates (123)

<details>
<summary><strong>Audit-only templates (<code>templates/audit/</code> — 34 templates)</strong></summary>

| ID | Severity | Action | Scope |
|---|---|---|---|
| `auth-uid-zero-root-only` | `critical` | `passwd-check` | Only `root` has UID 0 in `/etc/passwd` |
| `network-hosts-equiv-absent` | `high` | `file-grep` | `/etc/hosts.equiv` absent or comment-only |
| `auth-legacy-nis-passwd-absent` | `medium` | `file-grep` | No legacy `+` NIS lines in `/etc/passwd` |
| `auth-legacy-nis-group-absent` | `medium` | `file-grep` | No legacy `+` NIS lines in `/etc/group` |
| `auth-login-defs-pass-max-days` | `medium` | `config-value` | `PASS_MAX_DAYS` between `1..365` |
| `auth-login-defs-pass-min-days` | `low` | `config-value` | `PASS_MIN_DAYS >= 1` |
| `auth-login-defs-umask` | `low` | `config-value` | `UMASK` covers `027` |
| `ssh-allow-tcp-forwarding-disabled` | `low` | `ssh-directive` | `AllowTcpForwarding no` (audit-only) |
| `system-issue-net-no-os-leak` | `info` | `file-grep` | No OS name or `\m`, `\r`, `\s`, `\S`, `\v` in `/etc/issue.net` |
| `auth-shadow-no-empty-passwords` | `critical` | `file-grep` | No account has an empty password field in /etc/shadow |
| `auth-faillock-deny` | `medium` | `config-value` | Account lockout threshold of 5 or fewer failed attempts in faillock.conf |
| `auth-login-defs-encrypt-method` | `medium` | `config-value` | Password hashing method in /etc/login.defs is SHA512 or yescrypt |
| `auth-pwquality-minlen` | `medium` | `config-value` | Minimum password length of 14 or more in pwquality.conf |
| `auth-shadow-no-md5-hashes` | `medium` | `file-grep` | No account uses an MD5-crypt hash in /etc/shadow |
| `auth-sudoers-nopasswd-absent` | `medium` | `file-grep` | No NOPASSWD rules in /etc/sudoers or /etc/sudoers.d |
| `sysctl-ipv6-accept-ra-disabled` | `medium` | `sysctl` | IPv6 router advertisements not accepted (audit-only) |
| `sysctl-unprivileged-bpf-disabled` | `medium` | `sysctl` | Unprivileged BPF disabled (audit-only) |
| `auth-login-defs-pass-warn-age` | `low` | `config-value` | Password expiry warning period at least 7 days in /etc/login.defs |
| `auth-sudoers-use-pty` | `low` | `file-grep` | sudo runs commands in a pseudo-terminal (use_pty) |
| `auth-useradd-inactive` | `low` | `config-value` | Inactive-account lock period set to 30 days or fewer in /etc/default/useradd |
| `ssh-allow-agent-forwarding-disabled` | `low` | `ssh-directive` | SSH agent forwarding disabled (audit-only) |
| `ssh-allow-stream-local-forwarding-disabled` | `low` | `ssh-directive` | SSH Unix-socket forwarding disabled (audit-only) |
| `sysctl-kexec-load-disabled` | `low` | `sysctl` | kexec_load disabled (audit-only) |
| `system-issue-no-os-leak` | `info` | `file-grep` | Local login banner (/etc/issue) does not name the OS or leak version tokens |
| `auth-sudoers-authenticate-required` | `high` | `file-grep` | No `!authenticate` in /etc/sudoers or /etc/sudoers.d |
| `auth-pam-faillock-enabled` | `medium` | `file-grep` | pam_faillock is called from the PAM auth stack |
| `auth-pam-pwquality-enabled` | `medium` | `file-grep` | pam_pwquality is called from the PAM password stack |
| `auth-pwquality-difok` | `low` | `config-value` | New passwords differ from the old one in 2 or more characters |
| `auth-pwquality-maxrepeat` | `low` | `config-value` | `maxrepeat` between `1..3` in pwquality.conf |
| `auth-pwquality-dictcheck` | `low` | `config-value` | pwquality dictionary check not disabled |
| `auth-sudoers-logfile` | `low` | `file-grep` | sudo writes a dedicated log file (`Defaults logfile=`) |
| `auth-shells-no-nologin` | `low` | `file-grep` | nologin is not listed in /etc/shells |
| `sysctl-io-uring-disabled` | `low` | `sysctl` | io_uring restricted for unprivileged users (audit-only, kernel 6.6+) |
| `system-motd-no-os-leak` | `info` | `file-grep` | /etc/motd does not name the OS or leak version tokens |

</details>

<details>
<summary><strong>Fixable templates (<code>templates/fix/</code> — 89 templates)</strong></summary>

* **SSH (`templates/fix/ssh/` — 18):** `ssh-empty-passwords-disabled` (`critical`), `ssh-root-login-disabled` (`high`), `ssh-password-auth-disabled` (`medium`, `high-risk`), `ssh-kbd-interactive-auth-disabled` (`medium`, `high-risk`), `ssh-max-auth-tries` (`medium`, `<= 4`), `ssh-ignore-rhosts-enabled` (`medium`), `ssh-hostbased-auth-disabled` (`medium`), `ssh-permit-user-env-disabled` (`medium`), `ssh-pubkey-auth-enabled` (`medium`), `ssh-x11-forwarding-disabled` (`low`), `ssh-loglevel-verbose` (`low`), `ssh-client-alive-interval` (`low`, `1..900s`), `ssh-client-alive-count-max` (`low`, `<= 3`), `ssh-gateway-ports-disabled` (`medium`), `ssh-strict-modes-enabled` (`medium`), `ssh-login-grace-time` (`low`), `ssh-max-sessions` (`low`), `ssh-permit-tunnel-disabled` (`low`)
* **Permissions (`templates/fix/permissions/` — 32):** `perm-etc-shadow` (`critical`, `max_mode: 0640`, `[shadow, root]`), `perm-etc-gshadow` (`critical`, `max_mode: 0640`, `[shadow, root]`), `perm-etc-passwd` (`high`, `max_mode: 0644`), `perm-etc-group` (`high`, `max_mode: 0644`), `perm-etc-sshd-config` (`high`, `max_mode: 0600`), `perm-etc-sshd-config-d` (`high`, `max_mode: 0755`), `perm-etc-crontab` (`medium`, `max_mode: 0600`), `perm-etc-shadow-backup` (`critical`), `perm-ssh-host-key-ecdsa` (`critical`), `perm-ssh-host-key-ed25519` (`critical`), `perm-ssh-host-key-rsa` (`critical`), `perm-etc-gshadow-backup` (`high`), `perm-etc-security-opasswd` (`high`), `perm-etc-sudoers` (`high`), `perm-etc-sudoers-d` (`high`), `perm-etc-cron-d` (`medium`), `perm-etc-cron-daily` (`medium`), `perm-etc-cron-hourly` (`medium`), `perm-etc-cron-monthly` (`medium`), `perm-etc-cron-weekly` (`medium`), `perm-etc-group-backup` (`medium`), `perm-etc-passwd-backup` (`medium`), `perm-etc-cron-allow` (`medium`, `[root, crontab]`), `perm-etc-at-allow` (`medium`, `[root, daemon]`), `perm-boot-grub-cfg` (`low`), `perm-boot-grub2-cfg` (`low`), `perm-etc-issue` (`low`), `perm-etc-issue-net` (`low`), `perm-etc-motd` (`low`), `perm-ssh-host-pubkey-rsa` (`low`), `perm-ssh-host-pubkey-ecdsa` (`low`), `perm-ssh-host-pubkey-ed25519` (`low`)
* **Kernel & Network (`templates/fix/sysctl/` — 28):** `sysctl-randomize-va-space` (`high`), `sysctl-ip-forward-disabled` (`medium`, `high-risk`), `sysctl-ipv6-forwarding-disabled` (`medium`, `high-risk`), `sysctl-accept-redirects-disabled` (`medium`, IPv4 `all+default`), `sysctl-ipv6-accept-redirects-disabled` (`medium`, IPv6 `all+default`), `sysctl-send-redirects-disabled` (`medium`, IPv4 `all+default`), `sysctl-accept-source-route-disabled` (`medium`, IPv4 `all+default`), `sysctl-ipv6-accept-source-route-disabled` (`medium`, IPv6 `all+default`), `sysctl-rp-filter-enabled` (`medium`, `high-risk`, `all+default`), `sysctl-kptr-restrict` (`medium`, `>= 1`), `sysctl-suid-dumpable-disabled` (`medium`), `sysctl-protected-hardlinks` (`medium`), `sysctl-protected-symlinks` (`medium`), `sysctl-syn-cookies-enabled` (`low`), `sysctl-icmp-echo-ignore-broadcasts` (`low`), `sysctl-dmesg-restrict` (`low`), `sysctl-mmap-min-addr` (`medium`), `sysctl-protected-fifos` (`medium`), `sysctl-protected-regular` (`medium`), `sysctl-secure-redirects-disabled` (`medium`), `sysctl-yama-ptrace-scope` (`medium`, `high-risk`), `sysctl-bpf-jit-harden` (`low`), `sysctl-icmp-ignore-bogus-error-responses` (`low`), `sysctl-ldisc-autoload-disabled` (`low`), `sysctl-log-martians-enabled` (`low`), `sysctl-perf-event-paranoid` (`low`), `sysctl-tcp-rfc1337` (`low`), `sysctl-unprivileged-userfaultfd-disabled` (`low`)
* **System (`templates/fix/system/` — 1):** `system-disable-core-dumps-limits` (`medium`, `/etc/security/limits.conf`)
* **Kernel modules (`templates/fix/modules/` — 10):** `modules-dccp-disabled` (`medium`), `modules-rds-disabled` (`medium`), `modules-sctp-disabled` (`medium`), `modules-tipc-disabled` (`medium`), `modules-usb-storage-disabled` (`medium`, `high-risk`), `modules-cramfs-disabled` (`low`), `modules-freevxfs-disabled` (`low`), `modules-hfs-disabled` (`low`), `modules-hfsplus-disabled` (`low`), `modules-jffs2-disabled` (`low`) — detection accepts an `install <module> /bin/false` (or `/bin/true`) rule in any modprobe.d file; the fix writes its own `/etc/modprobe.d/hardness-<module>.conf` drop-in (`install <module> /bin/false`)

</details>

---

## CLI Reference

| Command | Key Flags |
|---|---|
| `hardness audit` | `-t`/`--templates`, `--rules-dir`, `--tags`, `-etags`/`--exclude-tags`, `-s`/`--severity`, `--severity-min`, `--id`, `--category`/`--type`, `--json`, `--jsonl`, `--verbose`, `--silent`, `--no-banner`, `-nc`/`--no-color` |
| `hardness fix` | `--id`, `--all`, `--include-high-risk`, `-t`/`--templates`, `--rules-dir`, `--tags`, `-etags`, `-s`, `--severity-min`, `--dry-run`, `--yes`/`-y`, `--data-dir`, `--no-banner`, `--silent`, `-nc` |
| `hardness rollback` | `--run`, `--last`, `--id`, `-t`/`--templates`, `--rules-dir`, `--data-dir`, `--force` |
| `hardness list` | `-t`/`--templates`, `--rules-dir`, `--tags`, `-etags`, `-s`, `--severity-min`, `--id`, `--category`/`--type`, `-tl`, `--json`, `--jsonl`, `--no-banner`, `-nc` |
| `hardness lint` | `-t`/`--templates`, `--rules-dir`, `--strict`, `--silent` *(alias: `hardness validate`)* |
| `hardness banner` | `-nc`/`--no-color` |

---

## Testing & CI

```bash
go mod verify
go vet -mod=vendor ./...
go test -mod=vendor -race -cover ./...
./hardness lint --strict
bash scripts/docker-e2e.sh                # end-to-end fix + rollback across Ubuntu, Debian, Rocky (requires Docker)
```

GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs `go mod verify`, `go build -mod=vendor`, `go vet`, `gofmt -l`, `go test -mod=vendor -race -cover ./...`, `./hardness lint --strict`, `./hardness list`, JSON/JSONL output checks, a missing-`sshd` `SKIP` smoke test, and `sudo ./hardness fix --all --dry-run` on every push and pull request to `main`. Multi-distro container tests ([.github/workflows/docker-e2e.yml](.github/workflows/docker-e2e.yml)) run full end-to-end `audit` → `fix` → `rollback` cycles in `ubuntu:24.04`, `debian:12`, and `rockylinux:9`. Tag pushes matching `v*` trigger [.github/workflows/release.yml](.github/workflows/release.yml) to build static `linux/amd64` and `linux/arm64` archives with `checksums.txt` and publish a GitHub Release.

---

## Known Limitations

* **Linux targets only** (`/proc/sys`, POSIX permissions, `sshd_config`). Unit tests and builds also run cleanly on Windows via build tags for local development.
* **No automatic service reloads.** SSH templates print a `post_fix_note` reminding you to reload `sshd`/`ssh` manually after verifying key access in a second terminal.
* **No cryptographic template signing yet.** Always audit third-party templates and run `hardness lint --strict -t <dir>` before executing them.

---

## License

[MIT](LICENSE) © 2026 Haider Qasim Mohammed

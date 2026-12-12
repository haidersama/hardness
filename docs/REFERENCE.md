# `hardness` — Technical Reference

The [README](../README.md) covers what `hardness` is and how to use it. This page has the details: how it stays safe, every template, every flag, and how the code is laid out.

---

## Comparison & Safety Design

| Approach | Finds gaps | Fixes gaps | Safe rollback | Zero runtime deps |
|---|---|---|---|---|
| **Audit scanners** (e.g. Lynis) | ✅ | ❌ | ❌ | Sometimes |
| **Config management** (e.g. Ansible) | ✅ | ✅ | Manual | ❌ (Python + SSH + playbooks) |
| **Ad-hoc hardening bash scripts** | Fragile | Destructive | ❌ | ✅ |
| **`hardness`** | ✅ | ✅ | ✅ Automatic & manual | ✅ Single Go binary (`vendor/` included) |

### Safety guarantees in detail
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

## Architecture

```text
hardness/
├── main.go                     CLI dispatcher & exit-code handling
├── cmd/                        audit, fix, rollback, list, lint (validate alias), banner, version, update-templates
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
│   ├── paths/                  root (/var/lib/hardness) vs user (~/.local/share/hardness) state
│   ├── semver/                 version parsing & comparison
│   ├── tmplstore/              picks built-in vs updated template set (templates/VERSION)
│   └── update/                 GitHub version check + verified template installer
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

Templates follow a strict, Nuclei-inspired YAML format. See [docs/TEMPLATE_GUIDE.md](TEMPLATE_GUIDE.md) for the complete authoring standard.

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

## Built-in Templates (323)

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
<summary><strong>Fixable templates (<code>templates/fix/</code> — 289 templates)</strong></summary>

* **SSH (`templates/fix/ssh/` — 28):** `ssh-empty-passwords-disabled` (`critical`), `ssh-root-login-disabled` (`high`), `ssh-password-auth-disabled` (`medium`, `high-risk`), `ssh-kbd-interactive-auth-disabled` (`medium`, `high-risk`), `ssh-max-auth-tries` (`medium`, `<= 4`), `ssh-ignore-rhosts-enabled` (`medium`), `ssh-hostbased-auth-disabled` (`medium`), `ssh-permit-user-env-disabled` (`medium`), `ssh-pubkey-auth-enabled` (`medium`), `ssh-x11-forwarding-disabled` (`low`), `ssh-loglevel-verbose` (`low`), `ssh-client-alive-interval` (`low`, `1..900s`), `ssh-client-alive-count-max` (`low`, `<= 3`), `ssh-gateway-ports-disabled` (`medium`), `ssh-strict-modes-enabled` (`medium`), `ssh-login-grace-time` (`low`), `ssh-max-sessions` (`low`), `ssh-permit-tunnel-disabled` (`low`), `ssh-disable-forwarding-enabled` (`medium`, `high-risk`), `ssh-use-pam-enabled` (`medium`), `ssh-compression-disabled` (`low`), `ssh-gssapi-authentication-disabled` (`low`, `high-risk`), `ssh-kerberos-authentication-disabled` (`low`), `ssh-permit-user-rc-disabled` (`low`), `ssh-print-last-log-enabled` (`low`), `ssh-syslog-facility-auth` (`low`), `ssh-use-dns-disabled` (`low`), `ssh-x11-use-localhost-enabled` (`low`)
* **Permissions (`templates/fix/permissions/` — 97):** `perm-etc-shadow` (`critical`, `max_mode: 0640`, `[shadow, root]`), `perm-etc-gshadow` (`critical`, `max_mode: 0640`, `[shadow, root]`), `perm-etc-passwd` (`high`, `max_mode: 0644`), `perm-etc-group` (`high`, `max_mode: 0644`), `perm-etc-sshd-config` (`high`, `max_mode: 0600`), `perm-etc-sshd-config-d` (`high`, `max_mode: 0755`), `perm-etc-crontab` (`medium`, `max_mode: 0600`), `perm-etc-shadow-backup` (`critical`), `perm-ssh-host-key-ecdsa` (`critical`), `perm-ssh-host-key-ed25519` (`critical`), `perm-ssh-host-key-rsa` (`critical`), `perm-etc-gshadow-backup` (`high`), `perm-etc-security-opasswd` (`high`), `perm-etc-sudoers` (`high`), `perm-etc-sudoers-d` (`high`), `perm-etc-cron-d` (`medium`), `perm-etc-cron-daily` (`medium`), `perm-etc-cron-hourly` (`medium`), `perm-etc-cron-monthly` (`medium`), `perm-etc-cron-weekly` (`medium`), `perm-etc-group-backup` (`medium`), `perm-etc-passwd-backup` (`medium`), `perm-etc-cron-allow` (`medium`, `[root, crontab]`), `perm-etc-at-allow` (`medium`, `[root, daemon]`), `perm-boot-grub-cfg` (`low`), `perm-boot-grub2-cfg` (`low`), `perm-etc-issue` (`low`), `perm-etc-issue-net` (`low`), `perm-etc-motd` (`low`), `perm-ssh-host-pubkey-rsa` (`low`), `perm-ssh-host-pubkey-ecdsa` (`low`), `perm-ssh-host-pubkey-ed25519` (`low`), `perm-etc-apt-trusted-gpg-d` (`high`), `perm-etc-ld-so-conf` (`high`), `perm-etc-ld-so-conf-d` (`high`), `perm-etc-ld-so-preload` (`high`), `perm-etc-pam-d` (`high`), `perm-etc-profile` (`high`), `perm-etc-profile-d` (`high`), `perm-etc-ssh-host-key-dsa` (`high`), `perm-etc-ssl-private` (`high`), `perm-etc-sudo-conf` (`high`), `perm-etc-systemd-system` (`high`), `perm-etc-udev-rules-d` (`high`), `perm-root-home` (`high`), `perm-root-ssh-authorized-keys` (`high`), `perm-root-ssh-dir` (`high`), `perm-run-docker-sock` (`high`), `perm-etc-apt-sources-list` (`medium`), `perm-etc-apt-sources-list-d` (`medium`), `perm-etc-audit` (`medium`), `perm-etc-audit-auditd-conf` (`medium`), `perm-etc-audit-rules-d` (`medium`), `perm-etc-bash-bashrc` (`medium`), `perm-etc-default-grub` (`medium`), `perm-etc-dnf-dnf-conf` (`medium`), `perm-etc-environment` (`medium`), `perm-etc-exports` (`medium`), `perm-etc-fstab` (`medium`), `perm-etc-hosts` (`medium`), `perm-etc-iptables-rules-v4` (`medium`), `perm-etc-iptables-rules-v6` (`medium`), `perm-etc-login-defs` (`medium`), `perm-etc-modprobe-d` (`medium`), `perm-etc-netplan-00-installer-config` (`medium`), `perm-etc-netplan-50-cloud-init` (`medium`), `perm-etc-nftables-conf` (`medium`), `perm-etc-security` (`medium`), `perm-etc-security-access-conf` (`medium`), `perm-etc-security-faillock-conf` (`medium`), `perm-etc-security-pwquality-conf` (`medium`), `perm-etc-shells` (`medium`), `perm-etc-ssh` (`medium`), `perm-etc-subgid` (`medium`), `perm-etc-subuid` (`medium`), `perm-etc-sysctl-conf` (`medium`), `perm-etc-sysctl-d` (`medium`), `perm-etc-systemd-system-conf` (`medium`), `perm-etc-ufw-before-rules` (`medium`), `perm-etc-ufw-user-rules` (`medium`), `perm-etc-ufw-user6-rules` (`medium`), `perm-etc-yum-repos-d` (`medium`), `perm-var-log` (`medium`), `perm-var-log-audit` (`medium`), `perm-var-log-audit-audit-log` (`medium`), `perm-var-log-auth-log` (`medium`), `perm-var-log-btmp` (`medium`), `perm-var-log-kern-log` (`medium`), `perm-var-log-messages` (`medium`), `perm-var-log-secure` (`medium`), `perm-var-log-syslog` (`medium`), `perm-var-log-wtmp` (`medium`), `perm-etc-hosts-allow` (`low`), `perm-etc-hosts-deny` (`low`), `perm-etc-rsyslog-conf` (`low`), `perm-etc-security-limits-conf` (`low`), `perm-var-log-journal` (`low`)
* **Kernel & Network (`templates/fix/sysctl/` — 40):** `sysctl-randomize-va-space` (`high`), `sysctl-ip-forward-disabled` (`medium`, `high-risk`), `sysctl-ipv6-forwarding-disabled` (`medium`, `high-risk`), `sysctl-accept-redirects-disabled` (`medium`, IPv4 `all+default`), `sysctl-ipv6-accept-redirects-disabled` (`medium`, IPv6 `all+default`), `sysctl-send-redirects-disabled` (`medium`, IPv4 `all+default`), `sysctl-accept-source-route-disabled` (`medium`, IPv4 `all+default`), `sysctl-ipv6-accept-source-route-disabled` (`medium`, IPv6 `all+default`), `sysctl-rp-filter-enabled` (`medium`, `high-risk`, `all+default`), `sysctl-kptr-restrict` (`medium`, `>= 1`), `sysctl-suid-dumpable-disabled` (`medium`), `sysctl-protected-hardlinks` (`medium`), `sysctl-protected-symlinks` (`medium`), `sysctl-syn-cookies-enabled` (`low`), `sysctl-icmp-echo-ignore-broadcasts` (`low`), `sysctl-dmesg-restrict` (`low`), `sysctl-mmap-min-addr` (`medium`), `sysctl-protected-fifos` (`medium`), `sysctl-protected-regular` (`medium`), `sysctl-secure-redirects-disabled` (`medium`), `sysctl-yama-ptrace-scope` (`medium`, `high-risk`), `sysctl-bpf-jit-harden` (`low`), `sysctl-icmp-ignore-bogus-error-responses` (`low`), `sysctl-ldisc-autoload-disabled` (`low`), `sysctl-log-martians-enabled` (`low`), `sysctl-perf-event-paranoid` (`low`), `sysctl-tcp-rfc1337` (`low`), `sysctl-unprivileged-userfaultfd-disabled` (`low`), `sysctl-apparmor-restrict-userns` (`medium`), `sysctl-legacy-tiocsti-disabled` (`medium`), `sysctl-max-user-namespaces-zero` (`medium`, `high-risk`), `sysctl-proxy-arp-disabled` (`medium`), `sysctl-route-localnet-disabled` (`medium`, `high-risk`), `sysctl-accept-local-disabled` (`low`), `sysctl-arp-announce` (`low`), `sysctl-arp-ignore` (`low`), `sysctl-bootp-relay-disabled` (`low`), `sysctl-core-uses-pid` (`low`), `sysctl-ctrl-alt-del-disabled` (`low`), `sysctl-sysrq-disabled` (`low`)
* **System (`templates/fix/system/` — 13):** `system-disable-core-dumps-limits` (`medium`, `/etc/security/limits.conf`), `system-apport-disabled` (`medium`), `system-coredump-storage-none` (`medium`), `system-journald-storage-persistent` (`medium`), `system-resolved-llmnr-disabled` (`medium`), `system-systemd-default-limit-core-zero` (`medium`), `system-coredump-process-size-max-zero` (`low`), `system-journald-compress` (`low`), `system-logind-remove-ipc` (`low`), `system-motd-news-disabled` (`low`), `system-resolved-mdns-disabled` (`low`), `system-systemd-ctrl-alt-del-burst-none` (`low`), `system-systemd-dump-core-disabled` (`low`)
* **Kernel modules (`templates/fix/modules/` — 51):** `modules-dccp-disabled` (`medium`), `modules-rds-disabled` (`medium`), `modules-sctp-disabled` (`medium`), `modules-tipc-disabled` (`medium`), `modules-usb-storage-disabled` (`medium`, `high-risk`), `modules-cramfs-disabled` (`low`), `modules-freevxfs-disabled` (`low`), `modules-hfs-disabled` (`low`), `modules-hfsplus-disabled` (`low`), `modules-jffs2-disabled` (`low`), `modules-firewire-core-disabled` (`medium`), `modules-firewire-ohci-disabled` (`medium`), `modules-firewire-sbp2-disabled` (`medium`), `modules-n-hdlc-disabled` (`medium`), `modules-thunderbolt-disabled` (`medium`), `modules-adfs-disabled` (`low`), `modules-affs-disabled` (`low`), `modules-appletalk-disabled` (`low`), `modules-atm-disabled` (`low`), `modules-ax25-disabled` (`low`), `modules-befs-disabled` (`low`), `modules-bfs-disabled` (`low`), `modules-bluetooth-disabled` (`low`), `modules-btusb-disabled` (`low`), `modules-can-disabled` (`low`), `modules-decnet-disabled` (`low`), `modules-efs-disabled` (`low`), `modules-firewire-net-disabled` (`low`), `modules-gfs2-disabled` (`low`), `modules-hpfs-disabled` (`low`), `modules-ieee802154-disabled` (`low`), `modules-ipx-disabled` (`low`), `modules-jfs-disabled` (`low`, `high-risk`), `modules-minix-disabled` (`low`), `modules-netrom-disabled` (`low`), `modules-nfc-disabled` (`low`), `modules-nilfs2-disabled` (`low`), `modules-ntfs-disabled` (`low`), `modules-omfs-disabled` (`low`), `modules-orangefs-disabled` (`low`), `modules-psnap-disabled` (`low`), `modules-qnx4-disabled` (`low`), `modules-qnx6-disabled` (`low`), `modules-reiserfs-disabled` (`low`), `modules-rose-disabled` (`low`), `modules-sysv-disabled` (`low`), `modules-uas-disabled` (`low`), `modules-ubifs-disabled` (`low`), `modules-udf-disabled` (`low`, `high-risk`), `modules-ufs-disabled` (`low`), `modules-x25-disabled` (`low`) — detection accepts an `install <module> /bin/false` (or `/bin/true`) rule in any modprobe.d file; the fix writes its own `/etc/modprobe.d/hardness-<module>.conf` drop-in (`install <module> /bin/false`)
* **Accounts & password policy (`templates/fix/auth/` — 16):** `auth-adduser-dir-mode` (`medium`), `auth-login-defs-home-mode` (`medium`), `auth-login-defs-log-unkfail-disabled` (`medium`), `auth-pwquality-enforcing` (`medium`), `auth-pwquality-minclass` (`medium`), `auth-login-defs-fail-delay` (`low`), `auth-login-defs-log-ok-logins` (`low`), `auth-login-defs-login-retries` (`low`), `auth-login-defs-login-timeout` (`low`), `auth-pwquality-dcredit` (`low`), `auth-pwquality-gecoscheck` (`low`), `auth-pwquality-lcredit` (`low`), `auth-pwquality-maxsequence` (`low`), `auth-pwquality-ocredit` (`low`), `auth-pwquality-ucredit` (`low`), `auth-pwquality-usercheck` (`low`) — edit `/etc/login.defs`, `/etc/adduser.conf` and `/etc/security/pwquality.conf` with `config-value` detection and `file-set-line` fixes; a missing file is skipped
* **Audit daemon & watch rules (`templates/fix/audit/` — 32):** `audit-auditd-admin-space-left-action` (`medium`, `high-risk`), `audit-auditd-disk-error-action` (`medium`), `audit-auditd-disk-full-action` (`medium`, `high-risk`), `audit-auditd-log-group` (`medium`), `audit-auditd-max-log-file-action-keep-logs` (`medium`), `audit-auditd-space-left-action` (`medium`), `audit-auditd-write-logs` (`medium`), `audit-rules-audit-config` (`medium`), `audit-rules-identity-group` (`medium`), `audit-rules-identity-passwd` (`medium`), `audit-rules-identity-shadow` (`medium`), `audit-rules-pam-d` (`medium`), `audit-rules-scope-sudoers` (`medium`), `audit-rules-scope-sudoers-d` (`medium`), `audit-rules-sshd-config` (`medium`), `audit-auditd-log-format-enriched` (`low`), `audit-rules-cron-crontab` (`low`), `audit-rules-cron-d` (`low`), `audit-rules-identity-gshadow` (`low`), `audit-rules-identity-opasswd` (`low`), `audit-rules-locale-hosts` (`low`), `audit-rules-locale-issue` (`low`), `audit-rules-locale-issue-net` (`low`), `audit-rules-logins-faillock` (`low`), `audit-rules-logins-lastlog` (`low`), `audit-rules-mac-apparmor` (`low`), `audit-rules-mac-apparmor-d` (`low`), `audit-rules-security-dir` (`low`), `audit-rules-session-btmp` (`low`), `audit-rules-session-utmp` (`low`), `audit-rules-session-wtmp` (`low`), `audit-rules-time-localtime` (`low`) — the `audit-auditd-*` ones tune `/etc/audit/auditd.conf`; the `audit-rules-*` ones check for a write/attribute watch on a sensitive path in `/etc/audit/rules.d/*.rules` and add their own `99-hardness-*.rules` drop-in (run `augenrules --load` afterwards)
* **Host firewall (`templates/fix/firewall/` — 5):** `firewall-ufw-default-input-policy-drop` (`high`), `firewall-ufw-enabled-at-boot` (`high`, `high-risk`), `firewall-ufw-default-forward-policy-drop` (`medium`, `high-risk`), `firewall-ufw-ipv6-enabled` (`medium`), `firewall-ufw-logging-enabled` (`low`) — `ufw` defaults and logging; `high-risk` ones can lock you out of a remote host or stop forwarding
* **Package integrity & updates (`templates/fix/packages/` — 7):** `packages-apt-allow-insecure-repositories-disabled` (`high`), `packages-apt-allow-unauthenticated-disabled` (`high`), `packages-dnf-gpgcheck-enabled` (`high`), `packages-apt-allow-downgrade-to-insecure-disabled` (`medium`), `packages-apt-periodic-unattended-upgrade` (`medium`), `packages-apt-periodic-update-package-lists` (`medium`), `packages-dnf-localpkg-gpgcheck-enabled` (`medium`) — apt settings go into a `99-hardness-*` drop-in under `/etc/apt/apt.conf.d/`; dnf settings edit `/etc/dnf/dnf.conf`

</details>

---

## CLI Reference

| Command | Key Flags |
|---|---|
| `hardness audit` | `-t`/`--templates`, `--rules-dir`, `--tags`, `-etags`/`--exclude-tags`, `-s`/`--severity`, `--severity-min`, `--id`, `--standard`, `--category`/`--type`, `--policy FILE`, `--json`, `--jsonl`, `--sarif`, `--html FILE`, `--verbose`, `--silent`, `--no-banner`, `-nc`/`--no-color` |
| `hardness fix` | `--id`, `--standard`, `--policy FILE`, `--all`, `--include-high-risk`, `-t`/`--templates`, `--rules-dir`, `--tags`, `-etags`, `-s`, `--severity-min`, `--dry-run`, `--yes`/`-y`, `--data-dir`, `--no-banner`, `--silent`, `-nc` |
| `hardness rollback` | `--run`, `--last`, `--id`, `-t`/`--templates`, `--rules-dir`, `--data-dir`, `--force` |
| `hardness list` | `-t`/`--templates`, `--rules-dir`, `--tags`, `-etags`, `-s`, `--severity-min`, `--id`, `--standard`, `--category`/`--type`, `-tl`, `--json`, `--jsonl`, `--no-banner`, `-nc` |
| `hardness lint` | `-t`/`--templates`, `--rules-dir`, `--strict`, `--silent` *(alias: `hardness validate`)* |
| `hardness banner` | `-nc`/`--no-color` |
| `hardness update-templates` | `--check`, `--force`, `-nc` |
| `hardness version` | `--no-update-check`, `-nc` |
| `hardness bug-report` | `-o`/`--output FILE` (`-` for stdout), `--no-checks`, `-t`/`--templates`, `--rules-dir`, `--data-dir` |

`audit`, `fix` and `list` also accept `--no-update-check`.

### HTML report (`audit --html`)

`hardness audit --html report.html` runs the audit as usual and also writes one self-contained HTML file: a pass-rate score, counts of passed / failed / errored / skipped checks, failing checks by severity (most severe first) with message, technical detail, remediation and references, and collapsible lists of passed and skipped checks.

* **Self-contained and safe to open.** Inline CSS only: no scripts, no external requests, and a strict `Content-Security-Policy` is embedded. All text from templates and host config is HTML-escaped, and `javascript:` links in `references` are dropped. It has a dark theme, works on a phone, and prints cleanly.
* **Full results.** Unlike `--silent` terminal output, the report lists every check that ran (filters such as `--severity-min` or `--tags` still decide which checks run). It combines with `--json` / `--jsonl` (those still go to stdout, the report goes to the file).
* **Exit code unchanged.** The report is written before exiting, so a failing audit still exits `1` in CI and the report can be uploaded as an artifact.
* **Private by default.** The file is created with mode `0600`, because it describes the host's configuration. It is written to a temporary file and renamed into place, so a half-written report or a symlink at the destination is never followed. `chmod` it if you need to share it.
* **Score.** `passed / (passed + failed + errored)`; skipped checks are not counted. Any failing critical check, or a score under 60%, is shown in red.

### SARIF output (`audit --sarif`)

`hardness audit --sarif > hardness.sarif` prints a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log to stdout, so the results load into GitHub code scanning, the VS Code SARIF viewer, DefectDojo, Azure DevOps and other SARIF tools. The output validates against the official SARIF 2.1.0 JSON schema.

* **Findings only.** Each failing check is one result. Passing and skipped checks are not findings; they are counted in `runs[0].properties.checks`. A check that errored is reported as a tool execution notification, not a result, so it is never mistaken for a vulnerability. Exit code and stdout hygiene are the same as `--json`: `1` if any check failed or errored, no banner or update line on stdout.
* **Levels.** `critical` and `high` map to `error`, `medium` to `warning`, `low` and `info` to `note`. Each rule also carries a numeric `security-severity` (9.5 / 8.0 / 5.5 / 3.0; none for `info`) and the `security` tag that code-scanning tools need to show it.
* **Standards as tags.** Every `classification` entry becomes a tag: `external/cwe/cwe-732`, `external/cis/5.2.17`.
* **Locations.** When a template's detect step inspects one concrete absolute file (for example `file-permission`), the result has a `file:///...` location. Every result also names the host as a logical location. Findings are fingerprinted by template and host (`hardnessRuleHost/v1`) so trackers can follow the same finding across runs.
* **Not combined with `--json` / `--jsonl`.** Pick one stdout format. `--html FILE` still works alongside it.

### Standards (`--standard`)

Templates can map to published benchmarks through `info.classification`. `--standard cis-ubuntu-24.04` (also on `fix` and `list`) keeps only templates mapped to that benchmark, and `audit` then prints how the mapped checks came out:

```
Standards:
  CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0
    92 of 293 automatable controls have a hardness check in this run: 34 pass, 32 fail, 26 skipped
```

| Key | Benchmark | Version |
|---|---|---|
| `cis-ubuntu-24.04` | CIS Ubuntu Linux 24.04 LTS Benchmark | 1.0.0 |
| `cis-debian-12` | CIS Debian Linux 12 Benchmark | 1.1.0 |

* **What the numbers mean.** A control counts as *passing* when every hardness check mapped to it passed, *failing* when any failed. It is a summary of the settings hardness actually checks. A benchmark control can ask for more than one setting, and most controls have no template, so this is **not a benchmark assessment or a compliance score**. The line `N of M automatable controls` shows the coverage: how many of the benchmark's automatable controls have at least one mapped check in this run.
* **Versioned keys.** The key names the benchmark and OS release, and the registry pins the version, so a control number never silently means two things. Control numbers can differ between benchmarks and between versions of one benchmark, which is why each benchmark and version gets its own key even where the numbers happen to match today.
* **Where the numbers come from.** Control IDs (never titles or text) come from the open [ComplianceAsCode](https://github.com/ComplianceAsCode/content/tree/master/controls) control files, regenerated with `scripts/gen-standards.py`. A template is only mapped when it checks the same setting the control is about; templates stricter or looser than a control are left unmapped on purpose, so a failing result never means "fails the benchmark" when the benchmark would accept the value.
* **Lint.** `hardness lint` checks `cwe` IDs (`CWE-<number>`) and every ID under a known benchmark key (it must be a real control number of that benchmark). Keys it does not know, such as your own policy names, are not checked, and `--standard my-policy` filters on them like any other key.
* **SARIF.** With `audit --sarif --standard ...` the run properties also carry the per-benchmark summary, and each mapping is a rule tag such as `external/cis-ubuntu-24.04/5.1.20`.
* **Legacy `cis` key.** Some older templates also carry an unversioned `cis` key that cites the "CIS Distribution Independent Linux Benchmark" without a version. Those numbers have not been verified against any current benchmark, so hardness does not summarise them. Use the versioned keys.

### Waivers (`--policy`)

A waiver records that a check fails on purpose. `hardness audit --policy hardness-policy.yaml` reads it, and `hardness fix --policy ...` leaves waived checks alone.

```yaml
version: 1
waivers:
  - id: ssh-password-auth-disabled
    reason: Legacy deploy tool needs password login until the key migration (OPS-123)
    approved_by: haider
    expires: 2027-03-01
```

* **Everything is required.** `id` (a template ID), `reason`, `approved_by` and `expires` (`YYYY-MM-DD`). A waiver must end, so an exception cannot quietly become permanent. Unknown fields are errors, so a typo such as `expiry:` never produces a waiver that does not expire. The file needs `version: 1`.
* **Still reported, no longer a failure.** A failing check covered by a waiver in force shows as `WAIVED` with the reason and approver, is counted separately in the summary (`1 failed, 1 waived`), and does not make the run exit `1`. It stays out of the score and the findings count.
* **Only failures are waived.** A waiver never hides a check that errored or was skipped. If the check now passes, `audit` says the waiver is no longer needed.
* **Expiry.** A waiver applies through the whole of its `expires` day (local time). After that the check counts as failing again, and the message says the waiver expired. Waivers ending within 14 days are mentioned on stderr.
* **`fix` respects it.** `hardness fix --policy ...` prints `SKIP ... waived until ...` and does not touch the system for a waived check. Once the waiver expires the fix applies again.
* **Tamper protection.** hardness refuses a policy file that group or others can write to (`chmod go-w`), because anyone who can edit it could hide findings. A waiver for an unknown template ID is a warning, not silence.
* **Machine output.** In `--json` / `--jsonl` a waived check has `"status": "waived"` and a `waiver` object (`reason`, `approved_by`, `expires`, `expired`). If the waiver has lapsed the status stays `"fail"` and `waiver.expired` is `true`. In `--sarif` the result stays in the log with an `accepted` suppression carrying the reason, so code-scanning tools show it as dismissed. `--silent` and silent JSONL list real failures only. The HTML report has a separate "Waived checks" table.
* **Standards.** In the `--standard` summary a control whose failing check is waived is counted as waived, not failed.

### Bug reports (`bug-report`)

`hardness bug-report` writes a Markdown report to `hardness-bug-report-<time>.md` in the current directory (or `-o FILE`, `-o -` for stdout). It never sends anything and never changes the system.

* **Contents.** hardness and template versions, `PRETTY_NAME`, `ID` and `VERSION_ID` from `/etc/os-release`, kernel release, architecture, whether it ran as root, and the binary's path. Then the last fix run with problems, and the checks whose detect step returns an error right now (it runs every check read-only; skip this with `--no-checks`). No audit results (pass/fail) and no file contents.
* **Last fix run.** When a non-dry-run `fix` has problems, it saves them to `last-fix-problems.json` (mode `0600`) in the data directory: each template ID, the stage (`check`, `fix`, `record`, `verify` for a fix that was rolled back because its check still failed, `auto-rollback` when that rollback also failed), the message and the command's arguments. Each such run replaces the previous record. `fix --dry-run` and `audit` write nothing.
* **Redaction.** Applied to messages, details, arguments and the binary path when the report is written: host name (from `os.Hostname` and `/etc/hostname`, also its short form) → `<hostname>`; IPv4/IPv6 addresses except loopback and unspecified → `<ip>`; e-mail addresses → `<email>`; `/home/<name>` → `/home/<user>`; names of accounts with UID ≥ 1000 in `/etc/passwd` and `SUDO_USER`/`USER`/`LOGNAME` → `<user>`. Template IDs, versions and the OS name are kept.
* **Suggestions.** `fix` (unless `--silent`) and human-readable `audit` print a hint to stderr when a template had problems. JSON, JSONL and SARIF output never include it.
* **The file.** Written through a temporary file and a rename with mode `0600`; under `sudo` it is owned by the invoking user (`SUDO_UID`/`SUDO_GID`), so they can open it without root.

---

## Versions & Updates

* **Two version numbers.** The binary's version is set at build time (`-X main.version=...`). The template set's version lives in [templates/VERSION](../templates/VERSION).
* **Startup status.** Every command prints one line for each version to **stderr**: `up to date`, `outdated` (with how to update), `newer than the latest release` (development builds), or `could not check`. Nothing is printed with `--json`, `--jsonl` or `--silent`, so machine output and pipes stay clean.
* **How the check works.** One request to the GitHub releases API, with a 1.5 s timeout. The answer is cached for 24 hours (1 hour after a failure) in `update-check.json` in the user's cache directory (`~/.cache/hardness`, or `/root/.cache/hardness` as root; override with `HARDNESS_CACHE_DIR`). It is never written to `/var/lib/hardness`, so `audit` and `fix --dry-run` stay free of side effects. Stable versions are only compared with stable releases. Opt out with `--no-update-check` or `HARDNESS_NO_UPDATE_CHECK=1`.
* **Template releases.** Tags `templates-vX.Y.Z` publish `hardness-templates-X.Y.Z.tar.gz` and `checksums.txt` ([release-templates.yml](../.github/workflows/release-templates.yml)). Tool releases keep using `vX.Y.Z` tags.
* **`hardness update-templates`.** Downloads the newest template release and checks it in this order:
  1. Verifies the SHA-256 checksum.
  2. Extracts only `VERSION` plus `*.yaml` under `audit/` and `fix/`. Links, absolute paths and `..` abort the install.
  3. Checks that `VERSION` matches the release.
  4. Runs the full linter, including every template's `examples:`.

  Only then does it swap the set into the templates directory (`/var/lib/hardness/templates` as root), keeping the previous set in `templates.prev`. If the new templates use an action this binary doesn't know, the lint step fails and nothing is installed, so upgrade the tool first.
* **Which templates run.** The installed set is used only when its version is newer than the set built into the binary, so upgrading the binary never leaves you on older downloaded templates. As root, an installed set that is a symlink or writable by group/others is ignored with a warning. `HARDNESS_TEMPLATES_DIR` overrides the location.

---

## Testing & CI

```bash
go mod verify
go vet -mod=vendor ./...
go test -mod=vendor -race -cover ./...
./hardness lint --strict
bash scripts/docker-e2e.sh                # end-to-end fix + rollback across Ubuntu, Debian, Rocky (requires Docker)
sudo python3 scripts/template-e2e.py --bin ./hardness   # audit → fix → rollback of every fix template in an isolated namespace (root, PyYAML, sshd)
```

GitHub Actions ([.github/workflows/ci.yml](../.github/workflows/ci.yml)) runs `go mod verify`, `go build -mod=vendor`, `go vet`, `gofmt -l`, `go test -mod=vendor -race -cover ./...`, `./hardness lint --strict`, `./hardness list`, JSON/JSONL output checks, a missing-`sshd` `SKIP` smoke test, and `sudo ./hardness fix --all --dry-run` on every push and pull request to `main`. Multi-distro container tests ([.github/workflows/docker-e2e.yml](../.github/workflows/docker-e2e.yml)) run full end-to-end `audit` → `fix` → `rollback` cycles in `ubuntu:24.04`, `debian:12`, and `rockylinux:9`. Tag pushes matching `v*` trigger [.github/workflows/release.yml](../.github/workflows/release.yml) to build static `linux/amd64` and `linux/arm64` archives plus `.deb` and `.rpm` packages, write `checksums.txt`, publish a GitHub Release, and update the signed APT repository on GitHub Pages ([PACKAGING.md](PACKAGING.md)).

---

## Known Limitations

* **Linux targets only** (`/proc/sys`, POSIX permissions, `sshd_config`). Unit tests and builds also run cleanly on Windows via build tags for local development.
* **A fix creates at most one missing directory.** A `file-set-line` fix that writes a new drop-in (kernel-module blocklists, audit rules, apt settings) creates its directory (for example `/etc/modprobe.d`, mode 0755) if only that one directory is missing, and rollback removes it again if it is still empty. If more than that is missing, the fix reports an error and changes nothing.
* **Symlinked paths are refused by permission checks.** `file-permission` templates report an error for a path that is a symlink, so templates avoid paths that are symlinks on common distributions (for example `/etc/rc.local` and `/etc/init.d` on RHEL-family systems).
* **No automatic service reloads.** SSH templates print a `post_fix_note` reminding you to reload `sshd`/`ssh` manually after verifying key access in a second terminal.
* **No cryptographic template signing yet.** Always audit third-party templates and run `hardness lint --strict -t <dir>` before executing them.

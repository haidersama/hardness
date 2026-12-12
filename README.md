# hardness

**Check your Linux server's security, fix what's wrong, and undo any change with one command.**

`hardness` is a single program you run on a Linux server. It checks 323 common security settings (SSH, passwords, file permissions, kernel settings and more), tells you what is weak, and can fix it for you. Every change it makes is backed up, so you can roll it back at any time.

> [!NOTE]
> **Beta (`v0.1.0`).** The core is tested, but the project is still young. Preview changes with `--dry-run` and try fixes on a test server before production.

---

## How it works

```text
  1. audit      →     2. fix       →     3. rollback (if needed)
  find problems       repair them         undo any change
  (read-only)         (with backups)      (restores the backup)
```

1. **`hardness audit`** looks at your server and lists every check as **PASS**, **FAIL** or **SKIP** (not applicable). It never changes anything.
2. **`hardness fix`** repairs the failed checks. It asks before changing anything, backs up every file first, and checks the result afterwards. If a fix doesn't work, it undoes it automatically.
3. **`hardness rollback`** puts things back exactly as they were before a fix run.

---

## Install

**Debian, Ubuntu, Kali (apt):**

```bash
curl -fsSL https://haidersama.github.io/hardness/apt/hardness-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/hardness-archive-keyring.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/hardness-archive-keyring.gpg] https://haidersama.github.io/hardness/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/hardness.list
sudo apt update && sudo apt install hardness
```

After this one-time setup, `sudo apt upgrade` keeps hardness up to date.

**RHEL, Rocky, Alma, Fedora (rpm):** download the `.rpm` for your architecture from the [latest release](https://github.com/haidersama/hardness/releases/latest) and run `sudo dnf install ./hardness_*.rpm`.

**With Go 1.22+:**

```bash
go install github.com/haidersama/hardness@latest
sudo install -m 0755 "$(go env GOPATH)/bin/hardness" /usr/local/bin/hardness   # so sudo can find it
```

**Any Linux (`amd64` or `arm64`):** use the release archive.

```bash
VERSION="0.1.0-beta.1"
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"

curl -fsSL -O "https://github.com/haidersama/hardness/releases/download/v${VERSION}/hardness_${VERSION}_linux_${ARCH}.tar.gz"
tar -xzf "hardness_${VERSION}_linux_${ARCH}.tar.gz"
sudo install -m 0755 "hardness_${VERSION}_linux_${ARCH}/hardness" /usr/local/bin/hardness
```

---

## Quick start

**1. Check your server** (safe, changes nothing):

```bash
sudo hardness audit
```

```text
PASS   auth-uid-zero-root-only     audit  critical  only root has UID 0 in /etc/passwd
FAIL   ssh-root-login-disabled     fix    high      SSH PermitRootLogin allows direct root login
       -> Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.
SKIP   perm-etc-crontab            fix    medium    /etc/crontab does not exist

Summary: 1 passed, 1 failed, 1 skipped, 0 errored (of 3 checks)
```

**2. Preview the fixes**, then apply them:

```bash
sudo hardness fix --all --dry-run     # show what would change
sudo hardness fix --all               # apply (asks for confirmation)
```

**3. Undo** if something isn't right:

```bash
sudo hardness rollback --last
```

> **Tip:** After SSH fixes, keep your current session open and test a new login before closing it.

---

## Why it's safe

- **Shows you first.** `audit` and `--dry-run` never touch your system.
- **Backs up everything.** Every fix can be rolled back exactly.
- **Checks its own work.** After each fix it re-checks, and reverts automatically if the fix didn't take.
- **Never makes things weaker.** If your setting is already stricter than required, it is left alone.
- **Asks before risky changes.** Fixes that could lock you out (like turning off SSH passwords) are skipped unless you add `--include-high-risk`.
- **No hidden scripts.** Checks are plain, readable YAML files, and `hardness` never runs shell commands from them.

---

## What it checks

| Area | Checks | Examples |
|---|---:|---|
| SSH | 21 | Root login, password login, idle timeouts, forwarding |
| Accounts, passwords & sudo | 23 | Empty passwords, password strength, lockout, sudo rules |
| File permissions | 32 | `/etc/shadow`, `/etc/sudoers`, SSH keys, cron |
| Kernel & network settings | 32 | Address randomization, IP spoofing, redirects, ptrace |
| Kernel modules | 10 | Unused filesystems and network protocols, USB storage |
| Banners & system | 5 | OS details in login banners, core dumps |

See every check with `hardness list`.

---

## Useful commands

```bash
hardness audit --verbose              # more detail for each check
hardness audit --tags ssh             # only SSH checks
hardness audit -s critical,high       # only the most serious problems
hardness audit --json                 # machine-readable output
hardness audit --sarif > out.sarif    # SARIF 2.1.0 for code-scanning tools
hardness audit --standard cis-ubuntu-24.04   # only checks mapped to that CIS benchmark
hardness audit --policy policy.yaml   # accepted exceptions (waivers) with reason and expiry
hardness fix --id ssh-root-login-disabled   # fix one specific check
hardness list                         # list all checks
sudo hardness bug-report              # write a bug report file to review and share
```

`hardness audit` exits with code `1` when anything fails, so you can use it in CI or cron to catch problems.

---

## Staying up to date

`hardness` and its checks (templates) have separate version numbers. Each time you run it, it tells you whether both are current:

```text
[INF] hardness version 0.2.0 (up to date)
[WRN] templates version 1.0.0 is outdated: 1.1.0 is available, run 'sudo hardness update-templates'
```

New checks are published on their own, so you can get them without reinstalling the tool:

```bash
sudo hardness update-templates     # download, verify and install the newest checks
hardness version                   # show both versions
```

Downloads are verified (SHA-256) and every check is validated before it is used. The version check takes at most 1.5 seconds, is cached for a day, and stays quiet when the server is offline. Turn it off with `--no-update-check` or `HARDNESS_NO_UPDATE_CHECK=1`.

---

## Reporting a problem

If a fix fails, is rolled back, or a check can't run, hardness suggests a bug report. Run:

```bash
sudo hardness bug-report
```

It writes a Markdown file in the current directory with the hardness and template versions, your OS, what went wrong in the last fix run, and which checks can't run on this machine. Host names, IP addresses, user names, home directories and e-mail addresses are removed, and it contains no audit results. **Nothing is sent.** Open the file, check it, and attach it to a [new issue](https://github.com/haidersama/hardness/issues/new?template=bug_report.yml).

hardness has no telemetry: it never sends your results anywhere. The only network request it makes is the version check described above.

---

## Learn more

- [Technical reference](docs/REFERENCE.md): safety design, all 323 checks, every command-line flag, architecture and testing
- [Writing your own checks](docs/TEMPLATE_GUIDE.md)
- [Roadmap](docs/ROADMAP.md)
- [Contributing](CONTRIBUTING.md)

## License

[MIT](LICENSE) © 2026 Haider Qasim Mohammed

# Roadmap & Planned Features

Ideas and upcoming improvements tracked for future releases of `hardness`.

## Planned Features

### 1. Automatic Update / Latest-Version Check on Startup — ✅ done

Shipped together with separately versioned templates and `hardness update-templates`; see [REFERENCE.md](REFERENCE.md#versions--updates). Original plan kept below for context.
- **Goal:** Whenever `hardness` runs, check whether a newer release is available on GitHub (`github.com/haidersama/hardness/releases`) and notify the user to update if they are on an older version.
- **Design guardrails (keep servers & CI safe):**
  - **Fast fail & non-blocking:** Use a strict short HTTP timeout (e.g., `~1s`, or background goroutine bounded by command lifetime) and silently ignore network failures so offline, air-gapped, or firewalled servers never hang or error out.
  - **Never corrupt machine output:** Never print update banners to `stdout` when `--json`, `--jsonl`, `--silent`, or piped non-TTY output is used (print only on interactive terminals or `stderr`).
  - **Opt-out & rate-limit friendly:** Support an opt-out env/flag (e.g., `HARDNESS_NO_UPDATE_CHECK=1` / `--no-update-check`) for privacy-strict servers and avoid hammering GitHub API rate limits (optional short cache or lightweight redirect/atom check).
  - **Clear update hint:** Show current vs latest version and the safe update command (`curl` + `sha256sum` or `go install`).

### 2. Audit & Reporting Enhancements
- ✅ `--html FILE` self-contained HTML report for `audit` (see [REFERENCE.md](REFERENCE.md#html-report-audit---html)).
- ✅ `--sarif` SARIF 2.1.0 output for `audit` (see [REFERENCE.md](REFERENCE.md#sarif-output-audit---sarif)).
- `hardness history` subcommand to inspect saved fix runs under `/var/lib/hardness/runs/` before rolling back.

- ✅ `--standard` filter and per-benchmark summary for CIS Ubuntu 24.04 and CIS Debian 12 (see [REFERENCE.md](REFERENCE.md#standards---standard)). Next: more mapped templates, RHEL-family benchmarks, STIG.

- ✅ `--policy FILE` waivers (accepted exceptions with reason, approver and expiry) for `audit` and `fix` (see [REFERENCE.md](REFERENCE.md#waivers---policy)). Next: named profiles in the policy file.

### 3. Template & Action Expansion (`v0.2.0+`)
- Kernel module blacklisting (`/etc/modprobe.d/*.conf` for `cramfs`, `usb-storage`, `dccp`, `sctp`).
- Mount option audits (`/proc/mounts` & `/etc/fstab` checks for `nodev`, `nosuid`, `noexec` on `/tmp`, `/dev/shm`, `/var/tmp`).
- `sudoers` and PAM (`pwquality` / lockout) audit & fix templates.

### 4. Docs & Distribution
- Short terminal demo GIF (`audit` -> `fix --dry-run` -> `fix` -> `rollback --last`) at the top of [README.md](../README.md).
- Auto-generated GitHub Pages docs & searchable built-in template catalog built from `docs/` and `templates/` in CI.

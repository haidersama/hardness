#!/usr/bin/env bash
# End-to-end integration test for `hardness` inside clean Linux containers
# (ubuntu:24.04, debian:12, rockylinux:9).
#
# Usage (host):
#   bash scripts/docker-e2e.sh                       # builds binary + tests all 3 distros
#   bash scripts/docker-e2e.sh ubuntu:24.04          # test specific distro(s)
#   bash scripts/docker-e2e.sh --bin ./hardness debian:12
set -euo pipefail

if [ "${1:-}" = "--inside" ]; then
  shift
  # ---------- INNER CONTAINER TEST ----------
  DISTRO="${1:-unknown}"
  echo "============================================================"
  echo "[e2e] Running inside container: ${DISTRO}"
  echo "============================================================"

  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends openssh-server python3 >/dev/null
    mkdir -p /run/sshd
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q openssh openssh-server python3 >/dev/null
  else
    echo "Unsupported package manager in ${DISTRO}" >&2
    exit 1
  fi

  ssh-keygen -A >/dev/null 2>&1
  sshd -t -f /etc/ssh/sshd_config

  hardness version
  hardness lint --strict -silent

  # Seed an explicit Match block at the end of /etc/ssh/sshd_config to prove
  # global ssh-directive fixes insert BEFORE Match rather than falling inside it.
  if grep -qiE '^\s*Match\b' /etc/ssh/sshd_config; then
    echo "Unexpected pre-existing Match block in stock /etc/ssh/sshd_config" >&2
    exit 1
  fi
  cat >> /etc/ssh/sshd_config <<'EOF'

# e2e-seeded Match block (must remain at the bottom with its options intact)
Match User e2e-test
    X11Forwarding yes
    PasswordAuthentication yes
EOF
  sshd -t -f /etc/ssh/sshd_config

  # Save initial baseline of all potential target files for byte-for-byte verification.
  mkdir -p /tmp/e2e
  python3 - <<'PY'
import glob, hashlib, json, os, stat

candidates = sorted(set(
    [
        "/etc/ssh/sshd_config",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/passwd",
        "/etc/group",
        "/etc/crontab",
        "/etc/security/limits.conf",
    ]
    + glob.glob("/etc/ssh/sshd_config.d/*.conf")
))

snap = {}
for p in candidates:
    if os.path.exists(p):
        st = os.lstat(p)
        h = None
        if os.path.isfile(p):
            with open(p, "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
        snap[p] = {
            "exists": True,
            "mode": stat.S_IMODE(st.st_mode),
            "uid": st.st_uid,
            "gid": st.st_gid,
            "sha256": h,
        }
    else:
        snap[p] = {"exists": False}

with open("/tmp/e2e/baseline_files.json", "w") as f:
    json.dump(snap, f, indent=2)
PY

  check_files_match_baseline() {
    python3 - <<'PY'
import glob, hashlib, json, os, stat, sys

with open("/tmp/e2e/baseline_files.json") as f:
    base = json.load(f)

all_paths = sorted(set(list(base.keys()) + glob.glob("/etc/ssh/sshd_config.d/*.conf")))
diffs = []
for p in all_paths:
    exp = base.get(p, {"exists": False})
    exists = os.path.exists(p)
    if exists != exp["exists"]:
        diffs.append(f"{p}: exists={exists}, expected={exp['exists']}")
        continue
    if not exists:
        continue
    st = os.lstat(p)
    mode = stat.S_IMODE(st.st_mode)
    if (mode, st.st_uid, st.st_gid) != (exp["mode"], exp["uid"], exp["gid"]):
        diffs.append(f"{p}: stat=({oct(mode)}, {st.st_uid}, {st.st_gid}), expected=({oct(exp['mode'])}, {exp['uid']}, {exp['gid']})")
    if exp.get("sha256") is not None:
        with open(p, "rb") as f:
            h = hashlib.sha256(f.read()).hexdigest()
        if h != exp["sha256"]:
            diffs.append(f"{p}: sha256 mismatch ({h} != {exp['sha256']})")

if diffs:
    print("FILESYSTEM MISMATCHES:\n  " + "\n  ".join(diffs), file=sys.stderr)
    sys.exit(1)
PY
  }

  # 1. Baseline audit across every built-in rule + metadata catalog.
  hardness list --json > /tmp/e2e/rules.json
  rc=0
  hardness audit --json > /tmp/e2e/audit_base.json || rc=$?
  test "$rc" -le 1
  hardness list --json --no-banner > /tmp/e2e/list.json
  python3 - <<'PY'
import json, sys
with open("/tmp/e2e/audit_base.json") as f:
    res = json.load(f)
with open("/tmp/e2e/list.json") as f:
    want = len(json.load(f))
assert want > 0, "hardness list returned no templates"
assert len(res) == want, f"expected {want} rules (from hardness list), got {len(res)}"
errs = [r for r in res if r["status"] == "error"]
assert not errs, f"unexpected baseline errors: {errs}"
print(f"[e2e] Baseline audit OK: {len(res)} rules, 0 errors")
PY

  # 2. Dry-run must touch nothing and create no /var/lib/hardness data dir.
  hardness fix --all -etags sysctl --dry-run --no-banner -nc > /tmp/e2e/dryrun.out
  test ! -e /var/lib/hardness || { echo "/var/lib/hardness created during --dry-run!" >&2; exit 1; }
  check_files_match_baseline
  echo "[e2e] --dry-run safety OK"

  # 3. Run real `hardness fix --all --yes` (excluding sysctl inside container).
  # Must NOT apply high-risk rules unless --include-high-risk is passed!
  hardness fix --all -etags sysctl --yes --no-banner -nc | tee /tmp/e2e/fix1.out
  test -d /var/lib/hardness/runs
  RUN_COUNT_1=$(ls -1 /var/lib/hardness/runs | wc -l)
  test "$RUN_COUNT_1" -eq 1
  RUN1_ID=$(ls -1 /var/lib/hardness/runs | head -n 1)

  # Ensure zero manifest entries were auto-reverted.
  python3 - <<PY
import json
with open("/var/lib/hardness/runs/${RUN1_ID}/manifest.json") as f:
    m = json.load(f)
reverted = [e["rule_id"] for e in m["entries"] if e.get("reverted")]
assert not reverted, f"unexpected auto-reverted entries: {reverted}"
assert len(m["entries"]) > 0, "expected at least one fix entry recorded"
print(f"[e2e] Fix run ${RUN1_ID} recorded {len(m['entries'])} entry(s), 0 reverted")
PY

  # Verify real OpenSSH still parses cleanly after edits.
  sshd -t -f /etc/ssh/sshd_config

  # 4. Post-fix audit assertions (properly scoped!).
  rc=0
  hardness audit --json > /tmp/e2e/audit_fix1.json || rc=$?
  test "$rc" -le 1
  python3 - <<'PY'
import json, os, stat

with open("/tmp/e2e/rules.json") as f:
    rules = {r["id"]: r for r in json.load(f)}
with open("/tmp/e2e/audit_base.json") as f:
    base = {r["id"]: r for r in json.load(f)}
with open("/tmp/e2e/audit_fix1.json") as f:
    after = {r["id"]: r for r in json.load(f)}
with open("/tmp/e2e/baseline_files.json") as f:
    base_files = json.load(f)

# No rule may report error.
errs = [r for r in after.values() if r["status"] == "error"]
assert not errs, f"post-fix errors: {errs}"

# (a) Audit-only rules must keep exact baseline status.
for rid, rule in rules.items():
    if rule["category"] == "audit":
        assert after[rid]["status"] == base[rid]["status"], (
            f"audit-only rule {rid} changed from {base[rid]['status']} to {after[rid]['status']}"
        )

# (b) High-risk rules MUST NOT be fixed by `fix --all --yes` without --include-high-risk.
high_risk_ssh = [
    rid for rid, rule in rules.items()
    if rule["category"] == "fix" and "high-risk" in rule.get("tags", []) and "sysctl" not in rule.get("tags", [])
]
assert len(high_risk_ssh) >= 2, f"expected high-risk SSH rules, got {high_risk_ssh}"
assert base["ssh-password-auth-disabled"]["status"] == "fail", (
    f"expected ssh-password-auth-disabled to fail on stock container, got {base['ssh-password-auth-disabled']}"
)
for rid in high_risk_ssh:
    assert after[rid]["status"] == base[rid]["status"], (
        f"high-risk rule {rid} changed without --include-high-risk: {base[rid]['status']} -> {after[rid]['status']}"
    )

# (c) Every in-scope fixable rule (non-sysctl, non-high-risk) MUST now PASS or SKIP!
bad_fix = []
for rid, rule in rules.items():
    tags = rule.get("tags", [])
    if rule["category"] == "fix" and "sysctl" not in tags and "high-risk" not in tags:
        if after[rid]["status"] not in ("pass", "skip"):
            bad_fix.append((rid, after[rid]["status"], after[rid]["message"]))
assert not bad_fix, f"in-scope fixable rules still non-compliant after fix: {bad_fix}"

# (d) Stricter permissions (e.g. Rocky Linux /etc/shadow at 0000) must NEVER be loosened.
shadow_base = base_files["/etc/shadow"]
if shadow_base["mode"] == 0:
    shadow_now = stat.S_IMODE(os.lstat("/etc/shadow").st_mode)
    assert shadow_now == 0, f"/etc/shadow was loosened from 0000 to {oct(shadow_now)}"

# (e) Match block assertions: global directives must sit BEFORE Match User e2e-test,
# and directives inside Match must stay completely intact!
with open("/etc/ssh/sshd_config") as f:
    lines = [l.rstrip("\r\n") for l in f]
match_idx = [i for i, l in enumerate(lines) if l.strip().startswith("Match User e2e-test")]
assert len(match_idx) == 1, f"expected single Match User e2e-test block, got lines {match_idx}"
mpos = match_idx[0]
global_part = "\n".join(lines[:mpos])
match_part = "\n".join(lines[mpos:])
assert "PermitRootLogin no" in global_part, "PermitRootLogin no missing before Match block!"
assert "MaxAuthTries 4" in global_part, "MaxAuthTries 4 missing before Match block!"
assert "X11Forwarding yes" in match_part and "PasswordAuthentication yes" in match_part, (
    f"Match block inner settings were altered! Match tail:\n{match_part}"
)
assert "PermitRootLogin" not in match_part and "MaxAuthTries" not in match_part, (
    f"Global directives leaked into Match block! Match tail:\n{match_part}"
)
print("[e2e] Post-fix scoped assertions, Match-block scoping, and high-risk protection OK")
PY

  # 5. Idempotency: running `fix --all` again makes zero changes and creates no new run dir.
  hardness fix --all -etags sysctl --yes --no-banner -nc > /tmp/e2e/fix_idem.out
  RUN_COUNT_2=$(ls -1 /var/lib/hardness/runs | wc -l)
  test "$RUN_COUNT_2" -eq 1 || { echo "Idempotency check failed: new run dir created" >&2; exit 1; }
  if grep -q '^FIXED' /tmp/e2e/fix_idem.out; then
    echo "Idempotency check failed: second fix reported FIXED lines" >&2
    cat /tmp/e2e/fix_idem.out >&2
    exit 1
  fi
  echo "[e2e] Idempotency OK"

  # 6. Rollback Run 1 and verify exact byte-for-byte + permission + audit restoration.
  hardness rollback --last
  check_files_match_baseline
  sshd -t -f /etc/ssh/sshd_config
  rc=0
  hardness audit --json > /tmp/e2e/audit_rb1.json || rc=$?
  test "$rc" -le 1
  python3 - <<'PY'
import json
with open("/tmp/e2e/audit_base.json") as f:
    base = {r["id"]: r["status"] for r in json.load(f)}
with open("/tmp/e2e/audit_rb1.json") as f:
    rb = {r["id"]: r["status"] for r in json.load(f)}
assert base == rb, f"post-rollback audit differs from baseline: { {k: (base[k], rb[k]) for k in base if base[k] != rb[k]} }"
print("[e2e] Rollback Run 1 restored exact files, permissions, and audit results OK")
PY

  # 7. High-risk explicit opt-in test + tamper protection (`--force`).
  # Without --include-high-risk, even `--id ssh-password-auth-disabled --yes` must do nothing.
  hardness fix --id ssh-password-auth-disabled --yes --no-banner -nc > /tmp/e2e/hr_blocked.out
  check_files_match_baseline
  test "$(ls -1 /var/lib/hardness/runs | wc -l)" -eq 1

  # With --include-high-risk, it MUST apply and pass post-fix audit + sshd -t.
  hardness fix --id ssh-password-auth-disabled --include-high-risk --yes --no-banner -nc
  test "$(ls -1 /var/lib/hardness/runs | wc -l)" -eq 2
  sshd -t -f /etc/ssh/sshd_config
  rc=0
  hardness audit --id ssh-password-auth-disabled --json > /tmp/e2e/audit_hr.json || rc=$?
  test "$rc" -eq 0
  python3 - <<'PY'
import json
with open("/tmp/e2e/audit_hr.json") as f:
    r = json.load(f)
assert len(r) == 1 and r[0]["status"] == "pass", f"expected ssh-password-auth-disabled PASS, got {r}"
PY

  # Tamper with /etc/ssh/sshd_config: normal `rollback --last` MUST refuse; `--force` MUST succeed.
  echo "# manual e2e edit" >> /etc/ssh/sshd_config
  if hardness rollback --last >/tmp/e2e/rb_tamper.out 2>&1; then
    echo "Expected rollback --last to refuse after manual file edit!" >&2
    cat /tmp/e2e/rb_tamper.out >&2
    exit 1
  fi
  hardness rollback --last --force
  check_files_match_baseline
  sshd -t -f /etc/ssh/sshd_config
  echo "[e2e] High-risk --include-high-risk & tamper-protected rollback OK for ${DISTRO}"
  exit 0
fi

# ---------- HOST ORCHESTRATOR ----------
BIN_PATH=""
DISTROS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --bin)
      BIN_PATH="${2:?missing path for --bin}"
      shift 2
      ;;
    *)
      DISTROS+=("$1")
      shift
      ;;
  esac
done

if [ "${#DISTROS[@]}" -eq 0 ]; then
  DISTROS=("ubuntu:24.04" "debian:12" "rockylinux:9")
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

if [ -z "$BIN_PATH" ]; then
  TMP_DIR="$(mktemp -d)"
  BIN_PATH="${TMP_DIR}/hardness"
  HOST_ARCH="$(uname -m)"
  case "$HOST_ARCH" in
    x86_64|amd64) GOARCH="amd64" ;;
    aarch64|arm64) GOARCH="arm64" ;;
    *) echo "Unsupported arch: $HOST_ARCH" >&2; exit 1 ;;
  esac
  echo "[host] Building static Linux binary (GOARCH=${GOARCH})..."
  (
    cd "$REPO_ROOT"
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -mod=vendor -o "$BIN_PATH" .
  )
fi

ABS_BIN="$(cd "$(dirname "$BIN_PATH")" && pwd)/$(basename "$BIN_PATH")"
SCRIPT_PATH="${REPO_ROOT}/scripts/docker-e2e.sh"

for img in "${DISTROS[@]}"; do
  echo ""
  echo ">>> Launching Docker E2E for ${img}"
  docker run --rm \
    -v "${ABS_BIN}:/usr/local/bin/hardness:ro" \
    -v "${SCRIPT_PATH}:/e2e.sh:ro" \
    "$img" \
    bash /e2e.sh --inside "$img"
done

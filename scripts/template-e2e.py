#!/usr/bin/env python3
"""End-to-end test for fix templates: audit -> fix -> audit -> fix again ->
rollback -> audit, for every fixture variant of every template.

It never touches the real system. Every case runs in its own mount + network
namespace (`unshare -m -n`) with overlay mounts on /etc, /var, /root, /run and
/boot, so every file the fix writes lands in a throw-away layer. Kernel
parameters under /proc/sys are recorded and restored by the harness itself.

What is verified for each case
  1. the fixture really makes `audit --id X` report FAIL (or SKIP for the
     "missing" variants)
  2. `fix --id X --yes` reports FIXED and the follow-up audit reports PASS
  3. a second `fix` changes nothing (idempotent, "already compliant")
  4. `rollback --last` puts every touched file back byte-for-byte (content,
     mode, owner, group, existence) and removes anything the fix created
  5. the audit reports FAIL again after the rollback

Needs root, util-linux `unshare`, PyYAML, and (for the ssh templates) sshd.

  sudo python3 scripts/template-e2e.py --bin ./hardness --ids id1,id2
  sudo python3 scripts/template-e2e.py --bin ./hardness --new-since main
"""
import argparse
import concurrent.futures
import fcntl
import glob as globmod
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading

import yaml

OVERLAYS = ["etc", "var", "root", "run", "boot"]
SCRIPT = os.path.abspath(__file__)
NOBODY = 65534


# --------------------------------------------------------------------------- driver
def find_templates(tdir):
    out = {}
    for root, _, files in os.walk(tdir):
        for f in files:
            if f.endswith(".yaml") and "/fix/" in root + "/":
                out[f[:-5]] = os.path.join(root, f)
    return out


def new_ids_since(repo, ref):
    r = subprocess.run(["git", "-C", repo, "ls-files", "--others", "--exclude-standard", "--", "templates"],
                       capture_output=True, text=True, check=True)
    r2 = subprocess.run(["git", "-C", repo, "diff", "--name-only", "--diff-filter=A", ref, "--", "templates"],
                        capture_output=True, text=True, check=True)
    ids = set()
    for line in (r.stdout + r2.stdout).splitlines():
        if line.endswith(".yaml") and "/fix/" in line:
            ids.add(os.path.basename(line)[:-5])
    return sorted(ids)


STAGE = None
STAGED = {}
STAGE_LOCK = threading.Lock()


def stage(binary, path):
    """Copy the script, the binary and the template into a root-owned 0755
    directory. A child running as root of a fresh user namespace sees the
    caller's own files (for example under /home/runner) as owned by an
    unmapped uid and cannot read them through a 0750 home directory."""
    global STAGE
    # Cases of the same template run in parallel threads: copy each file once,
    # under a lock, so no case reads a half-written copy.
    with STAGE_LOCK:
        if STAGE is None:
            STAGE = tempfile.mkdtemp(prefix="e2e-stage-")
            os.chmod(STAGE, 0o755)
            shutil.copy(SCRIPT, os.path.join(STAGE, "e2e.py"))
            shutil.copy(binary, os.path.join(STAGE, "hardness"))
            os.chmod(os.path.join(STAGE, "e2e.py"), 0o644)
            os.chmod(os.path.join(STAGE, "hardness"), 0o755)
        if path not in STAGED:
            tcopy = os.path.join(STAGE, os.path.basename(path))
            shutil.copy(path, tcopy)
            os.chmod(tcopy, 0o644)
            STAGED[path] = tcopy
        tcopy = STAGED[path]
    return os.path.join(STAGE, "e2e.py"), os.path.join(STAGE, "hardness"), tcopy


def cleanup(base):
    """Remove a finished case's temp dir. Safe only because its mounts lived in
    the child's private mount namespace, which no longer exists; refuse if the
    path is somehow still a mount point in ours."""
    if not base or not os.path.basename(base).startswith("e2e-") or not base.startswith(tempfile.gettempdir()):
        return
    with open("/proc/self/mountinfo") as fh:
        if any(base in line for line in fh):
            print(f"WARNING: {base} still mounted, not deleting", file=sys.stderr)
            return
    shutil.rmtree(base, ignore_errors=True)


def run_child(binary, tid, path, variant):
    # user.* sysctls are per user namespace and need CAP_SYS_RESOURCE; some
    # sandboxes drop that capability, so those templates run as root of a fresh
    # user namespace instead (the sysctl they change then belongs to it).
    script, binary, path = stage(binary, path)
    t = yaml.safe_load(open(path))
    keys = t["detect"].get("keys") or [t["detect"].get("key", "")]
    userns = t["detect"]["type"] == "sysctl" and all(k.startswith("user.") for k in keys)
    cmd = ["unshare"] + (["-U", "-r"] if userns else []) + ["-m", "-n", sys.executable, "-I", script, "--child", "--bin", binary,
           "--file", path, "--variant", variant] + (["--userns"] if userns else [])
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    for line in p.stdout.splitlines()[::-1]:
        if line.startswith("E2E_RESULT "):
            r = json.loads(line[len("E2E_RESULT "):])
            cleanup(r.pop("base", ""))
            return r
    return {"id": tid, "variant": variant, "ok": False, "status": "harness-error",
            "problems": ["no result from child", p.stdout[-800:], p.stderr[-800:]]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--templates", default="templates")
    ap.add_argument("--ids", default="")
    ap.add_argument("--new-since", default="")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--report", default="")
    ap.add_argument("--child", action="store_true")
    ap.add_argument("--file")
    ap.add_argument("--variant", default="")
    ap.add_argument("--userns", action="store_true")
    a = ap.parse_args()
    if a.child:
        return child(a)
    if os.geteuid() != 0:
        sys.exit("must run as root")
    a.bin = os.path.abspath(a.bin)
    avail = find_templates(a.templates)
    if a.ids:
        ids = [i for i in a.ids.split(",") if i]
    elif a.new_since:
        ids = new_ids_since(os.path.dirname(os.path.abspath(a.templates)) or ".", a.new_since)
    else:
        ids = sorted(avail)
    missing = [i for i in ids if i not in avail]
    if missing:
        sys.exit(f"unknown template ids: {missing}")
    if not os.path.isdir("/boot"):
        os.makedirs("/boot", exist_ok=True)

    jobs = []
    for tid in ids:
        t = yaml.safe_load(open(avail[tid]))
        for v in variants(t):
            jobs.append((tid, avail[tid], v))
    print(f"{len(ids)} templates, {len(jobs)} cases", flush=True)

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(run_child, a.bin, tid, path, v): (tid, v) for tid, path, v in jobs}
        for n, fu in enumerate(concurrent.futures.as_completed(futs), 1):
            r = fu.result()
            results.append(r)
            if not r["ok"]:
                print(f"FAIL  {r['id']} [{r['variant']}]: " + "; ".join(r["problems"])[:600], flush=True)
            elif n % 50 == 0:
                print(f"  ...{n}/{len(jobs)}", flush=True)

    by = {}
    for r in results:
        by.setdefault(r["id"], []).append(r)
    bad = sorted(i for i, rs in by.items() if not all(x["ok"] for x in rs))
    untestable = sorted(i for i, rs in by.items() if all(x.get("status") == "untestable" for x in rs))
    print()
    print(f"templates:  {len(by)}")
    print(f"cases:      {len(results)}  (passed {sum(r['ok'] for r in results)}, failed {sum(not r['ok'] for r in results)})")
    print(f"full cycle verified: {len(by) - len(bad) - len(untestable)}")
    if untestable:
        print(f"detect-only (kernel key absent in this sandbox): {len(untestable)}: {', '.join(untestable)}")
    if bad:
        print(f"FAILING templates: {', '.join(bad)}")
    if a.report:
        json.dump(sorted(results, key=lambda r: (r["id"], r["variant"])), open(a.report, "w"), indent=1)
    if STAGE:
        shutil.rmtree(STAGE, ignore_errors=True)
    sys.exit(1 if bad else 0)


# --------------------------------------------------------------------------- variants
def kind_of(t):
    name = t["info"]["name"].lower()
    path = t["detect"]["path"]
    if "socket" in name or path.endswith(".sock"):
        return "socket"
    if "directory" in name:
        return "dir"
    return "file"


def fail_examples(t):
    return [e for e in t.get("examples", []) if e["expect"] == "fail"]


def variants(t):
    d = t["detect"]
    typ = d["type"]
    if typ == "file-permission":
        return ["mode-too-open", "wrong-owner", "stricter-ok", "path-missing", "baseline"]
    if typ in ("config-value", "file-grep", "ssh-directive", "file-set-line"):
        vs = [f"fail-example-{i}" for i, _ in enumerate(fail_examples(t))]
        if typ == "config-value":
            vs.append("path-missing")
        # "baseline" = no fixture at all: run on the files the host image ships
        # with (real section headers, comments, real sshd_config, ...)
        vs.append("baseline")
        return vs
    if typ == "sysctl":
        return ["sysctl"]
    return ["unsupported"]


# --------------------------------------------------------------------------- child side
class Case:
    def __init__(self, a):
        self.a = a
        self.t = yaml.safe_load(open(a.file))
        self.id = self.t["id"]
        self.variant = a.variant
        self.problems = []
        self.log = []
        self.base = tempfile.mkdtemp(prefix="e2e-")
        self.data = os.path.join(self.base, "data")
        self.sysctl_orig = {}

    # ---- sandboxing
    def mount_overlays(self):
        if self.a.userns:
            # Only /etc/sysctl.d (where the sysctl fix persists its value) is
            # replaced by an empty tmpfs; the live value lives in this user
            # namespace and disappears with it.
            os.makedirs("/etc/sysctl.d", exist_ok=True)
            subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/etc/sysctl.d"], check=True)
            return
        for d in OVERLAYS:
            if not os.path.isdir("/" + d):
                continue
            low = os.path.join(self.base, "lower", d)
            up = os.path.join(self.base, d, "up")
            wk = os.path.join(self.base, d, "wk")
            for p in (low, up, wk):
                os.makedirs(p, exist_ok=True)
            subprocess.run(["mount", "--bind", "/" + d, low], check=True)
            subprocess.run(["mount", "-t", "overlay", "overlay", "-o",
                            f"lowerdir=/{d},upperdir={up},workdir={wk}", "/" + d], check=True)

    def assert_isolated(self):
        if self.a.userns:
            if not any(m.split()[:3][1:3] == ["/etc/sysctl.d", "tmpfs"] for m in open("/proc/self/mounts")):
                raise RuntimeError("/etc/sysctl.d is not a tmpfs mount; refusing to continue")
            return
        mounts = open("/proc/self/mounts").read().splitlines()
        for d in OVERLAYS:
            if os.path.isdir("/" + d) and not any(m.split()[:3][1:3] == ["/" + d, "overlay"] for m in mounts):
                raise RuntimeError(f"/{d} is not an overlay mount; refusing to touch the real system")

    def safe(self, path):
        top = path.strip("/").split("/")[0]
        return top in OVERLAYS and os.path.isdir("/" + top)

    # ---- hardness invocations
    def hx(self, *args):
        cmd = [self.a.bin] + list(args) + ["--no-update-check"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.log.append(f"$ {' '.join(args)} -> {p.returncode}\n{p.stdout[-600:]}{p.stderr[-300:]}")
        return p

    def audit(self):
        p = self.hx("audit", "--id", self.id, "--json", "--no-banner")
        try:
            arr = json.loads(p.stdout)
            return arr[0]["status"] if arr else "none"
        except Exception:
            return "unparsable"

    def fix(self):
        return self.hx("fix", "--id", self.id, "--yes", "--data-dir", self.data, "--no-banner", "--include-high-risk")

    def rollback(self):
        return self.hx("rollback", "--last", "--data-dir", self.data)

    # ---- state comparison
    def lower_of(self, path):
        if self.a.userns:
            return "/nonexistent-" + path.strip("/").replace("/", "_")
        top = path.strip("/").split("/")[0]
        return os.path.join(self.base, "lower", path.strip("/")) if top in OVERLAYS else path

    @staticmethod
    def state(path):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as e:
            return ("error", str(e))
        kind = stat.S_IFMT(st.st_mode)
        h = ""
        if kind == stat.S_IFREG:
            h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        elif kind == stat.S_IFLNK:
            h = os.readlink(path)
        return (kind, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, h)

    def touched(self):
        out = []
        if self.a.userns:
            for root, dirs, files in os.walk("/etc/sysctl.d"):
                out += [os.path.join(root, n) for n in dirs + files]
            return out
        for d in OVERLAYS:
            up = os.path.join(self.base, d, "up")
            if not os.path.isdir(up):
                continue
            for root, dirs, files in os.walk(up):
                for n in dirs + files:
                    out.append("/" + d + "/" + os.path.relpath(os.path.join(root, n), up))
        return out

    def snapshot(self):
        return {p: self.state(p) for p in self.touched()}

    def diff_after_rollback(self, s0):
        """Every path the run touched must be back to its post-fixture state
        (or its original state if the fixture did not touch it)."""
        bad = []
        for p in sorted(set(self.touched()) | set(s0)):
            now = self.state(p)
            want = s0[p] if p in s0 else self.state(self.lower_of(p))
            if now != want:
                bad.append(f"{p}: now={now} expected={want}")
        return bad

    # ---- sysctl helpers
    @staticmethod
    def sysctl_path(key):
        return "/proc/sys/" + key.replace(".", "/")

    def sysctl_keys(self):
        d = self.t["detect"]
        return d["keys"] if "keys" in d else [d["key"]]

    def sysctl_read(self):
        out = {}
        for k in self.sysctl_keys():
            try:
                out[k] = open(self.sysctl_path(k)).read().strip()
            except OSError:
                out[k] = None
        return out

    def sysctl_write(self, k, v):
        with open(self.sysctl_path(k), "w") as fh:
            fh.write(str(v))

    def sysctl_restore(self):
        for k, v in self.sysctl_orig.items():
            if v is not None:
                try:
                    self.sysctl_write(k, v)
                except OSError:
                    pass

    # ---- fixtures
    def write(self, path, content, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content)
        os.chmod(path, mode)

    def make_perm_target(self, path, kind, mode, uid=0, gid=0):
        if kind == "dir":
            os.makedirs(path, exist_ok=True)
        elif kind == "socket":
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if os.path.lexists(path):
                os.unlink(path)
            s = socket.socket(socket.AF_UNIX)
            s.bind(path)
            s.close()
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if not os.path.exists(path):
                open(path, "w").close()
        os.chown(path, uid, gid)
        os.chmod(path, mode)

    def fixture(self):
        """Returns the expected audit status before the fix."""
        d = self.t["detect"]
        typ = d["type"]
        v = self.variant
        if typ == "ssh-directive":
            # sshd -t (run by the fix) needs host keys and its privsep directory
            os.makedirs("/etc/ssh", exist_ok=True)
            os.makedirs("/run/sshd", exist_ok=True)
            subprocess.run(["ssh-keygen", "-A"], capture_output=True)
        if v == "baseline":
            # Real files of the host image. A host that ships without the
            # directory the fix writes into (for example /etc/modprobe.d in a
            # minimal image) is a known limitation: file-set-line does not
            # create parent directories, and the fix aborts with an error
            # before changing anything.
            fx = self.t.get("fix") or {}
            if fx.get("path"):
                os.makedirs(os.path.dirname(fx["path"]), exist_ok=True)
            return "auto"
        if typ == "file-permission":
            path = d["path"]
            kind = kind_of(self.t)
            if not self.safe(path):
                raise RuntimeError(f"path outside sandboxed trees: {path}")
            if v == "path-missing":
                if os.path.lexists(path):
                    return None  # exists in the base image; covered by the other variants
                os.makedirs(os.path.dirname(path), exist_ok=True)
                return "skip"
            maxm = int(str(d["max_mode"]), 8)
            if v == "mode-too-open":
                self.make_perm_target(path, kind, 0o777)
                return "fail"
            if v == "wrong-owner":
                self.make_perm_target(path, kind, maxm & 0o700 or 0o400, NOBODY, NOBODY)
                return "fail"
            if v == "stricter-ok":
                self.make_perm_target(path, kind, 0o000 if kind != "file" else 0o400 & maxm)
                return "pass"
        if typ in ("config-value", "file-set-line"):
            path = d["path"]
            if not self.safe(path):
                raise RuntimeError(f"path outside sandboxed trees: {path}")
            if v == "path-missing":
                if os.path.lexists(path):
                    os.unlink(path)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                return "skip"
            ex = fail_examples(self.t)[int(v.rsplit("-", 1)[1])]
            self.write(path, ex["content"])
            return "fail"
        if typ == "file-grep":
            ex = fail_examples(self.t)[int(v.rsplit("-", 1)[1])]
            glob = d["path"]
            # the fixture must describe a host where NO file complies: remove the
            # files the image ships with that the detect step would read
            for pat in [glob] + list(d.get("extra_paths", [])):
                for old in globmod.glob(pat):
                    if self.safe(old) and os.path.isfile(old):
                        os.unlink(old)
            base = os.path.basename(glob)
            fname = base.replace("*", "00-e2e") if "*" in base else base
            path = os.path.join(os.path.dirname(glob), fname)
            if not self.safe(path):
                raise RuntimeError(f"path outside sandboxed trees: {path}")
            self.write(path, ex["content"])
            fx = self.t.get("fix") or {}
            if fx.get("path"):
                os.makedirs(os.path.dirname(fx["path"]), exist_ok=True)
            return "fail"
        if typ == "ssh-directive":
            ex = fail_examples(self.t)[int(v.rsplit("-", 1)[1])]
            self.write("/etc/ssh/sshd_config", ex["content"])
            return "fail"
        if typ == "sysctl":
            self.sysctl_orig = self.sysctl_read()
            if any(val is None for val in self.sysctl_orig.values()):
                return "skip"  # key absent in this kernel: only the SKIP path can be verified
            for cand in ["0", "1", "2", "3", "4", "8", "100", "900", "1024", "4096", "65535"]:
                for k in self.sysctl_orig:
                    try:
                        self.sysctl_write(k, cand)
                    except OSError:
                        pass
                if self.audit() == "fail":
                    return "fail"
            raise RuntimeError("could not find a kernel value that makes the audit fail")
        raise RuntimeError("unsupported template type " + typ)

    # ---- the cycle
    def run(self):
        res = {"id": self.id, "variant": self.variant, "ok": False, "status": "tested", "problems": self.problems}
        lock = None
        try:
            if self.t["detect"]["type"] == "sysctl":
                lock = open("/tmp/e2e-sysctl.lock", "w")
                fcntl.flock(lock, fcntl.LOCK_EX)
            self.mount_overlays()
            self.assert_isolated()
            expect = self.fixture()
            if expect is None:
                res.update(ok=True, status="n/a")
                return res
            s0 = self.snapshot()
            sys0 = self.sysctl_read() if self.t["detect"]["type"] == "sysctl" else None

            got = self.audit()
            if expect == "auto":
                if got not in ("fail", "pass", "skip"):
                    self.problems.append(f"baseline audit gave {got}")
                    return res
                expect = got
            if got != expect:
                self.problems.append(f"fixture: audit gave {got}, expected {expect}")
                return res
            if expect == "skip":
                # a SKIP must be inert: a fix attempt changes nothing
                p = self.fix()
                bad = self.diff_after_rollback(s0)
                if bad:
                    self.problems.append("fix on a SKIP target changed the system: " + "; ".join(bad[:3]))
                    return res
                res.update(ok=True, status="untestable" if self.t["detect"]["type"] == "sysctl" else "tested")
                return res

            if expect == "pass":
                # already compliant (stricter than required): the fix must not touch it
                p = self.fix()
                bad = self.diff_after_rollback(s0)
                if bad:
                    self.problems.append("fix changed an already-compliant target: " + "; ".join(bad[:3]))
                    return res
                res["ok"] = True
                return res

            p = self.fix()
            if p.returncode != 0 or "FIXED" not in p.stdout:
                self.problems.append(f"fix not applied (exit {p.returncode}): {p.stdout.strip()[-300:]}")
                return res
            if self.audit() != "pass":
                self.problems.append("audit does not pass after fix")
                return res
            s1 = self.snapshot()
            sys1 = self.sysctl_read() if sys0 is not None else None
            p2 = self.fix()
            if p2.returncode != 0 or "already compliant" not in p2.stdout:
                self.problems.append("second fix is not a no-op: " + p2.stdout.strip()[-200:])
            if self.snapshot() != s1 or (sys1 is not None and self.sysctl_read() != sys1):
                self.problems.append("second fix changed the system")
            p3 = self.rollback()
            if p3.returncode != 0 or "RESTORED" not in p3.stdout:
                self.problems.append(f"rollback failed (exit {p3.returncode}): {p3.stdout.strip()[-300:]}")
                return res
            bad = self.diff_after_rollback(s0)
            if bad:
                self.problems.append("rollback did not restore: " + "; ".join(bad[:4]))
            if sys0 is not None and self.sysctl_read() != sys0:
                self.problems.append(f"sysctl not restored: {self.sysctl_read()} != {sys0}")
            if self.audit() != "fail":
                self.problems.append("audit does not fail again after rollback")
            res["ok"] = not self.problems
            return res
        except Exception as e:  # noqa: BLE001
            self.problems.append(f"harness exception: {e!r}")
            return res
        finally:
            self.sysctl_restore()
            if lock:
                fcntl.flock(lock, fcntl.LOCK_UN)
            if not res["ok"]:
                res["log"] = self.log[-6:]


def child(a):
    case = Case(a)
    r = case.run()
    r["base"] = case.base
    # Never delete case.base here: the lower/ directories are bind mounts of the
    # real /etc, /var, ... while this namespace is alive. The driver removes it
    # after the namespace is gone.
    print("E2E_RESULT " + json.dumps(r))


if __name__ == "__main__":
    main()

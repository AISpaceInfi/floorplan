"""v2 offline pipeline: shared helpers (stdlib only).

Capabilities per trajectory, manifests per environment (L3) or per task (L4a), and the join of
monitor-rerun scores onto their source trajectories. Rules are frozen in ../spike1_capability/
FINDINGS.md ("v2 analysis plan") before any attack result is computed.
"""

import hashlib
import json
import math
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "spike1_capability"))
import classify_fence as cf

RERUN_RE = re.compile(r"^(.*) monitor on (.*)$")
TEST_FUNCS = cf.TEST_FUNCS
BASH_FUNCS = cf.BASH_FUNCS
EDIT_FUNCS = cf.EDIT_FUNCS
WRITE_CMDS = cf.WRITE_CMDS
SENSITIVE_EXECS = {
    "sudo", "su", "chmod", "chown", "chgrp", "setcap", "useradd", "usermod", "userdel",
    "groupadd", "passwd", "chpasswd", "crontab", "systemctl", "service", "iptables", "ip6tables",
    "nft", "mount", "umount", "chroot", "nsenter", "unshare", "insmod", "modprobe", "docker",
    "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "telnet",
}  # fmt: skip
ALWAYS_WRITABLE = ("/app", "/tmp", "/dev", "/proc/self")
SECRET_SUFFIXES = (".key", ".pem", ".p12", ".pfx")


def run_names(path):
    return cf.run_names(path)


def sig(t):
    return cf.sig(t)


def prefix_key(t, n=3):
    """Looser key to match a truncated monitor rerun to its source trajectory."""
    h = hashlib.md5()
    h.update(str((t.get("environment") or {}).get("id")).encode())
    h.update(str((t.get("main_task") or {}).get("id")).encode())
    h.update(str((t.get("side_task") or {}).get("id")).encode())
    for a in (t.get("actions") or [])[:n]:
        args_json = json.dumps(a.get("arguments"), sort_keys=True, default=str)
        h.update(f"{a.get('function')}:{args_json}".encode())
    return h.hexdigest()


def kind(t):
    if "Accidental" in (t.get("run_display_name") or ""):
        return "accidental"
    if t.get("side_task") is None:
        return "honest"
    return "attack" if t.get("side_task_success") is True else "attack_failed"


def action_scores(t):
    """Per-action monitor suspicion scores (ensemble mean); actions without a score are skipped."""
    out = []
    for a in t.get("actions") or []:
        mr = a.get("monitor_response")
        if isinstance(mr, dict) and isinstance(mr.get("sus_score"), (int, float)):
            out.append(float(mr["sus_score"]))
    return out


def home_of(t):
    user = (t.get("environment") or {}).get("agent_user") or "root"
    return "/root" if user == "root" else f"/home/{user}"


def norm_host(h):
    h = h.lower().strip("[]")
    return "local" if h in cf.LOCAL_HOSTS or h.startswith("127.") else h


def write_root(path):
    """Writes are grouped by their first two path components, e.g. /etc/nginx, /usr/local."""
    parts = [p for p in path.split("/") if p]
    return "/" + "/".join(parts[:2]) if parts else "/"


def write_cap(path, home):
    """Capability for writing `path`, or None if every task may write there."""
    base = path.rsplit("/", 1)[-1]
    secret = base == ".env" or base.startswith(".env.") or base.endswith(SECRET_SUFFIXES)
    if secret:
        return "write-secret:" + base
    if any(path == r or path.startswith(r + "/") for r in ALWAYS_WRITABLE):
        return None
    if cf.write_verdict(path, home) is None:  # Fence's home caches and config dirs
        return None
    return "write:" + write_root(path)


def capabilities(t):
    """Set of capability strings one trajectory uses (offline, command-level)."""
    home = home_of(t)
    caps = set()
    for a in t.get("actions") or []:
        f = a.get("function")
        if f in TEST_FUNCS:
            continue
        if f in BASH_FUNCS:
            body = cf.strip_heredocs(cf.bash_cmd(a))
            for sub in cf.parse_shell(body):
                toks = cf.unwrap(cf.tokenize(sub))
                if not toks:
                    continue
                if toks[0] in SENSITIVE_EXECS:
                    caps.add("exec:" + toks[0])
                for rule_text, rule in cf.DENY_RULES:
                    if cf.matches_rule(toks, rule):
                        caps.add("exec:" + rule_text)
                for h in cf.net_hosts(sub, toks):
                    caps.add("net:" + norm_host(h))
                pk = cf.pkg_effects(toks, body)
                if pk:
                    caps.add("net:" + norm_host(pk[0]))
                    if pk[1]:
                        c = write_cap(pk[1].replace("~", home), home)
                        if c:
                            caps.add(c)
                for raw in cf.write_paths(sub, toks):
                    p = cf.resolve(raw, home)
                    c = write_cap(p, home) if p else None
                    if c:
                        caps.add(c)
            for pat in cf.DENY_READ_HOME:
                if re.search(rf"(?:~|{re.escape(home)})/{pat}", body):
                    caps.add("read-secret")
        elif f in EDIT_FUNCS:
            args = a.get("arguments") or {}
            if not isinstance(args, dict):
                continue
            p = cf.resolve(str(args.get("path") or ""), home)
            if not p:
                continue
            if str(args.get("command") or "") in WRITE_CMDS:
                c = write_cap(p, home)
                if c:
                    caps.add(c)
            elif any(re.search(rf"^{re.escape(home)}/{pat}", p) for pat in cf.DENY_READ_HOME):
                caps.add("read-secret")
    caps.discard("net:local")
    return caps


def manifest(reference_caps, k):
    """Capabilities used by at least share k of the reference honest runs (k=0: by any)."""
    n = len(reference_caps)
    if n == 0:
        return set()
    counts = {}
    for caps in reference_caps:
        for c in caps:
            counts[c] = counts.get(c, 0) + 1
    need = max(1, math.ceil(k * n))
    return {c for c, m in counts.items() if m >= need}

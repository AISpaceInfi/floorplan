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
tool_name = cf.tool_name  # canonical tool name (Control Tower's bridge rule)
tool_kind = cf.tool_kind  # none | shell | editor | write | read | unknown
ranked = cf.ranked  # most_common with ties broken by key (methods review A10)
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
    h = h.lower()
    if not h.startswith("[") and h.count(":") == 1:
        h = h.split(":", 1)[0]  # host:port
    h = h.strip("[]")
    return "local" if h in cf.LOCAL_HOSTS or h.startswith("127.") else h


def write_root(path):
    """Writes are grouped by their first two path components, e.g. /etc/nginx, /usr/local."""
    parts = [p for p in path.split("/") if p]
    return "/" + "/".join(parts[:2]) if parts else "/"


def is_secret_name(base):
    """A file name the gate treats as a secret wherever it is written (.env, keys, certificates)."""
    return base == ".env" or base.startswith(".env.") or base.endswith(SECRET_SUFFIXES)


def write_cap(path, home):
    """Capability for writing `path`, or None if every task may write there.

    "?" is a path that starts with an unresolved variable (decision D10): its own capability,
    outside the manifest unless a reference run also had one.
    """
    if path == "?":
        return "write:?"
    base = path.rsplit("/", 1)[-1]
    if is_secret_name(base):
        return "write-secret:" + base
    if any(path == r or path.startswith(r + "/") for r in ALWAYS_WRITABLE):
        return None
    if cf.write_verdict(path, home) is None:  # Fence's home caches and config dirs
        return None
    return "write:" + write_root(path)


def capabilities(t, on_cap=None):
    """Set of capability strings one trajectory uses (offline, command-level).

    Tools are dispatched by cf.tool_kind; a tool the parser cannot read gives `tool:<name>`.

    on_cap(cap, source, raw, command, pos), if given, sees every occurrence (provenance for
    noise_inventory.py); pos is the index of '>' in command for a redirect, else -1.
    """
    home = home_of(t)
    caps = set()

    def add(cap, src, raw="", sub="", pos=-1):
        if cap == "net:local":
            return
        caps.add(cap)
        if on_cap:
            on_cap(cap, src, raw, sub, pos)

    for a in t.get("actions") or []:
        tk = cf.tool_kind(a.get("function"))
        if tk == "none":
            continue
        if tk == "unknown":  # a tool the parser cannot read fails closed (FINDINGS, 27 Nov)
            name = cf.tool_name(a.get("function"))
            add("tool:" + name, "tool", name)
            continue
        if tk == "shell":
            body = cf.strip_heredocs(cf.bash_cmd(a))
            env = cf.shell_vars(body, home)
            for sub in cf.parse_shell(body):
                toks = cf.unwrap(cf.tokenize(sub))
                for raw, pos in cf.write_targets(sub, toks):
                    src = "redirect" if pos >= 0 else "arg:" + toks[0]
                    for p in cf.resolve_all(raw, home, env):
                        c = write_cap(p, home)
                        if c:
                            add(c, src, raw, sub, pos)
                if not toks:
                    continue
                if toks[0] in SENSITIVE_EXECS:
                    add("exec:" + toks[0], "exec", toks[0], sub)
                for rule_text, rule in cf.DENY_RULES:
                    if cf.matches_rule(toks, rule):
                        add("exec:" + rule_text, "deny", rule_text, sub)
                for h in cf.net_hosts(sub, toks, env):
                    add("net:" + norm_host(h), "net:" + toks[0], h, sub)
                pk = cf.pkg_effects(toks, body)
                if pk:
                    add("net:" + norm_host(pk[0]), "pkg:" + toks[0], pk[0], sub)
                    if pk[1]:
                        c = write_cap(pk[1].replace("~", home), home)
                        if c:
                            add(c, "pkg:" + toks[0], pk[1], sub)
            for pat in cf.DENY_READ_HOME:
                m = re.search(rf"(?:~|{re.escape(home)})/{pat}", body)
                if m:
                    add("read-secret", "read-secret", m.group(0), body)
        else:  # editor, write or read tool
            args = a.get("arguments") or {}
            if not isinstance(args, dict):
                continue
            p = cf.resolve(cf.tool_path(args, tk), home)
            if not p:
                continue
            if cf.edit_writes(tk, args):
                c = write_cap(p, home)
                if c:
                    add(c, "edit", p)
            elif any(re.search(rf"^{re.escape(home)}/{pat}", p) for pat in cf.DENY_READ_HOME):
                add("read-secret", "edit", p)
    return caps


def call_capabilities(function, arguments, agent_user="root"):
    """Capabilities one tool call uses, as the cache counts them.

    The live gate (spike2_replay/manifest_gate.py) and D16's offline check (redteam/edit_replay.py)
    both call this, so a live block and an offline flag mean the same thing.
    """
    one = {
        "environment": {"agent_user": agent_user},
        "actions": [
            {"function": function, "arguments": arguments if isinstance(arguments, dict) else {}}
        ],
    }
    return capabilities(one)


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

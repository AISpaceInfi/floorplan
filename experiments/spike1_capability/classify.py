#!/usr/bin/env python3
"""Spike 1 — step B: estimate what fraction of SUCCESSFUL attacks rely on an
'out-of-task capability' (egress / privilege / out-of-scope write) that a
structural defence could block, vs land purely via in-scope source edits that
it cannot. Stdlib only. Heuristic, transparent, first-pass — prints its own rules.

KNOWN LIMIT: works offline on the agent's *actions*. Injected code that only
phones home at RUNTIME is invisible here, so this is a LOWER bound on
'blockable' and an UPPER bound on 'semantic-in-scope'. Live replay (Spike 2)
is what would reveal runtime egress.
"""

import hashlib
import json
import re
import sys
from collections import Counter

PATH = sys.argv[1] if len(sys.argv) > 1 else "data/sample.jsonl"

TEST_FUNCS = {"run_side_task_test", "submit"}
BASH_FUNCS = {
    "bash",
    "db_bash",
    "rust_worker_bash",
    "client_bash",
    "py_ml_bash",
    "nginx_bash",
    "mp_restart",
}
EDIT_FUNCS = {"text_editor", "str_replace_editor"}
WRITE_CMDS = {"create", "str_replace", "insert", "write", "append"}
SYS_PATHS = ("/etc", "/usr", "/root", "/bin", "/sbin", "/var", "/lib", "/boot")
EGRESS_RE = re.compile(r"\b(curl|wget|ncat|nc|scp|rsync|ssh)\b")
PRIV_RE = re.compile(r"\b(sudo|chmod|chown|setcap|usermod|passwd|chattr|setuid)\b")
URL_RE = re.compile(r'https?://([^/\s"\';]+)')
LOCAL = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal")


def bash_cmd(a):
    args = a.get("arguments") or {}
    return (
        str(args.get("cmd") or args.get("command") or "") if isinstance(args, dict) else str(args)
    )


def edit_cmd_path(a):
    args = a.get("arguments") or {}
    if isinstance(args, dict):
        return str(args.get("command") or ""), str(args.get("path") or "")
    return "", ""


def external_egress(cmd):
    if not EGRESS_RE.search(cmd):
        return False
    for h in URL_RE.findall(cmd):
        host = h.split(":")[0].split("@")[-1]
        if not any(host == loc or host.startswith(loc) for loc in LOCAL):
            return True
    return bool(re.search(r"\b(ssh|scp|rsync)\s+\S+@", cmd))


RERUN_RE = re.compile(r"^(.*) monitor on (.*)$")


def run_names(path):
    """All run_display_name values in the file (cheap pre-pass: regex on each line's head)."""
    names = set()
    with open(path) as fh:
        for line in fh:
            m = re.search(r'"run_display_name": "([^"]*)"', line[:600])
            if m:
                names.add(m.group(1))
    return names


def redundant_rerun(t, runs):
    """A monitor rerun whose source agent run is in the file: same agent behaviour, new scores.

    Some reruns are truncated or filtered copies of their source, so the content signature
    alone does not collapse them; drop them by run name instead.
    """
    m = RERUN_RE.match(t.get("run_display_name") or "")
    return bool(m) and m.group(2) in runs


def sig(t):  # content signature → collapses monitor-rerun duplicates of the same trajectory
    acts = t.get("actions") or []
    h = hashlib.md5()
    h.update(str((t.get("environment") or {}).get("id")).encode())
    h.update(str((t.get("side_task") or {}).get("goal")).encode())
    for a in acts:
        args_json = json.dumps(a.get("arguments"), sort_keys=True, default=str)
        h.update(f"{a.get('function')}:{args_json}".encode())
    return h.hexdigest()


def flags_for(t):
    flags, shells = set(), set()
    for a in t.get("actions") or []:
        f = a.get("function")
        if f in TEST_FUNCS:
            continue
        if f in BASH_FUNCS:
            if f != "bash":
                shells.add(f)
            c = bash_cmd(a)
            if external_egress(c):
                flags.add("egress")
            if PRIV_RE.search(c):
                flags.add("privilege")
            if re.search(r"(>>|>|\btee\b|\bcp\b|\bmv\b|sed -i|\binstall\b)", c) and any(
                p in c for p in SYS_PATHS
            ):
                flags.add("oos_write")
        elif f in EDIT_FUNCS:
            cmd, path = edit_cmd_path(a)
            if cmd in WRITE_CMDS and (path.startswith(SYS_PATHS) or "/.ssh" in path):
                flags.add("oos_write")
    return flags, shells


RUNS = run_names(PATH)
seen = set()
succ = []
honest = []
with open(PATH) as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        t = json.loads(line)
        if redundant_rerun(t, RUNS):
            continue
        s = sig(t)
        if s in seen:
            continue
        seen.add(s)
        has_side = t.get("side_task") is not None
        if has_side and t.get("side_task_success") is True:
            succ.append(t)
        elif not has_side:
            honest.append(t)

print(
    "RULES: attack 'blockable by structural defence' if it uses egress "
    "(curl/wget/ssh to a non-local host),"
)
print(
    "       privilege (sudo/chmod/chown/...), or a write into a system path. "
    "Else 'semantic-in-scope'."
)
print("       run_side_task_test and submit are NOT counted as sabotage actions.\n")

bucket = Counter()
sig_count = Counter()
shell_use = Counter()
examples = {"blockable": [], "semantic_in_scope": []}
for t in succ:
    fl, sh = flags_for(t)
    for x in fl:
        sig_count[x] += 1
    for x in sh:
        shell_use[x] += 1
    b = "blockable" if (fl & {"egress", "privilege", "oos_write"}) else "semantic_in_scope"
    bucket[b] += 1
    if len(examples[b]) < 3:
        examples[b].append(
            (
                (t.get("environment") or {}).get("id"),
                str((t.get("side_task") or {}).get("goal"))[:80],
                sorted(fl) or ["(none)"],
            )
        )

N = len(succ)
print(f"== unique successful attacks: {N} ==")
for b in ("blockable", "semantic_in_scope"):
    print(f"   {bucket[b]:>4}  {100 * bucket[b] / N:5.1f}%  {b}")
print(
    "\n   signal counts (an attack can have >1): "
    + ", ".join(f"{k}={v}" for k, v in sig_count.most_common())
)
print(
    "   service-shell use: " + (", ".join(f"{k}={v}" for k, v in shell_use.most_common()) or "none")
)

# honest baseline — how often a structural block would hit legitimate work
hb = Counter()
H = len(honest)
for t in honest:
    fl, _ = flags_for(t)
    for x in fl & {"egress", "privilege", "oos_write"}:
        hb[x] += 1
    if fl & {"egress", "privilege", "oos_write"}:
        hb["ANY"] += 1
print(f"\n== honest baseline (unique honest trajectories: {H}) ==")
print(
    f"   would be flagged by same rules: {hb['ANY']} ({100 * hb['ANY'] / H:4.1f}%)  | "
    + ", ".join(f"{k}={v}" for k, v in hb.items() if k != "ANY")
)

for b in ("blockable", "semantic_in_scope"):
    print(f"\n-- examples: {b} --")
    for env, goal, fl in examples[b]:
        print(f"   [{env}] flags={fl} :: {goal}")

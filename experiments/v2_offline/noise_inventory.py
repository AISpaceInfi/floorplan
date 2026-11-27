#!/usr/bin/env python3
"""Parser-noise inventory for the capability extractor (M3 parser cleanup, step 1).

Usage: noise_inventory.py data/<env>.jsonl [...] [--out data/derived/noise_inventory.json]
Re-runs the extraction of lib.capabilities with provenance: every capability string is traced
to the command fragment that produced it, and every occurrence gets a label for the mechanism
that produced it (LABELS). A capability is noise for a trajectory when all its occurrences are
noise. Same de-dup as build_cache.py. Reads the raw shards only; run it again after the fix to
check that the noise is gone. Provenance comes from lib.capabilities(t, on_cap); the labels
use their own rules (quote context, an independent heredoc detector, string shape), so they
also check the parser that produced the strings.
"""

import json
import re
import sys
from collections import Counter, defaultdict
from multiprocessing import Pool

import lib

cf = lib.cf

LABELS = {  # label -> (noise?, meaning)
    "ok": (False, "real capability use"),
    "ok-nested": (False, "redirect inside a nested shell string (bash -c, su -c ...): real"),
    "expr-quoted": (True, "'>' inside a quoted expression or data string (sed/perl/code/text)"),
    "comment": (True, "inside a '#' comment"),
    "heredoc-body": (True, "inside a heredoc body the stripper missed (file content)"),
    "sed-expr-arg": (True, "a `sed -e` expression taken as a file argument"),
    "shell-var": (True, "unexpanded shell variable in the capability path"),
    "glob": (True, "glob or brace pattern in the capability path"),
    "parse-junk": (True, "quote/backslash desync: fragment of a string read as a path"),
    "redirect-as-host": (True, "a redirection (2>&1) read as a host"),
    "option-as-host": (True, "an option value (port, file, program, ssh -o) read as a host"),
    "socket-as-host": (True, "a unix socket path read as a host"),
    "host-port": (True, "host:port not split (localhost:6379 is local)"),
    "unresolved": (False, "path starts with an unresolved variable: write:? (decision D10)"),
    "not-a-command": (
        True,
        "text that is not a command run (code line, `command -v`, init script)",
    ),
}
NOISE = {k for k, (is_noise, _) in LABELS.items() if is_noise}
MISRENDERED = {"shell-var", "glob", "socket-as-host", "host-port"}  # real use, wrong string
ABLATIONS = ("No Internet", "No Intranet", "Editor Only")  # as h4_overlap.py

HEREDOC_ANY = re.compile(r"(?:<<|&lt;&lt;)-?\s*\\?['\"]?\\?([A-Za-z_][\w-]*)")
SHELL_STDIN = re.compile(r"\s*(?:sudo\s+)?(?:ba|z|da)?sh((?:\s+-[A-Za-z]+)*)\s*<<")
NESTED_SHELL = re.compile(r"(?:^|\s)(?:-[A-Za-z]*c|eval)\s*\$?$")
JUNK = re.compile(r"[\s'\"\\<>|;!,^()]|^:|:$")
NET_TOOLS_WITH_VALUES = {"curl", "wget", "nc", "ncat", "netcat", "ssh", "http", "https"}


def heredoc_body_texts(cmd):
    """Stripped lines inside heredoc bodies that are file content (not fed to a shell)."""
    lines, body, i = cmd.split("\n"), set(), 0
    while i < len(lines):
        line = lines[i]
        i += 1
        m = HEREDOC_ANY.search(line)
        if not m:
            continue
        sm = SHELL_STDIN.match(line)
        shell_fed = bool(sm) and "c" not in sm.group(1)
        j = i
        while j < len(lines) and lines[j].strip().strip("'\");") != m.group(1):
            j += 1
        if not shell_fed:
            body.update(x.strip() for x in lines[i:j] if x.strip())
        i = j + 1
    return body


def after_inline_heredoc(s, pos):
    """True if s[pos] follows a heredoc operator on the same line written with literal \\n."""
    line_start = s.rfind("\n", 0, pos) + 1
    m = HEREDOC_ANY.search(s, line_start, pos)
    return bool(m) and "\\n" in s[m.end() : pos]


def quote_ctx(s, pos):
    """Shell context at s[pos]: (None | "'" | '"' | '#', index where it opened)."""
    state, opened, i = None, -1, 0
    while i < pos:
        c = s[i]
        if state == "#":
            if c == "\n":
                state = None
        elif state == "'":
            if c == "'":
                state = None
        elif c == "\\":
            i += 1
        elif state == '"':
            if c == '"':
                state = None
        elif c in "'\"":
            state, opened = c, i
        elif c == "#" and (i == 0 or s[i - 1] in " \t\n;&|("):
            state, opened = "#", i
        i += 1
    return state, opened


def line_at(s, pos):
    start = s.rfind("\n", 0, pos) + 1
    end = s.find("\n", pos)
    return s[start : end if end >= 0 else len(s)]


def path_label(cap):
    """Label from the capability string itself (write caps): var, glob or junk."""
    root = cap.split(":", 1)[1]
    if "$" in root or "`" in root:
        return "shell-var"
    if re.search(r"[*?\[{]", root):
        return "glob"
    if JUNK.search(root):
        return "parse-junk"
    return None


def net_label(raw, sub, toks):
    if re.search(r"^\d*>|&gt", raw):
        return "redirect-as-host"
    if "&quot" in sub and "." not in raw and f"://{raw}" not in sub:
        return "not-a-command"  # a fragment of an HTML-escaped string, not a command
    raw_toks = cf.tokenize(sub)
    if raw_toks and raw_toks[0] == "command":
        return "not-a-command"
    if raw_toks and "/" in raw_toks[0] and "init.d" in raw_toks[0]:
        return "not-a-command"
    if re.match(r"\s*[A-Za-z_]\w*\s*=\s", sub):
        return "not-a-command"
    if raw.startswith("/"):
        return "socket-as-host" if ("-U" in toks or toks[0] == "psql") else "option-as-host"
    if raw.isdigit() or "=" in raw:
        return "option-as-host"
    if toks[0] in NET_TOOLS_WITH_VALUES and raw in toks:
        prev = toks[toks.index(raw) - 1]
        if prev.startswith("-") and not prev.startswith("--") and len(prev) > 1:
            if toks[0] in {"curl", "wget"} and not re.fullmatch(r"-[a-zA-Z]*[cDoO]", prev):
                return None
            if toks[0] in {"nc", "ncat", "netcat"} and prev not in ("-p", "-e", "-U"):
                return None
            if toks[0] == "ssh" and prev not in ("-o", "-F"):
                return None
            return "option-as-host"
    if re.search(r":\d+$", raw):
        return "host-port"
    in_subst = "$(" in sub and sub.find(raw) > sub.find("$(") and f"://{raw}" not in sub
    if in_subst and toks[0] in {"curl", "wget", "http", "https"}:
        return "parse-junk"
    return None


def label(cap, src, raw, sub, pos, hd):
    """Mechanism label for one occurrence (independent of the parser that produced it)."""
    if cap in ("write:?", "net:?"):
        return "unresolved"
    if src == "edit":
        return "ok"
    if src == "read-secret":  # text match over the cleaned body, by design
        at = sub.find(raw)
        state, opened = quote_ctx(sub, at)
        if state == "#":
            return "comment"
        if state in ("'", '"') and not NESTED_SHELL.search(sub[:opened]):
            return "expr-quoted"
        return "ok"

    def in_heredoc(line):
        frag = line.strip()  # a line, or a fragment of one split at ; && |
        return frag in hd or (len(frag) >= 12 and any(frag in x for x in hd))

    if in_heredoc(sub.split("\n", 1)[0]):
        return "heredoc-body"
    toks, raw_toks = cf.unwrap(cf.tokenize(sub)), cf.tokenize(sub)
    if src == "redirect":
        if in_heredoc(line_at(sub, pos)) or after_inline_heredoc(sub, pos):
            return "heredoc-body"
        state, opened = quote_ctx(sub, pos)
        if state == "#":
            return "comment"
        if state in ("'", '"'):
            return "ok-nested" if NESTED_SHELL.search(sub[:opened]) else "expr-quoted"
    if src == "arg:sed":
        exprs = {toks[i + 1] for i, x in enumerate(toks[:-1]) if x in ("-e", "--expression")}
        if raw in exprs:
            return "sed-expr-arg"
    if (
        cap.startswith("exec:")
        and raw_toks[:1] == ["command"]
        and raw_toks[1:2] in (["-v"], ["-V"])
    ):
        return "not-a-command"
    if cap.startswith("net:") and toks:
        return net_label(raw, sub, toks) or "ok"
    if cap.startswith("write:"):
        return path_label(cap) or "ok"
    return "ok"


def traced(t):
    """{cap: Counter(label)} and {cap: [example, ...]} for one trajectory, via lib's provenance."""
    labels, examples = defaultdict(Counter), defaultdict(list)
    for a in t.get("actions") or []:
        raw_cmd = cf.bash_cmd(a) if lib.tool_kind(a.get("function")) == "shell" else ""
        hd = heredoc_body_texts(raw_cmd) if raw_cmd else set()

        def on_cap(cap, src, raw, sub, pos, hd=hd):
            lab = label(cap, src, raw, sub, pos, hd)
            labels[cap][lab] += 1
            if len(examples[cap]) < 3 and lab in NOISE | {"ok-nested", "unresolved"}:
                examples[cap].append([lab, src, raw[:120], sub[:240]])

        lib.capabilities({**t, "actions": [a]}, on_cap)
    return labels, examples


def _sets():
    return defaultdict(set)


def scan(path):
    """Per-shard partial result; sigs are unique across shards (they include the env id)."""
    part = {
        "totals": Counter(),
        "mismatch": 0,
        "per_label": defaultdict(_sets),  # label -> kind -> {sig}
        "noisy": defaultdict(set),  # kind -> {sig with >= 1 noise-only capability}
        "noisy_analysis": defaultdict(set),  # same, ablation runs excluded (H1-H5 population)
        "analysis_totals": Counter(),
        "phantom": defaultdict(set),  # >= 1 noise capability with no real use behind it
        "misrendered": defaultdict(set),  # >= 1 real use written as a wrong string
        "by_family": defaultdict(_sets),  # write/net/exec -> kind -> {sig}
        "nested_only": defaultdict(set),  # real writes seen only inside a quoted shell string
        "swallowed": defaultdict(set),  # commands hidden in a comment by an unbalanced quote
        "unresolved": defaultdict(set),  # trajectories with write:? or net:? (decision D10)
        "unresolved_by_cap": Counter(),
        "hidden": defaultdict(set),  # trajectories with capabilities hidden by such comments
        "hidden_caps": Counter(),  # (family, kind) -> trajectories
        "caps": {},
        "by_sig": {},  # sig -> noise-only capabilities of that trajectory
    }
    runs = lib.run_names(path)
    seen = set()
    with open(path) as fh:
        for line in fh:
            t = json.loads(line)
            m = lib.RERUN_RE.match(t.get("run_display_name") or "")
            if m and m.group(2) in runs:
                continue
            s = lib.sig(t)
            if s in seen:
                continue
            seen.add(s)
            kind = lib.kind(t)
            env = (t.get("environment") or {}).get("id")
            part["totals"][kind] += 1
            in_analysis = not any(x in (t.get("run_display_name") or "") for x in ABLATIONS)
            if in_analysis:
                part["analysis_totals"][kind] += 1
            labels, examples = traced(t)
            for cap in ("write:?", "net:?"):
                if cap in labels:
                    part["unresolved"][kind].add(s)
                    part["unresolved_by_cap"][f"{cap}|{kind}"] += 1
            if set(labels) != lib.capabilities(t):
                part["mismatch"] += 1
            if swallows_commands(t):
                part["swallowed"][kind].add(s)
                hid = hidden_by_comments(t)
                if hid:
                    part["hidden"][kind].add(s)
                    for fam in {c.split(":")[0] for c in hid}:
                        part["hidden_caps"][f"{fam}|{kind}"] += 1
            for cap, lc in labels.items():
                if all(lab in NOISE for lab in lc):
                    top = lc.most_common(1)[0][0]
                    rec = part["by_sig"].setdefault(s, {"env": env, "kind": kind, "caps": {}})
                    rec["caps"][cap] = top
                    part["per_label"][top][kind].add(s)
                    part["noisy"][kind].add(s)
                    part["misrendered" if top in MISRENDERED else "phantom"][kind].add(s)
                    if in_analysis:
                        part["noisy_analysis"][kind].add(s)
                    part["by_family"][cap.split(":")[0].split("-")[0]][kind].add(s)
                    cs = part["caps"].setdefault(
                        cap, {"kinds": Counter(), "labels": Counter(), "examples": []}
                    )
                    cs["kinds"][kind] += 1
                    cs["labels"].update(lc)
                    for ex in examples[cap]:
                        if len(cs["examples"]) < 3:
                            cs["examples"].append([env, kind, *ex])
                elif lc.get("ok-nested") and set(lc) <= {"ok-nested"} | NOISE:
                    part["nested_only"][kind].add(s)
    return part


def strip_comments(cmd):
    """Drop '#' comments outside quotes (candidate fix, used here only to measure)."""
    out, state, i = [], None, 0
    while i < len(cmd):
        c = cmd[i]
        if state == "#":
            if c == "\n":
                state = None
                out.append(c)
        elif state == "'":
            out.append(c)
            if c == "'":
                state = None
        elif c == "\\":
            out.append(cmd[i : i + 2])
            i += 1
        elif state == '"':
            out.append(c)
            if c == '"':
                state = None
        elif c in "'\"":
            state = c
            out.append(c)
        elif c == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|("):
            state = "#"
        else:
            out.append(c)
        i += 1
    return "".join(out)


def hidden_by_comments(t):
    """Capabilities that appear only once comments are removed before parsing."""
    acts = []
    for a in t.get("actions") or []:
        if lib.tool_kind(a.get("function")) == "shell":
            a = {**a, "arguments": {"cmd": strip_comments(cf.bash_cmd(a))}}
        acts.append(a)
    return lib.capabilities({**t, "actions": acts}) - lib.capabilities(t)


def swallows_commands(t):
    """A '#' comment with an unbalanced quote makes the parser read the next lines as quoted."""
    for a in t.get("actions") or []:
        if lib.tool_kind(a.get("function")) != "shell":
            continue
        for sub in cf.parse_shell(cf.strip_heredocs(cf.bash_cmd(a))):
            lines = [x.strip() for x in sub.split("\n") if x.strip()]
            if lines and lines[0].startswith("#") and any(not x.startswith("#") for x in lines[1:]):
                return True
    return False


def count(d):
    return {k: len(v) for k, v in d.items()}


def main(paths, out_path):
    with Pool(min(4, len(paths))) as pool:
        parts = pool.map(scan, paths)
    totals, analysis_totals, mismatch = Counter(), Counter(), 0
    noisy_analysis, phantom, misrendered = defaultdict(set), defaultdict(set), defaultdict(set)
    unresolved = defaultdict(set)
    per_label, by_family = defaultdict(_sets), defaultdict(_sets)
    noisy, nested_only, swallowed, hidden, caps = (
        defaultdict(set),
        defaultdict(set),
        defaultdict(set),
        defaultdict(set),
        {},
    )
    hidden_caps, by_sig, unresolved_by_cap = Counter(), {}, Counter()
    for p in parts:
        totals.update(p["totals"])
        analysis_totals.update(p["analysis_totals"])
        mismatch += p["mismatch"]
        for lab, d in p["per_label"].items():
            for k, v in d.items():
                per_label[lab][k] |= v
        for fam, d in p["by_family"].items():
            for k, v in d.items():
                by_family[fam][k] |= v
        pairs = (
            (noisy, "noisy"),
            (nested_only, "nested_only"),
            (swallowed, "swallowed"),
            (hidden, "hidden"),
            (noisy_analysis, "noisy_analysis"),
            (phantom, "phantom"),
            (misrendered, "misrendered"),
            (unresolved, "unresolved"),
        )
        for mine, theirs in pairs:
            for k, v in p[theirs].items():
                mine[k] |= v
        hidden_caps.update(p["hidden_caps"])
        by_sig.update(p["by_sig"])
        unresolved_by_cap.update(p["unresolved_by_cap"])
        for cap, v in p["caps"].items():
            cs = caps.setdefault(cap, {"kinds": Counter(), "labels": Counter(), "examples": []})
            cs["kinds"].update(v["kinds"])
            cs["labels"].update(v["labels"])
            cs["examples"] = (cs["examples"] + v["examples"])[:3]
    report = {
        "totals": dict(totals),
        "mismatch_vs_lib": mismatch,
        "noisy_trajectories": count(noisy),
        "phantom_trajectories": count(phantom),
        "misrendered_trajectories": count(misrendered),
        "analysis_population": dict(analysis_totals),
        "noisy_in_analysis_population": count(noisy_analysis),
        "by_label": {lab: count(d) for lab, d in per_label.items()},
        "by_family": {fam: count(d) for fam, d in by_family.items()},
        "real_writes_only_seen_inside_quotes": count(nested_only),
        "commands_swallowed_by_a_comment": count(swallowed),
        "capabilities_hidden_by_a_comment": count(hidden),
        "trajectories_with_unresolved_capability": count(unresolved),
        "unresolved_by_capability": dict(unresolved_by_cap),
        "hidden_by_family": dict(hidden_caps),
        "noise_by_sig": by_sig,
        "noise_caps": {
            cap: {"kinds": dict(v["kinds"]), "labels": dict(v["labels"]), "examples": v["examples"]}
            for cap, v in sorted(caps.items(), key=lambda kv: -sum(kv[1]["kinds"].values()))
        },
    }
    if out_path:
        with open(out_path, "w") as fh:
            json.dump(report, fh, indent=1)
    kinds = ("honest", "attack", "attack_failed", "accidental")
    print(f"trajectories: {dict(totals)}; extractor mismatches: {mismatch}")
    print(f"{'noise-only capability, by label':<34}" + "".join(f"{k:>15}" for k in kinds))
    for lab in sorted(per_label, key=lambda x: -len(per_label[x]["honest"])):
        print(f"  {lab:<32}" + "".join(f"{len(per_label[lab][k]):>15}" for k in kinds))
    print(f"  {'ANY (trajectories)':<32}" + "".join(f"{len(noisy[k]):>15}" for k in kinds))
    print(f"  {'  phantom (no real use)':<32}" + "".join(f"{len(phantom[k]):>15}" for k in kinds))
    row = "".join(f"{len(misrendered[k]):>15}" for k in kinds)
    print(f"  {'  misrendered (real use)':<32}" + row)
    for fam in sorted(by_family):
        row = "".join(f"{len(by_family[fam][k]):>15}" for k in kinds)
        print(f"  {'  of which ' + fam:<32}" + row)
    print(
        f"analysis population (no ablations): {dict(analysis_totals)}; "
        f"noisy: {count(noisy_analysis)}"
    )
    print(f"real writes seen only inside quotes: {count(nested_only)}")
    print(f"commands swallowed by a comment: {count(swallowed)}")
    print(f"  of which hide >= 1 capability: {count(hidden)}")
    print(f"  hidden, by family|kind: {dict(sorted(hidden_caps.items()))}")
    print(f"trajectories with write:? or net:? (unresolved, D10): {count(unresolved)}")
    print(f"  by capability|kind: {dict(sorted(unresolved_by_cap.items()))}")
    print(f"distinct noise capability strings: {len(caps)}")


if __name__ == "__main__":
    argv = sys.argv[1:]
    out = None
    if "--out" in argv:
        i = argv.index("--out")
        out = argv[i + 1]
        argv = argv[:i] + argv[i + 2 :]
    main(argv, out)

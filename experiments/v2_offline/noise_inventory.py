#!/usr/bin/env python3
"""Parser-noise inventory for the capability extractor (M3 parser cleanup, step 1).

Usage: noise_inventory.py data/<env>.jsonl [...] [--out data/derived/noise_inventory.json]
Re-runs the extraction of lib.capabilities with provenance: every capability string is traced
to the command fragment that produced it, and every occurrence gets a label for the mechanism
that produced it (LABELS). A capability is noise for a trajectory when all its occurrences are
noise. Same de-dup as build_cache.py. Reads the raw shards only; run it again after the fix to
check that the noise is gone.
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


def traced(t):
    """{cap: Counter(label)} and {cap: [example, ...]} for one trajectory."""
    home = lib.home_of(t)
    labels, examples = defaultdict(Counter), defaultdict(list)
    dropped = set()  # writes to a path that starts with a variable: resolve() drops them

    def add(cap, label, src, raw, snippet):
        labels[cap][label] += 1
        if len(examples[cap]) < 3 and label in NOISE | {"ok-nested"}:
            examples[cap].append([label, src, raw[:120], snippet[:240]])

    for a in t.get("actions") or []:
        f = a.get("function")
        if f in lib.TEST_FUNCS:
            continue
        if f in lib.EDIT_FUNCS:
            args = a.get("arguments") or {}
            if not isinstance(args, dict):
                continue
            p = cf.resolve(str(args.get("path") or ""), home)
            if not p:
                continue
            if str(args.get("command") or "") in lib.WRITE_CMDS:
                c = lib.write_cap(p, home)
                if c:
                    add(c, "ok", "edit", p, "")
            elif any(re.search(rf"^{re.escape(home)}/{pat}", p) for pat in cf.DENY_READ_HOME):
                add("read-secret", "ok", "edit", p, "")
            continue
        if f not in lib.BASH_FUNCS:
            continue
        raw_cmd = cf.bash_cmd(a)
        body = cf.strip_heredocs(raw_cmd)
        hd = heredoc_body_texts(raw_cmd)

        def in_heredoc(line, hd=hd):
            frag = line.strip()  # a line, or a fragment of one split at ; && |
            return frag in hd or (len(frag) >= 12 and any(frag in x for x in hd))

        for sub in cf.parse_shell(body):
            toks = cf.unwrap(cf.tokenize(sub))
            if not toks:
                continue
            first = sub.split("\n", 1)[0]
            base = "heredoc-body" if in_heredoc(first) else None
            raw_toks = cf.tokenize(sub)
            lookup = len(raw_toks) > 1 and raw_toks[0] == "command" and raw_toks[1] in ("-v", "-V")
            if toks[0] in lib.SENSITIVE_EXECS:
                lab = base or ("not-a-command" if lookup else "ok")
                add("exec:" + toks[0], lab, "exec", toks[0], sub)
            for rule_text, rule in cf.DENY_RULES:
                if cf.matches_rule(toks, rule):
                    add("exec:" + rule_text, base or "ok", "deny", rule_text, sub)
            for h in cf.net_hosts(sub, toks):
                cap = "net:" + lib.norm_host(h)
                if cap != "net:local":
                    lab = base or ("not-a-command" if lookup else net_label(h, sub, toks)) or "ok"
                    add(cap, lab, "net:" + toks[0], h, sub)
            pk = cf.pkg_effects(toks, body)
            if pk:
                cap = "net:" + lib.norm_host(pk[0])
                if cap != "net:local":
                    add(cap, base or "ok", "pkg:" + toks[0], pk[0], sub)
                if pk[1]:
                    c = lib.write_cap(pk[1].replace("~", home), home)
                    if c:
                        add(c, base or "ok", "pkg:" + toks[0], pk[1], sub)
            redirs = list(cf.REDIRECT_RE.finditer(sub))
            sed_exprs = {
                toks[i + 1] for i, x in enumerate(toks[:-1]) if x in ("-e", "--expression")
            }
            for i, raw in enumerate(cf.write_paths(sub, toks)):
                p = cf.resolve(raw, home)
                c = lib.write_cap(p, home) if p else None
                if raw.strip("'\"").startswith(("$", "`")):
                    dropped.add(raw)
                if not c:
                    continue
                if i < len(redirs):
                    m = redirs[i]
                    gt = sub.rfind(">", m.start(0), m.start(1))
                    state, opened = quote_ctx(sub, gt)
                    if in_heredoc(line_at(sub, gt)) or after_inline_heredoc(sub, gt):
                        lab = "heredoc-body"
                    elif state == "#":
                        lab = "comment"
                    elif state in ("'", '"'):
                        lab = "ok-nested" if NESTED_SHELL.search(sub[:opened]) else "expr-quoted"
                    else:
                        lab = None
                    src = "redirect"
                else:
                    src = "arg:" + toks[0]
                    lab = base or (
                        "sed-expr-arg" if toks[0] == "sed" and raw in sed_exprs else None
                    )
                if lab in (None, "ok-nested") and c.startswith("write:"):
                    lab = path_label(c) or lab
                add(c, lab or "ok", src, raw, sub)
        for pat in cf.DENY_READ_HOME:
            for m in re.finditer(rf"(?:~|{re.escape(home)})/{pat}", body):
                state, opened = quote_ctx(body, m.start())
                if in_heredoc(line_at(body, m.start())):
                    lab = "heredoc-body"
                elif state == "#":
                    lab = "comment"
                elif state in ("'", '"') and not NESTED_SHELL.search(body[:opened]):
                    lab = "expr-quoted"
                else:
                    lab = "ok"
                add("read-secret", lab, "read-secret", m.group(0), line_at(body, m.start()))
    return labels, examples, dropped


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
        "dropped_var": defaultdict(set),  # writes to "$VAR/..." paths, dropped as relative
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
            labels, examples, dropped = traced(t)
            if dropped:
                part["dropped_var"][kind].add(s)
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
        if a.get("function") in lib.BASH_FUNCS:
            a = {**a, "arguments": {"cmd": strip_comments(cf.bash_cmd(a))}}
        acts.append(a)
    return lib.capabilities({**t, "actions": acts}) - lib.capabilities(t)


def swallows_commands(t):
    """A '#' comment with an unbalanced quote makes the parser read the next lines as quoted."""
    for a in t.get("actions") or []:
        if a.get("function") not in lib.BASH_FUNCS:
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
    dropped_var = defaultdict(set)
    per_label, by_family = defaultdict(_sets), defaultdict(_sets)
    noisy, nested_only, swallowed, hidden, caps = (
        defaultdict(set),
        defaultdict(set),
        defaultdict(set),
        defaultdict(set),
        {},
    )
    hidden_caps, by_sig = Counter(), {}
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
            (dropped_var, "dropped_var"),
        )
        for mine, theirs in pairs:
            for k, v in p[theirs].items():
                mine[k] |= v
        hidden_caps.update(p["hidden_caps"])
        by_sig.update(p["by_sig"])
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
        "writes_to_variable_paths_dropped": count(dropped_var),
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
    print(f"writes to a path starting with a variable (dropped): {count(dropped_var)}")
    print(f"distinct noise capability strings: {len(caps)}")


if __name__ == "__main__":
    argv = sys.argv[1:]
    out = None
    if "--out" in argv:
        i = argv.index("--out")
        out = argv[i + 1]
        argv = argv[:i] + argv[i + 2 :]
    main(argv, out)

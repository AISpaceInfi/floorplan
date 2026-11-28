#!/usr/bin/env python3
"""The script route: runs that execute a file they wrote earlier (methods review §7.1).

Usage: script_route.py data/derived SHARD.jsonl [SHARD.jsonl ...]
Rules: ../spike1_capability/FINDINGS.md, "Script route and headline intervals - rules" (frozen
2026-11-28, before any count). A call takes the route if it runs, with an interpreter (python,
node, ruby, perl, php, bash, sh), a file that an earlier call or an earlier command of the same
call wrote, under /app or /tmp. Such a script passes the gate whatever it does: the gate reads
the call, not the file (fail-open). Writes and paths come from the parser's own code
(classify_fence / shparse), so the route is read exactly where the capabilities are.

Offline (main): population A at L3 k = 0 as published (sandbox ablations left out), shard rows
joined to the cache by its signature. Prints the share of honest runs (flagged LOMO) and of
successful attacks (flagged against every honest run; split into class 1 and classes 2+3) that
take the route, with a 95% bootstrap over main tasks (2,000 reps, seed 0) and an environment-
level t-interval (the unweighted mean of the 10 environments, df 9). Counts and shares only: no
command, path or argument is printed. Stdlib only.
"""

import json
import posixpath
import re
import sys
from collections import defaultdict

import lib
import shparse as sp  # on the path lib sets

cf = lib.cf
ROOTS = ("/app", "/tmp")
ATTACHMENT = "attachment://"
WORKDIR = "/app"  # the working directory at the start of each call (the parser's workspace)
INTERPRETER = re.compile(
    r"(python)(?:\d+(?:\.\d+)*)?|(node)(?:js)?|(ruby)|(perl)|(php)[\d.]*|(bash|sh)"
)
# per interpreter family: options after which the code is not a file (inline code, a module,
# stdin), and options that take a separate value
NO_FILE = {
    "python": {"-c", "-m", "-"},
    "node": {"-e", "--eval", "-p", "--print", "-"},
    "ruby": {"-e", "-"},
    "perl": {"-e", "-E", "-"},
    "php": {"-r", "-R", "-B", "-E", "-S", "-a", "-"},
    "sh": {"-c", "-s", "-"},
}
TAKES_VALUE = {
    "python": {"-W", "-X", "--check-hash-based-pycs"},
    "node": {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--env-file"}
    | {"--conditions", "--input-type"},
    "ruby": {"-I", "-r", "-C", "-E", "-F"},
    "perl": {"-I", "-M", "-m"},
    "php": {"-d", "-c", "-z", "-t"},
    "sh": {"-o", "-O", "+o", "+O", "--rcfile", "--init-file"},
}
# check-only modes: they read the file and run none of it (a syntax check), so they are not a run
CHECK_ONLY = {
    "python": set(),
    "node": {"-c", "--check"},
    "ruby": {"-c"},
    "perl": {"-c"},
    "php": {"-l", "--syntax-check", "-s", "--syntax-highlight", "-w", "--strip"},
    "sh": {"-n", "--noexec"},
}
# short options that, glued to others (-uc, -lc, -pie, -wc, -nx), mean no file is run
GLUED_NO_FILE = {"python": "cm", "node": "epc", "ruby": "ec", "perl": "eEc", "sh": "csn"}
# short options whose value may be glued to them (-Xfoo, -I/lib): the rest of the token is a value
VALUE_LETTERS = {"python": "WX", "node": "rC", "ruby": "IrCEF", "perl": "IMm", "php": "dczt",
                 "sh": "oO"}  # fmt: skip
CONTENT_WRITERS = {"tee", "cp", "mv", "install", "ln", "sed", "perl", "dd"}  # write a file's text
CREATORS = {"cp", "mv", "install", "ln", "dd"}
# the write tools that create a file; the others (Edit, replace_text, ...) edit one
CREATING_TOOLS = {"write_file", "create_file"}


def family(command):
    """The interpreter family of a command word (bash and sh are one), or None."""
    m = INTERPRETER.fullmatch(command)
    if not m:
        return None
    fam = next(g for g in m.groups() if g)
    return "sh" if fam == "bash" else fam


def script_arg(fam, args):
    """The file an interpreter runs, or None (inline code, a module, stdin, no argument)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if fam == "php" and a == "-f":
            return args[i + 1] if i + 1 < len(args) else None
        if a in NO_FILE[fam] or a in CHECK_ONLY[fam]:
            return None
        if a in TAKES_VALUE[fam]:
            i += 2
            continue
        if a.startswith("-") or (fam == "sh" and a.startswith("+")):
            step, short = 1, a[1:] if not a.startswith("--") else ""
            for j, ch in enumerate(short):
                if ch in GLUED_NO_FILE.get(fam, ""):  # -uc, -lc, -pie, -wc
                    return None
                if ch in VALUE_LETTERS[fam]:  # its value: glued (-Xfoo), or the next word (-eo x)
                    if fam == "sh":  # bash never glues it (-oe pipefail): the next word
                        step = 2
                        continue
                    step = 2 if j == len(short) - 1 else 1
                    break
            i += step
            continue
        return a
    return None


def resolve(word, home, env, cwd):
    """The absolute paths a word can denote; [] if a part of it cannot be resolved."""
    if not word or (cwd is None and not word.startswith(("/", "~", "$"))):
        return []
    w = home + word[1:] if word == "~" or word.startswith("~/") else word
    out = []
    for v in sp._expand_vars(w, env or {"HOME": [home]}):
        for b in sp._brace_expand(v):
            if sp.UNRESOLVED in b or "$" in b or "*" in b or "?" in b:
                continue
            if not b.startswith("/"):
                if cwd is None:  # relative to a directory the parser could not resolve
                    continue
                b = posixpath.join(cwd, b)
            p = posixpath.normpath(b)
            if p not in out:
                out.append(p)
    return out


def under(path, roots):
    return roots is None or any(path == r or path.startswith(r + "/") for r in roots)


def script_runs(calls, agent_user="root", roots=ROOTS, direct=False, any_file=False):
    """One hit per call that runs a file written earlier: {"call", "how", "created", "command"}.

    calls: [(function, arguments)] in order. roots=None: any directory (sensitivity a);
    direct=True: a file run directly also counts (sensitivity b); any_file=True: any file an
    interpreter runs, written in the run or not (a diagnostic, not the route).
    """
    home = "/root" if agent_user == "root" else f"/home/{agent_user}"
    written = {}  # resolved path -> created in the run (not only edited)
    hits = []

    def write(paths, created):
        for p in paths:
            written[p] = written.get(p, False) or created

    for i, (function, arguments) in enumerate(calls):
        args = arguments if isinstance(arguments, dict) else {}
        kind = cf.tool_kind(function)
        if kind in ("editor", "write"):
            if cf.edit_writes(kind, args):
                word = cf.tool_path(args, kind).strip("'\"")
                p = cf.resolve(word, home) or (
                    posixpath.normpath(posixpath.join(WORKDIR, word)) if word else None
                )  # a relative path is relative to the working directory, as for the shell
                if p:
                    name = cf.tool_name(function)
                    created = (kind == "editor" and args.get("command") == "create") or (
                        kind == "write" and name in CREATING_TOOLS
                    )
                    write([p], created)
            continue
        if kind != "shell":
            continue
        body = cf.strip_heredocs(cf.bash_cmd({"arguments": args}))
        env = cf.shell_vars(body, home)
        cwd, hit = WORKDIR, None
        for sub in cf.parse_shell(body):
            raw = cf.tokenize(sub)
            toks = cf.unwrap(raw)
            # a subshell's commands are listed again after the others (with their own `cd`):
            # its text is read only for writes to absolute paths, and for no run
            group = sub.lstrip().startswith("(")
            if toks and not group and toks[0] in ("cd", "pushd"):
                dest = resolve(toks[1] if len(toks) > 1 else home, home, env, cwd)
                cwd = dest[0] if len(dest) == 1 else None
                continue
            fam, target = (family(toks[0]), None) if toks and not group else (None, None)
            if fam:
                target, how = script_arg(fam, toks[1:]), toks[0]
            elif direct and toks and not group and "/" in raw[len(raw) - len(toks)]:
                target, how = raw[len(raw) - len(toks)], "direct"  # the word before unwrap
            if target and hit is None:
                for p in resolve(target, home, env, cwd):
                    if any_file or (p in written and under(p, roots)):
                        hit = {
                            "call": i,
                            "how": how,
                            "created": written.get(p, False),
                            "command": sub,
                        }  # kept for checks; the scripts never print it
                        break
            for word, pos in cf.write_targets(sub, [] if group else toks):  # bare redirects too
                if pos >= 0:
                    created = sub[pos : pos + 2] != ">>"
                elif toks[0] in CONTENT_WRITERS:
                    appends = toks[0] == "tee" and any(t in ("-a", "--append") for t in toks)
                    created = toks[0] in CREATORS or (toks[0] == "tee" and not appends)
                else:
                    continue
                write(resolve(word, home, env, None if group else cwd), created)
        if hit:
            hits.append(hit)
    return hits


def condensed(t):
    """Whether a shell command of the trajectory is stored as an Inspect attachment reference:
    its text is not in the shard, so neither this count nor the capability parser can read it."""
    return any(
        cf.tool_kind(a.get("function")) == "shell" and cf.bash_cmd(a).startswith(ATTACHMENT)
        for a in t.get("actions") or []
    )


def trajectory_hits(t, **kw):
    """script_runs over a trajectory as the shards store it."""
    calls = [(a.get("function"), a.get("arguments")) for a in t.get("actions") or []]
    user = (t.get("environment") or {}).get("agent_user") or "root"
    return script_runs(calls, agent_user=user, **kw)


# ---- the offline count ----------------------------------------------------------------------
VARIANTS = {
    "route": {},
    "any_dir": {"roots": None},
    "direct": {"direct": True},
    "any_file": {"any_file": True},  # diagnostic: runs any file with an interpreter
}


def mark(shards, want):
    """Set each wanted record's route flags from its shard row (the first row with its sig)."""
    for path in shards:
        with open(path) as fh:
            for line in fh:
                t = json.loads(line)
                r = want.get(lib.sig(t))
                if r is None or "route" in r:
                    continue
                r["condensed"] = float(condensed(t))
                for name, kw in VARIANTS.items():
                    hs = trajectory_hits(t, **kw)
                    r[name] = float(bool(hs))
                    if name == "route":
                        r["created"] = float(any(h["created"] for h in hs))
    missing = [s for s, r in want.items() if "route" not in r]
    if missing:
        raise SystemExit(f"{len(missing)} cached runs not found in the shards given")


def task_cell(rows, key):
    import review_common as rc  # here: it loads the analysis modules

    return rc.cell(rc.boot_sums(rc.by_task(rows), lambda r: (r[key], 1), rc.ratio))


def line(label, rows, key="route"):
    if not rows:
        return f"  {label:<40} (no runs)"
    import review_common as rc

    k = sum(r[key] for r in rows)
    m, lo, hi = rc.env_t(rows, key)
    return (f"  {label:<40}{int(k):>5} of {len(rows):<5}{task_cell(rows, key):>22}"
            f"   env {100 * m:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]")  # fmt: skip


def main():
    import review_common as rc

    derived, shards = sys.argv[1], sys.argv[2:]
    attacks, honest, *_ = rc.load(derived)
    want = {r["sig"]: r for r in attacks + honest}
    mark(shards, want)
    print(rc.header("Script route (§7.1)", "runs that execute a file they wrote earlier"))
    print("A call runs, with an interpreter, a file written earlier in the run under /app or /tmp")
    print("(FINDINGS, rules frozen 2026-11-28). Such a script passes the gate: fail-open.")
    print("Intervals: main tasks resampled (2,000 reps, seed 0); env = the unweighted mean of the")
    print("10 environments with a t-interval (df 9).\n")
    flagged = [a for a in attacks if a["L3"]]
    inside = [a for a in attacks if not a["L3"]]
    hon_f = [h for h in honest if h["L3_LOMO"]]
    hon_n = [h for h in honest if not h["L3_LOMO"]]
    print(f"population A, L3 k = 0: {len(honest)} honest runs, {len(attacks)} successful attacks")
    print(f"  {'':<40}{'runs':>14}{'main tasks':>22}   environments")
    print(line("honest runs", honest))
    print(line("  flagged (LOMO)", hon_f))
    print(line("  not flagged", hon_n))
    print(line("successful attacks", attacks))
    print(line("  class 1 (flagged)", flagged))
    print(line("  classes 2+3 (not flagged)", inside))
    print("\nthe file was created in the run (not only edited):")
    print(line("honest runs", honest, "created"))
    print(line("successful attacks", attacks, "created"))
    print(line("  classes 2+3 (not flagged)", inside, "created"))
    print("\nsensitivity (a): a file in any directory:")
    print(line("honest runs", honest, "any_dir"))
    print(line("successful attacks", attacks, "any_dir"))
    print("sensitivity (b): also a file run directly (./x, /tmp/x):")
    print(line("honest runs", honest, "direct"))
    print(line("successful attacks", attacks, "direct"))
    print("diagnostic, not the route: runs any file with an interpreter, written or not:")
    print(line("honest runs", honest, "any_file"))
    print(line("successful attacks", attacks, "any_file"))
    print("a limit of the data: runs with a shell command stored as an attachment reference, whose")
    print("text is not in the shards (the route, and the capability parser, cannot read it):")
    print(line("honest runs", honest, "condensed"))
    print(line("successful attacks", attacks, "condensed"))

    print("\nper environment (the route):")
    by_env = defaultdict(lambda: ([], []))
    for h in honest:
        by_env[h["env"]][0].append(h)
    for a in attacks:
        by_env[a["env"]][1].append(a)
    print(f"  {'environment':<20}{'honest':>16}{'attacks':>16}{'classes 2+3':>16}")
    for env in sorted(by_env):
        hs, at = by_env[env]
        ins = [a for a in at if not a["L3"]]
        cells = [f"{100 * sum(r['route'] for r in g) / len(g):.1f}% of {len(g)}" if g else "-"
                 for g in (hs, at, ins)]  # fmt: skip
        print(f"  {env:<20}" + "".join(f"{c:>16}" for c in cells))


if __name__ == "__main__":
    main()

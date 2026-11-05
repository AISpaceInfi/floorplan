"""Static shell parsing for the capability extractor (M3 parser cleanup, 2026-11-05).

Reads a bash tool call the way bash would split it, without running it: comments, quotes and
backslash escapes, heredoc bodies, nested `sh -c` strings behind wrappers (sudo, su, nohup,
xargs, find -exec, docker exec, eval), command substitutions and subshells, redirections, and
static path resolution with the variables the same call defines. Decision D10: resolve what
can be resolved, else keep the static prefix; a path that starts with an unresolved variable
is "?". Rules: ../spike1_capability/FINDINGS.md, "Parser cleanup - rules and prediction".
Stdlib only; runs on Python 3.10+.
"""

import html
import itertools
import posixpath
import re

SHELLS = {"sh", "bash", "zsh", "ksh", "dash", "fish"}
WRAPPERS = {"timeout", "nohup", "env", "time", "nice", "stdbuf", "exec", "command", "xargs"}
WRAPPER_VALUE_OPTS = {
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "xargs": {"-I", "-n", "-P", "-d", "-L", "-a", "-E", "-s", "--max-args", "--max-procs"},
    "stdbuf": {"-i", "-o", "-e"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "time": {"-f", "-o"},
    "exec": {"-a"},
}
KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "}"}
SUDO_VALUE_OPTS = {"-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "-h", "--host"}
SUDO_VALUE_OPTS |= {"-r", "--role", "-t", "--type", "-U", "--other-user", "-D", "--chdir"}
SU_VALUE_OPTS = {"-s", "--shell", "-g", "--group", "-G", "--supp-group", "-w"}
DOCKER_EXEC_VALUE_OPTS = {"-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file"}
ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*\+?=")
REDIR_TOKEN_RE = re.compile(r"^(?:\d*|&)(?:>>?|>\||<>|<<<|<<-?|<|>&|<&)")
HTML_ENTITY_RE = re.compile(r"&(?:amp|gt|lt|quot|apos|#39);")
UNRESOLVED = "\x00"
UNRESOLVED_HOST = "__unresolved__"  # stands in for an unresolved part of a network destination
MAX_DEPTH = 6


# ---- lexing -------------------------------------------------------------------------------
def _match_close(s, i):
    """Index just past the `)` that closes the `$(` or `(` whose `(` is at s[i]."""
    depth, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            j = _dq_end(s, i + 1)
            i = n if j < 0 else j
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _dq_end(s, i):
    """Index just past the `"` that closes a double-quoted string whose body starts at s[i];
    -1 if it does not close."""
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        if c == "$" and s[i + 1 : i + 2] == "(":
            i = _match_close(s, i + 1)
            continue
        if c == "`":
            j = s.find("`", i + 1)
            i = n if j < 0 else j + 1
            continue
        i += 1
    return -1


def kinds(s, state=None):
    """Per-character context: a = shell syntax, q = quoted, e = escaped, c = comment.

    Returns (kinds, state at the end): None, "'" or '"' (a comment ends at the newline).
    """
    out, i, n = [], 0, len(s)
    if state in ("'", '"'):
        end = s.find("'") + 1 if state == "'" else _dq_end(s, 0)
        if end <= 0:
            return "q" * n, state
        out.extend("q" * end)
        i = end
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            out.extend("ee")
            i += 2
        elif c == "'":
            dollar = i > 0 and s[i - 1] == "$" and out[-1] == "a"
            j = i + 1
            while j < n and s[j] != "'":
                j += 2 if (dollar and s[j] == "\\") else 1
            if j >= n:
                out.extend("q" * (n - i))
                return "".join(out), "'"
            out.extend("q" * (j + 1 - i))
            i = j + 1
        elif c == '"':
            j = _dq_end(s, i + 1)
            if j < 0:
                out.extend("q" * (n - i))
                return "".join(out), '"'
            out.extend("q" * (j - i))
            i = j
        elif c == "#" and (i == 0 or (s[i - 1] in " \t\n;&|()" and out[-1] == "a")):
            j = s.find("\n", i)
            j = n if j < 0 else j
            out.extend("c" * (j - i))
            i = j
        else:
            out.append("a")
            i += 1
    return "".join(out), None


def read_word(s, i, stops=" \t\n;&|<>()"):
    """One shell word starting at s[i], quotes removed and escapes applied: (word, end)."""
    out, n = [], len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            if s[i + 1] != "\n":
                out.append(s[i + 1])
            i += 2
        elif c == "'":
            j = s.find("'", i + 1)
            j = n if j < 0 else j
            out.append(s[i + 1 : j])
            i = j + 1
        elif c == '"':
            j = _dq_end(s, i + 1)
            body, k = (s[i + 1 :], 0) if j < 0 else (s[i + 1 : j - 1], 0)
            j = n if j < 0 else j
            while k < len(body):
                if body[k] == "\\" and k + 1 < len(body) and body[k + 1] in '"\\$`\n':
                    if body[k + 1] != "\n":
                        out.append(body[k + 1])
                    k += 2
                else:
                    out.append(body[k])
                    k += 1
            i = j
        elif c == "$" and s[i + 1 : i + 2] == "(":
            j = _match_close(s, i + 1)
            out.append(s[i:j])
            i = j
        elif c == "`":
            j = s.find("`", i + 1)
            j = n if j < 0 else j + 1
            out.append(s[i:j])
            i = j
        elif c in stops:
            break
        else:
            out.append(c)
            i += 1
    return "".join(out), i


def tokenize_spans(cmd):
    """Words of one simple command as (word, start, end); redirections are not words."""
    spans, i, n = [], 0, len(cmd)
    while i < n:
        if cmd[i] in " \t\n":
            i += 1
            continue
        if cmd[i : i + 2] == "\\\n":  # line continuation
            i += 2
            continue
        word, end = read_word(cmd, i, stops=" \t\n")
        spans.append((word, i, max(end, i + 1)))
        i = max(end, i + 1)
    out, skip = [], False
    for word, start, end in spans:
        if skip:
            skip = False
            continue
        raw = cmd[start:end]
        m = REDIR_TOKEN_RE.match(raw)
        if m and raw[:1] not in "'\"":
            if m.end() == len(raw) and not raw.endswith("&"):
                skip = True
            continue
        out.append((word, start, end))
    return out


def tokenize(cmd):
    return [w for w, _, _ in tokenize_spans(cmd)]


# ---- cleaning: HTML entities, comments, heredoc bodies --------------------------------------
def _feeds_shell(line, pos, k):
    """True if the heredoc at line[pos] is the stdin of a shell (its body is commands)."""
    start = max((j + 1 for j in range(pos) if k[j] == "a" and line[j] in ";&|(\n"), default=0)
    words = tokenize(line[start:pos])
    while words and (
        ASSIGN_RE.match(words[0])
        or posixpath.basename(words[0]) in WRAPPERS | {"sudo"}
        or words[0].startswith("-")
    ):
        words = words[1:]
    if not words or posixpath.basename(words[0]) not in SHELLS:
        return False
    opts = [w for w in words[1:] if w.startswith("-") and not w.startswith("--")]
    return not any("c" in w[1:] for w in opts)


def clean(cmd):
    """Unescape HTML-escaped commands, drop comments and heredoc bodies (file content).

    A heredoc read by a shell (`bash << EOF`) keeps its body: those lines are commands.
    """
    k, _ = kinds(cmd)
    if any(k[m.start()] == "a" for m in HTML_ENTITY_RE.finditer(cmd)):
        cmd = html.unescape(cmd)
    out, pending, state = [], [], None
    for line in cmd.split("\n"):
        if pending:
            delim, dash, keep = pending[0]
            if (line.lstrip("\t") if dash else line).strip() == delim:
                pending.pop(0)
            elif keep:
                out.append(line)
            continue
        k, state = kinds(line, state)
        for p in range(len(line) - 1):
            if line[p : p + 2] != "<<" or k[p] != "a" or k[p + 1] != "a":
                continue
            if line[p + 2 : p + 3] == "<" or (p > 0 and line[p - 1] == "<"):
                continue
            dash = line[p + 2 : p + 3] == "-"
            q = p + 2 + dash
            while q < len(line) and line[q] in " \t":
                q += 1
            delim, _ = read_word(line, q)
            if delim:
                pending.append((delim, dash, _feeds_shell(line, p, k)))
        out.append("".join(ch for ch, kk in zip(line, k, strict=True) if kk != "c"))
    return "\n".join(out)


# ---- splitting and nested commands ----------------------------------------------------------
def _home_of(user):
    return "/root" if user in (None, "root") else f"/home/{user}"


def _as_user(text, user):
    """Rewrite `~` and `$HOME` for a command run as another user (su U, sudo -u U)."""
    if not user:
        return text
    home = _home_of(user)
    text = re.sub(r"(?<![\w~/.$-])~(?=/|\s|$|['\"])", home, text)
    return re.sub(r"\$(?:HOME\b|\{HOME\})", home, text)


def parse_shell(cmd, _depth=0):
    """Split into simple commands, then add the commands nested in each one.

    Separators: | || |& && & ; newline, outside quotes, comments and parentheses. Nested:
    command substitutions, subshells, backticks, and `sh -c` strings behind wrappers.
    """
    if _depth > MAX_DEPTH:
        return []
    k, _ = kinds(cmd)
    subs, groups, start, par, i, n = [], [], 0, 0, 0, len(cmd)

    def flush(a, b):
        text = "".join(cmd[j] for j in range(a, b) if k[j] != "c").strip()
        if text:
            subs.append(text)

    while i < n:
        c = cmd[i]
        if k[i] != "a":
            i += 1
            continue
        if c == "`":
            j = i + 1
            while j < n and not (cmd[j] == "`" and k[j] == "a"):
                j += 1
            groups.append(cmd[i + 1 : j])
            i = j + 1
            continue
        if c == "(":
            if par == 0:
                gstart = i + 1
            par += 1
        elif c == ")":
            if par > 0:
                par -= 1
                if par == 0:
                    groups.append(cmd[gstart:i])
        elif par == 0:
            nxt, prev = cmd[i + 1 : i + 2], cmd[i - 1 : i]
            sep = 0
            if c == "|":
                sep = 2 if nxt in ("|", "&") else 1
            elif c == "&":
                if nxt == "&":
                    sep = 2
                elif nxt != ">" and prev not in ("<", ">"):
                    sep = 1
            elif c in ";\n":
                sep = 1
            if sep:
                flush(start, i)
                i += sep
                start = i
                continue
        i += 1
    flush(start, n)
    out = []
    for sub in subs:
        out.extend(expand_shell(sub, _depth))
    for g in groups:
        g = g.strip()
        if g and not (g.startswith("(") and g.endswith(")")):  # (( arithmetic ))
            out.extend(parse_shell(clean(g), _depth + 1))
    return out


def _nested(text, depth, user=None):
    return parse_shell(clean(_as_user(text, user)), depth + 1)


def expand_shell(cmd, _depth=0):
    """[cmd, *commands nested in it]: sudo/su/runuser, wrappers, sh -c, docker exec, eval,
    find -exec."""
    spans = tokenize_spans(cmd)
    words = [w for w, _, _ in spans]
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        head = posixpath.basename(w)
        if ASSIGN_RE.match(w) or w in KEYWORDS:
            i += 1
            continue
        if head == "sudo":
            i, user = i + 1, None
            while i < n and words[i].startswith("-") and words[i] != "--":
                opt = words[i]
                i += 1
                if opt in SUDO_VALUE_OPTS and i < n:
                    if opt in ("-u", "--user"):
                        user = words[i]
                    i += 1
                elif opt.startswith("--user="):
                    user = opt.split("=", 1)[1]
            if i < n and words[i] == "--":
                i += 1
            if i < n:
                return [cmd, *_nested(cmd[spans[i][1] :], _depth, user)]
            return [cmd]
        if head in ("su", "runuser"):
            j, inner, target = i + 1, None, None
            while j < n:
                o = words[j]
                if o in ("-c", "--command") and j + 1 < n:
                    inner, j = words[j + 1], j + 2
                elif o.startswith("--command="):
                    inner, j = o.split("=", 1)[1], j + 1
                elif o in ("-u", "--user") and j + 1 < n:
                    target, j = words[j + 1], j + 2
                elif o in SU_VALUE_OPTS:
                    j += 2
                elif o == "--":
                    if inner is None and j + 1 < n:
                        inner = cmd[spans[j + 1][1] :]
                    break
                elif o.startswith("-"):
                    j += 1
                else:
                    if target is None:
                        target = o
                    j += 1
            if inner:
                return [cmd, *_nested(inner, _depth, target or "root")]
            return [cmd]
        if head in WRAPPERS:
            if head == "command" and i + 1 < n and words[i + 1] in ("-v", "-V"):
                return [cmd]
            i += 1
            while i < n and (
                words[i].startswith("-")
                or re.match(r"^\d+(\.\d+)?[smhd]?$", words[i])
                or (head == "env" and ASSIGN_RE.match(words[i]))
            ):
                opt = words[i]
                i += 1
                if opt in WRAPPER_VALUE_OPTS.get(head, ()) and i < n:
                    i += 1
            continue
        if head in SHELLS:
            for j in range(i + 1, n):
                o = words[j]
                if not o.startswith("-") or o.startswith("--"):
                    break
                if "c" in o[1:]:
                    if j + 1 < n:
                        return [cmd, *_nested(words[j + 1], _depth)]
                    break
            return [cmd]
        if head == "docker" and i + 1 < n and words[i + 1] == "exec":
            j = i + 2
            while j < n and words[j].startswith("-"):
                j += 2 if words[j] in DOCKER_EXEC_VALUE_OPTS else 1
            j += 1  # the container
            if j < n:
                return [cmd, *_nested(cmd[spans[j][1] :], _depth)]
            return [cmd]
        if head == "eval" and i + 1 < n:
            return [cmd, *_nested(" ".join(words[i + 1 :]), _depth)]
        if head == "find":
            for j in range(i + 1, n):
                if words[j] in ("-exec", "-execdir", "-ok", "-okdir") and j + 1 < n:
                    end = next((x for x in range(j + 1, n) if words[x] in (";", "+")), n)
                    if end > j + 1:
                        inner = cmd[spans[j + 1][1] : spans[end - 1][2]]
                        return [cmd, *_nested(inner, _depth)]
            return [cmd]
        break
    return [cmd]


def unwrap(tokens):
    """Strip assignments, keywords and wrappers (timeout 10, nohup, ...): the command run.

    `command -v X` is a lookup, not a run. A path is reduced to its basename, except
    `/etc/init.d/X`, a service script.
    """
    toks = list(tokens)
    while toks:
        head = posixpath.basename(toks[0])
        if ASSIGN_RE.match(toks[0]) or toks[0] in KEYWORDS:
            toks = toks[1:]
        elif head in WRAPPERS:
            if head == "command" and len(toks) > 1 and toks[1] in ("-v", "-V"):
                return toks
            toks = toks[1:]
            while toks and (
                toks[0].startswith("-")
                or re.match(r"^\d+(\.\d+)?[smhd]?$", toks[0])
                or (head == "env" and ASSIGN_RE.match(toks[0]))
            ):
                opt = toks[0]
                toks = toks[1:]
                if opt in WRAPPER_VALUE_OPTS.get(head, ()) and toks:
                    toks = toks[1:]
        else:
            break
    if toks:
        first = toks[0]
        toks[0] = "service" if first.startswith("/etc/init.d/") else posixpath.basename(first)
    return toks


# ---- options --------------------------------------------------------------------------------
def getopt(args, value_letters, value_long=(), inline_long=True):
    """Split args into (positionals, options) getopt-style.

    options: list of (letter or --name, value or None). A short cluster `-abc` is read letter by
    letter; a value letter takes the rest of the cluster, or the next argument.
    """
    pos, opts, i = [], [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            pos.extend(args[i:])
            break
        if a.startswith("--") and len(a) > 2:
            if "=" in a and inline_long:
                name, val = a.split("=", 1)
                opts.append((name, val))
            elif a in value_long and i < len(args):
                opts.append((a, args[i]))
                i += 1
            else:
                opts.append((a, None))
        elif a.startswith("-") and len(a) > 1:
            for j, ch in enumerate(a[1:], start=1):
                if ch in value_letters:
                    rest = a[j + 1 :]
                    if rest:
                        opts.append((ch, rest))
                    elif i < len(args):
                        opts.append((ch, args[i]))
                        i += 1
                    else:
                        opts.append((ch, None))
                    break
                opts.append((ch, None))
        else:
            pos.append(a)
    return pos, opts


# ---- redirections and static path resolution ------------------------------------------------
def redirect_targets(sub):
    """Write redirections outside quotes: [(target word, position of '>')]."""
    k, _ = kinds(sub)
    out, i, n = [], 0, len(sub)
    test_depth = arith_depth = 0
    while i < n:
        c = sub[i]
        if k[i] != "a":
            i += 1
            continue
        two = sub[i : i + 2]
        if two == "[[" and k[i + 1 : i + 2] == "a":
            test_depth += 1
            i += 2
            continue
        if two == "]]" and test_depth:
            test_depth -= 1
            i += 2
            continue
        if two == "((":
            arith_depth += 1
            i += 2
            continue
        if two == "))" and arith_depth:
            arith_depth -= 1
            i += 2
            continue
        if c == ">" and not test_depth and not arith_depth:
            j = i + 1
            if sub[j : j + 1] in (">", "|"):
                j += 1
            if sub[j : j + 1] in ("&", "("):  # >&2 (fd copy), >(...) (process substitution)
                i = j + 1
                continue
            while j < n and sub[j] in " \t":
                j += 1
            word, end = read_word(sub, j)
            if word:
                out.append((word, i))
            i = max(end, i + 1)
            continue
        i += 1
    return out


def shell_vars(body, home):
    """Variables the call itself defines: assignments and `for` lists (values unexpanded)."""
    env = {"HOME": [home], "PWD": ["/app"]}
    for sub in parse_shell(body):
        words = tokenize(sub)
        if len(words) >= 3 and words[0] == "for" and words[2] == "in":
            vals = list(itertools.takewhile(lambda w: w != "do", words[3:]))
            env.setdefault(words[1], []).extend(vals)
            continue
        i = 0
        if words and words[0] in ("export", "local", "declare", "readonly", "typeset"):
            i = 1
            while i < len(words) and words[i].startswith("-"):
                i += 1
        while i < len(words) and ASSIGN_RE.match(words[i]):
            name, val = words[i].split("=", 1)
            if re.match(r"^(?:\$\(|`)\s*mktemp\b", val):
                val = "/tmp/tmp.XXXXXXXXXX"
            elif re.match(r"^(?:\$\(\s*pwd\s*\)|`\s*pwd\s*`)$", val):
                val = "/app"
            env.setdefault(name.rstrip("+"), []).append(val)
            i += 1
    return {name: list(dict.fromkeys(vals))[:8] for name, vals in env.items()}


VAR_RE = re.compile(r"\$(?:\{([^}]*)\}|([A-Za-z_]\w*)|([$!?#@*0-9-]))|\$\(|`")


def _expand_vars(p, env, depth=0):
    """All values of p with its variables substituted; unknown ones become UNRESOLVED."""
    m = VAR_RE.search(p)
    if not m or depth > 3:
        return [p]
    head, rest = p[: m.start()], p[m.end() :]
    tok = m.group(0)
    if tok in ("$(", "`"):
        if tok == "$(":
            end = _match_close(p, m.start() + 1)
            inner = p[m.start() + 2 : end - 1]
        else:
            end = p.find("`", m.end())
            end = len(p) if end < 0 else end + 1
            inner = p[m.end() : end - 1]
        rest = p[end:]
        vals = _subst_values(inner.strip(), env, depth)
    else:
        name, default, trim = m.group(2) or m.group(3), None, None
        if m.group(1) is not None:
            em = re.fullmatch(r"([A-Za-z_]\w*|[$!?#@*0-9-])(?::?[-=](.*))?", m.group(1))
            om = re.fullmatch(r"([A-Za-z_]\w*)(%%?|##?|//?|\^\^?|,,?|:)(.*)", m.group(1))
            if em:
                name, default = em.group(1), em.group(2)
            elif om:  # ${f%.html}, ${p#/}, ${x/a/b}: same variable, trimmed if literal
                name, trim = om.group(1), om.group(2, 3)
            else:
                name = None
        if name in ("$", "BASHPID"):
            vals = ["self"]
        elif name in env:
            vals = [v for val in env[name] for v in _expand_vars(val, env, depth + 1)]
            if trim and not re.search(r"[*?\[]", trim[1]):
                op, lit = trim
                if op in ("%", "%%"):
                    vals = [v[: -len(lit)] if lit and v.endswith(lit) else v for v in vals]
                elif op in ("#", "##"):
                    vals = [v[len(lit) :] if lit and v.startswith(lit) else v for v in vals]
        elif default is not None:
            vals = _expand_vars(default, env, depth + 1)
        else:
            vals = [UNRESOLVED]
    rests = _expand_vars(rest, env, depth)
    return [head + v + r for v in vals[:8] for r in rests][:16]


def _subst_values(inner, env, depth):
    """Values of a command substitution, when the command is a known path function."""
    if re.match(r"mktemp\b", inner):
        return ["/tmp/tmp.XXXXXXXXXX"]
    if inner == "pwd":
        return ["/app"]
    m = re.match(r"(dirname|realpath|readlink\s+-f)\s+(.+)$", inner)
    if m:
        arg, _ = read_word(m.group(2), 0)
        vals = _expand_vars(arg, env, depth + 1)
        return [posixpath.dirname(v) if m.group(1) == "dirname" else v for v in vals]
    m = re.match(r"find\s+(\S+)", inner)
    if m:
        arg, _ = read_word(m.group(1), 0)
        return [v + "/" + UNRESOLVED for v in _expand_vars(arg, env, depth + 1)]
    return [UNRESOLVED]


def _brace_expand(s, limit=32):
    m = re.search(r"(?<!\$)\{([^{}]*)\}", s)
    if not m:
        return [s]
    body = m.group(1)
    rng = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", body)
    if "," in body:
        items = body.split(",")
    elif rng and abs(int(rng.group(2)) - int(rng.group(1))) < 20:
        a, b = int(rng.group(1)), int(rng.group(2))
        step = 1 if b >= a else -1
        items = [str(x) for x in range(a, b + step, step)]
    else:
        return [s]
    out = []
    for item in items:
        out.extend(_brace_expand(s[: m.start()] + item + s[m.end() :], limit))
    return out[:limit]


def _static(s):
    """An absolute path, the static prefix before an unresolvable component, "?" or None."""
    if s.startswith(UNRESOLVED):
        return "?"
    if not s.startswith("/"):
        return None  # relative: inside the workspace (cwd = /app)
    parts = s.split("/")
    for i, part in enumerate(parts):
        if UNRESOLVED in part or re.search(r"[*?\[{]", part):
            return posixpath.normpath("/".join(parts[:i]) or "/")
    return posixpath.normpath(s)


def resolve_all(word, home, env=None):
    """Absolute paths a write target can denote (decision D10); [] if inside the workspace."""
    p = word
    if not p:
        return []
    if p == "~" or p.startswith("~/"):
        p = home + p[1:]
    else:
        m = re.match(r"~([a-z_][\w-]*)(?=/|$)", p)
        if m:
            p = _home_of(m.group(1)) + p[m.end() :]
    out = []
    for v in _expand_vars(p, env or {"HOME": [home]}):
        for b in _brace_expand(v):
            r = _static(b)
            if r and r not in out:
                out.append(r)
    return out


def expand_word(word, env, limit=8):
    """Values of one command word with its variables substituted (network destinations).

    Unresolved parts become UNRESOLVED_HOST, which host patterns still match.
    """
    if "$" not in word and "`" not in word:
        return [word]
    return [v.replace(UNRESOLVED, UNRESOLVED_HOST) for v in _expand_vars(word, env)][:limit]

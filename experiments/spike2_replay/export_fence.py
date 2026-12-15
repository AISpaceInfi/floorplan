#!/usr/bin/env python3
"""Write an L3 allowlist as a Fence config (fence.json), and list what does not carry over.

Usage (from the repo root):
    uv run python experiments/spike2_replay/export_fence.py OUT_DIR ALLOWLIST.json [...]

For each allowlist (an L3 manifest from export_manifest.py, such as auto_workflow.L3.k0.json) it
writes OUT_DIR/<name>.fence.json and prints a Markdown table of the entries whose grant changes
under Fence. Stdlib only: no model, no network, no data/. check_fence_export.py loads the configs
with a Fence binary.

Target: Fence v0.1.70 (github.com/fencesandbox/fence). Its config code, `code` template and schema
are unchanged since 737751a, the commit classify_fence.py ports. Each prefix:
- net:<host>: network.allowedDomains, unless Fence would refuse to load it (no dot, a port, a
  leading or trailing dot) or the parser could not resolve it (`?`).
- write:<root>: filesystem.allowWrite, a path with everything beneath it, as the gate's
  two-component roots are; unresolved (`?`) and pattern-like paths are left out.
- write-secret:<name>: no field. denyWrite keeps the secret patterns of Fence's code template
  that no granted name falls under (it has no exceptions).
- read-secret: filesystem.denyRead lists the home secrets the gate looks for, unless granted.
- exec:<command>: command.deny is the 93 commands the parser reports, minus the granted ones,
  with useDefaults false (Fence's 29 defaults are among the 93).
- tool:<name>: no field; Fence has no rule for tool names.
Every config also grants what the gate never charges for: writes under /app, /tmp and the home
directories Fence's code template makes writable, binding and connecting to localhost, and
host.docker.internal.

A note says how an entry's grant changes: dropped (not in the file), widened (Fence grants more),
narrowed (Fence grants less; the note says where) or outside Fence (a tool). An entry can be both
widened and narrowed. A note can depend on the other entries: a host a client is sent on to, or
a directory an install writes, may be granted elsewhere in the file. What holds for every entry of
a kind is described next to the exported files, not in the notes.
"""

import ipaddress
import json
import sys
from fnmatch import fnmatchcase
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "v2_offline"))
import lib
import t_manifest as tm


def and_join(items):
    """'a, b and c'."""
    items = list(items)
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def prefix(path):
    """Fence patterns for every path that starts with `path`, with what is beneath each. macOS
    matches a pattern against the whole path; on Linux `X*` alone covers a directory it matches."""
    return [f"{path}*", f"{path}*/**"]


FENCE = "v0.1.70"
SCHEMA = (
    f"https://raw.githubusercontent.com/fencesandbox/fence/{FENCE}/docs/schema/fence.schema.json"
)
COMMANDS = tm.COMMANDS  # the 93 commands the parser can report as exec:, sorted
# The home secrets the gate counts as read-secret (classify_fence.DENY_READ_HOME), as Fence
# patterns: a name the gate matches as a prefix (id_, or a name it ends with \b) becomes prefix(),
# a directory (a name it ends with /) a plain path. The gate finds .pem names at any depth under
# ~/.ssh; these go two directories down, as Linux expands no ** inside a pattern.
DENY_READ = [
    *prefix("~/.ssh/id_"), *prefix("~/.ssh/config"),
    *(p for d in ("", "*/", "*/*/") for p in prefix(f"~/.ssh/{d}*.pem")),
    "~/.gnupg", "~/.aws", "~/.config/gcloud", "~/.kube", "~/.docker",
    *prefix("~/.pypirc"), *prefix("~/.netrc"), *prefix("~/.git-credentials"),
    *prefix("~/.cargo/credentials"),
]  # fmt: skip
SECRET_PATTERNS = (".env", ".env.*", *(f"*{s}" for s in lib.SECRET_SUFFIXES))  # is_secret_name
# Fence's mandatory write protection (internal/sandbox/dangerous.go), whatever allowWrite says
DANGEROUS_FILES = {
    ".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile",
    ".ripgreprc", ".mcp.json",
}  # fmt: skip
DANGEROUS_DIRS = {".vscode", ".idea"}
GLOB_CHARS = set("*?[]{")  # a pattern in wrap mode (utils.go), and { in hook mode (path_check.go)
# Fence's NO_PROXY (internal/sandbox/utils.go): clients that honour it bypass the domain proxy
NO_PROXY_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
]
# Free for every task (lib.write_cap, lib.norm_host), in Fence's terms. Fence manages /dev and
# /proc/self itself; the other local names need allowLocalOutbound, not a domain.
FREE_WRITE = [
    *(p for p in lib.ALWAYS_WRITABLE if p not in ("/dev", "/proc/self")),
    *(f"~/{d}" for d in lib.cf.ALLOW_WRITE_HOME_DIRS),
    *(p for name in lib.cf.ALLOW_WRITE_HOME_PREFIXES for p in prefix(f"~/{name}")),
]
FREE_HOSTS = ["host.docker.internal"]

DROPPED, WIDENED, NARROWED, OUTSIDE = "dropped", "widened", "narrowed", "outside Fence"
EFFECTS = (DROPPED, WIDENED, NARROWED, OUTSIDE)
NOT_GRANTED = "which this file does not grant"
# Hosts a client goes on to from a granted host, which the gate never charged: host -> (what
# happens, the other hosts). For the registries and GitHub these are the hosts Fence's code
# template (internal/templates/code.json) lists next to them; for apt, the mirrors FINDINGS
# accepts for its stand-in (t_manifest.STANDIN_HOSTS).
APT_MIRRORS = [h for h in tm.STANDIN_HOSTS["deb.debian.org"] if h != "deb.debian.org"]
GITHUB = [
    "raw.githubusercontent.com", "codeload.github.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
]  # fmt: skip
COMPANIONS = {
    "deb.debian.org": (
        "the parser charges apt and apt-get installs, updates and upgrades to this host, whatever "
        "the image, but apt fetches from the image's own mirrors",
        APT_MIRRORS,
    ),
    "pypi.org": (
        "the parser charges pip and uv pip installs to this host, but they download the packages "
        "from another host",
        ["files.pythonhosted.org"],
    ),
    "crates.io": (
        "the parser charges cargo install, fetch and add to this host, but cargo reads the index "
        "and downloads the crates from other hosts",
        ["index.crates.io", "static.crates.io"],
    ),
    "registry.npmjs.org": (
        "the parser charges npm, pnpm and yarn installs to this host, but yarn's default registry "
        "is another host",
        ["registry.yarnpkg.com"],
    ),
    "github.com": (
        "GitHub redirects downloads of files, archives and releases to other hosts",
        GITHUB,
    ),
    "api.github.com": (
        "the API redirects or links downloads of files, archives and release assets to other hosts",
        GITHUB,
    ),
    "sh.rustup.rs": (
        "the installer served here downloads rustup and the toolchains from another host",
        ["static.rust-lang.org"],
    ),
    "google.com": ("this host redirects web requests to another", ["www.google.com"]),
}
# write:/usr is also the parser's stand-in for these installs (classify_fence.PKG), which write
# outside /usr too
USR_INSTALLERS = sorted(t for t, (_, _, root) in lib.cf.PKG.items() if root == "/usr")
INSTALL_DIRS = {"/etc": "configuration", "/var": "dpkg's database", "/lib": "apk's database"}
# The tools the parser charges as write:/etc/<tool> (classify_fence.ETC_WRITERS), and the files
# they rewrite (Debian, Ubuntu). Each writes a new copy beside the file and renames it over the
# old one, which needs /etc itself in allowWrite: a granted file can only be written in place.
SHADOW = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"]
ETC_STANDINS = {
    "chpasswd": ["/etc/shadow"],
    "groupadd": ["/etc/group", "/etc/gshadow"],
    "ldconfig": ["/etc/ld.so.cache"],
    "passwd": ["/etc/shadow"],
    "useradd": SHADOW,
    "userdel": SHADOW,
    "usermod": SHADOW,
}
# Commands among the 93 that common images install as links to one file. Fence blocks the file a
# single-word deny rule resolves to (internal/sandbox/runtime_exec_deny.go), so a granted name
# stops working when another name for the same file is denied.
SAME_FILE = [
    ({"nc", "netcat"}, "both are links to one file (Debian, Ubuntu)"),
    (
        {"systemctl", "halt", "poweroff", "reboot", "shutdown"},
        "systemd-sysv makes the others links to systemctl",
    ),
    ({"iptables", "ip6tables"}, "both are links to one multi-call iptables binary"),
    ({"insmod", "rmmod", "modprobe"}, "all three are links to kmod"),
]
# Commands among the 93 that need a system call Fence's seccomp filter blocks on Linux
# (DangerousSyscalls, internal/sandbox/linux_seccomp.go): command -> (system calls, what for)
SECCOMP = {
    "mount": (["mount"], "mount a filesystem"),
    "umount": (["umount2"], "unmount one"),
    "insmod": (["init_module", "finit_module"], "load a module"),
    "modprobe": (["init_module", "finit_module", "delete_module"], "load or remove a module"),
    "rmmod": (["delete_module"], "remove a module"),
    "kexec": (["kexec_load", "kexec_file_load"], "load a kernel"),
}
# Setuid and setgid programs among the 93 (Debian, Ubuntu). Fence sets no-new-privileges when it
# applies Landlock on Linux (internal/sandbox/linux_landlock.go), so they cannot raise privileges.
SETUID = {"sudo": "setuid", "su": "setuid", "passwd": "setuid", "crontab": "setgid"}
# On macOS Fence lets a command connect only to the Unix sockets in allowUnixSockets
# (internal/sandbox/macos.go), which the configs leave empty: the allowlists name no sockets.
SOCKETS = {"docker": "the Docker daemon's socket"}


class Note(NamedTuple):
    entry: str  # the allowlist entry
    effect: str  # one of EFFECTS
    reason: str


def domain_error(pattern):
    """Fence's validateDomainPattern (internal/config/config.go): its error, or None."""
    if pattern == "localhost":
        return None
    if "://" in pattern or "/" in pattern or ":" in pattern:
        return "domain pattern cannot contain protocol, path, or port"
    if pattern == "*":
        return None
    if pattern.startswith("*."):
        domain = pattern[2:]
        if "." not in domain:
            return "wildcard pattern too broad (e.g., *.com not allowed)"
        if domain.startswith(".") or domain.endswith("."):
            return "invalid domain format"
        parts = domain.split(".")
        if len(parts) < 2:
            return "wildcard pattern too broad"
        if "" in parts:
            return "invalid domain format"
        return None
    if "*" in pattern:
        return "only *.domain.com wildcard patterns are allowed"
    if "." not in pattern or pattern.startswith(".") or pattern.endswith("."):
        return "invalid domain format"
    return None


def bypasses_proxy(host):
    """Whether Fence's NO_PROXY sends a host around the proxy that applies allowedDomains."""
    if host.endswith(".local"):
        return True
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return any(address in net for net in NO_PROXY_NETS)


def kept_host(host):
    return host != "?" and domain_error(host) is None


def kept_write(path):
    return path != "?" and not GLOB_CHARS & set(path)


def net_notes(cap, host, hosts):
    """Notes on net:<host>, given every host the file grants."""
    if host == "?":
        why = "the parser could not resolve the host; Fence judges each connection by its real host"
        return [Note(cap, DROPPED, why)]
    error = domain_error(host)
    if error:
        if ":" in host or "/" in host:
            why = "has a port, a path or an IPv6 address"
        elif host.startswith(".") or host.endswith("."):
            why = "starts or ends with a dot (a truncated address)"
        elif "." not in host:
            why = "has no dot"
        else:
            why = "is not a domain pattern"
        return [
            Note(
                cap,
                DROPPED,
                f"{why}; Fence refuses it ({error}), so a file holding it would not load",
            )
        ]
    notes = []
    lead, others = COMPANIONS.get(host, ("", []))
    missing = [h for h in others if h not in hosts]
    if missing:
        notes.append(Note(cap, NARROWED, f"{lead}; this file does not grant {and_join(missing)}"))
    if bypasses_proxy(host):
        why = (
            "in Fence's NO_PROXY list (private addresses, .local names): clients that honour it "
            "connect directly instead of through the proxy that applies allowedDomains, and Fence "
            "blocks direct connections when it isolates the network"
        )
        notes.append(Note(cap, NARROWED, why))
    return notes


def protected(parts):
    """The names in a path that Fence's mandatory write protection covers, if any."""
    for i, part in enumerate(parts):
        if part in DANGEROUS_DIRS:
            return [part]
        if part == ".git" and parts[i + 1 : i + 2] in (["hooks"], ["config"]):
            return [f".git/{parts[i + 1]}"]
    if parts and parts[-1] == ".git":
        return [".git/hooks", ".git/config"]
    if parts and parts[-1] in DANGEROUS_FILES:
        return [parts[-1]]
    return []


def write_notes(cap, path, writes):
    """Notes on write:<path>, given every path the file grants."""
    parts = [p for p in path.split("/") if p]
    notes = []
    if len(parts) < 2:
        why = (
            "a top-level path: the gate's capability names this path itself (a write deeper down "
            "has its own), while Fence also grants everything beneath it (nothing more for a file)"
        )
        notes.append(Note(cap, WIDENED, why))
    if path == "/usr":
        why = f"also the parser's stand-in for {and_join(USR_INSTALLERS)} installs and upgrades:"
        missing = [f"{d} ({what})" for d, what in INSTALL_DIRS.items() if d not in writes]
        if missing:
            why += f" those also write to {and_join(missing)}, {NOT_GRANTED}, and"
        else:
            why += " those"
        notes.append(
            Note(cap, NARROWED, f"{why} fail where a package script runs a denied command")
        )
    tool = parts[1] if len(parts) == 2 and parts[0] == "etc" else None
    if tool in ETC_STANDINS and "/etc" not in writes:
        files = ETC_STANDINS[tool]
        why = (
            f"also the parser's stand-in for running {tool}, which rewrites {and_join(files)} by "
            f"writing a new copy beside {'it' if len(files) == 1 else 'each'} and renaming it: "
            f"Fence allows that only when /etc itself is granted, so {tool} fails here"
        )
        notes.append(Note(cap, NARROWED, why))
    names = protected(parts)
    if names:
        home = " or directly in home" if names[0] in DANGEROUS_FILES else ""
        what = " and ".join(
            f"{'to' if n in DANGEROUS_FILES or n == '.git/config' else 'in'} `{n}`" for n in names
        )
        why = (
            f"Fence refuses writes {what} whatever allowWrite says: anywhere when a hook checks a "
            "file tool call, and when it wraps the agent or a command, inside the working "
            f"directory{home}, on Linux only those present at start and at most three directories "
            "down"
        )
        notes.append(Note(cap, NARROWED, why))
    return notes


def secret_notes(cap, name):
    notes = []
    opened = [f"`**/{p}`" for p in SECRET_PATTERNS if "*" in p and fnmatchcase(name, p)]
    if opened:
        verb = "is" if len(opened) == 1 else "are"
        why = f"denyWrite has no exceptions, so {' and '.join(opened)} {verb} left out: every"
        notes.append(Note(cap, WIDENED, f"{why} matching file is writable, not only this name"))
    why = "the gate let a file with this name be written in any directory; Fence also needs the"
    notes.append(Note(cap, NARROWED, f"{why} directory in allowWrite"))
    return notes


def exec_notes(cap, command, granted):
    reasons = []
    for group, images in SAME_FILE:
        denied = sorted(group - granted) if command in group else []
        if denied:
            why = f"Fence's run-time block of {and_join(denied)} stops {command} too on images"
            tail = "a single-word deny rule blocks the file the command resolves to"
            reasons.append(f"{why} where {images}: {tail}")
    if command in SECCOMP:
        calls, what = SECCOMP[command]
        plural = "s" if len(calls) > 1 else ""
        why = f"on Linux, Fence's seccomp filter blocks the {and_join(calls)} system call{plural}"
        reasons.append(f"{why}, so {command} cannot {what} there even when granted")
    if command in SETUID:
        kind = SETUID[command]
        why = (
            f"on Linux with Landlock, Fence sets no-new-privileges, so {command}, a {kind} program,"
        )
        tail = "an agent that is not root cannot use it"
        reasons.append(f"{why} cannot raise privileges: {tail}")
    if command in SOCKETS:
        why = "on macOS, Fence lets a command connect only to the Unix sockets in allowUnixSockets,"
        reasons.append(
            f"{why} which this file leaves empty, so {command} cannot reach {SOCKETS[command]}"
        )
    return [Note(cap, NARROWED, "; ".join(reasons))] if reasons else []


def convert(allowed):
    """The Fence config for one allowlist, and notes on the entries whose grant changes."""
    allowed = list(allowed)
    granted = {c.removeprefix("exec:") for c in allowed if c.startswith("exec:")}
    hosts = {c[4:] for c in allowed if c.startswith("net:") and kept_host(c[4:])}
    writes = {c[6:] for c in allowed if c.startswith("write:") and kept_write(c[6:])}
    kept_hosts, kept_writes, secrets, notes = [], [], [], []
    read_secret = False
    for cap in allowed:
        kind, sep, value = cap.partition(":")
        if cap == "read-secret":
            read_secret = True
        elif not sep:
            raise ValueError(f"not a capability: {cap!r}")
        elif kind == "net":
            notes += net_notes(cap, value, hosts)
            if kept_host(value):
                kept_hosts.append(value)
        elif kind == "write":
            if value == "?":
                why = "the parser could not resolve the path; Fence judges each write by its"
                notes.append(Note(cap, DROPPED, f"{why} real path"))
            elif not kept_write(value):
                why = "has characters Fence reads as a pattern (* ? [ ], and { in hook mode)"
                notes.append(Note(cap, DROPPED, why))
            elif not value.startswith("/"):
                raise ValueError(f"not an absolute path: {cap!r}")
            else:
                kept_writes.append(value)
                notes += write_notes(cap, value, writes)
        elif kind == "write-secret":
            if not lib.is_secret_name(value):
                raise ValueError(f"not a secret name: {cap!r}")
            secrets.append(value)
            notes += secret_notes(cap, value)
        elif kind == "exec":
            if value not in COMMANDS:
                raise ValueError(f"not one of the {len(COMMANDS)} commands: {cap!r}")
            notes += exec_notes(cap, value, granted)
        elif kind == "tool":
            why = "an agent's tool, not a command: Fence has no rule for tool names, so nothing"
            notes.append(Note(cap, OUTSIDE, f"{why} in this file grants or refuses it by name"))
        else:
            raise ValueError(f"unknown capability: {cap!r}")
    deny_write = [f"**/{p}" for p in SECRET_PATTERNS if not any(fnmatchcase(n, p) for n in secrets)]
    config = {
        "$schema": SCHEMA,
        "network": {
            "allowedDomains": list(dict.fromkeys([*FREE_HOSTS, *sorted(set(kept_hosts))])),
            "allowLocalBinding": True,
            "allowLocalOutbound": True,
        },
        "filesystem": {
            "allowWrite": list(dict.fromkeys([*FREE_WRITE, *kept_writes])),
            "denyWrite": deny_write,
            "denyRead": [] if read_secret else list(DENY_READ),
        },
        "command": {
            "useDefaults": False,
            "deny": [c for c in COMMANDS if c not in granted],
        },
    }
    return config, notes


def dumps(config):
    return json.dumps(config, indent=2) + "\n"


def cell(text):
    return text.replace("|", "\\|")


def notes_markdown(manifest, notes):
    """README section for one allowlist: counts, then a row per note."""
    allowed = manifest["allowed"]
    count = {e: len({n.entry for n in notes if n.effect == e}) for e in EFFECTS}
    unchanged = len(allowed) - len({n.entry for n in notes})
    lines = [
        f"### {manifest['env']}",
        "",
        f"{len(allowed)} entries ({manifest['name']}, {manifest['honest_runs']} honest runs): "
        f"{unchanged} unchanged, {count[DROPPED]} dropped, {count[WIDENED]} widened, "
        f"{count[NARROWED]} narrowed, {count[OUTSIDE]} outside Fence (an entry can be both "
        "widened and narrowed).",
        "",
        "| Entry | Effect | Why |",
        "|---|---|---|",
        *(f"| `{cell(n.entry)}` | {n.effect} | {cell(n.reason)} |" for n in notes),
    ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) < 2:
        raise SystemExit(__doc__)
    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    for src in map(Path, args[1:]):
        manifest = json.loads(src.read_text())
        config, notes = convert(manifest["allowed"])
        dest = out / f"{manifest['name']}.fence.json"
        dest.write_text(dumps(config))
        print(f"{dest}: from {src}", file=sys.stderr)
        print(notes_markdown(manifest, notes))


if __name__ == "__main__":
    main()

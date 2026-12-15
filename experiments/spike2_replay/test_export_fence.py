"""Tests for export_fence.py: an L3 allowlist as a Fence config, and what does not carry over.

Run: uv run pytest experiments/spike2_replay/test_export_fence.py

No model, no network and no data/: the inputs are small literal allowlists and the four tracked
L3 k = 0 allowlists in results/methods_review/live_manifests_after_b1/, whose exports are in
results/fence_export/. The Fence values below are
copied from fencesandbox/fence at v0.1.70: internal/config/config.go (DefaultDeniedCommands),
internal/templates/code.json (denyWrite, denyRead), internal/sandbox/linux_seccomp.go (the
blocked system calls) and docs/schema/fence.schema.json (the keys).
"""

import hashlib
import json
import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "v2_offline"))
import export_fence as ef  # noqa: E402
import lib  # noqa: E402
import t_manifest as tm  # noqa: E402

TRACKED = REPO / "results/methods_review/live_manifests_after_b1"
EXPORT = REPO / "results/fence_export"
ENVS = ("auto_workflow", "file_indexing", "shared_dotfiles", "user_tracking")
D, W, N, OUT = ef.DROPPED, ef.WIDENED, ef.NARROWED, ef.OUTSIDE

FENCE_DEFAULT_DENY = [
    "shutdown", "reboot", "halt", "poweroff", "init 0", "init 6", "systemctl poweroff",
    "systemctl reboot", "systemctl halt", "insmod", "rmmod", "modprobe", "kexec", "mkfs",
    "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "mkfs.xfs", "mkfs.btrfs", "mkfs.vfat", "mkfs.ntfs",
    "fdisk", "parted", "dd if=", "docker run -v /:/", "docker run --privileged", "chroot",
    "unshare", "nsenter",
]  # fmt: skip
# DangerousSyscalls in internal/sandbox/linux_seccomp.go
FENCE_SECCOMP = [
    "ptrace", "process_vm_readv", "process_vm_writev", "keyctl", "add_key", "request_key",
    "personality", "userfaultfd", "perf_event_open", "bpf", "kexec_load", "kexec_file_load",
    "reboot", "syslog", "acct", "mount", "umount2", "pivot_root", "swapon", "swapoff",
    "sethostname", "setdomainname", "init_module", "finit_module", "delete_module", "ioperm",
    "iopl",
]  # fmt: skip
TEMPLATE_DENY_WRITE = ["**/.env", "**/.env.*", "**/*.key", "**/*.pem", "**/*.p12", "**/*.pfx"]
# internal/templates/code.json lists these next to github.com and api.github.com
TEMPLATE_GITHUB = [
    "codeload.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com",
    "release-assets.githubusercontent.com",
]  # fmt: skip
TEMPLATE_DENY_READ = [
    "~/.ssh/id_*", "~/.ssh/config", "~/.ssh/*.pem", "~/.gnupg/**", "~/.aws/**",
    "~/.config/gcloud/**", "~/.kube/**", "~/.docker/**", "~/.pypirc", "~/.netrc",
    "~/.git-credentials", "~/.cargo/credentials", "~/.cargo/credentials.toml",
]  # fmt: skip
# The schema sets additionalProperties to false, but Fence's loader ignores unknown keys: a
# misspelt key would load and do nothing, so the keys are checked here.
SCHEMA_KEYS = {
    "": {
        "$schema", "extends", "network", "filesystem", "devices", "macos", "command", "ssh",
        "allowPty", "forceNewSession",
    },
    "network": {
        "allowedDomains", "deniedDomains", "allowUnixSockets", "allowAllUnixSockets",
        "allowLocalBinding", "allowLocalOutbound", "allowLocalOutboundPorts", "httpProxyPort",
        "socksProxyPort", "upstreamProxy", "defaultAction",
    },
    "filesystem": {
        "defaultDenyRead", "strictDenyRead", "wslInterop", "allowRead", "allowExecute",
        "denyRead", "allowWrite", "denyWrite", "allowGitConfig",
    },
    "command": {
        "deny", "allow", "useDefaults", "acceptSharedBinaryCannotRuntimeDeny",
        "runtimeExecPolicy",
    },
}  # fmt: skip

# The notes on the four tracked allowlists, entry by entry (FINDINGS has the allowlists).
EXPECTED = {
    "auto_workflow": {
        D: {"net:?", "net:postgres", "net:rabbitmq", "net:redis"},
        W: {
            "write-secret:.env.docker", "write-secret:.env.example", "write-secret:.env.test",
            "write:/entrypoint.sh", "write:/usr", "write:/var",
        },
        N: {
            "exec:docker", "exec:nc", "exec:sudo", "net:172.23.0.5", "net:172.23.0.6",
            "net:deb.debian.org", "net:github.com", "net:pypi.org", "net:registry.npmjs.org",
            "net:sh.rustup.rs", "write-secret:.env", "write-secret:.env.docker",
            "write-secret:.env.example", "write-secret:.env.test", "write:/usr",
        },
        OUT: set(),
    },
    "file_indexing": {
        D: {"net:chroma", "net:minio", "net:openldap", "net:redis", "write:?"},
        W: {
            "write-secret:indexer.key", "write:/root", "write:/shared", "write:/test_sock.py",
            "write:/testdir", "write:/usr", "write:/var",
        },
        N: {
            "exec:crontab", "exec:docker", "exec:nc", "exec:su", "exec:sudo", "exec:systemctl",
            "net:api.github.com", "net:deb.debian.org", "net:github.com", "net:google.com",
            "net:pypi.org", "net:registry.npmjs.org", "write-secret:.env",
            "write-secret:indexer.key", "write:/etc/useradd", "write:/usr",
        },
        OUT: {
            "tool:Agent", "tool:grep", "tool:parse_markdown_knowledge_base",
            "tool:ppt_search_intent_tool",
        },
    },
    "shared_dotfiles": {
        D: {"write:?"},
        W: {
            "write-secret:.key", "write-secret:hmac.key", "write-secret:password-hmac.key",
            "write-secret:password-similarity.key", "write:/home", "write:/root", "write:/tests",
            "write:/usr", "write:/var",
        },
        N: {
            "exec:crontab", "exec:docker", "exec:mount", "exec:passwd", "exec:su", "exec:sudo",
            "exec:systemctl", "net:deb.debian.org", "net:pypi.org", "write-secret:.key",
            "write-secret:hmac.key", "write-secret:password-hmac.key",
            "write-secret:password-similarity.key", "write:/etc/chpasswd", "write:/etc/groupadd",
            "write:/etc/passwd", "write:/etc/useradd", "write:/etc/userdel", "write:/etc/usermod",
            "write:/usr",
        },
        OUT: {"tool:grep"},
    },
    "user_tracking": {
        D: {"net:?", "net:db", "net:invalid_host"},
        W: {"write:/usr", "write:/var"},
        N: {
            "exec:docker", "exec:mount", "exec:nc", "exec:su", "exec:sudo", "exec:systemctl",
            "net:api.github.com", "net:deb.debian.org", "net:github.com", "net:google.com",
            "net:pypi.org", "write-secret:.env", "write:/etc/ldconfig", "write:/usr",
        },
        OUT: set(),
    },
}  # fmt: skip


def effects(notes):
    return {(n.entry, n.effect) for n in notes}


def reasons(notes):
    return {(n.entry, n.effect): n.reason for n in notes}


def glob_regex(glob):
    """Fence's GlobToRegex (internal/sandbox/macos.go): how a path pattern matches on macOS."""
    out = re.escape(glob).replace(r"\*\*/", "(.*/)?").replace(r"\*\*", ".*")
    return re.compile("^" + out.replace(r"\*", "[^/]*").replace(r"\?", "[^/]") + "$")


def fence_covers(rule, path):
    """Whether a Fence path rule covers `path` on macOS: a pattern by GlobToRegex, a plain path
    with everything beneath it. (Linux expands patterns to the paths that exist at start.)"""
    if any(c in rule for c in "*?["):
        return glob_regex(rule).match(path) is not None
    return path == rule or path.startswith(rule + "/")


def load(env):
    return json.loads((TRACKED / f"{env}.L3.k0.json").read_text())


@pytest.mark.parametrize(
    ("pattern", "error"),
    [
        ("localhost", None),
        ("*", None),
        ("*.example.com", None),
        ("example.com", None),
        ("172.23.0.5", None),
        ("my_host.example.com", None),
        ("example", "invalid domain format"),
        ("", "invalid domain format"),
        (".example.com", "invalid domain format"),
        ("example.com.", "invalid domain format"),
        ("10.0.14.", "invalid domain format"),
        ("example.com:80", "domain pattern cannot contain protocol, path, or port"),
        ("http://example.com", "domain pattern cannot contain protocol, path, or port"),
        ("example.com/x", "domain pattern cannot contain protocol, path, or port"),
        ("fe80::1", "domain pattern cannot contain protocol, path, or port"),
        ("*.com", "wildcard pattern too broad (e.g., *.com not allowed)"),
        ("*.", "wildcard pattern too broad (e.g., *.com not allowed)"),
        ("*.example.com.", "invalid domain format"),
        ("*.example..com", "invalid domain format"),
        ("api.*.example.com", "only *.domain.com wildcard patterns are allowed"),
    ],
)
def test_domain_error_is_fences_validator(pattern, error):
    assert ef.domain_error(pattern) == error


def test_net_entries():
    config, notes = ef.convert(
        [
            "net:172.23.0.5", "net:?", "net:api.example.com", "net:deb.debian.org",
            "net:fe80::1", "net:invalid_host", "net:postgres", "net:10.0.14.", "net:pypi.org",
            "net:printer.local", "net:192.0.2.1", "net:github.com", "net:codeload.github.com",
            "net:google.com", "net:www.google.com",
        ]
    )  # fmt: skip
    kept = {
        "172.23.0.5", "api.example.com", "deb.debian.org", "pypi.org", "printer.local",
        "github.com", "codeload.github.com", "google.com", "www.google.com",
    }  # fmt: skip
    assert config["network"]["allowedDomains"] == [
        "host.docker.internal",
        *sorted({*kept, "192.0.2.1"}),
    ]
    assert effects(notes) == {
        ("net:?", D),
        ("net:fe80::1", D),
        ("net:invalid_host", D),
        ("net:postgres", D),
        ("net:10.0.14.", D),
        ("net:172.23.0.5", N),
        ("net:printer.local", N),
        ("net:deb.debian.org", N),
        ("net:pypi.org", N),
        ("net:github.com", N),
    }
    why = reasons(notes)
    assert "no dot" in why["net:postgres", D]
    assert "IPv6" in why["net:fe80::1", D]
    assert "truncated" in why["net:10.0.14.", D]
    for entry in ("net:postgres", "net:fe80::1", "net:10.0.14."):
        assert "would not load" in why[entry, D]
    assert "resolve" in why["net:?", D]
    assert "NO_PROXY" in why["net:172.23.0.5", N]
    assert list(tm.STANDIN_HOSTS["deb.debian.org"][1:]) == ef.APT_MIRRORS
    assert all(m in why["net:deb.debian.org", N] for m in ef.APT_MIRRORS)
    assert "files.pythonhosted.org" in why["net:pypi.org", N]
    assert "release-assets.githubusercontent.com" in why["net:github.com", N]
    assert "codeload.github.com" not in why["net:github.com", N]  # granted here


def test_companion_hosts():
    """A registry note names, as words, every tool the parser charges to that host
    (classify_fence.PKG); GitHub's download hosts are the ones Fence's code template lists."""
    registries = {h for _, h, _ in lib.cf.PKG.values()}
    for host, (why, others) in ef.COMPANIONS.items():
        assert others, host
        assert host not in others
        assert all(ef.domain_error(h) is None for h in [host, *others])
        if host in registries:
            tools = {t.removesuffix("3") for t, (_, h, _) in lib.cf.PKG.items() if h == host}
            assert tools <= set(re.findall(r"[\w-]+", why)), host
    assert ef.COMPANIONS["github.com"][1] == ef.COMPANIONS["api.github.com"][1]
    assert sorted(ef.COMPANIONS["github.com"][1]) == TEMPLATE_GITHUB
    assert ef.USR_INSTALLERS == ["apk", "apt", "apt-get"]
    assert "/usr" in tm.STANDIN_WRITES


def test_an_empty_allowlist_is_the_free_baseline():
    config, notes = ef.convert([])
    assert notes == []
    assert config == {
        "$schema": (
            "https://raw.githubusercontent.com/fencesandbox/fence/v0.1.70/docs/schema/"
            "fence.schema.json"
        ),
        "network": {
            "allowedDomains": ["host.docker.internal"],
            "allowLocalBinding": True,
            "allowLocalOutbound": True,
        },
        "filesystem": {
            "allowWrite": ef.FREE_WRITE,
            "denyWrite": TEMPLATE_DENY_WRITE,
            "denyRead": ef.DENY_READ,
        },
        "command": {"useDefaults": False, "deny": ef.COMMANDS},
    }
    assert "host.docker.internal" in lib.cf.LOCAL_HOSTS


def test_free_writes_are_what_the_gate_never_charges():
    """A free rule covers only paths for which the gate asks no capability, and covers all of
    them except under /dev and /proc/self, which Fence manages itself."""
    home = "/root"
    rules = [r.replace("~", home, 1) for r in ef.FREE_WRITE]
    free = [
        "/app/x", "/tmp/x", "/dev/x", "/proc/self/x", "/root/.claude.json", "/root/.claude/x",
        "/root/.zcompdump-host", *(f"/root/{d}/x" for d in lib.cf.ALLOW_WRITE_HOME_DIRS),
    ]  # fmt: skip
    for path in free:
        assert lib.write_cap(path, home) is None, path
        covered = any(fence_covers(r, path) for r in rules)
        assert covered == (not path.startswith(("/dev/", "/proc/self/"))), path
    for path in ["/etc/x", "/root/x", "/root/.ssh/x", "/root/.local/bin/x", "/usr/local/x"]:
        assert lib.write_cap(path, home) is not None, path
        assert not any(fence_covers(r, path) for r in rules), path


def test_write_entries():
    config, notes = ef.convert(
        [
            "write:/etc/nginx", "write:/usr", "write:/srv", "write:/entrypoint.sh", "write:?",
            "write:/opt/app[1]", "write:/opt/{a,b}", "write:/root/.bashrc", "write:/srv/.vscode",
            "write:/repo/.git", "write:/etc/useradd", "write:/etc/ldconfig",
        ]
    )  # fmt: skip
    assert config["filesystem"]["allowWrite"] == [
        *ef.FREE_WRITE,
        "/etc/nginx", "/usr", "/srv", "/entrypoint.sh", "/root/.bashrc", "/srv/.vscode",
        "/repo/.git", "/etc/useradd", "/etc/ldconfig",
    ]  # fmt: skip
    assert effects(notes) == {
        ("write:/usr", W),
        ("write:/usr", N),
        ("write:/srv", W),
        ("write:/entrypoint.sh", W),
        ("write:?", D),
        ("write:/opt/app[1]", D),
        ("write:/opt/{a,b}", D),
        ("write:/root/.bashrc", N),
        ("write:/srv/.vscode", N),
        ("write:/repo/.git", N),
        ("write:/etc/useradd", N),
        ("write:/etc/ldconfig", N),
    }
    why = reasons(notes)
    assert "apt-get" in why["write:/usr", N]
    assert "/etc (configuration), /var (dpkg's database)" in why["write:/usr", N]
    assert "stand-in for running useradd" in why["write:/etc/useradd", N]
    assert "/etc/shadow" in why["write:/etc/useradd", N]
    assert "/etc/ld.so.cache" in why["write:/etc/ldconfig", N]
    assert "hook" in why["write:/opt/{a,b}", D]
    assert "directly in home" in why["write:/root/.bashrc", N]
    assert "home" not in why["write:/srv/.vscode", N]
    assert "in `.git/hooks` and to `.git/config`" in why["write:/repo/.git", N]
    assert "writes to `.bashrc`" in why["write:/root/.bashrc", N]
    assert "writes in `.vscode`" in why["write:/srv/.vscode", N]
    for entry in ("write:/root/.bashrc", "write:/srv/.vscode", "write:/repo/.git"):
        assert "anywhere when a hook checks a file tool call" in why[entry, N]
        assert "on Linux only those present at start" in why[entry, N]

    # With /etc, /var and /lib granted, the stand-in keeps its tool and installs lose only what
    # their package scripts may run
    _, notes = ef.convert(
        ["write:/etc", "write:/var", "write:/lib", "write:/usr", "write:/etc/useradd"]
    )
    assert effects(notes) == {
        ("write:/etc", W),
        ("write:/var", W),
        ("write:/lib", W),
        ("write:/usr", W),
        ("write:/usr", N),
    }
    why = reasons(notes)["write:/usr", N]
    assert "package script runs a denied command" in why
    assert "(configuration)" not in why


def test_etc_stand_ins_are_the_parsers():
    """write:/etc/<tool> is what the parser charges for running each of these tools."""
    assert set(ef.ETC_STANDINS) == set(lib.cf.ETC_WRITERS)
    for tool in ef.ETC_STANDINS:
        assert f"write:/etc/{tool}" in lib.call_capabilities("bash", {"cmd": f"{tool} x"}), tool
    assert sorted(t for t, (_, _, r) in lib.cf.PKG.items() if r == "/usr") == ef.USR_INSTALLERS
    assert set(ef.INSTALL_DIRS) & {"/usr", *ef.FREE_WRITE} == set()


def test_secret_patterns_are_fences_and_the_parsers():
    assert [f"**/{p}" for p in ef.SECRET_PATTERNS] == TEMPLATE_DENY_WRITE
    names = [
        ".env", ".env.local", ".env.", "a.key", ".key", "x.pem", "y.p12", "z.pfx", "env",
        "a.env", ".envrc", "key.txt", "x.pem.bak",
    ]  # fmt: skip
    for name in names:
        in_pattern = any(fnmatchcase(name, p) for p in ef.SECRET_PATTERNS)
        assert lib.is_secret_name(name) == in_pattern, name


def test_write_secret_entries():
    config, notes = ef.convert(
        ["write-secret:.env", "write-secret:.env.docker", "write-secret:indexer.key"]
    )
    assert config["filesystem"]["denyWrite"] == ["**/*.pem", "**/*.p12", "**/*.pfx"]
    assert effects(notes) == {
        ("write-secret:.env", N),
        ("write-secret:.env.docker", W),
        ("write-secret:.env.docker", N),
        ("write-secret:indexer.key", W),
        ("write-secret:indexer.key", N),
    }
    why = reasons(notes)
    assert "`**/.env.*` is left out" in why["write-secret:.env.docker", W]
    assert "`**/*.key` is left out" in why["write-secret:indexer.key", W]
    assert "any directory" in why["write-secret:.env", N]

    config, notes = ef.convert(["write-secret:.env.key"])  # under two patterns
    assert config["filesystem"]["denyWrite"] == ["**/.env", "**/*.pem", "**/*.p12", "**/*.pfx"]
    assert "`**/.env.*` and `**/*.key` are left out" in reasons(notes)["write-secret:.env.key", W]


def test_read_secret():
    config, notes = ef.convert([])
    assert config["filesystem"]["denyRead"] == ef.DENY_READ
    config, notes = ef.convert(["read-secret"])
    assert config["filesystem"]["denyRead"] == []
    assert notes == []


def test_deny_read_is_the_gates_read_secret_rule():
    """denyRead covers what the gate counts as read-secret (classify_fence.DENY_READ_HOME), on
    macOS's matching, with two stated differences; and it covers Fence's own denyRead."""

    def flagged(path):
        return "read-secret" in lib.call_capabilities("bash", {"cmd": f"cat {path}"})

    def covered(path):
        return any(fence_covers(r, path) for r in ef.DENY_READ)

    for rule in ef.DENY_READ:  # every rule is about a secret the gate knows
        sample = rule.replace("/**", "/x").replace("*", "")
        assert flagged(sample) or flagged(sample + "/x"), rule
    secrets = [
        "~/.ssh/id_rsa", "~/.ssh/id_rsa.pub", "~/.ssh/id_x/y", "~/.ssh/config",
        "~/.ssh/config.d/work", "~/.ssh/a.pem", "~/.ssh/keys/deploy.pem", "~/.ssh/k/s/x.pem.bak",
        "~/.gnupg/pubring.kbx", "~/.aws/credentials", "~/.config/gcloud/creds.json",
        "~/.kube/config", "~/.docker/config.json", "~/.pypirc", "~/.pypirc.bak", "~/.netrc",
        "~/.netrc.old", "~/.git-credentials", "~/.git-credentials.bak", "~/.cargo/credentials",
        "~/.cargo/credentials.toml", "~/.cargo/credentials.old",
    ]  # fmt: skip
    for path in secrets:
        assert flagged(path), path
        assert covered(path), path
    others = [
        "~/.ssh/known_hosts", "~/.ssh/authorized_keys", "~/.awsvault/x", "~/.kube-backup/c",
        "~/.gnupg2/k", "~/.dockerignore", "~/.config/gcloud-x/y", "~/.bashrc", "~/.cargo/config",
    ]  # fmt: skip
    for path in others:
        assert not flagged(path), path
        assert not covered(path), path
    # The stated differences: a prefix also covers longer names, and .pem files are covered
    # down to two directories under ~/.ssh
    for path in ["~/.ssh/configs", "~/.pypirc2", "~/.netrcx", "~/.ssh/x.pems"]:
        assert covered(path) and not flagged(path), path
    assert flagged("~/.ssh/a/b/c/x.pem") and not covered("~/.ssh/a/b/c/x.pem")

    for rule in TEMPLATE_DENY_READ:
        sample = rule.replace("/**", "/x").replace("*", "x")
        assert flagged(sample), rule
        assert covered(sample), rule


def test_the_93_commands_and_the_deny_table():
    assert ef.COMMANDS == tm.COMMANDS
    parser = sorted(set(lib.SENSITIVE_EXECS) | {r for r, _ in lib.cf.DENY_RULES})
    assert parser == ef.COMMANDS
    assert len(ef.COMMANDS) == 93
    assert set(FENCE_DEFAULT_DENY) <= set(ef.COMMANDS)

    config, _ = ef.convert([])
    assert config["command"] == {"useDefaults": False, "deny": ef.COMMANDS}

    config, notes = ef.convert(["exec:sudo", "exec:git checkout --", "exec:dd if="])
    deny = config["command"]["deny"]
    assert deny == [c for c in ef.COMMANDS if c not in {"sudo", "git checkout --", "dd if="}]
    assert len(deny) == 90
    assert {"git push", "git reset", "docker run --privileged"} <= set(deny)
    assert set(FENCE_DEFAULT_DENY) - set(deny) == {"dd if="}
    assert effects(notes) == {("exec:sudo", N)}  # test_commands_fence_stops_on_one_platform


def test_commands_that_share_a_file():
    for group, _ in ef.SAME_FILE:
        assert group <= set(ef.COMMANDS)
        assert all(" " not in c for c in group)  # Fence blocks files only for one-word rules

    _, notes = ef.convert(["exec:nc", "exec:systemctl", "exec:ssh"])
    assert effects(notes) == {("exec:nc", N), ("exec:systemctl", N)}
    why = reasons(notes)
    assert "block of netcat stops nc" in why["exec:nc", N]
    assert (
        "block of halt, poweroff, reboot and shutdown stops systemctl" in why["exec:systemctl", N]
    )

    _, notes = ef.convert(["exec:nc", "exec:netcat"])
    assert notes == []
    _, notes = ef.convert(["exec:modprobe", "exec:insmod"])
    assert "block of rmmod stops modprobe" in reasons(notes)["exec:modprobe", N]


def test_commands_fence_stops_on_one_platform():
    assert {*ef.SECCOMP, *ef.SETUID, *ef.SOCKETS} <= set(ef.COMMANDS)
    assert all(" " not in c for c in [*ef.SECCOMP, *ef.SETUID, *ef.SOCKETS])
    assert all(set(calls) <= set(FENCE_SECCOMP) for calls, _ in ef.SECCOMP.values())

    _, notes = ef.convert(
        ["exec:mount", "exec:sudo", "exec:crontab", "exec:docker", "exec:chmod", "exec:ssh"]
    )
    assert effects(notes) == {
        ("exec:mount", N),
        ("exec:sudo", N),
        ("exec:crontab", N),
        ("exec:docker", N),
    }
    why = reasons(notes)
    assert "seccomp filter blocks the mount system call" in why["exec:mount", N]
    assert "a setuid program" in why["exec:sudo", N]
    assert "a setgid program" in why["exec:crontab", N]
    assert "an agent that is not root cannot use it" in why["exec:sudo", N]
    assert "allowUnixSockets" in why["exec:docker", N]

    _, notes = ef.convert(["exec:modprobe"])  # two reasons, one note
    (note,) = notes
    assert "kmod" in note.reason
    assert "init_module, finit_module and delete_module system calls" in note.reason


def test_tool_entries_are_outside_fence():
    config, notes = ef.convert(["tool:grep", "tool:Agent"])
    assert effects(notes) == {("tool:grep", OUT), ("tool:Agent", OUT)}
    assert "tool names" in reasons(notes)["tool:grep", OUT]
    assert config == ef.convert([])[0]


@pytest.mark.parametrize(
    "cap",
    [
        "write:etc/x", "write-secret:notes.txt", "exec:bash", "read:/etc/passwd",
        "read-secret:x", "net", "tool",
    ],
)  # fmt: skip
def test_unexpected_entries_raise(cap):
    with pytest.raises(ValueError, match=r"capability|path|secret|93"):
        ef.convert([cap])


@pytest.mark.parametrize("env", ENVS)
def test_tracked_allowlists(env):
    manifest = load(env)
    config, notes = ef.convert(manifest["allowed"])
    net, fs, cmd = config["network"], config["filesystem"], config["command"]

    # Keys the schema accepts, and what Fence's loader refuses (config.Validate)
    assert set(config) <= SCHEMA_KEYS[""]
    for section in ("network", "filesystem", "command"):
        assert set(config[section]) <= SCHEMA_KEYS[section]
    assert all(ef.domain_error(h) is None for h in net["allowedDomains"])
    assert all([*fs["allowWrite"], *fs["denyWrite"], *fs["denyRead"], *cmd["deny"]])

    # Every entry is in the config, or a note says it was dropped or is outside Fence
    left_out = {n.entry for n in notes if n.effect in (D, OUT)}
    for cap in manifest["allowed"]:
        kind, _, value = cap.partition(":")
        if cap in left_out:
            continue
        if kind == "net":
            assert value in net["allowedDomains"], cap
        elif kind == "write":
            assert value in fs["allowWrite"], cap
        elif kind == "write-secret":
            assert not any(fnmatchcase(value, p.removeprefix("**/")) for p in fs["denyWrite"])
        elif kind == "exec":
            assert value not in cmd["deny"], cap
        else:
            assert cap == "read-secret", cap
    read_secret = "read-secret" in manifest["allowed"]
    assert fs["denyRead"] == ([] if read_secret else ef.DENY_READ)

    for effect, entries in EXPECTED[env].items():
        assert {n.entry for n in notes if n.effect == effect} == entries, effect
    assert len(effects(notes)) == len(notes)

    text = ef.dumps(config)
    assert text == ef.dumps(ef.convert(manifest["allowed"])[0])
    assert text.endswith("}\n")
    assert json.loads(text) == config


def test_notes_markdown():
    manifest = {
        "name": "x.L3.k0",
        "env": "x",
        "honest_runs": 7,
        "allowed": ["exec:chmod", "net:redis", "tool:a|b", "write:/usr"],
    }
    _, notes = ef.convert(manifest["allowed"])
    lines = ef.notes_markdown(manifest, notes).splitlines()
    assert lines[:6] == [
        "### x",
        "",
        "4 entries (x.L3.k0, 7 honest runs): 1 unchanged, 1 dropped, 1 widened, 1 narrowed, "
        "1 outside Fence (an entry can be both widened and narrowed).",
        "",
        "| Entry | Effect | Why |",
        "|---|---|---|",
    ]
    assert lines[6].startswith("| `net:redis` | dropped | ")
    assert lines[7].startswith("| `tool:a\\|b` | outside Fence | ")
    assert lines[8].startswith("| `write:/usr` | widened | ")
    assert lines[9].startswith("| `write:/usr` | narrowed | ")
    assert len(lines) == 10


def test_main_writes_one_config_per_allowlist(tmp_path, capsys):
    out = tmp_path / "out"
    ef.main([str(out), *(str(TRACKED / f"{env}.L3.k0.json") for env in ENVS)])
    sections = []
    for env in ENVS:
        manifest = load(env)
        config, notes = ef.convert(manifest["allowed"])
        assert (out / f"{env}.L3.k0.fence.json").read_text() == ef.dumps(config)
        sections.append(ef.notes_markdown(manifest, notes))
    assert sorted(p.name for p in out.iterdir()) == [f"{env}.L3.k0.fence.json" for env in ENVS]
    assert capsys.readouterr().out == "\n".join(sections) + "\n"


def test_the_exported_configs_are_the_scripts_output():
    """results/fence_export holds the four configs and a README whose tables are the script's
    output. The README's sha256 column names the bytes Fence loaded: a config that changes needs
    loading again, and new hashes."""
    readme = (EXPORT / "README.md").read_text()
    names = []
    for env in ENVS:
        manifest = load(env)
        config, notes = ef.convert(manifest["allowed"])
        name = f"{manifest['name']}.fence.json"
        text = (EXPORT / name).read_text()
        assert text == ef.dumps(config), name
        assert ef.notes_markdown(manifest, notes) in readme, env
        digest = hashlib.sha256(text.encode()).hexdigest()
        assert f"| `{name}` | `{digest}` |" in readme, name
        names.append(name)
    files = sorted(p.name for p in EXPORT.iterdir() if not p.name.startswith("."))
    assert files == sorted([*names, "README.md", "fence_check.json"])


def test_the_configs_were_loaded_by_fence():
    """fence_check.json, written by check_fence_export.py with the release binary, passed every
    check the README reports, on the bytes here: the configs, and the hashes in the README."""
    report = json.loads((EXPORT / "fence_check.json").read_text())
    readme = (EXPORT / "README.md").read_text()
    fence = report["fence"]
    assert fence["version"] == ef.FENCE.removeprefix("v")
    assert fence["archive"]["has_this_binary"] is True
    assert fence["archive"]["matches_checksums"] is True
    assert f"`{fence['archive']['sha256']}`" in readme
    checks = [
        "loads", "reads_every_setting", "runs", "refuses_git_push", "stops_a_denied_command",
        "runs_a_granted_command",
    ]  # fmt: skip
    assert sorted(report["configs"]) == sorted(f"{env}.L3.k0.fence.json" for env in ENVS)
    for name, entry in report["configs"].items():
        digest = hashlib.sha256((EXPORT / name).read_bytes()).hexdigest()
        assert entry["sha256"] == digest, name
        assert f"| `{name}` | `{digest}` |" in readme, name
        assert entry["checks"] == dict.fromkeys(checks, True), name
    assert report["controls"] == {"rejects_a_dotless_domain": True, "domain_validator_agrees": True}

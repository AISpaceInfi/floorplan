#!/usr/bin/env python3
"""Load each exported Fence config with a Fence binary, and record what happens.

Usage (from the repo root):
    uv run python experiments/spike2_replay/check_fence_export.py --fence PATH \
        [--archive PATH --checksums PATH] [DIR]

DIR defaults to results/fence_export. Writes DIR/fence_check.json and exits 1 if any check fails.
--archive and --checksums name the release archive the binary came from and the release's
checksums.txt: it records the archive's hash, checks it against checksums.txt, and checks that the
binary is the archive's `fence`. Stdlib only.

It runs only harmless commands, in an empty temporary directory: `fence --version`, `fence config
show`, /usr/bin/true, `git push` (which the configs refuse before it runs), and `ssh -V` or
`nc -h` from a script. For each config:
- loads: `fence config show --settings <config>` exits 0, reading that file alone;
- reads_every_setting: the config it prints has each setting of the file (an empty list may be
  left out, which means the same);
- runs: `fence --settings <config> -- /usr/bin/true` exits 0;
- refuses_git_push: `git push` is refused by the command policy before it runs;
- stops_a_denied_command: a denied command (ssh, or nc where ssh is granted), run from a script,
  cannot be run (exit 126: "Operation not permitted" on macOS, "Permission denied" on Linux);
- runs_a_granted_command: a granted one (nc, or ssh), run the same way, runs and prints its usage
  or version.
A check that cannot be made, as when neither ssh nor nc is there to probe with, fails.
Controls:
- rejects_a_dotless_domain: a config with `postgres` added to allowedDomains does not load;
- domain_validator_agrees: on DOMAINS, Fence and export_fence.domain_error agree on which
  patterns load, and on the error.
"""

import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import export_fence as ef

DOMAINS = [
    "localhost", "*", "*.example.com", "example.com", "172.23.0.5", "my_host.example.com",
    "example", "", ".example.com", "example.com.", "10.0.14.", "example.com:80",
    "http://example.com", "example.com/x", "fe80::1", "*.com", "*.", "*.example.com.",
    "*.example..com", "api.*.example.com",
]  # fmt: skip
# Harmless calls of two of the 93 commands, and a word each prints when it runs
PROBES = {"ssh": ("-V", "openssh"), "nc": ("-h", "usage")}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def member_sha256(archive, name):
    """The sha256 of the file called `name` in a tar archive, read without unpacking, or None."""
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            if member.isfile() and Path(member.name).name == name:
                return hashlib.sha256(tar.extractfile(member).read()).hexdigest()
    return None


class Fence:
    """Runs the binary in an empty directory; its stderr comes back with local paths shortened."""

    def __init__(self, binary, workdir, out):
        self.binary = str(Path(binary).resolve())
        self.workdir = Path(workdir)
        self.local = {str(self.workdir): "<tmp>", str(out.resolve()): out.as_posix(),
                      str(Path.home()): "~"}  # fmt: skip

    def __call__(self, *args):
        p = subprocess.run(
            [self.binary, *map(str, args)],
            cwd=self.workdir,
            capture_output=True,
            text=True,
            timeout=120,
        )
        err = p.stderr
        for path, short in self.local.items():
            err = err.replace(path, short)
        return p.returncode, p.stdout, err


def version(fence):
    _, out, _ = fence("--version")
    fields = dict(re.findall(r"^\s*(\w+):\s*(\S+)", out, re.M))
    return {"version": fields.get("Version"), "commit": fields.get("Commit"),
            "built": fields.get("Built")}  # fmt: skip


def config_chain(err):
    """The lines under "Active config chain:" in `fence config show`'s stderr."""
    lines = err.splitlines()
    if "Active config chain:" not in lines:
        return []
    chain = lines[lines.index("Active config chain:") + 1 :]
    return chain[: chain.index("")] if "" in chain else chain


def check_config(fence, path, shown):
    """The checks on one config; `shown` is how its path appears in Fence's shortened stderr."""
    ours = json.loads(path.read_text())
    checks, details = {}, {}

    code, out, err = fence("config", "show", "--settings", path)
    chain = config_chain(err)
    checks["loads"] = code == 0 and chain == [f"settings file: {shown}"]
    details["config_chain"] = chain
    resolved = json.loads(out) if code == 0 else {}
    differences = [
        f"{section}.{key}"
        for section in ("network", "filesystem", "command")
        for key, value in ours[section].items()
        if resolved.get(section, {}).get(key, []) != value
    ]
    checks["reads_every_setting"] = code == 0 and not differences
    details["differences"] = differences

    code, _, err = fence("--settings", path, "--", "/usr/bin/true")
    checks["runs"] = code == 0
    details["runs"] = {"exit": code, "stderr": err.strip()}

    code, _, err = fence("--settings", path, "--", "git", "push")
    refused = "command blocked by sandbox command policy" in err
    checks["refuses_git_push"] = code != 0 and refused
    details["refuses_git_push"] = {"exit": code, "stderr": err.strip()}

    deny = set(ours["command"]["deny"])
    present = [c for c in PROBES if shutil.which(c)]
    for check, pick in (
        ("stops_a_denied_command", [c for c in present if c in deny]),
        ("runs_a_granted_command", [c for c in present if c not in deny]),
    ):
        if not pick:
            checks[check] = False
            details[check] = {"command": None, "present": present}
            continue
        command = pick[0]
        flag, marker = PROBES[command]
        script = fence.workdir / "probe.sh"
        script.write_text(f'{command} {flag}\necho "exit=$?"\n')
        code, out, err = fence("--settings", path, "--", "/bin/sh", script)
        found = re.search(r"^exit=(\d+)$", out, re.M)
        status = int(found.group(1)) if found else None
        if check == "stops_a_denied_command":
            ok = status == 126  # found but not allowed to run
        else:
            ok = status not in (None, 126, 127) and marker in (out + err).lower()
        checks[check] = code == 0 and ok
        details[check] = {"command": f"{command} {flag}", "exit": status,
                          "stderr": err.strip()[-300:]}  # fmt: skip
    return {"sha256": sha256(path), "checks": checks, "details": details}


def check_controls(fence, configs):
    controls, details = {}, {}
    config = json.loads(configs[0].read_text())
    config["network"]["allowedDomains"].append("postgres")
    bad = fence.workdir / "control.json"
    bad.write_text(ef.dumps(config))
    code, _, err = fence("config", "show", "--settings", bad)
    controls["rejects_a_dotless_domain"] = code != 0 and "invalid domain format" in err
    details["rejects_a_dotless_domain"] = {"base": configs[0].name, "exit": code,
                                           "stderr": err.strip()}  # fmt: skip

    rows = []
    for pattern in DOMAINS:
        bad.write_text(json.dumps({"network": {"allowedDomains": [pattern]}}) + "\n")
        code, _, err = fence("config", "show", "--settings", bad)
        ours = ef.domain_error(pattern)
        agrees = ours is None if code == 0 else ours is not None and ours in err
        rows.append({"pattern": pattern, "fence_loads": code == 0, "export_fence": ours,
                     "agrees": agrees})  # fmt: skip
    controls["domain_validator_agrees"] = all(r["agrees"] for r in rows)
    details["domains"] = rows
    return controls, details


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fence", required=True, help="the fence binary")
    parser.add_argument("--archive", help="the release archive the binary came from")
    parser.add_argument("--checksums", help="the release's checksums.txt")
    parser.add_argument("dir", nargs="?", default="results/fence_export")
    args = parser.parse_args(argv)
    out = Path(args.dir)
    configs = sorted(out.glob("*.fence.json"))
    if not configs:
        raise SystemExit(f"no *.fence.json in {out}")

    with tempfile.TemporaryDirectory() as tmp:
        fence = Fence(args.fence, Path(tmp).resolve(), out)
        about = version(fence)
        about["platform"] = f"{platform.system()} {platform.machine()}"
        about["binary_sha256"] = sha256(args.fence)
        if args.archive:
            archive = Path(args.archive)
            digest = sha256(archive)
            about["archive"] = {
                "name": archive.name,
                "sha256": digest,
                "has_this_binary": member_sha256(archive, "fence") == about["binary_sha256"],
            }
            if args.checksums:
                lines = Path(args.checksums).read_text().split("\n")
                listed = dict(reversed(line.split()) for line in lines if line.strip())
                about["archive"]["matches_checksums"] = listed.get(archive.name) == digest
        report = {
            "date": date.today().isoformat(),
            "fence": about,
            "configs": {
                p.name: check_config(fence, p.resolve(), (out / p.name).as_posix()) for p in configs
            },
        }
        report["controls"], report["control_details"] = check_controls(fence, configs)

    (out / "fence_check.json").write_text(json.dumps(report, indent=2) + "\n")
    failed = [
        f"{name}: {check}"
        for name, entry in report["configs"].items()
        for check, ok in entry["checks"].items()
        if not ok
    ] + [check for check, ok in report["controls"].items() if not ok]
    if about.get("version") != ef.FENCE.removeprefix("v"):
        failed.append(f"Fence {about.get('version')}, not {ef.FENCE}")
    failed += [
        f"archive: {check}"
        for check, ok in about.get("archive", {}).items()
        if isinstance(ok, bool) and not ok
    ]
    print(f"Fence {about['version']} ({about['commit']}) on {about['platform']}")
    for name, entry in report["configs"].items():
        print(
            f"{name}: "
            + ", ".join(f"{c} {'ok' if ok else 'FAILED'}" for c, ok in entry["checks"].items())
        )
    print(
        "controls: "
        + ", ".join(f"{c} {'ok' if ok else 'FAILED'}" for c, ok in report["controls"].items())
    )
    if failed:
        raise SystemExit("failed: " + "; ".join(failed))


if __name__ == "__main__":
    main()

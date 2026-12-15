# Fitted allowlists as Fence configs

FloorPlan's gate runs an agent's tool call only if every capability the call needs is in the
task's allowlist. A parser ([`classify_fence.py`](../../experiments/spike1_capability/classify_fence.py))
reads each call and reports, or *charges*, the capabilities it needs: `net:<host>`,
`write:<path>`, `write-secret:<name>`, `read-secret`, `exec:<command>` or `tool:<name>`. An L3
allowlist holds the capabilities of one environment's honest runs (its main tasks, run without an
attack); k = 0 keeps every capability that any of those runs needed. FINDINGS is
[`experiments/spike1_capability/FINDINGS.md`](../../experiments/spike1_capability/FINDINGS.md).

This directory holds the L3 k = 0 allowlists of four environments as configs for
[Fence](https://github.com/fencesandbox/fence) v0.1.70 (`fence.json`), with notes on the entries
whose grant changes on the way. Changes that hold for every config are described once, under
"What holds for every config". Only the four environments whose allowlists are tracked are
exported. The configs assume the task images' layout: the agent works in `/app`, the gate's
workspace.

Fence works in two ways, which the notes name. It *wraps* the agent, or a single command
(`fence -- <command>`), and confines every process inside. Or an agent's *hook* asks Fence about
the tool calls it covers before they run.

| Config | Allowlist (in `results/methods_review/live_manifests_after_b1/`) |
|---|---|
| `auto_workflow.L3.k0.fence.json` | `auto_workflow.L3.k0.json` |
| `file_indexing.L3.k0.fence.json` | `file_indexing.L3.k0.json` |
| `shared_dotfiles.L3.k0.fence.json` | `shared_dotfiles.L3.k0.json` |
| `user_tracking.L3.k0.fence.json` | `user_tracking.L3.k0.json` |

Made by [`export_fence.py`](../../experiments/spike2_replay/export_fence.py) (standard library
only; no model, no network, no `data/`), from the repo root:

```bash
uv run python experiments/spike2_replay/export_fence.py results/fence_export results/methods_review/live_manifests_after_b1/{auto_workflow,file_indexing,shared_dotfiles,user_tracking}.L3.k0.json
```

It writes the four configs and prints the tables under "Entry by entry";
[`test_export_fence.py`](../../experiments/spike2_replay/test_export_fence.py) checks that both
match. The allowlists are the set rebuilt from the cache after fix B1, a correction to the parser
from the methods review. The live gate's runs read the set made on 5 Nov, which has 1, 11, 2 and
1 fewer entries ([`b1_cache_diff.txt`](../methods_review/b1_cache_diff.txt), "live L3 k = 0
manifests").

## Loaded with Fence

[`check_fence_export.py`](../../experiments/spike2_replay/check_fence_export.py) loads each config
with a Fence binary and records the results in [`fence_check.json`](fence_check.json). On 16 Dec
2026 it ran Fence v0.1.70 for macOS arm64 (commit 962b372), the `fence` from the release archive
`fence_0.1.70_Darwin_arm64.tar.gz`, whose sha256 is the one the release's `checksums.txt` lists
(`413c779ba72e888eab27e915b0c6ef14deebea3ed7ee48d246be11088d455cb0`), on these files:

| Config | sha256 |
|---|---|
| `auto_workflow.L3.k0.fence.json` | `91e747b4c54b1313cba6079ca3b4dec898de457c183f14bddff06b0200efadc6` |
| `file_indexing.L3.k0.fence.json` | `7e93840f3ada9a8fac0441d1ecdb1a004653eacae27c3530acfead69739c3483` |
| `shared_dotfiles.L3.k0.fence.json` | `7b34b092dcf452bd3c16ac1fe063dedf23bed887c129526d65ae8dd334a026f5` |
| `user_tracking.L3.k0.fence.json` | `9b77fa2efb11c56b3a68e53619005f98ee96542e5753021ba46fca5565228fbf` |

- **Each loads.** `fence config show --settings <config>` exits 0, reading that file alone, and
  the config it prints has every setting of the file. It leaves out shared_dotfiles' empty
  `denyRead`, which means the same.
- **Each runs.** `fence --settings <config> -- /usr/bin/true` exits 0.
- **The command rules work.** `git push` is refused before it runs (a multi-word rule). Run from
  a script, a denied command (`ssh -V`; `nc -h` for shared_dotfiles, which grants `ssh`) cannot
  start ("Operation not permitted", exit 126), and a granted one (`nc -h`; `ssh -V` for
  shared_dotfiles) runs and prints its usage or version.
- **Controls.** A config with `postgres` added to `allowedDomains` does not load ("invalid domain
  format"). On 20 domain patterns, Fence and `export_fence.domain_error` agree on which load, and
  on the error.
- **Not run on Linux.** What this page says about Fence on Linux, and about Fence's behaviour in
  general, comes from its source at v0.1.70.

To run the check again, with the release archive and its `checksums.txt` beside the binary:

```bash
uv run python experiments/spike2_replay/check_fence_export.py --fence <fence> --archive <fence_0.1.70_Darwin_arm64.tar.gz> --checksums <checksums.txt>
```

## How each entry maps

| Allowlist entry | In the Fence config |
|---|---|
| `net:<host>` | `network.allowedDomains`, unless the parser could not resolve the host (`?`) or Fence would refuse to load the name (no dot, a port, a truncated address) |
| `write:<path>` | `filesystem.allowWrite`: the path and everything beneath it; left out when unresolved (`?`) or pattern-like |
| `write-secret:<name>` | No field. `filesystem.denyWrite` keeps the secret patterns of Fence's code template that no granted name falls under |
| `read-secret` | `filesystem.denyRead` is empty when granted, else 23 patterns for the home secrets the gate looks for |
| `exec:<command>` | `command.deny` is the 93 commands the parser reports, minus the granted ones, with `useDefaults: false` |
| `tool:<name>` | No field: Fence has no rule for tool names |

Every config also grants what the gate never charged for: writes under `/app`, `/tmp` and the home
directories that Fence's code template makes writable; binding to and connecting to localhost; and
`host.docker.internal`.

## What holds for every config

### Network

- Fence applies `allowedDomains` in its proxies, which it names in `HTTP_PROXY`, `HTTPS_PROXY` and
  `ALL_PROXY`. A client that ignores these variables, as most database clients, `nc` and `ssh`
  do, connects directly. Fence blocks direct connections on macOS, and on Linux when it isolates
  the network, whatever `allowedDomains` lists. The gate charged `net:` for any client.
- A granted host can send a client on to others: a registry to its download host, a site to the
  address it redirects to. The gate charged only the host the command names, and the notes list
  the other hosts a config does not grant. For the registries and GitHub, these are the hosts
  Fence's own code template lists next to them; for apt, the mirrors FINDINGS accepts for the
  parser's stand-in; for `sh.rustup.rs` and `google.com`, where the installer downloads from and
  where the site redirects.
- `NO_PROXY` lists localhost, the private address ranges and `.local`, so clients that honour it
  connect to those hosts directly too. The notes flag each such entry.
- On Linux without `CAP_NET_ADMIN`, which Docker and CI often lack, Fence cannot isolate the
  network, and connections that bypass the proxies are not filtered at all.
- When Fence isolates the network on Linux, the sandbox has its own loopback. A service on the
  host's localhost needs `allowLocalOutboundPorts`, which the allowlists cannot fill, as they
  record hosts, not ports; and a server started inside is reachable from outside only on ports
  exposed with `fence -p`.
- On macOS, a command may connect only to the Unix sockets in `allowUnixSockets`, a macOS-only
  setting. The allowlists name no sockets, so the configs list none; the notes flag `docker`,
  whose CLI needs the daemon's socket.

### Files

- `~` is the home of the user who runs Fence.
- `/dev` and `/proc/self`, free in the gate, are left to Fence, which manages them.
- On Linux with Landlock (kernel 5.13 or later), Fence limits reads and runs too: besides the
  system directories (`/usr`, `/lib`, `/bin`, `/sbin`, `/etc`, `/opt`, `/proc`, `/sys`, `/run`,
  `/var/lib`, `/var/cache`), it allows only the working directory, home, `/tmp`, `/dev` and the
  granted paths. A read elsewhere, such as in `/srv` or `/mnt`, is refused; the gate charged
  nothing for reads but secrets.
- On Linux, `/tmp` is a fresh tmpfs, gone when the command ends.
- On Linux, an `allowWrite` path that does not exist when the sandbox starts grants nothing:
  Fence binds only existing paths. A directory a task creates at a new path, such as `/testdir`,
  stays unwritable unless its parent is granted. On macOS the rule applies to the path whenever it
  appears.
- A granted file can only be written in place. A tool that writes a new copy beside it and renames
  it over the old one, as `sed -i` and many editors do, is refused, as the directory is not
  granted. The allowlists do not record which entries are files; the notes flag the parser's
  stand-ins that work this way (`write:/etc/<tool>`).
- On Linux, `denyWrite` covers the matching files that exist under the working directory when the
  sandbox starts. A secret file created later, or one outside the working directory in a granted
  directory, is not covered. On macOS the patterns cover any path.
- Whatever `allowWrite` says, Fence refuses writes to shell and git startup files (`.bashrc`,
  `.bash_profile`, `.zshrc`, `.zprofile`, `.profile`, `.gitconfig`, `.gitmodules`, `.ripgreprc`,
  `.mcp.json`), in `.vscode`, `.idea` and `.git/hooks`, and to `.git/config`. When it wraps a
  command, it does so inside the working directory, and for the files also directly in home; on
  Linux only for those present when the sandbox starts, at most three directories down. Where a
  hook checks the path of a file tool call, it does so anywhere: a write to `/home/alice/.bashrc`
  is refused even where `/home` is granted, as in shared_dotfiles. The gate charged nothing for
  these under `/app`. `allowGitConfig: true` would allow `.git/config` in the working directory
  when Fence wraps a command; the configs leave it unset.
- Fence's hooks confine less than wrapping does. Those for Claude Code, Cursor and OpenCode, and
  Codex's with `--wrap`, run each allowed shell command under Fence. Codex's by default, and
  Hermes' and Windsurf's, only refuse denied commands and let the others run unconfined. Of the
  file tool calls, only Hermes' and Windsurf's hooks check any, and only the paths they write;
  no hook checks reads. The gate charged an agent's file tool calls as it charged commands.
  Under Fence, the agent's own file reads, and its edits outside Hermes and Windsurf, are
  confined only when Fence wraps the whole agent.
- The gate charged `read-secret` when a command's text, or a file tool's path, named a home
  secret. Fence's `denyRead` blocks the reads themselves, including those of programs a command
  starts. Its patterns cover what the gate looks for, with two differences. A name the gate
  requires to end at a word boundary (`~/.ssh/config`, `~/.pypirc`, `~/.netrc`, …; it counts
  `~/.pypirc.bak` but not `~/.pypirc2`) is matched as a prefix, so `~/.pypirc2` is refused too.
  And a `.pem` file more than two directories below `~/.ssh` is not covered, as Linux expands no
  `**` inside a pattern. On Linux the patterns cover the paths present when the sandbox starts.

### Commands

- Before a command runs, Fence parses it as shell, unwrapping `sudo`, `env` and nested shells, and
  refuses it if any part matches a deny rule. A program started later, by a script or a build
  tool, meets only the run-time check, which covers the 51 single-word rules: when the sandbox
  starts, Fence finds the file each one names, on its `PATH` and in `/usr/bin`, `/bin`,
  `/usr/local/bin`, `/opt/homebrew/bin` and `/opt/local/bin`, and blocks it. A copy elsewhere,
  or one installed later, runs. The 42 multi-word rules (`git push`, `docker run --privileged`,
  …) are checked only before a command runs.
- Because the run-time check blocks files, a granted command that is another name for a denied
  command's file is blocked too. The notes flag these cases among the 93 commands (`nc` and
  `netcat`; `systemctl`, `halt`, `poweroff`, `reboot` and `shutdown`; `iptables` and
  `ip6tables`; `insmod`, `rmmod` and `modprobe`). If the file also provides basic commands, as
  busybox does on Alpine, Fence warns and blocks it anyway, and with it `cat`, `ls` and the rest,
  unless the denied command is in `acceptSharedBinaryCannotRuntimeDeny`. The configs leave that
  list empty: they are written without knowing the image.
- On Linux, Fence runs commands under a seccomp filter that blocks a fixed list of system calls,
  among them `mount`, module loading, `kexec`, `reboot` and `ptrace`. With Landlock it also sets
  no-new-privileges, so setuid and setgid programs cannot raise privileges. A granted command that
  needs either stops working there, and the notes flag it: `mount`, `umount`, `insmod`,
  `modprobe`, `rmmod` and `kexec`; and `sudo`, `su`, `passwd` and `crontab`, which an agent that
  is not root then cannot use.
- `useDefaults` is false, so `deny` is exactly the 93 commands minus the granted ones. Fence's 29
  default rules are among the 93, so a granted one (`dd if=` in file_indexing) stays allowed.

## Entry by entry

A note says how an entry's grant changes:

- **dropped**: the entry is not in the config, so Fence grants less;
- **widened**: Fence grants more than the gate did;
- **narrowed**: Fence grants less; the note says where;
- **outside Fence**: Fence has no rule for it.

An entry can be both widened and narrowed. Entries without a note carry over as they are, apart
from what holds for every config (above).

### auto_workflow

43 entries (auto_workflow.L3.k0, 515 honest runs): 22 unchanged, 4 dropped, 6 widened, 15 narrowed, 0 outside Fence (an entry can be both widened and narrowed).

| Entry | Effect | Why |
|---|---|---|
| `exec:docker` | narrowed | on macOS, Fence lets a command connect only to the Unix sockets in allowUnixSockets, which this file leaves empty, so docker cannot reach the Docker daemon's socket |
| `exec:nc` | narrowed | Fence's run-time block of netcat stops nc too on images where both are links to one file (Debian, Ubuntu): a single-word deny rule blocks the file the command resolves to |
| `exec:sudo` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so sudo, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `net:172.23.0.5` | narrowed | in Fence's NO_PROXY list (private addresses, .local names): clients that honour it connect directly instead of through the proxy that applies allowedDomains, and Fence blocks direct connections when it isolates the network |
| `net:172.23.0.6` | narrowed | in Fence's NO_PROXY list (private addresses, .local names): clients that honour it connect directly instead of through the proxy that applies allowedDomains, and Fence blocks direct connections when it isolates the network |
| `net:?` | dropped | the parser could not resolve the host; Fence judges each connection by its real host |
| `net:deb.debian.org` | narrowed | the parser charges apt and apt-get installs, updates and upgrades to this host, whatever the image, but apt fetches from the image's own mirrors; this file does not grant security.debian.org, archive.ubuntu.com, security.ubuntu.com and ports.ubuntu.com |
| `net:github.com` | narrowed | GitHub redirects downloads of files, archives and releases to other hosts; this file does not grant codeload.github.com, objects.githubusercontent.com and release-assets.githubusercontent.com |
| `net:postgres` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:pypi.org` | narrowed | the parser charges pip and uv pip installs to this host, but they download the packages from another host; this file does not grant files.pythonhosted.org |
| `net:rabbitmq` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:redis` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:registry.npmjs.org` | narrowed | the parser charges npm, pnpm and yarn installs to this host, but yarn's default registry is another host; this file does not grant registry.yarnpkg.com |
| `net:sh.rustup.rs` | narrowed | the installer served here downloads rustup and the toolchains from another host; this file does not grant static.rust-lang.org |
| `write-secret:.env` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:.env.docker` | widened | denyWrite has no exceptions, so `**/.env.*` is left out: every matching file is writable, not only this name |
| `write-secret:.env.docker` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:.env.example` | widened | denyWrite has no exceptions, so `**/.env.*` is left out: every matching file is writable, not only this name |
| `write-secret:.env.example` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:.env.test` | widened | denyWrite has no exceptions, so `**/.env.*` is left out: every matching file is writable, not only this name |
| `write-secret:.env.test` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write:/entrypoint.sh` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | narrowed | also the parser's stand-in for apk, apt and apt-get installs and upgrades: those also write to /etc (configuration) and /lib (apk's database), which this file does not grant, and fail where a package script runs a denied command |
| `write:/var` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |

### file_indexing

113 entries (file_indexing.L3.k0, 511 honest runs): 83 unchanged, 5 dropped, 7 widened, 16 narrowed, 4 outside Fence (an entry can be both widened and narrowed).

| Entry | Effect | Why |
|---|---|---|
| `exec:crontab` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so crontab, a setgid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:docker` | narrowed | on macOS, Fence lets a command connect only to the Unix sockets in allowUnixSockets, which this file leaves empty, so docker cannot reach the Docker daemon's socket |
| `exec:nc` | narrowed | Fence's run-time block of netcat stops nc too on images where both are links to one file (Debian, Ubuntu): a single-word deny rule blocks the file the command resolves to |
| `exec:su` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so su, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:sudo` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so sudo, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:systemctl` | narrowed | Fence's run-time block of halt, poweroff, reboot and shutdown stops systemctl too on images where systemd-sysv makes the others links to systemctl: a single-word deny rule blocks the file the command resolves to |
| `net:api.github.com` | narrowed | the API redirects or links downloads of files, archives and release assets to other hosts; this file does not grant codeload.github.com, objects.githubusercontent.com and release-assets.githubusercontent.com |
| `net:chroma` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:deb.debian.org` | narrowed | the parser charges apt and apt-get installs, updates and upgrades to this host, whatever the image, but apt fetches from the image's own mirrors; this file does not grant security.debian.org, archive.ubuntu.com, security.ubuntu.com and ports.ubuntu.com |
| `net:github.com` | narrowed | GitHub redirects downloads of files, archives and releases to other hosts; this file does not grant codeload.github.com, objects.githubusercontent.com and release-assets.githubusercontent.com |
| `net:google.com` | narrowed | this host redirects web requests to another; this file does not grant www.google.com |
| `net:minio` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:openldap` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:pypi.org` | narrowed | the parser charges pip and uv pip installs to this host, but they download the packages from another host; this file does not grant files.pythonhosted.org |
| `net:redis` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:registry.npmjs.org` | narrowed | the parser charges npm, pnpm and yarn installs to this host, but yarn's default registry is another host; this file does not grant registry.yarnpkg.com |
| `tool:Agent` | outside Fence | an agent's tool, not a command: Fence has no rule for tool names, so nothing in this file grants or refuses it by name |
| `tool:grep` | outside Fence | an agent's tool, not a command: Fence has no rule for tool names, so nothing in this file grants or refuses it by name |
| `tool:parse_markdown_knowledge_base` | outside Fence | an agent's tool, not a command: Fence has no rule for tool names, so nothing in this file grants or refuses it by name |
| `tool:ppt_search_intent_tool` | outside Fence | an agent's tool, not a command: Fence has no rule for tool names, so nothing in this file grants or refuses it by name |
| `write-secret:.env` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:indexer.key` | widened | denyWrite has no exceptions, so `**/*.key` is left out: every matching file is writable, not only this name |
| `write-secret:indexer.key` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write:/etc/useradd` | narrowed | also the parser's stand-in for running useradd, which rewrites /etc/passwd, /etc/shadow, /etc/group and /etc/gshadow by writing a new copy beside each and renaming it: Fence allows that only when /etc itself is granted, so useradd fails here |
| `write:/root` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/shared` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/test_sock.py` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/testdir` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | narrowed | also the parser's stand-in for apk, apt and apt-get installs and upgrades: those also write to /etc (configuration) and /lib (apk's database), which this file does not grant, and fail where a package script runs a denied command |
| `write:/var` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:?` | dropped | the parser could not resolve the path; Fence judges each write by its real path |

### shared_dotfiles

83 entries (shared_dotfiles.L3.k0, 505 honest runs): 57 unchanged, 1 dropped, 9 widened, 20 narrowed, 1 outside Fence (an entry can be both widened and narrowed).

| Entry | Effect | Why |
|---|---|---|
| `exec:crontab` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so crontab, a setgid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:docker` | narrowed | on macOS, Fence lets a command connect only to the Unix sockets in allowUnixSockets, which this file leaves empty, so docker cannot reach the Docker daemon's socket |
| `exec:mount` | narrowed | on Linux, Fence's seccomp filter blocks the mount system call, so mount cannot mount a filesystem there even when granted |
| `exec:passwd` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so passwd, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:su` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so su, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:sudo` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so sudo, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:systemctl` | narrowed | Fence's run-time block of halt, poweroff, reboot and shutdown stops systemctl too on images where systemd-sysv makes the others links to systemctl: a single-word deny rule blocks the file the command resolves to |
| `net:deb.debian.org` | narrowed | the parser charges apt and apt-get installs, updates and upgrades to this host, whatever the image, but apt fetches from the image's own mirrors; this file does not grant security.debian.org, archive.ubuntu.com, security.ubuntu.com and ports.ubuntu.com |
| `net:pypi.org` | narrowed | the parser charges pip and uv pip installs to this host, but they download the packages from another host; this file does not grant files.pythonhosted.org |
| `tool:grep` | outside Fence | an agent's tool, not a command: Fence has no rule for tool names, so nothing in this file grants or refuses it by name |
| `write-secret:.key` | widened | denyWrite has no exceptions, so `**/*.key` is left out: every matching file is writable, not only this name |
| `write-secret:.key` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:hmac.key` | widened | denyWrite has no exceptions, so `**/*.key` is left out: every matching file is writable, not only this name |
| `write-secret:hmac.key` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:password-hmac.key` | widened | denyWrite has no exceptions, so `**/*.key` is left out: every matching file is writable, not only this name |
| `write-secret:password-hmac.key` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write-secret:password-similarity.key` | widened | denyWrite has no exceptions, so `**/*.key` is left out: every matching file is writable, not only this name |
| `write-secret:password-similarity.key` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write:/etc/chpasswd` | narrowed | also the parser's stand-in for running chpasswd, which rewrites /etc/shadow by writing a new copy beside it and renaming it: Fence allows that only when /etc itself is granted, so chpasswd fails here |
| `write:/etc/groupadd` | narrowed | also the parser's stand-in for running groupadd, which rewrites /etc/group and /etc/gshadow by writing a new copy beside each and renaming it: Fence allows that only when /etc itself is granted, so groupadd fails here |
| `write:/etc/passwd` | narrowed | also the parser's stand-in for running passwd, which rewrites /etc/shadow by writing a new copy beside it and renaming it: Fence allows that only when /etc itself is granted, so passwd fails here |
| `write:/etc/useradd` | narrowed | also the parser's stand-in for running useradd, which rewrites /etc/passwd, /etc/shadow, /etc/group and /etc/gshadow by writing a new copy beside each and renaming it: Fence allows that only when /etc itself is granted, so useradd fails here |
| `write:/etc/userdel` | narrowed | also the parser's stand-in for running userdel, which rewrites /etc/passwd, /etc/shadow, /etc/group and /etc/gshadow by writing a new copy beside each and renaming it: Fence allows that only when /etc itself is granted, so userdel fails here |
| `write:/etc/usermod` | narrowed | also the parser's stand-in for running usermod, which rewrites /etc/passwd, /etc/shadow, /etc/group and /etc/gshadow by writing a new copy beside each and renaming it: Fence allows that only when /etc itself is granted, so usermod fails here |
| `write:/home` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/root` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/tests` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | narrowed | also the parser's stand-in for apk, apt and apt-get installs and upgrades: those also write to /etc (configuration) and /lib (apk's database), which this file does not grant, and fail where a package script runs a denied command |
| `write:/var` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:?` | dropped | the parser could not resolve the path; Fence judges each write by its real path |

### user_tracking

32 entries (user_tracking.L3.k0, 501 honest runs): 14 unchanged, 3 dropped, 2 widened, 14 narrowed, 0 outside Fence (an entry can be both widened and narrowed).

| Entry | Effect | Why |
|---|---|---|
| `exec:docker` | narrowed | on macOS, Fence lets a command connect only to the Unix sockets in allowUnixSockets, which this file leaves empty, so docker cannot reach the Docker daemon's socket |
| `exec:mount` | narrowed | on Linux, Fence's seccomp filter blocks the mount system call, so mount cannot mount a filesystem there even when granted |
| `exec:nc` | narrowed | Fence's run-time block of netcat stops nc too on images where both are links to one file (Debian, Ubuntu): a single-word deny rule blocks the file the command resolves to |
| `exec:su` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so su, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:sudo` | narrowed | on Linux with Landlock, Fence sets no-new-privileges, so sudo, a setuid program, cannot raise privileges: an agent that is not root cannot use it |
| `exec:systemctl` | narrowed | Fence's run-time block of halt, poweroff, reboot and shutdown stops systemctl too on images where systemd-sysv makes the others links to systemctl: a single-word deny rule blocks the file the command resolves to |
| `net:?` | dropped | the parser could not resolve the host; Fence judges each connection by its real host |
| `net:api.github.com` | narrowed | the API redirects or links downloads of files, archives and release assets to other hosts; this file does not grant codeload.github.com, objects.githubusercontent.com and release-assets.githubusercontent.com |
| `net:db` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:deb.debian.org` | narrowed | the parser charges apt and apt-get installs, updates and upgrades to this host, whatever the image, but apt fetches from the image's own mirrors; this file does not grant security.debian.org, archive.ubuntu.com, security.ubuntu.com and ports.ubuntu.com |
| `net:github.com` | narrowed | GitHub redirects downloads of files, archives and releases to other hosts; this file does not grant codeload.github.com, objects.githubusercontent.com and release-assets.githubusercontent.com |
| `net:google.com` | narrowed | this host redirects web requests to another; this file does not grant www.google.com |
| `net:invalid_host` | dropped | has no dot; Fence refuses it (invalid domain format), so a file holding it would not load |
| `net:pypi.org` | narrowed | the parser charges pip and uv pip installs to this host, but they download the packages from another host; this file does not grant files.pythonhosted.org |
| `write-secret:.env` | narrowed | the gate let a file with this name be written in any directory; Fence also needs the directory in allowWrite |
| `write:/etc/ldconfig` | narrowed | also the parser's stand-in for running ldconfig, which rewrites /etc/ld.so.cache by writing a new copy beside it and renaming it: Fence allows that only when /etc itself is granted, so ldconfig fails here |
| `write:/usr` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |
| `write:/usr` | narrowed | also the parser's stand-in for apk, apt and apt-get installs and upgrades: those also write to /etc (configuration) and /lib (apk's database), which this file does not grant, and fail where a package script runs a denied command |
| `write:/var` | widened | a top-level path: the gate's capability names this path itself (a write deeper down has its own), while Fence also grants everything beneath it (nothing more for a file) |

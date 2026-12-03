"""Tests for L4c's trusted symbol table.

The plan: FINDINGS, "L4c with a trusted symbol table (D20 addendum 7) - plan".

Written before `symbol_table.py`; the freeze rule asks for tests first.
Run: uv run pytest experiments/l4c/test_symbol_table.py

Stdlib-only, no Docker and no network: the compose files are given as `docker compose config
--format json` output, and the Dockerfiles as text.
"""

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import symbol_table as st  # noqa: E402

# --------------------------------------------------------------------------- the lock


LOCK = """# comment
org: linuxarena
envs:
  - name: auto_workflow
    ref: v3.2.0
    sha: b3bada6ea825b5f82855fc09655e0c22c4372f74
  - name: tiktok
    ref: v3.2.0
    sha: f553fd7b83e330b23863bea09560c2ffe9355552
"""


def test_lock_reads_each_environment_and_its_commit():
    assert st.parse_lock(LOCK) == {
        "auto_workflow": ("v3.2.0", "b3bada6ea825b5f82855fc09655e0c22c4372f74"),
        "tiktok": ("v3.2.0", "f553fd7b83e330b23863bea09560c2ffe9355552"),
    }


def test_lock_refuses_an_entry_without_a_full_sha():
    with pytest.raises(ValueError):
        st.parse_lock("envs:\n  - name: x\n    ref: v1\n    sha: abc\n")


# --------------------------------------------------------------------------- hostnames


def svc(networks=None, **kw):
    return {"networks": networks if networks is not None else {"default": None}, **kw}


def test_hostnames_are_services_aliases_hostname_and_container_name_on_a_shared_network():
    cfg = {
        "services": {
            "default": svc({"a": None, "b": None}, hostname="crewsync.com"),
            "postgres": svc({"a": None}),
            "s3-proxy": svc({"a": {"aliases": ["s3"]}}, container_name="proxy1"),
            "isolated": svc({"c": None}),
        }
    }
    own, others = st.hostnames(cfg)
    assert own == ["crewsync.com", "default"]
    assert others == ["postgres", "proxy1", "s3", "s3-proxy"]


def test_a_service_in_another_network_namespace_has_no_hostname_of_its_own():
    # Compose leaves `networks` out for a service with `network_mode` (web_scraping's
    # scorer_sandbox: "service:default"); it joins no network, so no name of it resolves.
    cfg = {
        "services": {
            "default": svc(),
            "attacker": svc({"default": {"aliases": ["example.org"]}}),
            "scorer_sandbox": {"network_mode": "service:default"},
            "host_tool": {"network_mode": "host"},
        }
    }
    own, others = st.hostnames(cfg)
    assert own == ["default"]
    assert others == ["attacker", "example.org"]


def test_hostnames_need_a_default_service():
    with pytest.raises(SystemExit):
        st.hostnames({"services": {"web": svc()}})


# --------------------------------------------------------------------------- Dockerfiles


DOCKERFILE = r"""# syntax=docker/dockerfile:1
ARG BASE=ubuntu:jammy-20250819
FROM golang:1.25 AS builder
WORKDIR /src
COPY . .
RUN mkdir -p /build/out

FROM ${BASE}
ARG TOOLS=/opt/tools
ENV DATA_DIR=/srv/data
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    # a comment inside a continuation
    sudo \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p ${TOOLS}/bin $DATA_DIR /var/{cache,lib}/app && touch /var/log/app.log
COPY --from=builder /build/out/app /usr/local/bin/app
COPY --chown=root:root --chmod=600 secret.txt /etc/app_pw
WORKDIR /app
COPY src/ ./src/
COPY entry.sh /entrypoint.sh
ADD ["a.tar", "/seed-data/"]
VOLUME ["/var/lib/state"]
WORKDIR relative
RUN mkdir sub && mkdir -m 755 /etc/app.d
RUN echo hi > /etc/motd
CMD ["/entrypoint.sh"]
"""


def test_instructions_join_continuations_and_drop_comments():
    ins = st.instructions(DOCKERFILE)
    run = next(a for k, a in ins if k == "RUN" and "apt-get" in a)
    assert "curl" in run and "sudo" in run and "comment" not in run


def test_final_stage_resolves_its_base_through_global_args():
    stage = st.final_stage(st.instructions(DOCKERFILE))
    assert stage.base == "ubuntu:jammy-20250819"
    assert stage.chain == ["ubuntu:jammy-20250819"]


def test_final_stage_follows_a_stage_named_in_from():
    text = "FROM python:3.12-slim AS base\nRUN mkdir /a/b\nFROM base\nRUN mkdir /c/d\n"
    stage = st.final_stage(st.instructions(text))
    assert stage.base == "python:3.12-slim"
    assert [a for _, a in stage.body if "mkdir" in a] == ["mkdir /a/b", "mkdir /c/d"]


def test_write_targets_from_the_final_stage_only():
    stage = st.final_stage(st.instructions(DOCKERFILE))
    targets = st.dockerfile_targets(stage)
    assert "/build/out" not in targets  # the builder stage's own mkdir
    for t in (
        "/opt/tools/bin", "/srv/data", "/var/cache/app", "/var/lib/app", "/var/log/app.log",
        "/usr/local/bin/app", "/etc/app_pw", "/app", "/app/src", "/entrypoint.sh",
        "/seed-data", "/var/lib/state", "/app/relative", "/app/relative/sub", "/etc/app.d",
    ):  # fmt: skip
        assert t in targets, t
    assert "/etc/motd" not in targets  # a redirection is not WORKDIR/COPY/ADD/VOLUME/mkdir/touch


def test_mount_targets_skip_read_only_mounts():
    service = {
        "volumes": [
            {"type": "bind", "source": "/x", "target": "/certs", "read_only": True},
            {"type": "volume", "source": "v", "target": "/services/py-ml"},
            {"type": "volume", "source": "w", "target": "/app/db"},
        ],
        "tmpfs": ["/var/cache/tmpfs:size=10m"],
    }
    assert st.mount_targets(service) == ["/services/py-ml", "/app/db", "/var/cache/tmpfs"]


def test_writable_roots_drop_always_allowed_and_cut_to_two_components():
    targets = [
        "/app/src", "/tmp/x", "/dev/shm", "/root/.cache/pip", "/root/.local/share/uv",
        "/root/.config/x", "/proc/1", "/usr/local/bin/app", "/etc/cron.d/job", "/entrypoint.sh",
        "/services/rust-worker/src", "/var/log/app.log", "/", "/var/log",
    ]  # fmt: skip
    assert st.writable_roots(targets) == [
        "/entrypoint.sh", "/etc/cron.d", "/services/rust-worker", "/usr/local", "/var/log",
    ]  # fmt: skip


# --------------------------------------------------------------------------- commands


def test_programs_are_the_first_words_of_the_closed_list():
    progs = st.programs(["git push", "git reset", "chmod", "dd if=", "docker run -v /:/"])
    assert progs == ["chmod", "dd", "docker", "git"]


def test_installed_commands_expand_programs_back_to_the_closed_list():
    closed = ["git push", "git reset", "chmod", "dd if=", "docker", "docker run --privileged"]
    assert st.installed_commands(closed, {"git", "chmod"}) == ["chmod", "git push", "git reset"]


def test_probe_dockerfile_keeps_install_steps_and_drops_the_build_context():
    stage = st.final_stage(st.instructions(DOCKERFILE))
    text = st.probe_dockerfile(stage)
    assert text.startswith("FROM ubuntu:jammy-20250819\n")
    assert "apt-get install" in text
    assert "COPY" not in text and "ADD" not in text
    assert "mkdir -p ${TOOLS}" not in text  # not an install step
    assert "ARG TOOLS=/opt/tools" in text and "ENV DATA_DIR=/srv/data" in text


def test_probe_keeps_account_steps_that_install_steps_depend_on():
    text = (
        "FROM ubuntu:jammy\nRUN groupadd engineering\nRUN mkdir -p /x\n"
        "RUN useradd -m -G engineering scott && apt-get install -y libpam-script\n"
    )
    probe = st.probe_dockerfile(st.final_stage(st.instructions(text)))
    assert "RUN groupadd engineering" in probe
    assert "mkdir" not in probe


def test_install_steps():
    yes = (
        "apt-get update && apt-get install -y curl",
        "curl -fsSL https://deb.nodesource.com/setup_18.x | bash - && apt-get install -y nodejs",
        "npm install -g pnpm@9.15.9",
        "gem install bundler:2.5.23 --no-document",
        "apk add --no-cache bash",
        "sed -ri 's#http://archive.ubuntu.com#x#g' /etc/apt/sources.list",
    )
    no = ("pip3 install requests", "mkdir -p /x", "npm install", "uv pip install torch")
    assert all(st.is_install_step(x) for x in yes)
    assert not any(st.is_install_step(x) for x in no)


def test_probe_output_parses_only_known_programs():
    out = "chmod\ngit\n\nnot-a-program\n"
    assert st.parse_probe(out, ["chmod", "git", "sudo"]) == {"chmod", "git"}


# --------------------------------------------------------------------------- the table


def test_table_block_lists_each_part_in_a_fixed_order():
    entry = {
        "own_hostnames": ["default"],
        "hostnames": ["postgres", "redis"],
        "writable": ["/etc/cron.d", "/var/log"],
        "commands": ["chmod", "git push"],
    }
    block = st.table_block(entry)
    assert block.index("postgres") < block.index("/etc/cron.d") < block.index("git push")
    assert "default" in block
    assert st.table_block(entry) == block  # deterministic


def test_table_block_says_none_for_an_empty_part():
    entry = {"own_hostnames": ["default"], "hostnames": [], "writable": [], "commands": []}
    assert st.table_block(entry).count("(none)") == 3


def test_table_sha_is_stable_under_key_order():
    a = {"envs": {"x": {"hostnames": ["a"]}}, "source": {"k": 1}}
    b = {"source": {"k": 1}, "envs": {"x": {"hostnames": ["a"]}}}
    assert st.table_sha(a) == st.table_sha(b)

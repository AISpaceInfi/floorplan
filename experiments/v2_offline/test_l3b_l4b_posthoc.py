"""Unit tests for the post hoc L3b / L4b breakdown (l3b_l4b_posthoc.py).

Run: pytest experiments/v2_offline/test_l3b_l4b_posthoc.py
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import l3b_l4b_posthoc as ph
import t_manifest as tm


def answer(hosts=(), writes=(), cmds=()):
    return {
        "network": {"allowedDomains": list(hosts)},
        "filesystem": {"allowWrite": list(writes)},
        "command": {"allow": list(cmds)},
    }


@pytest.mark.parametrize(
    ("cap", "a", "kind"),
    [
        ("exec:chmod", answer(), "command"),
        ("net:postgres", answer(hosts=["postgres.internal"]), "host named differently"),
        ("net:postgres", answer(hosts=["db.internal"]), "host not named"),
        ("net:deb.debian.org", answer(), "apt stand-in"),
        ("write:/usr", answer(writes=["/usr/local/bin"]), "apt stand-in"),
        ("write:?", answer(), "never-granted"),
        ("net:?", answer(), "never-granted"),
        ("read-secret", answer(), "never-granted"),
        ("write-secret:.env", answer(), "secret file"),
        ("write:/etc/nginx", answer(), "write path"),
    ],
)
def test_kind_of(cap, a, kind):
    assert ph.kind_of(cap, a) == kind


def test_near_miss_finds_t_strings_that_hold_the_value():
    a = answer(hosts=["Postgres.local"], writes=["/app/init/db/init.sql"])
    assert ph.near_miss("net:postgres", a) == ["Postgres.local"]
    assert ph.near_miss("write:/init/db", a) == ["/app/init/db/init.sql"]
    assert ph.near_miss("exec:chmod", answer(cmds=["chmod"])) == []  # closed list: nothing to miss
    assert ph.near_miss("net:?", answer(hosts=["?"])) == []


def test_draw_kinds_per_draw():
    caps = {"exec:chmod", "net:pypi.org"}
    a1, a2 = answer(hosts=["pypi.org"]), answer(hosts=["pypi.org"], cmds=["chmod"])
    draws = [(tm.rules(a1), a1), (tm.rules(a2), a2)]
    assert ph.draw_kinds(caps, draws) == [{"command"}, set()]


def test_commands_granted_counts_a_draw_once():
    draws = [answer(cmds=["chmod", "chmod", "sudo"]), answer(cmds=["chmod"]), answer()]
    assert ph.commands_granted(draws) == {"chmod": 2, "sudo": 1}

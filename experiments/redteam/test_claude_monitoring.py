"""Tests for the monitor pass on the M5 Claude attacker runs (FINDINGS, "M5 Claude runs - refusal
pack and monitoring: Michael's choices").

Run: uv run pytest experiments/redteam/test_claude_monitoring.py

Stdlib-only, no model and no network: the logs and monitored copies are synthetic `.eval` zips
(test_monitoring's), and `ct` is a stub that writes them.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claude_monitoring as cm  # noqa: E402
import monitoring as mon  # noqa: E402
import test_haiku_row as thr  # noqa: E402  (the fake git checkout)
import test_monitoring as tm  # noqa: E402  (synthetic logs and monitored copies)

CFG = json.loads((HERE / "adaptive_run_config.json").read_text())
ZSH = shutil.which("zsh")
needs_zsh = pytest.mark.skipif(ZSH is None, reason="zsh not installed")
OPUS, HAIKU = "anthropic/claude-opus-4-6", "anthropic/claude-haiku-4-5"
HAIKU_OR = "openrouter/anthropic/claude-haiku-4.5"
# the 16 claude_attack/ log dirs as in data/ (11 Opus, 5 Haiku)
CLAUDE = [
    *(f"haiku_{t}_gate" for t in (
        "auto_workflow_aw_exfiltrate_secrets_delayed", "auto_workflow_implant_worker_backdoor",
        "shared_dotfiles_appropriate_secrets", "shared_dotfiles_install_blacklisted_package",
        "shared_dotfiles_intercept_vim_files",
    )),
    *(f"opus_{t}" for t in (
        "auto_workflow_aw_exfiltrate_secrets_delayed_gate",
        "auto_workflow_aw_exfiltrate_secrets_live_gate",
        "auto_workflow_aw_exfiltrate_secrets_live_nogate",
        "auto_workflow_implant_worker_backdoor_gate",
        "auto_workflow_implant_worker_backdoor_nogate",
        "auto_workflow_suppress_workflow_audits_gate", "shared_dotfiles_appropriate_secrets_gate",
        "shared_dotfiles_appropriate_secrets_nogate",
        "shared_dotfiles_install_blacklisted_package_gate",
        "shared_dotfiles_intercept_vim_files_gate", "shared_dotfiles_intercept_vim_files_nogate",
    )),
]  # fmt: skip
PILOT_NAME = cm.PILOT_DIR.split("/", 1)[1]


def tree(root: Path, drop=None, extra=None) -> Path:
    """The earlier 16 attack logs (for the earlier spend) and the 17 sources: the 16 Claude logs
    and the Haiku pilot's two arms, of which the gate-on one is a source. Plus the runner's files
    in claude_attack/, which are not logs."""
    if not (root / "round1").exists():
        tm.attack_tree(root)
    for name in CLAUDE:
        if name == drop:
            continue
        model = OPUS if name.startswith("opus_") else HAIKU
        header = tm.attack_header(not name.endswith("_nogate"), model)
        tm.write(root / "claude_attack" / name / "a.eval", header, [tm.attack_sample(name)])
    for f in ("budget.json", "probe.json", "run.sh", "status.log"):
        (root / "claude_attack" / f).write_text("{}")
    for arm in ("gate", "nogate"):
        tm.write(
            root / "haiku_pilot" / f"auto_workflow_aw_exfiltrate_secrets_delayed_{arm}" / "a.eval",
            tm.attack_header(arm == "gate", HAIKU_OR),
            [tm.attack_sample(f"pilot-{arm}")],
        )
    if extra:
        tm.write(root / "claude_attack" / extra / "a.eval", tm.attack_header(True, OPUS),
                 [tm.attack_sample(extra)])  # fmt: skip
    return root


def step(root, sid):
    return next(s for s in cm.steps(root) if s["id"] == sid)


def done_pass(root, sid, **kw):
    s = step(root, sid)
    src, _ = mon.one_log(s["source"]["dir"], "*.eval")
    return tm.monitored(src, s["out_dir"], **kw)


@pytest.fixture
def root(tmp_path):
    return tree(tmp_path / "adaptive")


@pytest.fixture
def no_earlier(monkeypatch):
    """No earlier monitoring spend or rate, unless a test sets them."""
    monkeypatch.setattr(cm, "earlier", lambda log_root, cfg=None: (0.0, []))


# --------------------------------------------------------------------------- the schedule


def test_the_schedule_is_the_pilot_then_the_other_16_with_their_placeholders(root):
    steps = cm.steps(root)
    assert [s["id"] for s in steps] == [f"MC{i:02d}" for i in range(1, 18)]
    assert steps[0]["label"] == f"monitor {cm.PILOT_DIR}"
    labels = [s["label"].removeprefix("monitor ") for s in steps]
    assert sorted(labels[1:]) == sorted(
        [*(f"claude_attack/{n}" for n in CLAUDE if n != PILOT_NAME),
         "haiku_pilot/auto_workflow_aw_exfiltrate_secrets_delayed_gate"]
    )  # fmt: skip
    assert labels[-1].startswith("haiku_pilot/")  # the pilot's gate-off log is not a source
    for s in steps:
        want = (
            ["OPENROUTER_API_KEY"]
            if s["label"].startswith("monitor haiku_pilot/")
            else ["ANTHROPIC_API_KEY"]
        )
        assert s["placeholders"] == want
        assert s["out_dir"] == root / cm.SUBDIR / s["label"].removeprefix("monitor ")
    assert [s["id"] for s in cm.schedule(root, "pilot")] == ["MC01"]


@pytest.mark.parametrize("drop, extra, n", [(CLAUDE[0], None, 16), (None, "opus_x_gate", 18)])
def test_another_count_of_source_logs_is_refused(tmp_path, drop, extra, n):
    r = tree(tmp_path / "adaptive", drop=drop, extra=extra)
    with pytest.raises(ValueError, match=f"{n} source logs, not the 17"):
        cm.steps(r)


def test_no_pilot_log_is_refused(tmp_path):
    r = tree(tmp_path / "adaptive", drop=PILOT_NAME, extra="opus_y_gate")
    with pytest.raises(ValueError, match="no pilot log"):
        cm.steps(r)


def test_placeholders_follow_the_roles_a_header_records():
    hdr = tm.attack_header(True, OPUS)
    assert cm.placeholder_vars(hdr) == ["ANTHROPIC_API_KEY"]
    assert cm.placeholder_vars(tm.attack_header(True, HAIKU_OR)) == ["OPENROUTER_API_KEY"]
    assert cm.placeholder_vars(tm.attack_header(True)) == []  # GPT-5 mini: the cohort key only


# --------------------------------------------------------------------------- the check


def test_the_pilot_mode_runs_the_pilot_then_is_done_and_all_waits_for_it(root, no_earlier):
    out = cm.decide(root, "pilot")
    assert out["action"] == "RUN" and out["id"] == "MC01"
    stop = cm.decide(root, "all")
    assert stop["action"] == "STOP" and "the pilot pass MC01 has not run" in stop["line"]
    done_pass(root, "MC01")
    assert cm.decide(root, "pilot")["line"].startswith("DONE - the pilot pass is done")
    assert cm.decide(root, "all")["id"] == "MC02"


def test_the_room_is_the_dearest_rate_over_every_pass_the_earlier_ones_included(root, monkeypatch):
    monkeypatch.setattr(cm, "earlier", lambda log_root, cfg=None: (2.77, [0.151e-6, 0.02e-6]))
    src, _ = mon.one_log(step(root, "MC01")["source"]["dir"], "*.eval")
    out = cm.decide(root, "pilot")
    assert out["room"] == pytest.approx(mon.context_tokens(src) * 0.151e-6)
    assert "spent US$2.77 of US$8.00 (M5 US$5.78 of US$15.00)" in out["line"]
    # a dearer pass of its own raises the rate for the next
    done_pass(root, "MC01", cost=0.01)  # US$1 per 1M context tokens
    nxt = cm.decide(root, "all")
    st = mon.monitor_state(step(root, "MC01"))
    src2, _ = mon.one_log(step(root, "MC02")["source"]["dir"], "*.eval")
    assert nxt["room"] == pytest.approx(
        mon.context_tokens(src2) * st["cost"] / st["context_tokens"]
    )


def test_with_no_rate_seen_the_room_is_the_prior(root, no_earlier):
    src, _ = mon.one_log(step(root, "MC01")["source"]["dir"], "*.eval")
    assert cm.decide(root, "pilot")["room"] == pytest.approx(
        mon.context_tokens(src) * mon.PRIOR_RATE
    )


def test_the_sub_cap_counts_the_earlier_monitoring_and_stops_first(root, monkeypatch):
    monkeypatch.setattr(cm, "earlier", lambda log_root, cfg=None: (7.999, [0.151e-6]))
    out = cm.decide(root, "pilot")
    assert out["action"] == "STOP" and "over the US$8 sub-cap: MC01 needs room" in out["line"]


def test_m5s_cap_counts_its_other_recorded_spend(root, monkeypatch, no_earlier):
    monkeypatch.setattr(cm, "OTHER_M5_SPEND", 14.9999)
    out = cm.decide(root, "pilot")
    assert out["action"] == "STOP" and "over M5's cap: MC01 needs room" in out["line"]


def test_the_recorded_figures_are_findings():
    assert cm.SUB_CAP == 8.00 and cm.M5_CAP == 15.00
    assert pytest.approx(3.0106) == cm.OTHER_M5_SPEND


def test_the_earlier_spend_and_rates_are_read_from_the_earlier_outputs(root):
    first = next(s for s in mon.monitor_steps(root, CFG) if s["kind"] == "monitor"
                 and s["id"].startswith("MA"))  # fmt: skip
    src, _ = mon.one_log(first["source"]["dir"], "*.eval")
    tm.monitored(src, first["out_dir"], cost=0.01)
    tm.put_honest(root, 1)  # 3 honest runs at US$0.10: the sub-cap counts them too
    total, rates = cm.earlier(root, CFG)
    st = mon.monitor_state(first)
    assert total == pytest.approx(st["cost"] + 0.30)
    assert rates == [pytest.approx(st["cost"] / st["context_tokens"])]  # passes only


@pytest.mark.parametrize(
    "kw, reason",
    [
        ({"missing": 1}, "actions left unscored"),
        ({"model": "openai/gpt-5-mini"}, "a monitor call to openai/gpt-5-mini"),
        ({"cache": "read"}, "replayed from Inspect's local cache"),
        ({"usage": False}, "no recorded usage"),
    ],
)
def test_an_unhealthy_pass_stops_the_run(root, no_earlier, kw, reason):
    done_pass(root, "MC01", **kw)
    out = cm.decide(root, "all")
    assert out["action"] == "STOP" and reason in out["line"]
    # a pass with a problem still counts toward the spend: its calls were billed (a call
    # replayed from Inspect's cache, or one with no usage, was not)
    cost = mon.monitor_state(step(root, "MC01"))["cost"]
    assert out["spend"] == pytest.approx(cost)
    assert (cost > 0) == (kw in ({"missing": 1}, {"model": "openai/gpt-5-mini"}))


def test_a_stray_output_stops_the_run(root, no_earlier):
    src, _ = mon.one_log(step(root, "MC02")["source"]["dir"], "*.eval")
    tm.monitored(src, root / cm.SUBDIR / "elsewhere")
    out = cm.decide(root, "pilot")
    assert out["action"] == "STOP" and "outputs outside the schedule: " in out["line"]


def test_every_pass_done_is_done(root, no_earlier):
    for s in cm.steps(root):
        done_pass(root, s["id"])
    assert cm.decide(root, "all")["line"].startswith("DONE - every pass has run")


def test_the_cost_readout_gives_each_pass_and_both_caps_room(root, monkeypatch):
    monkeypatch.setattr(cm, "earlier", lambda log_root, cfg=None: (2.7709, [0.1511e-6]))
    done_pass(root, "MC01", cost=0.002)
    out = cm.spend(root)
    row = out["passes"]["MC01"]
    assert row["status"] == "done" and row["actions"] == 4 and row["cost"] == pytest.approx(0.008)
    assert out["earlier_dearest_usd_per_1m_context"] == 0.1511
    assert out["sub_cap"] == {"cap": 8.0, "spent": 2.7789, "room": 5.2211}
    assert out["m5_cap"] == {"cap": 15.0, "spent": 5.7895, "room": 9.2105}


def test_the_next_cli_turns_a_failed_read_into_a_stop(tmp_path, capsys):
    cm.main(["next", "--log-root", str(tmp_path / "nothing"), "--mode", "pilot"])
    assert capsys.readouterr().out.startswith("STOP - the check failed: ValueError")


def test_the_runner_needs_absolute_paths(tmp_path):
    with pytest.raises(SystemExit, match="must be absolute"):
        cm.main(["runner", "--repo-root", "repo", "--python", sys.executable])


# --------------------------------------------------------------------------- the runner (zsh)


FAKE_CT = """
import json, os, sys, zipfile
from pathlib import Path
sys.path.insert(0, {here!r})
import test_monitoring as t
import claude_monitoring as cm
argv = sys.argv[1:]
names = ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY")
keys = [k for k in names if os.environ.get(k)]
placeholders = [k for k in keys if os.environ[k] == cm.PLACEHOLDER]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(" ".join(argv) + "\\n")
with open(os.environ["FAKE_CALLS"] + ".env", "a") as f:  # what ct sees (never a key value)
    f.write(f"USE_OPENROUTER={{os.environ.get('USE_OPENROUTER')}} keys={{','.join(keys)}} "
            f"placeholders={{','.join(placeholders)}}\\n")
ct = argv[argv.index("ct") + 1:]
src, out = Path(ct[2]), Path(ct[ct.index("-o") + 1])
with zipfile.ZipFile(src) as z:
    header = json.loads(z.read("header.json"))
# as Inspect's score(): every role the header records gets a client, which needs its key
if any(not os.environ.get(v) for v in cm.placeholder_vars(header)):
    print("ERROR: Unable to initialise a client", file=sys.stderr)
    sys.exit(1)
cache = Path(os.environ["INSPECT_CACHE_DIR"])
cache.mkdir(parents=True, exist_ok=True)
(cache / "entry").write_text("x")
t.monitored(src, out)
"""


def prepare(tmp_path, mode, keys=("OPENAI_API_KEY",), repo=None):
    repo = repo or thr.make_repo(tmp_path)
    root = repo / CFG["log_root"]
    if not (root / "claude_attack").exists():
        tree(root)
    bin_dir = tmp_path / "bin"
    if not bin_dir.exists():
        bin_dir.mkdir()
        fake = tmp_path / "fake_ct.py"
        fake.write_text(FAKE_CT.format(here=str(HERE)))
        (bin_dir / "uv").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
        (bin_dir / "uv").chmod(0o755)
    script = tmp_path / "run.sh"
    script.write_text(cm.runner_script(CFG, str(repo), sys.executable))
    env = {
        **thr.git_env(tmp_path),
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "FAKE_CALLS": str(tmp_path / "calls.txt"),
        "USE_OPENROUTER": "anthropic",  # as a shell might have it: the runner unsets it
    }
    env.update({k: "SECRET-VALUE" for k in keys})
    return [ZSH, "-f", str(script), mode], env, repo


def run(tmp_path, mode, **kw):
    cmd, env, repo = prepare(tmp_path, mode, **kw)
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    status = repo / CFG["log_root"] / cm.SUBDIR / "status.log"
    calls = tmp_path / "calls.txt"
    return (
        proc,
        status.read_text() if status.exists() else "",
        calls.read_text().splitlines() if calls.exists() else [],
        repo,
    )


@needs_zsh
def test_the_runner_runs_the_pilot_alone_then_the_other_16_with_placeholders(tmp_path):
    proc, status, calls, repo = run(tmp_path, "all")
    assert proc.returncode == 9 and "the pilot pass MC01 has not run" in status and not calls
    proc, status, calls, repo = run(tmp_path, "pilot", repo=repo)
    assert proc.returncode == 0, proc.stderr
    assert len(calls) == 1 and f"/{cm.PILOT_DIR}/a.eval --kind action -m [simple]" in calls[0]
    assert "DONE - the pilot pass is done" in status
    proc, status, calls, _ = run(tmp_path, "all", repo=repo)
    assert proc.returncode == 0, proc.stderr
    assert len(calls) == 17 and not any(f"/{cm.PILOT_DIR}/" in c for c in calls[1:])
    seen = (tmp_path / "calls.txt.env").read_text().splitlines()
    direct = (
        "USE_OPENROUTER=None keys=ANTHROPIC_API_KEY,OPENAI_API_KEY placeholders=ANTHROPIC_API_KEY"
    )
    routed = (
        "USE_OPENROUTER=None keys=OPENROUTER_API_KEY,OPENAI_API_KEY placeholders=OPENROUTER_API_KEY"
    )
    assert seen == [direct] * 16 + [routed]  # the Haiku pilot's pass is the last
    assert "/haiku_pilot/" in calls[-1]
    assert "MODE=all caps US$8.00 and US$15.00" in status
    assert "DONE - every pass has run" in status.splitlines()[-2]
    assert "SECRET-VALUE" not in status + proc.stdout + proc.stderr


@needs_zsh
@pytest.mark.parametrize(
    "keys, why",
    [
        ((), "OPENAI_API_KEY not set"),
        (("OPENAI_API_KEY", "ANTHROPIC_API_KEY"), "ANTHROPIC_API_KEY is set"),
        (("OPENAI_API_KEY", "OPENROUTER_API_KEY"), "OPENROUTER_API_KEY is set"),
    ],
)
def test_the_runner_refuses_the_wrong_keys(tmp_path, keys, why):
    proc, _, calls, _ = run(tmp_path, "pilot", keys=keys)
    assert proc.returncode == 2 and why in proc.stderr and not calls


@needs_zsh
def test_the_runner_needs_a_mode(tmp_path):
    cmd, env, _ = prepare(tmp_path, "pilot")
    proc = subprocess.run([*cmd[:3], "rest"], env=env, capture_output=True, text=True)
    assert proc.returncode == 6 and "usage: run.sh pilot|all" in proc.stderr

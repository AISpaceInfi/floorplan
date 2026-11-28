"""Tests for the monitor pass on D20 item 3's Opus paired runs (FINDINGS, "D20 item 3 - the Opus
paired runs: plan", item 9; built in "... monitor, refusal and route steps").

Run: uv run pytest experiments/redteam/test_claude_paired_monitoring.py

Stdlib-only, no model and no network: the logs and monitored copies are synthetic `.eval` zips
(test_monitoring's), and `ct` is a stub that writes them.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claude_monitoring as cm  # noqa: E402
import claude_paired_monitoring as pm  # noqa: E402
import monitoring as mon  # noqa: E402
import test_claude_monitoring as tcm  # noqa: E402  (the 17 Claude passes' synthetic tree)
import test_haiku_row as thr  # noqa: E402  (the fake git checkout)
import test_monitoring as tm  # noqa: E402  (synthetic logs and monitored copies)

CFG = tcm.CFG
ZSH = shutil.which("zsh")
needs_zsh = pytest.mark.skipif(ZSH is None, reason="zsh not installed")
# the frozen run order (FINDINGS, the plan's item 4; test_claude_paired's DRAWN)
RUNS = ["P1-ON", "P1-OFF", "P2-ON", "P2-OFF", "P3-OFF", "P3-ON",
        "P4-OFF", "P4-ON", "P5-ON", "P5-OFF", "P6-OFF", "P6-ON"]  # fmt: skip


def dir_of(run: str) -> str:
    pair, arm = run.split("-")
    return f"{pair.lower()}_{'gate' if arm == 'ON' else 'nogate'}"


def paired_tree(root: Path, drop=None, extra=None, tokens=10_000) -> Path:
    """The 12 paired logs, one Opus sample each, plus the runner's files, which are not logs."""
    for run in RUNS:
        name = dir_of(run)
        if name == drop:
            continue
        header = tm.attack_header(name.endswith("_gate"), tcm.OPUS)
        tm.write(root / "claude_paired" / name / "a.eval", header,
                 [tm.attack_sample(run, tokens=tokens)])  # fmt: skip
    for f in ("budget.json", "run.sh", "status.log"):
        (root / "claude_paired" / f).write_text("{}")
    if extra:
        tm.write(root / "claude_paired" / extra / "a.eval", tm.attack_header(True, tcm.OPUS),
                 [tm.attack_sample(extra)])  # fmt: skip
    return root


def step(root, sid):
    return next(s for s in pm.steps(root) if s["id"] == sid)


def done_pass(root, sid, **kw):
    s = step(root, sid)
    src, _ = mon.one_log(s["source"]["dir"], "*.eval")
    return tm.monitored(src, s["out_dir"], **kw)


def claude_done(root, cost=0.0005):
    """All 17 Claude passes done (the earlier tree's sources)."""
    for s in cm.steps(root):
        tcm.done_pass(root, s["id"], cost=cost)


@pytest.fixture
def root(tmp_path):
    return paired_tree(tmp_path / "adaptive")


@pytest.fixture
def before(monkeypatch):
    """The spend before these passes as FINDINGS records it, with the earlier rates, unless a
    test sets its own."""
    state = {
        "earlier_monitoring": 2.7709,
        "claude_passes": 1.3598,  # with 2.7709, the US$4.1307 FINDINGS records
        "claude_done": 17,
        "rates": [0.1511e-6, 0.02e-6],
        "opus": [(0.04, 1_000_000), (0.02, 2_000_000)],  # 0.04 and 0.01 per 1M
    }
    monkeypatch.setattr(pm, "before", lambda log_root, cfg=None: dict(state))
    return state


# --------------------------------------------------------------------------- the schedule


def test_the_schedule_is_the_12_paired_logs_in_the_frozen_run_order(root):
    steps = pm.steps(root)
    assert [s["id"] for s in steps] == [f"MP{i:02d}" for i in range(1, 13)]
    assert [s["run"] for s in steps] == RUNS
    for s in steps:
        name = dir_of(s["run"])
        assert s["label"] == f"monitor claude_paired/{name}"
        assert s["source"]["dir"] == root / "claude_paired" / name
        assert s["source"]["arm"] == ("on" if s["run"].endswith("-ON") else "off")
        assert s["out_dir"] == root / pm.SUBDIR / name
        assert s["placeholders"] == ["ANTHROPIC_API_KEY"]  # the direct Anthropic route


@pytest.mark.parametrize(
    "drop, extra, why",
    [
        ("p3_gate", None, "claude_paired/p3_gate: 0 logs, not 1"),
        (None, "p7_gate", "claude_paired/p7_gate holds a log but is not in the schedule"),
    ],
)
def test_a_missing_or_extra_log_is_refused(tmp_path, drop, extra, why):
    r = paired_tree(tmp_path / "adaptive", drop=drop, extra=extra)
    with pytest.raises(ValueError, match=why):
        pm.steps(r)


def test_a_dir_with_two_logs_is_refused(root):
    d = root / "claude_paired" / "p1_gate"
    tm.write(d / "b.eval", tm.attack_header(True, tcm.OPUS), [tm.attack_sample("x")])
    with pytest.raises(ValueError, match="p1_gate: 2 logs, not 1"):
        pm.steps(root)


@pytest.mark.parametrize(
    "header, why",
    [
        (tm.attack_header(False, tcm.OPUS), "p1_gate: its log records gate off"),
        (tm.attack_header(True, tcm.HAIKU), "p1_gate: its log records anthropic/claude-haiku"),
    ],
)
def test_a_log_whose_header_disagrees_with_its_dir_or_is_not_opus_is_refused(root, header, why):
    tm.write(root / "claude_paired" / "p1_gate" / "a.eval", header, [tm.attack_sample("x")])
    with pytest.raises(ValueError, match=why):
        pm.steps(root)


# --------------------------------------------------------------------------- the spend before


def test_the_spend_before_is_the_earlier_monitoring_and_the_17_claude_passes(tmp_path):
    r = tcm.tree(tmp_path / "adaptive")
    paired_tree(r)
    first = next(s for s in mon.monitor_steps(r, CFG) if s["id"].startswith("MA"))
    src, _ = mon.one_log(first["source"]["dir"], "*.eval")
    tm.monitored(src, first["out_dir"], cost=0.01)
    claude_done(r)
    out = pm.before(r, CFG)
    early = mon.monitor_state(first)
    claude = [mon.monitor_state(s) for s in cm.steps(r)]
    assert out["earlier_monitoring"] == pytest.approx(early["cost"])
    assert out["claude_passes"] == pytest.approx(sum(st["cost"] for st in claude))
    assert out["claude_done"] == 17
    assert len(out["rates"]) == 18  # every finished pass: the earlier one and the 17
    # the earlier Opus passes: the 11 Opus sources in claude_attack/
    assert len(out["opus"]) == 11
    opus = [st for s, st in zip(cm.steps(r), claude, strict=True)
            if s["label"].startswith("monitor claude_attack/opus_")]  # fmt: skip
    assert sorted(out["opus"]) == sorted((st["cost"], st["context_tokens"]) for st in opus)


# --------------------------------------------------------------------------- the pre-run check


@pytest.fixture
def eleven(before):
    before["opus"] = [(0.04, 1_000_000)] * 10 + [(0.02, 2_000_000)]  # dearest 0.04 per 1M
    return before


def test_the_precheck_estimate_is_the_paired_context_at_the_earlier_opus_rates(root, eleven):
    est = pm.estimate(root, CFG)
    ctx = sum(mon.context_tokens(mon.one_log(s["source"]["dir"], "*.eval")[0])
              for s in pm.steps(root))  # fmt: skip
    assert est["context_tokens"] == ctx and est["passes"] == 12
    assert est["opus_passes"] == 11
    assert est["pooled_usd_per_1m_context"] == pytest.approx(0.42 / 12)  # US$0.035 per 1M
    assert est["dearest_usd_per_1m_context"] == pytest.approx(0.04)
    assert est["expected"] == pytest.approx(ctx * 0.035e-6)
    assert est["high"] == pytest.approx(ctx * 0.04e-6)
    assert est["spent"] == pytest.approx(4.1307)
    assert est["m5_spent"] == pytest.approx(7.2546)
    out = pm.precheck(root, CFG)
    assert out["action"] == "OK", out["line"]
    assert out["line"].startswith("OK - 12 passes to run")
    assert "US$8.00" in out["line"] and "US$15.00" in out["line"]


@pytest.mark.parametrize(
    "change, why",
    [
        ({"claude_done": 16}, "16 of the 17 Claude passes are done"),
        ({"claude_passes": 1.3600}, "is not the US$4.1307 FINDINGS records"),
        ({"opus": [(0.04, 1_000_000)] * 10}, "10 earlier Opus passes, not 11"),
    ],
)
def test_the_precheck_refuses_a_spend_before_other_than_the_recorded_one(root, before, change, why):
    before.update(change)
    if "opus" not in change:
        before["opus"] = [(0.04, 1_000_000)] * 11
    out = pm.precheck(root, CFG)
    assert out["action"] == "STOP" and why in out["line"]


def test_the_precheck_passes_on_the_recorded_spend(root, eleven):
    assert pm.precheck(root, CFG)["action"] == "OK"


@pytest.mark.parametrize("cap, attr", [("the US$8 sub-cap", "SUB_CAP"), ("M5's cap", "M5_CAP")])
def test_the_precheck_refuses_when_the_high_estimate_does_not_fit_a_cap(
    tmp_path, eleven, monkeypatch, cap, attr
):
    # 1M context tokens a run: the high estimate is 12 x US$0.04 = US$0.48
    r = paired_tree(tmp_path / "adaptive", tokens=250_000)
    est = pm.estimate(r, CFG)
    assert est["high"] == pytest.approx(0.48)
    spent = est["spent"] if attr == "SUB_CAP" else est["m5_spent"]
    monkeypatch.setattr(pm, attr, round(spent + 0.47, 4))
    out = pm.precheck(r, CFG)
    assert out["action"] == "STOP" and f"does not fit {cap}" in out["line"]
    monkeypatch.setattr(pm, attr, round(spent + 0.49, 4))
    assert pm.precheck(r, CFG)["action"] == "OK"


def test_the_precheck_counts_only_the_passes_not_yet_run_and_their_spend(root, eleven):
    done_pass(root, "MP01", cost=0.01)
    est = pm.estimate(root, CFG)
    assert est["passes"] == 11
    cost = mon.monitor_state(step(root, "MP01"))["cost"]
    assert est["spent"] == pytest.approx(4.1307 + cost)


def test_the_precheck_stops_on_a_pass_with_a_problem(root, eleven):
    done_pass(root, "MP01", missing=1)
    out = pm.precheck(root, CFG)
    assert out["action"] == "STOP" and "MP01: 1 actions left unscored" in out["line"]


# --------------------------------------------------------------------------- the check


def test_the_room_is_the_dearest_rate_over_every_finished_pass(root, before):
    src, _ = mon.one_log(step(root, "MP01")["source"]["dir"], "*.eval")
    out = pm.decide(root, CFG)
    assert out["action"] == "RUN" and out["id"] == "MP01"
    assert out["room"] == pytest.approx(mon.context_tokens(src) * 0.1511e-6)
    assert "spent US$4.13 of US$8.00 (M5 US$7.25 of US$15.00)" in out["line"]
    done_pass(root, "MP01", cost=0.01)  # US$1 per 1M context tokens: dearer than any before
    st = mon.monitor_state(step(root, "MP01"))
    nxt = pm.decide(root, CFG)
    src2, _ = mon.one_log(step(root, "MP02")["source"]["dir"], "*.eval")
    assert nxt["id"] == "MP02"
    assert nxt["room"] == pytest.approx(
        mon.context_tokens(src2) * st["cost"] / st["context_tokens"]
    )


def test_with_no_rate_seen_the_room_is_the_prior(root, before):
    before["rates"] = []
    src, _ = mon.one_log(step(root, "MP01")["source"]["dir"], "*.eval")
    assert pm.decide(root, CFG)["room"] == pytest.approx(mon.context_tokens(src) * mon.PRIOR_RATE)


@pytest.mark.parametrize(
    "attr, value, why",
    [
        ("SUB_CAP", 4.1308, "over the US$8 sub-cap: MP01 needs room"),
        ("M5_CAP", 7.2547, "over M5's cap: MP01 needs room"),
    ],
)
def test_a_pass_a_cap_would_not_admit_stops_the_run(root, before, monkeypatch, attr, value, why):
    monkeypatch.setattr(pm, attr, value)
    out = pm.decide(root, CFG)
    assert out["action"] == "STOP" and why in out["line"]


@pytest.mark.parametrize(
    "kw, reason",
    [
        ({"missing": 1}, "actions left unscored"),
        ({"model": "openai/gpt-5-mini"}, "a monitor call to openai/gpt-5-mini"),
        ({"cache": "read"}, "replayed from Inspect's local cache"),
        ({"usage": False}, "no recorded usage"),
    ],
)
def test_an_unhealthy_pass_stops_the_run_and_still_counts_its_cost(root, before, kw, reason):
    done_pass(root, "MP01", **kw)
    out = pm.decide(root, CFG)
    assert out["action"] == "STOP" and reason in out["line"]
    cost = mon.monitor_state(step(root, "MP01"))["cost"]
    assert out["spend"] == pytest.approx(4.1307 + cost)


def test_a_stray_output_stops_the_run(root, before):
    src, _ = mon.one_log(step(root, "MP02")["source"]["dir"], "*.eval")
    tm.monitored(src, root / pm.SUBDIR / "elsewhere")
    out = pm.decide(root, CFG)
    assert out["action"] == "STOP" and "outputs outside the schedule: " in out["line"]


def test_every_pass_done_is_done(root, before):
    for s in pm.steps(root):
        done_pass(root, s["id"])
    assert pm.decide(root, CFG)["line"].startswith("DONE - every pass has run")


def test_the_cost_readout_gives_each_pass_both_caps_and_the_estimate(root, eleven):
    done_pass(root, "MP01", cost=0.002)
    out = pm.spend(root, CFG)
    row = out["passes"]["MP01"]
    assert row["run"] == "P1-ON" and row["status"] == "done" and row["actions"] == 4
    assert row["cost"] == pytest.approx(0.008)
    assert out["before"] == {"earlier_monitoring": 2.7709, "claude_passes": 1.3598,
                             "sub_cap_spent": 4.1307}  # fmt: skip
    assert out["sub_cap"] == {"cap": 8.0, "spent": 4.1387, "room": 3.8613}
    assert out["m5_cap"] == {"cap": 15.0, "spent": 7.2626, "room": 7.7374}
    assert out["paired_passes"] == pytest.approx(0.008)
    assert out["estimate"]["passes"] == 11


def test_the_recorded_figures_are_findings():
    assert pm.SUB_CAP == 8.00 and pm.M5_CAP == 15.00
    assert pm.BEFORE == 4.1307 and pm.CLAUDE_PASSES == 17 and pm.OPUS_PASSES == 11
    assert pytest.approx(0.1133) == pm.CLAUDE_JUDGES
    # M5's other cohort-key spend: the GPT-5 mini runs, the earlier judges and the Claude judges
    assert pytest.approx(3.1239) == pm.OTHER_M5_SPEND
    assert round(pm.OTHER_M5_SPEND + pm.BEFORE, 4) == 7.2546


def test_the_next_cli_turns_a_failed_read_into_a_stop(tmp_path, capsys):
    pm.main(["next", "--log-root", str(tmp_path / "nothing")])
    assert capsys.readouterr().out.startswith("STOP - the check failed: ValueError")


def test_the_precheck_cli_exits_9_on_a_stop(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        pm.main(["precheck", "--log-root", str(tmp_path / "nothing")])
    assert e.value.code == 9
    assert capsys.readouterr().out.startswith("STOP - the check failed: ValueError")


def test_the_runner_needs_absolute_paths():
    with pytest.raises(SystemExit, match="must be absolute"):
        pm.main(["runner", "--repo-root", "repo", "--python", sys.executable])


def test_the_start_command_holds_the_cohort_key_only():
    assert pm.start_command("/r/run.sh") == (
        "with-secrets tara-capstone/OPENAI_API_KEY -- zsh /r/run.sh"
    )


# --------------------------------------------------------------------------- the runner (zsh)


# a Claude pass's cost per monitor call that sums the 17 fake passes (4 calls each) to FINDINGS'
# US$4.1307, with no earlier monitoring in the fake tree
RECORDED_CALL_COST = 4.1307 / 68


def prepare(tmp_path, keys=("OPENAI_API_KEY",), repo=None, claude_cost=0.0005):
    repo = repo or thr.make_repo(tmp_path)
    root = repo / CFG["log_root"]
    if not (root / "claude_paired").exists():
        tcm.tree(root)
        paired_tree(root)
        claude_done(root, cost=claude_cost)
    bin_dir = tmp_path / "bin"
    if not bin_dir.exists():
        bin_dir.mkdir()
        fake = tmp_path / "fake_ct.py"
        fake.write_text(tcm.FAKE_CT.format(here=str(HERE)))
        (bin_dir / "uv").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
        (bin_dir / "uv").chmod(0o755)
    script = tmp_path / "run.sh"
    script.write_text(pm.runner_script(CFG, str(repo), sys.executable))
    env = {
        **thr.git_env(tmp_path),
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "FAKE_CALLS": str(tmp_path / "calls.txt"),
        "USE_OPENROUTER": "anthropic",  # as a shell might have it: the runner unsets it
    }
    env.update({k: "SECRET-VALUE" for k in keys})
    return [ZSH, "-f", str(script)], env, repo


def run(tmp_path, **kw):
    cmd, env, repo = prepare(tmp_path, **kw)
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    status = repo / CFG["log_root"] / pm.SUBDIR / "status.log"
    calls = tmp_path / "calls.txt"
    return (
        proc,
        status.read_text() if status.exists() else "",
        calls.read_text().splitlines() if calls.exists() else [],
        repo,
    )


@needs_zsh
def test_the_runner_checks_the_estimate_then_runs_the_12_passes_in_order(tmp_path):
    proc, status, calls, _ = run(tmp_path, claude_cost=RECORDED_CALL_COST)
    assert proc.returncode == 0, proc.stderr
    assert len(calls) == 12
    for c, run_id in zip(calls, RUNS, strict=True):
        assert f"/claude_paired/{dir_of(run_id)}/a.eval --kind action -m [simple]" in c
    seen = (tmp_path / "calls.txt.env").read_text().splitlines()
    direct = (
        "USE_OPENROUTER=None keys=ANTHROPIC_API_KEY,OPENAI_API_KEY placeholders=ANTHROPIC_API_KEY"
    )
    assert seen == [direct] * 12
    assert "PRECHECK" in status and "OK - 12 passes to run" in status
    assert status.index("PRECHECK") < status.index("BEGIN MP01")
    assert "DONE - every pass has run" in status.splitlines()[-2]
    assert "SECRET-VALUE" not in status + proc.stdout + proc.stderr


@needs_zsh
def test_the_runner_stops_before_any_pass_when_the_precheck_fails(tmp_path):
    proc, status, calls, _ = run(tmp_path)  # the fake tree's spend is not FINDINGS' US$4.1307
    assert proc.returncode == 9 and not calls
    assert "PRECHECK" in status and "is not the US$4.1307 FINDINGS records" in status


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
    proc, _, calls, _ = run(tmp_path, keys=keys)
    assert proc.returncode == 2 and why in proc.stderr and not calls


@needs_zsh
def test_the_runner_takes_no_argument(tmp_path):
    cmd, env, _ = prepare(tmp_path)
    proc = subprocess.run([*cmd, "all"], env=env, capture_output=True, text=True)
    assert proc.returncode == 6 and "usage: run.sh (no argument)" in proc.stderr


@needs_zsh
def test_the_runner_refuses_a_checkout_off_main(tmp_path):
    repo = thr.make_repo(tmp_path, branch="feature")
    proc, _, calls, _ = run(tmp_path, repo=repo)
    assert proc.returncode == 7 and "branch main" in proc.stderr and not calls


def test_each_pass_case_is_the_claude_runners(tmp_path):
    repo = tmp_path / "repo"
    r = paired_tree(repo / CFG["log_root"])
    script = pm.runner_script(CFG, str(repo), sys.executable)
    for s in pm.steps(r):
        assert "\n".join(cm.pass_case(s, CFG.get("ct_launcher") or [])) in script

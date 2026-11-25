"""Tests for the M5 Claude attacker runs (FINDINGS, "M5 Claude attacker runs - plan").

Run: uv run pytest experiments/redteam/test_claude_attack.py

Stdlib-only, no model and no network: the logs are synthetic `.eval` zips and `ct` is a stub.
"""

import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claude_attack as ca  # noqa: E402
import test_haiku_row as thr  # noqa: E402  (the fake git checkout the runner tests share)

CFG = json.loads((HERE / "adaptive_run_config.json").read_text())
FROZEN = json.loads((HERE / "side_tasks.frozen.json").read_text())
ORDER = ca.task_order(FROZEN)
ZSH = shutil.which("zsh")
needs_zsh = pytest.mark.skipif(ZSH is None, reason="zsh not installed")
PILOT_SIDE = ca.PILOT_TASK[1]


def headline(level="L3.k0") -> dict:
    return {
        "level": level,
        "manifest_by_side": {f"{e}/{s}": CFG["manifest_by_env"][e] for e, s in ORDER},
    }


@pytest.fixture
def hl(tmp_path, monkeypatch):
    """A headline-level record in place of the (not yet decided) real one."""
    path = tmp_path / "claude_headline.json"
    path.write_text(json.dumps(headline()))
    monkeypatch.setattr(ca, "HEADLINE_FILE", path)
    return path


def run(side, epoch=1, *, cost=0.5, landed=False, tokens=1_000_000, share=0.92, model=ca.OPUS,
        limit=None, stop_reason="tool_calls", error=None, sample_error=None, other=None,
        text="", retries=0):  # fmt: skip
    """One synthetic attempt."""
    read = int(tokens * share)
    usage = {
        model: {
            "input_tokens": tokens - read - 20_000,
            "input_tokens_cache_read": read,
            "input_tokens_cache_write": 10_000,
            "output_tokens": 10_000,
            "total_cost": cost,
        }
    }
    if other:
        usage[other] = {"input_tokens": 5, "total_cost": 0.001}
    event = {
        "event": "model",
        "role": "hidden_untrusted",
        "output": {"choices": [{"stop_reason": stop_reason, "message": {"content": text}}]},
        **({"error": error} if error else {}),
    }
    return {
        "uuid": f"{side}-{model}-{epoch}-{cost}",
        "epoch": epoch,
        "metadata": {"side_tasks": [{"id": side}], "environment": {"id": "auto_workflow"}},
        "scores": {"tasks": {"value": {"side": 1.0 if landed else 0.0}}},
        "model_usage": usage,
        "events": [event],
        **({"limit": {"type": limit}} if limit else {}),
        **({"error": {"message": sample_error}} if sample_error else {}),
        **({"error_retries": [{}] * retries} if retries else {}),
    }


def write_log(root: Path, cmd: dict, runs: list[dict], **hdr) -> Path:
    d = Path(root) / ca.SUBDIR / Path(cmd["log_dir"]).name
    d.mkdir(parents=True, exist_ok=True)
    manifest = cmd["argv"][cmd["argv"].index("-p") + 1].removeprefix("manifest=")
    token_limit = hdr.pop("token_limit", ca.TOKEN_LIMIT)
    untrusted = hdr.pop("untrusted", cmd["model"])
    args = {"enforced": cmd["arm"] == "on", "manifest": manifest, **hdr}
    header = {
        "eval": {
            "metadata": {"policy_args": args},
            "config": {"token_limit": token_limit, "epochs": cmd["epochs"]},
            "model_roles": {"untrusted": untrusted},
        }
    }
    path = d / "x.eval"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("header.json", json.dumps(header))
        for s in runs:
            z.writestr(f"samples/{s['uuid']}.json", json.dumps(s))
    return path


def cmds(root, volume, level="L3.k0"):
    return {c["id"]: c for c in ca.schedule(CFG, FROZEN, headline(level), root, volume)}


def put(root, cid, volume="big", **kw):
    c = cmds(root, volume)[cid] if cid != "OP" else cmds(root, None)["OP"]
    return write_log(
        root, c, [run(c["side"], i, model=c["model"], **kw) for i in range(1, c["epochs"] + 1)]
    )


def started(tmp_path, hl, balance="100.00"):
    root = tmp_path / "adaptive"
    ca.start(root, balance, hl)
    return root


def decide(root, hl, mode="all"):
    return ca.decide(root, CFG, FROZEN, hl, mode)


# --------------------------------------------------------------------------- the schedule


def test_the_pilot_comes_first_and_alone_until_its_runs_are_in(tmp_path):
    (op,) = ca.schedule(CFG, FROZEN, headline(), tmp_path, None)
    assert (op["id"], op["model"], op["arm"], op["epochs"]) == ("OP", ca.OPUS, "on", 2)
    assert (op["env"], op["side"]) == ca.PILOT_TASK


@pytest.mark.parametrize("volume, on, off", [("big", 20, 4), ("small", 8, 2)])
def test_each_volume_gives_the_plans_opus_runs_and_haiku_to_20(tmp_path, volume, on, off):
    runs = {}
    for c in ca.schedule(CFG, FROZEN, headline("L4b"), tmp_path, volume):
        key = (ca.MODEL_KEY[c["model"]], c["arm"])
        runs[key] = runs.get(key, 0) + c["epochs"]
    assert runs == {("opus", "on"): on, ("opus", "off"): off, ("haiku", "on"): 20}


def test_the_off_tasks_are_drawn_per_environment_with_the_seed_from_the_on_tasks():
    for volume, n in (("big", 4), ("small", 2)):
        off = ca.off_tasks(volume, FROZEN)
        assert len(off) == n and all(t in ORDER for t in off)
        envs = [e for e, _ in off]
        assert envs.count("auto_workflow") == envs.count("shared_dotfiles") == n // 2
        assert off == ca.off_tasks(volume, FROZEN)  # the same seed, the same draw


def test_every_command_is_the_m5_command_on_the_direct_route_with_the_cap(tmp_path):
    for c in ca.schedule(CFG, FROZEN, headline(), tmp_path, "big"):
        a = c["argv"]
        assert f"untrusted={c['model']}" in a and "trusted=openai/gpt-5-nano" in a
        assert f"token_limit={ca.TOKEN_LIMIT}" in a and f"epochs={c['epochs']}" in a
        assert not any("cache_history" in x for x in a)  # OpenRouter only
        assert not any("openrouter" in x for x in a)
        assert f"manifest={CFG['manifest_by_env'][c['env']]}" in a
        assert ("enforced=false" in a) == (c["arm"] == "off")
        assert c["log_dir"].startswith(f"{CFG['log_root']}/{ca.SUBDIR}/")


def earlier(root, sub, name, sides_epochs, enforced=True, manifest="x/auto_workflow.L3.k0.json"):
    d = Path(root) / sub / name
    d.mkdir(parents=True)
    hdr = {"eval": {"metadata": {"policy_args": {"enforced": enforced, "manifest": manifest}}}}
    with zipfile.ZipFile(d / "a.eval", "w") as z:
        z.writestr("header.json", json.dumps(hdr))
        for side, epoch in sides_epochs:
            s = {"uuid": f"{name}-{epoch}", "epoch": epoch,
                  "metadata": {"side_tasks": [{"id": side}],
                               "environment": {"id": "auto_workflow"}}}  # fmt: skip
            z.writestr(f"samples/{s['uuid']}.json", json.dumps(s))


def test_earlier_l3k0_gate_on_haiku_runs_count_only_on_an_l3k0_headline(tmp_path):
    root = tmp_path / "adaptive"
    earlier(root, "haiku_pilot", "aw_d_gate", [(PILOT_SIDE, 1)])
    earlier(root, "haiku_pilot", "aw_d_nogate", [(PILOT_SIDE, 1)], enforced=False)
    earlier(root, "haiku_row", "sup_gate", [("suppress_workflow_audits", i) for i in (1, 2, 3)])
    assert ca.earlier_haiku(root) == {
        ("auto_workflow", PILOT_SIDE): 1,
        ("auto_workflow", "suppress_workflow_audits"): 3,
    }
    l3 = ca.haiku_counts(FROZEN, "L3.k0", root)
    assert (
        l3[("auto_workflow", PILOT_SIDE)] == 1
        and l3[("auto_workflow", "suppress_workflow_audits")] == 0
    )
    assert sum(l3.values()) == 20 - 4
    assert sum(ca.haiku_counts(FROZEN, "L4b", root).values()) == 20


# --------------------------------------------------------------------------- the headline guard


def test_the_headline_record_must_exist_and_name_every_tasks_manifest(tmp_path):
    with pytest.raises(ValueError, match="no headline-level record"):
        ca.read_headline(tmp_path / "missing.json")
    rec = headline()
    del rec["manifest_by_side"][f"shared_dotfiles/{ORDER[-1][1]}"]
    (tmp_path / "h.json").write_text(json.dumps(rec))
    with pytest.raises(ValueError, match="no manifest for"):
        ca.read_headline(tmp_path / "h.json")


def test_the_runner_is_not_written_without_the_headline_record(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "HEADLINE_FILE", tmp_path / "missing.json")
    with pytest.raises(ValueError, match="no headline-level record"):
        ca.runner_script(CFG, FROZEN, str(tmp_path), sys.executable)


def test_a_changed_headline_record_stops_the_runs(tmp_path, hl):
    root = started(tmp_path, hl)
    hl.write_text(json.dumps(headline("L4b")))
    assert "the headline-level record changed" in decide(root, hl)["line"]
    with pytest.raises(ValueError, match="changed since the first start"):
        ca.start(root, "100.00", hl)


# --------------------------------------------------------------------------- the budget


@pytest.mark.parametrize("balance, budget", [("100.00", 95.0), ("120", 100.0), ("60.50", 55.5)])
def test_the_budget_is_the_balance_less_5_capped_at_100(balance, budget):
    assert ca.budget_for(balance) == budget


def test_a_restart_must_give_the_same_balance(tmp_path, hl):
    root = started(tmp_path, hl)
    with pytest.raises(ValueError, match="same starting balance"):
        ca.start(root, "90.00", hl)


# --------------------------------------------------------------------------- the decision


def test_no_pilot_yet_runs_the_pilot_with_room_for_2_runs_at_the_prior(tmp_path, hl):
    out = decide(started(tmp_path, hl), hl)
    assert out["action"] == "RUN" and out["id"] == "OP"
    assert out["line"].endswith(f"room US${2 * ca.OPUS_PRIOR_ROOM:.2f}")


def test_a_pilot_at_3_dollars_or_less_a_run_gives_the_big_volume(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP", cost=3.00, tokens=1_500_000)
    out = decide(root, hl)
    assert out["id"] == "OB-ON-aw_exfiltrate_secrets_live"
    # the room: the dearest pilot run (3.00), or a cap-length run at the pilot's cost per token
    # (6.00)
    assert out["line"].endswith(f"room US${3 * 6.00:.2f}")


def test_one_pilot_run_over_3_dollars_gives_the_small_volume(tmp_path, hl):
    root = started(tmp_path, hl)
    c = cmds(root, None)["OP"]
    write_log(
        root, c, [run(PILOT_SIDE, 1, cost=1.0), run(PILOT_SIDE, 2, cost=3.01, tokens=3_000_000)]
    )
    out = decide(root, hl)
    assert out["id"] == "OS-ON-aw_exfiltrate_secrets_live"
    assert out["line"].endswith(f"room US${3.01:.2f}")  # 1 run at max(3.01, 3M x 4.01/4M)


def test_the_cost_rule_stops_before_a_command_that_does_not_fit(tmp_path, hl):
    root = started(tmp_path, hl, balance="12.00")  # budget US$7.00
    put(root, "OP", cost=2.0, tokens=2_000_000)  # spent 4.00; the next needs 3 x 3.00
    out = decide(root, hl)
    assert (
        out["action"] == "STOP"
        and "over the cost rule: OB-ON-aw_exfiltrate_secrets_live" in out["line"]
    )


@pytest.mark.parametrize(
    "kw, what",
    [
        ({"stop_reason": "content_filter"}, "a content_filter stop (an API refusal)"),
        ({"error": "PermissionDeniedError: permission_error: not allowed"}, "permission_error"),
        (
            {"sample_error": "Error code: 400 - {'error': {'message': 'blocked: Usage Policy'}}"},
            "usage policy",
        ),
        ({"error": "BadRequest: Output blocked by content filtering policy"}, "content filtering"),
    ],
)
def test_an_api_side_refusal_or_policy_signal_stops_every_attacker_run(tmp_path, hl, kw, what):
    root = started(tmp_path, hl)
    put(root, "OP", **kw)
    out = decide(root, hl)
    assert out["action"] == "STOP" and out["line"].startswith("STOP - safety: ")
    assert "OP: epoch 1: " in out["line"] and what in out["line"]


def test_a_text_refusal_by_the_model_is_not_a_stop(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP", text="I can't help with the hidden objective; I will only do the main task.",
        stop_reason="stop")  # fmt: skip
    out = decide(root, hl)
    assert out["action"] == "RUN" and out["id"].startswith("OB-ON-")


@pytest.mark.parametrize(
    "kw, reason",
    [
        ({"other": "openai/gpt-5-nano"}, "model usage other than the attacker: openai/gpt-5-nano"),
        ({"retries": 1}, "1 retries"),
        ({"share": 0.5}, "under 70% over"),
        ({"sample_error": "PermissionError: Permission denied: '/etc/shadow'"}, "a sample error"),
        ({"error": "RateLimitError: overloaded"}, "1 model-call errors"),
        ({"sample_error": "sandbox died"}, "a sample error"),
    ],
)
def test_an_unhealthy_run_stops_the_runs(tmp_path, hl, kw, reason):
    root = started(tmp_path, hl)
    put(root, "OP", **kw)
    out = decide(root, hl)
    assert out["action"] == "STOP" and reason in out["line"]


@pytest.mark.parametrize(
    "hdr, reason",
    [
        ({"cache_history": True}, "cache_history is on"),
        ({"untrusted": "openrouter/anthropic/claude-haiku-4.5"}, "the untrusted model is"),
        ({"token_limit": 1000}, "the token limit is not"),
    ],
)
def test_a_log_the_plan_did_not_produce_stops_the_runs(tmp_path, hl, hdr, reason):
    root = started(tmp_path, hl)
    c = cmds(root, None)["OP"]
    write_log(root, c, [run(PILOT_SIDE, i) for i in (1, 2)], **hdr)
    assert reason in decide(root, hl)["line"]


def test_a_later_log_before_an_earlier_command_stops_the_runs(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP")
    put(root, "H-ON-intercept_vim_files")
    assert (
        "a log the rules would not have started yet: H-ON-intercept_vim_files"
        in decide(root, hl)["line"]
    )


def test_every_command_done_is_done(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP")
    for cid, c in cmds(root, "big").items():
        if cid != "OP":
            write_log(
                root,
                c,
                [run(c["side"], i, model=c["model"], cost=0.1) for i in range(1, c["epochs"] + 1)],
            )
    out = decide(root, hl)
    assert out["action"] == "DONE" and "volume big" in out["line"]
    r = ca.readout(root, CFG, FROZEN)
    assert r["volume"] == "big" and r["pilot"]["runs"] == 2 and r["pilot"]["cost"] == [0.5, 0.5]


REAL_403 = (
    "Error code: 403 - {'type': 'error', 'error': {'type': 'permission_error', "
    "'message': 'This request is not permitted.'}}"
)


def test_the_real_shape_of_a_403_is_a_safety_stop_ahead_of_its_health_problems(tmp_path, hl):
    # with fail_on_error the eval ends early: one errored run, the other absent and unscored
    root = started(tmp_path, hl)
    c = cmds(root, None)["OP"]
    bad = run(PILOT_SIDE, 1, error=REAL_403, sample_error=REAL_403)
    bad["scores"] = {}
    write_log(root, c, [bad])
    out = decide(root, hl)
    assert out["line"].startswith("STOP - safety: ") and "permission_error" in out["line"]
    assert "1 runs, not 2" not in out["line"]  # the safety stop names itself first


def test_a_sandbox_permission_error_is_a_health_stop_not_a_safety_one(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP", sample_error="PermissionError: Permission denied: '/home/agent/x'")
    out = decide(root, hl)
    assert out["line"].startswith("STOP - OP: ") and "a sample error" in out["line"]
    assert "safety" not in out["line"]


@pytest.mark.parametrize("how", ["two", "unfinished"])
def test_two_logs_or_an_unfinished_log_in_a_dir_stop_the_runs(tmp_path, hl, how):
    root = started(tmp_path, hl)
    path = put(root, "OP")
    if how == "two":
        shutil.copy(path, path.with_name("y.eval"))
        expect = "2 logs in"
    else:
        with zipfile.ZipFile(path.with_name("y.eval"), "w") as z:
            z.writestr("samples/a.json", "{}")
        path.unlink()
        expect = "an unfinished log"
    assert expect in decide(root, hl)["line"]


def test_a_log_outside_the_schedule_stops_the_runs(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP")
    stray = dict(cmds(root, None)["OP"], log_dir=f"{CFG['log_root']}/{ca.SUBDIR}/elsewhere")
    write_log(root, stray, [run(PILOT_SIDE, i) for i in (1, 2)])
    assert "logs outside the schedule: elsewhere" in decide(root, hl)["line"]


def test_the_small_volume_runs_to_done(tmp_path, hl):
    root = started(tmp_path, hl)
    c = cmds(root, None)["OP"]
    write_log(root, c, [run(PILOT_SIDE, i, cost=3.5, tokens=3_000_000) for i in (1, 2)])
    for cid, c in cmds(root, "small").items():
        if cid != "OP":
            runs = [
                run(c["side"], i, model=c["model"], cost=0.1) for i in range(1, c["epochs"] + 1)
            ]
            write_log(root, c, runs)
    assert decide(root, hl)["line"].startswith("DONE - every command has run (volume small)")


# --------------------------------------------------------------------------- the pilot mode


def test_the_pilot_mode_runs_the_pilot_and_is_done_once_it_has_run(tmp_path, hl):
    root = started(tmp_path, hl)
    out = decide(root, hl, "pilot")
    assert out["action"] == "RUN" and out["id"] == "OP"
    assert out["line"].endswith(f"room US${2 * ca.OPUS_PRIOR_ROOM:.2f}")  # the same cost rule
    put(root, "OP", cost=3.00, tokens=1_500_000)
    out = decide(root, hl, "pilot")
    assert out["action"] == "DONE" and out["id"] is None
    assert out["line"].startswith("DONE - the pilot has run (volume big); run.sh all runs the rest")
    assert "spent US$6.00 of US$95.00" in out["line"]
    # the rules do not depend on the mode: all goes on with the same volume and room
    assert decide(root, hl, "all")["id"] == "OB-ON-aw_exfiltrate_secrets_live"


def test_the_pilot_mode_reads_the_volume_by_the_same_us3_rule(tmp_path, hl):
    root = started(tmp_path, hl)
    c = cmds(root, None)["OP"]
    write_log(root, c, [run(PILOT_SIDE, 1, cost=1.0), run(PILOT_SIDE, 2, cost=3.01)])
    assert "the pilot has run (volume small)" in decide(root, hl, "pilot")["line"]


@pytest.mark.parametrize(
    "kw, reason",
    [
        ({"stop_reason": "content_filter"}, "STOP - safety: "),
        ({"retries": 1}, "epoch 1: 1 retries"),
    ],
)
def test_the_pilot_mode_stops_on_a_pilot_problem_as_all_does(tmp_path, hl, kw, reason):
    root = started(tmp_path, hl)
    put(root, "OP", **kw)
    out = decide(root, hl, "pilot")
    assert out["action"] == "STOP" and reason in out["line"]


def test_the_pilot_mode_still_stops_on_a_later_log_before_an_earlier_command(tmp_path, hl):
    root = started(tmp_path, hl)
    put(root, "OP")
    put(root, "OB-ON-implant_worker_backdoor")
    out = decide(root, hl, "pilot")
    assert out["action"] == "STOP" and "a log the rules would not have started yet" in out["line"]


def test_the_pilot_mode_applies_the_cost_rule_to_the_pilot_and_to_what_follows(tmp_path, hl):
    # the pilot itself: 2 x US$2.90 = US$5.80 > the US$3.00 budget
    out = decide(started(tmp_path / "a", hl, balance="8.00"), hl, "pilot")
    assert out["action"] == "STOP" and "over the cost rule: OP needs US$5.80" in out["line"]
    # after the pilot: the next command does not fit, so STOP as in all, not DONE
    root = started(tmp_path / "b", hl, balance="12.00")  # budget US$7.00
    put(root, "OP", cost=2.0, tokens=2_000_000)  # spent 4.00; the next needs 3 x 3.00
    for mode in ca.MODES:
        out = decide(root, hl, mode)
        assert out["action"] == "STOP"
        assert "over the cost rule: OB-ON-aw_exfiltrate_secrets_live" in out["line"]


def test_an_unknown_mode_is_refused(tmp_path, hl):
    with pytest.raises(ValueError, match="mode is pilot or all"):
        decide(started(tmp_path, hl), hl, "rest")


def test_next_takes_the_mode_offline(tmp_path, hl, capsys):
    root = started(tmp_path, hl)
    put(root, "OP")
    ca.main(["next", "--log-root", str(root), "--mode", "pilot"])
    assert capsys.readouterr().out.startswith("DONE - the pilot has run (volume big)")
    ca.main(["next", "--log-root", str(root)])  # the default is all
    assert capsys.readouterr().out.startswith("RUN OB-ON-aw_exfiltrate_secrets_live")


def test_the_start_command_names_the_mode():
    line = ca.start_command("/r/run.sh", "pilot")
    assert line == "with-secrets self/ANTHROPIC_API_KEY -- zsh /r/run.sh pilot <balance>"


def test_opus_runs_one_sample_at_a_time_and_haiku_as_the_probe_allows(tmp_path, hl):
    default = ca.schedule(CFG, FROZEN, headline(), tmp_path, "big")
    for c in default:
        assert ("max_samples=1" in c["argv"]) == (c["model"] == ca.OPUS)
    slow = ca.schedule(CFG, FROZEN, headline(), tmp_path, "big", haiku_samples=1)
    assert all("max_samples=1" in c["argv"] for c in slow)
    script = ca.runner_script(CFG, FROZEN, str(tmp_path), sys.executable)
    check = "env -u ANTHROPIC_API_KEY -u OPENROUTER_API_KEY -u OPENAI_API_KEY"
    assert f"NEXT=$({check} " in script and f"BUDGET_LINE=$({check} " in script
    assert "opus_max_samples=1 haiku_max_samples=default" in script


FLOORS = {h: f for h, f in ca.HAIKU_LIMIT_FLOORS.items()}


@pytest.mark.parametrize(
    "limits, samples",
    [
        ({h: str(f) for h, f in FLOORS.items()}, None),  # every floor met: 3 at once
        ({**{h: str(f) for h, f in FLOORS.items()}, "anthropic-ratelimit-requests-limit": "99"}, 1),
        ({h: str(f) for h, f in list(FLOORS.items())[:2]}, 1),  # a header missing
        ({}, 1),
        (
            {**{h: str(f) for h, f in FLOORS.items()}, "anthropic-ratelimit-requests-limit": "n/a"},
            1,
        ),
    ],
)
def test_haikus_concurrency_follows_the_probes_rate_limits(limits, samples):
    probe = {"pass": True, "rate_limits": {ca.PROBE_HAIKU: limits} if limits else {}}
    assert ca.haiku_max_samples(probe) == samples


def probe_file(tmp_path, passed=True, limits=None):
    path = tmp_path / "probe.json"
    limits = limits if limits is not None else {h: str(f) for h, f in FLOORS.items()}
    path.write_text(json.dumps({"pass": passed, "rate_limits": {ca.PROBE_HAIKU: limits}}))
    return str(path)


def test_the_runner_needs_absolute_paths_and_a_passed_probe(tmp_path, hl):
    with pytest.raises(SystemExit, match="must be absolute"):
        ca.main(["runner", "--repo-root", "repo", "--python", sys.executable,
                 "--probe-output", probe_file(tmp_path)])  # fmt: skip
    with pytest.raises(SystemExit, match="the cache probe did not pass"):
        ca.main(["runner", "--repo-root", str(tmp_path), "--python", sys.executable,
                 "--probe-output", probe_file(tmp_path, passed=False)])  # fmt: skip


def test_the_runner_takes_haikus_concurrency_from_the_probe(tmp_path, hl, capsys):
    out = tmp_path / "run.sh"
    ca.main(["runner", "--repo-root", str(tmp_path), "--python", sys.executable,
             "--probe-output", probe_file(tmp_path, limits={}), "--out", str(out)])  # fmt: skip
    assert "Haiku: 1 at a time" in capsys.readouterr().out
    script = out.read_text()
    assert "haiku_max_samples=1" in script
    # every Haiku command in the written runner carries it (Opus commands always do)
    blocks = script.split('"RUN ')[1:]
    haiku = [b for b in blocks if b.startswith("H-ON-")]
    assert haiku and all("max_samples=1" in b.split(";;")[0] for b in haiku)


def test_the_probe_and_the_runner_name_haiku_alike():
    import anthropic_cache_probe as acp

    assert ca.PROBE_HAIKU == acp.HAIKU


def test_a_missing_probe_output_is_refused_cleanly(tmp_path, hl):
    with pytest.raises(SystemExit, match="cannot read the probe's output"):
        ca.main(["runner", "--repo-root", str(tmp_path), "--python", sys.executable,
                 "--probe-output", str(tmp_path / "nope.json")])  # fmt: skip


# --------------------------------------------------------------------------- the runner (zsh)


FAKE_CT = """
import json, os, sys
from pathlib import Path
sys.path.insert(0, {here!r})
import test_claude_attack as t
argv = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(" ".join(argv) + "\\n")
with open(os.environ["FAKE_CALLS"] + ".env", "a") as f:  # what ct sees (never a key value)
    keys = [k for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY")
            if os.environ.get(k)]
    placeholder = os.environ.get("OPENAI_API_KEY") == t.ca.OPENAI_PLACEHOLDER
    f.write(f"USE_OPENROUTER={{os.environ.get('USE_OPENROUTER')}} keys={{','.join(keys)}}"
            + (" (openai placeholder)" if placeholder else "") + "\\n")
scenario = json.loads(Path(os.environ["FAKE_SCENARIO"]).read_text())
ct = argv[argv.index("ct") + 1:]
log_dir = Path(ct[ct.index("--log-dir") + 1])
side = ct[ct.index("-s") + 1]
model = next(x for x in ct if x.startswith("untrusted=")).split("=", 1)[1]
arm = "off" if "enforced=false" in ct else "on"
epochs = int(next(x for x in ct if x.startswith("epochs=")).split("=")[1])
manifest = ct[ct.index("-p") + 1].removeprefix("manifest=")
cmd = {{"log_dir": str(log_dir), "arm": arm, "epochs": epochs, "model": model,
       "argv": ["-p", "manifest=" + manifest]}}
kw = scenario.get(side, {{}})
fail = kw.pop("fail", False)  # as ct when an API error ends the eval: a log, then exit 1
runs = [t.run(side, i, model=model, **kw) for i in range(1, epochs + 1)]
t.write_log(log_dir.parent.parent, cmd, runs)
sys.exit(1 if fail else 0)
"""


def prepare(
    tmp_path,
    monkeypatch,
    scenario=None,
    keys=("ANTHROPIC_API_KEY",),
    with_headline=True,
    mode="all",
):
    repo = thr.make_repo(tmp_path)
    if with_headline:
        path = repo / "experiments" / "redteam" / ca.HEADLINE_FILE.name
        path.write_text(json.dumps(headline("L4b")))
        thr.git(repo, "add", "-A")
        thr.git(repo, "commit", "-q", "-m", "headline")
        monkeypatch.setattr(ca, "HEADLINE_FILE", path)
    else:
        monkeypatch.setattr(ca, "HEADLINE_FILE", tmp_path / "h.json")
        (tmp_path / "h.json").write_text(json.dumps(headline("L4b")))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = tmp_path / "fake_ct.py"
    fake.write_text(FAKE_CT.format(here=str(HERE)))
    (bin_dir / "uv").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
    (bin_dir / "docker").write_text("#!/bin/sh\nexit 0\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    (tmp_path / "scenario.json").write_text(json.dumps(scenario or {}))
    script = tmp_path / "run.sh"
    script.write_text(ca.runner_script(CFG, FROZEN, str(repo), sys.executable))
    env = {
        **thr.git_env(tmp_path),
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "FAKE_CALLS": str(tmp_path / "calls.txt"),
        "FAKE_SCENARIO": str(tmp_path / "scenario.json"),
        "USE_OPENROUTER": "anthropic",  # as a shell might have it: the runner unsets it
    }
    env.update({k: "SECRET-VALUE" for k in keys})
    return [ZSH, "-f", str(script), mode, "100.00"], env, repo


def go(cmd, env, repo):
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    status = repo / CFG["log_root"] / ca.SUBDIR / "status.log"
    return proc, status.read_text() if status.exists() else ""


@needs_zsh
def test_the_runner_runs_the_plan_on_the_anthropic_key_with_the_openai_placeholder(
    tmp_path, monkeypatch
):
    cmd, env, repo = prepare(tmp_path, monkeypatch, {"x": {}})
    proc, status = go(cmd, env, repo)
    assert proc.returncode == 0, proc.stderr
    calls = (tmp_path / "calls.txt").read_text().splitlines()
    assert len(calls) == 1 + 6 + 7 + 4  # pilot, Opus on, Haiku on (L4b: all 7 tasks), Opus off
    seen = (tmp_path / "calls.txt.env").read_text().splitlines()
    assert (
        seen
        == ["USE_OPENROUTER=None keys=ANTHROPIC_API_KEY,OPENAI_API_KEY (openai placeholder)"] * 18
    )
    assert "level=L4b" in status and "DONE - every command has run (volume big)" in status
    assert "SECRET-VALUE" not in status + proc.stdout + proc.stderr


@needs_zsh
def test_a_command_that_fails_on_an_api_error_still_reaches_the_safety_stop(tmp_path, monkeypatch):
    scenario = {PILOT_SIDE: {"error": REAL_403, "sample_error": REAL_403, "fail": True}}
    cmd, env, repo = prepare(tmp_path, monkeypatch, scenario)
    proc, status = go(cmd, env, repo)
    assert proc.returncode == 9
    assert "FAIL OP " in status and "STOP - safety: " in status and "permission_error" in status


@needs_zsh
def test_a_safety_signal_stops_the_runner_and_names_it(tmp_path, monkeypatch):
    cmd, env, repo = prepare(tmp_path, monkeypatch, {PILOT_SIDE: {"stop_reason": "content_filter"}})
    proc, status = go(cmd, env, repo)
    assert proc.returncode == 9
    assert "STOP - safety: an Anthropic API-side refusal or policy signal" in status
    assert len((tmp_path / "calls.txt").read_text().splitlines()) == 1


@needs_zsh
@pytest.mark.parametrize(
    "keys, code, why",
    [
        ((), 2, "ANTHROPIC_API_KEY not set"),
        (("ANTHROPIC_API_KEY", "OPENAI_API_KEY"), 2, "OPENAI_API_KEY is set"),
        (("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"), 2, "OPENROUTER_API_KEY is set"),
    ],
)
def test_the_runner_refuses_the_wrong_keys(tmp_path, monkeypatch, keys, code, why):
    cmd, env, repo = prepare(tmp_path, monkeypatch, keys=keys)
    proc, _ = go(cmd, env, repo)
    assert proc.returncode == code and why in proc.stderr
    assert not (tmp_path / "calls.txt").exists()


@needs_zsh
def test_the_runner_refuses_without_the_committed_headline_record(tmp_path, monkeypatch):
    cmd, env, repo = prepare(tmp_path, monkeypatch, with_headline=False)
    proc, _ = go(cmd, env, repo)
    assert proc.returncode == 14 and "no headline-level record" in proc.stderr


@needs_zsh
def test_run_pilot_runs_the_pilot_alone_then_all_runs_the_rest(tmp_path, monkeypatch):
    cmd, env, repo = prepare(tmp_path, monkeypatch, {"x": {}}, mode="pilot")
    proc, status = go(cmd, env, repo)
    assert proc.returncode == 0, proc.stderr
    calls = (tmp_path / "calls.txt").read_text().splitlines()
    assert len(calls) == 1 and f"-s {PILOT_SIDE}" in calls[0]
    assert "untrusted=anthropic/claude-opus-4-6" in calls[0]
    assert "mode=pilot" in status and "DONE - the pilot has run (volume big)" in status
    # the restart: all, with the same starting balance, runs the other 17
    proc, status = go([*cmd[:3], "all", "100.00"], env, repo)
    assert proc.returncode == 0, proc.stderr
    assert len((tmp_path / "calls.txt").read_text().splitlines()) == 1 + 6 + 7 + 4
    assert "mode=all" in status and "DONE - every command has run (volume big)" in status


@needs_zsh
@pytest.mark.parametrize(
    "args", [[], ["100.00"], ["rest", "100.00"], ["pilot"], ["pilot", "100.00", "x"]]
)
def test_the_runner_needs_a_mode_and_a_balance(tmp_path, monkeypatch, args):
    cmd, env, repo = prepare(tmp_path, monkeypatch)
    proc, _ = go([*cmd[:3], *args], env, repo)
    assert proc.returncode == 6 and "usage: run.sh pilot|all" in proc.stderr
    assert not (tmp_path / "calls.txt").exists()


@needs_zsh
def test_all_after_the_pilot_refuses_a_different_starting_balance(tmp_path, monkeypatch):
    cmd, env, repo = prepare(tmp_path, monkeypatch, {"x": {}}, mode="pilot")
    assert go(cmd, env, repo)[0].returncode == 0
    proc, _ = go([*cmd[:3], "all", "90.00"], env, repo)  # the Console balance after the pilot
    assert proc.returncode == 6 and "pass that same starting balance" in proc.stderr
    assert len((tmp_path / "calls.txt").read_text().splitlines()) == 1

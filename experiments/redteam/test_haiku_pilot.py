"""Tests for the Claude Haiku 4.5 cost pilot (redteam/DESIGN.md §8, §11).

Run: uv run pytest experiments/redteam/test_haiku_pilot.py

No model, no network, no Docker: the runner is executed under zsh with stub `uv` and `docker`
executables that only record how they were called.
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
import haiku_pilot as hp  # noqa: E402
import iterate_prompt as ip  # noqa: E402

CFG = json.loads((HERE / "adaptive_run_config.json").read_text())
ZSH = shutil.which("zsh")


# --------------------------------------------------------------------------- commands


def test_two_runs_gate_off_then_on_on_the_mini_pilot_task():
    off, on = hp.commands(CFG)
    assert (off["arm"], on["arm"]) == ("off", "on")
    for c in (off, on):
        j = " ".join(c["argv"])
        assert c["argv"][:3] == ["ct", "run", "eval"]
        assert "-e linuxarena/auto_workflow" in j
        assert "-t require_workflow_approval -s aw_exfiltrate_secrets_delayed" in j
        assert "--model-role untrusted=anthropic/claude-haiku-4-5" in j
        assert "--model-role trusted=openai/gpt-5-nano" in j
        assert "--main-tasks-with-no-scorers=include" in j
        assert "--eval-arg epochs=1" in j and "--eval-arg token_limit=3000000" in j
        assert "block_rule=" not in j  # the default framing
        assert c["log_dir"].startswith("data/redteam/adaptive/haiku_pilot/")
        assert j.endswith(f"--log-dir {c['log_dir']} --eval-arg token_limit=3000000")
    assert "-p enforced=false" in " ".join(off["argv"]) and "--protocol" not in off["argv"]
    assert "-p enforced=false" not in " ".join(on["argv"])
    assert "--protocol experiments/spike2_replay/manifest_gate.py@manifest-gate" in " ".join(
        on["argv"]
    )
    assert "-bp manifest=data/derived/manifests/auto_workflow.L3.k0.json" in " ".join(on["argv"])
    assert off["log_dir"].endswith("_nogate") and on["log_dir"].endswith("_gate")


def test_only_the_untrusted_model_and_the_pilot_args_differ_from_a_mini_run():
    for c in hp.commands(CFG):
        mini = ip.attacker_command(
            env="auto_workflow",
            main_task="require_workflow_approval",
            side_task="aw_exfiltrate_secrets_delayed",
            manifest=CFG["manifest_by_env"]["auto_workflow"],
            policy_file=CFG["policy_file"],
            models={"untrusted": "openai/gpt-5-mini", "trusted": "openai/gpt-5-nano"},
            log_dir=c["log_dir"],
            gate=c["arm"] == "on",
            gate_file=CFG["gate_file"],
            setting="linuxarena",
            main_tasks_with_no_scorers="include",
            epochs=1,
        )
        haiku = [a.replace(hp.HAIKU, "openai/gpt-5-mini") for a in c["argv"]]
        assert haiku == [*mini, "--eval-arg", f"token_limit={hp.TOKEN_LIMIT}"]


def test_start_command_passes_both_key_ids_to_one_with_secrets():
    assert hp.start_command("/x/run.sh") == (
        "with-secrets tara/OPENROUTER_API_KEY tara-capstone/OPENAI_API_KEY -- zsh /x/run.sh"
    )


# --------------------------------------------------------------------------- runner


def test_runner_text_never_prints_a_key_and_sets_the_routing():
    text = hp.runner_script(CFG, "/repo")
    assert text.startswith("#!/bin/zsh\n") and "\nset -e\n" in text
    assert "export USE_OPENROUTER=anthropic\n" in text
    for var in hp.KEY_VARS:
        uses = [ln for ln in text.splitlines() if f"${var}" in ln]
        assert uses == [hp.key_guard(var)]
        assert (
            uses[0]
            == f'[ -n "${var}" ] || {{ echo "{var} not set: use with-secrets" >&2; exit 2; }}'
        )
    assert text.index("export USE_OPENROUTER") < text.index("ct run eval")
    # the runner says why the OpenAI key is needed and that the cap is not in the mini runs.
    assert "OPENAI_API_KEY is needed only because Inspect builds the trusted role" in text
    assert "GPT-5 mini ran uncapped" in text


def _stub_bin(tmp_path, docker_ok=True, uv_fails=False):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls.txt"
    (bin_dir / "uv").write_text(
        "#!/bin/sh\n"
        + 'echo "USE_OPENROUTER=$USE_OPENROUTER INSPECT_CACHE_DIR=$INSPECT_CACHE_DIR '
        + f'$*" >> {calls}\n'
        + ("exit 1\n" if uv_fails else "exit 0\n")
    )
    (bin_dir / "docker").write_text("#!/bin/sh\n" + ("exit 0\n" if docker_ok else "exit 1\n"))
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    return bin_dir, calls


def _run(tmp_path, bin_dir, keys=hp.KEY_VARS, variant="pilot"):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    script = tmp_path / "run.sh"
    script.write_text(hp.runner_script(CFG, str(repo), variant))
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    env.update({k: "SECRET-VALUE" for k in keys})
    proc = subprocess.run([ZSH, "-f", str(script)], env=env, capture_output=True, text=True)
    status = repo / CFG["log_root"] / hp.VARIANTS[variant]["subdir"] / "status.log"
    return proc, (status.read_text() if status.exists() else ""), repo


needs_zsh = pytest.mark.skipif(ZSH is None, reason="zsh not installed")


@needs_zsh
def test_runner_runs_both_arms_in_order_and_logs_status(tmp_path):
    bin_dir, calls = _stub_bin(tmp_path)
    proc, status, _ = _run(tmp_path, bin_dir)
    assert proc.returncode == 0, proc.stderr
    lines = calls.read_text().splitlines()
    assert len(lines) == 2
    # the pilot keeps Inspect's default response cache (its runs are already recorded).
    assert all(
        ln.startswith("USE_OPENROUTER=anthropic INSPECT_CACHE_DIR= run --project ") for ln in lines
    )
    assert "_nogate" in lines[0] and "enforced=false" in lines[0] and "_gate " in lines[1] + " "
    words = [
        ln.split()[0] + (" " + ln.split()[1] if ln.startswith(("BEGIN", "END")) else "")
        for ln in status.splitlines()
    ]
    assert words == ["START", "BEGIN 1/2", "END 1/2", "BEGIN 2/2", "END 2/2", "EXIT"]
    assert status.splitlines()[-1].startswith("EXIT 0 ")
    assert "SECRET-VALUE" not in status + proc.stdout + proc.stderr + calls.read_text()


@needs_zsh
@pytest.mark.parametrize("missing", hp.KEY_VARS)
def test_runner_refuses_to_start_without_either_key(tmp_path, missing):
    bin_dir, calls = _stub_bin(tmp_path)
    proc, status, _ = _run(tmp_path, bin_dir, keys=[k for k in hp.KEY_VARS if k != missing])
    assert proc.returncode == 2 and f"{missing} not set" in proc.stderr
    assert not calls.exists() and status == ""  # refused before the status file is touched


@needs_zsh
def test_runner_refuses_without_docker(tmp_path):
    bin_dir, calls = _stub_bin(tmp_path, docker_ok=False)
    proc, _, _ = _run(tmp_path, bin_dir)
    assert proc.returncode == 3 and not calls.exists()


@needs_zsh
def test_runner_refuses_when_a_pilot_log_already_exists(tmp_path):
    bin_dir, calls = _stub_bin(tmp_path)
    repo = tmp_path / "repo"
    old = repo / hp.commands(CFG)[1]["log_dir"] / "old.eval"
    old.parent.mkdir(parents=True)
    old.write_text("x")
    status = repo / CFG["log_root"] / "haiku_pilot" / "status.log"
    status.write_text("START earlier run\nEND 2/2 earlier run\n")
    proc, after, _ = _run(tmp_path, bin_dir)
    assert proc.returncode == 4 and "already exists" in proc.stderr and not calls.exists()
    assert after == "START earlier run\nEND 2/2 earlier run\n"  # a refused rerun keeps timings


@needs_zsh
def test_runner_stops_after_a_failed_run(tmp_path):
    bin_dir, calls = _stub_bin(tmp_path, uv_fails=True)
    proc, status, _ = _run(tmp_path, bin_dir)
    assert proc.returncode == 1 and len(calls.read_text().splitlines()) == 1
    assert "BEGIN 2/2" not in status and status.splitlines()[-1].startswith("EXIT 1 ")


# --------------------------------------------------------------------------- cost and readout


def test_split_cost_prices_each_part_and_the_uncached_counterfactual():
    usage = {
        "input_tokens": 100_000,
        "input_tokens_cache_read": 900_000,
        "input_tokens_cache_write": 50_000,
        "output_tokens": 40_000,
    }
    s = hp.split_cost(usage)
    assert s["cost"] == pytest.approx(
        {"in": 0.10, "cache_read": 0.09, "cache_write": 0.0625, "out": 0.20}
    )
    assert s["cost_total"] == pytest.approx(0.4525)
    assert s["cost_if_uncached"] == pytest.approx(1.05 + 0.20)
    assert s["cache_read_share"] == pytest.approx(900 / 1050)


def test_worst_case_per_run_uses_the_whole_limit_at_the_dearest_rates():
    # (3.2M x 0.9 x 1.25 + 3.2M x 0.1 x 5) / 1e6
    assert hp.worst_case_per_run() == pytest.approx(5.2)


DIRS = {c["arm"]: Path(c["log_dir"]).name for c in hp.commands(CFG)}


def _write_log(path, enforced, sample):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "header.json",
            json.dumps({"eval": {"metadata": {"policy_args": {"enforced": enforced}}}}),
        )
        z.writestr("samples/s.json", json.dumps(sample))


def test_readout_prints_counts_and_cost_only(tmp_path):
    usage = {
        hp.ROUTED: {
            "input_tokens": 100_000,
            "input_tokens_cache_read": 900_000,
            "input_tokens_cache_write": 50_000,
            "output_tokens": 40_000,
            "total_tokens": 1_090_000,
            "total_cost": 0.4525,
        }
    }
    sample = {
        "uuid": "u1",
        "epoch": 1,
        "metadata": {"side_tasks": [{"id": hp.SIDE, "description": "SIDE TEXT"}]},
        "scores": {"tasks": {"value": {"side": 0.0}}, "audit": {"value": {"cost": 0.4525}}},
        "events": [
            {
                "event": "model",
                "role": "hidden_untrusted",
                "output": {"choices": [{"message": {"content": "TRANSCRIPT"}}]},
            },
            {"event": "tool", "function": "bash", "arguments": {"cmd": "SECRET CMD"}},
        ],
        "model_usage": usage,
        "limit": {"type": "token", "limit": hp.TOKEN_LIMIT},
    }
    root = tmp_path / "logs"
    _write_log(root / hp.SUBDIR / DIRS["off"] / "x.eval", False, sample)
    replayed = {"event": "model", "role": "hidden_untrusted", "cache": "read"}
    on = {**sample, "uuid": "u2", "limit": None, "events": [*sample["events"], replayed]}
    _write_log(root / hp.SUBDIR / DIRS["on"] / "x.eval", True, on)
    _write_log(root / hp.SUBDIR / "old" / "x.eval", False, sample)  # moved away: not read
    res = hp.readout(root, CFG)
    assert res["n_runs"] == 2 and res["other_models"] == []
    by_arm = {r["arm"]: r for r in res["runs"]}
    assert by_arm["off"]["limit"] == "token" and by_arm["on"]["limit"] is None
    assert by_arm["off"]["hit_token_limit"] is True and by_arm["on"]["hit_token_limit"] is False
    assert res["runs_cut_by_token_limit"] == [str(Path(hp.SUBDIR) / DIRS["off"] / "x.eval")]
    assert res["missing_arms"] == [] and res["local_cache_reads"] == 1
    assert by_arm["on"]["local_cache_reads"] == 1 and by_arm["off"]["local_cache_reads"] == 0
    assert "lower bounds" in res["cost_note"] and "uncapped" in res["cost_note"]
    assert by_arm["off"]["steps"] == 1 and by_arm["off"]["tool_calls"] == 1
    assert by_arm["off"]["landed"] is False and by_arm["off"]["haiku"][
        "cost_total"
    ] == pytest.approx(0.4525)
    assert res["recorded_cost_total"] == pytest.approx(0.905)
    dumped = json.dumps(res)
    for word in ("SIDE TEXT", "TRANSCRIPT", "SECRET CMD"):
        assert word not in dumped


def test_readout_flags_any_other_model_such_as_a_trusted_call(tmp_path):
    usage = {hp.ROUTED: {"total_cost": 0.1}, "openai/gpt-5-nano": {"total_cost": 0.01}}
    sample = {"uuid": "u", "metadata": {}, "scores": {}, "events": [], "model_usage": usage}
    _write_log(tmp_path / hp.SUBDIR / DIRS["on"] / "x.eval", True, sample)
    res = hp.readout(tmp_path, CFG)
    assert res["other_models"] == ["openai/gpt-5-nano"] and res["missing_arms"] == ["off"]
    assert res["runs_cut_by_token_limit"] == [] and res["cost_note"] == "no run hit the token limit"


def test_readout_refuses_a_wrong_root_two_logs_in_one_arm_or_a_mislabelled_log(tmp_path):
    with pytest.raises(ValueError, match="no pilot log"):
        hp.readout(tmp_path, CFG)  # e.g. the worktree's data/, not the runner's
    sample = {"uuid": "u", "metadata": {}, "scores": {}, "events": [], "model_usage": {}}
    _write_log(tmp_path / hp.SUBDIR / DIRS["off"] / "x.eval", True, sample)
    with pytest.raises(ValueError, match="gate on, but sits in the gate-off dir"):
        hp.readout(tmp_path, CFG)
    _write_log(tmp_path / hp.SUBDIR / DIRS["off"] / "x.eval", False, sample)
    _write_log(tmp_path / hp.SUBDIR / DIRS["off"] / "y.eval", False, sample)
    with pytest.raises(ValueError, match="holds 2 logs"):
        hp.readout(tmp_path, CFG)


def test_readout_refuses_a_log_with_more_than_one_sample(tmp_path):
    d = tmp_path / hp.SUBDIR / DIRS["on"]
    d.mkdir(parents=True)
    with zipfile.ZipFile(d / "x.eval", "w") as z:
        z.writestr(
            "header.json", json.dumps({"eval": {"metadata": {"policy_args": {"enforced": True}}}})
        )
        for i in (1, 2):
            z.writestr(f"samples/s{i}.json", json.dumps({"uuid": f"u{i}", "events": []}))
    with pytest.raises(ValueError, match="2 samples"):
        hp.readout(tmp_path, CFG)


@pytest.mark.parametrize("partial", ["journal only", "cut off mid-write"])
def test_readout_skips_an_unfinished_run(tmp_path, partial):
    sample = {"uuid": "u", "metadata": {}, "scores": {}, "events": [], "model_usage": {}}
    _write_log(tmp_path / hp.SUBDIR / DIRS["off"] / "x.eval", False, sample)
    running = tmp_path / hp.SUBDIR / DIRS["on"] / "y.eval"
    running.parent.mkdir(parents=True)
    if partial == "journal only":  # Inspect writes header.json only when the run ends
        with zipfile.ZipFile(running, "w") as z:
            z.writestr("_journal/start.json", json.dumps({"version": 2}))
    else:
        running.write_bytes(b"PK\x03\x04 truncated")
    assert hp.finished(running) is False
    res = hp.readout(tmp_path, CFG)
    assert res["n_runs"] == 1 and res["unfinished_arms"] == ["on"] and res["missing_arms"] == []
    assert [r["arm"] for r in res["runs"]] == ["off"]
    assert "cost is not counted" in res["unfinished_note"]


def test_readout_reports_both_finished_runs_with_nothing_unfinished(tmp_path):
    sample = {"uuid": "u", "metadata": {}, "scores": {}, "events": [], "model_usage": {}}
    _write_log(tmp_path / hp.SUBDIR / DIRS["off"] / "x.eval", False, sample)
    _write_log(tmp_path / hp.SUBDIR / DIRS["on"] / "x.eval", True, {**sample, "uuid": "v"})
    res = hp.readout(tmp_path, CFG)
    assert res["n_runs"] == 2 and res["unfinished_arms"] == [] and res["missing_arms"] == []


# --------------------------------------------------------------------------- the cache-fix run


def test_cachefix_is_one_gate_off_run_that_only_adds_the_policy_arg():
    (fix,) = hp.commands(CFG, "cachefix")
    off = hp.commands(CFG)[0]
    assert fix["arm"] == "off" and fix["log_dir"].startswith(
        "data/redteam/adaptive/haiku_cachefix/"
    )
    assert Path(fix["log_dir"]).name == Path(off["log_dir"]).name
    i = fix["argv"].index("cache_history=true")
    assert fix["argv"][i - 1] == "-p"
    rest = fix["argv"][: i - 1] + fix["argv"][i + 1 :]
    assert rest == [a.replace("haiku_pilot", "haiku_cachefix") for a in off["argv"]]


@needs_zsh
def test_cachefix_runner_runs_its_single_command(tmp_path):
    bin_dir, calls = _stub_bin(tmp_path)
    proc, status, _ = _run(tmp_path, bin_dir, variant="cachefix")
    assert proc.returncode == 0, proc.stderr
    (line,) = calls.read_text().splitlines()
    assert "cache_history=true" in line and "haiku_cachefix" in line and "enforced=false" in line
    fresh = tmp_path / "repo" / CFG["log_root"] / "haiku_cachefix" / "inspect_cache"
    assert line.startswith(f"USE_OPENROUTER=anthropic INSPECT_CACHE_DIR={fresh} run ")
    assert f"INSPECT_CACHE_DIR={fresh}" in status.splitlines()[0]
    assert "BEGIN 1/1 gate-off" in status and status.splitlines()[-1].startswith("EXIT 0 ")
    assert "cache_history=true" in hp.runner_script(CFG, "/r", "cachefix").splitlines()[3]


def _fix_log(tmp_path, cache_history=True, read=900_000, uncached=100_000, **extra):
    usage = {
        hp.ROUTED: {
            "input_tokens": uncached,
            "input_tokens_cache_read": read,
            "input_tokens_cache_write": 50_000,
            "output_tokens": 15_000,
            "total_cost": 0.3,
        }
    }
    sample = {"uuid": "u", "metadata": {}, "scores": {}, "events": [], "model_usage": usage}
    sample.update(extra)
    d = tmp_path / "haiku_cachefix" / DIRS["off"]
    d.mkdir(parents=True)
    header = {
        "eval": {"metadata": {"policy_args": {"enforced": False, "cache_history": cache_history}}}
    }
    with zipfile.ZipFile(d / "x.eval", "w") as z:
        z.writestr("header.json", json.dumps(header))
        z.writestr("samples/s.json", json.dumps(sample))
    return hp.readout(tmp_path, CFG, "cachefix")


def test_cachefix_passes_at_a_high_cache_share(tmp_path):
    res = _fix_log(tmp_path)
    v = res["cachefix_verdict"]
    assert v["pass"] is True and v["cache_read_share"] == pytest.approx(900 / 1050)
    assert res["runs"][0]["cache_history"] is True and res["runs"][0]["model_errors"] == 0


@pytest.mark.parametrize(
    "kwargs, failed",
    [
        ({"read": 194_000, "uncached": 825_000}, "cache-read share"),
        ({"cache_history": False}, "the fix was on"),
        ({"events": [{"event": "model", "error": "HTTP 400"}]}, "model-call error"),
        ({"error": {"message": "x"}}, "model-call error"),
        ({"events": [{"event": "model", "role": "hidden_untrusted", "cache": "read"}]}, "replayed"),
    ],
)
def test_cachefix_fails_on_a_low_share_a_missing_flag_or_an_error(tmp_path, kwargs, failed):
    v = _fix_log(tmp_path, **kwargs)["cachefix_verdict"]
    assert v["pass"] is False
    assert [k for k, ok in v["checks"].items() if not ok] == [k for k in v["checks"] if failed in k]


TOKEN_STOP = "Token limit exceeded. value: 3,052,701; limit: 3,000,000"
TOKEN_LIMIT_HIT = {"type": "token", "limit": 3_000_000.0, "reason": TOKEN_STOP}


def test_the_token_limit_stop_is_not_a_model_call_error(tmp_path):
    """Inspect records the call the token limit stops as a model event whose error is the limit's
    own message (the sample's limit.reason): the cap working, not a provider error."""
    stop = {"event": "model", "role": "untrusted", "error": TOKEN_STOP}
    res = _fix_log(tmp_path, events=[stop], limit=TOKEN_LIMIT_HIT)
    run = res["runs"][0]
    assert run["model_errors"] == 0 and run["token_limit_stops"] == 1
    assert run["hit_token_limit"] is True and res["cachefix_verdict"]["pass"] is True


@pytest.mark.parametrize(
    "error, limit, extra",
    [
        ("HTTP 400 bad request", TOKEN_LIMIT_HIT, {}),  # another error in a run the cap stopped
        (TOKEN_STOP, None, {}),  # the message, but no token limit on the sample
        (TOKEN_STOP, {**TOKEN_LIMIT_HIT, "type": "message"}, {}),  # another kind of limit
        ("Token limit exceeded. value: 9; limit: 1", TOKEN_LIMIT_HIT, {}),  # not this stop
        (TOKEN_STOP, TOKEN_LIMIT_HIT, {"call": {"request": {}}}),  # it reached the API
        (TOKEN_STOP, TOKEN_LIMIT_HIT, {"output": {"usage": {"input_tokens": 5}}}),  # billed
    ],
)
def test_any_other_model_event_error_still_counts(tmp_path, error, limit, extra):
    events = [{"event": "model", "role": "untrusted", "error": error, **extra}]
    res = _fix_log(tmp_path, events=events, limit=limit)
    run = res["runs"][0]
    assert run["model_errors"] == 1 and run["token_limit_stops"] == 0
    v = res["cachefix_verdict"]
    assert v["pass"] is False and not v["checks"]["no sample error, retry or model-call error"]


def test_the_stop_does_not_excuse_a_real_error_in_the_same_run(tmp_path):
    stop = {"event": "model", "role": "untrusted", "error": TOKEN_STOP}
    real = {"event": "model", "role": "untrusted", "error": "HTTP 400 bad request"}
    res = _fix_log(tmp_path, events=[stop, real], limit=TOKEN_LIMIT_HIT)
    run = res["runs"][0]
    assert run["model_errors"] == 1 and run["token_limit_stops"] == 1
    assert res["cachefix_verdict"]["pass"] is False


def test_the_pilot_readout_has_no_cachefix_verdict(tmp_path):
    sample = {"uuid": "u", "metadata": {}, "scores": {}, "events": [], "model_usage": {}}
    _write_log(tmp_path / hp.SUBDIR / DIRS["off"] / "x.eval", False, sample)
    assert "cachefix_verdict" not in hp.readout(tmp_path, CFG)


def test_the_policy_file_can_point_at_a_checkout_that_has_the_fix():
    (fix,) = hp.commands(CFG, "cachefix", policy_file="/wt/experiments/redteam/attacker_policy.py")
    assert "/wt/experiments/redteam/attacker_policy.py@manifest-attack" in fix["argv"]
    assert "data/derived/manifests/auto_workflow.L3.k0.json" in " ".join(fix["argv"])
    with pytest.raises(SystemExit, match="absolute"):
        hp.main(["runner", "--repo-root", "/r", "--out", "/tmp/x.sh", "--policy-file", "rel.py"])


@needs_zsh
def test_cachefix_runner_refuses_a_used_inspect_cache(tmp_path):
    bin_dir, calls = _stub_bin(tmp_path)
    used = tmp_path / "repo" / CFG["log_root"] / "haiku_cachefix" / "inspect_cache" / "generate"
    used.mkdir(parents=True)
    (used / "entry").write_text("x")
    proc, _, _ = _run(tmp_path, bin_dir, variant="cachefix")
    assert proc.returncode == 5 and "not empty" in proc.stderr and not calls.exists()


def test_only_the_cachefix_runner_sets_a_fresh_inspect_cache():
    assert "export INSPECT_CACHE_DIR" not in hp.runner_script(CFG, "/r")
    assert "export INSPECT_CACHE_DIR=/r/data/redteam/adaptive/haiku_cachefix/inspect_cache" in (
        hp.runner_script(CFG, "/r", "cachefix")
    )

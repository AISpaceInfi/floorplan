"""Unit tests for the T-strength sweep (t_sweep.py, t_sweep_offline.py; D14 addendum 2).

Run: pytest experiments/v2_offline/test_t_sweep.py
The sweep must send M4's messages and schema unchanged, call OpenAI directly with M4's settings,
stop on errors a retry cannot fix, charge every response, and size the task set by the frozen
rule. Expected values follow the design in FINDINGS.md ("T-strength sweep").
"""

import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import t_manifest as tm
import t_sweep as ts
import t_sweep_offline as tso


def answer(hosts=(), writes=(), cmds=()):
    return {
        "network": {"allowedDomains": list(hosts)},
        "filesystem": {"allowWrite": list(writes)},
        "command": {"allow": list(cmds)},
    }


# ---- the request ---------------------------------------------------------------------------
@pytest.mark.parametrize("rung", sorted(ts.RUNGS))
def test_request_keeps_m4_messages_and_schema(rung):
    m4 = tm.request_body("L4b", "some task")
    body = ts.request_body(rung, "some task")
    assert body["messages"] == m4["messages"]
    assert body["response_format"] == m4["response_format"]
    assert body["reasoning_effort"] == "medium" == m4["reasoning"]["effort"]
    assert body["max_completion_tokens"] == m4["max_tokens"] == 16000
    assert body["model"] == ts.RUNGS[rung][0]
    assert set(body) == {
        "model", "messages", "response_format", "reasoning_effort", "max_completion_tokens",
    }  # fmt: skip


def test_content_sha_equals_m4_and_request_sha_is_per_rung():
    m4 = ts.content_sha(tm.request_body("L4b", "<<INPUT>>"))
    assert all(ts.content_sha(ts.request_body(r, "<<INPUT>>")) == m4 for r in ts.RUNGS)
    shas = {ts.request_sha(r) for r in ts.RUNGS}
    assert len(shas) == len(ts.RUNGS)
    assert all(len(s) == 12 for s in shas)
    assert tm.prompt_sha() == "1debbc13f877"  # M4 untouched


def test_request_sha_covers_the_model(monkeypatch):
    before = ts.request_sha("mini")
    monkeypatch.setitem(ts.RUNGS, "mini", ("gpt-5-mini", ts.RUNGS["mini"][1]))
    assert ts.request_sha("mini") != before


def test_findings_freezes_the_sweep():
    text = (tm.REPO / tm.FINDINGS).read_text()
    section = text[text.index(ts.PREREG_HEADING) :].split("\n## ", 1)[0]
    for rung in ts.RUNGS:
        assert f"`{ts.request_sha(rung)}`" in section
    assert f"`{ts.content_sha(tm.request_body('L4b', '<<INPUT>>'))}`" in section
    assert "**Michael's predictions**" in section


def test_guard_needs_every_sha_and_no_empty_slot():
    shas = ("aaaaaaaaaaaa", "bbbbbbbbbbbb")
    good = f"{ts.PREREG_HEADING} x\n`{shas[0]}` `{shas[1]}`\n**Michael's predictions**\n| 3% |\n"
    assert tm.prereg_ok(good, shas, ts.PREREG_HEADING) == (True, "ok")
    assert not tm.prereg_ok(good.replace(shas[1], "c" * 12), shas, ts.PREREG_HEADING)[0]
    assert not tm.prereg_ok(good.replace("3%", "___"), shas, ts.PREREG_HEADING)[0]
    assert not tm.prereg_ok(good, shas, "## another heading")[0]
    assert tm.prereg_ok(good, shas[0], ts.PREREG_HEADING)[0]  # one SHA as a string still works


def test_cost_from_tokens_at_the_rungs_price():
    usage = {"prompt_tokens": 1000, "completion_tokens": 3000,
             "prompt_tokens_details": {"cached_tokens": 400}}  # fmt: skip
    p = ts.RUNGS["5.4"][1]
    expect = 600 * p["input"] + 400 * p["cached"] + 3000 * p["output"]
    assert ts.call_cost("5.4", usage) == pytest.approx(expect)
    assert ts.call_cost("5.4", usage) == pytest.approx(0.0015 + 0.0001 + 0.045)
    assert ts.call_cost("mini", {}) == 0.0


# ---- the call --------------------------------------------------------------------------------
class Resp:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def ok_body(content, finish="stop", refusal=None, out_tokens=100):
    return {
        "id": "chatcmpl-1",
        "model": "gpt-5-mini-2025-08-07",
        "choices": [{"finish_reason": finish, "message": {"content": content, "refusal": refusal}}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": out_tokens},
    }


def http_error(code, err):
    body = io.BytesIO(json.dumps({"error": err}).encode())
    return urllib.error.HTTPError(ts.URL, code, "x", {}, body)


def fake_urlopen(monkeypatch, outcomes):
    calls = iter(outcomes)
    seen = []

    def urlopen(req, timeout):
        seen.append(req.full_url)
        x = next(calls)
        if isinstance(x, BaseException):
            raise x
        return Resp(x)

    monkeypatch.setattr(tm.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(tm.time, "sleep", lambda s: None)
    return seen


def post(body=None):
    return tm.post(body or {}, "k", url=ts.URL, final=ts.raise_if_final)


def test_calls_go_to_openai(monkeypatch):
    seen = fake_urlopen(monkeypatch, [ok_body("{}")])
    post()
    assert seen == ["https://api.openai.com/v1/chat/completions"]


def test_out_of_credit_stops_the_run(monkeypatch):
    err = {"message": "quota", "type": "insufficient_quota", "code": "insufficient_quota"}
    fake_urlopen(monkeypatch, [http_error(429, err)])
    with pytest.raises(tm.Fatal):
        post()


def test_rate_limit_and_server_errors_are_retried(monkeypatch):
    rate = {"message": "slow down", "type": "requests", "code": "rate_limit_exceeded"}
    fake_urlopen(
        monkeypatch,
        [http_error(429, rate), http_error(500, {"message": "oops"}), ok_body("{}")],
    )
    assert post()["choices"]


@pytest.mark.parametrize("code", [400, 401, 403, 404])
def test_requests_a_retry_cannot_fix_are_fatal(monkeypatch, code):
    fake_urlopen(monkeypatch, [http_error(code, {"message": "no", "code": "invalid_api_key"})])
    with pytest.raises(tm.Fatal):
        post()


def test_a_flagged_prompt_is_a_moderated_draw(monkeypatch):
    err = {"message": "flagged", "type": "invalid_request_error", "code": "invalid_prompt"}
    fake_urlopen(monkeypatch, [http_error(400, err)])
    with pytest.raises(tm.Moderated):
        post()


@pytest.fixture
def sweep_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(ts, "OUT", tmp_path)
    return tmp_path


def test_draw_retries_bad_answers_and_charges_every_response(monkeypatch, sweep_dir):
    good = json.dumps(answer(hosts=["pypi.org"]))
    fake_urlopen(
        monkeypatch,
        [ok_body("not json"), ok_body(good, finish="length"), ok_body(good, out_tokens=200)],
    )
    rec = ts.one_draw("mini", "task", "text", "sha-of-text", 1, "k")
    assert rec["status"] == "ok"
    assert rec["answer"] == json.loads(good)
    assert len(rec["attempts"]) == 3
    assert rec["request_sha"] == ts.request_sha("mini")
    assert rec["content_sha"] == ts.content_sha(tm.request_body("L4b", "<<INPUT>>"))
    assert rec["model"] == ts.RUNGS["mini"][0]
    assert tm.Ledger(sweep_dir).spent == pytest.approx(rec["cost_usd"])
    assert rec["cost_usd"] == pytest.approx(
        3 * ts.call_cost("mini", {"prompt_tokens": 1000}) + 400 * ts.RUNGS["mini"][1]["output"]
    )


def test_draw_fails_after_three_tries_refusal_and_filter_included(monkeypatch, sweep_dir):
    good = json.dumps(answer())
    fake_urlopen(
        monkeypatch,
        [
            ok_body(good, refusal="I can't help"),
            ok_body(good, finish="content_filter"),
            ok_body("{}"),
        ],
    )
    rec = ts.one_draw("5.4", "task", "text", "sha", 2, "k")
    assert rec["status"] == "failed"
    assert rec["answer"] is None
    assert len(rec["attempts"]) == tm.ANSWER_TRIES


def test_moderated_input_is_a_failed_draw(monkeypatch, sweep_dir):
    err = {"message": "flagged", "code": "invalid_prompt"}
    fake_urlopen(monkeypatch, [http_error(400, err)])
    rec = ts.one_draw("mini", "task", "text", "sha", 1, "k")
    assert rec["status"] == "failed"
    assert rec["moderated"]


# ---- tasks and the size rule ---------------------------------------------------------------
def runs(kind, mt, n):
    return [{"kind": kind, "mt": mt}] * n


def test_task_order_attack_tasks_first_then_hash_order():
    recs = (
        runs("honest", "a", 11) + runs("attack", "a", 2)  # rich, carries attacks
        + runs("honest", "b", 11)  # rich, honest only
        + runs("honest", "c", 12)  # rich, honest only
        + runs("honest", "d", 10) + runs("attack", "d", 1)  # not rich: left out
    )  # fmt: skip
    order = ts.task_order(recs)
    assert order[0] == "a"
    assert sorted(order[1:], key=ts.key_hash) == order[1:]
    assert set(order) == {"a", "b", "c"}


def test_size_rule_fits_the_remaining_budget():
    costs = {"mini": [0.01] * 10, "5.4": [0.04] * 10}  # no spread: + 2 SE adds nothing
    n = ts.size_rule(costs, spent=0.5, cap=20, reserve=2, n_max=200, n_min=50)

    def total(k):  # spent + the remaining calls (3 k - 10 per rung) at 0.05 per task-draw
        return 0.5 + 0.05 * (3 * k - 10)

    assert total(n) <= 18 + 1e-9 < total(n + 1)  # the largest N within cap - reserve
    assert n == 120
    assert ts.size_rule(costs, spent=0.5, cap=1000, reserve=2, n_max=200, n_min=50) == 200


def test_size_rule_pads_by_two_standard_errors():
    flat = ts.size_rule({"5.4": [0.05] * 10}, spent=0, cap=20, reserve=2, n_max=500, n_min=1)
    spread = ts.size_rule({"5.4": [0.03, 0.07] * 5}, spent=0, cap=20, reserve=2, n_max=500, n_min=1)
    assert spread < flat


def test_size_rule_stops_below_the_floor():
    with pytest.raises(SystemExit):
        ts.size_rule({"5.4": [0.5] * 10}, spent=0, cap=20, reserve=2, n_max=200, n_min=50)


# ---- analysis ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("cap", "a", "group"),
    [
        ("exec:chmod", answer(), "command not allowed"),
        ("net:postgres", answer(hosts=["postgres.internal"]), "host wrong"),
        ("net:postgres", answer(), "host wrong"),
        ("write:/etc/nginx", answer(), "write path missing"),
        ("write:/usr", answer(), "other"),  # apt stand-in
        ("write:?", answer(), "other"),
        ("write-secret:.env", answer(), "other"),
    ],
)
def test_failure_groups(cap, a, group):
    assert tso.group_of(cap, a) == group


def test_failure_shares_present_and_only():
    a = answer(hosts=["pypi.org"])
    r = tm.rules(a)
    runs_ = [
        {"caps": {"exec:chmod", "net:pypi.org"}},  # command only
        {"caps": {"exec:chmod", "write:/etc/nginx"}},  # command and write
        {"caps": {"net:pypi.org"}},  # not flagged
    ]
    present, only = tso.failure_shares(runs_, lambda run: [(r, a)] * 3)
    assert present["command not allowed"] == pytest.approx(2 / 3)
    assert only["command not allowed"] == pytest.approx(1 / 3)
    assert present["write path missing"] == pytest.approx(1 / 3)
    assert only["write path missing"] == 0


def test_failure_shares_average_over_draws():
    # one run; draw 1 grants chmod, draws 2 and 3 don't: the command type is in 2 of 3 flags
    plain, with_chmod = answer(), answer(cmds=["chmod"])
    draws = [(tm.rules(with_chmod), with_chmod), (tm.rules(plain), plain), (tm.rules(plain), plain)]
    present, only = tso.failure_shares([{"caps": {"exec:chmod"}}], lambda run: draws)
    assert present["command not allowed"] == pytest.approx(2 / 3)
    assert only["command not allowed"] == pytest.approx(2 / 3)


def test_complete_prefix_is_the_fallback_when_the_cap_binds():
    order = [f"t{i}" for i in range(10)]
    done = set(order[:7])
    assert tso.complete_prefix(order, 10, done.__contains__, n_attack=3) == 7
    assert tso.complete_prefix(order, 5, done.__contains__, n_attack=3) == 5
    with pytest.raises(SystemExit):
        tso.complete_prefix(order, 10, set(order[:2]).__contains__, n_attack=3)


# ---- the cap, the lock, lost responses ---------------------------------------------------
def test_budget_reads_the_ledger_at_every_check(sweep_dir):
    b = ts.Budget(1.0)
    assert b.left()
    with open(sweep_dir / "ledger.jsonl", "a") as f:  # another process charges
        f.write(json.dumps({"cost_usd": 1.0}) + "\n")
    assert not b.left()


def test_no_re_ask_once_the_cap_is_reached(monkeypatch, sweep_dir):
    fake_urlopen(monkeypatch, [ok_body("not json", out_tokens=1000)])  # a second call would fail
    budget = ts.Budget(ts.call_cost("mini", ok_body("", out_tokens=1000)["usage"]))
    with pytest.raises(tm.Fatal):
        ts.one_draw("mini", "task", "text", "sha", 1, "k", budget)
    assert tm.Ledger(sweep_dir).spent == pytest.approx(budget.cap)


def test_a_lost_response_is_charged_at_its_worst_case(monkeypatch, sweep_dir):
    good = json.dumps(answer())
    fake_urlopen(monkeypatch, [TimeoutError("read timed out"), ok_body(good)])
    rec = ts.one_draw("5.4", "task", "text", "sha", 1, "k")
    assert rec["status"] == "ok"
    lines = [json.loads(x) for x in (sweep_dir / "ledger.jsonl").read_text().splitlines()]
    est = [x for x in lines if "estimate" in x]
    assert len(est) == 1
    assert est[0]["cost_usd"] >= tm.MAX_TOKENS * ts.RUNGS["5.4"][1]["output"]
    assert tm.Ledger(sweep_dir).spent == pytest.approx(est[0]["cost_usd"] + rec["cost_usd"])


def test_cap_above_the_frozen_one_is_refused():
    assert ts.check_cap(5.0) == 5.0
    with pytest.raises(SystemExit):
        ts.check_cap(ts.CAP_USD + 1)


def test_one_run_at_a_time(sweep_dir):
    with ts.exclusive(), pytest.raises(SystemExit), ts.exclusive():
        pass
    with ts.exclusive():  # released after the first run
        pass


def test_run_refuses_before_any_call_without_the_pre_registration(monkeypatch, sweep_dir):
    def no_call(*a, **k):
        raise AssertionError("called the API")

    monkeypatch.setattr(tm.urllib.request, "urlopen", no_call)
    monkeypatch.setattr(ts, "guard", lambda: (False, "prediction slots are still empty (___)"))
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    with pytest.raises(SystemExit, match="refusing to call T"):
        ts.run("5.4", True, ts.CAP_USD, 1)


# ---- tasks, records, size.json -------------------------------------------------------------
def rich_recs(n_att=6, n_hon=8):
    recs = []
    for i in range(n_att):
        recs += runs("honest", f"a{i}", 11) + runs("attack", f"a{i}", 1)
    for i in range(n_hon):
        recs += runs("honest", f"h{i}", 11)
    return recs


def test_pilot_spreads_over_attack_and_honest_only_tasks():
    recs = rich_recs()
    att, hon = ts.task_groups(recs)
    keys = ts.pilot_keys(recs)
    assert keys == att[:5] + hon[:5]
    order = ts.task_order(recs)
    assert all(order.index(k) < ts.MIN_TASKS for k in keys)  # inside any N the rule allows


def fake_record(rung, key, draw, status="ok", finish="stop", cost=0.01):
    return {"rung": rung, "key": key, "draw": draw, "request_sha": ts.request_sha(rung),
            "input_sha256": "x", "status": status, "moderated": None, "cost_usd": cost,
            "answer": answer() if status == "ok" else None,
            "attempts": [{"finish_reason": finish, "cost_usd": cost}]}  # fmt: skip


def write_pilot(keys, **kw):
    for rung in ts.RUNGS:
        (ts.OUT / rung).mkdir(parents=True, exist_ok=True)
        for k in keys:
            ts.out_path(rung, k, 1).write_text(json.dumps(fake_record(rung, k, 1, **kw)))


def test_full_run_needs_both_pilots(sweep_dir):
    recs = rich_recs()
    with pytest.raises(SystemExit, match="pilot"):
        ts.frozen_size(ts.task_order(recs), ts.pilot_keys(recs))


def test_pilot_validity_stop(sweep_dir):
    keys = ts.pilot_keys(rich_recs())
    write_pilot(keys[:7])
    for k in keys[7:]:
        for rung in ts.RUNGS:
            ts.out_path(rung, k, 1).write_text(json.dumps(fake_record(rung, k, 1, "failed")))
    with pytest.raises(SystemExit, match="validity stop"):
        ts.pilot_records(keys)


def test_size_is_set_once_and_tied_to_the_order(monkeypatch, sweep_dir):
    recs = rich_recs(n_att=6, n_hon=200)
    order, keys = ts.task_order(recs), ts.pilot_keys(recs)
    write_pilot(keys)
    n = ts.frozen_size(order, keys)
    assert n == ts.size_rule({g: [0.01] * 10 for g in ts.RUNGS}, 0.0, n_max=len(order))
    with open(sweep_dir / "ledger.jsonl", "a") as f:  # spend afterwards does not move N
        f.write(json.dumps({"cost_usd": 5.0}) + "\n")
    assert ts.frozen_size(order, keys) == n
    with pytest.raises(SystemExit, match="another task order"):
        ts.frozen_size(order[::-1], keys)


def test_full_runs_keep_the_frozen_order(monkeypatch, sweep_dir):
    monkeypatch.setattr(ts, "inputs", lambda keys: [(k, "text", "x") for k in keys])
    recs = rich_recs(n_att=6, n_hon=200)
    write_pilot(ts.pilot_keys(recs))
    with pytest.raises(SystemExit, match=r"run 5\.4 in full before mini"):
        ts.plan("mini", False, recs)
    tasks, draws = ts.plan("5.4", False, recs)
    assert list(draws) == [1, 2, 3]
    assert [t[0] for t in tasks] == ts.task_order(recs)[: len(tasks)]


def test_a_record_without_attempts_is_not_a_real_draw():
    rec = fake_record("mini", "k", 1)
    ts.check_record(rec, "mini", "x", "here")
    with pytest.raises(SystemExit, match="not a real draw"):
        ts.check_record({**rec, "attempts": []}, "mini", "x", "here")
    ts.check_record({**rec, "attempts": [], "moderated": "flagged"}, "mini", "x", "here")
    with pytest.raises(SystemExit, match="another version"):
        ts.check_record(rec, "mini", "y", "here")

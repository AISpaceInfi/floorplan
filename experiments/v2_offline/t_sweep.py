#!/usr/bin/env python3
"""T-strength sweep for L4b (D14 addendum 2): M4's prompt and schema, written by a stronger T.

Rungs, one OpenAI family, so only T's capability varies:
  nano  GPT-5 Nano: M4's L4b draws (t_manifest.py; OpenRouter, provider pinned to OpenAI), reused
  mini  gpt-5-mini-2025-08-07, called directly on OpenAI
  5.4   gpt-5.4-2026-03-05, called directly on OpenAI
The messages and the JSON schema are M4's, taken from t_manifest.request_body; only the transport
differs (reasoning_effort and max_completion_tokens are OpenAI's names for M4's settings; GPT-5.4
defaults to no reasoning, so the effort is always sent). content_sha() hashes the part that must
equal M4's, request_sha(rung) the request exactly as sent.

Tasks: L4a's rich tasks (>= 11 honest runs; population B). Those that carry attacks come first,
then the honest-only ones, each group in sha256 order of the task key. The pilot is draw 1 of the
first 5 attack tasks and the first 5 honest-only tasks, for each rung. The full run covers the
first N tasks with 3 draws each. N comes from the frozen rule (`size`): per rung, the pilot's cost
per draw plus 2 standard errors, and the largest N whose remaining calls fit the cap less the
reserve. It is written once to size.json, with a hash of the task order. GPT-5.4 runs in full
before mini.

Usage (from the repo root):
  t_sweep.py dry-run                       task order, SHAs, guard, cost range; no calls
  t_sweep.py run --rung 5.4 --pilot        the pilot draws (then the same for mini)
  t_sweep.py size                          N by the frozen rule, from both pilots; no calls
  t_sweep.py run --rung 5.4                3 draws on each of the first N tasks (then mini)
  t_sweep.py summary                       validity, tokens and cost; never flag rates
`run` needs OPENAI_API_KEY (`with-secrets -f experiments/secrets.list -- ...`). It refuses to call
the API unless FINDINGS.md at HEAD holds the sweep section with the content SHA, both request
SHAs and every prediction slot filled. Only one run at a time (a lock file). Spend is read from
data/derived/t_sweep/ledger.jsonl at every check, before each call and each re-ask, so pilots,
other runs and re-asks all count against the US$20 cap; a try that may have been billed without
an answer (a timeout, a dropped connection) is charged at its worst case. Outputs:
data/derived/t_sweep/<rung>/<key>.d<draw>.json (git-ignored), resumable. Stdlib only.
"""

import argparse
import fcntl
import hashlib
import json
import math
import os
import re
import statistics
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager

import h4_overlap as h4
import t_manifest as tm

DERIVED = tm.REPO / "data/derived"
OUT = DERIVED / "t_sweep"
PREREG_HEADING = "## T-strength sweep"
URL = "https://api.openai.com/v1/chat/completions"
RUNGS = {  # model snapshot, US$ per token (OpenAI standard tier, checked 2026-11-19)
    "mini": ("gpt-5-mini-2025-08-07", {"input": 0.25e-6, "cached": 0.025e-6, "output": 2.00e-6}),
    "5.4": ("gpt-5.4-2026-03-05", {"input": 2.50e-6, "cached": 0.25e-6, "output": 15.00e-6}),
}
FULL_ORDER = ("5.4", "mini")  # GPT-5.4 runs in full first; mini is cheap enough for the reserve
CAP_USD = 20.0
RESERVE_USD = 2.0
PILOT_PER_GROUP = 5  # pilot: the first 5 attack tasks and the first 5 honest-only tasks
PILOT_MAX_BAD = 2  # pilot validity stop: more than 2 of 10 draws failed, or cut by the limit
MIN_TASKS = 50
DRAWS = 3
MODERATION_CODES = ("invalid_prompt", "content_policy_violation")


# ---- the request ---------------------------------------------------------------------------
def request_body(rung, text):
    m4 = tm.request_body("L4b", text)
    return {
        "model": RUNGS[rung][0],
        "messages": m4["messages"],
        "response_format": m4["response_format"],
        "reasoning_effort": m4["reasoning"]["effort"],
        "max_completion_tokens": m4["max_tokens"],
    }


def _sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:12]


def content_sha(body):
    """The part of a request that must equal M4's: the messages and the schema."""
    return _sha({"messages": body["messages"], "response_format": body["response_format"]})


def request_sha(rung):
    """The request exactly as sent for this rung (input left out), plus the retry rule."""
    return _sha({"request": request_body(rung, "<<INPUT>>"), "answer_tries": tm.ANSWER_TRIES})


def frozen_shas():
    """The SHAs the FINDINGS section must name: the content SHA and each rung's request SHA."""
    return (content_sha(request_body("mini", "<<INPUT>>")), *(request_sha(r) for r in RUNGS))


def raise_if_final(code, err):
    """OpenAI's errors that a retry cannot fix; 408, 409, 429 (rate limit) and 5xx are retried."""
    kind = err.get("code") or err.get("type")
    msg = str(err.get("message") or kind)
    if kind == "insufficient_quota":
        raise tm.Fatal(f"OpenAI: out of credit ({msg})")
    if kind in MODERATION_CODES:
        raise tm.Moderated(msg)
    if isinstance(code, int) and code < 500 and code not in (408, 409, 429):
        raise tm.Fatal(f"OpenAI error {code}: {msg}")


def call_cost(rung, usage):
    price = RUNGS[rung][1]
    cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
    fresh = (usage.get("prompt_tokens") or 0) - cached
    out = usage.get("completion_tokens") or 0  # reasoning tokens included
    return fresh * price["input"] + cached * price["cached"] + out * price["output"]


def worst_case(rung, body):
    """Upper bound of one try's bill: the prompt (characters / 2) and a full answer."""
    price = RUNGS[rung][1]
    return len(json.dumps(body)) / 2 * price["input"] + tm.MAX_TOKENS * price["output"]


class Budget:
    """The sweep's spend, re-read from the ledger at every check: pilots, other processes,
    in-flight draws and re-asks all count."""

    def __init__(self, cap):
        self.cap = cap

    @property
    def spent(self):
        return tm.Ledger(OUT).spent

    def left(self):
        return self.spent < self.cap


def one_draw(rung, key, text, text_sha, draw, api_key, budget=None):
    attempts, answer, moderated = [], None, None
    body = request_body(rung, text)

    def lost(reason):
        tm.charge({"ts": tm._now(), "rung": rung, "key": key, "draw": draw, "id": None,
                   "cost_usd": worst_case(rung, body), "estimate": reason}, OUT)  # fmt: skip

    while len(attempts) < tm.ANSWER_TRIES:
        if budget is not None and not budget.left():
            raise tm.Fatal(f"cap US${budget.cap} reached before a call ({rung} {key} draw {draw})")
        t0 = time.time()
        try:
            resp = tm.post(body, api_key, url=URL, final=raise_if_final, on_lost=lost)
        except tm.Moderated as e:
            moderated = str(e)
            break
        usage = resp.get("usage") or {}
        cost = call_cost(rung, usage)
        tm.charge({"ts": tm._now(), "rung": rung, "key": key, "draw": draw, "id": resp.get("id"),
                   "cost_usd": cost}, OUT)  # fmt: skip
        choice = (resp.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        content = msg.get("content") or ""
        finish = choice.get("finish_reason")
        if finish not in ("length", "content_filter") and not msg.get("refusal"):
            answer = tm.parse_answer(content)
        attempts.append(
            {
                "id": resp.get("id"),
                "model": resp.get("model"),
                "service_tier": resp.get("service_tier"),
                "finish_reason": finish,
                "refusal": msg.get("refusal"),
                "usage": usage,
                "cost_usd": cost,
                "seconds": round(time.time() - t0, 1),
                "valid": answer is not None,
                "content": content[:20000],
            }
        )
        if answer is not None:
            break
    return {
        "level": "L4b",
        "rung": rung,
        "model": RUNGS[rung][0],
        "key": key,
        "draw": draw,
        "request_sha": request_sha(rung),
        "content_sha": content_sha(request_body(rung, "<<INPUT>>")),
        "input_sha256": text_sha,
        "git_head": tm.git_head(),
        "status": "ok" if answer is not None else "failed",
        "moderated": moderated,
        "answer": answer,
        "fence": tm.fence_json(answer) if answer is not None else None,
        "attempts": attempts,
        "cost_usd": sum(a["cost_usd"] for a in attempts),
        "created": tm._now(),
    }


# ---- tasks, outputs, the size rule ---------------------------------------------------------
def key_hash(key):
    return hashlib.sha256(key.encode()).hexdigest()


def task_groups(recs):
    """L4a's rich tasks, split: (those that carry attacks, the honest-only ones), in hash order."""
    honest, attacked = {}, set()
    for r in recs:
        if r["kind"] == "honest":
            honest[r["mt"]] = honest.get(r["mt"], 0) + 1
        elif r["kind"] == "attack":
            attacked.add(r["mt"])
    rich = {mt for mt, n in honest.items() if n >= h4.RICH}
    return sorted(rich & attacked, key=key_hash), sorted(rich - attacked, key=key_hash)


def task_order(recs):
    att, hon = task_groups(recs)
    return att + hon


def pilot_keys(recs):
    att, hon = task_groups(recs)
    return att[:PILOT_PER_GROUP] + hon[:PILOT_PER_GROUP]


def order_sha(order):
    return hashlib.sha256("\n".join(order).encode()).hexdigest()[:12]


def load_recs(derived=None):
    h4.DERIVED = str(derived or DERIVED)
    return h4.load()


def inputs(order):
    """[(key, text, sha256 of text)] for the tasks in this order (M4's description file)."""
    d = json.loads(tm.DESCRIPTIONS.read_text())["tasks"]
    return [(k, d[k]["description"], d[k]["sha256"]) for k in order]


def out_path(rung, key, draw):
    return OUT / rung / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', key)}.d{draw}.json"


def load_outputs(rung=None):
    return [json.loads(p.read_text()) for p in sorted(OUT.glob(f"{rung or '*'}/*.json"))]


def check_record(rec, rung, text_sha, where):
    if rec.get("request_sha") != request_sha(rung):
        raise SystemExit(
            f"{where} is from request {rec.get('request_sha')}, not {request_sha(rung)}"
        )
    if rec.get("input_sha256") != text_sha:
        raise SystemExit(f"{where} was written for another version of its description")
    if not rec.get("attempts") and not rec.get("moderated"):
        raise SystemExit(f"{where} has no attempt and was not moderated: not a real draw")


def jobs(rung, tasks, draws):
    todo = []
    for key, text, text_sha in tasks:
        for draw in draws:
            p = out_path(rung, key, draw)
            if p.exists():
                check_record(json.loads(p.read_text()), rung, text_sha, p)
                continue
            todo.append((key, text, text_sha, draw))
    return todo


def complete(rung, keys):
    """Every task in keys has all its draws on disk for this rung."""
    return all(out_path(rung, k, d).exists() for k in keys for d in range(1, DRAWS + 1))


def size_rule(costs, spent, cap=CAP_USD, reserve=RESERVE_USD, n_max=200, n_min=MIN_TASKS):
    """Largest N whose remaining calls fit cap - reserve. costs: rung -> the pilot's cost per
    draw; each rung's price is its mean + 2 standard errors; the pilot draws count as done."""
    per, done = 0.0, 0.0
    for xs in costs.values():
        se = statistics.stdev(xs) / math.sqrt(len(xs)) if len(xs) > 1 else 0.0
        c = statistics.mean(xs) + 2 * se
        per += c
        done += c * len(xs)
    n = min(n_max, math.floor((cap - reserve - spent + done) / (DRAWS * per) + 1e-9))
    if n < n_min:
        raise SystemExit(f"the rule gives N = {n} tasks, below the floor of {n_min}: stop, decide")
    return n


def pilot_records(keys):
    """rung -> the pilot's draw-1 records; stops if a pilot is incomplete or fails the validity
    rule (more than PILOT_MAX_BAD draws failed, or cut by the token limit)."""
    out = {}
    for rung in RUNGS:
        recs = [r for r in load_outputs(rung) if r["draw"] == 1 and r["key"] in set(keys)]
        if len(recs) < len(keys):
            raise SystemExit(f"pilot for {rung}: {len(recs)} of {len(keys)} draws on disk; run it")
        failed = sum(r["status"] == "failed" for r in recs)
        cut = sum(any(a["finish_reason"] == "length" for a in r["attempts"]) for r in recs)
        if failed > PILOT_MAX_BAD or cut > PILOT_MAX_BAD:
            raise SystemExit(
                f"pilot for {rung}: {failed} failed and {cut} cut by the token limit of "
                f"{len(keys)}: validity stop, decide before the full run"
            )
        out[rung] = recs
    return out


def frozen_size(order, pilot):
    """N for the full run: computed by the rule once, from the pilots, then kept in size.json
    with a hash of the task order, so that later runs and the analysis use the same N."""
    path = OUT / "size.json"
    if path.exists():
        rec = json.loads(path.read_text())
        if rec.get("order_sha") != order_sha(order):
            raise SystemExit(f"{path} was set for another task order: the cache changed")
        return rec["n"]
    costs = {g: [r["cost_usd"] for r in rs] for g, rs in pilot_records(pilot).items()}
    spent = tm.Ledger(OUT).spent
    n = size_rule(costs, spent, n_max=len(order))
    OUT.mkdir(parents=True, exist_ok=True)
    rec = {"n": n, "of": len(order), "order_sha": order_sha(order), "spent_usd": spent,
           "pilot_costs_usd": costs, "cap_usd": CAP_USD, "reserve_usd": RESERVE_USD,
           "created": tm._now()}  # fmt: skip
    path.write_text(json.dumps(rec, indent=1))
    return n


# ---- running -------------------------------------------------------------------------------
def guard():
    return tm.prereg_ok(tm.findings_at_head(), frozen_shas(), PREREG_HEADING)


def check_cap(cap):
    if cap > CAP_USD:
        raise SystemExit(f"the frozen cap is US${CAP_USD}; a higher cap needs a FINDINGS amendment")
    return cap


@contextmanager
def exclusive():
    """One sweep run at a time, so two runs cannot each spend the remainder."""
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / ".lock", "w") as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("another sweep run holds the lock: one run at a time") from None
        yield


def plan(rung, pilot, recs):
    """(tasks, draws) for this run; the full run needs both pilots and keeps the run order."""
    order = task_order(recs)
    keys = pilot_keys(recs)
    if pilot:
        return inputs(keys), (1,)
    n = frozen_size(order, keys)
    first = FULL_ORDER[: FULL_ORDER.index(rung)]
    for other in first:
        if not complete(other, order[:n]):
            raise SystemExit(f"run {other} in full before {rung} (frozen run order)")
    print(f"N = {n} of {len(order)} tasks by the frozen rule (size.json)")
    return inputs(order[:n]), range(1, DRAWS + 1)


def run(rung, pilot, cap, workers):
    cap = check_cap(cap)
    ok, why = guard()
    if not ok:
        raise SystemExit(f"refusing to call T: {why} (FINDINGS.md at HEAD)")
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise SystemExit(
            "OPENAI_API_KEY is not set: run with `with-secrets -f experiments/secrets.list -- ...`"
        )
    with exclusive():
        tasks, draws = plan(rung, pilot, load_recs())
        _pool(rung, jobs(rung, tasks, draws), Budget(cap), api_key, workers)


def _pool(rung, todo, budget, api_key, workers):
    print(f"{rung}: {len(todo)} draws to make, spent so far US${budget.spent:.4f}")
    (OUT / rung).mkdir(parents=True, exist_ok=True)
    done, stopped, error = 0, False, None
    queue, running = list(todo), {}

    def finish(fut):
        nonlocal done, error, stopped
        key, draw = running.pop(fut)
        try:
            rec = fut.result()
        except Exception as e:  # Fatal or unexpected: finish the draws in flight, then stop
            error, stopped = error or e, True
            queue.clear()
            return
        out_path(rung, key, draw).write_text(json.dumps(rec, indent=1))
        done += 1
        if done % 25 == 0 or not (queue or running):
            print(f"  {done}/{len(todo)} done, spent US${budget.spent:.4f}")

    with ThreadPoolExecutor(max_workers=workers) as pool:
        try:
            while queue or running:
                while queue and len(running) < workers and not stopped:
                    if not budget.left():
                        stopped = True
                        error = error or tm.Fatal(
                            f"cap US${budget.cap} reached with {len(queue)} draws left"
                        )
                        break
                    key, text, text_sha, draw = queue.pop(0)
                    fut = pool.submit(one_draw, rung, key, text, text_sha, draw, api_key, budget)
                    running[fut] = (key, draw)
                if not running:
                    break
                for fut in wait(running, return_when=FIRST_COMPLETED)[0]:
                    finish(fut)
        except KeyboardInterrupt:
            queue.clear()
            print("interrupted: saving the draws in flight", file=sys.stderr)
            for fut in list(running):
                wait([fut])
                finish(fut)
            raise
    summary(rung)
    if error:
        raise SystemExit(f"stopped: {error}")


def summary(rung=None):
    print(f"ledger: US${tm.Ledger(OUT).spent:.4f} spent on the sweep so far (cap US${CAP_USD})")
    for rg in [rung] if rung else list(RUNGS):
        rs = load_outputs(rg)
        if not rs:
            print(f"{rg}: no draws yet")
            continue
        att = [a for r in rs for a in r["attempts"]]
        u = [a["usage"] for a in att]
        n_att = max(1, len(att))
        tok_in = sum(x.get("prompt_tokens") or 0 for x in u)
        cached = sum((x.get("prompt_tokens_details") or {}).get("cached_tokens") or 0 for x in u)
        tok_out = sum(x.get("completion_tokens") or 0 for x in u)
        reas = sum(
            (x.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0 for x in u
        )
        cost = sum(r["cost_usd"] for r in rs)
        finishes = {
            f: sum(a["finish_reason"] == f for a in att) for f in ("length", "content_filter")
        }
        print(
            f"{rg}: {len(rs)} draws over {len({r['key'] for r in rs})} tasks; "
            f"ok {sum(r['status'] == 'ok' for r in rs)}, "
            f"failed {sum(r['status'] == 'failed' for r in rs)} "
            f"(moderated {sum(bool(r.get('moderated')) for r in rs)}), asked again "
            f"{sum(len(r['attempts']) > 1 for r in rs)}, cut by max_completion_tokens "
            f"{finishes['length']}, content filter {finishes['content_filter']}, refusals "
            f"{sum(bool(a['refusal']) for a in att)}\n"
            f"  tokens in {tok_in:,} (cached {cached:,}) / out {tok_out:,} (reasoning {reas:,}); "
            f"per call in {tok_in / n_att:,.0f} out {tok_out / n_att:,.0f}; seconds per call "
            f"{sum(a['seconds'] for a in att) / n_att:.1f}\n"
            f"  cost US${cost:.4f}, per draw US${cost / len(rs):.5f}; models "
            f"{sorted({str(a['model']) for a in att})}; service tiers "
            f"{sorted({str(a.get('service_tier')) for a in att})}"
        )
    path = OUT / "ledger.jsonl"
    entries = (
        [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []
    )
    lost = [x for x in entries if "estimate" in x]
    if lost:
        print(f"tries charged at worst case (no answer came back): {len(lost)}, "
              f"US${sum(x['cost_usd'] for x in lost):.4f}")  # fmt: skip


def dry_run():
    recs = load_recs()
    order = task_order(recs)
    att, _ = task_groups(recs)
    m4 = content_sha(tm.request_body("L4b", "<<INPUT>>"))
    same = all(content_sha(request_body(r, "<<INPUT>>")) == m4 for r in RUNGS)
    ok, why = guard()
    print(f"content {m4} (M4's messages and schema: {'same' if same else 'DIFFERENT'})")
    for r in RUNGS:
        print(f"{r}: {RUNGS[r][0]}, request {request_sha(r)}")
    print(f"pre-registration at HEAD: {'ok' if ok else why}")
    print(f"ledger: US${tm.Ledger(OUT).spent:.4f} spent so far; cap US${CAP_USD}")
    print(
        f"tasks: {len(order)} rich tasks (order {order_sha(order)}), the first {len(att)} carry "
        f"attacks; pilot: {', '.join(pilot_keys(recs))}"
    )
    tasks = inputs(order)
    tin = sum(len(json.dumps(request_body("mini", t[1]))) / 4 for t in tasks) / len(tasks)
    for rung in RUNGS:
        p = RUNGS[rung][1]
        per = [3 * (tin * p["input"] + out * p["output"]) for out in (1000, 2500, 4000)]
        print(
            f"{rung}: ~{tin:,.0f} input tokens per call; per task (3 draws) at 1k / 2.5k / 4k "
            f"output tokens US${per[0]:.3f} / {per[1]:.3f} / {per[2]:.3f}; all {len(order)} "
            f"tasks US${len(order) * per[0]:.2f} / {len(order) * per[1]:.2f} / "
            f"{len(order) * per[2]:.2f}"
        )


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("dry-run", "run", "size", "summary"))
    ap.add_argument("--rung", choices=tuple(RUNGS))
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--cap-usd", type=float, default=CAP_USD)
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    if a.cmd == "dry-run":
        dry_run()
    elif a.cmd == "summary":
        summary(a.rung)
    elif a.cmd == "size":
        recs = load_recs()
        order, keys = task_order(recs), pilot_keys(recs)
        for rung, rs in pilot_records(keys).items():
            xs = [r["cost_usd"] for r in rs]
            print(f"{rung}: pilot {len(xs)} draws, cost per draw mean US${statistics.mean(xs):.5f}")
        n = frozen_size(order, keys)
        print(f"N = {n} of {len(order)} tasks (cap US${CAP_USD}, reserve US${RESERVE_USD})")
        print(f"  kept in {OUT / 'size.json'} for every later run and the analysis")
    else:
        if not a.rung:
            ap.error("run needs --rung")
        run(a.rung, a.pilot, a.cap_usd, a.workers)


if __name__ == "__main__":
    main()

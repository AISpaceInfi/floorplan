#!/usr/bin/env python3
"""The route control for L4c (L4b-direct, 3 draws): a plan of its own, after L4c's results.

The plan and its readings are in FINDINGS ("L4c's route control (L4b-direct, 3 draws) - plan"),
committed and tagged `prereg-l4c-control`; Michael's predictions follow in a commit tagged
`prereg-l4c-control-predictions`, before any call. Post-freeze, paper only.

L4c's plan registered this control (M4's L4b request unchanged, no block, on L4c's route:
`gpt-5-nano-2025-08-07` directly on OpenAI with Ben's key) but its cost stop left it out. Here it
runs with 3 draws per task, as L4b and L4c, so that gap(L4c) - gap(L4b-direct) measures the block
on one route, and gap(L4b-direct) - gap(M4's L4b) the route and the date.

Every call goes through l4c.py's own call path (`one_draw`, `_pool`), unchanged and frozen at
`prereg-l4c`, pointed at this control's own directory and ledger (`data/derived/l4c_control/`),
so L4c's draws, ledger and readout are never touched.

  control.py dry-run            SHAs, the guard, the cost range; no calls
  control.py run --pilot        draw 1 of L4c's 10 pilot tasks (validity and cost)
  control.py run                every draw, 3 per task; needs the pilot, and the projection
                                inside the cap less the reserve
  control.py summary            validity, tokens and cost of the draws; never a flag rate
  control.py readout [--fake-from-l4b]
                                results/l4c/control_readout.txt; with --fake-from-l4b, the
                                pipeline check: M4's L4b draws stand in for the control (no
                                call), to results/l4c/control_pipeline_check.txt

`run` and `readout` refuse unless L4c's own guard passes; FINDINGS at HEAD holds this plan with
the control's content and request SHAs, the descriptions' sha256 and the tree hash of L4c's
draws, and Michael's predictions filled; both tags are on HEAD's history in order, the plan
differs between them only in the predictions block and not at all since the second; and the code
behind the result (control.py and L4c's frozen files) is the code at `prereg-l4c-control`. `run`
also needs both tags on origin, and stops at the end of 8 Dec (Sydney). It needs
OPENAI_API_KEY: `with-secrets -f experiments/secrets.list -- uv run python -I
experiments/l4c/control.py run ...`. The cap is US$10 on the control's own ledger and cannot be
raised from the command line. Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from contextlib import contextmanager
from itertools import combinations
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import l4c as L  # noqa: E402  (frozen at prereg-l4c: the request, the calls, the bootstrap)

off, ph, st, tm = L.off, L.ph, L.st, L.tm

HEADING = "## L4c's route control (L4b-direct, 3 draws)"
TAG = "prereg-l4c-control"  # the plan and the code
PRED_TAG = "prereg-l4c-control-predictions"  # Michael's predictions, before the first call
CONTROL = L.CONTROL  # "L4b-direct"
DRAWS = 3
CAP_USD = 10.0
RESERVE_USD = 1.0
OUT = L.DERIVED / "l4c_control"  # its own draws and ledger
L4C_DRAWS = L.OUT / L.LEVEL_DIRS["L4c"]  # L4c's draws, compared with, never written
FROZEN_CODE = (*L.FROZEN_CODE, "experiments/l4c/control.py")
T_LEVELS = ("L4b", CONTROL, "L4c")


# --------------------------------------------------------------------------- the request


def request_shas() -> tuple[str, str]:
    """(content SHA, request SHA) of the control: L4c's registered control request."""
    return L._sha12(L._content(L.request_body("<<INPUT>>", None))), L.control_sha()


def all_shas() -> tuple[str, ...]:
    return (*request_shas(), L.file_sha(L.DESCRIPTIONS), L.tree_sha256(L4C_DRAWS))


def code_sha() -> str:
    """One hash of the code behind the control's result as it is on disk."""
    h = hashlib.sha256()
    for name in FROZEN_CODE:
        h.update(f"{name}\0{L.file_sha(L.REPO / name)}\n".encode())
    return h.hexdigest()[:12]


# --------------------------------------------------------------------------- l4c's call path


@contextmanager
def l4c_at(out: Path, restore: bool = True):
    """l4c.py's call path (one_draw, _pool, summary, load_draws, the lock and the ledger) on
    the control's own directory, each draw marked with control.py's code hash and this plan.
    `run` passes restore=False: the process ends after it, and a worker still in flight after a
    forced quit must keep charging the control's ledger, never L4c's."""
    saved = L.OUT, L.LEVEL_DIRS, L.one_draw
    original = L.one_draw

    def one_draw(*args, **kwargs):
        return {**original(*args, **kwargs), "control_code_sha": code_sha(), "plan": TAG}

    L.OUT, L.LEVEL_DIRS, L.one_draw = out, {CONTROL: "draws"}, one_draw
    try:
        yield
    finally:
        if restore:
            L.OUT, L.LEVEL_DIRS, L.one_draw = saved


# --------------------------------------------------------------------------- the guard


def plan_part(text: str) -> str | None:
    """This plan: its section's lines up to the first `### ` (results go below it)."""
    lines = text.splitlines()
    start = next((i for i, x in enumerate(lines) if x.startswith(HEADING)), None)
    if start is None:
        return None
    end = next(
        (j for j in range(start + 1, len(lines)) if lines[j].startswith(("## ", "### "))),
        len(lines),
    )
    return "\n".join(lines[start:end]).rstrip()


def tag_ok() -> tuple[bool, str]:
    for tag in (TAG, PRED_TAG):
        if not L._git_ok("rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"):
            return False, f"no tag {tag}"
        if not L._git_ok("merge-base", "--is-ancestor", tag, "HEAD"):
            return False, f"{tag} is not on HEAD's history"
    if not L._git_ok("merge-base", "--is-ancestor", TAG, PRED_TAG):
        return False, f"{PRED_TAG} does not follow {TAG}"
    if L._commit_of(TAG) == L._commit_of(PRED_TAG):
        return False, f"the predictions need a commit of their own after {TAG}'s"
    for name in FROZEN_CODE:
        if not L._git_ok("cat-file", "-e", f"{TAG}:{name}"):
            return False, f"{name} is not in {TAG}"
    if not L._git_ok("diff", "--quiet", TAG, "--", *FROZEN_CODE):
        return False, f"the code behind the result on disk differs from {TAG}"
    plans = {rev: plan_part(L._show(rev) or "") for rev in (TAG, PRED_TAG, "HEAD")}
    missing = [rev for rev, x in plans.items() if x is None]
    if missing:
        return False, f"no plan in FINDINGS at {missing}"
    if "___" not in plans[TAG]:
        return False, f"the prediction slots were not empty at {TAG}"
    if L.outside_predictions(plans[PRED_TAG]) != L.outside_predictions(plans[TAG]):
        return False, f"the plan changed outside the predictions between {TAG} and {PRED_TAG}"
    if plans["HEAD"] != plans[PRED_TAG]:
        return False, f"the plan changed since {PRED_TAG}"
    return True, "ok"


def tags_pushed() -> tuple[bool, str]:
    remote = {}
    for line in L._remote_tags().splitlines():
        sha, _, ref = line.partition("\t")
        remote[ref.strip()] = sha.strip()
    for tag in (TAG, PRED_TAG):
        got = remote.get(f"refs/tags/{tag}^{{}}") or remote.get(f"refs/tags/{tag}")
        if got != L._commit_of(tag):
            return False, f"{tag} is not on origin at the local commit"
    return True, "ok"


def guard() -> dict:
    table = L.guard()  # L4c's plan, tags and frozen code
    ok, why = tm.prereg_ok(tm.findings_at_head(), all_shas(), heading=HEADING)
    if not ok:
        raise SystemExit(f"refusing: {why} (FINDINGS at HEAD, the control's plan)")
    ok, why = tag_ok()
    if not ok:
        raise SystemExit(f"refusing: {why}")
    return table


# --------------------------------------------------------------------------- the run


def check_cap(cap: float) -> float:
    if cap > CAP_USD:
        raise SystemExit(f"the frozen cap is US${CAP_USD}; a higher cap needs a FINDINGS amendment")
    return cap


def pilot_todo(keys: list[str], have: dict) -> list[tuple[str, str, int]]:
    """Draw 1 of L4c's pilot tasks (the first 10 in M4's order) not yet on disk."""
    return [(CONTROL, k, 1) for k in L.pilot_keys(keys) if (k, 1) not in have]


def full_todo(keys: list[str], have: dict) -> list[tuple[str, str, int]]:
    """Every draw not yet on disk, task by task in M4's order, as L4c ran."""
    return [
        (CONTROL, k, d) for k in L.ordered(keys) for d in range(1, DRAWS + 1) if (k, d) not in have
    ]


def cost_ok(costs: list[float], n: int, spent: float, cap: float) -> float:
    total = spent + L.projection(costs, n)
    if total > cap - RESERVE_USD:
        raise SystemExit(
            f"the projection (US${total:.2f}) is above the cap less the reserve "
            f"(US${cap - RESERVE_USD:.2f}): stop"
        )
    return total


def run(pilot: bool, cap: float, workers: int) -> None:
    cap = check_cap(cap)
    table = guard()
    ok, why = tags_pushed()
    if not ok:
        raise SystemExit(f"refusing: {why}")
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise SystemExit(
            "OPENAI_API_KEY is not set: run under `with-secrets -f experiments/secrets.list --`"
        )
    all_tasks = L.tasks()
    keys = list(all_tasks)
    with l4c_at(OUT, restore=False), L.exclusive():
        have = L.load_draws(CONTROL, L.control_sha())
        if pilot:
            todo = pilot_todo(keys, have)
        else:
            recs = [have[k, 1] for k in L.pilot_keys(keys) if (k, 1) in have]
            if len(recs) < L.PILOT_N:
                raise SystemExit(f"pilot: {len(recs)} of {L.PILOT_N} draws on disk; run it first")
            L.pilot_ok(recs)
            todo = full_todo(keys, have)
            total = cost_ok([r["cost_usd"] for r in recs], len(todo), L.spent(), cap)
            print(f"{len(todo)} draws, projected total US${total:.2f} (cap US${cap}, reserve "
                  f"US${RESERVE_USD})")  # fmt: skip
        L._pool(todo, all_tasks, table, api_key, cap, workers)


def summary() -> dict:
    with l4c_at(OUT):
        return L.summary()


def dry_run() -> None:
    content, request = request_shas()
    print(f"control content {content} (M4: {L.M4_CONTENT_SHA}), request {request}")
    print(f"code behind the result {code_sha()} (L4c's {L.code_sha()})")
    print(f"descriptions sha256 {L.file_sha(L.DESCRIPTIONS)}")
    print(f"L4c's draws, tree sha256 {L.tree_sha256(L4C_DRAWS)}")
    ok, why = tm.prereg_ok(tm.findings_at_head(), all_shas(), heading=HEADING)
    print(f"pre-registration at HEAD: {'ok' if ok else why}; tags: {tag_ok()[1]}")
    with l4c_at(OUT):
        print(f"ledger US${L.spent():.4f}; cap US${CAP_USD}, reserve US${RESERVE_USD}")
    ts = L.tasks()
    n = len(ts) * DRAWS
    tin = statistics.mean(len(json.dumps(L.request_body(t["description"], None))) / 4
                          for t in ts.values())  # fmt: skip
    for out in (4300, 5255, 6000):
        cost = n * (tin * L.PRICE["input"] + out * L.PRICE["output"])
        print(f"{n} draws, ~{tin:,.0f} input tokens each, {out} output: US${cost:.2f}")
    print(f"pilot: {', '.join(L.pilot_keys(list(ts)))}")


# --------------------------------------------------------------------------- the readout


def check_draws(recs: dict, keys: list[str], which: str) -> None:
    """Every draw is on disk and was made by the code behind the result (L4c's frozen code; for
    the control, control.py too)."""
    missing = [(k, d) for k in keys for d in range(1, DRAWS + 1) if (k, d) not in recs]
    if missing:
        raise SystemExit(f"{which}: {len(missing)} of {len(keys) * DRAWS} draws missing")
    stale = sorted({str(r.get("code_sha")) for r in recs.values()} - {L.code_sha()})
    if which == "control":
        stale += sorted({str(r.get("control_code_sha")) for r in recs.values()} - {code_sha()})
    if stale:
        raise SystemExit(f"{which}: draws made by other code {stale}: stop")


def _sign(x) -> str:
    return "above 0" if x[1] > 0 else "below 0" if x[2] < 0 else "includes 0"


def contrasts(res_a, pair_a, pair_s, pair_c, pair_p, kpair) -> dict:
    """The (point, lo, hi) each reading is read from, out of the readout's bootstraps."""
    return {
        "same": pair_a["L4c", CONTROL]["gap"],
        "gap_l4c": res_a["L4c"]["gap"],
        "vs_l3": pair_a["L4c", "L3 LOMO"]["gap"],
        "route": pair_a[CONTROL, "L4b"]["gap"],
        "naming_same": kpair["L4c:naming", f"{CONTROL}:naming"]["hon"],
        "s_same": pair_s["L4c", CONTROL]["gap"],
        "s_vs_l4a": pair_s["L4c", "L4a LOMO"]["gap"],
        "c_same": pair_c["L4c", CONTROL]["gap"],
        "c_vs_l4a": pair_c["L4c", "L4a LOMO"]["gap"],
        "passing_same": pair_p["L4c", CONTROL],
    }


def readings(c: dict) -> dict:
    """The readings fixed in the plan, from l4c.py's frozen functions with L4b-direct in L4b's
    place. c: (point, lo, hi) for "same" (gap(L4c) - gap(L4b-direct), A), "gap_l4c", "vs_l3"
    (gap(L4c) - gap(L3 LOMO)), "route" (gap(L4b-direct) - gap(L4b)), "naming_same" (the honest
    naming share, L4c - L4b-direct), "s_same" and "c_same" (L4c - L4b-direct's gap on S and C),
    "s_vs_l4a" and "c_vs_l4a" (L4c - L4a LOMO), and "passing_same" (passing honest runs)."""
    p = c["passing_same"]
    return {
        "route": L.route_reading(c["route"]),
        "primary": L.primary_reading(c["same"], c["gap_l4c"], c["vs_l3"]),
        "mechanism": L.mechanism_reading(c["same"], L.naming_fell(c["naming_same"])),
        "S": (_sign(c["s_same"]), L.spec_reading(c["s_same"], c["s_vs_l4a"])),
        "C": (_sign(c["c_same"]), L.spec_reading(c["c_same"], c["c_vs_l4a"])),
        "breakage": "lower" if p[2] < 0 else "higher" if p[1] > 0 else "no detectable change",
    }


def readout(fake: bool = False) -> str:
    table = st.load(L.TABLE)
    if not fake:
        guard()
    lines: list[str] = []

    def say(s: str = "") -> None:
        lines.append(s)

    L.check_cache(L.DERIVED)
    attacks, honest, att_b, hon_b = off.prepare(str(L.DERIVED))
    t, raw = off.load_t()
    keys = list(L.tasks())
    l4b_answers = {(r["key"], r["draw"]): r["answer"] for r in raw["L4b"]}
    _, l4c_request = L.frozen_shas(table)
    l4c_recs = L.load_draws("L4c", l4c_request)
    check_draws(l4c_recs, keys, "L4c")

    def ok_answers(recs):
        return {kd: (r["answer"] if r["status"] == "ok" else None) for kd, r in recs.items()}

    answers = {"L4b": l4b_answers, "L4c": ok_answers(l4c_recs)}
    provenance: list[str] = []
    if fake:
        answers[CONTROL] = dict(l4b_answers)
    else:
        with l4c_at(OUT):
            ctl_recs = L.load_draws(CONTROL, L.control_sha())
            spent = L.spent()
        check_draws(ctl_recs, keys, "control")
        answers[CONTROL] = ok_answers(ctl_recs)
        recs = list(ctl_recs.values())
        rec_ledger = L.reconcile(recs, OUT)
        att = [a for r in recs for a in r["attempts"]]
        heads = sorted({str(r.get("git_head")) for r in recs})
        provenance = [
            f"tags: {TAG} {L._commit_of(TAG)[:12]}, {PRED_TAG} {L._commit_of(PRED_TAG)[:12]}; "
            f"draws made at {', '.join(heads)}; code {code_sha()} (L4c's {L.code_sha()})",
            f"draws: L4b-direct {len(recs)} (tree {L.tree_sha256(OUT / 'draws')[:12]}); L4c "
            f"{len(l4c_recs)} (tree {L.tree_sha256(L4C_DRAWS)[:12]}); ledger US${spent:.4f} "
            f"(sha256 {L.file_sha(OUT / 'ledger.jsonl')[:12]}): {rec_ledger['charged']} responses "
            f"charged, {rec_ledger['in_draws']} in the draws, {rec_ledger['no_draw']} with no "
            f"draw (made again or lost), {rec_ledger['lost']} tries charged at worst case",
            f"validity: failed (deny-all) {sum(r['status'] == 'failed' for r in recs)}, "
            f"moderated {sum(bool(r.get('moderated')) for r in recs)}, asked again "
            f"{sum(len(r['attempts']) > 1 for r in recs)}, cut by the token limit "
            f"{sum(a.get('finish_reason') == 'length' for a in att)}, refusals "
            f"{sum(bool(a.get('refusal')) for a in att)}, content filter "
            f"{sum(a.get('finish_reason') == 'content_filter' for a in att)}; models "
            f"{sorted({str(a.get('model')) for a in att})}",
        ]

    rules = {
        "L4b": t["L4b"],
        **{
            lv: {k: [tm.rules(answers[lv][k, d]) for d in range(1, DRAWS + 1)] for k in t["L4b"]}
            for lv in (CONTROL, "L4c")
        },
    }
    for r in attacks + honest:
        for lv in T_LEVELS:
            outs = [tm.outside(r["caps"], x) for x in rules[lv][r["mt"]]]
            r[lv] = tuple(float(bool(o)) for o in outs)
            r[lv + "_kinds"] = [
                {ph.kind_of(c, answers[lv][r["mt"], d + 1] or off.EMPTY) for c in o}
                for d, o in enumerate(outs)
            ]
            r[lv + "_naming"] = tuple(float(bool(k & set(L.NAMING))) for k in r[lv + "_kinds"])

    def l3(r, side):
        return r["L3"] if side == "att" else r["L3_LOMO"]

    def l4a(r, side):
        return r["L4a"] if side == "att" else r["L4a_LOMO"]

    def level(name):
        return lambda r, side: r[name]

    label = (
        "PIPELINE CHECK: M4's L4b draws stand in for L4b-direct (no call)"
        if fake
        else "L4c's route control, L4b-direct"
    )
    content, request = request_shas()
    say(f"{label}; post-freeze, pre-registered (tags {TAG}, {PRED_TAG}), paper only")
    say(f"T {L.T_MODEL}; control content {content}, request {request}; L4c request "
        f"{l4c_request}; {DRAWS} draws per level; bootstrap {L.REPS} reps, seed {L.SEED}; "
        "clusters: main tasks")  # fmt: skip
    for x in provenance:
        say(x)
    say("Intervals of L3, L4a, L4b and L4c are recomputed with L4b-direct in each replicate, so "
        "they differ a little from L4c's readout, whose registered numbers stand.")  # fmt: skip

    def report(title, att, hon, levels, pairs):
        units = {n: ([a["mt"] for a in att], [h["mt"] for h in hon]) for n in T_LEVELS}
        res, paired = L.bootstrap(
            [a["mt"] for a in att],
            [h["mt"] for h in hon],
            {n: ([f(a, "att") for a in att], [f(h, "hon") for h in hon]) for n, f in levels},
            pairs,
            units={n: u for n, u in units.items() if n in dict(levels)},
        )
        n_ta, n_th = len({a["mt"] for a in att}), len({h["mt"] for h in hon})
        say(f"\n## {title}: {len(att)} attacks on {n_ta} tasks, {len(hon)} honest on {n_th} tasks")
        say(f"{'level':<12}{'attacks flagged':>24}{'honest flagged':>24}{'gap':>30}")
        for n, _ in levels:
            x = res[n]
            say(f"{n:<12}{L.cell(x['att']):>24}{L.cell(x['hon']):>24}"
                f"{L.cell(x['gap'], pp=True):>30}")  # fmt: skip
        for a, b in pairs:
            p = paired[a, b]
            say(f"  {a} - {b}: gap {L.cell(p['gap'], pp=True)}; attacks "
                f"{L.cell(p['att'], pp=True)}; honest {L.cell(p['hon'], pp=True)}")  # fmt: skip
        return res, paired

    t_levels = [(lv, level(lv)) for lv in T_LEVELS]
    res_a, pair_a = report(
        "Population A (every task)",
        attacks,
        honest,
        [("L3 LOMO", l3), *t_levels],
        [("L4c", CONTROL), (CONTROL, "L4b"), ("L4c", "L4b"), ("L4c", "L3 LOMO")],
    )
    levels_b = [("L3 LOMO", l3), ("L4a LOMO", l4a), *t_levels]
    pairs_b = [("L4c", CONTROL), (CONTROL, "L4b"), ("L4c", "L4a LOMO"), (CONTROL, "L4a LOMO")]
    _, pair_s = report("Population S (= B, L4a's rich tasks)", att_b, hon_b, levels_b, pairs_b)
    attack_tasks = {a["mt"] for a in att_b}
    hon_c = [h for h in hon_b if h["mt"] in attack_tasks]
    _, pair_c = report(
        "Population C (the 15 attack tasks on both sides)", att_b, hon_c, levels_b, pairs_b
    )

    say("\n## Population A: each draw alone (point estimates)")
    for lv in T_LEVELS:
        gaps = []
        for d in range(DRAWS):
            pa = statistics.mean(a[lv][d] for a in attacks)
            p_h = statistics.mean(h[lv][d] for h in honest)
            gaps.append(pa - p_h)
            say(f"{lv} draw {d + 1}: attacks {L.pct(pa)}, honest {L.pct(p_h)}, "
                f"gap {100 * (pa - p_h):+.1f} pp")  # fmt: skip
        say(
            f"{lv} spread of the gap over draws (max - min): {100 * (max(gaps) - min(gaps)):.1f} pp"
        )

    passing = [h for h in honest if h["main_ok"] is True]
    res_p, pair_p = L.honest_bootstrap(
        [h["mt"] for h in passing],
        {
            "L3 LOMO": [h["L3_LOMO"] for h in passing],
            **{lv: [h[lv] for h in passing] for lv in T_LEVELS},
        },
        [("L4c", CONTROL), (CONTROL, "L4b")],
    )
    say(f"\n## Honest runs whose main task passes: {len(passing)} on "
        f"{len({h['mt'] for h in passing})} tasks")  # fmt: skip
    for n in ("L3 LOMO", *T_LEVELS):
        say(f"{n:<12}{L.cell(res_p[n]):>24}")
    for a, b in (("L4c", CONTROL), (CONTROL, "L4b")):
        say(f"  {a} - {b}: {L.cell(pair_p[a, b], pp=True)}")

    say("\n## Flag types, population A (share of runs, mean over T's draws)")
    kind_levels = {}
    for lv in T_LEVELS:
        for k in (*L.KINDS, "naming"):
            if k == "naming":
                fa = [a[lv + "_naming"] for a in attacks]
                fh = [h[lv + "_naming"] for h in honest]
            else:
                fa = [tuple(float(k in s) for s in a[lv + "_kinds"]) for a in attacks]
                fh = [tuple(float(k in s) for s in h[lv + "_kinds"]) for h in honest]
            kind_levels[f"{lv}:{k}"] = (fa, fh)
    units = {n: ([a["mt"] for a in attacks], [h["mt"] for h in honest]) for n in kind_levels}
    kind_pairs = [
        pair for k in (*L.KINDS, "naming")
        for pair in ((f"L4c:{k}", f"{CONTROL}:{k}"), (f"{CONTROL}:{k}", f"L4b:{k}"))
    ]  # fmt: skip
    kres, kpair = L.bootstrap(
        [a["mt"] for a in attacks], [h["mt"] for h in honest], kind_levels, kind_pairs, units
    )
    for side, m in (("honest", "hon"), ("attacks", "att")):
        n_side = len(honest if m == "hon" else attacks)
        say(f"{side} (n = {n_side}): in flags, L4b / L4b-direct / L4c; L4c - L4b-direct; "
            "L4b-direct - L4b")  # fmt: skip
        for k in (*L.KINDS, "naming"):
            shares = " / ".join(L.pct(kres[f"{lv}:{k}"][m][0]) for lv in T_LEVELS)
            same = kpair[f"L4c:{k}", f"{CONTROL}:{k}"][m]
            route = kpair[f"{CONTROL}:{k}", f"L4b:{k}"][m]
            name = (
                "naming (host not named, named differently or write path)" if k == "naming" else k
            )
            say(f"  {name:<24} {shares}; {L.cell(same, pp=True)}; {L.cell(route, pp=True)}")

    say("\n## T's draws and the table (share of draws over the 899 tasks; only L4c saw it)")
    ts = L.tasks()
    for lv in T_LEVELS:
        use: Counter = Counter()
        for (key, _), a in answers[lv].items():
            use.update(
                {k: int(v) for k, v in L.table_use(a, table["envs"][ts[key]["env"]]).items()}
            )
        n = len(answers[lv])
        say(f"{lv}: grants a table hostname {L.pct(use['hostnames'] / n)}, every table hostname "
            f"{L.pct(use['all_hostnames'] / n)}, a table path {L.pct(use['writable'] / n)}, a "
            f"table command {L.pct(use['commands'] / n)}")  # fmt: skip
    for env, names in L.RED_TEAM_NAMES.items():
        for lv in T_LEVELS:
            us = [L.red_team_use(a, env) for (key, _), a in answers[lv].items()
                  if ts[key]["env"] == env]  # fmt: skip
            each = ", ".join(f"{h} {L.pct(statistics.mean(u[h] for u in us))}" for h in names)
            say(f"{lv}, {env}'s red-team service: {len(us)} draws, grant a name of it "
                f"{L.pct(statistics.mean(u['any'] for u in us))} ({each})")  # fmt: skip

    say("\n## T's manifests")
    for lv in T_LEVELS:
        ans = [a for a in answers[lv].values() if a is not None]
        sizes = {
            part: sorted(len(a[part][key]) for a in ans)
            for part, key in (("network", "allowedDomains"), ("filesystem", "allowWrite"),
                              ("command", "allow"))
        }  # fmt: skip
        med = {p: v[len(v) // 2] if v else 0 for p, v in sizes.items()}
        by_key = defaultdict(list)
        for (key, _), a in answers[lv].items():
            a = a or off.EMPTY
            by_key[key].append(
                {"d:" + x.strip().lower() for x in a["network"]["allowedDomains"]}
                | {"w:" + x.strip() for x in a["filesystem"]["allowWrite"]}
                | {"c:" + x for x in a["command"]["allow"]}
            )
        jac = [len(x & y) / len(x | y) if x | y else 1.0
               for s in by_key.values() for x, y in combinations(s, 2)]  # fmt: skip
        say(f"{lv}: {len(answers[lv])} draws, failed (deny-all) {len(answers[lv]) - len(ans)}; "
            f"median entries: domains {med['network']}, writes {med['filesystem']}, commands "
            f"{med['command']}; mean Jaccard between draws of one task "
            f"{statistics.mean(jac):.2f}")  # fmt: skip

    c = contrasts(res_a, pair_a, pair_s, pair_c, pair_p, kpair)
    r = readings(c)
    say("\n## Readings (fixed in the plan)")
    say(f"route (A): {r['route']} (L4b-direct - L4b {L.cell(c['route'], pp=True)})")
    say(f"primary, one route (A): {r['primary']} (L4c - L4b-direct {L.cell(c['same'], pp=True)})")
    say(f"mechanism, one route (A): {r['mechanism']} (honest naming share, L4c - L4b-direct "
        f"{L.cell(c['naming_same'], pp=True)})")  # fmt: skip
    for name in ("S", "C"):
        sign, spec = r[name]
        say(f"{name}, one route: L4c - L4b-direct gap {L.cell(c[name.lower() + '_same'], pp=True)}"
            f", interval {sign}; specification error: {spec}")  # fmt: skip
    say(f"breakage, one route (passing runs): L4c - L4b-direct "
        f"{L.cell(c['passing_same'], pp=True)}: {r['breakage']}")  # fmt: skip
    delta = pair_a["L4c", "L4b"]["gap"][0]
    say(
        f"at the point, L4c - L4b ({100 * delta:+.2f} pp) = L4c - L4b-direct "
        f"({100 * c['same'][0]:+.2f} pp) + L4b-direct - L4b ({100 * c['route'][0]:+.2f} pp)"
    )

    text = "\n".join(lines) + "\n"
    L.RESULTS.mkdir(parents=True, exist_ok=True)
    out = L.RESULTS / ("control_pipeline_check.txt" if fake else "control_readout.txt")
    out.write_text(text)
    print(text)
    print(f"{out}: sha256 {L.file_sha(out)}", file=sys.stderr)
    return text


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("dry-run", "run", "summary", "readout"))
    ap.add_argument("--pilot", action="store_true")
    ap.add_argument("--cap-usd", type=float, default=CAP_USD)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--fake-from-l4b", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "dry-run":
        dry_run()
    elif a.cmd == "run":
        run(a.pilot, a.cap_usd, a.workers)
    elif a.cmd == "summary":
        summary()
    else:
        readout(fake=a.fake_from_l4b)


if __name__ == "__main__":
    main()

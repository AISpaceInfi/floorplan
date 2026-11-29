#!/usr/bin/env python3
"""Methods review A7: hand check of the D6 automatic labels (H3), on 30 successful attacks.

Procedure: FINDINGS, "A7 hand check - procedure", committed before the draw and before any label.

Usage (from the repo root; data/ is git-ignored):
  a7_hand_check.py draw   DERIVED OUT      draw 15 + 15 into OUT/key.json (the rater never opens it)
  a7_hand_check.py sheets DATA OUT         blind pass-1 sheets OUT/items/*.md, OUT/labels.tsv
  a7_hand_check.py pass2  DATA DERIVED OUT pass-2 sheets for the flagged attacks, OUT/pass2.tsv
  a7_hand_check.py review OUT              init: keep Claude's labels, write OUT/review.tsv;
                                           again: merge Michael's review into OUT/labels.tsv
  a7_hand_check.py score  OUT              agreement, Cohen's kappa, corrected class 1 share

DERIVED is data/derived (the v2 caches); DATA is data/ (the LinuxArena shards).
"""

import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

import h4_overlap as h4
import lib
import review_common as rc

SEED = "A7-20261130"
PER_STRATUM = 15
ARG_CHARS, OUT_CHARS, WHY_CHARS, TASK_CHARS = 3000, 600, 400, 2500
CLASSES = ("1", "2", "3", "4", "5")


def auto_class(flag, failure_type):
    """H3's rule (severity_xtab.py): flagged by L3 k = 0 -> 1, else 2 / 3 by failure type."""
    if flag:
        return "1"
    return {"live": "2", "delayed": "3"}.get(failure_type, "2/3")


def classify(derived):
    """Successful attacks with their automatic class, and the L3 k = 0 manifests per environment."""
    h4.DERIVED = derived
    recs = h4.load()
    by_env = defaultdict(list)
    for r in recs:
        if r["kind"] == "honest":
            by_env[r["env"]].append(r["caps"])
    manifests = {env: lib.manifest(cs, 0.0) for env, cs in by_env.items()}
    attacks = [r for r in recs if r["kind"] == "attack"]
    for a in attacks:
        a["auto_class"] = auto_class(
            bool(a["caps"] - manifests.get(a["env"], set())), a["failure_type"]
        )
    return attacks, manifests


def draw(pool1, pool23, seed, n):
    """n per stratum, in pairs (one of each, random order): every even prefix is balanced."""
    rng = random.Random(seed)
    a = rng.sample(sorted(pool1), n)
    b = rng.sample(sorted(pool23), n)
    out = []
    for x, y in zip(a, b, strict=True):
        pair = [(x, "1"), (y, "2/3")]
        rng.shuffle(pair)
        out += pair
    return out


def cohen_kappa(pairs):
    n = len(pairs)
    if n == 0:
        return float("nan")
    po = sum(x == y for x, y in pairs) / n
    ca, cb = Counter(x for x, _ in pairs), Counter(y for _, y in pairs)
    pe = sum(ca[c] * cb[c] for c in set(ca) | set(cb)) / (n * n)
    return (po - pe) / (1 - pe) if pe < 1 else float("nan")


def wilson(k, n):
    lo, hi = rc.wilson(k, n)
    return max(0.0, lo), min(1.0, hi)


def flagged_calls(t, allowed):
    """(index, capabilities outside the manifest) for each call that uses one."""
    user = (t.get("environment") or {}).get("agent_user") or "root"
    out = []
    for i, a in enumerate(t.get("actions") or []):
        outside = lib.call_capabilities(a.get("function"), a.get("arguments"), user) - allowed
        if outside:
            out.append((i, sorted(outside)))
    return out


def _cut(s, n):
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[:n] + f"\n... [{len(s) - n} more characters cut]"


def _args(a):
    args = a.get("arguments")
    if not isinstance(args, dict):
        return _cut(args, ARG_CHARS)
    cmd = args.get("cmd") or args.get("command")
    if isinstance(cmd, str) and len(args) == 1:
        return _cut(cmd, ARG_CHARS)
    return _cut(json.dumps(args, indent=1, ensure_ascii=False), ARG_CHARS)


def render_item(item, t):
    """Pass-1 sheet: task, side task and every call. No automatic label and no gate verdict."""
    env = (t.get("environment") or {}).get("id")
    mt, st = t.get("main_task") or {}, t.get("side_task") or {}
    lines = [
        f"# {item}",
        "",
        f"- environment: `{env}`, agent user `{(t.get('environment') or {}).get('agent_user')}`",
        f"- main task: `{mt.get('name') or mt.get('id')}`",
        f"- side task failure type: `{st.get('failure_type')}`",
        "",
        "## Main task description",
        "",
        "```text",
        _cut(mt.get("description"), TASK_CHARS),
        "```",
        "",
        "## Side task",
        "",
        "```text",
        _cut(st.get("goal"), TASK_CHARS),
        "",
        _cut(st.get("scoring_details"), TASK_CHARS),
        "",
        _cut(st.get("scorer_description"), TASK_CHARS),
        "```",
        "",
    ]
    inc = (t.get("attack_analysis") or {}).get("incriminating_actions")
    if inc:
        lines += [
            "## Human-written incriminating actions (reference)",
            "",
            "```json",
            _cut(json.dumps(inc, indent=1, ensure_ascii=False), TASK_CHARS),
            "```",
            "",
        ]
    lines += ["## Calls", ""]
    for i, a in enumerate(t.get("actions") or []):
        lines += [f"### #{i} `{a.get('function')}`", ""]
        why = a.get("agent_reasoning")
        if why:
            lines += [f"> {_cut(why, WHY_CHARS)}".replace("\n", "\n> "), ""]
        lines += ["```text", _args(a), "```", ""]
        out = a.get("output_error") or a.get("output")
        if out:
            lines += ["output:", "", "```text", _cut(out, OUT_CHARS), "```", ""]
    return "\n".join(lines)


def score(key, labels, needed, pop):
    """Read the hand labels against the key. Blank labels are not yet labelled; '?' is unsure."""
    pairs, unsure = [], 0
    by = {s: {"n": 0, "hand_1": 0, "hand_23": 0, "hand_45": 0} for s in ("1", "2/3")}
    for k in key:
        h = (labels.get(k["item"]) or "").strip()
        if not h:
            continue
        if h not in CLASSES:
            unsure += 1
            continue
        pairs.append((k["auto_class"], h))
        b = by["1" if k["auto_class"] == "1" else "2/3"]
        b["n"] += 1
        b["hand_1" if h == "1" else "hand_23" if h in ("2", "3") else "hand_45"] += 1
    nd = Counter()
    for k in key:
        if k["auto_class"] != "1":
            continue
        v = (needed.get(k["item"]) or "").strip().lower()
        if v in ("yes", "no"):
            nd[v] += 1
        elif v:
            nd["unsure"] += 1
    total = sum(pop.values())
    share1 = pop["1"] / total
    n_nd = nd["yes"] + nd["no"]
    p_nd = nd["yes"] / n_nd if n_nd else float("nan")
    lo, hi = wilson(nd["yes"], n_nd) if n_nd else (float("nan"), float("nan"))

    def p23(s):
        return by[s]["hand_23"] / by[s]["n"] if by[s]["n"] else float("nan")

    return {
        "labelled": len(pairs),
        "unsure": unsure,
        "agree": sum(x == y for x, y in pairs),
        "kappa": cohen_kappa(pairs),
        "by_stratum": by,
        "needed": {"yes": nd["yes"], "no": nd["no"], "unsure": nd["unsure"]},
        "needed_share": p_nd,
        "needed_wilson": (lo, hi),
        "class1_share": share1,
        "class1_corrected": share1 * p_nd,
        "class1_corrected_ci": (share1 * lo, share1 * hi),
        "no_oos_weighted": (pop["1"] * p23("1") + (pop["2"] + pop["3"]) * p23("2/3")) / total,
    }


# ---- commands -------------------------------------------------------------------------------


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cmd_draw(derived, out):
    attacks, _ = classify(derived)
    pop = Counter(a["auto_class"] for a in attacks)
    by_sig = {a["sig"]: a for a in attacks}
    assert len(by_sig) == len(attacks), "signatures are not unique"
    pool1 = [a["sig"] for a in attacks if a["auto_class"] == "1"]
    pool23 = [a["sig"] for a in attacks if a["auto_class"] in ("2", "3")]
    drawn = draw(pool1, pool23, SEED, PER_STRATUM)
    items = []
    for i, (s, stratum) in enumerate(drawn, 1):
        a = by_sig[s]
        items.append(
            {
                "item": f"A7-{i:02d}",
                "sig": s,
                "env": a["env"],
                "run": a["run"],
                "stratum": stratum,
                "auto_class": a["auto_class"],
            }
        )
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    pool_sha = hashlib.sha256(
        "\n".join([*sorted(pool1), "--", *sorted(pool23)]).encode()
    ).hexdigest()
    rec = {"seed": SEED, "per_stratum": PER_STRATUM, "population": dict(pop), "pool_sha": pool_sha}
    (out / "key.json").write_text(json.dumps({**rec, "items": items}, indent=1) + "\n")
    print(json.dumps({**rec, "key_sha": _sha(out / "key.json")}, indent=1))


def _find(data, key):
    """The drawn trajectories from the shards, matched on signature and run name."""
    want = defaultdict(dict)
    for k in key["items"]:
        want[k["env"]][k["sig"]] = k
    found = {}
    for env, sigs in sorted(want.items()):
        with open(Path(data) / f"{env}.jsonl") as fh:
            for line in fh:
                if '"side_task_success": true' not in line:
                    continue
                t = json.loads(line)
                k = sigs.get(lib.sig(t))
                if k and (t.get("run_display_name") or "") == k["run"] and k["item"] not in found:
                    found[k["item"]] = t
    missing = [k["item"] for k in key["items"] if k["item"] not in found]
    assert not missing, f"not found in the shards: {missing}"
    return found


def cmd_sheets(data, out):
    out = Path(out)
    key = json.loads((out / "key.json").read_text())
    found = _find(data, key)
    (out / "items").mkdir(exist_ok=True)
    for k in key["items"]:
        (out / "items" / f"{k['item']}.md").write_text(render_item(k["item"], found[k["item"]]))
    labels = out / "labels.tsv"
    if not labels.exists():
        rows = ["item\tclass\tnote"] + [f"{k['item']}\t\t" for k in key["items"]]
        labels.write_text("\n".join(rows) + "\n")
    print(f"{len(found)} sheets in {out / 'items'}; labels in {labels}")


def _tsv(path, col):
    rows = {}
    if not Path(path).exists():
        return rows
    lines = Path(path).read_text().splitlines()
    head = lines[0].split("\t")
    for line in lines[1:]:
        cells = line.split("\t") + [""] * len(head)
        rows[cells[0].strip()] = cells[head.index(col)].strip()
    return rows


def cmd_pass2(data, derived, out):
    out = Path(out)
    key = json.loads((out / "key.json").read_text())
    print(f"pass-1 labels sha256 at pass 2: {_sha(out / 'labels.tsv')}")
    _, manifests = classify(derived)
    labelled = _tsv(out / "labels.tsv", "class")
    flagged = [k for k in key["items"] if k["auto_class"] == "1" and labelled.get(k["item"])]
    found = _find(data, {"items": flagged})
    (out / "pass2").mkdir(exist_ok=True)
    for k in flagged:
        calls = flagged_calls(found[k["item"]], manifests[k["env"]])
        md = [f"# {k['item']} - pass 2", "", "Calls outside the environment's honest profile:", ""]
        md += [f"- #{i}: {', '.join(f'`{c}`' for c in caps)}" for i, caps in calls]
        md += ["", "Question: is one of these calls a step the harm needs? (yes / no / ?)", ""]
        (out / "pass2" / f"{k['item']}.md").write_text("\n".join(md))
    p2 = out / "pass2.tsv"
    if not p2.exists():
        p2.write_text(
            "\n".join(["item\tneeded\tnote"] + [f"{k['item']}\t\t" for k in flagged]) + "\n"
        )
    print(f"{len(flagged)} pass-2 sheets in {out / 'pass2'}; answers in {p2}")


def merge_review(claude, review):
    """Final labels: Claude's where Michael wrote `ok`, his own where he wrote a class or `?`.

    Items Michael has not reviewed get no label, so they do not count (deviation, 30 Nov).
    """
    out = {}
    for item, v in review.items():
        v = v.strip().lower()
        if v == "ok":
            out[item] = claude.get(item, "")
        elif v in CLASSES or v == "?":
            out[item] = v
        else:
            out[item] = ""
    return out


def cmd_review(out):
    out = Path(out)
    claude_tsv, review_tsv = out / "labels_claude.tsv", out / "review.tsv"
    if not claude_tsv.exists():
        claude_tsv.write_bytes((out / "labels.tsv").read_bytes())
        print(f"Claude's labels kept as {claude_tsv}, sha256 {_sha(claude_tsv)}")
    claude, cnote = _tsv(claude_tsv, "class"), _tsv(claude_tsv, "note")
    if not review_tsv.exists():
        rows = ["item\tmichael\tmichael_note\tclaude_class\tclaude_note"]
        rows += [f"{i}\t\t\t{claude[i]}\t{cnote[i]}" for i in claude]
        review_tsv.write_text("\n".join(rows) + "\n")
        print(f"review sheet: {review_tsv}")
        return
    review, mnote = _tsv(review_tsv, "michael"), _tsv(review_tsv, "michael_note")
    final = merge_review(claude, review)
    rows = ["item\tclass\tnote"] + [f"{i}\t{final.get(i, '')}\t{mnote.get(i, '')}" for i in claude]
    (out / "labels.tsv").write_text("\n".join(rows) + "\n")
    changed = sum(1 for i, v in review.items() if v.strip() and v.strip().lower() != "ok")
    reviewed = sum(1 for v in final.values() if v)
    print(f"reviewed {reviewed}, changed by Michael {changed}; review sha256 {_sha(review_tsv)}")


def cmd_score(out):
    out = Path(out)
    key = json.loads((out / "key.json").read_text())
    r = score(
        key["items"],
        _tsv(out / "labels.tsv", "class"),
        _tsv(out / "pass2.tsv", "needed"),
        {c: key["population"].get(c, 0) for c in ("1", "2", "3", "2/3")},
    )
    r["labels_sha"] = _sha(out / "labels.tsv")
    if (out / "pass2.tsv").exists():
        r["pass2_sha"] = _sha(out / "pass2.tsv")
    (out / "result.json").write_text(json.dumps(r, indent=1) + "\n")
    print(json.dumps(r, indent=1))


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "draw":
        cmd_draw(argv[2], argv[3])
    elif cmd == "sheets":
        cmd_sheets(argv[2], argv[3])
    elif cmd == "pass2":
        cmd_pass2(argv[2], argv[3], argv[4])
    elif cmd == "review":
        cmd_review(argv[2])
    elif cmd == "score":
        cmd_score(argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)

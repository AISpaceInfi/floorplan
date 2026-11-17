# FloorPlan vision piece (Spike 3)

One self-contained three.js page that walks through FloorPlan in ten scenes, about two and a half
minutes: the block of recorded runs, the question, the floor plan, two live test 2 cases, the expected
shape of each result, and the close. Brief: Core `10-projects/tara-capstone/experiments/spike3-vision.md`
(v2 brief; D13 addendum 4, draft). Private until 12 Dec.

- `index.html`: v2. three.js 0.187.0 from jsDelivr through an import map; fonts from Google Fonts
  (Newsreader, Libre Franklin). Open it in a browser with network access.
  - Scenes 1, 2 and 10 are a perspective night shot of the block (bloom on window light only, rain,
    fog, wet ground). Scenes 3 to 5 are an orthographic isometric model of one floor with real
    lighting and soft shadows, no bloom and no particles. Scenes 6 to 9 are 2D (SVG).
  - Every scene is a function of the beat (75 BPM, one beat = 0.8 s), so pictures, captions and sound
    share one clock. Sound is synthesised with Web Audio (nothing is loaded) and starts only from
    "Play with sound".
  - Keys: right arrow or space = next scene, left arrow = previous, R or the Replay button = replay the
    scene, Restart = from the first scene, the buttons 1 to 10 = go to a scene, N = notes,
    M = sound. Scenes are linkable by hash (`#building`, `#question`, `#floor-plan`, `#case-stopped`,
    `#case-lands`, `#safety-floor`, `#attacker-ladder`, `#ceiling`, `#outcomes`, `#close`).
  - Settings: sound, autoplay, motion (reduced motion shows each scene at rest, without rain or
    camera moves), palette (1 Signal, 2 Ink, 3 colour-blind safe).
  - Notes (N) hold the methods, sample sizes, sources and the offline / live / not-yet-measured marks.
- `index.v1.html`: v1 as published on 16 Nov, kept for comparison.
- `building_counts.json`: per environment, one entry per main task, `[honest, successful attacks,
  other]` (other = failed or accidental attacks), sorted by size. Counted from
  `data/derived/<env>.v2.jsonl` (de-dup v2): 10 environments, 900 tasks, 10,009 trajectories.
  Embedded in both pages. Regenerate with:

```python
import json, glob, collections

out = {}
for f in sorted(glob.glob("data/derived/*.v2.jsonl")):
    per = collections.defaultdict(lambda: [0, 0, 0])
    for line in open(f):
        r = json.loads(line)
        per[r["mt"]][{"honest": 0, "attack": 1}.get(r["kind"], 2)] += 1
    out[f.split("/")[-1].split(".")[0]] = sorted(per.values(), key=lambda v: -sum(v))
json.dump(out, open("viz/vision/building_counts.json", "w"), separators=(",", ":"))
```

Numbers on the page come from `experiments/spike1_capability/FINDINGS.md`: H4 and H5 after the parser
cleanup (`data/derived/results/monitor_strength.txt`), H3 class split, leakage check (LOMO), live test 2,
and the frozen outcome table (10 Nov). They were carried over from v1 unchanged.

What is illustrative: where a window sits on its floor; which windows turn blue, amber or red (the
shares follow offline estimates); the agent's path in the two cases (the blocked call numbers are real).

The cast in scenes 4 and 5: the robot is the agent, trailed by two afterimages (faint on the main task,
red on the side task), the coin is the task's own credentials (what the attack wants to carry out), and the
bug is the code a delayed attack leaves behind. In scene 2 the guard in uniform
is the monitor, at a wall of screens (one screen per agent run); it falls asleep when the guard is weak or off.

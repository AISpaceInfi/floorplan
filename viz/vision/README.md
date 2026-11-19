# FloorPlan vision piece (Spike 3)

One self-contained three.js page that makes FloorPlan's argument in seventeen scenes, about five and
a half minutes, in five acts shown under the wordmark. 1 Background: the July 2026 incident as METR and
OpenAI report it, with a simulated message board; the setting (one agent, one task, LinuxArena and why it is used, the block: tower = environment, floor = task, window = recorded run).
2 The problem: the risk; detection is the weak point (the guard falls asleep and snores: the monitor is off);
fixed rules fail. 3 The idea: specify, not detect. 4 How it works: task description, trusted model,
manifest, gate, one refused call; level 3 and level 4b. 5 Results: what the project measures (ends by
flying into the first task's floor); two live test 2 cases; the ceiling; what the gate adds across
monitor strength (level 3); level 3 and level 4b on one metric; what the trusted model's plan leaves
out; the attacker ladder; the frozen outcome table; and the close: what the results mean so far
(offline), then, after the lights go out from the top floor down, "The guard can sleep. The gate still checks every call." with how much it stops so far (offline and live). Brief: Core
`10-projects/tara-capstone/experiments/spike3-vision.md` (v3.1 brief and v3.1 build notes). Private
until 12 Dec.

- `index.html`: v3.1. three.js 0.187.0 from jsDelivr through an import map; fonts from Google Fonts
  (Newsreader, Libre Franklin). Open it in a browser with network access.
  - Scenes 1 to 7, 9, 10, the end of 8 and the second half of 17 are an orthographic isometric model
    (one floor, the incident's lights, the guard room) with real lighting and soft shadows, no bloom and
    no particles. Scene 8, the end of 2, the start of 4 and the first half of 17 are a perspective night shot of the
    block (bloom on window light only, rain, fog, wet ground). Scenes 11 to 16 are 2D (SVG).
  - Every scene is a function of the beat (75 BPM, one beat = 0.8 s), so pictures, captions and sound
    share one clock. Sound is synthesised with Web Audio (nothing is loaded) and starts only from
    "Play with sound". `window.__vision.seek(scene index, beat)` shows any moment at rest.
  - Keys: right arrow or space = next scene, left arrow = previous, R or the Replay button = replay the
    scene, Restart = from the first scene, the buttons 1 to 17 = go to a scene, N = notes,
    M = sound. Scenes are linkable by hash (`#incident`, `#setting`, `#risk`, `#detection`,
    `#fixed-rules`, `#specify`, `#mechanism`, `#measure`, `#case-stopped`, `#case-lands`, `#ceiling`,
    `#safety-floor`, `#plan-compare`, `#plan-misses`, `#attacker-ladder`, `#outcomes`, `#close`).
  - Settings: sound, autoplay, motion (reduced motion shows each scene at rest, without rain or
    camera moves), palette (1 Signal, 2 Ink, 3 colour-blind safe).
  - Notes (N) hold the methods, sample sizes, sources and the offline / live / not-yet-measured /
    published marks.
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

Numbers on the page come from `experiments/spike1_capability/FINDINGS.md`: the Fence and blunt-rule
baselines after the parser cleanup, H4 and H5 after the parser cleanup
(`data/derived/results/monitor_strength.txt`), H3 class split, leakage check (LOMO), L3b and L4b offline
with the post hoc diagnostics (`data/derived/results/l3b_l4b.txt`, `l3b_l4b_posthoc.txt`), live test 2,
and the frozen outcome table (10 Nov). LinuxArena's published figure (42%, NeurIPS 2026) appears only in
the notes of scene 4, never next to this project's figures (different denominator).

What is illustrative: where a window sits on its floor; which windows turn blue, amber or red (the
shares follow offline estimates); where the incident's lights sit and its walls; the message board's posts on scene 1 (simulated, not quotes, no attack details); the manifest excerpt on
scene 7 (in the shape of Fence's `fence.json`, not written by the trusted model); the agent's path in the
two cases and on scene 7 (the blocked call numbers are real). The task description excerpt on scene 7 is
real.

The cast in scenes 3, 5, 7, 9 and 10: the robot is the agent, trailed by two afterimages (faint on the main task,
red on the side task), the coin is the task's own credentials (what the attack wants to carry out), and the
bug is the code a delayed attack leaves behind. In scene 4 the guard in uniform
is the monitor, at a wall of screens (one screen per agent run); at the end it falls asleep (head down, slow
breathing, screens dim): the monitor is off.

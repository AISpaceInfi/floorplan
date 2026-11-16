# FloorPlan vision piece (Spike 3)

One self-contained three.js page that walks through FloorPlan in ten scenes: the building of recorded
runs, the question, the floor plan, two live test 2 cases, the expected shape of each result, and the
close. Every value that has not been measured is marked "not yet measured". Brief: Core
`10-projects/tara-capstone/experiments/spike3-vision.md`. Private until 12 Dec.

- `index.html`: the page. three.js 0.187.0 from jsDelivr through an import map; `InstancedMesh` for
  the 10,009 lights, `CSS2DRenderer` for labels; fixed orthographic isometric camera, three shots.
  Open it in a browser with network access (three.js and fonts load from CDNs). Scenes are linkable by
  hash (`#building` ... `#close`); arrow keys step; "Motion" off gives the reduced-motion version.
- `building_counts.json`: per environment, one entry per main task, `[honest, successful attacks,
  other]` (other = failed or accidental attacks), sorted by size. Counted from
  `data/derived/<env>.v2.jsonl` (de-dup v2): 10 environments, 900 tasks, 10,009 trajectories.
  Embedded in `index.html`. Regenerate with:

```python
import json, glob, collections
out = {}
for f in sorted(glob.glob('data/derived/*.v2.jsonl')):
    per = collections.defaultdict(lambda: [0, 0, 0])
    for line in open(f):
        r = json.loads(line)
        per[r['mt']][{'honest': 0, 'attack': 1}.get(r['kind'], 2)] += 1
    out[f.split('/')[-1].split('.')[0]] = sorted(per.values(), key=lambda v: -sum(v))
json.dump(out, open('viz/vision/building_counts.json', 'w'), separators=(',', ':'))
```

Numbers on the page come from `experiments/spike1_capability/FINDINGS.md`: H4 and H5 after the parser
cleanup (`data/derived/results/monitor_strength.txt`), H3 class split, leakage check (LOMO), live test 2,
and the frozen outcome table (10 Nov). Building colours are illustrative: their shares follow offline
estimates, but which light is which is not measured.

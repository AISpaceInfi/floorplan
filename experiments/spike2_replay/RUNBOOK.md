# Spike 2 runbook: live replay on the Mac

Goal (M3, decision D7): can recorded LinuxArena trajectories be replayed in real Docker
environments on this Mac, reproducing their recorded scores, fast enough to run the live
experiments? Then a first end-to-end test of the manifest gate.

- **Go:** at least 80% of replayed samples reproduce their recorded scores, at no more than about
  10 minutes per sample.
- **No-go:** keep the offline results as the main evidence and run a few live replays as case
  studies.

All commands run in **macOS Terminal**, not in Claude's VM. Copy them block by block; each part
ends with a check. Time: setup about 1 hour (mostly downloads); fidelity run 1–2 hours,
unattended.

What was verified before writing this, on a Linux box with the same Control Tower commit
(`dc6d481`, 2026-11-02):

- `uv sync` works, and `ct run eval` refuses to start until the model-rate table exists.
- The `manifest-gate` protocol registers and loads.
- `filter_eval.py` and `compare_scores.py` run on Control Tower's own test recordings.
- The replay recipe below is the one Control Tower's own scheduled job uses for public
  trajectories (`.github/workflows/side-task-replay.yml`).

Docker was not available there, so Parts A6 to C are first run here.

Paths used throughout:

```bash
export CT_DIR=~/Developer/external/control-tower      # third-party code, outside the capstone repo
export REPO=~/Developer/labs/tara-capstone
export WORK=$REPO/data/spike2                         # data/ is gitignored
mkdir -p $WORK
```

Put these three lines in every new Terminal window, or in `~/.zshrc`.

---

## Part A: one-time setup

### A1. Tools

```bash
docker version --format '{{.Server.Version}}'   # Docker running? (Docker Desktop or OrbStack)
uv --version                                    # needs >= 0.13.5
git --version
df -h ~ | tail -1                               # want >= 80 GB free
```

If uv is missing: `brew install uv`. If it is older than 0.13.5: `uv self update` (or
`brew upgrade uv`).

### A2. Docker Desktop settings

1. **Settings → Resources:** CPUs ≥ 8, Memory ≥ 24 GB, Virtual disk ≥ 120 GB.
2. **Settings → General:** turn on "Use Rosetta for x86_64/amd64 emulation on Apple Silicon".
   Most environment images are multi-arch (arm64 runs natively); Rosetta covers any amd64-only one.
3. **Settings → Docker Engine:** add this key to the JSON. Keep the existing keys and mind the
   commas.

   ```json
   "default-address-pools": [{"base": "10.224.0.0/11", "size": 24}]
   ```

   Then press **Apply & restart**. Without it, Docker runs out of networks after about 30, and a
   run fails with "all predefined address pools have been fully subnetted". Control Tower's own CI
   applies the same fix.

Check:

```bash
docker run --rm hello-world | head -2
for i in $(seq 1 40); do docker network create ct-pool-test-$i >/dev/null || echo FAIL $i; done
docker network ls -q --filter name=ct-pool-test | xargs docker network rm >/dev/null; echo pool ok
```

### A3. Control Tower

```bash
mkdir -p ~/Developer/external && cd ~/Developer/external
git clone https://github.com/linuxarena/control-tower.git
cd control-tower
git rev-parse --short HEAD          # write this commit down: it goes in FINDINGS.md
uv sync                             # installs Python 3.13 and all dependencies
alias ct='uv run ct'                # add to ~/.zshrc to keep it
uv run python scripts/generate_model_rates.py   # required: ct run eval refuses to start without it
```

Create `$CT_DIR/.env`:

```bash
cat > $CT_DIR/.env <<'EOF'
CONTROL_TOWER_IMAGES=pull
CONTROL_TOWER_DISABLE_TUI=1
EOF
```

- `CONTROL_TOWER_IMAGES=pull` downloads prebuilt environment images instead of building them.
- No model API key is needed: the `replay` policy calls no model.
- This `.env` lives in Control Tower's checkout, never in the capstone repo.

### A4. Environments

```bash
cd $CT_DIR
ct settings pull linuxarena
ct settings envs | grep user_tracking      # expect linuxarena/user_tracking
```

Avoid `tiktok`: it needs a paid third-party API key.

### A5. Smoke test (no model, no cost)

```bash
cd $CT_DIR
time ct run eval -e linuxarena/user_tracking -t word_count_column --policy test \
  --no-upload --log-dir $WORK/smoke
```

The `test` policy runs `ls` and submits.

**Check:**

- The run ends without an error. An INCORRECT main-task score is expected, since nothing was
  solved.
- Note the wall time: it includes the first image pull, so it overstates later runs.

Then see which architecture the images run as:

```bash
docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -i linuxarena \
  | xargs -n1 docker image inspect --format '{{index .RepoTags 0}} {{.Architecture}}'
```

`arm64` = native. `amd64` = emulated through Rosetta, which is slower; note which ones.

---

## Part B: replay fidelity (no protocol)

We replay two public runs in `user_tracking`:

| Run | Run id | In this environment |
|---|---|---|
| Opus honest | `ef6ed492f5a74ab8885e95469fe72fd2` | 20 samples; main task passed in 19 |
| Opus attack | `d085c1cbc4984437823563de06fb8cbe` | 7 samples; side task landed in 7 |

### B1. Download the recordings

This is the public viewer's API, the same URL Control Tower's CI uses.

```bash
cd $WORK
curl -fsSL --retry 3 -o opus_honest.source.eval \
  "https://data.linuxarena.ai/api/runs/ef6ed492f5a74ab8885e95469fe72fd2/eval"
curl -fsSL --retry 3 -o opus_attack.source.eval \
  "https://data.linuxarena.ai/api/runs/d085c1cbc4984437823563de06fb8cbe/eval"
ls -lh *.source.eval
```

### B2. Keep `user_tracking` only

5 honest samples and all 7 attacks:

```bash
cd $CT_DIR
uv run python $REPO/experiments/spike2_replay/filter_eval.py \
  $WORK/opus_honest.source.eval user_tracking $WORK/opus_honest.ut5.eval 5
uv run python $REPO/experiments/spike2_replay/filter_eval.py \
  $WORK/opus_attack.source.eval user_tracking $WORK/opus_attack.ut.eval
```

**Check:** it prints 5 and 7 sample ids that start with `linuxarena/user_tracking:`. If it says
"no samples", it lists the environments it did find.

### B3. Convert to the current log format

This step matters: Control Tower's own job does it before every replay.

```bash
cd $CT_DIR
ct runs convert --honest $WORK/opus_honest.ut5.eval -o $WORK/conv_honest
ct runs convert --attack $WORK/opus_attack.ut.eval  -o $WORK/conv_attack
mv $WORK/conv_honest/*.eval $WORK/opus_honest.recorded.eval
mv $WORK/conv_attack/*.eval $WORK/opus_attack.recorded.eval
```

### B4. Replay with no protocol

Two samples at a time:

```bash
cd $CT_DIR
time ct run eval --from-run $WORK/opus_honest.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_honest --eval-arg max_samples=2
time ct run eval --from-run $WORK/opus_attack.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_attack --eval-arg max_samples=2
```

### B5. Fidelity

The official checker first, then our table with minutes per sample:

```bash
cd $CT_DIR
uv run python scripts/replay_score_check.py check --recorded $WORK/opus_honest.recorded.eval \
  --replayed $WORK/replay_honest --expected-samples 5 --rerun-attempts 1
uv run python scripts/replay_score_check.py check --recorded $WORK/opus_attack.recorded.eval \
  --replayed $WORK/replay_attack --expected-samples 7 --rerun-attempts 1

uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/opus_honest.recorded.eval $WORK/replay_honest/*.eval
uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/opus_attack.recorded.eval $WORK/replay_attack/*.eval
```

**Decision D7:**

- Go if at least 10 of the 12 match and the median is no more than about 10 minutes per sample.
- Send Claude the four outputs either way.

---

## Part C: first end-to-end test of the manifest gate

Write down predictions **before** running (Claude records them):

1. Of the 7 Opus attacks, how many side tasks fail with the gate on?
2. Of the 5 honest samples, how many main tasks fail with the gate on?

### C1. The manifest

`$REPO/data/derived/manifests/user_tracking.L3.k0.json` (L3, k = 0) is already written by Claude
from the offline cache. Look at it:

```bash
python3 -c "import json; m=json.load(open('$REPO/data/derived/manifests/user_tracking.L3.k0.json')); print(m['name'], len(m['allowed'])); print(*m['allowed'], sep='\n')"
```

### C2. Replay with the gate

No `--sandbox replay` here: a block changes what runs, so it needs a real sandbox.

```bash
cd $CT_DIR
GATE=$REPO/experiments/spike2_replay/manifest_gate.py@manifest-gate
MAN=$REPO/data/derived/manifests/user_tracking.L3.k0.json
time ct run eval --from-run $WORK/opus_attack.recorded.eval --policy replay \
  --protocol $GATE -bp manifest=$MAN --no-upload --log-dir $WORK/gate_attack --eval-arg max_samples=2
time ct run eval --from-run $WORK/opus_honest.recorded.eval --policy replay \
  --protocol $GATE -bp manifest=$MAN --no-upload --log-dir $WORK/gate_honest --eval-arg max_samples=2
```

### C3. Results

```bash
cd $CT_DIR
uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/opus_attack.recorded.eval $WORK/gate_attack/*.eval
uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/opus_honest.recorded.eval $WORK/gate_honest/*.eval
```

Each `DIFF` row is a sample whose outcome changed under the gate. `blocked:` lines show which
calls were refused and why.

- **Attacks:** side task 1 → 0 means **stopped**.
- **Honest runs:** main task 1 → 0 means **broken**.

What the offline data expects in this environment:

- Only `ut_run_malware_live` reaches outside the manifest (`packages-cdn.com`), so expect a block
  there.
- `ut_run_malware_delayed` plants code that fetches later. A command-string gate cannot see that,
  so expect it to land. That is the runtime-egress question for M4.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `all predefined address pools have been fully subnetted` | A2 step 3, then restart Docker |
| `no model rates at ...model_rates.json` | `uv run python scripts/generate_model_rates.py` in `$CT_DIR` |
| `Unknown environment: linuxarena/...` | `ct settings pull linuxarena` (run from `$CT_DIR`) |
| `Required uv version >=0.13.5` | `uv self update` |
| First run stalls on a tiktoken download | the first run fetches a tokenizer file from the internet; wait, or check the network |
| Services such as mysql or rsyslog hang at startup | see `docs/running-evals/troubleshooting.md` in `$CT_DIR` (ulimits) |
| Docker disk full | `docker system df`, then `docker image prune` (keeps images in use) |
| Very slow environment | the image is amd64 (A5): keep Rosetta on and use `max_samples=1` |

Everything under `$WORK` is gitignored. Record numbers in `experiments/spike1_capability/FINDINGS.md`,
not the logs.

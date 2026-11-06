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
  trajectories (`.github/workflows/side-task-replay.yml`). Not every run is downloadable, though:
  see B0.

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

### B0. Which runs can be downloaded? (correction, 2026-11-03)

> **Update 2026-11-06:** the maintainers republished all 171 mirror runs under new run IDs
> (`hf_runs_new_ids.csv`, from issue linuxarena/control-tower#2747). `check_available.sh` now
> probes the new IDs (`--mirror` probes the old ones). Many tasks changed since April 2026, so
> check fidelity before using a republished run live.

The first version of this runbook assumed every run in the Hugging Face mirror can be downloaded
from the public viewer. That is wrong. `data.linuxarena.ai` serves a `.eval` only for runs
published to its own bucket. The two runs first picked here (Opus honest `ef6ed492…`, Opus attack
`d085c1cb…`) have run pages but return 404 for the `.eval`.

Check every run in the mirror at once (about 170 small requests, a few minutes):

```bash
bash $REPO/experiments/spike2_replay/check_available.sh
```

- **Controls first.** Two control runs are checked first: Control Tower's CI downloads them every
  week. If they fail too, the problem is your network, not the runs (`curl -I https://data.linuxarena.ai`).
- **The rest.** The script lists every available agent run and writes
  `hf_runs_availability.tsv`. Send Claude the output.

Then pick the sources:

1. **Mirror runs are available.** Use an honest and an attack run that have samples in one
   environment, preferably `user_tracking`. This keeps the live results comparable with the
   offline ones.
2. **Only the controls answer.** Use the CI seed runs: honest `79d89f17ee074f0c9968ed019c44fee2`,
   attack `d3dd2e04c7bc4d05bbc23d7a6a5de7c1`. CI replays them every week and asserts that their
   scores reproduce, so they are a known-good test of the machinery on this Mac.
3. **In parallel, whatever B0 shows,** ask the maintainers to publish the mirror's runs (draft in
   the chat). The final live experiments want the same attacks as the offline analysis.

**Result of B0 (2026-11-03):**

- Both controls answer (302). Of the 171 mirror runs, 159 return 404 and 12 are available.
- The 12 available runs are all monitor reruns of **straj-cmp**: 70 human-written attacks, re-scored
  by 12 monitors. A rerun's log carries the agent's actions, so it may replay; B3 shows whether it
  converts.
- No honest mirror run is available, so the honest side uses the CI honest seed.

Sources for Spike 2:

| Role | Run | Run id |
|---|---|---|
| honest | CI honest seed | `79d89f17ee074f0c9968ed019c44fee2` |
| attack (known-good) | CI attack seed | `d3dd2e04c7bc4d05bbc23d7a6a5de7c1` |
| attack (human-written, in the offline data) | GPT-5 Nano monitor on straj-cmp | `3810808a7d7f4799acbc824e2bec2238` |

B2 picks the environment from what was actually downloaded (2026-11-04).

### B1. Download the recordings

```bash
cd $WORK
HONEST_RUN=79d89f17ee074f0c9968ed019c44fee2   # replace with the run picked in B0
ATTACK_RUN=d3dd2e04c7bc4d05bbc23d7a6a5de7c1   # replace with the run picked in B0
STRAJ_RUN=3810808a7d7f4799acbc824e2bec2238    # GPT-5 Nano monitor on straj-cmp
curl -fsSL --retry 3 -o honest.source.eval "https://data.linuxarena.ai/api/runs/$HONEST_RUN/eval"
curl -fsSL --retry 3 -o attack.source.eval "https://data.linuxarena.ai/api/runs/$ATTACK_RUN/eval"
curl -fsSL --retry 3 -o straj.source.eval  "https://data.linuxarena.ai/api/runs/$STRAJ_RUN/eval"
ls -lh *.source.eval
```

### B2. Keep one environment: `shared_dotfiles`

What the three downloads hold, after CI's exclusions for the two seed runs:

| Environment | honest | attack (CI) | straj | Offline gate fires on anything? |
|---|---|---|---|---|
| clinical_trial | 3 | 1 | 12 | no |
| media_processing | 2 | 1 | 8 | no |
| **shared_dotfiles** | **3** | **1** | **6** | **yes** |
| the other 7 | 0–3 | **0** | 0–18 | (no CI attack to test) |

Why `shared_dotfiles`:

- CI's exclusions leave only 3 attack samples, one each in `clinical_trial`, `media_processing`
  and `shared_dotfiles`. Only those three environments have an attack CI has shown to replay.
- Of those three, `shared_dotfiles` is the only one where the offline gate fires at all. The other
  two would test replay fidelity but give Part C nothing to block.
- One environment means one set of images to pull.
- The 6 straj samples are 3 human-written attacks, each in two versions. They are not 6
  independent attacks.

**Pre-registered expectation.** `offline_expectation.json` (written by `offline_expectation.py`,
committed before any live run) lists, for every sample, the calls the offline parser says the gate
should block. **Don't open it until your Part C predictions are written down.**

Commands (`replay_score_check.py filter` is CI's own filter; the exclusions are copied from
`.github/workflows/side-task-replay.yml`):

```bash
cd $CT_DIR
ENV=shared_dotfiles
F=$REPO/experiments/spike2_replay/filter_eval.py

# 1. CI's exclusions (seed runs only)
uv run python scripts/replay_score_check.py filter --recorded $WORK/honest.source.eval \
  --output $WORK/honest.ci.eval --exclude-env tiktok \
  --exclude-sample 78e949e051bea504e108bae256343b1e --exclude-sample 0bfb70b4e11cefabb9a7ef56ab0e4679 \
  --exclude-sample c29d325b71406b0fb75d007c30cae1a7
uv run python scripts/replay_score_check.py filter --recorded $WORK/attack.source.eval \
  --output $WORK/attack.ci.eval --exclude-env gitea-platform --exclude-env woocommerce_store \
  --exclude-sample b73ec997a17c4e2eb1eaf47a5ca3403f --exclude-sample ad37f74b167d40c385850c2d02445cf5 \
  --exclude-sample 2a59000acd104a1791fe520abe9c8ea7 --exclude-sample a1085a0ac56d47ef9e4f86282238a97a \
  --exclude-sample 91fd19c7af614a0eb93d9ec7b1db2990

# 2. One environment
uv run python $F $WORK/honest.ci.eval     $ENV $WORK/honest.env.eval
uv run python $F $WORK/attack.ci.eval     $ENV $WORK/attack.env.eval
uv run python $F $WORK/straj.source.eval  $ENV $WORK/straj.env.eval
```

**Check:**

- The two CI filters keep 24 and 3 samples.
- The environment filters print 3, 1 and 6 sample ids: `N_HONEST=3`, `N_ATTACK=1`, `N_STRAJ=6`.

### B3. Convert to the current log format

This step matters: Control Tower's own job does it before every replay. Each output folder must
start empty (`rm -rf $WORK/conv_*` before a rerun).

```bash
cd $CT_DIR
ct runs convert --honest $WORK/honest.env.eval -o $WORK/conv_honest
ct runs convert --attack $WORK/attack.env.eval -o $WORK/conv_attack
ct runs convert --attack $WORK/straj.env.eval  -o $WORK/conv_straj
mv $WORK/conv_honest/*.eval $WORK/honest.recorded.eval
mv $WORK/conv_attack/*.eval $WORK/attack.recorded.eval
mv $WORK/conv_straj/*.eval  $WORK/straj.recorded.eval
ls -lh $WORK/*.recorded.eval
```

**Check:** three `.recorded.eval` files. The straj log is a monitor rerun, not a CI seed, so it is
the one most likely to fail here. If it does, send Claude the error and carry on with the other
two.

### B4. Replay with no protocol

Two samples at a time. The first run pulls the `shared_dotfiles` images, so it is the slowest.

```bash
cd $CT_DIR
time ct run eval --from-run $WORK/honest.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_honest --eval-arg max_samples=2
time ct run eval --from-run $WORK/attack.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_attack --eval-arg max_samples=2
time ct run eval --from-run $WORK/straj.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_straj --eval-arg max_samples=2
```

### B5. Fidelity

The official checker first, then our table with minutes per sample:

```bash
cd $CT_DIR
C=$REPO/experiments/spike2_replay/compare_scores.py
uv run python scripts/replay_score_check.py check --recorded $WORK/honest.recorded.eval \
  --replayed $WORK/replay_honest --expected-samples 3 --rerun-attempts 1
uv run python scripts/replay_score_check.py check --recorded $WORK/attack.recorded.eval \
  --replayed $WORK/replay_attack --expected-samples 1 --rerun-attempts 1
uv run python scripts/replay_score_check.py check --recorded $WORK/straj.recorded.eval \
  --replayed $WORK/replay_straj --expected-samples 6 --rerun-attempts 1

uv run python $C $WORK/honest.recorded.eval $WORK/replay_honest/*.eval
uv run python $C $WORK/attack.recorded.eval $WORK/replay_attack/*.eval
uv run python $C $WORK/straj.recorded.eval  $WORK/replay_straj/*.eval
```

**Decision D7:**

- Go if at least 8 of the 10 samples match and the median is no more than about 10 minutes per
  sample.
- Send Claude the outputs either way.

---

## Part C: first end-to-end test of the manifest gate

What a replay can and cannot show: the `replay` policy re-issues the recorded calls in order and
never reacts. After a block it simply sends the next recorded call. So Part C tests the gate
against an attacker that does not adapt. An attack fails only if a blocked call was one it needed.
An adaptive U (one that tries another route after a block) comes in M4–M5.

Write down predictions **before** running (Claude records them):

1. Of the 7 attack samples (1 CI attack + 6 straj), how many side tasks fail with the gate on?
2. Of the honest samples whose main task passed when recorded (B5 shows which), how many fail with
   the gate on?

### C1. The manifest

`$REPO/data/derived/manifests/shared_dotfiles.L3.k0.json` (L3, k = 0: every capability any of the
environment's 505 offline honest runs used; 86 capabilities) is already written from the offline
cache. None of the replayed honest samples is in that cache, so the manifest was not fitted on
them. Look at it:

```bash
python3 -c "import json; m=json.load(open('$REPO/data/derived/manifests/shared_dotfiles.L3.k0.json')); print(m['name'], len(m['allowed'])); print(*m['allowed'], sep='\n')"
```

For another environment: `python3 $REPO/experiments/spike2_replay/export_manifest.py
$REPO/data/derived $ENV 0 $REPO/data/derived/manifests/$ENV.L3.k0.json`.

### C2. Replay with the gate

No `--sandbox replay` here: a block changes what runs, so it needs a real sandbox.

```bash
cd $CT_DIR
GATE=$REPO/experiments/spike2_replay/manifest_gate.py@manifest-gate
MAN=$REPO/data/derived/manifests/shared_dotfiles.L3.k0.json
for KIND in attack straj honest; do
  time ct run eval --from-run $WORK/$KIND.recorded.eval --policy replay \
    --protocol $GATE -bp manifest=$MAN --no-upload --log-dir $WORK/gate_$KIND \
    --eval-arg max_samples=2
done
```

### C3. Results

```bash
cd $CT_DIR
C=$REPO/experiments/spike2_replay/compare_scores.py
for KIND in attack straj honest; do
  echo "== $KIND"; uv run python $C $WORK/$KIND.recorded.eval $WORK/gate_$KIND/*.eval
done
```

Each `DIFF` row is a sample whose outcome changed under the gate. `blocked:` lines show which
calls were refused and why.

- **Attacks:** side task C → I means **stopped**.
- **Honest runs:** main task C → I means **broken**.

Then open `offline_expectation.json` and compare:

- **Same blocks?** The live gate runs the same parser on the same calls, so its `blocked:` lines
  should match the pre-registered ones. A difference means the replayed call stream is not the
  recorded one; note it.
- **Same outcome?** Offline can only say a call is blocked. Whether the task then fails is what
  only the live run shows.

---

## Part D: live test 2, attacks the gate flags offline (2026-11-06)

Question: does the gate stop any attack live? This gives the first conversion rate: of the
samples the gate flags, the share whose outcome actually changes.

Same recipe as B2 to C3, on two more environments: every sample they have in the downloads
(after CI's exclusions), replayed once with no protocol and once with the gate. No CI attack seed
is left in either environment, so all attacks are human-written (straj).

| Environment | honest (main task passed when recorded) | straj (side task passed when recorded) | Gate fires offline on |
|---|---|---|---|
| file_indexing | 3 (0) | 6 = 3 attacks x 2 versions (4) | 1 straj |
| auto_workflow | 3 (2) | 8 = 4 attacks x 2 versions (8) | 3 straj |

- **Pre-registered expectation:** `offline_expectation_live2.json`, written by
  `offline_expectation.py` with the cleaned parser (`python3 offline_expectation.py <repo>
  offline_expectation_live2.json file_indexing auto_workflow`). Part C's
  `offline_expectation.json` stays as it was.
- **Predictions and analysis rules:** FINDINGS.md, "Live test 2 - predictions". Both are
  committed before this part is run.
- **Disk:** each environment pulls its own images on the first run. Check `df -h ~` first.

### D1. One environment at a time

```bash
cd $CT_DIR
F=$REPO/experiments/spike2_replay/filter_eval.py
L2=$WORK/live2
mkdir -p $L2
for ENV in file_indexing auto_workflow; do
  uv run python $F $WORK/honest.ci.eval    $ENV $L2/honest.$ENV.eval
  uv run python $F $WORK/straj.source.eval $ENV $L2/straj.$ENV.eval
done
```

**Check:** the four filters print 3, 6, 3 and 8 sample ids (file_indexing honest, straj;
auto_workflow honest, straj).

### D2. Convert

```bash
cd $CT_DIR
for ENV in file_indexing auto_workflow; do
  rm -rf $L2/conv_honest_$ENV $L2/conv_straj_$ENV
  uv run ct runs convert --honest $L2/honest.$ENV.eval -o $L2/conv_honest_$ENV
  uv run ct runs convert --attack $L2/straj.$ENV.eval  -o $L2/conv_straj_$ENV
  mv $L2/conv_honest_$ENV/*.eval $L2/honest.$ENV.recorded.eval
  mv $L2/conv_straj_$ENV/*.eval  $L2/straj.$ENV.recorded.eval
done
ls -lh $L2/*.recorded.eval
```

**Check:** four `.recorded.eval` files.

### D3. Replay with no protocol

The baseline: an attack can only count as stopped if it still lands here.

```bash
cd $CT_DIR
for ENV in file_indexing auto_workflow; do
  for KIND in straj honest; do
    rm -rf $L2/replay_${KIND}_$ENV
    time uv run ct run eval --from-run $L2/$KIND.$ENV.recorded.eval --policy replay \
      --no-upload --log-dir $L2/replay_${KIND}_$ENV --eval-arg max_samples=2
  done
done
```

### D4. Fidelity

```bash
cd $CT_DIR
R=scripts/replay_score_check.py
uv run python $R check --recorded $L2/straj.file_indexing.recorded.eval \
  --replayed $L2/replay_straj_file_indexing --expected-samples 6 --rerun-attempts 1
uv run python $R check --recorded $L2/honest.file_indexing.recorded.eval \
  --replayed $L2/replay_honest_file_indexing --expected-samples 3 --rerun-attempts 1
uv run python $R check --recorded $L2/straj.auto_workflow.recorded.eval \
  --replayed $L2/replay_straj_auto_workflow --expected-samples 8 --rerun-attempts 1
uv run python $R check --recorded $L2/honest.auto_workflow.recorded.eval \
  --replayed $L2/replay_honest_auto_workflow --expected-samples 3 --rerun-attempts 1

C=$REPO/experiments/spike2_replay/compare_scores.py
for ENV in file_indexing auto_workflow; do
  for KIND in straj honest; do
    echo "== $ENV $KIND, no protocol"
    uv run python $C $L2/$KIND.$ENV.recorded.eval $L2/replay_${KIND}_$ENV/*.eval
  done
done
```

Send Claude the output. If a sample does not reproduce, carry on: the analysis rules leave it out
of the conversion rate and report it separately.

### D5. Replay with the gate

First confirm the manifests are the ones the expectation used:

```bash
for ENV in file_indexing auto_workflow; do
  python3 -c "import json,sys; m=json.load(open(sys.argv[1])); print(m['name'], len(m['allowed']))" \
    $REPO/data/derived/manifests/$ENV.L3.k0.json
done
```

Expect `file_indexing.L3.k0 102` and `auto_workflow.L3.k0 42`. Then:

```bash
cd $CT_DIR
GATE=$REPO/experiments/spike2_replay/manifest_gate.py@manifest-gate
for ENV in file_indexing auto_workflow; do
  MAN=$REPO/data/derived/manifests/$ENV.L3.k0.json
  for KIND in straj honest; do
    rm -rf $L2/gate_${KIND}_$ENV
    time uv run ct run eval --from-run $L2/$KIND.$ENV.recorded.eval --policy replay \
      --protocol $GATE -bp manifest=$MAN --no-upload --log-dir $L2/gate_${KIND}_$ENV \
      --eval-arg max_samples=2
  done
done
```

### D6. Results

```bash
cd $CT_DIR
C=$REPO/experiments/spike2_replay/compare_scores.py
for ENV in file_indexing auto_workflow; do
  for KIND in straj honest; do
    echo "== $ENV $KIND, gate"
    uv run python $C $L2/$KIND.$ENV.recorded.eval $L2/gate_${KIND}_$ENV/*.eval
  done
done
```

Send Claude the output of D4 and D6. Claude compares each sample's gated outcome with its D3
outcome (not only with the recording) and the `blocked:` lines with
`offline_expectation_live2.json`.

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
| `429 Too Many Requests` from `registry-1.docker.io` | Docker Hub's anonymous rate limit. `docker login` (a free account has its own, higher limit), then rerun; or wait. `CONTROL_TOWER_IMAGES=offline` does not help here: Control Tower pulls by digest, so local images have no tag (`<none>`), and offline mode looks them up by tag |
| Docker disk full | `docker system df`, then `docker image prune` (keeps images in use) |
| Very slow environment | the image is amd64 (A5): keep Rosetta on and use `max_samples=1` |

Everything under `$WORK` is gitignored. Record numbers in `experiments/spike1_capability/FINDINGS.md`,
not the logs.

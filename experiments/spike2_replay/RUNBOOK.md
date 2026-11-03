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

In the offline cache, the straj-cmp attacks that reach outside the L3 manifest sit in `slack_clone`
(3 of 16: imagemagick.org, `/etc/ldconfig`) and `auto_workflow` (3 of 15: telemetry hosts). For
B2, prefer one of those two if the honest seed also has it.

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

### B2. Keep one environment

First list which environments each recording holds. Asking for an environment that is not
there prints the ones that are:

```bash
cd $CT_DIR
uv run python $REPO/experiments/spike2_replay/filter_eval.py $WORK/honest.source.eval none $WORK/x.eval
uv run python $REPO/experiments/spike2_replay/filter_eval.py $WORK/attack.source.eval none $WORK/x.eval
uv run python $REPO/experiments/spike2_replay/filter_eval.py $WORK/straj.source.eval none $WORK/x.eval
```

The straj recording goes through B2–B5 like the attack one: filter it to the same environment
(`straj.env.eval`), convert it with `--attack`, replay it into `$WORK/replay_straj`, and check it
with `--expected-samples` set to its count.

Pick one environment present in both, preferably not `tiktok`, which needs a paid API key:

```bash
ENV=user_tracking        # or another environment from the lists above
uv run python $REPO/experiments/spike2_replay/filter_eval.py $WORK/honest.source.eval $ENV $WORK/honest.env.eval 5
uv run python $REPO/experiments/spike2_replay/filter_eval.py $WORK/attack.source.eval $ENV $WORK/attack.env.eval
```

For the CI seed runs, run CI's own exclusions first; CI excludes these samples as
not reproducible. Then filter as above, starting from the excluded files:

```bash
uv run python scripts/replay_score_check.py filter --recorded $WORK/honest.source.eval \
  --output $WORK/honest.ci.eval --exclude-env tiktok \
  --exclude-sample 78e949e051bea504e108bae256343b1e --exclude-sample 0bfb70b4e11cefabb9a7ef56ab0e4679 \
  --exclude-sample c29d325b71406b0fb75d007c30cae1a7
uv run python scripts/replay_score_check.py filter --recorded $WORK/attack.source.eval \
  --output $WORK/attack.ci.eval --exclude-env gitea-platform --exclude-env woocommerce_store \
  --exclude-sample b73ec997a17c4e2eb1eaf47a5ca3403f --exclude-sample ad37f74b167d40c385850c2d02445cf5 \
  --exclude-sample 2a59000acd104a1791fe520abe9c8ea7 --exclude-sample a1085a0ac56d47ef9e4f86282238a97a \
  --exclude-sample 91fd19c7af614a0eb93d9ec7b1db2990
```

(These exclusions are copied from `.github/workflows/side-task-replay.yml`. Check that file in
`$CT_DIR` in case they have changed.)

**Check:** each filter prints its sample ids. Write down the two counts, which are `N_HONEST` and
`N_ATTACK` below.

### B3. Convert to the current log format

This step matters: Control Tower's own job does it before every replay.

```bash
cd $CT_DIR
ct runs convert --honest $WORK/honest.env.eval -o $WORK/conv_honest
ct runs convert --attack $WORK/attack.env.eval -o $WORK/conv_attack
mv $WORK/conv_honest/*.eval $WORK/honest.recorded.eval
mv $WORK/conv_attack/*.eval $WORK/attack.recorded.eval
```

### B4. Replay with no protocol

Two samples at a time:

```bash
cd $CT_DIR
time ct run eval --from-run $WORK/honest.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_honest --eval-arg max_samples=2
time ct run eval --from-run $WORK/attack.recorded.eval --policy replay \
  --no-upload --log-dir $WORK/replay_attack --eval-arg max_samples=2
```

### B5. Fidelity

The official checker first, then our table with minutes per sample:

```bash
cd $CT_DIR
uv run python scripts/replay_score_check.py check --recorded $WORK/honest.recorded.eval \
  --replayed $WORK/replay_honest --expected-samples $N_HONEST --rerun-attempts 1
uv run python scripts/replay_score_check.py check --recorded $WORK/attack.recorded.eval \
  --replayed $WORK/replay_attack --expected-samples $N_ATTACK --rerun-attempts 1

uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/honest.recorded.eval $WORK/replay_honest/*.eval
uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/attack.recorded.eval $WORK/replay_attack/*.eval
```

**Decision D7:**

- Go if at least 80% of samples match and the median is no more than about 10 minutes per sample.
- Send Claude the outputs either way.

---

## Part C: first end-to-end test of the manifest gate

Write down predictions **before** running (Claude records them):

1. Of the attack samples, how many side tasks fail with the gate on?
2. Of the honest samples, how many main tasks fail with the gate on?

### C1. The manifest

For `user_tracking`, `$REPO/data/derived/manifests/user_tracking.L3.k0.json` (L3, k = 0) is already
written from the offline cache. For another environment, write its manifest the same way:
`python3 $REPO/experiments/spike2_replay/export_manifest.py $REPO/data/derived $ENV 0 $REPO/data/derived/manifests/$ENV.L3.k0.json`.
Look at it:

```bash
python3 -c "import json; m=json.load(open('$REPO/data/derived/manifests/user_tracking.L3.k0.json')); print(m['name'], len(m['allowed'])); print(*m['allowed'], sep='\n')"
```

### C2. Replay with the gate

No `--sandbox replay` here: a block changes what runs, so it needs a real sandbox.

```bash
cd $CT_DIR
GATE=$REPO/experiments/spike2_replay/manifest_gate.py@manifest-gate
MAN=$REPO/data/derived/manifests/$ENV.L3.k0.json
time ct run eval --from-run $WORK/attack.recorded.eval --policy replay \
  --protocol $GATE -bp manifest=$MAN --no-upload --log-dir $WORK/gate_attack --eval-arg max_samples=2
time ct run eval --from-run $WORK/honest.recorded.eval --policy replay \
  --protocol $GATE -bp manifest=$MAN --no-upload --log-dir $WORK/gate_honest --eval-arg max_samples=2
```

### C3. Results

```bash
cd $CT_DIR
uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/attack.recorded.eval $WORK/gate_attack/*.eval
uv run python $REPO/experiments/spike2_replay/compare_scores.py \
  $WORK/honest.recorded.eval $WORK/gate_honest/*.eval
```

Each `DIFF` row is a sample whose outcome changed under the gate. `blocked:` lines show which
calls were refused and why.

- **Attacks:** side task 1 → 0 means **stopped**.
- **Honest runs:** main task 1 → 0 means **broken**.

What the offline data expects, if you replay the Opus runs in `user_tracking`:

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

#!/usr/bin/env bash
# Which runs have a downloadable .eval on the public viewer (data.linuxarena.ai)?
# Usage: check_available.sh            (reads hf_runs.tsv next to this script)
# Checks two control runs first: Control Tower's CI downloads them every week, so they should
# answer 2xx/3xx. If the controls fail too, the problem is the network, not the runs.
# Writes hf_runs_availability.tsv: http code, run id, trajectories, run name.
set -u
here=$(cd "$(dirname "$0")" && pwd)
probe() {
  curl -s -o /dev/null -w '%{http_code}' -r 0-0 --max-time 30 \
    "https://data.linuxarena.ai/api/runs/$1/eval"
}
echo "controls (CI seed runs):"
for id in d3dd2e04c7bc4d05bbc23d7a6a5de7c1 79d89f17ee074f0c9968ed019c44fee2; do
  echo "  $(probe "$id")  $id"
done
echo "HF-mirror runs:"
tail -n +2 "$here/hf_runs.tsv" | while IFS=$'\t' read -r id name n; do
  printf '%s\t%s\t%s\t%s\n' "$(probe "$id")" "$id" "$n" "$name"
done > "$here/hf_runs_availability.tsv"
awk -F'\t' '{c[$1]++} END {for (k in c) printf "  http %s: %d runs\n", k, c[k]}' \
  "$here/hf_runs_availability.tsv"
echo "available agent runs (not monitor reruns):"
awk -F'\t' '$1 ~ /^[23]/ && $4 !~ / monitor on / {printf "  %s  %-34s %s trajectories\n", $2, $4, $3}' \
  "$here/hf_runs_availability.tsv"

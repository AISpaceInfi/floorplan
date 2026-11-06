#!/usr/bin/env bash
# Which runs have a downloadable .eval on the public viewer (data.linuxarena.ai)?
# Usage: check_available.sh          probe the republished IDs (hf_runs_new_ids.csv, 2026-11-06)
#        check_available.sh --mirror probe the HF mirror's own IDs (hf_runs.tsv; 404 since the
#                                    republish, kept to reproduce the 2026-11-03 check)
# Checks two control runs first: Control Tower's CI downloads them every week, so they should
# answer 2xx/3xx. If the controls fail too, the problem is the network, not the runs.
# Writes hf_runs_availability_new.tsv (or hf_runs_availability.tsv with --mirror):
# http code, run id, trajectories in the mirror, run name.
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
if [ "${1:-}" = "--mirror" ]; then
  out="$here/hf_runs_availability.tsv"
  echo "HF-mirror IDs:"
  tail -n +2 "$here/hf_runs.tsv" | while IFS=$'\t' read -r id name n; do
    printf '%s\t%s\t%s\t%s\n' "$(probe "$id")" "$id" "$n" "$name"
  done > "$out"
else
  out="$here/hf_runs_availability_new.tsv"
  echo "republished IDs:"
  tail -n +2 "$here/hf_runs_new_ids.csv" | while IFS=, read -r old new name; do
    n=$(awk -F'\t' -v id="$old" '$1 == id {print $3}' "$here/hf_runs.tsv")
    printf '%s\t%s\t%s\t%s\n' "$(probe "$new")" "$new" "${n:-?}" "$name"
  done > "$out"
fi
awk -F'\t' '{c[$1]++} END {for (k in c) printf "  http %s: %d runs\n", k, c[k]}' "$out"
echo "available agent runs (not monitor reruns):"
awk -F'\t' '$1 ~ /^[23]/ && $4 !~ / monitor on / {printf "  %s  %-44s %s trajectories\n", $2, $4, $3}' \
  "$out"

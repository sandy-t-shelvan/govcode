#!/usr/bin/env bash
# GOV-50: paired Devstral sampler experiment on a dedicated Ollama staging host.
# Usage: bash scripts/eval-ollama-samplers.sh ./bin/govcode /path/to/Devstral-Small-2507-Q4_K_M.gguf
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
BIN=$(realpath -- "${1:?pass the built govcode binary}")
GGUF=$(realpath -- "${2:?pass the staged Devstral GGUF}")
[[ -x $BIN && -f $GGUF ]] || { printf 'Expected an executable Govcode binary and a regular GGUF file.\n' >&2; exit 1; }
for tool in ollama curl jq sha256sum make g++ cobc; do
  command -v "$tool" >/dev/null || { printf 'Missing dependency: %s\n' "$tool" >&2; exit 1; }
done
export OLLAMA_HOST=127.0.0.1:11434
ENDPOINT="http://$OLLAMA_HOST"
api() { curl --noproxy '*' --fail --silent --show-error --max-time 10 "$ENDPOINT/$1"; }
LOCK="$ROOT/models/models.lock.json"
MODEL_ID=devstral-small-24b
want_gguf=$(jq -er --arg id "$MODEL_ID" '.models[] | select(.id == $id) | .artifact.files[0].sha256 | select(test("^[0-9a-f]{64}$"))' "$LOCK")
want_manifest=$(jq -er --arg id "$MODEL_ID" '.models[] | select(.id == $id) | .serve.ollama_manifest_digest | select(test("^[0-9a-f]{64}$"))' "$LOCK")
version=$(api api/version | jq -er '.version')
[[ $version == 0.40.16 ]] || { printf 'Expected Ollama 0.40.16 to match GOV-10; found %s.\n' "$version" >&2; exit 1; }
printf 'Checking SHA-256 of %s\n' "$GGUF"
actual=$(sha256sum < "$GGUF")
[[ ${actual%% *} == "$want_gguf" ]] || { printf 'GGUF hash differs from the repository pin.\n' >&2; exit 1; }

OUT=$(mktemp -d "$PWD/gov50-results.XXXXXX")
printf 'Reports: %s\n' "$OUT"
suffix=${OUT##*.}
baseline="govcode-gov50-$suffix:baseline"
matched="govcode-gov50-$suffix:matched"
created=()
cleanup() {
  for tag in "${created[@]}"; do
    ollama rm "$tag" >/dev/null || printf 'Could not remove experiment tag %s\n' "$tag" >&2
  done
  rm -f -- "$OUT/weight.gguf"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Both arms import the same local bytes and template. The production tag is never edited.
ln -s -- "$GGUF" "$OUT/weight.gguf"
sed 's|^FROM .*|FROM ./weight.gguf|' "$ROOT/deploy/ollama/Modelfile.$MODEL_ID" > "$OUT/Modelfile.baseline"
{
  printf 'PARAMETER top_p 0.95\nPARAMETER min_p 0.05\n'
  cat "$OUT/Modelfile.baseline"
} > "$OUT/Modelfile.matched"
for arm in baseline matched; do
  tag=${!arm}
  ollama create "$tag" -f "$OUT/Modelfile.$arm"
  created+=("$tag")
done
model_digest() {
  api api/tags | jq -er --arg tag "$1" '.models[] | select(.name == $tag) | .digest | sub("^sha256:"; "") | select(test("^[0-9a-f]{64}$"))'
}
baseline_digest=$(model_digest "$baseline")
matched_digest=$(model_digest "$matched")
[[ $baseline_digest == "$want_manifest" && $matched_digest != "$baseline_digest" ]] || {
  printf 'Baseline does not reproduce the pinned manifest, or the sampler change did not change the manifest.\n' >&2
  exit 1
}
jq -n --arg version "$version" --arg gguf "$want_gguf" \
  --arg base "$baseline_digest" --arg matched "$matched_digest" \
  '{ollama_version:$version, gguf_sha256:$gguf, baseline_digest:$base, matched_digest:$matched,
    matched_sampling:{top_p:0.95,min_p:0.05}, seeds:[42,1,2], task_prefixes:["04-","09-"]}' > "$OUT/experiment.json"

printf 'arm\tseed\tpassed\trun\n' > "$OUT/scores.tsv"
run_arm() {
  local arm=$1 seed=$2 tag=${!1} dir="$OUT/$1-$2" report score
  mkdir -- "$dir"
  "$BIN" eval -backend ollama -endpoint "$ENDPOINT" -model "$tag" \
    -tasks "$ROOT/eval/tasks" -only '04-,09-' -num-ctx 32768 -max-tokens 4096 \
    -temperature 0.15 -max-turns 30 -seed "$seed" -o "$dir" | tee "$dir/run.log"
  local reports=("$dir"/*.json)
  [[ ${#reports[@]} == 1 && -f ${reports[0]} ]] || { printf 'Expected one JSON report in %s\n' "$dir" >&2; return 1; }
  report=${reports[0]}
  if ! score=$(jq -er 'select(.complete == true and (.results|length) == 2 and
    ([.results[].id[0:3]] | sort) == ["04-","09-"] and
    all(.results[]; (.skipped // "") == "" and (.error // "") == "")) |
    [.totals.passed, .totals.run] | @tsv' "$report"); then
    printf 'Incomplete, skipped or errored comparison: %s\n' "$report" >&2
    return 1
  fi
  printf '%s\t%s\t%s\n' "$arm" "$seed" "$score" | tee -a "$OUT/scores.tsv"
}
for seed in 42 1 2; do
  if [[ $seed == 1 ]]; then arms=(matched baseline); else arms=(baseline matched); fi
  for arm in "${arms[@]}"; do run_arm "$arm" "$seed"; done
done
printf '\nAggregate:\n'
awk -F '\t' 'NR>1 {p[$1]+=$3; n[$1]+=$4} END {for (a in p) printf "%s: %d/%d\n",a,p[a],n[a]}' "$OUT/scores.tsv"
printf 'Compare the matched arm against the paired baseline before drawing any conclusion. Reports: %s\n' "$OUT"

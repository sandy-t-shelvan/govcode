#!/usr/bin/env bash
# Serve a staged model with vLLM v0.34.0 (commit 0c57b4195da4a6b69a7725908e428053e51e51b8),
# loopback only, fully offline. Verifies weights before loading.
#   deploy/vllm/serve.sh <staged_dir> <model-id> [--tensor-parallel-size N] [--gpu-memory-utilization FRACTION]
# For vLLM, stage the upstream safetensors rather than serving the GGUF.
set -euo pipefail
DIR=${1:?staged dir}; ID=${2:?model id}; shift 2
KEY=${GOVCODE_MODEL_KEY-/etc/govcode/trust/models.pub}
TUNING=()
while (($#)); do
  case "$1" in
    --tensor-parallel-size) [[ ${2-} =~ ^[1-9][0-9]*$ ]] || { echo "$1 requires a positive integer" >&2; exit 2; } ;;
    --gpu-memory-utilization) [[ ${2-} =~ ^(0?\.[0-9]*[1-9][0-9]*|1(\.0*)?)$ ]] || { echo "$1 requires a fraction greater than 0 and at most 1" >&2; exit 2; } ;;
    *) echo "unsupported vLLM tuning option: $1" >&2; exit 2 ;;
  esac
  TUNING+=("$1" "$2"); shift 2
done
META=$(govcode model verify --dir "$DIR" --model "$ID" -key "$KEY" -upstream -launch-json) || { echo "model verification failed; refusing to serve" >&2; exit 1; }
CTX=$(jq -er '.num_ctx' <<< "$META")
MODEL=$(jq -er '.model_path | select(length > 0)' <<< "$META")
PARSER=$(jq -er '.tool_parser | select(length > 0)' <<< "$META")
export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_DATASETS_OFFLINE=1
export VLLM_NO_USAGE_STATS=1 DO_NOT_TRACK=1 VLLM_DO_NOT_TRACK=1
export HTTPS_PROXY= HTTP_PROXY= NO_PROXY='*'
EXTRA=()
# Mistral models: use the pinned tekken.json tokenizer. Config and weights stay in
# the Hugging Face format the lock pins (config.json, model-*-of-*.safetensors);
# --config-format/--load-format mistral would look for consolidated*.safetensors,
# which is not staged, and vLLM would find no weights.
[ "$PARSER" = mistral ] && EXTRA+=(--tokenizer-mode mistral)
exec vllm serve "$MODEL" \
  --host 127.0.0.1 --port 8000 \
  --served-model-name "$ID" \
  --max-model-len "$CTX" \
  --enable-auto-tool-choice --tool-call-parser "$PARSER" \
  --disable-log-requests \
  ${EXTRA[@]+"${EXTRA[@]}"} ${TUNING[@]+"${TUNING[@]}"}

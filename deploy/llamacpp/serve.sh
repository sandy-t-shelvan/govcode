#!/usr/bin/env bash
# Serve a staged GGUF with llama.cpp llama-server (tag b12447,
# commit a06044b934db085e373286444e0c15b93635a20c). Single static binary,
# CPU or GPU, loopback only. --jinja enables the model's native tool-call template.
# If the lock pins serve.llamacpp_chat_template, that verified template replaces
# the one embedded in the GGUF: Devstral-Small-2507's first-party GGUF embeds a
# template with no tool support, and llama-server then drops the tools silently.
# -np 1 gives the one session the whole num_ctx; llama-server otherwise splits
# -c across several slots and each request gets a fraction of the context.
#   deploy/llamacpp/serve.sh <staged_dir> <model-id> [--gpu-layers N] [--threads N]
set -euo pipefail
DIR=${1:?staged dir}; ID=${2:?model id}; shift 2
KEY=${GOVCODE_MODEL_KEY-/etc/govcode/trust/models.pub}
EXTRA=()
while (($#)); do
  case "$1" in
    --gpu-layers|-ngl) [[ ${2-} =~ ^-?[0-9]+$ ]] || { echo "$1 requires an integer" >&2; exit 2; } ;;
    --threads|-t) [[ ${2-} =~ ^[1-9][0-9]*$ ]] || { echo "$1 requires a positive integer" >&2; exit 2; } ;;
    *) echo "unsupported llama.cpp tuning option: $1" >&2; exit 2 ;;
  esac
  EXTRA+=("$1" "$2"); shift 2
done
META=$(govcode model verify --dir "$DIR" --model "$ID" -key "$KEY" -launch-json) || { echo "model verification failed; refusing to serve" >&2; exit 1; }
CTX=$(jq -er '.num_ctx' <<< "$META")
GGUF=$(jq -er '.model_path | select(length > 0)' <<< "$META")
TMPL=$(jq -r '.chat_template // ""' <<< "$META")
[ -n "$TMPL" ] && EXTRA+=(--chat-template-file "$TMPL")
# llama-server also reads command-line settings from LLAMA_ARG_* variables.
# Launch with its defaults plus only the verified and allowlisted settings.
for var in ${!LLAMA_ARG_@}; do unset "$var"; done
exec llama-server -m "$GGUF" --host 127.0.0.1 --port 8080 \
  -c "$CTX" -np 1 --jinja --no-webui -a "$ID" ${EXTRA[@]+"${EXTRA[@]}"}

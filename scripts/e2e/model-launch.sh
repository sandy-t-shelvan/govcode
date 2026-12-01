#!/usr/bin/env bash
# Exercise signed launcher preflight with the real verifier, no model runtime.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
BIN=${1:?pass the path to the built govcode binary}
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
DIR="$TMP/staged bundle"
mkdir -p "$DIR/weights/fixture" "$TMP/bin"
ln -s "$(realpath -- "$BIN")" "$TMP/bin/govcode"
export PATH="$TMP/bin:$PATH" GOVCODE_MODEL_KEY="$TMP/model.pub" STARTED="$TMP/started"
unset GOVCODE_SIGNER

cat > "$TMP/bin/runtime" <<'EOF'
#!/usr/bin/env bash
[[ -z ${LLAMA_ARG_CHAT_TEMPLATE+x} ]] || exit 99
printf '%s\n' "$@" > "$STARTED"
EOF
chmod +x "$TMP/bin/runtime"
ln -s runtime "$TMP/bin/vllm"
ln -s runtime "$TMP/bin/llama-server"

# Minimal GGUF v3 header for verifier/stub conformance (no tensor data).
printf 'GGUF\003\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000' > "$DIR/weights/fixture.gguf"
printf '\002\0\0\0\0\0\0\0{}' > "$DIR/weights/fixture/model.safetensors"
printf 'template fixture\n' > "$DIR/weights/tool template.jinja"
hash() { sha256sum < "$DIR/weights/$1" | cut -d ' ' -f 1; }
LOCK="$DIR/models.lock.json"
jq -n --arg gguf "$(hash fixture.gguf)" --arg shard "$(hash fixture/model.safetensors)" \
  --arg template "$(hash 'tool template.jinja')" '
  {schema:"govcode.models.lock/v1", models:[{id:"fixture",
    artifact:{files:[{path:"fixture.gguf",sha256:$gguf}]},
    upstream:{files:[{path:"model.safetensors",sha256:$shard}]},
    serve:{num_ctx:8192,vllm_tool_call_parser:"mistral",
      llamacpp_chat_template:{path:"tool template.jinja",sha256:$template}}}]}' > "$LOCK"
govcode keygen -o "$TMP/model.key"
govcode keygen -o "$TMP/other.key"
govcode sign -key "$TMP/model.key" "$LOCK"

VLLM="$ROOT/deploy/vllm/serve.sh"
LLAMA="$ROOT/deploy/llamacpp/serve.sh"
refuses() {
  local launcher=$1 expected=$2 output; shift 2
  rm -f -- "$STARTED"
  if output=$("$launcher" "$DIR" fixture "$@" 2>&1); then
    printf 'expected refusal from %s\n' "$launcher" >&2
    exit 1
  fi
  if [[ -e $STARTED || $output != *"$expected"* ]]; then
    printf 'wrong refusal from %s (expected %s, runtime must not start):\n%s\n' "$launcher" "$expected" "$output" >&2
    exit 1
  fi
  printf 'Refused %s: %s\n' "$(basename "$(dirname "$launcher")")" "$expected"
}
"$VLLM" "$DIR" fixture --tensor-parallel-size 1 --gpu-memory-utilization .8
grep -Fx -- "$DIR/weights/fixture" "$STARTED"
grep -Fx -- 8192 "$STARTED"
grep -Fx -- mistral "$STARTED"
LLAMA_ARG_CHAT_TEMPLATE=unverified "$LLAMA" "$DIR" fixture --threads 2
grep -Fx -- "$DIR/weights/fixture.gguf" "$STARTED"
grep -Fx -- "$DIR/weights/tool template.jinja" "$STARTED"
grep -Fx -- 8192 "$STARTED"

cp "$LOCK" "$TMP/original.json"
# Change a signed launch setting without regenerating the detached signature.
jq '.models[0].serve.num_ctx = 4096' "$TMP/original.json" > "$LOCK"
refuses "$VLLM" 'does not verify against any trusted key'
refuses "$LLAMA" 'does not verify against any trusted key'
cp "$TMP/original.json" "$LOCK"
mv -- "$LOCK.sig" "$TMP/original.sig"
refuses "$VLLM" 'models.lock.json.sig'
refuses "$LLAMA" 'models.lock.json.sig'
mv -- "$TMP/original.sig" "$LOCK.sig"
for launcher in "$VLLM" "$LLAMA"; do
  GOVCODE_MODEL_KEY="$TMP/missing.pub" refuses "$launcher" 'trusted model key:'
  GOVCODE_MODEL_KEY="$TMP/other.pub" refuses "$launcher" 'does not verify against any trusted key'
done
cp "$TMP/model.pub" "$DIR/model.pub"
ln -s "$DIR/model.pub" "$TMP/bundle-key.pub"
GOVCODE_MODEL_KEY="$TMP/bundle-key.pub" refuses "$LLAMA" 'trusted model key must be outside the staged directory'
refuses "$VLLM" 'unsupported vLLM tuning option' --host 0.0.0.0
refuses "$LLAMA" 'unsupported llama.cpp tuning option' --ctx-size 1024
rm -- "$DIR/weights/fixture/model.safetensors"
refuses "$VLLM" 'model.safetensors'
rmdir -- "$DIR/weights/fixture"
printf 'changed\n' >> "$DIR/weights/tool template.jinja"
refuses "$LLAMA" 'sha256'
printf 'Model launcher verification passed.\n'

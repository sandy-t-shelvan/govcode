#!/usr/bin/env bash
# Recording/rehearsal: real Govcode, a synthetic C repo, and a loopback replay.
# No GPU, installed model, OS accounts, or production data. Run from a Linux checkout.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
GC=$(realpath -- "${1:?usage: bash scripts/e2e/demo-replay.sh /path/to/govcode}")
[[ -x $GC ]] || { printf 'Not an executable: %s\n' "$GC" >&2; exit 1; }
for dep in git bwrap make cc python3 jq; do
  command -v "$dep" >/dev/null || { printf 'Missing dependency: %s\n' "$dep" >&2; exit 1; }
done
W=$(mktemp -d)
cleanup() {
  if [[ -n ${replay_pid:-} ]]; then kill "$replay_pid" 2>/dev/null || :; wait "$replay_pid" 2>/dev/null || :; fi
  rm -rf -- "$W"
}
trap cleanup EXIT
umask 077
unset GOVCODE_SIGNER
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GOVCODE_POLICY="$W/policy.json" GOVCODE_KEY="$W/demo.key"
mkdir -p "$HOME"
bash "$ROOT/scripts/e2e/demo-fixture.sh" "$W"
cd "$W/repo"

# Seed a disposable fixture only; do not commit to the Govcode checkout.
git init -q -b main
git add -- invoice.c test_invoice.c Makefile
git -c user.name='Fixture' -c user.email=fixture@example.invalid commit -qm 'Synthetic invoice fixture'
base=$(git rev-parse main)

python3 -I "$ROOT/scripts/e2e/fake_model.py" "$W/session.json" 0 > "$W/port" &
replay_pid=$!
for ((i=0; i<50; i++)); do
  [[ -s $W/port ]] && break
  kill -0 "$replay_pid" 2>/dev/null || break
  sleep .1
done
[[ -s $W/port ]] || { printf 'Loopback replay did not start.\n' >&2; exit 1; }
port=$(<"$W/port")

printf '\n=== SYNTHETIC DEMO | scripted loopback model | single-user development policy ===\n'
"$GC" init -o "$GOVCODE_POLICY" >/dev/null
jq --arg endpoint "http://127.0.0.1:$port/v1" '
  .classification = "UNCLASSIFIED//SYNTHETIC-DEMO" |
  .model |= (.backend = "openai" | .endpoint = $endpoint | .id = "fake-coder" | .served_name = "fake-coder") |
  .sandbox.mode = "required" | .max_turns = 8 | .tests.command = "make -s test"
' "$GOVCODE_POLICY" > "$W/demo-policy.json"
mv -- "$W/demo-policy.json" "$GOVCODE_POLICY"
"$GC" keygen --register -o "$GOVCODE_KEY" >/dev/null

printf '\n=== 1. Propose a change and run tests (sandbox required) ===\n'
"$GC" run --non-interactive 'Fix the C invoice total: multiply the unit price by quantity.' | tee "$W/run.log"
id=$(sed -n 's/^Proposal \([^ ]*\): ready$/\1/p' "$W/run.log")
[[ -n $id && $(git rev-parse main) == "$base" ]] || { printf 'No ready proposal, or main moved before approval.\n' >&2; exit 1; }
printf 'Verified: main is unchanged at %s\n' "${base:0:12}"

printf '\n=== 2. Review the signed proposal and diff ===\n'
"$GC" review "$id"

printf '\n=== 3. Approve at the terminal (development policy) ===\n'
"$GC" approve -m 'Reviewed the diff and passing tests in the synthetic demo.' "$id"
[[ $(git rev-parse main) != "$base" ]]

printf '\n=== 4. Verify the audit chain and signed evidence ===\n'
"$GC" audit verify
"$GC" evidence "$id" > "$W/evidence.out"
# Show the verification lines, not the local host/user fields in the JSON.
sed -n '1,4p' "$W/evidence.out"

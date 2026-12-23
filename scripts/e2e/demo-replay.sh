#!/usr/bin/env bash
# demo-replay.sh — the docs/DEMO.md walkthrough without a model server:
# the real govcode binary, a development policy, and a scripted loopback
# model (fake_model.py replaying session.json) on a scratch copy of
# eval/tasks/01-c-buffer-overflow. No GPU, model, root or OS accounts.
#
#   bash scripts/e2e/demo-replay.sh /path/to/govcode
#
# Type "approve" at the prompt. Everything lives in a temporary directory
# ($TMPDIR) that is removed on exit. It is a replay, not model inference.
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
mkdir -p "$HOME" "$W/repo"
cp -r -- "$ROOT/eval/tasks/01-c-buffer-overflow/repo/." "$W/repo/"
cd "$W/repo"
git init -q -b main
git add -A
git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm baseline
base=$(git rev-parse main)

python3 -I "$ROOT/scripts/e2e/fake_model.py" "$ROOT/scripts/e2e/session.json" 0 > "$W/port" &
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
  .model |= (.endpoint = $endpoint | .id = "fake-coder" | .served_name = "fake-coder") |
  .sandbox.mode = "required" | .max_turns = 8 | .tests.command = "make -s test"
' "$GOVCODE_POLICY" > "$W/demo-policy.json"
mv -- "$W/demo-policy.json" "$GOVCODE_POLICY"
"$GC" keygen --register -o "$GOVCODE_KEY" >/dev/null

printf '\n=== 1. Run the task: a proposal, tests in the sandbox, main untouched ===\n'
"$GC" run --non-interactive 'track_init overruns the callsign buffer for long callsigns; truncate and NUL-terminate.' | tee "$W/run.log"
id=$(sed -n 's/^Proposal \([^ ]*\): ready$/\1/p' "$W/run.log")
[[ -n $id && $(git rev-parse main) == "$base" ]] || { printf 'No ready proposal, or main moved before approval.\n' >&2; exit 1; }
printf 'Verified: main is unchanged at %s\n' "${base:0:12}"

printf '\n=== 2. Review the signed proposal and diff ===\n'
"$GC" review "$id"

printf '\n=== 3. Approve at the terminal (development policy: the proposer may approve) ===\n'
"$GC" approve -m 'Reviewed the diff and passing tests in the synthetic demo.' "$id"
[[ $(git rev-parse main) != "$base" ]] || { printf 'Approval did not land the change.\n' >&2; exit 1; }

printf '\n=== 4. Verify the audit chain and the signed evidence record ===\n'
"$GC" audit verify
"$GC" evidence "$id" > "$W/evidence.out"
# The verification lines only, not the local user and host fields in the JSON.
sed -n '1,4p' "$W/evidence.out"

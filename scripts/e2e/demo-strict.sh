#!/usr/bin/env bash
# Strict two-person rehearsal with temporary identities and loopback only.
# Run as root on a disposable Linux VM or WSL, not a production host.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
BIN=$(realpath -- "${1:?usage: bash scripts/e2e/demo-strict.sh /path/to/govcode}")
[[ -x $BIN && $EUID == 0 ]] || { printf 'Requires root and a built Govcode binary.\n' >&2; exit 1; }
for dep in unshare mount setpriv setsid runuser ip hostname chattr bwrap make cc git python3; do
  command -v "$dep" >/dev/null || { printf 'Missing dependency: %s\n' "$dep" >&2; exit 1; }
done
W=$(mktemp -d /tmp/govcode-strict-demo.XXXXXX)
trap 'rm -rf -- "$W"' EXIT
chmod 755 "$W"
mkdir -p "$W/rel/bin" "$W/homes" "$W/scratch" "$W/keys" "$W/src/scripts/e2e"
install -m 755 "$BIN" "$W/rel/bin/govcode"
# Keep the runner available even when the original checkout is under /home.
cp -- "$ROOT/scripts/e2e/"{two-person.sh,demo-fixture.sh,fake_model.py} "$W/src/scripts/e2e/"

rehearse() {
  set -euo pipefail
  local w=$1 gc=$1/rel/bin/govcode here=$1/src/scripts/e2e
  ip link set lo up
  hostname govcode-demo
  printf '\n=== SYNTHETIC DEMO | scripted model replay | strict two-person policy ===\n'
  ip -br link

  # Changes to /etc and /home are confined to this private mount namespace.
  cat > "$w/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/bash
alice:x:61001:61000:Demo proposer:/home/alice:/bin/bash
bob:x:61002:61000:Demo approver:/home/bob:/bin/bash
carol:x:61003:61000:Demo non-approver:/home/carol:/bin/bash
EOF
  cat > "$w/group" <<'EOF'
root:x:0:
govcode-e2e:x:61000:alice,bob,carol
EOF
  chmod 644 "$w/passwd" "$w/group"
  mount --bind "$w/passwd" /etc/passwd
  mount -o remount,bind,ro /etc/passwd
  mount --bind "$w/group" /etc/group
  mount -o remount,bind,ro /etc/group
  mount --bind "$w/homes" /home
  for actor in alice bob carol; do
    install -d -m 700 -o "$actor" -g govcode-e2e "/home/$actor"
  done

  unset GOVCODE_SIGNER GIT_CONFIG_GLOBAL
  export GIT_CONFIG_NOSYSTEM=1 HOME="$w"
  "$gc" keygen -o "$w/keys/release.key" >/dev/null
  "$gc" manifest -dir "$w/rel" -version synthetic-demo >/dev/null
  "$gc" sign -key "$w/keys/release.key" "$w/rel/manifest.json" >/dev/null
  # The parent trap owns scratch cleanup; the child clears append-only on exit.
  bash "$here/demo-fixture.sh" "$w/scratch/fixture"
  cd "$w"
  GOVCODE_E2E_DEMO_DIR="$w/scratch" bash "$here/two-person.sh" "$w/rel" "$w/keys/release.key"
}

unshare --mount --net --uts --fork --propagation private -- \
  bash -c "$(declare -f rehearse); rehearse \"\$@\"" _ "$W"

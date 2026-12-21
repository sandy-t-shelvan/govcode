#!/usr/bin/env bash
# verify-units.sh — run systemd-analyze verify on the shipped model-server
# units, in a staged root that holds the files they execute at the paths
# the RPM installs them to. The Ollama binary is not ours, so a stub
# stands in for it; the check is of the unit files, not of the servers.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
R=$(mktemp -d); trap 'rm -rf "$R"' EXIT
mkdir -p "$R/etc/systemd/system" "$R/usr/share/govcode" "$R/usr/local/bin"
# The units depend on the host's standard targets (sysinit.target and so on).
mkdir -p "$R/usr/lib/systemd" && cp -r /usr/lib/systemd/system "$R/usr/lib/systemd/"
cp -r "$ROOT/deploy" "$R/usr/share/govcode/"
printf '#!/bin/sh\n' > "$R/usr/local/bin/ollama"; chmod 755 "$R/usr/local/bin/ollama"
units=("$ROOT/deploy/llamacpp/govcode-llamacpp.service" "$ROOT/deploy/ollama/govcode-ollama.service")
cp "${units[@]}" "$R/etc/systemd/system/"
out=$(systemd-analyze verify --root="$R" "${units[@]##*/}" 2>&1) || { echo "$out" >&2; exit 1; }
# verify exits 0 on some problems it only prints; any line naming our units fails the check.
if grep -E 'govcode-(llamacpp|ollama)\.service' <<<"$out"; then exit 1; fi
# Both servers must be loopback only.
for u in "${units[@]}"; do
  grep -qx 'IPAddressDeny=any' "$u" && grep -qx 'IPAddressAllow=localhost' "$u" || { echo "$u: not restricted to loopback" >&2; exit 1; }
done
echo "units ok: ${units[*]##*/}"

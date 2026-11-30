#!/usr/bin/env bash
# Record the final RPM bytes, including any RPM-native signatures. The
# package-set SBOM stays outside the RPMs to avoid self-referential hashes.
set -euo pipefail
REL=$(realpath -- "${1:?pass the signed release directory}")
OUT=$(realpath -- "${2:?pass the RPM output directory}")
KEY=${3:-}
if [[ -n $KEY ]]; then KEY=$(realpath -- "$KEY"); fi
shopt -s nullglob
cd "$OUT"
rpms=(govcode-*.rpm)
[[ ${#rpms[@]} == 3 ]] || { printf 'Expected exactly three Govcode RPMs in %s\n' "$OUT" >&2; exit 1; }
vsix=("$REL"/vscode/*.vsix)
[[ ${#vsix[@]} == 1 ]] || { printf 'Expected one release VSIX in %s\n' "$REL/vscode" >&2; exit 1; }
tmp=$(mktemp -d "$OUT/.rpm-evidence.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
args=()
for rpm in "${rpms[@]}"; do args+=(-rpm "$rpm"); done
"$REL/bin/govcode" sbom -lock "$REL/models/models.lock.json" -vsix "${vsix[0]}" -o "$tmp/rpm-sbom.cdx.json" "${args[@]}"
sha256sum -- "${rpms[@]}" > "$tmp/SHA256SUMS"
( cd "$tmp" && sha256sum rpm-sbom.cdx.json >> SHA256SUMS )
if [[ -n $KEY ]]; then
  "$REL/bin/govcode" sign -key "$KEY" "$tmp/SHA256SUMS"
  mv -- "$tmp/SHA256SUMS.sig" "$OUT/"
else
  rm -f -- "$OUT/SHA256SUMS.sig"
fi
mv -- "$tmp/rpm-sbom.cdx.json" "$tmp/SHA256SUMS" "$OUT/"

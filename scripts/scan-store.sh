#!/usr/bin/env bash
# scan-store.sh <store> [state-file]
# Loop 2: scan every SBOM in the store with osv-scanner and print only findings not seen in the last run.
# Default is offline: osv-scanner downloads the OSV databases but never sends your package names anywhere.
# OSV_ONLINE=1 uses the OSV API instead (sends every name + version; fine for public code only).
# Exit 0 = nothing new, 1 = new findings (printed), 2 = no SBOMs or scanner error.
set -euo pipefail

store="$(cd "${1:?usage: scan-store.sh <store> [state-file]}" && pwd -P)"
state="${2:-$store/../.scan/findings.tsv}"
osv="${OSV_SCANNER:-osv-scanner}"

args=()
while IFS= read -r f; do args+=(-L "$f"); done < <(find "$store" -name '*.cdx.json' -not -path '*/.git/*' | sort)
[ ${#args[@]} -gt 0 ] || { echo "no SBOMs in $store" >&2; exit 2; }
[ "${OSV_ONLINE:-0}" = 1 ] || args+=(--offline-vulnerabilities --download-offline-databases)

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0; "$osv" scan "${args[@]}" --format json > "$tmp/osv.json" || rc=$?
[ "$rc" -le 1 ] || { echo "osv-scanner failed (exit $rc)" >&2; exit 2; }   # 1 = vulnerabilities found, not an error

# one line per app + package + advisory: "<app-id>/<module>  <pkg>@<version>  <id>"
jq -r --arg s "$store/" '.results[]? | (.source.path | ltrimstr($s) | rtrimstr(".cdx.json")) as $app
  | .packages[]? | "\($app)\t\(.package.name)@\(.package.version)\t\(.vulnerabilities[]?.id)"' "$tmp/osv.json" \
  | sort -u > "$tmp/now.tsv"

mkdir -p "$(dirname "$state")"; touch "$state"
new=$(comm -13 "$state" "$tmp/now.tsv")
gone=$(comm -23 "$state" "$tmp/now.tsv" | grep -c . || true)
cp "$tmp/now.tsv" "$state"

echo "-- $(grep -c . "$tmp/now.tsv" || true) findings, $gone resolved since last run" >&2
if [ -n "$new" ]; then
  printf '%s\n' "$new" | column -t -s $'\t'
  echo "-- $(printf '%s\n' "$new" | grep -c .) NEW" >&2
  exit 1
fi

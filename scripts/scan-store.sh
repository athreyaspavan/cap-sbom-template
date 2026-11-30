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

files=()
while IFS= read -r f; do files+=("$f"); done < <(find "$store" -name '*.cdx.json' -not -path '*/.git/*' | sort)
[ ${#files[@]} -gt 0 ] || { echo "no SBOMs in $store" >&2; exit 2; }
args=(); for f in "${files[@]}"; do args+=(-L "$f"); done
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
  # SCOPE per app/module + name@version, same rule as who-has.sh (keep in sync).
  # Maven: the SBOM has group + name, osv reports "group:artifact", so emit both "group/name" and "group:name".
  for f in "${files[@]}"; do
    rel="${f#"$store"/}"; rel="${rel%.cdx.json}"
    jq -r --arg app "$rel" '.components[]? | recurse(.components[]?)
      | (if any(.properties[]?; .name == "cdx:npm:package:development" and .value == "true") then "dev (not deployed)"
         elif .scope == "optional" then "optional" else "runtime" end) as $s
      | (.group // "") as $g
      | (if $g == "" then .name else ($g + "/" + .name, $g + ":" + .name) end) as $n
      | "\($app)\t\($n)@\(.version)\t\($s)"' "$f"
  done > "$tmp/scope.tsv"
  printf '%s\n' "$new" > "$tmp/new.tsv"
  # display only; the state file keeps the 3-column format the diff relies on. Split at the LAST "/" and "@" (scoped npm names).
  # Same package twice in one module (dev + runtime): show runtime, the worse case.
  awk -F'\t' 'BEGIN { OFS = "\t" }
    FILENAME == ARGV[1] { k = $1 FS $2; if (!(k in s) || $3 == "runtime") s[k] = $3; next }
    FNR == 1 { print "APP", "MODULE", "PACKAGE", "VERSION", "SCOPE", "ADVISORY" }
    { k = $1 FS $2; sc = (k in s) ? s[k] : "?"
      a = $1; m = a; sub(/.*\//, "", m); sub(/\/[^\/]*$/, "", a)
      p = $2; v = p; sub(/.*@/, "", v); sub(/@[^@]*$/, "", p); print a, m, p, v, sc, $3 }' \
    "$tmp/scope.tsv" "$tmp/new.tsv" | column -t -s $'\t'
  echo "-- $(printf '%s\n' "$new" | grep -c .) NEW" >&2
  exit 1
fi

#!/usr/bin/env bash
# who-has.sh <package> [version]
# Lists every SBOM in the store that contains <package> (optionally at exactly [version]).
#   npm:   who-has.sh @cap-js/db-service 2.10.1
#   Maven: who-has.sh com.fasterxml.jackson.core/jackson-databind
# Store: $SBOM_STORE, default ../sbom-store next to this script; searched recursively (<app-id>/<module>.cdx.json).
# History: `git -C <store> checkout $(git -C <store> rev-list -1 --before=2026-04-29 HEAD)` first, then run this.
# Exit 0 = found, 1 = not found, 2 = no store.
set -euo pipefail

pkg="${1:?usage: who-has.sh <package> [version]   e.g. who-has.sh @cap-js/db-service 2.10.1}"
ver="${2:-}"
store="${SBOM_STORE:-$(cd "$(dirname "$0")/.." && pwd)/sbom-store}"

files=()
if [ -d "$store" ]; then
  while IFS= read -r f; do files+=("$f"); done < <(find "$store" -name '*.cdx.json' -not -path '*/.git/*' | sort)
fi
[ ${#files[@]} -gt 0 ] || { echo "no SBOMs in $store" >&2; exit 2; }

# Walk .components recursively: cyclonedx-npm nests, a top-level-only query misses ~1/3.
# Scoped npm packages and Maven artifacts are stored as group + name, so rebuild the full name.
out=$(for f in "${files[@]}"; do
  rel="${f#"$store"/}"; rel="${rel%.cdx.json}"
  jq -r --arg p "$pkg" --arg v "$ver" --arg app "${rel%/*}" --arg mod "${rel##*/}" '
    [.components[]? | recurse(.components[]?)
      | select(((if (.group // "") != "" then .group + "/" else "" end) + .name) == $p)
      | select($v == "" or .version == $v)
      # dev = cyclonedx-npm devDependency flag: not in the deployed app, but runs on CI/dev machines.
      # Maven test scope is excluded at generation; "optional" is what Maven itself records.
      | [$app, $mod, $p, .version,
         (if any(.properties[]?; .name == "cdx:npm:package:development" and .value == "true") then "dev (not deployed)"
          elif .scope == "optional" then "optional" else "runtime" end)]
      ] | unique[] | @tsv' "$f"
done)

if [ -n "$out" ]; then
  { printf 'APP\tMODULE\tPACKAGE\tVERSION\tSCOPE\n'; printf '%s\n' "$out"; } | column -t -s $'\t'
  echo "-- $(printf '%s\n' "$out" | cut -f1,2 | sort -u | wc -l | tr -d ' ') of ${#files[@]} SBOMs" >&2
else
  echo "not found: $pkg${ver:+@$ver} in ${#files[@]} SBOMs" >&2
  exit 1
fi

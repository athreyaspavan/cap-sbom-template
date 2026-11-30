#!/usr/bin/env bash
# Stand-in for osv-scanner in tests: one vulnerable package per SBOM passed with -L, advisory ids from $FAKE_IDS.
paths=()
while [ $# -gt 0 ]; do
  if [ "$1" = -L ]; then paths+=("$2"); shift; fi
  shift
done
printf '%s\n' "${paths[@]}" | jq -R . | jq -s --arg ids "$FAKE_IDS" \
  '{results: map({source: {path: ., type: "sbom"},
     packages: [{package: {name: "lodash", version: "4.17.20"}, vulnerabilities: ($ids | split(" ") | map({id: .}))}]})}'
exit 1

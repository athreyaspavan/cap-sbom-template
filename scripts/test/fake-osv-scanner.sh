#!/usr/bin/env bash
# Stand-in for osv-scanner in tests: one vulnerable package per SBOM passed with -L, advisory ids from $FAKE_IDS,
# package from $FAKE_PKG as name@version (default lodash@4.17.20, which is in no fixture).
paths=()
while [ $# -gt 0 ]; do
  if [ "$1" = -L ]; then paths+=("$2"); shift; fi
  shift
done
printf '%s\n' "${paths[@]}" | jq -R . | jq -s --arg ids "$FAKE_IDS" --arg pkg "${FAKE_PKG:-lodash@4.17.20}" \
  '{results: map({source: {path: ., type: "sbom"},
     packages: [{package: {name: ($pkg | sub("@[^@]*$"; "")), version: ($pkg | sub("^.*@"; ""))},
                 vulnerabilities: ($ids | split(" ") | map({id: .}))}]})}'
exit 1

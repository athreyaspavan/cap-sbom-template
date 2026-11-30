#!/usr/bin/env bash
# Offline self-checks for who-has.sh, strip.jq and scan-store.sh. No network, no installs.
# push-sbom.sh itself needs npm/Maven + network; it is checked end to end against real apps (see README).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; s="$here/.."; fx="$here/fixtures"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

# --- who-has.sh: store laid out as <app-id>/<module>.cdx.json
store="$tmp/store"; mkdir -p "$store/a1b2" "$store/c3d4"
cp "$fx/npm.cdx.json" "$store/a1b2/npm-srv.cdx.json"
cp "$fx/maven.cdx.json" "$store/c3d4/maven.cdx.json"
run() { SBOM_STORE="$store" "$s/who-has.sh" "$@" 2>/dev/null; }
check "who-has: header row"                  'run express | head -1 | grep -Eq "^APP +MODULE +PACKAGE +VERSION +SCOPE$"'
check "who-has: scoped top-level found"      'run @sap/cds | grep -Eq "@sap/cds +10\.2\.2"'
check "who-has: nested component found"      'run @cap-js/db-service 2.10.1 | grep -Eq "db-service +2\.10\.1"'
check "who-has: dev dependency tagged"       'run @sap/cds-dk | grep -q "dev (not deployed)"'
check "who-has: runtime dependency labelled" 'run @sap/cds | grep -q "runtime$" && ! run @sap/cds | grep -q "dev (not"'
check "who-has: wrong version not found"     '! run @cap-js/db-service 2.11.0'
check "who-has: generator tool not matched"  '! run @cyclonedx/cyclonedx-npm'
check "who-has: Maven group/artifact found"  'run com.sap.cds/cds-services-api 5.2.0 | grep -Eq "^c3d4 +maven "'
check "who-has: app and module columns"      'run express | grep -Eq "^a1b2 +npm-srv "'
check "who-has: missing package exit 1"      'run nope; [ $? -eq 1 ]'
check "who-has: empty store exit 2"          'SBOM_STORE="$tmp/none" "$s/who-has.sh" x 2>/dev/null; [ $? -eq 2 ]'

# --- strip.jq
jq --arg id a1b2 --arg ver abc123 -f "$s/strip.jq" "$fx/npm.cdx.json" > "$tmp/npm.json"
jq --arg id c3d4 --arg ver def456 -f "$s/strip.jq" "$fx/maven.cdx.json" > "$tmp/mvn.json"
check "strip: no acme anywhere (npm)"        '! grep -qi acme "$tmp/npm.json"'
check "strip: no acme anywhere (maven)"      '! grep -qi acme "$tmp/mvn.json"'
check "strip: no externalReferences"         '[ "$(jq "[..|.externalReferences?|select(.)]|length" "$tmp/npm.json")" = 0 ]'
check "strip: no author emails"              '! grep -q "@acme.example" "$tmp/npm.json"'
check "strip: other purl qualifiers kept"    'jq -e ".components[0].purl == \"pkg:npm/%40sap/cds@10.2.2?foo=bar\"" "$tmp/npm.json" >/dev/null'
check "strip: Maven ?type=jar kept"          'jq -e ".components[0].purl | endswith(\"?type=jar\")" "$tmp/mvn.json" >/dev/null'
check "strip: app renamed to id + version"   'jq -e ".metadata.component | .name == \"a1b2\" and .version == \"abc123\"" "$tmp/npm.json" >/dev/null'
check "strip: dependency refs follow rename" 'jq -e ".dependencies[0].ref == \"c3d4\"" "$tmp/mvn.json" >/dev/null'
check "strip: packages + versions intact"    '[ "$(jq "[.components[]|recurse(.components[]?)]|length" "$tmp/npm.json")" = 4 ]'
check "strip: generator tool kept"           'jq -e ".metadata.tools.components[0].name == \"cyclonedx-npm\"" "$tmp/npm.json" >/dev/null'

# --- scan-store.sh with a fake scanner
scan() { FAKE_IDS="$1" OSV_SCANNER="$here/fake-osv-scanner.sh" "$s/scan-store.sh" "$store" "$tmp/state.tsv" 2>/dev/null; }
check "scan: first run reports all, exit 1"  'out=$(scan GHSA-1); [ $? -eq 1 ] && [ "$(echo "$out" | grep -c GHSA-1)" = 2 ]'
check "scan: same findings again, exit 0"    'scan GHSA-1 >/dev/null; [ $? -eq 0 ]'
check "scan: only the new advisory printed"  'out=$(scan "GHSA-1 GHSA-2"); [ $? -eq 1 ] && ! echo "$out" | grep -q GHSA-1 && echo "$out" | grep -q GHSA-2'
check "scan: labels are app-id/module"       'cut -f1,3 "$tmp/state.tsv" | tr "\t" " " | grep -qx "a1b2/npm-srv GHSA-2"'
check "scan: table with header, split cols"  'out=$(scan "GHSA-2 GHSA-3"); echo "$out" | head -1 | grep -Eq "^APP +MODULE +PACKAGE +VERSION +SCOPE +ADVISORY$" && echo "$out" | grep -Eq "^a1b2 +npm-srv +lodash +4\.17\.20 +\? +GHSA-3$"'
scan_pkg() { FAKE_PKG="$1" FAKE_IDS=GHSA-9 OSV_SCANNER="$here/fake-osv-scanner.sh" "$s/scan-store.sh" "$store" "$tmp/$2.tsv" 2>/dev/null; }
check "scan: npm dev scope shown"            'out=$(scan_pkg "@sap/cds-dk@10.2.0" s2); echo "$out" | grep -Eq "^a1b2 +npm-srv +@sap/cds-dk +10\.2\.0 +dev \(not deployed\) +GHSA-9$"'
check "scan: Maven runtime scope shown"      'out=$(scan_pkg "com.sap.cds:cds-services-api@5.2.0" s3); echo "$out" | grep -Eq "^c3d4 +maven +com\.sap\.cds:cds-services-api +5\.2\.0 +runtime +GHSA-9$"'
check "scan: empty store exit 2"             'mkdir -p "$tmp/empty"; FAKE_IDS=x OSV_SCANNER="$here/fake-osv-scanner.sh" "$s/scan-store.sh" "$tmp/empty" "$tmp/x.tsv" 2>/dev/null; [ $? -eq 2 ]'

exit $fail

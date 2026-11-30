#!/usr/bin/env bash
# push-sbom.sh <project-dir> <store-dir>
# Loop 1: one CycloneDX JSON SBOM per module (every package-lock.json, plus a root pom.xml),
# stripped of names/links, committed to the store under the app id you choose.
# Never installs or builds: npm reads the lockfile only, Maven runs only the CycloneDX goal.
# Env: SBOM_APP_ID   required, readable app name (e.g. leave-request), never the customer's name.
#                    One store per customer; random ids only if a store ever holds several customers' apps.
#      SBOM_VERSION  default: git short sha of the project
#      SBOM_PUSH=1   git push the store after committing
set -euo pipefail

usage="usage: push-sbom.sh <project-dir> <store-dir>"
proj="$(cd "${1:?$usage}" && pwd -P)"
store="$(cd "${2:?$usage}" && pwd -P)"
id="${SBOM_APP_ID:?set SBOM_APP_ID to the app name, e.g. leave-request (never the customer name)}"
case "$id" in *[!a-zA-Z0-9-]*|-*) echo "SBOM_APP_ID: letters, digits and dashes only" >&2; exit 2;; esac
ver="${SBOM_VERSION:-$(git -C "$proj" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
here="$(cd "$(dirname "$0")" && pwd)"
CDX_NPM="@cyclonedx/cyclonedx-npm@6.0.1"
CDX_MVN="org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom"

out="$store/$id"
rm -rf "$out"; mkdir -p "$out"   # a module removed from the app disappears too; git keeps the history
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
n=0

save() { # save <raw-sbom> <module-name>
  jq --arg id "$id" --arg ver "$ver" -f "$here/strip.jq" "$1" > "$out/$2.cdx.json"
  n=$((n + 1)); echo "  $id/$2" >&2
}

while IFS= read -r lock; do
  dir="$(dirname "$lock")"; rel="${dir#"$proj"}"; rel="${rel#/}"
  name="npm-$(echo "${rel:-root}" | tr '/' '-')"
  # --ignore-npm-errors: lockfile drift (package.json and lock disagree) must not block the SBOM; fix the drift separately
  (cd "$dir" && npm_config_ignore_scripts=true npx --yes "$CDX_NPM" --package-lock-only --ignore-npm-errors \
      --output-format JSON --output-file "$tmp/$name.json" 2>"$tmp/$name.log") \
    || { echo "cyclonedx-npm failed in ${rel:-.}:" >&2; tail -5 "$tmp/$name.log" >&2; exit 1; }
  save "$tmp/$name.json" "$name"
done < <(find "$proj" -name package-lock.json -not -path '*/node_modules/*' -not -path '*/.git/*' | sort)

# shortcut: only a root pom.xml (aggregate build); nested independent Maven projects need their own run
if [ -f "$proj/pom.xml" ]; then
  (cd "$proj" && mvn -B -q "$CDX_MVN" -DskipNotDeployed=false -DoutputFormat=json) \
    || { echo "Maven SBOM failed" >&2; exit 1; }
  save "$proj/target/bom.json" maven
fi

[ "$n" -gt 0 ] || { echo "no package-lock.json or pom.xml found in $proj" >&2; exit 1; }

if git -C "$store" rev-parse --git-dir >/dev/null 2>&1; then
  git -C "$store" add -A "$id"
  git -C "$store" commit -q -m "sbom: $id $ver" || echo "no changes to commit" >&2
  if [ "${SBOM_PUSH:-0}" = 1 ]; then
    # each app writes only its own folder, so a rebase over other apps' pushes never conflicts
    git -C "$store" pull -q --rebase && git -C "$store" push -q
  fi
fi
echo "$n SBOM(s) for $id@$ver in $out" >&2

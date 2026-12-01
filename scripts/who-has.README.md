# who-has.sh

List every stored SBOM that contains a package.

## Overview

Lists every SBOM in the store that contains `<package>`, optionally at exactly
`[version]`, as a table of app, module, package, version and scope.

Usage: `who-has.sh [OPTIONS] <package> [version]`

Examples:

- npm: `who-has.sh @cap-js/db-service 2.10.1`
- Maven: `who-has.sh com.fasterxml.jackson.core/jackson-databind`

The store is `SBOM_STORE`, default `../sbom-store` next to this script, searched
recursively (`<app-id>/<module>.cdx.json`). For history, run
`git -C <store> checkout $(git -C <store> rev-list -1 --before=DATE HEAD)`
first, then this script.

Exit status:

- 0: found.
- 1: not found.
- 2: no store or no SBOMs, or a `-l`/`--log` path guard.
- 64: usage error.

## Index

- [`sbom_rows`](#sbom_rows)

### `sbom_rows`

Print the table rows (TSV) of one SBOM that contain a package.

Walks .components recursively: cyclonedx-npm nests, a top-level-only query
misses about a third. Scoped npm packages and Maven artifacts are stored as
group + name, so the full name is rebuilt. dev = cyclonedx-npm devDependency
flag: not in the deployed app, but runs on CI and dev machines. Maven test scope
is excluded at generation; "optional" is what Maven itself records.

#### Arguments

- **$1** (string): SBOM file.
- **$2** (string): Store directory (to derive app and module).
- **$3** (string): Package name.
- **$4** (string): Version, or empty for any.

#### Exit codes

- **0**: Rows (possibly none) printed on stdout.

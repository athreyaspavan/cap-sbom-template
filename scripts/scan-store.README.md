# scan-store.sh

Loop 2: scan every stored SBOM with osv-scanner, print only new findings.

## Overview

Scans every SBOM in the store with osv-scanner and prints only the findings not
seen in the last run, as a table with the dependency scope.

Usage: `scan-store.sh [OPTIONS] <store> [state-file]`

The default is offline: osv-scanner downloads the OSV databases but never sends
your package names anywhere. `OSV_ONLINE=1` uses the OSV API instead (sends
every name and version; fine for public code only).

Environment:

- `OSV_SCANNER`: scanner binary, default `osv-scanner`.
- `OSV_ONLINE=1`: use the OSV API instead of offline databases.

Exit status:

- 0: nothing new.
- 1: new findings (printed).
- 2: no SBOMs in the store, scanner error, or a `-l`/`--log` path guard.
- 64: usage error.

## Index

- [`print_new_findings`](#print_new_findings)

### `print_new_findings`

Print the new findings as a table with the dependency scope.

Same scope rule as who-has.sh (keep in sync). Maven: the SBOM has group and
name, osv reports "group:artifact", so both "group/name" and "group:name" are
emitted. The state file keeps the 3-column format the diff relies on; the table
is display only.

#### Arguments

- **$1** (string): The store directory.
- **$2** (string): File with the new findings (TSV: app/module, name@version,
  id).
- **$3** (string): Work directory for the scope table.

#### Exit codes

- **0**: Table printed on stdout.

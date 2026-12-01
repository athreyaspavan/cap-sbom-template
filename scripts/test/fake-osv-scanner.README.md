# fake-osv-scanner.sh

Stand-in for osv-scanner in tests.

## Overview

Prints an osv-scanner style JSON report with one vulnerable package per SBOM
passed as `-L <sbom>`, and exits 1 like osv-scanner does when it finds
vulnerabilities. It takes no options of its own: the arguments are those of
`osv-scanner scan`.

Environment:

- `FAKE_IDS`: space-separated advisory ids to report.
- `FAKE_PKG`: package as `name@version`, default `lodash@4.17.20`, which is in
  no fixture.

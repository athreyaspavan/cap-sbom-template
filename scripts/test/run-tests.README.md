# run-tests.sh

Run every bats test of the scripts, offline.

## Overview

Runs all `*.bats` files below `scripts/` with bats. They cover `who-has.sh`,
`strip.jq`, `scan-store.sh` (against `fake-osv-scanner.sh`) and `push-sbom.sh`
(against a stub `npx`). No network, no installs. `push-sbom.sh` itself is also
checked end to end against real apps (see the README).

Usage: `run-tests.sh [OPTIONS]`

Exit status: 0 when every test passed, 1 when a test failed, 2 for a
`-l`/`--log` path guard, 64 for a usage error.

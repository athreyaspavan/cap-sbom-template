# push-sbom.sh

Loop 1: write one stripped CycloneDX SBOM per module into the store.

## Overview

Builds one CycloneDX JSON SBOM per module (every `package-lock.json`, plus a
root `pom.xml`), strips names and links with `strip.jq`, and commits the result
to the store under the app id you choose. It never installs or builds: npm reads
the lockfile only, Maven runs only the CycloneDX goal.

Usage: `push-sbom.sh [OPTIONS] <project-dir> <store-dir>`

Environment:

- `SBOM_APP_ID`: required, a readable app name (for example `leave-request`),
  never the customer's name. One store per customer; random ids only if a store
  ever holds several customers' apps.
- `SBOM_VERSION`: default is the git short sha of the project.
- `SBOM_PUSH=1`: `git push` the store after committing.

Exit status:

- 0: SBOMs written.
- 1: a generator failed, or no `package-lock.json` or `pom.xml` was found.
- 2: a `-l`/`--log` path guard tripped.
- 64: usage error (unknown option, missing argument, invalid app id).

## Index

- [`save_sbom`](#save_sbom)
- [`sbom_npm_modules`](#sbom_npm_modules)
- [`sbom_maven_root`](#sbom_maven_root)
- [`commit_store`](#commit_store)

### `save_sbom`

Strip one raw SBOM with strip.jq and store it as `<module>.cdx.json`.

#### Arguments

- **$1** (string): Path of the raw SBOM.
- **$2** (string): Module name (file stem in the store).

#### Exit codes

- **0**: SBOM stored.
- **1**: jq failed.

### `sbom_npm_modules`

Generate and store one SBOM per package-lock.json below a project.

#### Arguments

- **$1** (string): Absolute project directory.

#### Exit codes

- **0**: All lockfiles processed.
- **1**: cyclonedx-npm failed for a lockfile.

### `sbom_maven_root`

Generate and store the SBOM of a root pom.xml (aggregate build).

#### Arguments

- **$1** (string): Absolute project directory.

#### Exit codes

- **0**: Done, or no root pom.xml.
- **1**: The Maven CycloneDX goal failed.

### `commit_store`

Commit (and optionally push) the app folder in the store.

#### Exit codes

- **0**: Committed, nothing to commit, or the store is not a git repo.

# CAP SBOM template

Answer **"which of our apps contain package X at version Y?"** in seconds, across every CAP app (Node.js and Java) you run on SAP BTP — including build-time tools, and including the days before an advisory ID exists.

Three small bash scripts, a private git repo as the store, no server.

| Script | Loop | What it does |
|---|---|---|
| `scripts/push-sbom.sh` | 1, every build | One CycloneDX JSON SBOM per module (each `package-lock.json`, plus a root `pom.xml`), stripped, committed under the app name you choose |
| `scripts/who-has.sh` | on demand | `who-has.sh @cap-js/db-service 2.10.1` → a table: app, module, package, version, scope (`runtime` or `dev (not deployed)`) |
| `scripts/scan-store.sh` | 2, daily | osv-scanner over the whole store, prints only findings that are new since yesterday, as a table with scope (`runtime` / `dev (not deployed)`) |

## Quick start (local)

Needs `bash` 4.4 or newer (macOS ships 3.2: run `brew install bash` first), `jq`, `git`, Node.js (`npx`), and for Java projects Maven + a JDK. Nothing gets installed into your project: npm reads the lockfile only (`--package-lock-only`, install scripts off), Maven runs only the CycloneDX goal (no compile, no tests, no code generation).

```bash
mkdir -p ~/sbom-store/sboms && git -C ~/sbom-store init -q
SBOM_APP_ID=leave-request scripts/push-sbom.sh path/to/your-cap-app ~/sbom-store/sboms
SBOM_STORE=~/sbom-store/sboms scripts/who-has.sh @sap/cds
scripts/scan-store.sh ~/sbom-store/sboms ~/sbom-store/.scan/findings.tsv
```

`SBOM_APP_ID` is the app's name as your team knows it, **never the customer's name** (see Security).

Example: the daily scan over three SAP sample apps (12 SBOMs, excerpt). The same advisory is `dev` in one app and `runtime` in another:

![scan-store.sh output: the same handlebars advisory is dev in one app and runtime in another](docs/scan.png)

## Store layout and history

```
sbom-store/                      private repo
├── sboms/<app-id>/npm-root.cdx.json
├── sboms/<app-id>/npm-srv.cdx.json
├── sboms/<app-id>/maven.cdx.json
├── .scan/findings.tsv           yesterday's findings, the baseline for the diff
└── scripts/                     vendored copy of this repo's scripts
```

Each build overwrites its app's folder; **git is the history**. "What did we run on 29 April?":

```bash
git -C sbom-store checkout -q $(git -C sbom-store rev-list -1 --before=2026-04-29 HEAD)
SBOM_STORE=sbom-store/sboms scripts/who-has.sh @cap-js/db-service 2.10.1
git -C sbom-store checkout -q main
```

## In your pipeline

No ready-made CI files: the scripts are tested locally, not yet in a real pipeline. Two commands work in any CI (GitHub Actions, GitLab, SAP Piper/Jenkins).

**Loop 1, in each app's pipeline, after the build:**

```bash
SBOM_APP_ID=<app-name> SBOM_PUSH=1 ci/sbom/push-sbom.sh . path/to/sbom-store/sboms
```

- Copy `push-sbom.sh` and `strip.jq` into the app repo (e.g. `ci/sbom/`), review them, commit them. Don't download them at build time: that would be a supply chain hole of its own.
- The pipeline needs a checkout of the store with write access to **the store only** (e.g. a deploy key in CI secrets), and a git user name/email for the bot.
- **Concurrent pushes:** the script rebases onto the latest store before pushing. Each app writes only its own folder, so the rebase never conflicts (tested: two runners on a stale store, both pushes landed). There is no retry: if another push lands in the same moment, the push is rejected and the job fails. Re-run it.
- **SAP Piper:** `mtaBuild` has a `createBOM` option. Check what your Piper version writes (format, file names) before relying on it; `who-has.sh` needs CycloneDX JSON. Calling `push-sbom.sh` as an extra step works the same.

**Loop 2, in the store repo, once a day:**

```bash
scripts/scan-store.sh sboms .scan/findings.tsv
```

- Needs `osv-scanner` (tested with 2.7.1). Offline by default.
- Exit 1 = new findings: let the job fail, that's the alert. Then commit `.scan/findings.tsv`, it's tomorrow's baseline.

## Security: the store is an attack map

A list of every package in every app tells an attacker exactly what to aim at. Scan results are worse: a ranked target list.

- **One store per customer.** The customer owns the code, so the SBOMs about it belong in the customer's own private repo. Building your own SaaS or multitenant CAP app? One store for your product: the SBOM is per build, not per tenant.
- **Private repo**, read access for the security team, write only via CI deploy keys.
- **App names, never customer names** (`SBOM_APP_ID`). Readable names are fine inside the customer's store, as long as an outsider couldn't link them to the customer. If a store ever has to hold several customers' apps, or gets shared with outsiders, switch to random ids (`openssl rand -hex 4`) and keep the id → app list somewhere tighter.
- **`strip.jq`** removes repo URLs, private registry URLs, author names/emails and descriptions, and replaces the app's `package.json`/`pom.xml` name with your `SBOM_APP_ID`, before anything is stored. Package names and versions stay — that's the point. Your own Maven modules keep their `groupId`.
- **The stored copy is a search index, not a deliverable.** Stripping removes authors and suppliers, which the CISA 2026 minimum elements expect. `push-sbom.sh` does not keep the unstripped SBOM. When a customer, auditor or CRA request needs one, generate it in that build with the same tool and keep it as a CI artifact, e.g. `npx @cyclonedx/cyclonedx-npm@6.0.1 --package-lock-only --output-file bom.json` (Maven: `target/bom.json` from the CycloneDX plugin is already unstripped).
- **Protect `main` in the store, no force-push.** Every change is a commit, so an SBOM edited to hide a bad package shows up in `git log`. Blocking history rewrites keeps it that way.
- **Offline scanning by default**: `scan-store.sh` downloads the OSV databases and never sends your package list. `OSV_ONLINE=1` sends every name + version to the OSV API — only for public code.
- **Alerts say "N new findings, check the run"**, never advisory details in Slack/Teams/email.
- GitHub deploy keys can't be limited to one folder: any app's pipeline can write to every app's folder in that store. Another reason for one store per customer.

## How this fits with what SAP offers

Use both. They answer different questions.

| | SAP Application Vulnerability Report (AVR) | SAP LeanIX (TRC add-on) | CAP SBOM template (this repo) |
|---|---|---|---|
| Looks at | Deployed CF apps (runtime) | App inventory + SBOMs you upload | Every build, incl. `dev` packages |
| Full package inventory | No, findings only | Yes | Yes |
| Search before an advisory ID exists | No | Yes | Yes |
| History | Latest scan only; a finding disappears ~8 days after it was last detected ([community UI](https://github.com/lemaiwo/btp-application-vulnerability-report-ui) can save snapshots) | Not stated in SAP's docs | Every build, in git history |
| Cost | Free (beta) | Paid licence + add-on | Open source (Apache-2.0) |

AVR and LeanIX: from SAP's documentation (November 2026), not tested by us. Check SAP's current docs, beta details change.

Turn AVR on as well: it's free, it scans what is actually running, and it caught the April 2026 CAP package compromise.

## What this does not cover

- npm and Maven only. Python, Go, MTA `custom` builders, and anything without a lockfile are not covered.
- Not in the SBOM: buildpack and Node/Java runtime versions, BTP services, SAP-managed apps, UI5 loaded from the CDN, ABAP, SaaS.
- A module without a committed `package-lock.json` is skipped. Lockfile drift is tolerated (`--ignore-npm-errors`) — fix it separately.
- Only a root `pom.xml` is handled (aggregate build).
- No UI and no chat alerting. The CI run status is the alert.

## Add if you need it

Kept out on purpose so the template stays small:

- **Signing**, for SBOMs you hand to customers or auditors (they can't see your git history). Use `cosign` with a key that does not live in the same CI that builds. Keyless signing writes your repo name to Sigstore's public log.
- **A real SBOM platform** instead of git + a daily scan: [OWASP Dependency-Track](https://dependencytrack.org/) watches continuously and alerts on new advisories; [ndaal SBOM Auditor](https://gitlab.com/vPierre/ndaal_public_sbom_auditor) adds EPSS + CISA KEV prioritisation. Both ingest the same CycloneDX files.

## Tests

```bash
scripts/test/run-tests.sh
```

Needs [bats](https://github.com/bats-core/bats-core). Offline, no installs: every script has a sibling `*.bats`; `who-has.sh`, `strip.jq`, `scan-store.sh` (against a fake scanner) and `push-sbom.sh` (against a stub `npx`) are also tested functionally. `push-sbom.sh` still needs npm/Maven and the network for a real run, so check it end to end against one of your apps.

The scripts follow the ndaal bash rules: `bash -n`, `shfmt -d -i 0 -bn -ci -sr` and `shellcheck -o all` (config in `.shellcheckrc`) are clean. Each script has a generated `<script>.README.md` (shdoc); never edit it by hand. All scripts accept `-h`, `-V`, `-v`, `-q`, `-l FILE` and `--no-emoji`; a usage error exits 64.

## License

Apache-2.0, see [LICENSE](LICENSE).


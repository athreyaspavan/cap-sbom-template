# CAP SBOM template

Answer **"which of our apps contain package X at version Y?"** in seconds, across every CAP app (Node.js and Java) you run on SAP BTP — including build-time tools, and including the days before an advisory ID exists.

Three small bash scripts, a private git repo as the store, no server.

| Script | Loop | What it does |
|---|---|---|
| `scripts/push-sbom.sh` | 1, every release | One CycloneDX JSON SBOM per module (each `package-lock.json`, plus a root `pom.xml`), stripped, committed under an opaque app id |
| `scripts/who-has.sh` | on demand | `who-has.sh @cap-js/db-service 2.10.1` → every app/module containing it, `[dev]` marks build-time-only |
| `scripts/scan-store.sh` | 2, daily | osv-scanner over the whole store, prints only findings that are new since yesterday |

## Quick start (local)

Needs `bash`, `jq`, `git`, Node.js (`npx`), and for Java projects Maven + a JDK. Nothing gets installed into your project: npm reads the lockfile only (`--package-lock-only`, install scripts off), Maven runs only the CycloneDX goal (no compile, no tests, no code generation).

```bash
mkdir -p ~/sbom-store/sboms && git -C ~/sbom-store init -q
SBOM_APP_ID=$(openssl rand -hex 8) scripts/push-sbom.sh path/to/your-cap-app ~/sbom-store/sboms
SBOM_STORE=~/sbom-store/sboms scripts/who-has.sh @sap/cds
scripts/scan-store.sh ~/sbom-store/sboms ~/sbom-store/.scan/findings.tsv
```

Write down which id belongs to which app **somewhere other than the store** (see Security).

## Store layout and history

```
sbom-store/                      private repo
├── sboms/<app-id>/npm-root.cdx.json
├── sboms/<app-id>/npm-srv.cdx.json
├── sboms/<app-id>/maven.cdx.json
├── .scan/findings.tsv           yesterday's findings, the baseline for the diff
└── scripts/                     vendored copy of this repo's scripts
```

Each release overwrites its app's folder; **git is the history**. "What did we run on 29 April?":

```bash
git -C sbom-store checkout -q $(git -C sbom-store rev-list -1 --before=2026-04-29 HEAD)
SBOM_STORE=sbom-store/sboms scripts/who-has.sh @cap-js/db-service 2.10.1
git -C sbom-store checkout -q main
```

## In your pipeline

No ready-made CI files: the scripts are tested locally, not yet in a real pipeline. Two commands work in any CI (GitHub Actions, GitLab, SAP Piper/Jenkins).

**Loop 1, in each app's pipeline, after the build:**

```bash
SBOM_APP_ID=<opaque-id> SBOM_PUSH=1 ci/sbom/push-sbom.sh . path/to/sbom-store/sboms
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

- **Private repo**, read access for the security team, write only via CI deploy keys.
- **Opaque ids** (`SBOM_APP_ID`), the id → customer/subaccount map lives elsewhere with tighter access.
- **`strip.jq`** removes repo URLs, private registry URLs, author names/emails, descriptions and the app's own name before anything is stored. Package names and versions stay — that's the point. Your own Maven modules keep their `groupId`.
- **The stored copy is a search index, not a deliverable.** Stripping removes authors and suppliers, which the CISA 2026 minimum elements expect. When a customer, auditor or CRA request needs an SBOM, give them the unstripped one from that build (CI artifact), not the store copy.
- **Protect `main` in the store, no force-push.** Every change is a commit, so an SBOM edited to hide a bad package shows up in `git log`. Blocking history rewrites keeps it that way.
- **Offline scanning by default**: `scan-store.sh` downloads the OSV databases and never sends your package list. `OSV_ONLINE=1` sends every name + version to the OSV API — only for public code.
- **Alerts say "N new findings, check the run"**, never CVE details in Slack/Teams/email.
- GitHub deploy keys can't be limited to one folder. If customers must not be able to see each other, use one store repo per customer.

## How this fits with what SAP offers

Use both. They answer different questions.

| | SAP Application Vulnerability Report | SAP LeanIX (TRC) | This template |
|---|---|---|---|
| Looks at | Deployed CF apps (runtime) | App inventory + pushed SBOMs | Every build, incl. dev/build tools |
| Full package inventory | No, findings only | Yes | Yes |
| Search before a CVE/MAL ID exists | No | Yes | Yes |
| History | ~8 days of findings ([community UI](https://github.com/lemaiwo/btp-application-vulnerability-report-ui) adds snapshots) | Not stated | Full git history |
| Cost | Free in beta | Paid | Open source |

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
- **A real SBOM platform** instead of git + a daily scan: [OWASP Dependency-Track](https://dependencytrack.org/) watches continuously and alerts on new advisories; [ndaal SBOM Auditor](https://gitlab.com/ndaal_open_source) adds EPSS + CISA KEV prioritisation. Both ingest the same CycloneDX files.

## Tests

```bash
scripts/test/run-tests.sh
```

Offline, no installs: `who-has.sh`, `strip.jq` and `scan-store.sh` (against a fake scanner). `push-sbom.sh` needs npm/Maven and the network, so check it end to end against one of your apps.

## License

Apache-2.0, see [LICENSE](LICENSE).

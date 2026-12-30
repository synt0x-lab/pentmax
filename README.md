# Pentmax

**One system of record for a penetration test, from the first scoping call
to the last retest.**

Pentmax is a self-hosted web application for solo penetration testers and
small teams (roughly 1–10 people). It covers the whole engagement:
scoping, authorization, testing windows, findings, reports, delivery
through a client portal, remediation tracking and retests.

Small teams often keep an engagement together with spreadsheets, mail
threads and file shares, and that is where scope mistakes, missing
authorization records and leaked test credentials happen. Pentmax keeps
all of it in one place. It **guides you along the safe path** and **leaves
an evidence trail whenever you leave it**, without getting in the way of
how small engagements really work: verbal agreements, last-minute scope
changes, a report due tomorrow.

![An engagement in testing: the lifecycle bar, the sections as tabs and the findings with their CVSS ratings](docs/images/engagement.png)

![The home page in the dark theme: active engagements and their open findings by severity](docs/images/home-graphite.png)

The screenshots show made-up demo data.


## Why Pentmax

- **The whole lifecycle, not just the report.** Scope, authorization,
  findings, delivery, remediation and retest live in the same engagement,
  so the report always matches what was agreed and tested.
- **Guidance, not bureaucracy.** Before a risky step (testing without a
  valid authorization, outside the testing window, with no emergency
  contact) Pentmax warns you. You can go ahead; the acknowledgement
  and its reason go into the audit trail.
- **Built for the most sensitive data your clients have.** A second factor
  for every account, encrypted evidence and credentials, a hash-chained
  audit log, finalized reports locked with their SHA-256, and a published
  [threat model](docs/security/THREAT_MODEL.md).
- **Your data stays with you.** Self-hosted and single-tenant. Pentmax
  never sends traffic to your targets, and no finding goes to a
  third-party AI service. Reports render in a container with no network
  access.
- **Simple to run.** One Docker Compose stack on one host, secure defaults
  and documented backup and restore. Release images are signed and come
  with SBOMs and build provenance.
- **Free software.** AGPL-3.0; the command-line client is Apache-2.0.

## Features

- **Accounts and access**
  - Internal users (admin, pentester) and client users, each on a separate
    interface.
  - A second factor is mandatory for everyone: TOTP, passkeys and security
    keys, plus recovery codes.
  - API tokens for scripts and the `pentmax-cli` command-line client.
- **Engagements**
  - Clients and contacts.
  - A lifecycle from scoping to closure; closed engagements are
    read-only.
  - Scope items with type-aware validation.
  - Authorization records: a signed document, an e-mail or a verbal
    agreement.
  - Testing windows and emergency contacts.
  - Warnings before a step when something is missing.
- **Findings**
  - Markdown text with CVSS 4.0 and 3.1 scoring and an optional CWE.
  - Encrypted evidence and affected assets.
  - Optional review and approval.
  - A reusable finding library with per-language translations, which can
    import the finding texts of
    [Vulnatrix](https://github.com/synt0x-lab/vulnatrix).
  - Imports from Nessus, Burp Suite and Nmap.
  - Export as SARIF 2.1.0, tried with DefectDojo.
  - OWASP WSTG, ASVS 5.0 and MASVS checklists.
- **Reports**
  - PDF (Typst) and DOCX (Pandoc), rendered in an isolated container from
    templates you manage.
  - Localizable reports and retest reports.
  - Draft findings are left out unless you include them.
  - Finalized versions are read-only and recorded with their SHA-256.
- **Client portal**
  - Scoping questionnaires.
  - An encrypted vault for test credentials.
  - Report delivery and remediation status.
  - Risk acceptance and retest requests.
- **Interface**
  - A light and a dark theme; it follows the system unless you pick one.
- **Operations**
  - A tamper-evident audit log.
  - Evidence retention and purge.
  - Encrypted backup and restore.
  - A hardened Docker Compose stack with a check command for it.

### What it is not

- **No scanning or exploitation.** Pentmax is a system of record and never
  sends traffic to client targets; it imports what your tools found.
- **Not a multi-tenant SaaS.** One organization per deployment, run by you.
- **No fine-grained enterprise roles.** Three roles (admin, pentester,
  client) fit teams of up to about ten people.
- **No real-time co-editing.** Version checks prevent lost updates when two
  people change the same thing.
- **No invoicing, CRM or sales pipeline.**
- **No third-party AI processing** of findings: it conflicts with the
  confidentiality clients expect.
- **English interface, no mobile apps.** Reports can be localized; the web
  interface is responsive.

## Install

Pentmax runs as a Docker Compose stack on one host (Caddy, pentmax, the
renderer and MySQL). Each release publishes signed images on
`ghcr.io/synt0x-lab/` with SBOMs and build provenance.

1. Follow the [deployment guide](deploy/README.md): verify the images with
   `cosign`, put their digests into `deploy/.env`, create the secrets and
   start the stack.
2. Before real client data goes in, work through the go-live checklist of
   the [hardening guide](docs/security/hardening.md).
3. Upgrades: the deployment guide's "Upgrading" section, after reading the
   changelog's Security entries.

Building the images from source works too (`task compose:up`, below).

## Documentation

- [Deployment guide](deploy/README.md) and
  [hardening guide](docs/security/hardening.md) — for operators
- [Security policy](SECURITY.md) — supported versions, reporting
- [Threat model](docs/security/THREAT_MODEL.md)
- [Report templates](docs/reporting/templates.md) and the
  [report data](docs/reporting/report-data.md) they receive — for template
  authors
- [Importing from Vulnatrix](docs/vulnatrix.md)
- [Exporting findings as SARIF](docs/sarif.md)
- [API contracts](api/README.md) — the OpenAPI specifications
- [Changelog](CHANGELOG.md)

## Repository layout

| Path | Content |
|---|---|
| `cmd/pentmax/` | Server and administration binary |
| `internal/` | Application packages (not importable from outside) |
| `api/` | OpenAPI contracts, one per API surface |
| `web/` | React + TypeScript SPA, embedded into the binary |
| `deploy/` | Compose stack (`dev`, `prod`), Caddy build and config, example configuration, MySQL bootstrap ([deploy/README.md](deploy/README.md)) |
| `Dockerfile` | Application image (distroless, non-root) |
| `docs/` | Threat model, hardening guide, report template guide, Vulnatrix import, SARIF export |
| `.github/` | CI workflow, shared setup action, Dependabot |
| `.opengrep/rules/` | Project SAST rules with test cases |
| `tools/` | Pinned Go developer tools (`go tool -modfile=tools/go.mod …`) |
| `scripts/` | Development helpers (not part of the shipped binary) |

## Local development setup

Prerequisites, with the versions this repository is tested against:

| Tool | Version | Notes |
|---|---|---|
| Go | ≥ 1.27 | <https://go.dev/dl/>; go.mod requests toolchain 1.27.5, which `go` downloads automatically |
| Node.js | ≥ 26 (LTS) | build-time only, never runs in production |
| pnpm | 12.27.0 | exact version pinned in `package.json` |
| Task | ≥ 3.40 | <https://taskfile.dev> |
| golangci-lint | 2.15.0 | exact version, checked by `task tools:check` |
| C compiler | any | required by `go test -race`; Linux/macOS usually have one |
| Docker | any recent, with Compose | integration tests, local MySQL, vulnerability and image scans, prod stack |

Steps:

1. Install Go, Node.js, Task and golangci-lint in the versions above.
2. Install pnpm: `npm install -g pnpm@12.27.0`
3. **Windows only:** install a C toolchain for the race detector:
   `winget install --id MartinStorsjo.LLVM-MinGW.UCRT --exact`, then open a
   new terminal.
4. Clone the repository and change into it.
5. Verify the toolchain and install all dependencies: `task setup`
6. Optional but recommended — install the git hooks (secret scan before every
   commit): `task hooks:install`
7. Run linters, type checks, SAST, workflow checks and the secret scan:
   `task lint` (downloads Opengrep and zizmor once into `.tools/`, checksum-verified)
8. Run the unit tests: `task test`
9. With Docker running, run unit and integration tests against a real
   MySQL 8.4: `task test:integration` (about three minutes; each package
   starts its own MySQL with the data in memory, four at a time, which
   needs a few GiB of free RAM)
10. With Docker running, download Playwright's Chromium once
    (`task e2e:install`), then run the browser end-to-end tests against the
    built binary: `task test:e2e`

Run `task` without arguments to list all available tasks (`build`, `fmt`,
`gen`, `clean`, …).

## Security checks and CI

CI (`.github/workflows/ci.yml`) runs only `task` targets, so every failure
can be reproduced locally with the same command:

| Task | What it does |
|---|---|
| `task lint` | golangci-lint, ESLint/tsc, Opengrep project rules, actionlint + zizmor, gitleaks |
| `task vuln` | govulncheck (app and Caddy build), osv-scanner on all lockfiles, `pnpm audit --prod` |
| `task licenses` | third-party notices of every artifact in `bin/licenses/`; fails on a shipped dependency whose license is not on the allow-list |
| `task image:notices` | checks that the three images carry `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES` |
| `task image:build`, `task image:scan` | build both images; Trivy (vulnerabilities, secrets, Dockerfiles), CycloneDX SBOMs in `bin/scan/` |
| `task compose:up`, `task compose:verify` | start the prod stack and verify non-root, read-only, capabilities, networks and HTTPS |

Two [integration tests](internal/server/hardenx_integration_test.go) attack
some of the routes of Pentmax, the login and the time limits of its server
with [GoHardenX](https://github.com/synt0x-lab/gohardenx). A green run does
not prove that Pentmax is secure.

To see the gates fail on GitHub, push a throwaway branch that adds a
vulnerable runtime dependency (`pnpm --filter @pentmax/web add
lodash@4.17.20`) and a fake token (any `ghp_` followed by 36 random
alphanumerics) in a new file, open a pull request, and check that the
*lint* and *vulnerabilities* jobs fail; then delete the branch. Run the same
locally with `task lint:secrets`, `task vuln:web` and `task vuln:deps`.

## Running locally

To run the server locally (Docker required):

```sh
task dev:db       # MySQL 8.4 (Compose profile dev) on 127.0.0.1:3306
task dev:migrate  # apply the schema with the migration account
task web:build    # build the UI into web/dist (embedded by the next go build/run)
task run          # serve on http://127.0.0.1:8080 (UI at /, portal at /portal/)
```

Random development secrets are generated in `.secrets/` on first use. If
port 3306 is taken, append `DEV_DB_PORT=33306` to the database commands.
`task dev:db:rm` deletes the container and its data. The full production
stack (Caddy, pentmax, MySQL) is described in [deploy/README.md](deploy/README.md).

For frontend work, run `task dev:web` next to `task run`: the Vite dev server
on <http://127.0.0.1:5173> reloads on save and proxies `/api` to the Go
server. It is **not** CSP-hardened; the CSP is enforced and tested only on
the embedded production build.
`task build`
always builds the UI first; a plain `go build` on a clean tree produces a
binary without UI (it answers `503` on `/`).

## Configuration

`pentmax serve` reads an optional YAML file (`-config FILE` or
`PENTMAX_CONFIG`) and `PENTMAX_*` environment variables. Secrets are accepted
**only** from files named by `*_FILE` variables. Unknown keys, unknown
`PENTMAX_*` variables and weak or placeholder secrets stop the process with
exit code 78. All keys, defaults and variable names are documented in
[`deploy/config/pentmax.example.yaml`](deploy/config/pentmax.example.yaml).

## Database

MySQL 8.4 LTS with two accounts: `pentmax_migrate` (DDL, used only by
`pentmax migrate`) and `pentmax_app` (data only, used by `serve`). Both are
created by [`deploy/mysql/init/10-pentmax-users.sh`](deploy/mysql/init/10-pentmax-users.sh).
Deploy a new version with `pentmax migrate up`, then start `pentmax serve`;
`serve` refuses to start on a schema that does not match its embedded
migrations. All queries are generated by sqlc from SQL files and use
placeholders. A MySQL server on another host needs `database.tls: verify`
(TLS with certificate and host-name verification).

## Security

Pentmax stores highly sensitive client data. The
[threat model](docs/security/THREAT_MODEL.md) records the threats, their
mitigations and the accepted risks. Please do not open public issues
for vulnerabilities: [SECURITY.md](SECURITY.md) says how to report them
and what to expect. Operators start with the
[hardening guide](docs/security/hardening.md).

## License

Pentmax is free software, copyright (c) 2026 synt0x-lab, licensed under the
[GNU Affero General Public License, version 3 only](LICENSE)
(`AGPL-3.0-only`). If you run a **modified** version as a network service,
the AGPL requires you to offer its source code to the users of your instance
(section 13); running the unmodified release needs nothing beyond this
repository.

The command-line client `pentmax-cli` (`cmd/pentmax-cli`,
`internal/api/internalclient`, `internal/buildinfo`, `internal/id`) is
licensed under the [Apache License 2.0](cmd/pentmax-cli/LICENSE), so that it
can run in any toolchain. The license of a file is given by the nearest
`LICENSE` file above it; third-party code and content in the repository keep
their own licenses ([NOTICE](NOTICE)). Every image carries `LICENSE`,
`NOTICE` and `THIRD_PARTY_LICENSES` (every bundled component with its license
text) in `/usr/share/doc/<image>/`; `task licenses` writes the notices and
fails on a dependency whose license is not allowed. Contributions need the
[contributor license agreement](CLA.md) ([CONTRIBUTING.md](CONTRIBUTING.md)).

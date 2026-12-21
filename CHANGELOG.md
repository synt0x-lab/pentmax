# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release workflow publishes the section of a tag as its release notes:
`[Unreleased]` for a release candidate (`v0.1.0-rc.1`), the dated section
`[X.Y.Z] - YYYY-MM-DD` for a release.

## [Unreleased]

## [0.2.0] - 2026-12-21

### Changed

- **Breaking:** backups are encrypted to post-quantum age keys only.
  `backup.recipients` (`PENTMAX_BACKUP_RECIPIENTS`) refuses X25519 keys
  (`age1…`), and a configuration that still holds one is rejected: create a
  new key with `pentmax backup keygen` and replace it. `backup keygen`
  always makes a post-quantum key (`age1pq1…`); its `-pq` flag is gone.
  Existing archives can still be verified and restored with their old
  identity file, so keep that file as long as the archives.
- Dependencies: the distroless base image of the three images, age 1.4.0,
  TanStack Query 5.108.6 and the bundled fonts 5.3.1; goldmark 1.8.7 and
  go-sql-driver/mysql 1.11.0 in the Caddy build.
- CI: findings with a reviewed `nosemgrep` exception no longer open GitHub
  code scanning alerts.

### Security

- MySQL 8.4.13.1 (LTS) in the Compose stack: Oracle's critical security
  patch update of November 2026.

## [0.1.0] - 2026-12-21

The first release of Pentmax, a self-hosted platform for the lifecycle of
penetration tests: scoping, rules of engagement, findings, reports, a
client portal, remediation and retests.

### Added

- **Accounts and access.** Internal users (admin, pentester) and client
  portal users on separate surfaces with their own sessions and cookies;
  Argon2id passwords checked against a common-password list; sign-in throttling and
  lockout; mandatory second factor (TOTP, WebAuthn passkeys and security
  keys, recovery codes); portal invitations and access revocation;
  self-service password reset when outbound mail is configured; API tokens
  with read or write scope for scripts.
- **Clients and engagements.** Clients and contacts; engagements with
  assigned teams and a lifecycle from draft through scoping, testing,
  reporting, delivery, remediation and retest to closed, whose transitions
  warn about what is missing; scope items with CSV import; rules of
  engagement: authorizations with signed documents, testing windows and
  emergency contacts.
- **Findings.** Markdown findings with CVSS 4.0 (the FIRST calculator's
  scoring) and 3.1 vectors; evidence images and files, re-encoded and
  stored encrypted; a localized finding library; review and approval;
  imports from Nessus, Burp Suite and Nmap; methodology checklists, including
  the built-in OWASP WSTG, ASVS 5.0 (levels 1–3) and MASVS 2;
  search within the engagements a user may see.
- **Reports.** Report versions rendered to PDF by Typst and to DOCX by
  Pandoc in an isolated renderer container without network access; report
  templates and message catalogs managed by admins; a default English
  template with code highlighting; retest reports; finalized versions kept
  read-only with their SHA-256.
- **Client portal.** Scoping questionnaires with a builder and conditional
  questions; a credential vault with envelope encryption (a wrapped data
  key per entry); report delivery with every download audited;
  remediation status, risk acceptance and retest requests by the client.
- **Operations.** Tamper-evident audit log (hash chain, HMAC, anchors and
  `pentmax audit verify`); retention with scheduled purge of closed
  engagements; encrypted backup and restore (`pentmax backup`); disk and
  backup monitoring; outbound mail through a dedicated `smtp-forward`
  container with TLS required; a hardened Docker Compose stack (Caddy,
  pentmax, renderer, MySQL; distroless, non-root, read-only, no
  capabilities); `pentmax-cli` for API-token automation.
- **Release and supply chain.** Signed release images on
  `ghcr.io/synt0x-lab/` with CycloneDX SBOMs and SLSA build provenance,
  signed `pentmax-cli` binaries and checksums, the Pandoc source as a
  release asset; the version in `pentmax version`, the start-up log and the
  About page; an upgrade guide in `deploy/README.md`.
- **Documentation.** Deployment and hardening guides, the threat model,
  the security policy (`SECURITY.md`),
  the report template guide and the API contracts.

### Security

- Licensed under the GNU AGPL-3.0-only; `pentmax-cli` under Apache-2.0.
  Every image carries `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES`.
- Supported versions and the reporting process are described in
  `SECURITY.md`.
- Known-vulnerability scans of the Go modules (with reachability), all
  lockfiles, the web bundle and the Rust crates of the bundled Typst,
  with reviewed, expiring exceptions in one file (`osv-scanner.toml`);
  Go 1.27.5 and current dependencies in every image.
- DOCX reports are checked with LibreOffice in CI and end with a
  paragraph as Word writes them.

[Unreleased]: https://github.com/synt0x-lab/pentmax/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/synt0x-lab/pentmax/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/synt0x-lab/pentmax/releases/tag/v0.1.0

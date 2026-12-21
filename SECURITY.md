# Security policy

pentmax holds the most sensitive data a security team has: findings,
evidence and credentials of its clients. We take reports about its
security seriously and thank everyone who makes one.

## Reporting a vulnerability

**Please do not open a public issue.** Write to:

**synt0xlab@gmail.com**

If you would like to send details through an encrypted channel, say so in
your first message and we will agree on one.

A useful report contains:

- the version (`pentmax version`, or the commit) and how it is deployed
  (the bundled Compose stack or something else);
- what an attacker can do, and what they need first (no account, a
  portal account, a pentester account, access to the host);
- the steps to reproduce, with requests or a short script;
- your CVSS 4.0 vector, if you have one;
- whether and how you would like to be credited.

## What happens next

| Step | Target |
|---|---|
| Acknowledgement of your report | within 5 working days |
| Our assessment, with a CVSS 4.0 score and a planned fix | within 10 working days |
| Fix released, critical | within 14 days of the assessment |
| Fix released, high | within 30 days |
| Fix released, medium | within 90 days |
| Fix released, low | with the next release |

We keep you informed while we work on it, and we tell you before we
publish. Disclosure is coordinated: we publish an advisory when the fix is
released, or after 90 days, whichever comes first, unless we agree on
something else together. The advisory credits you if you wish.

## Supported versions

Until `v0.1.0` is released, fixes go to the latest state of `main` and
the latest release candidate. After it, the latest minor release receives
security fixes; upgrade to it to stay supported.

## Scope

In scope:

- the pentmax server (internal application and API, client portal and
  portal API, job runner, administration commands);
- the renderer (Typst and Pandoc behind its token);
- the command-line client `pentmax-cli`;
- the bundled Compose stack in `deploy/` with its defaults;
- documentation that leads an operator into an insecure installation.

Out of scope:

- denial of service through volume (many requests, large files within
  the configured limits);
- findings that need root on the host, or a compromised administrator
  account, unless they cross a boundary the threat model promises
  (for example, reading the audit keys without host access);
- vulnerabilities in third-party dependencies that pentmax does not
  expose; please report those upstream, and tell us if pentmax is
  affected;
- missing headers or best practices without a demonstrable impact;
- social engineering and physical attacks;
- testing installations you do not own or are not allowed to test.

## Safe harbour

We will not take legal action against research done in good faith on
your own installation that respects this policy: no access to other
people's data, no degradation of services you do not own, and time for
us to fix the issue before you publish.

## How pentmax is secured

- [Threat model](docs/security/THREAT_MODEL.md): assets, trust boundaries,
  STRIDE per boundary and the accepted risks.
- [Hardening guide](docs/security/hardening.md): what operators must do
  beyond the defaults, and what to do when something goes wrong.

## Known limits

- **No independent review yet.** pentmax has been tested by its authors:
  a white-box self-assessment against the threat model and OWASP ASVS 5.0
  level 2 with authenticated ZAP scans, automated security tests and
  scans, and a full test and scan run before the first release. No
  external penetration test or code audit has taken place.
- **Own file encryption format.** Stored files (evidence, attachments,
  reports) are encrypted with a small streaming construction over the
  Go standard library's AES-GCM, not with a reviewed library
  format. It is tested against tampering, truncation, reordering and
  wrong keys, but no cryptographer has reviewed it. Disk encryption on
  the host (hardening guide) is the second layer.

Both are accepted risks in the threat model, to be revisited before a
wider release.

# Hardening guide

pentmax holds findings, evidence and credentials of your clients. The
bundled Compose stack is hardened by default: non-root
containers, read-only file systems, no capabilities, no egress, encrypted
files, MFA for every account. Some protections cannot be defaults,
because they depend on your network, your people and your procedures.
This guide lists them in the order you meet them, and says what to do
when something goes wrong.

- [`deploy/README.md`](../../deploy/README.md) is the reference for every
  setting and command. This guide links to it instead of repeating it.
- [The threat model](THREAT_MODEL.md) says which risks pentmax accepts and
  why. Section 13 lists the ones that fall to you.
- Commands written as `pentmax …` run inside the container:
  `docker compose -f deploy/compose.yaml exec pentmax pentmax …` (add
  `-it` where a password is prompted for).

## 1. Before going live

| | Check | How |
|---|---|---|
| ☐ | The release images are verified and run by digest | `cosign verify`, deploy README "Release images" |
| ☐ | The host's disks are encrypted | Section 2 |
| ☐ | The host's clock is synchronized | Section 2 |
| ☐ | A DNS name with a public certificate | `PENTMAX_SITE_ADDRESS` in `deploy/.env` |
| ☐ | The internal application is reachable only from your ranges | `PENTMAX_INTERNAL_ALLOW` (section 3) |
| ☐ | Only ports 80 and 443 are open; SSH only from administration ranges | host firewall |
| ☐ | Secrets created and backed up apart from the host | `task prod:secrets`, section 6 |
| ☐ | Backups scheduled, copied off the host and restored once | section 8 |
| ☐ | Logs shipped off the host, with the alerts of section 9 | your log system |
| ☐ | First admin created; every admin has a security key | section 4 |
| ☐ | Settings tightened where your policy needs it | `deploy/pentmax.env` (section 5) |
| ☐ | The stack passes its own check, without warnings | `task compose:verify` (it warns while the internal application admits every address) |
| ☐ | An off-host audit anchor recorded | Settings → Audit anchor (section 9) |

## 2. Host

- **One host, for pentmax only.** Other services on the same Docker host
  share its kernel and can reach its volumes through Docker.
- **Disk encryption is required.** Finding text, questionnaire answers,
  report templates and the database itself are not encrypted by pentmax.
  Only stored files and credentials are (threat model, accepted risks).
  Encrypt the volumes that hold Docker's data and your backups (LUKS or
  your provider's encrypted volumes).
- **Time.** Run NTP (systemd-timesyncd or chrony). Authenticator codes
  are accepted for one 30-second step either side; a clock that drifts
  further locks everyone out of their second factor. Certificates and log
  times depend on it too.
- **Updates.** Keep the kernel, Docker Engine and the Compose plugin
  current (unattended security updates or a monthly window).
- **Access.** SSH with keys only, from administration ranges, by named
  accounts. Membership of the `docker` group is root on the host: give it
  to as few people as you give root.
- **Docker.** Keep the default `json-file` log rotation of the stack, or
  ship logs with a driver your log system supports. Do not publish other
  ports of the stack; Caddy's 80 and 443 are the only ones.

## 3. Network and TLS

- **Certificate.** A public DNS name in `PENTMAX_SITE_ADDRESS` gets an
  ACME certificate automatically (ports 80 and 443 must be reachable for
  it). `localhost` or an IP address uses Caddy's internal CA: for tests
  only.
- **Restrict the internal application.** `PENTMAX_INTERNAL_ALLOW`
  defaults to every address so that a first start works. Set it to your
  office and VPN ranges; `task compose:verify` warns while it admits
  every address. The client portal (`/portal/`, `/api/portal/`)
  stays public by design; it reaches nothing without a portal account and
  its second factor.
- **HSTS.** pentmax sends `Strict-Transport-Security` for two years with
  `includeSubDomains`. Browsers will then refuse plain HTTP for the site
  name and every name below it. Give pentmax a name of its own
  (`pentmax.example.com`), not a parent domain that also serves other
  sites.
- **Domain changes.** Security keys are bound to the site name. Changing
  it later makes every security key unusable (deploy README, "Second
  factors").
- **Clients connect to Caddy directly.** The bundled configuration sees
  the address of whoever opens the TCP connection. With a load balancer,
  NAT gateway or CDN in front of Caddy, every request seems to come from
  that device: `PENTMAX_INTERNAL_ALLOW` no longer separates anyone, and
  the sign-in limiter and the audit log see one client. Such a setup
  needs Caddy's own `trusted_proxies` and is not covered by the bundled
  files; avoid it, or adapt and test the Caddyfile deliberately.
- **No egress.** pentmax, MySQL and the renderer have no route to the
  internet. Keep it that way. The S3 backend needs a network you add for
  it, to the object store only. Mail leaves through the `smtp-forward`
  container, which reaches only the configured SMTP server.
- **Mail.** Use an SMTP server with a valid certificate, on 587
  (STARTTLS) or 465 (`PENTMAX_MAIL_TLS=tls`). Keep `PENTMAX_MAIL_TLS=none`
  for a relay on a network you control. Use a mail account for pentmax
  alone, allowed to send only as `PENTMAX_MAIL_FROM`, so a leaked
  password cannot send as anyone else. Publish SPF, DKIM and DMARC for the
  sender's domain, so that reset mails are not lost as spam and forged
  ones are rejected.
- **A separate portal host name** (`portal.url`) needs a second site in
  the Caddyfile and a second WebAuthn origin in `compose.yaml`. The
  bundled stack serves one name.

## 4. Accounts and access

- **Administrators.** Two named admins: one is a single point of failure,
  more widen the target. Daily work belongs to pentester accounts.
  Administrators see every engagement (accepted risk).
- **Second factors.** Every account has one, enforced. Ask
  administrators to use a **security key or passkey**: authenticator
  codes can be phished in real time, security keys cannot (accepted
  risk). Recovery codes belong in a password manager, not in a file next
  to the laptop.
- **MFA resets.** A user who lost every factor asks an admin. **Verify
  the person out of band** (in person, or a call to a number you already
  had) before resetting. A reset hands the account to whoever knows the
  password.
- **Password reset by e-mail** (with mail configured) makes the mailbox
  a way to set a new password, though never to skip the second factor.
  Users' mailboxes should have their own second factor. A user who did
  not ask for a reset mail and receives one should tell you; the audit log
  shows the request with its client address.
- **Temporary passwords.** A password an admin sets for someone else
  signs in for 7 days (`PENTMAX_AUTH_TEMPORARY_PASSWORD_TTL`), and only to
  change it. Hand it over through a channel you trust; if the user does
  not sign in in time, set a new one.
- **Notes on clients and contacts.** A client's notes are for
  administrators only. A contact's notes are shown to every pentester
  assigned to an engagement of that client (they need the contacts to
  work). Write nothing in a contact's notes that the team should not read;
  keep it in the client's notes.
- **Leavers.** Deactivate the account on the day: this ends its sessions
  and revokes its API tokens at once. Remove it later (deploy README,
  "First admin and account recovery"); removal anonymizes it.
- **Clients.** Portal accounts exist only by invitation. With mail
  configured, prefer **E-mail invitation**: the link goes to the contact's
  address only. Otherwise hand the link over through a channel you trust,
  never in the same message as anything else about the engagement. Revoke portal access when a contact leaves
  the client or the contract ends; revoking removes the account.
- **API tokens.** One token per purpose (one CI job, one laptop), with
  `read` scope unless the script writes, and the shortest lifetime that
  works. A token bypasses the second factor on its ten routes until it
  expires (accepted risk). Keep tokens in a file with mode 600 or a secret
  store, never in a repository; the CI secret scan knows their format.
- **SARIF exports.** A file with the full text of the findings, unencrypted
  and outside the control of Pentmax once downloaded. Look for
  `finding.export` in the audit log; delete the file when the receiving tool
  has it.

## 5. Settings worth tightening

Put these into `deploy/pentmax.env` (copy
[`deploy/pentmax.env.example`](../../deploy/pentmax.env.example)) and run
`task compose:up`. pentmax refuses to start on an unknown name or a value
out of range, so a typo shows at once.

| Setting | Default | Suggestion |
|---|---|---|
| `PENTMAX_SESSION_IDLE_TIMEOUT` | 30m | 15m on shared or travelling machines |
| `PENTMAX_SESSION_ABSOLUTE_TIMEOUT` | 12h | a working day, e.g. 10h |
| `PENTMAX_TOKENS_DEFAULT_LIFETIME` | 720h (30 days) | 168h (7 days) |
| `PENTMAX_TOKENS_MAX_LIFETIME` | 2160h (90 days) | 720h (30 days) |
| `PENTMAX_PORTAL_INVITATION_TTL` | 72h | 24h, if you hand links over the same day |
| `PENTMAX_AUTH_PASSWORD_RESET_TTL` | 30m | 15m |
| `PENTMAX_AUTH_TEMPORARY_PASSWORD_TTL` | 168h (7 days) | 72h, if you hand passwords over the same day |
| `PENTMAX_RETENTION_EVIDENCE_DAYS` | 180 | what your contracts say; `0` only with your own purge procedure |
| `PENTMAX_MONITORING_MIN_FREE_PERCENT` | 10 | 15 on small disks |

Keep these at their defaults unless you know why:

- sign-in throttling (`auth.*`);
- `PENTMAX_AUDIT_FORWARD=log` (the off-host copy of the audit chain);
- `PENTMAX_LOG_LEVEL=info`;
- the upload and render limits, which the memory budget is computed from.

## 6. Keys and secrets

`task prod:secrets` creates every secret in `deploy/secrets/` (directory
0700). The deploy README explains each:

| File | Protects | Losing it |
|---|---|---|
| `storage_keys` | stored files | every file is lost |
| `mfa_keys` | authenticator secrets, security key records | every second factor is unusable |
| `vault_keys` | client credentials | every stored credential is unreadable |
| `audit_keys` | the audit hash chain | old events can no longer be verified; restores are refused |
| `renderer_token` | the renderer API | nothing; create a new one |
| `smtp_password` | the SMTP account (empty until you fill it in) | nothing; set a new password at the mail provider |
| `db_*_password` | MySQL accounts | reset them with the bootstrap script |

- **Back them up apart from the backup archives**, once and after every
  rotation, for example in a password manager or a safe. An archive alone
  cannot decrypt the files, and the keys alone hold no data.
- **Never commit them.** `deploy/secrets/` is gitignored; keep it that
  way in your own fork.
- **Rotation** (deploy README, each section): append a new key line,
  restart, then `pentmax storage rewrap`, `pentmax mfa rewrap` or
  `pentmax vault rewrap`; remove the old line once the matching `status`
  command shows nothing under it. Audit keys: append a line and keep the
  old ones.
- **The backup identity** (`backup.key`) never lives on the pentmax host.
  The host holds only the public key (`PENTMAX_BACKUP_RECIPIENTS`), which
  must be a post-quantum one (`age1pq1…`).

## 7. Database

- pentmax uses two accounts: `pentmax_app` (data only) and
  `pentmax_migrate` (schema changes). The root password is needed only
  for the bootstrap script and the restore procedure.
- MySQL is reachable only on the internal `backend` network. If you move
  it to another host, set `PENTMAX_DATABASE_TLS=verify` (deploy README,
  "MySQL bootstrap").
- Keep `--log-bin-trust-function-creators=ON` as set in `compose.yaml`:
  the audit log's append-only triggers need it.

## 8. Backups

Follow the deploy README, "Backup and restore". In short:

- a daily `backup` run;
- archives copied off the host, SHA-256 compared with Settings → Backups;
- archives kept no longer than the evidence retention plus the backup
  interval;
- a restore rehearsed on a spare host every quarter and after upgrades.

Archives are encrypted and authenticated. The keys of section 6 and the
backup identity must be stored elsewhere.

## 9. Monitoring

Ship the container logs off the host. pentmax logs JSON, one object per
line. Alert on these:

| Signal | Field or message | Meaning |
|---|---|---|
| Disk filling up | `"disk_low":true` | below `monitoring.min_free_percent` |
| Backups stopped | `"backup_overdue":true` | the last backup is older than `backup.max_age` |
| Incomplete backup | `"backup_incomplete":true` | files disappeared while it ran; check the next run |
| Audit checkpoint missing | no `"audit_checkpoint":true` line for 25 hours | the server is down or its logs no longer arrive |
| Refused start | error lines ending in `refusing to start` | a key, the database, storage, the renderer or the built-in checklist templates are unusable |
| Damaged data | `file blob damaged`, `report document digest differs from its file`, `report template file changed` | storage was changed outside pentmax |
| Crashes | `panic while handling request` | a bug; please report it |
| Renderer misuse | `renderer request refused: bad token` (renderer log) | something other than pentmax calls the renderer |
| Rate limits | `portal rate limit reached`, `search rate limit reached` | a client or user scripts against the API |
| Mail not delivered | `mail delivery failed` (Error); `"code":"smtp_tls"` or `"smtp_no_starttls"` | the SMTP server is down, refuses, or its TLS fails: reset links and invitations do not arrive |

Audit events are also log lines (`"audit":true`, with `action`,
`outcome`, `source` and `details`). Review these, or alert on them:

| Action | Why |
|---|---|
| `auth.sign_in` with `"outcome":"denied"` and `details.reason` `locked` | an account is being guessed |
| `auth.sign_in` denied with `details.reason` `temporary_password_expired` | a user missed the window of a temporary password: set a new one, or someone holds an old one |
| `user.create`, `user.update` | new accounts and role changes |
| `user.set_password`, `user.mfa_reset` | account recovery: each should match a request you know of |
| `auth.password_reset` | a password set through an e-mailed link; many `auth.password_reset_request` events from one address are someone probing |
| `token.create` | new API tokens |
| `user.end_sessions`, `user.end_all_sessions` | the emergency stop of section 11 |
| `backup.restore` | a restore into this installation |

**Audit anchors.** Download an anchor (Settings → Audit anchor) or record
the `anchor:` line of `pentmax audit verify` at least weekly. Keep it
outside the host, and check it with `pentmax audit verify -anchor …`
(deploy README, "Audit log"). It is what proves that nobody with database
root removed recent events.

## 10. Updates

- Watch the repository's releases and security advisories (`SECURITY.md`).
  Read the changelog's **Security** entries and the linked ADRs before
  upgrading.
- Upgrade with the release images as the deploy README's "Upgrading"
  section describes: take a backup, verify the new images with `cosign`
  and run them by digest, then run `task compose:verify` and
  `pentmax audit verify` with your latest anchor. Never run an image
  whose signature does not verify.
- Building from source instead: take a backup, check out the release tag,
  run `task compose:up` (it rebuilds the images and applies migrations
  before pentmax starts), then the same checks.
- Base images and tools are pinned by digest, so every release brings
  their updates. Take each release, or rebuild after it, even if nothing
  in pentmax changed for you.
- `task vuln` checks the Go modules (with reachability), every lockfile,
  the web dependencies and the Rust crates of the bundled Typst for known
  vulnerabilities, if you build from source with the toolchain installed.
  Its reviewed exceptions are in `osv-scanner.toml`, each with a reason
  and an expiry date.

## 11. When something goes wrong

### A laptop or phone is lost

1. End the person's sessions and tokens:
   `pentmax admin end-sessions -email USER -tokens`.
2. If the device held their authenticator or security key, reset their
   second factors after verifying the person (section 4):
   `pentmax admin mfa-reset -email USER`.
3. If the password may be known, set a temporary one:
   `pentmax admin set-password -email USER -temporary`.

### An API token leaked

1. The user or an admin revokes it (Account page or user detail).
2. Search the audit log for events with `"source":"token"` and its
   `token_id`, to see what it was used for.

### An account was misused

1. **Deactivate** it in the user list. This ends its sessions and revokes
   its tokens.
2. Review the audit log for its `actor_id` since the suspected time.
3. Reset the password (`-temporary`) and the second factors, verify the
   person, then reactivate.

### The server may be compromised

Assume that everything on the host was read: the database, the key files,
the session cookies passing through it.

1. **Contain.** Stop the public entry point
   (`docker compose -f deploy/compose.yaml stop caddy`). Copy the logs
   and, if you can, a disk snapshot, for the investigation.
2. **End every session and API token:**
   `pentmax admin end-sessions -all -tokens -yes`.
3. **Prefer a clean host.** Build it from this guide, and restore the
   latest archive from before the suspected compromise. Before trusting
   the restored data, check the audit chain against an anchor you kept
   off the host.
4. **Rotate every secret** (section 6):
   - storage, MFA and vault keys, each with its rewrap;
   - a new audit key line;
   - a new renderer token;
   - new database passwords, applied with the bootstrap script.
   
   Rotation protects later copies. What was readable before it stays
   exposed.
5. **Treat the stored client credentials as disclosed.** Ask your clients
   to change them.
6. **Reset what an attacker could reuse:**
   - temporary passwords for every account (`admin set-password
     -temporary`; password hashes are slow to crack, not impossible);
   - second-factor resets for accounts with an authenticator app, whose
     secrets were readable with the MFA keys. Security keys store no
     secret on the server.
7. **Review** the audit log since the suspected time, and **notify** your
   clients and authorities as your contracts and the law require.

### A key file is lost

See the deploy README section of the key. A lost storage key loses the
files it protects; a lost MFA or vault key makes its secrets unusable, and
users and clients set them up again.

## 12. Decommissioning

1. Purge the engagements you no longer need to keep (the purge report
   records what went).
2. Stop the stack and delete its volumes:
   `docker compose -f deploy/compose.yaml --profile prod down -v`.
3. Delete the backup archives on every copy once their retention ends.
   Then destroy the backup identity and the key files. Without them no
   remaining copy can be read.
4. Wipe or destroy the disks according to your data-handling policy.

## 13. Accepted risks that fall to you

The threat model accepts these risks because the controls are yours:

- the internal application is reachable from every address until you
  restrict it (section 3);
- engagement text, questionnaire answers and templates are not
  encrypted by pentmax; disk encryption is (section 2);
- a host compromise yields the keys (section 11);
- authenticator codes can be phished; security keys cannot (section 4);
- an API token bypasses the second factor until it expires (section 4);
- purged data survives in backup archives until they are deleted
  (section 8);
- the portal and search rate limits start empty after a restart;
- uploaded files are not scanned for malware; pentmax never shows them
  as content, but your own tools may open them;
- generated DOCX files are checked structurally, not opened in Word;
- contact notes are visible to the engagement team, client notes are not
  (section 4);
- the portal's questionnaires, fixes, accepted risks and retests notify
  nobody by mail; the team checks the engagement and the client the portal.

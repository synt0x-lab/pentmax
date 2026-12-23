# Deployment

> Before going live, work through the
> [hardening guide](../docs/security/hardening.md): what the defaults cannot
> do for you, what to monitor and what to do when something goes wrong.
> This README is the reference for every setting and command.

| Path | Content |
|---|---|
| `compose.yaml` | Compose stack: profile `prod` (caddy, pentmax, migrate, mysql) and profile `dev` (mysql-dev) |
| `.env.example` | Non-secret settings of the stack; copy to `deploy/.env` |
| `pentmax.env.example` | Further settings of the pentmax server (session timeouts, retention, …); copy to `deploy/pentmax.env` |
| `caddy/` | Source build of the Caddy reverse proxy (`main.go`, `Dockerfile`) and its `Caddyfile` |
| `config/pentmax.example.yaml` | Every configuration key with its default and environment variable |
| `mysql/init/10-pentmax-users.sh` | Creates the schema and the `pentmax_app` / `pentmax_migrate` accounts |
| `secrets/` | Created by `task prod:secrets`; gitignored |

Every release publishes signed images on `ghcr.io/synt0x-lab/`
([Release images](#release-images), [Upgrading](#upgrading)); the stack
can also build them from the repository (`Dockerfile`,
`deploy/renderer/Dockerfile`, `deploy/caddy/Dockerfile`).

## Production profile

Requirements: a Linux host with Docker Engine and the Compose plugin, Task,
Go (only to generate the secrets and run the checks).

```sh
task prod:secrets                 # random passwords in deploy/secrets/ (never overwrites)
cp deploy/.env.example deploy/.env  # then edit: host name, allowed IP ranges, ports
task compose:up                   # build both images, start, wait until healthy
task compose:verify               # check hardening and HTTPS of the running stack
```

`task compose:up` is `docker compose -f deploy/compose.yaml --profile prod up
-d --build --wait`. Start order: `mysql` (healthy) → `migrate` (runs
`pentmax migrate up` once and exits 0) → `pentmax` (healthy) → `caddy`.
`task compose:logs` shows the logs, `task compose:down` stops the stack and
keeps the data volumes.

### Release images

Each release publishes three images for `linux/amd64`, tagged
with the version without its `v`, and signed by digest:

| Image | Service |
|---|---|
| `ghcr.io/synt0x-lab/pentmax` | `pentmax`, `migrate`, `smtp-forward` |
| `ghcr.io/synt0x-lab/pentmax-renderer` | `renderer` |
| `ghcr.io/synt0x-lab/pentmax-caddy` | `caddy` |

The release page lists their digests in `images_<version>.txt`, with the
images' CycloneDX SBOMs, `pentmax-cli` for Linux, macOS and Windows, the
Pandoc source and a signed `SHA256SUMS`.

**Verify before you run them.** With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
v3 and, for the provenance, the [GitHub CLI](https://cli.github.com/):

```sh
IMG=ghcr.io/synt0x-lab/pentmax@sha256:<digest from images_<version>.txt>
ID='^https://github\.com/synt0x-lab/pentmax/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
ISSUER=https://token.actions.githubusercontent.com

# Signed by Pentmax's release workflow for a release tag:
cosign verify --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" "$IMG"
# Its SBOM, signed the same way (the predicate is the CycloneDX document):
cosign verify-attestation --type cyclonedx \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" "$IMG" > sbom-attestation.json
# Built by that workflow from that repository (SLSA provenance):
gh attestation verify "oci://$IMG" --repo synt0x-lab/pentmax
```

Repeat for the renderer and Caddy images. To check one release exactly,
use `--certificate-identity https://github.com/synt0x-lab/pentmax/.github/workflows/release.yml@refs/tags/v0.1.0`
instead of the expression. The downloaded files:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify pentmax-cli_v0.1.0_linux_amd64 --repo synt0x-lab/pentmax
```

**Run them.** Name each image by version and digest in `deploy/.env`
(`.env.example` shows the three variables) and start without building:

```sh
docker compose -f deploy/compose.yaml --profile prod pull
docker compose -f deploy/compose.yaml --profile prod up -d --no-build --wait --wait-timeout 300
docker compose -f deploy/compose.yaml exec pentmax pentmax version   # the release tag
```

The internal application shows the version and a link to its source code
on the About page. Release images do not need the repository's Go or
Task, except `task prod:secrets` and `task compose:verify` (or create the
secrets as described under [Secret files](#secret-files)).

### Upgrading

Releases follow [Semantic Versioning](https://semver.org/): before 1.0.0,
a minor release (0.**2**.0) may change settings or behaviour; the
changelog says what and how to adapt. Database migrations run forward
only; going back means restoring a backup taken before the upgrade.

1. Read the release notes of every version between yours and the new
   one, and their `### Changed` and `### Security` entries in particular.
2. Take a backup with `pentmax backup create` and verify it
   ([Backup and restore](#backup-and-restore)); keep `deploy/secrets/`
   backed up as well.
3. Verify the new images and note their digests (above).
4. Put the new references into `deploy/.env` (`PENTMAX_IMAGE`,
   `PENTMAX_RENDERER_IMAGE`, `PENTMAX_CADDY_IMAGE`), and new settings into
   `deploy/pentmax.env` if the notes ask for them.
5. Pull and restart. The `migrate` service applies the new migrations
   before `pentmax` starts; a failed migration stops the start and its
   log says why:

   ```sh
   docker compose -f deploy/compose.yaml --profile prod pull
   docker compose -f deploy/compose.yaml --profile prod up -d --no-build --wait --wait-timeout 300
   docker compose -f deploy/compose.yaml --profile prod logs migrate
   ```

6. Check the version (`pentmax version` as above, or the About page), run
   `task compose:verify`, sign in and render a report.

If the new version does not work: stop the stack, put the old image
references back and, when a migration ran, restore the backup of step 2
([Backup and restore](#backup-and-restore)); the old version refuses a
schema newer than its own.

### Settings (`deploy/.env`)

| Variable | Default | Meaning |
|---|---|---|
| `PENTMAX_SITE_ADDRESS` | `localhost` | Public host name. A DNS name gets an ACME (Let's Encrypt/ZeroSSL) certificate, which needs ports 80/443 reachable; `localhost` or an IP uses Caddy's internal CA. |
| `PENTMAX_INTERNAL_ALLOW` | `0.0.0.0/0 ::/0` | Client IP ranges (CIDR, space-separated) allowed to reach the internal application (`/`, `/api/internal/`, health endpoints); others get `403`. The portal (`/portal/`, `/api/portal/`) stays public. **Restrict this to office/VPN ranges.** |
| `PENTMAX_HTTP_PORT` / `PENTMAX_HTTPS_PORT` | `80` / `443` | Published ports of Caddy (the only published ports). |
| `PENTMAX_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `PENTMAX_IMAGE`, `PENTMAX_RENDERER_IMAGE`, `PENTMAX_CADDY_IMAGE` | `pentmax:local`, `pentmax-renderer:local`, `pentmax-caddy:local` | The three images; release images by version and digest ([Release images](#release-images)). |
| `PENTMAX_VERSION`, `PENTMAX_REVISION` | `dev`, empty | Version and commit linked into locally built images. |
| `PENTMAX_FRONTEND_SUBNET` | `172.31.250.0/28` | Subnet of the internal caddy ↔ pentmax network. pentmax trusts `X-Forwarded-For` only from this range (`server.trusted_proxies`), so login throttling and logs see the real client IP. Change it only if it collides with a host network. |

**Settings of the pentmax server** (every `PENTMAX_*` variable of
`config/pentmax.example.yaml`, such as `PENTMAX_SESSION_IDLE_TIMEOUT` or
`PENTMAX_RETENTION_EVIDENCE_DAYS`) go into `deploy/pentmax.env`, one
`NAME=value` per line; start from `pentmax.env.example`. `deploy/.env`
does not reach the container. The variables `compose.yaml` sets itself
(listen address, trusted proxies, key files, WebAuthn) take precedence over
the file, and pentmax refuses to start on an unknown `PENTMAX_*` name or a
value out of range.

The variables of `deploy/.env` can also be set in the environment, e.g. for a test run next
to other services: `PENTMAX_HTTP_PORT=18081 PENTMAX_HTTPS_PORT=18443 task
compose:up`.

### Internal CA

With `localhost` or an IP address, browsers do not trust the certificate
until Caddy's root is trusted. Extract it (the image has no shell, so via a
tar stream):

```sh
docker compose -f deploy/compose.yaml cp \
  caddy:/data/caddy/pki/authorities/local/root.crt ./pentmax-root.crt
```

The CA key lives only in the `caddy-data` volume; it is never part of the
image.

### Secret files

Compose file secrets are bind mounts: the `uid`, `gid` and `mode` options are
ignored, so the containers (uid 65532 and 999) read the files with the host
permissions. `task prod:secrets` therefore creates the directory with `0700`
(other host users cannot enter it) and the files with `0644` (readable by
the container users). Alternatives: `chgrp 65532` + `0640`, or an external
secret manager. Secrets created by early development versions on Linux are `0600`; fix them
once with `chmod 0644 .secrets/* deploy/secrets/*`.

### First admin and account recovery

There are no default credentials: a new installation has no account. Create
the first admin from the running container (the password is prompted for
twice, without echo):

```sh
docker compose -f deploy/compose.yaml exec -it pentmax \
    pentmax admin create -email admin@example.com -name "Ada Admin"
```

Further users are best created in the web application (**Users**, admins
only); their password is temporary and must be changed at the first
sign-in. A temporary password signs in for `auth.temporary_password_ttl`
(`PENTMAX_AUTH_TEMPORARY_PASSWORD_TTL`, default 7 days, `0` = until it is
changed); after that it fails like a wrong password, the audit log records
`auth.sign_in` denied with reason `temporary_password_expired`, and an admin
sets a new one (or the user resets it by mail). Recovery when an admin is
locked out or forgot the password:

```sh
docker compose -f deploy/compose.yaml exec -it pentmax \
    pentmax admin set-password -email admin@example.com -temporary
docker compose -f deploy/compose.yaml exec pentmax pentmax admin unlock -email admin@example.com
docker compose -f deploy/compose.yaml exec pentmax pentmax admin list
```

Ending sessions without changing the account:
one account after a lost device, or every account after a suspected
compromise (`-tokens` also revokes API tokens; `-all` needs `-yes`):

```sh
docker compose -f deploy/compose.yaml exec pentmax pentmax admin end-sessions -email ada@example.com -tokens
docker compose -f deploy/compose.yaml exec pentmax pentmax admin end-sessions -all -tokens -yes
```

For scripts, `-password-stdin` reads the password from the first line of
standard input; passwords are never accepted as arguments. The commands
write their audit events (source `cli`) to the audit table and, with
`audit.forward: log`, also print them as JSON on standard error.

### Outbound mail and password reset

Pentmax sends mail only when an SMTP server is configured.
Mail enables:

- **Self-service password reset** on both sign-in pages.
- **Portal invitations by e-mail.**
- **Notifications**:
  - the engagement team learns when a client gives or replaces a vault
    credential;
  - the client's portal users learn when a report is published.

Mails contain fixed texts and links only: no client, engagement, finding
or credential names.

- **Path:** pentmax has no egress. It connects to the `smtp-forward`
  container, which relays TCP to the configured server and nowhere else;
  it is the only container besides Caddy with a route out. TLS runs end to
  end between pentmax and the SMTP server, verified for the configured host
  name. Its health check asks a readiness endpoint on the container's
  loopback address (`127.0.0.1:2526`), so it never opens a connection to
  the SMTP server.
- **Settings:** the server goes in `deploy/.env`, so that pentmax and the
  forwarder agree. The sender and the user name go in `deploy/pentmax.env`.
  The password goes in `deploy/secrets/smtp_password`, a placeholder that
  `task prod:secrets` creates empty:

  ```sh
  # deploy/.env
  PENTMAX_MAIL_SMTP_HOST=smtp.example.com
  PENTMAX_MAIL_SMTP_PORT=587
  # deploy/pentmax.env
  PENTMAX_MAIL_FROM=Pentmax <pentmax@example.com>
  PENTMAX_MAIL_USERNAME=pentmax@example.com
  PENTMAX_MAIL_PASSWORD_FILE=/run/secrets/smtp_password
  ```

  Then write the password into `deploy/secrets/smtp_password` (one line)
  and run `task compose:up`. The start log says `outbound mail configured`.
- **TLS** is required.
  - Port 587 uses STARTTLS (`PENTMAX_MAIL_TLS=starttls`, the default). A
    server that does not offer it is refused.
  - Port 465 needs `PENTMAX_MAIL_TLS=tls`.
  - `PENTMAX_MAIL_CA_FILE` adds a private CA. The file must exist inside
    the pentmax container: mount it read-only with a Compose override
    (`volumes: ["/srv/pentmax/mail-ca.pem:/run/mail-ca.pem:ro"]` under
    `services.pentmax`) and set the variable to `/run/mail-ca.pem`.
  - `PENTMAX_MAIL_TLS=none` sends in clear text, for a relay on a trusted
    local network only. It forbids a user name and password.
- **Checking the path:** `task compose:mailcheck` runs four live checks on
  the running stack against a throw-away Mailpit server with a test CA:
  delivery with STARTTLS and with implicit TLS (both with a password), and
  refusal of a server without STARTTLS and of a certificate for another
  host. It creates
  one pentester account per check (`mailcheck-…@mailcheck.test`, deactivate
  them afterwards or run it on a test stack) and recreates pentmax and
  `smtp-forward` with the stack's own settings at the end. It does not
  test your provider: after setting it up, ask for a reset of your own
  account and watch for `mail sent` in the log.
- **Delivery** runs on the job queue with 9 attempts over about 45
  minutes.
  - Watch the log for `mail delivery failed` (Error: permanent, or the last
    attempt).
  - `mail delivery failed, will retry` (Warn) is a transient problem.
  - Reset and invitation links are encrypted in the queue with a key that
    exists only in the running process. **A restart drops the links still
    queued**: users ask again, admins invite again.
- **Password reset:**
  - The link is valid for `auth.password_reset_ttl`
    (`PENTMAX_AUTH_PASSWORD_RESET_TTL`, default 30m, 5m–24h). It works
    once, and at most one is sent per account every 5 minutes.
  - The reset ends every session and API token of the account but keeps its
    second factors: a user who lost those still needs an admin (below).
  - The audit log has `auth.password_reset_request` (denied events say why
    no link was sent: unknown address, deactivated, wrong surface, …) and
    `auth.password_reset`.

### Second factors (MFA)

Every account needs a second factor: an authenticator app (TOTP), a
security key or passkey (WebAuthn), plus ten single-use recovery codes.
After the password, users verify their factor, or set one up at their first
sign-in; there is no grace period. Sensitive actions ask for the password
and the second factor again.

- **Domain:** security keys are bound to `PENTMAX_SITE_ADDRESS` (the
  WebAuthn relying party ID) and the origin `https://SITE:HTTPS_PORT`, both
  set in `compose.yaml` (the default port 443 is dropped from the origin,
  as browsers do). Users must open exactly that address. **Changing the
  domain later makes every security key unusable**; those users sign in with
  their authenticator app or a recovery code, or are reset.
- **Keys:** `deploy/secrets/mfa_keys` (created by `task prod:secrets`, one
  base64url key per line) encrypts the TOTP secrets and security key
  records. **Back it up apart from the database** (like `storage_keys`):
  losing it disables every authenticator app and security key. Check with
  `pentmax mfa status`; it fails when a needed key is missing.
- **Rotation:** append a new key line (`openssl rand 32 | basenc
  --base64url | tr -d =`), restart `pentmax`, run `pentmax mfa rewrap`, and
  remove the old line once `mfa status` shows nothing under it.
- **Lost factor:** a user who lost every factor and the recovery codes asks
  an admin. **Verify the person out of band** (in person, a call to a known
  number) before resetting: the reset lets the next sign-in with the
  password set up a new factor. Admins reset on the users page ("Reset
  second factors") or from the container:

  ```sh
  docker compose -f deploy/compose.yaml exec pentmax pentmax admin mfa-reset -email user@example.com
  ```

  The reset ends the user's sessions and is audited. An admin cannot reset
  their own factors in the application; the last admin uses the command
  above.

### Client portal

Client users reach the portal at `/portal/` and its API at `/api/portal/`.
Unlike the
internal application, these paths are **always public**:
`PENTMAX_INTERNAL_ALLOW` does not restrict them. From the internet, anyone
can reach the portal sign-in, the second-factor steps and the invitation
check and acceptance; everything else needs a signed-in portal account with
a second factor. Signed-in clients can answer scoping questionnaires, give
credentials into the vault, download published reports, report the
remediation of their findings and request retests.

- **Accounts** exist only by invitation: an admin creates the link for a
  client contact and hands it over out of band, or, with outbound mail
  configured, has Pentmax e-mail it to the contact (the admin then never
  sees the link).
  `portal.invitation_ttl` (`PENTMAX_PORTAL_INVITATION_TTL`, default 72h,
  15m–336h) is how long it stays valid.
- **Portal address:** set `portal.url` (`PENTMAX_PORTAL_URL`) when clients
  use another host name than the team; it must be one of
  `mfa.webauthn_origins`. Empty: invitation links use the address the admin
  works at. The bundled stack serves one name: a second one needs its own
  site in the Caddyfile and its origin in `compose.yaml`.
- **Rate limit:** each portal account may make `portal.rate_limit` changes
  and report downloads per `portal.rate_window` together
  (`PENTMAX_PORTAL_RATE_LIMIT`, default 60, and
  `PENTMAX_PORTAL_RATE_WINDOW`, default 10m). More answer `429` with
  `Retry-After` and a `portal rate limit reached` warning in the log. The
  count is kept in memory and starts empty after a restart.
- **Removing access:** revoking a contact's portal access ends its sessions
  and removes the account at once.

### Credential vault

Clients give test credentials in the portal and the team records the ones
it received. Every secret
is encrypted with a data key of its own, wrapped with a key from
`deploy/secrets/vault_keys` (created by `task prod:secrets`, one base64url
key per line, the last one current). Revealing a secret needs the password
and a second factor within the last 5 minutes and is audited. Secrets are
deleted when an engagement is closed or cancelled, or at an entry's expiry.

- **Back up `vault_keys` apart from the database**, like `storage_keys` and
  `mfa_keys`: losing it makes every stored credential unreadable (clients
  then give them again). Check with `pentmax vault status`; it fails when a
  needed key is missing.
- **Rotation:** append a new key line, restart `pentmax`, run

  ```sh
  docker compose -f deploy/compose.yaml exec pentmax pentmax vault rewrap
  ```

  and remove the old line once `pentmax vault status` shows no secrets
  under it. Only the 32-byte data keys are re-wrapped; no secret is
  decrypted.

### API tokens and pentmax-cli

Admins and pentesters create personal API tokens on their Account page
for scripts, CI jobs
and the command-line client. A token is shown once; pentmax stores only its
hash. It reaches ten routes (reading engagements, scope items, findings,
also as a SARIF export, and evidence; with write access also creating and changing findings and
uploading evidence) of the engagements its user is assigned to, and nothing
administrative.

- **Lifetime:** `tokens.default_lifetime` (30 days) and
  `tokens.max_lifetime` (90 days, at most 365); `tokens.max_per_user` (20).
  There are no tokens without expiry.
- **Revocation:** the user or an admin (user detail) revokes a token at
  once. A password change, a password set by an admin, an MFA reset, a role
  change, deactivation and removal revoke all tokens of the user. A leaked
  token: revoke it, then check the audit log for events with source `token`
  and its `token_id`.
- **Proxies:** the `Authorization` header must reach pentmax unchanged;
  Caddy passes it as configured here.

The client is a separate binary,
built with `task build:cli` (set `GOOS`/`GOARCH` for another platform):

```sh
export PENTMAX_URL=https://pentmax.example.com
export PENTMAX_TOKEN_FILE=~/.config/pentmax/token   # chmod 600; or PENTMAX_TOKEN
pentmax-cli engagements list
pentmax-cli findings create <engagement> -title "SQL injection" -severity high -description @finding.md
pentmax-cli evidence upload <engagement> <finding> screenshot.png request.txt
pentmax-cli findings export <engagement> -output findings.sarif   # holds client data
```

`pentmax-cli help` lists every command. The token is never accepted as a
command-line flag. With the internal CA of this profile, set
`PENTMAX_CA_FILE` to its certificate.

### Audit log

Sign-ins, password changes and every user administration action are
recorded in a tamper-evident, append-only table.
Check its integrity at any
time, also while the server runs:

```sh
docker compose -f deploy/compose.yaml exec pentmax pentmax audit verify
```

Exit status `0` means intact, `3` means the chain is broken (the first
broken position is printed), `1` means the check could not run.

**Anchors**.
The chain alone cannot show that someone with MySQL root access deleted the
newest events and moved the head back. An anchor, a position and its hash
(`SEQ:HASH`) kept **outside this host**, can. There are three sources:

- `audit verify` prints `anchor: SEQ:HASH` after every run.
- The server logs an `audit checkpoint` line at start and every 24 hours,
  also when nothing happened (`"audit_checkpoint":true`, with `anchor` and
  `instance_id`). A log shipper keeps them for you.
- Admins download an anchor file on **Settings → Audit anchor**. Keep it in
  a ticket or a password manager.

Check against them, for example weekly from a machine other than the host:

```sh
docker compose -f deploy/compose.yaml exec pentmax pentmax audit verify \
  -anchor 1234:<64 hex digits> -anchor-file /path/in/container/anchor.json
```

An anchor beyond the end of the chain, or with another hash, gives exit
status `3`. An anchor file of another installation is refused (`2`).
Events newer than your latest off-host anchor cannot be checked this way.

**Retention:** audit events are kept for the life of the installation.
There is no deletion and no export; they hold IDs, counts and hashes, not
engagement content, so purged engagements leave only those behind.

- **Keys:** `deploy/secrets/audit_keys` (created by `task prod:secrets`)
  holds the HMAC keys, one per line. **Back it up together with the
  database**: without a key, the events it signed can be read but no longer
  verified.
- **Rotation:** append a new random line (at least 32 characters) and
  restart `pentmax`. The last line signs new events. Keep older lines as
  long as their events must verify (at most 16 keys).
- **Off-host copy:** with `audit.forward: log` (default) every committed
  event is also a JSON log line (`"audit":true`) with its `seq` and `hash`.
  Ship the container log elsewhere to keep a copy that survives a host
  compromise.
- **MySQL option:** the triggers that make the table append-only need
  `--log-bin-trust-function-creators=ON` (set in `compose.yaml`). An
  existing stack picks it up after `task compose:up` recreates the `mysql`
  container. Without it, `migrate` fails with `ERROR 1419`.
- `pentmax migrate down` below version 4 deletes the audit trail; back up
  the database first.

### Disk space

pentmax checks the free space of its local directories at start and every
hour: the volume
backend's directory and the report templates. Below
`monitoring.min_free_percent` (default 10) it logs, every hour while it
lasts:

```json
{"level":"WARN","msg":"disk space low","disk_low":true,"location":"files","path":"/data/files","free_bytes":…,"total_bytes":…,"free_percent":…,"min_free_percent":10}
```

Alert on `"disk_low":true` in your log shipper. An unreadable directory is
logged at error level as `disk space could not be read`. Admins see the
free space, the database and audit log sizes and the stored files on
**Settings → Disk**. MySQL's size figures there trail by up to a day.

pentmax refuses no write when the disk is low; a full disk makes changes
fail. It cannot see two places, so watch them where they run:

- the MySQL data volume (`mysql-data` in the Compose stack);
- an S3 bucket.

### Backup and restore

`pentmax backup`
writes one encrypted archive with everything the database and the two
volumes hold: a consistent snapshot of the database, the stored files
(still encrypted under the storage keys) and the report template versions.
The server keeps running while it works.

**What an archive does not hold: the key files.** Back up
`deploy/secrets/` (`audit_keys`, `storage_keys`, `mfa_keys`, `vault_keys`
and the database passwords) separately, once and after every rotation, in
a different place from the archives. Without `storage_keys` a restored
installation has no files; without `audit_keys` a restore refuses the
archive. Neither half is useful alone, which is the point.

1. **Create a backup identity** on an offline machine (or one that never
   runs pentmax), and keep the file there and in a second safe place.
   It decrypts every backup:

   ```sh
   docker run --rm -v "$PWD:/out" -u "$(id -u)" pentmax:local backup keygen -out /out/backup.key
   # prints the public key: age1pq1… (post-quantum, about 2,000 characters)
   ```

   Set the printed public key as `PENTMAX_BACKUP_RECIPIENTS` in
   `deploy/.env`. Several keys, comma-separated, let any one of them
   decrypt (for example a second key in a safe).

   Only post-quantum keys are accepted. If you still have an X25519 key
   (`age1…`, made by pentmax 0.1.0), create a new one and replace it. Keep
   the old identity file as long as you keep archives made with it: they
   can still be verified and restored.
2. **Schedule backups.** The directory must be writable by uid 65532:

   ```sh
   install -d -m 0700 -o 65532 -g 65532 deploy/backups
   # crontab, daily at 02:15:
   15 2 * * * cd /srv/pentmax && docker compose -f deploy/compose.yaml --profile backup run --rm backup
   ```

   Each run writes `deploy/backups/pentmax-<UTC time>.age`, prints its
   SHA-256 and records it: **Settings → Backups** shows the last backup,
   and the server logs every hour, once it is older than
   `backup.max_age` (default 26 hours):

   ```json
   {"level":"WARN","msg":"backup overdue","backup_overdue":true,"last_finished_at":"…","max_age":93600000000000}
   ```

   Alert on `"backup_overdue":true`. `"backup_incomplete":true` means the
   last archive misses stored files that disappeared while it ran (usually
   a purge); the next run is complete again.
3. **Copy archives off the host** after each run (rsync, rclone, your
   backup system), and compare the SHA-256 with Settings → Backups. The
   archive is encrypted and authenticated; the copy needs no further
   protection beyond access control.
4. **Retention:** keep archives no longer than
   `retention.evidence_days` plus the backup interval, and delete older
   ones on both sides. A purge or an account removal cannot reach an
   archive: data lives on in archives until they are deleted. For example:
   `find deploy/backups -name 'pentmax-*.age' -mtime +190 -delete`.
5. **Check archives** without restoring them, anywhere with the identity
   and a copy of `audit_keys` (exit status 3 means damaged or not
   authentic):

   ```sh
   PENTMAX_AUDIT_KEYS_FILE=./audit_keys pentmax backup verify -in pentmax-20261128T021500Z.age -identity backup.key
   ```

**Restore** goes into an **empty** schema and **empty** volumes; pentmax
refuses anything else before it writes. With the same key files in
`deploy/secrets/` (and the same database passwords):

```sh
# Remove (not only stop) the containers: a stopped container still holds
# its volumes, and `docker volume rm` refuses them.
docker compose -f deploy/compose.yaml --profile prod rm -s -f caddy pentmax
# Empty the schema (grants survive) and the volumes (named after the
# Compose project, `pentmax` unless COMPOSE_PROJECT_NAME says otherwise):
docker compose -f deploy/compose.yaml exec mysql sh -c \
  'mysql -uroot -p"$(cat /run/secrets/db_root_password)" -e "DROP DATABASE pentmax; CREATE DATABASE pentmax CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"'
docker volume rm pentmax_pentmax-files pentmax_pentmax-templates
# The archive and the identity, readable by uid 65532:
install -d -m 0700 -o 65532 -g 65532 deploy/restore
cp pentmax-20261128T021500Z.age deploy/restore/ && cp backup.key deploy/restore/identity
chown 65532:65532 deploy/restore/*
PENTMAX_RESTORE_FILE=pentmax-20261128T021500Z.age \
  docker compose -f deploy/compose.yaml --profile restore run --rm restore
docker compose -f deploy/compose.yaml --profile prod up -d
rm -rf deploy/restore
```

The restore verifies the whole archive, migrates the empty schema to the
archive's version, loads it, checks row counts and foreign keys, applies
the newer migrations of the running image, verifies the audit chain and
records a `backup.restore` event. Sessions are not restored: **everyone
signs in again**. If it fails half-way, empty the schema and volumes again
before the next attempt. `pentmax audit verify` with your latest anchor
(see Audit log) confirms that the chain continues.

**Targets:** the project aims at RPO ≤ 24 hours (a daily backup) and
RTO ≤ 4 hours. The CI drill restores 25 MiB in about 13 seconds, mostly
migrations; loading runs at disk speed, so the time grows with the stored
files. **Rehearse** a restore on a spare host at least once a quarter, and
after upgrades, and time it with your own data (`task backup:drill` runs
the sample-data drill).

### File storage

Engagement files are stored encrypted.
Each file has its
own data key; the data keys are wrapped by the **storage keys** in
`deploy/secrets/storage_keys` (created by `task prod:secrets`, one base64url
key of 32 random bytes per line) and stored in the database. The encrypted
blobs live in the `pentmax-files` volume (`/var/lib/pentmax/files`).

- **Back up two things, separately:** the `pentmax backup` archives (the
  database and the `pentmax-files` volume together, see Backup and
  restore) and `storage_keys`. **Losing `storage_keys` loses every
  file**; an archive alone cannot decrypt them. Keep the keys apart from
  the archives, so that one stolen copy is not enough.
- **Rotation:** generate a key (for example
  `openssl rand 32 | basenc --base64url | tr -d '=\n'`), append it as the
  last line, restart `pentmax`, then re-wrap the existing files and check
  that no file needs the old key any more:

  ```sh
  docker compose -f deploy/compose.yaml exec pentmax pentmax storage rewrap
  docker compose -f deploy/compose.yaml exec pentmax pentmax storage status
  ```

  When `status` shows `0` files for the old key, remove its line and
  restart again. At most 16 keys. Re-wrapping changes only the wrapped data
  keys; file contents are not re-encrypted.
- **Limits:** `PENTMAX_UPLOADS_MAX_BYTES` (default 100 MiB, at most 1 GiB,
  the request body limit of the bundled Caddy) and
  `PENTMAX_UPLOADS_TIMEOUT` (default 15 min per transfer).
- **Tool imports:** `PENTMAX_IMPORTS_MAX_BYTES` (default 64 MiB, 1 MiB to
  512 MiB) caps a Burp, Nessus or Nmap file. The file is read as
  a stream and not stored; what it yields waits in the database for up to
  24 hours and is deleted when applied, discarded, expired or
  purged. A larger scan can be split (Nessus: per host group). Uploads
  share `PENTMAX_UPLOADS_TIMEOUT`.
- **Retention:** closed and cancelled engagements are purged automatically
  `PENTMAX_RETENTION_EVIDENCE_DAYS` days after they were closed or cancelled
  (default 180; `0` turns the automatic purge off). The server checks once at
  start and then hourly, and purges at most 20 per run. A purge cannot be
  undone: everything in the engagement and its stored files go, and a
  tombstone with a purge report remains. **Before the first start with this
  version, check what is due**:

  ```sh
  docker compose -f deploy/compose.yaml exec pentmax pentmax retention plan
  ```

  `PENTMAX_RETENTION_DRY_RUN=true` makes the server log the engagements that
  are due (`retention: engagement due for purge (dry run, nothing deleted)`)
  instead of purging them. Admins see the same list and the recent purges on
  the Settings page. Align the retention of your backup archives with this
  period: a purge cannot reach an archive (see Backup and restore).
- **Search limit:** each user may search `PENTMAX_SEARCH_RATE_LIMIT` times
  (default 30) per `PENTMAX_SEARCH_RATE_WINDOW` (default 1m). More answer `429` with
  `Retry-After` and a `search rate limit reached` warning in the log. The
  count is kept in memory and starts empty after a restart.
- **Storage quota per engagement:** `PENTMAX_UPLOADS_ENGAGEMENT_QUOTA_BYTES`
  (default 2 GiB, from `max_bytes` up to 1 TiB). It counts files,
  authorization documents, evidence and evidence previews together; an
  upload that would exceed it is refused (`409 quota_exceeded`) before its
  body is read. The quota is per engagement, not for the volume: size the
  volume or bucket for the engagements you keep, and monitor its free space.
- **Memory:** the `pentmax` container has a 1152 MiB limit and
  `GOMEMLIMIT=1024MiB` (1 GiB and 900 MiB before tool imports), so the
  garbage collector works harder before the
  container limit is reached. The bounded peaks that can coincide:
  - two password hashes, 64 MiB each;
  - one image preview of evidence: up to 128 MiB decoded and 64 MiB
    encoded;
  - one report render at a time, which holds its bundle and its output:
    the larger of `PENTMAX_RENDERER_MAX_BUNDLE_BYTES` and
    `PENTMAX_RENDERER_MAX_OUTPUT_BYTES`, plus the output limit (256 MiB
    each by default). A version's PDF and DOCX together stay within the
    output limit. Template previews wait for the same slot,
    so a preview never adds to a render;
  - one tool import: 64 MiB. The uploaded file is read as a
    stream, so `PENTMAX_IMPORTS_MAX_BYTES` does not change this;
  - a 64 MiB baseline.

  `pentmax serve` refuses to start when their sum exceeds `GOMEMLIMIT`.
  Raise `GOMEMLIMIT` and the container limit together, or lower the
  renderer limits.
- **S3-compatible storage:** set `PENTMAX_STORAGE_BACKEND=s3` and the
  `PENTMAX_STORAGE_S3_*` settings (`deploy/config/pentmax.example.yaml`). The
  stack gives `pentmax` no egress, so the object store must be reachable on
  a network you add deliberately. HTTPS is required unless
  `allow_http` is set for a gateway on a private network.
- The server checks the storage at start-up and refuses to start when it
  is not writable (volume) or the bucket is not reachable (S3). Blobs
  without metadata (an interrupted upload, a deleted engagement) are
  removed by an hourly sweep after a grace period of
  `2 × uploads.timeout + 1h`.

### Report templates

Report templates live
in the `pentmax-templates` volume (`/var/lib/pentmax/templates`,
`PENTMAX_REPORTS_TEMPLATES_PATH`), one file per template version, not
encrypted (templates hold no client data). The database holds their
metadata and SHA-256.

- **Upload them on the Report templates page** (admins). Files copied into
  the directory by hand are ignored; leftovers of failed uploads are
  removed at start.
- **Backed up with the database** by `pentmax backup`. A version whose
  file is missing or changed cannot be used; pentmax refuses it instead of
  rendering other content.
- **Limit:** `PENTMAX_REPORTS_TEMPLATE_MAX_BYTES` (default 64 MiB, 1 MiB to
  1 GiB) for the upload and, separately, for the unpacked content.
- The built-in `default` template is installed at every start if it is
  missing.
- Several instances need the same directory (shared storage).
- How to write a template: `docs/reporting/templates.md`.

### DOCX export

Report versions can carry a DOCX next to the PDF,
made by Pandoc 3.14 in the
renderer image (pinned by SHA-256 like Typst).

- `RENDERER_PANDOC` (set in the image) is the Pandoc binary; empty
  disables DOCX (versions asked for with one fail with `unsupported`). The
  renderer check on the System page shows the Pandoc version.
- `RENDERER_PANDOC_MAX_HEAP` (default `512m` in `compose.yaml`) bounds
  Pandoc's heap; a document that needs more fails with `killed`. Pandoc and
  the renderer share the container's 1 GiB.
- A version with a DOCX makes two renderer calls, each within
  `RENDERER_TIMEOUT`.
- **Licence:** Pandoc is GPL-2.0-or-later. The image contains the
  unmodified upstream binary and, in
  `/usr/share/doc/pentmax-renderer/pandoc/`, its license, copyright file
  and the written offer of its source (`SOURCE-OFFER.md`). If you
  distribute a renderer image you built yourself, you take on that offer:
  keep the Pandoc 3.14 source (`pandoc-3.14.tar.gz` from Hackage, SHA-256
  in the offer) available with it.

### Licenses and notices

Pentmax is licensed under the AGPL-3.0-only.
Running it unmodified, as
published, needs nothing from you. If you **modify** Pentmax and let users
reach it over the network, section 13 of the AGPL requires you to offer
those users the source code of your version (for example a link on your
intranet page or in the login banner text).

Every image carries `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES` in
`/usr/share/doc/pentmax/`, `/usr/share/doc/pentmax-renderer/` and
`/usr/share/doc/pentmax-caddy/`; the images have no shell, so copy them out:

```sh
id=$(docker create pentmax:local) && docker cp "$id:/usr/share/doc/pentmax" ./pentmax-doc; docker rm "$id"
```

The distroless base images bring the Debian copyright files of their few
packages in `/usr/share/doc/<package>/copyright`.

### MySQL bootstrap

`mysql/init/` is mounted into `/docker-entrypoint-initdb.d/`. The image runs
the script once, when the data directory is empty. To rotate a password or
apply changed privileges later, re-run it inside the container:

```sh
docker compose -f deploy/compose.yaml exec mysql bash /docker-entrypoint-initdb.d/10-pentmax-users.sh
```

If the database runs on a different host than Pentmax, set
`database.tls: verify` (and `database.tls_ca_file` for a private CA):
pentmax then requires TLS and verifies the server certificate and host
name. `disabled` is acceptable only when MySQL is reachable exclusively over
a private network on the same host, as in the bundled stack.

**Search** uses InnoDB full-text indexes with MySQL's defaults:
words of at least 3 characters (`innodb_ft_min_token_size`) and the
default stopword list. The application drops shorter words and stopwords
itself and reports them as ignored, so keep these server settings at their
defaults; if you change them anyway, rebuild the indexes
(`OPTIMIZE TABLE` with `innodb_optimize_fulltext_only` is not enough;
drop and re-create them, or `ALTER TABLE … FORCE`).

### Hardening

Every container runs as non-root with a read-only root filesystem, no
capabilities, `no-new-privileges`, CPU/memory/PID limits, health checks and
rotated logs. Networks: `edge` (caddy only, internet), `frontend`
(caddy ↔ pentmax, internal) and `backend` (pentmax, migrate ↔ mysql,
internal) — pentmax and MySQL have no internet access. `task compose:verify`
checks all of this on the running stack, and warns (without failing) while
`PENTMAX_INTERNAL_ALLOW` admits every address.

What the operator adds (disk encryption, restricted access, monitoring,
key backups, incident playbooks) is in the
[hardening guide](../docs/security/hardening.md). Not covered: MySQL
tuning and a multi-host deployment.

## Development profile

Only MySQL runs in a container; the application runs on the host
(`task run`, `task dev:web`):

```sh
task dev:db       # mysql-dev on 127.0.0.1:${DEV_DB_PORT:-3306}, secrets in .secrets/
task dev:migrate
```

`mysql-dev` has the same hardening as production and stores its data in the
volume `pentmax-dev-mysql-data`. Early development versions of `task dev:db` started a plain
container named `pentmax-dev-mysql`; remove it once with
`docker rm -f pentmax-dev-mysql` — the volume and its data are reused.
`task dev:db:rm` removes the container and the volume.

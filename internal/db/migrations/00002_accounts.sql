-- User accounts, browser sessions, sign-in throttling, multi-factor
-- authentication, password resets, personal API tokens and the
-- organization settings.
--
-- A second factor (TOTP, WebAuthn security keys, single-use recovery codes)
-- is mandatory for every user. TOTP secrets and WebAuthn credential records
-- are encrypted by the application (mfa.keys) with the row's owner as
-- associated data, so a database copy reveals no secret and a row cannot be
-- moved to another account.

-- +goose Up
CREATE TABLE users (
    id                   BINARY(16)   NOT NULL,
    -- Login identifier. Normalized by the application (trimmed, lower case),
    -- binary collation so that uniqueness is exact and never accent-folded.
    email                VARCHAR(254) NOT NULL COLLATE utf8mb4_bin,
    display_name         VARCHAR(200) NOT NULL,
    -- admin | pentester | client.
    role                 VARCHAR(16)  NOT NULL,
    -- Argon2id hash in PHC string format. NULL: the account cannot sign in
    -- with a password (e.g. created but no password set yet).
    password_hash        VARCHAR(255) NULL,
    password_changed_at  DATETIME(6)  NULL,
    -- Set when an administrator chooses the password (account creation, password
    -- reset by an admin). The next sign-in yields only a partial session that
    -- can do nothing but change the password, because the administrator knows
    -- the current one.
    must_change_password BOOLEAN      NOT NULL DEFAULT FALSE,
    -- Consecutive failed sign-ins since the last success. Drives the
    -- account lockout.
    failed_logins        INT UNSIGNED NOT NULL DEFAULT 0,
    locked_until         DATETIME(6)  NULL,
    last_login_at        DATETIME(6)  NULL,
    -- Deactivated accounts cannot sign in and their sessions are rejected.
    deactivated_at       DATETIME(6)  NULL,
    -- A removed account is anonymized in place: its row stays, because audit
    -- events and authored content reference its ID, but e-mail address, name,
    -- password and second factors are gone. A removed account is always
    -- deactivated.
    removed_at           DATETIME(6)  NULL,
    created_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email (email),
    -- Last-admin protection locks all active admins in id order. The index
    -- keeps that lock to the admin rows instead of a full table scan.
    KEY ix_users_role_active (role, deactivated_at),
    CONSTRAINT ck_users_role CHECK (role IN ('admin', 'pentester', 'client')),
    CONSTRAINT ck_users_email_normalized CHECK (email = LOWER(TRIM(email)) AND email <> ''),
    CONSTRAINT ck_users_removed_deactivated CHECK (removed_at IS NULL OR deactivated_at IS NOT NULL)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE sessions (
    -- SHA-256 of the session token. The token itself exists only in the
    -- user's cookie, so read access to this table does not allow session
    -- hijacking.
    token_hash       BINARY(32)   NOT NULL,
    user_id          BINARY(16)   NOT NULL,
    -- partial: password verified, a further step (MFA) is pending.
    -- full: completely signed in.
    state            VARCHAR(16)  NOT NULL,
    created_at       DATETIME(6)  NOT NULL,
    -- Last time the user proved their identity (sign-in, or
    -- re-authentication for sensitive actions).
    authenticated_at DATETIME(6)  NOT NULL,
    -- When the second factor of this session was verified. A full session
    -- always has one.
    mfa_verified_at  DATETIME(6)  NULL,
    -- Idle timeout is checked against this value.
    last_seen_at     DATETIME(6)  NOT NULL,
    -- Absolute expiry.
    expires_at       DATETIME(6)  NOT NULL,
    client_ip        VARCHAR(45)  NOT NULL,
    user_agent       VARCHAR(255) NOT NULL,
    PRIMARY KEY (token_hash),
    KEY ix_sessions_user (user_id),
    KEY ix_sessions_expires (expires_at),
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_sessions_state CHECK (state IN ('partial', 'full')),
    CONSTRAINT ck_sessions_full_mfa CHECK (state <> 'full' OR mfa_verified_at IS NOT NULL)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Sign-in throttle state for e-mail addresses without an account.
-- Sign-in attempts against unknown addresses do the same database work as
-- attempts against existing accounts (read, count, commit), so that
-- response times do not reveal which accounts exist.
CREATE TABLE signin_unknown_attempts (
    -- HMAC-SHA256 of the normalized address with a random per-process key:
    -- the typed address (sometimes a password in the wrong field) is never
    -- stored, and the value cannot be brute-forced offline.
    email_mac     BINARY(32)   NOT NULL,
    failed_logins INT UNSIGNED NOT NULL,
    locked_until  DATETIME(6)  NULL,
    updated_at    DATETIME(6)  NOT NULL,
    PRIMARY KEY (email_mac),
    KEY ix_signin_unknown_attempts_updated (updated_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- One confirmed TOTP authenticator per user.
CREATE TABLE mfa_totp (
    user_id       BINARY(16)      NOT NULL,
    -- Fingerprint of the mfa.keys key that sealed the secret.
    key_id        CHAR(16)        NOT NULL,
    -- AES-256-GCM: nonce, 20-byte secret, tag.
    secret_sealed VARBINARY(48)   NOT NULL,
    -- Highest accepted time step: a code is accepted only for a later step,
    -- so every code works once (replay protection).
    last_step     BIGINT UNSIGNED NOT NULL DEFAULT 0,
    created_at    DATETIME(6)     NOT NULL,
    last_used_at  DATETIME(6)     NULL,
    PRIMARY KEY (user_id),
    KEY ix_mfa_totp_key (key_id),
    CONSTRAINT fk_mfa_totp_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_mfa_totp_secret CHECK (LENGTH(secret_sealed) = 48),
    CONSTRAINT ck_mfa_totp_key_id CHECK (REGEXP_LIKE(key_id, '^[0-9a-f]{16}$', 'c'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A TOTP secret shown to the user but not yet confirmed with a code. It
-- replaces the confirmed one only when a code of it is entered.
CREATE TABLE mfa_totp_enrolments (
    user_id       BINARY(16)    NOT NULL,
    key_id        CHAR(16)      NOT NULL,
    secret_sealed VARBINARY(48) NOT NULL,
    expires_at    DATETIME(6)   NOT NULL,
    PRIMARY KEY (user_id),
    KEY ix_mfa_totp_enrolments_key (key_id),
    CONSTRAINT fk_mfa_totp_enrolments_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_mfa_totp_enrolments_secret CHECK (LENGTH(secret_sealed) = 48),
    CONSTRAINT ck_mfa_totp_enrolments_key_id CHECK (REGEXP_LIKE(key_id, '^[0-9a-f]{16}$', 'c'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Registered WebAuthn security keys and passkeys (second factor only).
CREATE TABLE webauthn_credentials (
    id            BINARY(16)      NOT NULL,
    user_id       BINARY(16)      NOT NULL,
    -- The authenticator's credential ID, needed in clear to look a
    -- credential up. Unique across all users.
    credential_id VARBINARY(1023) NOT NULL,
    -- Chosen by the user, shown in the account's security settings.
    name          VARCHAR(64)     NOT NULL,
    key_id        CHAR(16)        NOT NULL,
    -- The sealed credential record (public key, sign counter, flags).
    record_sealed VARBINARY(4096) NOT NULL,
    created_at    DATETIME(6)     NOT NULL,
    last_used_at  DATETIME(6)     NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_webauthn_credentials_credential (credential_id),
    KEY ix_webauthn_credentials_user (user_id),
    KEY ix_webauthn_credentials_key (key_id),
    CONSTRAINT fk_webauthn_credentials_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_webauthn_credentials_credential CHECK (LENGTH(credential_id) BETWEEN 16 AND 1023),
    CONSTRAINT ck_webauthn_credentials_name CHECK (name <> ''),
    CONSTRAINT ck_webauthn_credentials_key_id CHECK (REGEXP_LIKE(key_id, '^[0-9a-f]{16}$', 'c'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The pending WebAuthn ceremony of a session (challenge and options), one
-- at a time, consumed by its completion.
CREATE TABLE webauthn_challenges (
    token_hash BINARY(32)      NOT NULL,
    -- registration | assertion
    ceremony   VARCHAR(16)     NOT NULL,
    data       VARBINARY(8192) NOT NULL,
    expires_at DATETIME(6)     NOT NULL,
    PRIMARY KEY (token_hash),
    KEY ix_webauthn_challenges_expires (expires_at),
    CONSTRAINT fk_webauthn_challenges_session FOREIGN KEY (token_hash) REFERENCES sessions (token_hash) ON DELETE CASCADE,
    CONSTRAINT ck_webauthn_challenges_ceremony CHECK (ceremony IN ('registration', 'assertion'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Single-use recovery codes: only a domain-separated SHA-256 of each 80-bit
-- code is stored. A used code is deleted.
CREATE TABLE mfa_recovery_codes (
    user_id    BINARY(16)  NOT NULL,
    code_hash  BINARY(32)  NOT NULL,
    created_at DATETIME(6) NOT NULL,
    PRIMARY KEY (user_id, code_hash),
    CONSTRAINT fk_mfa_recovery_codes_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Self-service password reset: at most one pending reset per account.
-- The link's token exists only in the e-mail; the database keeps its
-- SHA-256. A reset is used up by its use, replaced by a new request,
-- dropped when the account is deactivated or removed, and deleted once
-- expired.
CREATE TABLE password_resets (
    user_id    BINARY(16)  NOT NULL,
    token_hash BINARY(32)  NOT NULL,
    -- The surface the account belongs to when the link was sent: the link
    -- works only on that surface's reset page.
    surface    VARCHAR(16) NOT NULL,
    -- When the link was made: a new request for the account within a few
    -- minutes is ignored, so that nobody can flood a mailbox.
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_password_resets_token (token_hash),
    KEY ix_password_resets_expires (expires_at),
    CONSTRAINT fk_password_resets_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_password_resets_token CHECK (LENGTH(token_hash) = 32),
    CONSTRAINT ck_password_resets_surface CHECK (surface IN ('internal', 'portal')),
    CONSTRAINT ck_password_resets_expiry CHECK (expires_at > created_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Personal API tokens: scoped, expiring credentials of internal users for
-- scripts and the pentmax-cli client. Like sessions, only the SHA-256 of a
-- token is stored; the token itself is shown once when it is created.
CREATE TABLE api_tokens (
    id           BINARY(16)   NOT NULL,
    user_id      BINARY(16)   NOT NULL,
    -- SHA-256 of the token. A token has 256 random bits, so a fast hash is
    -- enough: read access to this table does not reveal usable tokens.
    token_hash   BINARY(32)   NOT NULL,
    -- The owner's label ("CI upload"), plain text.
    name         VARCHAR(100) NOT NULL,
    -- read: engagements, scope items, findings and evidence metadata.
    -- write: also creating and changing draft findings, uploading evidence.
    scope        VARCHAR(8)   NOT NULL,
    created_at   DATETIME(6)  NOT NULL,
    -- Every token expires (tokens.max_lifetime). Revocation deletes the row.
    expires_at   DATETIME(6)  NOT NULL,
    -- Updated at most once a minute. No client address is kept.
    last_used_at DATETIME(6)  NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_api_tokens_hash (token_hash),
    KEY ix_api_tokens_user (user_id, expires_at),
    KEY ix_api_tokens_expiry (expires_at),
    CONSTRAINT fk_api_tokens_user FOREIGN KEY (user_id) REFERENCES users (id),
    CONSTRAINT ck_api_tokens_scope CHECK (scope IN ('read', 'write')),
    CONSTRAINT ck_api_tokens_name CHECK (name <> ''),
    CONSTRAINT ck_api_tokens_expiry CHECK (expires_at > created_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Settings an admin changes at run time. One row, created
-- here. Every change is audited and takes If-Match like any other object.
CREATE TABLE organization_settings (
    id              TINYINT UNSIGNED NOT NULL,
    -- review.required: a finding becomes final only through
    -- the approval of a user who never changed its content.
    review_required BOOLEAN          NOT NULL DEFAULT FALSE,
    updated_by      BINARY(16)       NULL,
    version         INT UNSIGNED     NOT NULL DEFAULT 1,
    updated_at      DATETIME(6)      NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    CONSTRAINT fk_organization_settings_updated_by FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT ck_organization_settings_singleton CHECK (id = 1)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

INSERT INTO organization_settings (id) VALUES (1);

-- +goose Down
DROP TABLE organization_settings;
DROP TABLE api_tokens;
DROP TABLE password_resets;
DROP TABLE mfa_recovery_codes;
DROP TABLE webauthn_challenges;
DROP TABLE webauthn_credentials;
DROP TABLE mfa_totp_enrolments;
DROP TABLE mfa_totp;
DROP TABLE signin_unknown_attempts;
DROP TABLE sessions;
DROP TABLE users;

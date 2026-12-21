-- Clients and their contacts, portal invitations, engagements and their
-- assignments, scope, rules of engagement (authorization, testing windows,
-- emergency contacts), scoping questionnaires and the credential vault.

-- +goose Up
-- A client is an organization Pentmax tests for: a record, never a login.
CREATE TABLE clients (
    id         BINARY(16)   NOT NULL,
    -- Not unique on purpose: a uniqueness error would tell a caller who cannot
    -- see a client that it exists.
    name       VARCHAR(200) NOT NULL,
    -- Plain text, at most 10 000 characters (enforced by the application).
    notes      TEXT         NOT NULL,
    -- Optimistic concurrency: incremented by every update, sent
    -- to clients as the ETag.
    version    INT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_clients_name (name),
    FULLTEXT KEY ft_clients (name),
    CONSTRAINT ck_clients_name CHECK (name <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A contact is a person at a client. A contact may be linked to one portal
-- account (users.role = 'client'); that link is how a portal user belongs
-- to a client. Links are created by portal invitations.
CREATE TABLE client_contacts (
    id         BINARY(16)   NOT NULL,
    client_id  BINARY(16)   NOT NULL,
    -- Names repeat in real life, so they are not unique.
    name       VARCHAR(200) NOT NULL,
    title      VARCHAR(200) NOT NULL DEFAULT '',
    -- Optional. Normalized like users.email (trimmed, lower case) and unique
    -- across all contacts: one address is one person at one client. NULL for
    -- contacts without an address (a UNIQUE index allows several NULLs).
    email      VARCHAR(254) NULL COLLATE utf8mb4_bin,
    phone      VARCHAR(50)  NOT NULL DEFAULT '',
    notes      TEXT         NOT NULL,
    -- The portal account of this person, if invited. RESTRICT: an
    -- account cannot disappear underneath its link.
    user_id    BINARY(16)   NULL,
    version    INT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_client_contacts_email (email),
    UNIQUE KEY uq_client_contacts_user (user_id),
    KEY ix_client_contacts_client (client_id, name),
    CONSTRAINT fk_client_contacts_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE,
    CONSTRAINT fk_client_contacts_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_client_contacts_name CHECK (name <> ''),
    CONSTRAINT ck_client_contacts_email_normalized CHECK (email IS NULL OR (email = LOWER(TRIM(email)) AND email <> ''))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- An invitation of a client contact to the portal. At most one per contact:
-- a new invitation replaces the previous one. The token exists only in the
-- link handed to the invitee, the table keeps its SHA-256. Accepting it
-- deletes the row in the transaction that creates the account, so a link
-- works once.
CREATE TABLE portal_invitations (
    contact_id BINARY(16)   NOT NULL,
    token_hash BINARY(32)   NOT NULL,
    -- The address the invitation was made for. Accepting it requires the
    -- contact to still have it.
    email      VARCHAR(254) NOT NULL COLLATE utf8mb4_bin,
    created_by BINARY(16)   NOT NULL,
    created_at DATETIME(6)  NOT NULL,
    expires_at DATETIME(6)  NOT NULL,
    PRIMARY KEY (contact_id),
    UNIQUE KEY uq_portal_invitations_token (token_hash),
    KEY ix_portal_invitations_expires (expires_at),
    CONSTRAINT fk_portal_invitations_contact FOREIGN KEY (contact_id) REFERENCES client_contacts (id) ON DELETE CASCADE,
    CONSTRAINT fk_portal_invitations_creator FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_portal_invitations_token CHECK (LENGTH(token_hash) = 32),
    CONSTRAINT ck_portal_invitations_expiry CHECK (expires_at > created_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- An engagement: one penetration test for a client. Engagement-bound
-- tables hang off it, and every query over them uses the internal query
-- scope.
CREATE TABLE engagements (
    id                 BINARY(16)   NOT NULL,
    -- NULL only for a purged engagement whose client was deleted: a
    -- tombstone keeps a snapshot of the client's name, so the client can be
    -- deleted once only tombstones refer to it (SET NULL). The application refuses to delete a
    -- client with engagements that are not purged, under the client's lock.
    client_id          BINARY(16)   NULL,
    -- Tombstone: set by the purge only.
    client_name        VARCHAR(200) NULL,
    -- Not unique, like client names.
    name               VARCHAR(200) NOT NULL,
    -- Plain text, at most 10 000 characters (enforced by the application).
    description        TEXT         NOT NULL,
    -- BCP 47 tag of the report language, from the supported list.
    report_locale      VARCHAR(35)  NOT NULL DEFAULT 'en',
    -- draft, scoping, ready, testing, reporting, delivered, remediation,
    -- retest, closed, cancelled or purged. A new engagement starts as a
    -- draft.
    state              VARCHAR(16)  NOT NULL DEFAULT 'draft',
    state_changed_at   DATETIME(6)  NULL,
    -- Informational, always one of the assigned users (enforced
    -- by the application, which assigns a new owner).
    owner_id           BINARY(16)   NOT NULL,
    -- Optimistic concurrency.
    version            INT UNSIGNED NOT NULL DEFAULT 1,
    created_at         DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at         DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    purged_at          DATETIME(6)  NULL,
    purged_by          BINARY(16)   NULL,
    -- The report of the purge: counts and the file removal outcome only,
    -- never names or content.
    purge_report       JSON         NULL,
    -- The last number given to a report version of the engagement: numbers are
    -- never reused, so a deleted version's number (which a downloaded PDF
    -- shows) stays its own. Counted here because the versions can be deleted.
    last_report_number INT UNSIGNED NOT NULL DEFAULT 0,
    -- Retest numbers per engagement are never reused, like report numbers.
    last_retest_number INT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY ix_engagements_client (client_id),
    KEY ix_engagements_owner (owner_id),
    KEY ix_engagements_name (name),
    KEY ix_engagements_state (state),
    -- Full-text indexes of the search, with the built-in parser.
    -- InnoDB adds one full-text index per statement.
    FULLTEXT KEY ft_engagements (name, description),
    KEY ix_engagements_retention (state, state_changed_at),
    CONSTRAINT fk_engagements_owner FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT ck_engagements_name CHECK (name <> ''),
    CONSTRAINT fk_engagements_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE SET NULL,
    CONSTRAINT fk_engagements_purged_by FOREIGN KEY (purged_by) REFERENCES users (id),
    CONSTRAINT ck_engagements_state CHECK (state IN ('draft', 'scoping', 'ready', 'testing', 'reporting',
        'delivered', 'remediation', 'retest', 'closed', 'cancelled', 'purged')),
    -- A tombstone has a purge time, a client name and a purge report,
    -- nothing else has.
    -- (client_id and purged_by have referential actions, so MySQL allows no
    -- CHECK on them: "client_id is set unless purged" is the application's.)
    CONSTRAINT ck_engagements_tombstone CHECK ((state = 'purged') = (purged_at IS NOT NULL)
        AND (state = 'purged') = (client_name IS NOT NULL)
        AND (state = 'purged') = (purge_report IS NOT NULL))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Who works on an engagement. Pentesters see exactly the engagements they
-- are assigned to; admins see all, an assignment of an
-- admin is informational.
CREATE TABLE engagement_assignments (
    engagement_id BINARY(16)  NOT NULL,
    user_id       BINARY(16)  NOT NULL,
    created_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (engagement_id, user_id),
    -- The scope predicate looks assignments up by user.
    KEY ix_engagement_assignments_user (user_id, engagement_id),
    CONSTRAINT fk_engagement_assignments_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_engagement_assignments_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Scope items of an engagement: the targets the client
-- authorized (in scope) or explicitly excluded (out of scope). Scope items
-- are engagement-bound: every query takes the internal query scope.
CREATE TABLE scope_items (
    id            BINARY(16)    NOT NULL,
    engagement_id BINARY(16)    NOT NULL,
    -- The API calls this "type" (domain, ip, cidr, ip_range, url, ...).
    kind          VARCHAR(20)   NOT NULL,
    -- The normalized value, e.g. 10.0.0.0/24 or *.example.com.
    -- The API calls this "value".
    target        VARCHAR(2048) NOT NULL,
    -- Normalized port list, e.g. 80,443,8000-8100. Empty means all ports.
    ports         VARCHAR(600)  NOT NULL DEFAULT '',
    in_scope      BOOLEAN       NOT NULL,
    notes         TEXT          NOT NULL,
    -- SHA-256 over kind, target and ports. A target appears once per
    -- engagement, either in or out of scope.
    target_key    BINARY(32)    NOT NULL,
    -- Optimistic concurrency.
    version       INT UNSIGNED  NOT NULL DEFAULT 1,
    created_at    DATETIME(6)   NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6)   NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_scope_items_target (engagement_id, target_key),
    CONSTRAINT fk_scope_items_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT ck_scope_items_kind CHECK (kind IN ('domain', 'ip', 'cidr', 'ip_range', 'url', 'api', 'mobile_app', 'cloud_account', 'other')),
    CONSTRAINT ck_scope_items_target CHECK (target <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- The client's authorization to test. Rules-of-engagement times are UTC
-- instants. They are evidence, so they are stored as given (to the
-- second), never derived.
CREATE TABLE testing_authorizations (
    id            BINARY(16)   NOT NULL,
    engagement_id BINARY(16)   NOT NULL,
    -- The API calls this "type": signed_document, email, verbal or other.
    -- Any type satisfies the precondition of testing.
    kind          VARCHAR(20)  NOT NULL,
    -- Who granted it, as the client named them (person and role).
    granted_by    VARCHAR(200) NOT NULL,
    granted_at    DATETIME(6)  NOT NULL,
    -- Optional validity period, open on either side when NULL.
    valid_from    DATETIME(6)  NULL,
    valid_until   DATETIME(6)  NULL,
    -- What was agreed (e.g. the scope of a verbal agreement), plain text.
    notes         TEXT         NOT NULL,
    -- The user who recorded it.
    recorded_by   BINARY(16)   NOT NULL,
    -- Optimistic concurrency.
    version       INT UNSIGNED NOT NULL DEFAULT 1,
    created_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_testing_authorizations_engagement (engagement_id, granted_at),
    CONSTRAINT fk_testing_authorizations_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_testing_authorizations_recorder FOREIGN KEY (recorded_by) REFERENCES users (id),
    CONSTRAINT ck_testing_authorizations_kind CHECK (kind IN ('signed_document', 'email', 'verbal', 'other')),
    CONSTRAINT ck_testing_authorizations_granted_by CHECK (granted_by <> ''),
    CONSTRAINT ck_testing_authorizations_validity CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_until > valid_from)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- When testing is agreed to happen.
CREATE TABLE testing_windows (
    id            BINARY(16)   NOT NULL,
    engagement_id BINARY(16)   NOT NULL,
    starts_at     DATETIME(6)  NOT NULL,
    ends_at       DATETIME(6)  NOT NULL,
    notes         TEXT         NOT NULL,
    version       INT UNSIGNED NOT NULL DEFAULT 1,
    created_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_testing_windows_engagement (engagement_id, starts_at),
    CONSTRAINT fk_testing_windows_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT ck_testing_windows_order CHECK (ends_at > starts_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Whom to call when testing causes trouble, on either side. Own records,
-- not links to client contacts: they may be the tester's colleagues or a
-- provider's on-call desk, and they are deleted with the engagement.
CREATE TABLE emergency_contacts (
    id            BINARY(16)   NOT NULL,
    engagement_id BINARY(16)   NOT NULL,
    name          VARCHAR(200) NOT NULL,
    -- Free text, e.g. "Client SOC on call".
    role          VARCHAR(200) NOT NULL,
    phone         VARCHAR(50)  NOT NULL,
    -- Normalized (lower case), empty when unknown.
    email         VARCHAR(254) NOT NULL,
    notes         TEXT         NOT NULL,
    version       INT UNSIGNED NOT NULL DEFAULT 1,
    created_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY ix_emergency_contacts_engagement (engagement_id, name),
    CONSTRAINT fk_emergency_contacts_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT ck_emergency_contacts_name CHECK (name <> ''),
    -- A contact nobody can reach is no emergency contact.
    CONSTRAINT ck_emergency_contacts_reachable CHECK (phone <> '' OR email <> '')
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A questionnaire template: a JSON Schema 2020-12 document in the subset
-- that questionnaire.ParseTemplate accepts. Kept as text, not as a JSON
-- column: MySQL's JSON type reorders object keys, and the order of the
-- properties is the order of the questions.
CREATE TABLE questionnaire_templates (
    id             BINARY(16)        NOT NULL,
    title          VARCHAR(200)      NOT NULL,
    schema_text    MEDIUMTEXT        NOT NULL,
    question_count SMALLINT UNSIGNED NOT NULL,
    version        INT UNSIGNED      NOT NULL DEFAULT 1,
    created_by     BINARY(16)        NOT NULL,
    created_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uq_questionnaire_templates_title (title),
    CONSTRAINT fk_questionnaire_templates_creator FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_questionnaire_templates_size CHECK (LENGTH(schema_text) <= 65536)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- A questionnaire sent to the client of an engagement. It keeps a snapshot
-- of the template's schema, so later template changes do not affect it.
-- While it is open, the client fills it in. Once submitted, it is locked:
-- the team reads it and may convert answers into scope items, or return it
-- with a reason.
CREATE TABLE questionnaires (
    id            BINARY(16)                 NOT NULL,
    engagement_id BINARY(16)                 NOT NULL,
    -- The template it was sent from, for information. It is cleared when the
    -- template is deleted: the snapshot is what counts.
    template_id   BINARY(16)                 NULL,
    title         VARCHAR(200)               NOT NULL,
    schema_text   MEDIUMTEXT                 NOT NULL,
    -- The answers as a JSON object, validated against the snapshot. Text,
    -- like the schema, so that what was validated is what is stored.
    answers       MEDIUMTEXT                 NOT NULL,
    state         ENUM ('open', 'submitted') NOT NULL DEFAULT 'open',
    return_reason VARCHAR(2000)              NULL,
    sent_by       BINARY(16)                 NOT NULL,
    sent_at       DATETIME(6)                NOT NULL,
    answered_at   DATETIME(6)                NULL,
    submitted_by  BINARY(16)                 NULL,
    submitted_at  DATETIME(6)                NULL,
    converted_by  BINARY(16)                 NULL,
    converted_at  DATETIME(6)                NULL,
    version       INT UNSIGNED               NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    KEY ix_questionnaires_engagement (engagement_id, sent_at),
    CONSTRAINT fk_questionnaires_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_questionnaires_template FOREIGN KEY (template_id) REFERENCES questionnaire_templates (id) ON DELETE SET NULL,
    CONSTRAINT fk_questionnaires_sender FOREIGN KEY (sent_by) REFERENCES users (id),
    CONSTRAINT fk_questionnaires_submitter FOREIGN KEY (submitted_by) REFERENCES users (id),
    CONSTRAINT fk_questionnaires_converter FOREIGN KEY (converted_by) REFERENCES users (id),
    CONSTRAINT ck_questionnaires_size CHECK (LENGTH(schema_text) <= 65536 AND LENGTH(answers) <= 262144),
    CONSTRAINT ck_questionnaires_submitted CHECK (state = 'open' OR (submitted_at IS NOT NULL AND submitted_by IS NOT NULL)),
    CONSTRAINT ck_questionnaires_converted CHECK (converted_at IS NULL OR submitted_at IS NOT NULL)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- Credential vault: test credentials of an engagement, given by the client
-- in the portal or recorded by the team. The secret of an entry is sealed
-- by the application with a data key of its own (AES-256-GCM), and the
-- data key is wrapped by the vault.keys key ring. Both are bound to the
-- entry and its engagement as associated data, so a database copy reveals
-- no secret and a sealed value cannot be moved to another row. Shredding
-- deletes the sealed value and the wrapped key and keeps the description
-- of the entry.
CREATE TABLE vault_entries (
    id               BINARY(16)                                                      NOT NULL,
    engagement_id    BINARY(16)                                                      NOT NULL,
    -- What the entry is, for people. Not secret: shown in lists.
    label            VARCHAR(200)                                                    NOT NULL,
    kind             ENUM ('password', 'api_key', 'ssh_key', 'certificate', 'other') NOT NULL,
    username         VARCHAR(320)                                                    NOT NULL DEFAULT '',
    target           VARCHAR(2048)                                                   NOT NULL DEFAULT '',
    notes            VARCHAR(2000)                                                   NOT NULL DEFAULT '',
    -- After this time the maintenance loop shreds the secret.
    expires_at       DATETIME(6)                                                     NULL,
    -- nonce, ciphertext and tag of the secret under the entry's data key.
    secret_sealed    BLOB                                                            NULL,
    -- nonce, the 32-byte data key and tag under the vault key key_id.
    wrapped_key      VARBINARY(60)                                                   NULL,
    key_id           CHAR(16)                                                        NULL,
    secret_set_at    DATETIME(6)                                                     NULL,
    shredded_at      DATETIME(6)                                                     NULL,
    shred_reason     ENUM ('engagement_closed', 'expired')                           NULL,
    created_via      ENUM ('portal', 'internal')                                     NOT NULL,
    created_by       BINARY(16)                                                      NOT NULL,
    created_at       DATETIME(6)                                                     NOT NULL,
    updated_by       BINARY(16)                                                      NOT NULL,
    updated_at       DATETIME(6)                                                     NOT NULL,
    last_revealed_by BINARY(16)                                                      NULL,
    last_revealed_at DATETIME(6)                                                     NULL,
    version          INT UNSIGNED                                                    NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    KEY ix_vault_entries_engagement (engagement_id, created_at),
    KEY ix_vault_entries_expiry (expires_at),
    KEY ix_vault_entries_key (key_id),
    CONSTRAINT fk_vault_entries_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE,
    CONSTRAINT fk_vault_entries_creator FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT fk_vault_entries_updater FOREIGN KEY (updated_by) REFERENCES users (id),
    CONSTRAINT fk_vault_entries_revealer FOREIGN KEY (last_revealed_by) REFERENCES users (id),
    -- A secret is either complete or shredded, never half of each.
    CONSTRAINT ck_vault_entries_sealed CHECK (
        (shredded_at IS NULL AND shred_reason IS NULL AND secret_sealed IS NOT NULL AND wrapped_key IS NOT NULL
            AND key_id IS NOT NULL AND secret_set_at IS NOT NULL)
        OR (shredded_at IS NOT NULL AND shred_reason IS NOT NULL AND secret_sealed IS NULL AND wrapped_key IS NULL
            AND key_id IS NULL AND secret_set_at IS NULL)),
    CONSTRAINT ck_vault_entries_size CHECK (secret_sealed IS NULL OR LENGTH(secret_sealed) <= 16412),
    CONSTRAINT ck_vault_entries_wrapped CHECK (wrapped_key IS NULL OR LENGTH(wrapped_key) = 60),
    CONSTRAINT ck_vault_entries_key_id CHECK (key_id IS NULL OR REGEXP_LIKE(key_id, '^[0-9a-f]{16}$', 'c'))
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE vault_entries;
DROP TABLE questionnaires;
DROP TABLE questionnaire_templates;
DROP TABLE emergency_contacts;
DROP TABLE testing_windows;
DROP TABLE testing_authorizations;
DROP TABLE scope_items;
DROP TABLE engagement_assignments;
DROP TABLE engagements;
DROP TABLE portal_invitations;
DROP TABLE client_contacts;
DROP TABLE clients;

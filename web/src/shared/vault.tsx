// The credential vault form and texts, shared by both applications. Only generic code: the API types stay in each application.
// The secret is typed into a password field with autocomplete
// off and is never shown again by the form.
import { useState, type SyntheticEvent } from "react";
import type { Problem } from "./problem";
import { inputClass, labelClass, primaryButton, secondaryButton } from "./ui";

const vaultKinds = ["password", "api_key", "ssh_key", "certificate", "other"] as const;
type VaultKind = (typeof vaultKinds)[number];

const vaultKindLabels: Record<VaultKind, string> = {
  password: "Password",
  api_key: "API key or token",
  ssh_key: "SSH key",
  certificate: "Certificate",
  other: "Other",
};

/** Limits of api/*.openapi.yaml. */
const vaultLimits = { label: 200, username: 320, target: 2048, notes: 2000, secret: 16384 } as const;

/** The description of an entry as both APIs return it. */
interface VaultEntryView {
  readonly id: string;
  readonly label: string;
  readonly kind: string;
  readonly username: string;
  readonly target: string;
  readonly notes: string;
  readonly expires_at?: string;
  readonly secret_set_at?: string;
  readonly shredded_at?: string;
  readonly shred_reason?: string;
  readonly created_via: string;
  readonly created_at: string;
  readonly version: number;
}

/** A new or changed entry as both APIs take it. */
export interface VaultInput {
  label: string;
  kind: VaultKind;
  username: string;
  target: string;
  notes: string;
  expires_at?: string;
  secret?: string;
}

function isVaultKind(s: string): s is VaultKind {
  return (vaultKinds as readonly string[]).includes(s);
}

export function kindLabel(kind: string): string {
  return isVaultKind(kind) ? vaultKindLabels[kind] : kind;
}

function formatTime(s: string | undefined): string {
  return s === undefined ? "" : new Date(s).toLocaleString();
}

/** The state of an entry's secret, for people. */
export function secretStateText(e: VaultEntryView): string {
  if (e.shredded_at !== undefined) {
    return e.shred_reason === "expired"
      ? `Secret deleted at its expiry (${formatTime(e.shredded_at)})`
      : `Secret deleted when the engagement ended (${formatTime(e.shredded_at)})`;
  }
  return e.expires_at === undefined ? "Stored until the engagement ends" : `Stored until ${formatTime(e.expires_at)}`;
}

const fieldNames: Record<string, string> = {
  label: "Name",
  kind: "Type",
  username: "Username",
  target: "Where it is used",
  notes: "Notes",
  expires_at: "Delete after",
  secret: "Secret",
};

const reasonTexts: Record<string, string> = {
  required: "is required",
  invalid: "contains characters that are not allowed",
  too_long: "is too long",
  in_the_past: "must be in the future",
  too_late: "must be at most 180 days from now",
};

/** The message for a refused vault request. Never repeats the request. */
export function vaultErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field": {
      const name = fieldNames[p.field ?? ""] ?? "A field";
      const reason = reasonTexts[p.reason ?? ""] ?? "is not valid";
      return `${name} ${reason}.`;
    }
    case "too_many_vault_entries":
      return "This engagement has the maximum number of credentials (100). Delete one first.";
    case "engagement_state":
      return "Credentials can be added and changed only before and during testing or a retest.";
    case "team_entry":
      return "The testing team recorded this credential; it cannot be changed here.";
    case "rate_limited":
      return "Too many changes in a short time. Wait a moment and try again.";
    case "vault_shredded":
      return "The secret was deleted. Ask the client for a new one.";
    case "version_mismatch":
      return "The credential was changed in the meantime. The list was reloaded; please try again.";
    case undefined:
    default:
      if (p.status === 404) {
        return "The credential no longer exists.";
      }
      if (p.status === 403) {
        return "You are not allowed to do this.";
      }
      return "The request failed. Please try again later.";
  }
}

/** A datetime-local value (local time) as an RFC 3339 instant. */
function toInstant(local: string): string | undefined {
  if (local === "") {
    return undefined;
  }
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

function toLocal(instant: string | undefined): string {
  if (instant === undefined) {
    return "";
  }
  const d = new Date(instant);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${String(d.getFullYear())}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/**
 * VaultForm adds an entry (initial undefined: the secret is required) or
 * changes one (an empty secret keeps the stored one).
 */
export function VaultForm({
  initial,
  onSubmit,
  onCancel,
}: {
  readonly initial?: VaultEntryView;
  readonly onSubmit: (input: VaultInput) => Promise<boolean>;
  readonly onCancel: () => void;
}) {
  const [label, setLabel] = useState(initial?.label ?? "");
  const [kind, setKind] = useState<VaultKind>(() =>
    initial !== undefined && isVaultKind(initial.kind) ? initial.kind : "password",
  );
  const [username, setUsername] = useState(initial?.username ?? "");
  const [target, setTarget] = useState(initial?.target ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [expires, setExpires] = useState(() => toLocal(initial?.expires_at));
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const creating = initial === undefined;

  async function submit(event: SyntheticEvent) {
    event.preventDefault();
    setBusy(true);
    const input: VaultInput = { label, kind, username, target, notes };
    const at = toInstant(expires);
    if (at !== undefined) {
      input.expires_at = at;
    }
    if (secret !== "") {
      input.secret = secret;
    }
    const done = await onSubmit(input);
    setBusy(false);
    if (done) {
      setSecret("");
    }
  }

  const id = initial?.id ?? "new";
  return (
    <form
      className="space-y-3 rounded-md border border-line p-4"
      aria-label={creating ? "New credential" : `Change ${initial.label}`}
      onSubmit={(e) => void submit(e)}
    >
      <p className="text-sm text-ink-muted">
        Only the secret is encrypted. The other fields are a description that the client and the testing team see:
        do not put secrets into them.
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={labelClass}>
          Name
          <input
            className={inputClass}
            required
            maxLength={vaultLimits.label}
            value={label}
            onChange={(e) => {
              setLabel(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Type
          <select
            className={inputClass}
            value={kind}
            onChange={(e) => {
              if (isVaultKind(e.target.value)) {
                setKind(e.target.value);
              }
            }}
          >
            {vaultKinds.map((k) => (
              <option key={k} value={k}>
                {vaultKindLabels[k]}
              </option>
            ))}
          </select>
        </label>
        <label className={labelClass}>
          Username
          <input
            className={inputClass}
            autoComplete="off"
            maxLength={vaultLimits.username}
            value={username}
            onChange={(e) => {
              setUsername(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Where it is used
          <input
            className={inputClass}
            placeholder="https://app.example.com/ or a host name"
            maxLength={vaultLimits.target}
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
            }}
          />
        </label>
      </div>
      <label className={labelClass}>
        {creating ? "Secret" : "New secret (leave empty to keep the stored one)"}
        {kind === "ssh_key" || kind === "certificate" ? (
          <textarea
            id={`vault-secret-${id}`}
            className={`${inputClass} font-mono`}
            rows={6}
            required={creating}
            spellCheck={false}
            autoComplete="off"
            maxLength={vaultLimits.secret}
            value={secret}
            onChange={(e) => {
              setSecret(e.target.value);
            }}
          />
        ) : (
          <input
            id={`vault-secret-${id}`}
            className={inputClass}
            type="password"
            required={creating}
            autoComplete="new-password"
            maxLength={vaultLimits.secret}
            value={secret}
            onChange={(e) => {
              setSecret(e.target.value);
            }}
          />
        )}
      </label>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={labelClass}>
          Notes
          <textarea
            className={inputClass}
            rows={2}
            maxLength={vaultLimits.notes}
            value={notes}
            onChange={(e) => {
              setNotes(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Delete after (optional, at most 180 days)
          <input
            className={inputClass}
            type="datetime-local"
            value={expires}
            onChange={(e) => {
              setExpires(e.target.value);
            }}
          />
        </label>
      </div>
      <div className="flex gap-2">
        <button type="submit" className={primaryButton} disabled={busy}>
          {creating ? "Store credential" : "Save changes"}
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

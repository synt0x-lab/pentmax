// The rules of engagement: the client's authorizations to
// test (with documents), the agreed testing windows and the emergency
// contacts. Everyone who sees the engagement (admins, its team) may record
// them; the server enforces that through the query scope. Times are stored
// in UTC and shown and entered in the browser's time zone.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type ReactNode, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, apiBaseUrl, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import {
  api,
  type Authorization,
  type AuthorizationInput,
  type AuthorizationType,
  type EmergencyContact,
  type EmergencyContactInput,
  type EngagementFile,
  type TestingWindow,
  type TestingWindowInput,
} from "./api/client";
import { fileErrorMessage, formatSize, problemOf, uploadTo } from "./files";

const keys = {
  authorizations: (id: string) => ["engagements", id, "authorizations"] as const,
  windows: (id: string) => ["engagements", id, "testing-windows"] as const,
  contacts: (id: string) => ["engagements", id, "emergency-contacts"] as const,
};

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

/** Field limits of the API (api/internal.openapi.yaml). */
const limits = {
  grantedBy: 200,
  authorizationNotes: 10000,
  windowNotes: 2000,
  name: 200,
  role: 200,
  phone: 50,
  email: 254,
  contactNotes: 2000,
} as const;

const authorizationTypes: readonly { value: AuthorizationType; label: string }[] = [
  { value: "signed_document", label: "Signed document" },
  { value: "email", label: "E-mail" },
  { value: "verbal", label: "Verbal agreement" },
  { value: "other", label: "Other" },
];

const typeLabel = (t: AuthorizationType) => authorizationTypes.find((x) => x.value === t)?.label ?? t;

// Times.

/** The browser's time zone, shown next to every time input. */
const timeZone = (): string => Intl.DateTimeFormat().resolvedOptions().timeZone;

const pad = (n: number) => String(n).padStart(2, "0");

/** An ISO instant as the value of a datetime-local input (local time). */
export function toLocalInput(iso: string | undefined): string {
  if (iso === undefined) {
    return "";
  }
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return "";
  }
  return `${String(d.getFullYear())}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The value of a datetime-local input (local time) as an ISO instant; undefined when empty or invalid. */
export function fromLocalInput(value: string): string | undefined {
  if (value.trim() === "") {
    return undefined;
  }
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function formatTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Where an authorization's validity stands now. */
export function validityState(a: Pick<Authorization, "valid_from" | "valid_until">, now: Date): "valid" | "not_yet" | "expired" {
  if (a.valid_from !== undefined && now < new Date(a.valid_from)) {
    return "not_yet";
  }
  if (a.valid_until !== undefined && now >= new Date(a.valid_until)) {
    return "expired";
  }
  return "valid";
}

// Errors.

const fieldNames: Partial<Record<string, string>> = {
  type: "type",
  granted_by: "grantor",
  granted_at: "time it was granted",
  valid_from: "start of the validity",
  valid_until: "end of the validity",
  starts_at: "start",
  ends_at: "end",
  name: "name",
  role: "role",
  phone: "phone number",
  email: "e-mail address",
  notes: "notes",
};

/** Why a field was refused, in words. */
export function reasonText(field: string, reason: string): string {
  const name = fieldNames[field] ?? field;
  switch (reason) {
    case "required":
      return `The ${name} is missing.`;
    case "out_of_range":
      return `The ${name} must lie between the years 2000 and 2099.`;
    case "end_before_start":
      return `The ${name} must be after the start.`;
    case "window_too_long":
      return "A testing window can be at most 366 days long.";
    case "in_future":
      return "The authorization cannot have been granted more than a day from now.";
    case "phone_or_email":
      return "An emergency contact needs a phone number or an e-mail address.";
    case "unknown_type":
      return "Choose a type.";
    default:
      return `The ${name} is not valid.`;
  }
}

/** User-facing message for a refused change. */
export function rulesErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field":
      return reasonText(p.field ?? "", p.reason ?? "invalid");
    case "too_many_records":
      return "The engagement has the maximum number of these records (100 authorizations, 500 windows, 50 contacts).";
    case "version_mismatch":
      return "Someone else changed this record in the meantime. The current list was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or record no longer exists, or you are no longer on its team.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

// Shared pieces.

type Message = { ok: boolean; text: string } | null;

function MessageLine({ message }: { readonly message: Message }) {
  if (message === null) {
    return null;
  }
  return message.ok ? (
    <p role="status" className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900">
      {message.text}
    </p>
  ) : (
    <p role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
      {message.text}
    </p>
  );
}

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

/** Runs a change, refreshes the list, reports the outcome; returns the problem on failure. */
function usePerform(queryKey: readonly unknown[], setMessage: (m: Message) => void) {
  const queryClient = useQueryClient();
  return async (success: string, call: () => Promise<CallResult>): Promise<Problem | null> => {
    setMessage(null);
    let result: CallResult;
    try {
      result = await call();
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
      return toProblem(new Response(null, { status: 503 }), undefined);
    }
    await queryClient.invalidateQueries({ queryKey });
    if (result.response.ok) {
      setMessage({ ok: true, text: success });
      return null;
    }
    const p = toProblem(result.response, result.error);
    setMessage({ ok: false, text: rulesErrorMessage(p) });
    return p;
  };
}

type Perform = ReturnType<typeof usePerform>;

function throwApiError(response: Response): never {
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

/** Edit and Delete buttons with an inline delete confirmation. */
function RowActions({
  label,
  disabled,
  onEdit,
  onDelete,
}: {
  readonly label: string;
  readonly disabled: boolean;
  readonly onEdit?: () => void;
  readonly onDelete: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (useFrozen()) {
    return null; // a closed or cancelled engagement is read-only
  }
  if (asking) {
    return (
      <span role="group" aria-label={`Delete ${label}?`} className="inline-flex flex-wrap gap-2">
        <button
          type="button"
          className={dangerButton}
          onClick={() => {
            setAsking(false);
            onDelete();
          }}
        >
          Yes, delete
        </button>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            setAsking(false);
          }}
        >
          Keep
        </button>
      </span>
    );
  }
  return (
    <span className="inline-flex gap-2">
      {onEdit !== undefined && (
        <button type="button" className={secondaryButton} disabled={disabled} aria-label={`Edit ${label}`} onClick={onEdit}>
          Edit
        </button>
      )}
      <button
        type="button"
        className={dangerButton}
        disabled={disabled}
        aria-label={`Delete ${label}`}
        onClick={() => {
          setAsking(true);
        }}
      >
        Delete
      </button>
    </span>
  );
}

function FormButtons({ submitLabel, pending, onCancel }: { readonly submitLabel: string; readonly pending: boolean; readonly onCancel: () => void }) {
  return (
    <div className="flex gap-3 sm:col-span-2">
      <button type="submit" disabled={pending} className={primaryButton}>
        {submitLabel}
      </button>
      <button type="button" className={secondaryButton} onClick={onCancel}>
        Cancel
      </button>
    </div>
  );
}

function TimeInput({
  label,
  value,
  onChange,
  required,
  hint,
}: {
  readonly label: string;
  readonly value: string;
  readonly onChange: (v: string) => void;
  readonly required?: boolean;
  readonly hint?: string;
}) {
  return (
    <label className={labelClass}>
      {label}
      <input
        className={inputClass}
        type="datetime-local"
        required={required}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
      />
      <span className="mt-1 block text-xs font-normal text-ink-muted">{hint ?? `Your time zone: ${timeZone()}`}</span>
    </label>
  );
}

function SubSection({
  id,
  title,
  addLabel,
  onAdd,
  children,
}: {
  readonly id: string;
  readonly title: string;
  readonly addLabel?: string;
  readonly onAdd?: (() => void) | undefined;
  readonly children: ReactNode;
}) {
  const frozen = useFrozen();
  return (
    <section className="space-y-3" aria-labelledby={id}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h4 id={id} className="font-medium">
          {title}
        </h4>
        {onAdd !== undefined && !frozen && (
          <button type="button" className={secondaryButton} onClick={onAdd}>
            {addLabel}
          </button>
        )}
      </div>
      {children}
    </section>
  );
}

// The section.

export function RulesSection({ engagementId }: { readonly engagementId: string }) {
  return (
    <section className="space-y-6" aria-labelledby="rules-heading">
      <div>
        <h3 id="rules-heading" className="font-semibold">
          Rules of engagement
        </h3>
        <p className="text-xs text-ink-muted">
          The client&apos;s authorization to test, when testing may happen and whom to call. A recorded verbal agreement
          counts as an authorization. Times are shown in your time zone ({timeZone()}).
        </p>
      </div>
      <AuthorizationsPanel engagementId={engagementId} />
      <WindowsPanel engagementId={engagementId} />
      <ContactsPanel engagementId={engagementId} />
    </section>
  );
}

// Authorizations.

async function fetchAuthorizations(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/authorizations", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throwApiError(response);
  }
  return {
    items: responseArray(data.items).map((a) => ({ ...a, documents: responseArray(a.documents) })),
    maxBytes: data.document_max_bytes,
  };
}

const documentsUrl = (engagementId: string, authorizationId: string) =>
  `${apiBaseUrl("internal")}/engagements/${encodeURIComponent(engagementId)}/authorizations/${encodeURIComponent(authorizationId)}/documents`;

/** URL of a document's content; the server sends it as an attachment. */
export function documentUrl(engagementId: string, authorizationId: string, fileId: string): string {
  return `${documentsUrl(engagementId, authorizationId)}/${encodeURIComponent(fileId)}/content`;
}

function AuthorizationsPanel({ engagementId }: { readonly engagementId: string }) {
  const queryKey = keys.authorizations(engagementId);
  const list = useQuery({ queryKey, queryFn: () => fetchAuthorizations(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const perform = usePerform(queryKey, setMessage);
  const path = { path: { id: engagementId } };

  let body: ReactNode;
  if (list.isPending) {
    body = <p className="text-ink-muted">Loading the authorizations…</p>;
  } else if (list.isError) {
    body = <p role="alert">The authorizations could not be loaded. Please try again later.</p>;
  } else {
    const { items, maxBytes } = list.data;
    body = (
      <>
        {editing === "new" && (
          <AuthorizationForm
            submitLabel="Record"
            onCancel={() => {
              setEditing(null);
            }}
            onSubmit={async (b) => {
              const p = await perform("The authorization was recorded.", () =>
                api.POST("/engagements/{id}/authorizations", { params: path, body: b }),
              );
              if (p === null) {
                setEditing(null);
              }
              return p;
            }}
          />
        )}
        {items.length === 0 ? (
          <p className="text-sm text-amber-800">No authorization recorded yet.</p>
        ) : (
          <ul className="space-y-3">
            {items.map((a) =>
              editing === a.id ? (
                <li key={a.id}>
                  <AuthorizationForm
                    key={a.version}
                    initial={a}
                    submitLabel="Save"
                    onCancel={() => {
                      setEditing(null);
                    }}
                    onSubmit={async (b) => {
                      const p = await perform("The authorization was saved.", () =>
                        api.PUT("/engagements/{id}/authorizations/{authorizationId}", {
                          params: { path: { id: engagementId, authorizationId: a.id }, ...ifMatch(a.version) },
                          body: b,
                        }),
                      );
                      if (p === null) {
                        setEditing(null);
                      }
                      return p;
                    }}
                  />
                </li>
              ) : (
                <AuthorizationCard
                  key={a.id}
                  engagementId={engagementId}
                  authorization={a}
                  maxBytes={maxBytes}
                  disabled={editing !== null}
                  perform={perform}
                  setMessage={setMessage}
                  onEdit={() => {
                    setEditing(a.id);
                    setMessage(null);
                  }}
                />
              ),
            )}
          </ul>
        )}
      </>
    );
  }

  return (
    <SubSection
      id="authorizations-heading"
      title="Authorizations"
      addLabel="Record authorization"
      onAdd={
        editing === null
          ? () => {
              setEditing("new");
              setMessage(null);
            }
          : undefined
      }
    >
      <MessageLine message={message} />
      {body}
    </SubSection>
  );
}

function AuthorizationCard({
  engagementId,
  authorization: a,
  maxBytes,
  disabled,
  perform,
  setMessage,
  onEdit,
}: {
  readonly engagementId: string;
  readonly authorization: Authorization;
  readonly maxBytes: number;
  readonly disabled: boolean;
  readonly perform: Perform;
  readonly setMessage: (m: Message) => void;
  readonly onEdit: () => void;
}) {
  const queryClient = useQueryClient();
  const frozen = useFrozen();
  const [uploading, setUploading] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const label = `${typeLabel(a.type)} from ${a.granted_by}`;
  const [now] = useState(() => new Date());
  const state = validityState(a, now);

  async function upload(file: File) {
    setMessage(null);
    if (file.size > maxBytes) {
      setMessage({ ok: false, text: fileErrorMessage({ status: 413, code: undefined, violations: [] }, maxBytes) });
      return;
    }
    setUploading(file.name);
    try {
      const response = await uploadTo(documentsUrl(engagementId, a.id), file);
      setMessage(
        response.ok
          ? { ok: true, text: `${file.name} was attached.` }
          : { ok: false, text: fileErrorMessage(await problemOf(response), maxBytes) },
      );
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setUploading(null);
      await queryClient.invalidateQueries({ queryKey: keys.authorizations(engagementId) });
    }
  }

  async function removeDocument(f: EngagementFile) {
    setMessage(null);
    try {
      const { response } = await api.DELETE("/engagements/{id}/authorizations/{authorizationId}/documents/{fileId}", {
        params: { path: { id: engagementId, authorizationId: a.id, fileId: f.id } },
      });
      setMessage(
        response.ok ? { ok: true, text: `${f.filename} was deleted.` } : { ok: false, text: fileErrorMessage(await problemOf(response)) },
      );
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    }
    await queryClient.invalidateQueries({ queryKey: keys.authorizations(engagementId) });
  }

  return (
    <li className="space-y-2 rounded-md border border-line p-4" aria-label={label}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="font-medium">
            {typeLabel(a.type)} <span className="font-normal text-ink-muted">from</span> {a.granted_by}
          </p>
          <p className="text-sm text-ink-muted">
            Granted {formatTime(a.granted_at)}
            {a.recorder_name !== "" && <> · recorded by {a.recorder_name}</>}
          </p>
          <p className="text-sm text-ink-muted">
            {a.valid_from === undefined && a.valid_until === undefined
              ? "No validity period"
              : `Valid ${a.valid_from === undefined ? "" : `from ${formatTime(a.valid_from)} `}${
                  a.valid_until === undefined ? "" : `until ${formatTime(a.valid_until)}`
                }`}
            {state === "expired" && <span className="ml-2 rounded bg-red-100 px-2 py-0.5 text-xs text-red-900">Expired</span>}
            {state === "not_yet" && <span className="ml-2 rounded bg-amber-100 px-2 py-0.5 text-xs text-amber-900">Not yet valid</span>}
          </p>
        </div>
        <RowActions
          label={label}
          disabled={disabled}
          onEdit={onEdit}
          onDelete={() => {
            void perform("The authorization and its documents were deleted.", () =>
              api.DELETE("/engagements/{id}/authorizations/{authorizationId}", {
                params: { path: { id: engagementId, authorizationId: a.id }, ...ifMatch(a.version) },
              }),
            );
          }}
        />
      </div>
      {a.notes !== "" && <p className="whitespace-pre-line text-sm">{a.notes}</p>}
      <div className="space-y-1">
        {a.documents.length > 0 && (
          <ul aria-label={`Documents of ${label}`} className="space-y-1 text-sm">
            {a.documents.map((f) => (
              <li key={f.id} className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <a className="break-all text-blue-700 underline" href={documentUrl(engagementId, a.id, f.id)} download={f.filename}>
                    {f.filename}
                  </a>{" "}
                  <span className="text-xs text-ink-muted" title={`SHA-256 ${f.sha256}`}>
                    {formatSize(f.size)}
                  </span>
                </span>
                <RowActions
                  label={f.filename}
                  disabled={disabled}
                  onDelete={() => {
                    void removeDocument(f);
                  }}
                />
              </li>
            ))}
          </ul>
        )}
        {!frozen && (
        <label className={`${secondaryButton} inline-block cursor-pointer`}>
          {uploading === null ? "Attach document" : `Uploading ${uploading}…`}
          <input
            ref={inputRef}
            type="file"
            className="sr-only"
            aria-label={`Attach document to ${label}`}
            disabled={uploading !== null || disabled}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (inputRef.current !== null) {
                inputRef.current.value = "";
              }
              if (file !== undefined) {
                void upload(file);
              }
            }}
          />
        </label>
        )}
      </div>
    </li>
  );
}

function AuthorizationForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial?: Authorization;
  readonly submitLabel: string;
  readonly onSubmit: (body: AuthorizationInput) => Promise<Problem | null>;
  readonly onCancel: () => void;
}) {
  const [type, setType] = useState<AuthorizationType>(initial?.type ?? "signed_document");
  const [grantedBy, setGrantedBy] = useState(initial?.granted_by ?? "");
  const [grantedAt, setGrantedAt] = useState(() => toLocalInput(initial?.granted_at ?? new Date().toISOString()));
  const [validFrom, setValidFrom] = useState(() => toLocalInput(initial?.valid_from));
  const [validUntil, setValidUntil] = useState(() => toLocalInput(initial?.valid_until));
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [pending, setPending] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    const from = fromLocalInput(validFrom);
    const until = fromLocalInput(validUntil);
    await onSubmit({
      type,
      granted_by: grantedBy,
      granted_at: fromLocalInput(grantedAt) ?? "",
      ...(from === undefined ? {} : { valid_from: from }),
      ...(until === undefined ? {} : { valid_until: until }),
      notes,
    });
    setPending(false);
  }

  return (
    <form
      className={`${cardClass} grid gap-4 sm:grid-cols-2`}
      aria-label={initial === undefined ? "New authorization" : "Edit authorization"}
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <label className={labelClass}>
        Type
        <select
          className={inputClass}
          value={type}
          onChange={(e) => {
            setType(e.target.value as AuthorizationType);
          }}
        >
          {authorizationTypes.map((t) => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </select>
      </label>
      <label className={labelClass}>
        Granted by
        <input
          className={inputClass}
          required
          maxLength={limits.grantedBy}
          value={grantedBy}
          onChange={(e) => {
            setGrantedBy(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">Person and role, e.g. Jane Doe, CISO</span>
      </label>
      <TimeInput label="Granted at" required value={grantedAt} onChange={setGrantedAt} />
      <div className="hidden sm:block" />
      <TimeInput label="Valid from" value={validFrom} onChange={setValidFrom} hint="Optional" />
      <TimeInput label="Valid until" value={validUntil} onChange={setValidUntil} hint="Optional, exclusive" />
      <label className={`${labelClass} sm:col-span-2`}>
        What was agreed
        <textarea
          className={inputClass}
          rows={3}
          maxLength={limits.authorizationNotes}
          value={notes}
          onChange={(e) => {
            setNotes(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">
          For a verbal agreement: who, when, and what scope. Documents can be attached after saving.
        </span>
      </label>
      <FormButtons submitLabel={submitLabel} pending={pending} onCancel={onCancel} />
    </form>
  );
}

// Testing windows.

async function fetchWindows(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/testing-windows", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throwApiError(response);
  }
  return responseArray(data.items);
}

function WindowsPanel({ engagementId }: { readonly engagementId: string }) {
  const queryKey = keys.windows(engagementId);
  const list = useQuery({ queryKey, queryFn: () => fetchWindows(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const perform = usePerform(queryKey, setMessage);
  const path = { path: { id: engagementId } };
  const [now] = useState(() => new Date());

  let body: ReactNode;
  if (list.isPending) {
    body = <p className="text-ink-muted">Loading the testing windows…</p>;
  } else if (list.isError) {
    body = <p role="alert">The testing windows could not be loaded. Please try again later.</p>;
  } else {
    body = (
      <>
        {editing === "new" && (
          <WindowForm
            submitLabel="Add"
            onCancel={() => {
              setEditing(null);
            }}
            onSubmit={async (b) => {
              const p = await perform("The testing window was added.", () =>
                api.POST("/engagements/{id}/testing-windows", { params: path, body: b }),
              );
              if (p === null) {
                setEditing(null);
              }
              return p;
            }}
          />
        )}
        {list.data.length === 0 ? (
          <p className="text-sm text-amber-800">No testing window agreed yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="min-w-full divide-y divide-line text-sm">
              <thead className="bg-surface-alt text-left text-ink-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">From</th>
                  <th scope="col" className="px-3 py-2 font-medium">Until</th>
                  <th scope="col" className="px-3 py-2 font-medium">Notes</th>
                  <th scope="col" className="px-3 py-2"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {list.data.map((w) =>
                  editing === w.id ? (
                    <tr key={w.id}>
                      <td colSpan={4} className="px-3 py-3">
                        <WindowForm
                          key={w.version}
                          initial={w}
                          submitLabel="Save"
                          onCancel={() => {
                            setEditing(null);
                          }}
                          onSubmit={async (b) => {
                            const p = await perform("The testing window was saved.", () =>
                              api.PUT("/engagements/{id}/testing-windows/{windowId}", {
                                params: { path: { id: engagementId, windowId: w.id }, ...ifMatch(w.version) },
                                body: b,
                              }),
                            );
                            if (p === null) {
                              setEditing(null);
                            }
                            return p;
                          }}
                        />
                      </td>
                    </tr>
                  ) : (
                    <tr key={w.id}>
                      <td className="whitespace-nowrap px-3 py-2">
                        {formatTime(w.starts_at)}
                        {now >= new Date(w.starts_at) && now < new Date(w.ends_at) && (
                          <span className="ml-2 rounded bg-green-100 px-2 py-0.5 text-xs text-green-900">Now</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">{formatTime(w.ends_at)}</td>
                      <td className="whitespace-pre-line px-3 py-2 text-ink-muted">{w.notes}</td>
                      <td className="px-3 py-2 text-right">
                        <RowActions
                          label={`window from ${formatTime(w.starts_at)}`}
                          disabled={editing !== null}
                          onEdit={() => {
                            setEditing(w.id);
                            setMessage(null);
                          }}
                          onDelete={() => {
                            void perform("The testing window was deleted.", () =>
                              api.DELETE("/engagements/{id}/testing-windows/{windowId}", {
                                params: { path: { id: engagementId, windowId: w.id }, ...ifMatch(w.version) },
                              }),
                            );
                          }}
                        />
                      </td>
                    </tr>
                  ),
                )}
              </tbody>
            </table>
          </div>
        )}
      </>
    );
  }

  return (
    <SubSection
      id="windows-heading"
      title="Testing windows"
      addLabel="Add testing window"
      onAdd={
        editing === null
          ? () => {
              setEditing("new");
              setMessage(null);
            }
          : undefined
      }
    >
      <MessageLine message={message} />
      {body}
    </SubSection>
  );
}

function WindowForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial?: TestingWindow;
  readonly submitLabel: string;
  readonly onSubmit: (body: TestingWindowInput) => Promise<Problem | null>;
  readonly onCancel: () => void;
}) {
  const [startsAt, setStartsAt] = useState(() => toLocalInput(initial?.starts_at));
  const [endsAt, setEndsAt] = useState(() => toLocalInput(initial?.ends_at));
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [pending, setPending] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await onSubmit({ starts_at: fromLocalInput(startsAt) ?? "", ends_at: fromLocalInput(endsAt) ?? "", notes });
    setPending(false);
  }

  return (
    <form
      className={`${cardClass} grid gap-4 sm:grid-cols-2`}
      aria-label={initial === undefined ? "New testing window" : "Edit testing window"}
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <TimeInput label="From" required value={startsAt} onChange={setStartsAt} />
      <TimeInput label="Until" required value={endsAt} onChange={setEndsAt} />
      <label className={`${labelClass} sm:col-span-2`}>
        Notes
        <textarea
          className={inputClass}
          rows={2}
          maxLength={limits.windowNotes}
          value={notes}
          onChange={(e) => {
            setNotes(e.target.value);
          }}
        />
      </label>
      <FormButtons submitLabel={submitLabel} pending={pending} onCancel={onCancel} />
    </form>
  );
}

// Emergency contacts.

async function fetchContacts(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/emergency-contacts", { params: { path: { id: engagementId } } });
  if (data === undefined) {
    throwApiError(response);
  }
  return responseArray(data.items);
}

function ContactsPanel({ engagementId }: { readonly engagementId: string }) {
  const queryKey = keys.contacts(engagementId);
  const list = useQuery({ queryKey, queryFn: () => fetchContacts(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const perform = usePerform(queryKey, setMessage);
  const path = { path: { id: engagementId } };

  let body: ReactNode;
  if (list.isPending) {
    body = <p className="text-ink-muted">Loading the emergency contacts…</p>;
  } else if (list.isError) {
    body = <p role="alert">The emergency contacts could not be loaded. Please try again later.</p>;
  } else {
    body = (
      <>
        {editing === "new" && (
          <ContactForm
            submitLabel="Add"
            onCancel={() => {
              setEditing(null);
            }}
            onSubmit={async (b) => {
              const p = await perform("The emergency contact was added.", () =>
                api.POST("/engagements/{id}/emergency-contacts", { params: path, body: b }),
              );
              if (p === null) {
                setEditing(null);
              }
              return p;
            }}
          />
        )}
        {list.data.length === 0 ? (
          <p className="text-sm text-amber-800">No emergency contact recorded yet.</p>
        ) : (
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="min-w-full divide-y divide-line text-sm">
              <thead className="bg-surface-alt text-left text-ink-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Name</th>
                  <th scope="col" className="px-3 py-2 font-medium">Role</th>
                  <th scope="col" className="px-3 py-2 font-medium">Phone</th>
                  <th scope="col" className="px-3 py-2 font-medium">E-mail</th>
                  <th scope="col" className="px-3 py-2 font-medium">Notes</th>
                  <th scope="col" className="px-3 py-2"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {list.data.map((c) =>
                  editing === c.id ? (
                    <tr key={c.id}>
                      <td colSpan={6} className="px-3 py-3">
                        <ContactForm
                          key={c.version}
                          initial={c}
                          submitLabel="Save"
                          onCancel={() => {
                            setEditing(null);
                          }}
                          onSubmit={async (b) => {
                            const p = await perform("The emergency contact was saved.", () =>
                              api.PUT("/engagements/{id}/emergency-contacts/{contactId}", {
                                params: { path: { id: engagementId, contactId: c.id }, ...ifMatch(c.version) },
                                body: b,
                              }),
                            );
                            if (p === null) {
                              setEditing(null);
                            }
                            return p;
                          }}
                        />
                      </td>
                    </tr>
                  ) : (
                    <tr key={c.id}>
                      <td className="px-3 py-2">{c.name}</td>
                      <td className="px-3 py-2 text-ink-muted">{c.role}</td>
                      <td className="whitespace-nowrap px-3 py-2">
                        {c.phone !== "" && (
                          <a className="text-blue-700 underline" href={`tel:${c.phone}`}>
                            {c.phone}
                          </a>
                        )}
                      </td>
                      <td className="break-all px-3 py-2">
                        {c.email !== "" && (
                          <a className="text-blue-700 underline" href={`mailto:${c.email}`}>
                            {c.email}
                          </a>
                        )}
                      </td>
                      <td className="whitespace-pre-line px-3 py-2 text-ink-muted">{c.notes}</td>
                      <td className="px-3 py-2 text-right">
                        <RowActions
                          label={c.name}
                          disabled={editing !== null}
                          onEdit={() => {
                            setEditing(c.id);
                            setMessage(null);
                          }}
                          onDelete={() => {
                            void perform(`${c.name} was removed from the emergency contacts.`, () =>
                              api.DELETE("/engagements/{id}/emergency-contacts/{contactId}", {
                                params: { path: { id: engagementId, contactId: c.id }, ...ifMatch(c.version) },
                              }),
                            );
                          }}
                        />
                      </td>
                    </tr>
                  ),
                )}
              </tbody>
            </table>
          </div>
        )}
      </>
    );
  }

  return (
    <SubSection
      id="contacts-heading"
      title="Emergency contacts"
      addLabel="Add emergency contact"
      onAdd={
        editing === null
          ? () => {
              setEditing("new");
              setMessage(null);
            }
          : undefined
      }
    >
      <MessageLine message={message} />
      {body}
    </SubSection>
  );
}

function ContactForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial?: EmergencyContact;
  readonly submitLabel: string;
  readonly onSubmit: (body: EmergencyContactInput) => Promise<Problem | null>;
  readonly onCancel: () => void;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [role, setRole] = useState(initial?.role ?? "");
  const [phone, setPhone] = useState(initial?.phone ?? "");
  const [email, setEmail] = useState(initial?.email ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [pending, setPending] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await onSubmit({ name, role, phone, email, notes });
    setPending(false);
  }

  const field = (label: string, value: string, set: (v: string) => void, max: number, type = "text", required = false) => (
    <label className={labelClass}>
      {label}
      <input
        className={inputClass}
        type={type}
        required={required}
        maxLength={max}
        value={value}
        onChange={(e) => {
          set(e.target.value);
        }}
      />
    </label>
  );

  return (
    <form
      className={`${cardClass} grid gap-4 sm:grid-cols-2`}
      aria-label={initial === undefined ? "New emergency contact" : `Edit ${initial.name}`}
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      {field("Name", name, setName, limits.name, "text", true)}
      {field("Role", role, setRole, limits.role)}
      {field("Phone", phone, setPhone, limits.phone, "tel")}
      {field("E-mail", email, setEmail, limits.email, "email")}
      <p className="text-xs text-ink-muted sm:col-span-2">A phone number or an e-mail address is required.</p>
      <label className={`${labelClass} sm:col-span-2`}>
        Notes
        <textarea
          className={inputClass}
          rows={2}
          maxLength={limits.contactNotes}
          value={notes}
          onChange={(e) => {
            setNotes(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">E.g. when to call, escalation order</span>
      </label>
      <FormButtons submitLabel={submitLabel} pending={pending} onCancel={onCancel} />
    </form>
  );
}

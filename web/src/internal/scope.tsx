// The scope of an engagement: typed targets in or out of
// scope, overlap warnings, and an all-or-nothing CSV import with a preview.
// Everyone who sees the engagement (admins, its team) may change its scope;
// the server enforces that through the query scope. Values are normalized
// by the server (e.g. host bits of a CIDR are cleared) and shown as stored.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ChangeEvent, type SyntheticEvent } from "react";
import { useFrozen } from "./frozen";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem, type ProblemRow } from "../shared/problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import {
  api,
  type ScopeImportResult,
  type ScopeItem,
  type ScopeItemInput,
  type ScopeItemType,
  type ScopeWarning,
} from "./api/client";

const scopeQueryKey = (engagementId: string) => ["engagements", engagementId, "scope"] as const;

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

/** Types with their labels and an example; ports only where allowed. */
const types: readonly { value: ScopeItemType; label: string; example: string; ports: boolean }[] = [
  { value: "domain", label: "Domain", example: "app.example.com or *.example.com", ports: true },
  { value: "ip", label: "IP address", example: "192.0.2.10 or 2001:db8::10", ports: true },
  { value: "cidr", label: "Network (CIDR)", example: "192.0.2.0/24", ports: true },
  { value: "ip_range", label: "IP range", example: "192.0.2.10-192.0.2.50", ports: true },
  { value: "url", label: "URL", example: "https://app.example.com/login", ports: false },
  { value: "api", label: "API", example: "Payments API v2", ports: false },
  { value: "mobile_app", label: "Mobile app", example: "com.example.app (Android)", ports: false },
  { value: "cloud_account", label: "Cloud account", example: "AWS 123456789012", ports: false },
  { value: "other", label: "Other", example: "Office Wi-Fi", ports: false },
];

const typeInfo = (t: ScopeItemType) => types.find((x) => x.value === t) ?? types[types.length - 1];

/** The scope item types, also used by the affected assets of findings. */
export const scopeTypes = types;
export const scopeTypeInfo = typeInfo;

/** Field limits of the API (api/internal.openapi.yaml). */
const limits = { value: 2048, ports: 600, notes: 2000, csv: 262144 } as const;

async function fetchScope(engagementId: string) {
  const { data, response } = await api.GET("/engagements/{id}/scope", { params: { path: { id: engagementId } } });
  if (data !== undefined) {
    return { items: responseArray(data.items), warnings: responseArray(data.warnings) };
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

/** The scope query, shared with the engagement's tab counts. */
export const scopeQuery = (engagementId: string) => ({ queryKey: scopeQueryKey(engagementId), queryFn: () => fetchScope(engagementId) });

const fieldNames: Partial<Record<string, string>> = {
  type: "type",
  value: "value",
  ports: "ports",
  notes: "notes",
  in_scope: "in/out of scope",
};

/** Why a field or CSV line was refused, in words. */
export function reasonText(field: string, reason: string): string {
  const name = fieldNames[field] ?? field;
  switch (reason) {
    case "required":
      return `The ${name} is missing.`;
    case "too_long":
      return `The ${name} is too long.`;
    case "ascii_only":
      return "Write international domain names in their xn-- (punycode) form.";
    case "range_too_large":
      return "An IPv4 range can have at most 65,536 addresses; write larger networks as CIDR.";
    case "ports_not_allowed":
      return "Ports can be given for domains, IP addresses, networks and ranges only (a URL has its own port).";
    case "unknown_type":
      return `Unknown type. Use one of: ${types.map((t) => t.value).join(", ")}.`;
    case "duplicate":
      return "This target is already in the scope list (in or out of scope).";
    case "unknown_column":
      return `Unknown column "${field}". Allowed: type, value, in_scope, ports, notes.`;
    case "missing_column":
      return `The column "${field}" is missing.`;
    case "malformed":
      return "The line is not valid CSV (check quotes and the number of columns).";
    case "too_many_rows":
      return "The file has more than 1,000 lines; split it.";
    case "too_large":
      return "The file is larger than 256 KiB; split it.";
    case "empty":
      return "The file has no scope items.";
    case "scope_full":
      return "The scope list would exceed 5,000 items.";
    default:
      return `The ${name} is not valid.`;
  }
}

/** User-facing message for a refused scope change. */
function scopeErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_field":
      return reasonText(p.field ?? "value", p.reason ?? "invalid");
    case "duplicate":
      return reasonText("value", "duplicate");
    case "scope_full":
      return "The scope list of this engagement is full (5,000 items).";
    case "version_mismatch":
      return "Someone else changed this item in the meantime. The current scope was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "invalid_rows":
      return "Some lines of the file are not valid. Nothing was imported.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The engagement or scope item no longer exists, or you are no longer on its team.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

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

/** Runs a change, refreshes the scope, reports the outcome; returns the problem on failure. */
function usePerform(engagementId: string, setMessage: (m: Message) => void) {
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
    await queryClient.invalidateQueries({ queryKey: scopeQueryKey(engagementId) });
    if (result.response.ok) {
      setMessage({ ok: true, text: success });
      return null;
    }
    const p = toProblem(result.response, result.error);
    setMessage({ ok: false, text: scopeErrorMessage(p) });
    return p;
  };
}

type Perform = ReturnType<typeof usePerform>;

function label(item: ScopeItem): string {
  return item.ports === "" ? item.value : `${item.value} (ports ${item.ports})`;
}

export function ScopeSection({ engagementId }: { readonly engagementId: string }) {
  const scope = useQuery({ queryKey: scopeQueryKey(engagementId), queryFn: () => fetchScope(engagementId) });
  const [message, setMessage] = useState<Message>(null);
  // An item ID, "new" for the add form, "import", or null.
  const [editing, setEditing] = useState<string | null>(null);
  const perform = usePerform(engagementId, setMessage);
  const frozen = useFrozen();
  const path = { path: { id: engagementId } };

  if (scope.isPending) {
    return <p className="text-ink-muted">Loading the scope…</p>;
  }
  if (scope.isError) {
    return <p role="alert">The scope could not be loaded. Please try again later.</p>;
  }
  const { items, warnings } = scope.data;
  const byId = new Map(items.map((i) => [i.id, i]));

  return (
    <section className="space-y-3" aria-labelledby="scope-heading">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="scope-heading" className="font-semibold">
          Scope
        </h3>
        {editing === null && !frozen && (
          <div className="flex gap-2">
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setEditing("new");
                setMessage(null);
              }}
            >
              Add scope item
            </button>
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setEditing("import");
                setMessage(null);
              }}
            >
              Import CSV
            </button>
          </div>
        )}
      </div>

      <MessageLine message={message} />

      {warnings.length > 0 && (
        <ul aria-label="Scope warnings" className="space-y-1 rounded-md bg-amber-50 px-4 py-2 text-sm text-amber-900">
          {warnings.map((w) => {
            const inItem = w.in_scope.id === undefined ? undefined : byId.get(w.in_scope.id);
            const outItem = w.out_of_scope.id === undefined ? undefined : byId.get(w.out_of_scope.id);
            if (inItem === undefined || outItem === undefined) {
              return null;
            }
            return <li key={`${inItem.id}-${outItem.id}`}>{warningText(w, label(inItem), label(outItem))}</li>;
          })}
        </ul>
      )}

      {editing === "new" && (
        <ItemForm
          submitLabel="Add"
          onCancel={() => {
            setEditing(null);
          }}
          onSubmit={async (body) => {
            const p = await perform("The scope item was added.", () =>
              api.POST("/engagements/{id}/scope", { params: path, body }),
            );
            if (p === null) {
              setEditing(null);
            }
            return p;
          }}
        />
      )}
      {editing === "import" && (
        <ImportForm
          engagementId={engagementId}
          onDone={(text) => {
            setEditing(null);
            if (text !== undefined) {
              setMessage({ ok: true, text });
            }
          }}
        />
      )}

      {items.length === 0 ? (
        <p className="text-sm text-ink-muted">No scope items yet.</p>
      ) : (
        <div className="overflow-x-auto rounded-md border border-line">
          <table className="min-w-full divide-y divide-line text-sm">
            <thead className="bg-surface-alt text-left text-ink-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Scope</th>
                <th scope="col" className="px-3 py-2 font-medium">Type</th>
                <th scope="col" className="px-3 py-2 font-medium">Target</th>
                <th scope="col" className="px-3 py-2 font-medium">Ports</th>
                <th scope="col" className="px-3 py-2 font-medium">Notes</th>
                <th scope="col" className="px-3 py-2"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {items.map((item) =>
                editing === item.id ? (
                  <tr key={item.id}>
                    <td colSpan={6} className="px-3 py-3">
                      <ItemForm
                        key={item.version}
                        initial={item}
                        submitLabel="Save"
                        onCancel={() => {
                          setEditing(null);
                        }}
                        onSubmit={async (body) => {
                          const p = await perform("The scope item was saved.", () =>
                            api.PUT("/engagements/{id}/scope/{itemId}", {
                              params: { path: { id: engagementId, itemId: item.id }, ...ifMatch(item.version) },
                              body,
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
                  <ItemRow
                    key={item.id}
                    item={item}
                    disabled={editing !== null}
                    readOnly={frozen}
                    perform={perform}
                    engagementId={engagementId}
                    onEdit={() => {
                      setEditing(item.id);
                      setMessage(null);
                    }}
                  />
                ),
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function warningText(w: ScopeWarning, inLabel: string, outLabel: string): string {
  return w.code === "conflict"
    ? `${inLabel} is in scope but lies within the excluded ${outLabel}, so it has no effect.`
    : `${outLabel} is excluded from the in-scope ${inLabel}.`;
}

function ItemRow({
  item,
  disabled,
  readOnly,
  perform,
  engagementId,
  onEdit,
}: {
  readonly item: ScopeItem;
  readonly disabled: boolean;
  readonly readOnly: boolean;
  readonly perform: Perform;
  readonly engagementId: string;
  readonly onEdit: () => void;
}) {
  const [asking, setAsking] = useState(false);
  return (
    <tr>
      <td className="px-3 py-2">
        {item.in_scope ? (
          <span className="rounded bg-green-100 px-2 py-0.5 text-xs text-green-900">In</span>
        ) : (
          <span className="rounded bg-red-100 px-2 py-0.5 text-xs text-red-900">Out</span>
        )}
      </td>
      <td className="px-3 py-2">{typeInfo(item.type)?.label}</td>
      <td className="break-all px-3 py-2 font-mono">{item.value}</td>
      <td className="px-3 py-2 font-mono">{item.ports === "" ? "all" : item.ports}</td>
      <td className="whitespace-pre-line px-3 py-2 text-ink-muted">{item.notes}</td>
      <td className="px-3 py-2 text-right">
        {readOnly ? null : asking ? (
          <span role="group" aria-label={`Delete ${item.value}?`} className="inline-flex flex-wrap gap-2">
            <button
              type="button"
              className={dangerButton}
              onClick={() => {
                setAsking(false);
                void perform(`${item.value} was removed from the scope.`, () =>
                  api.DELETE("/engagements/{id}/scope/{itemId}", {
                    params: { path: { id: engagementId, itemId: item.id }, ...ifMatch(item.version) },
                  }),
                );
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
        ) : (
          <span className="inline-flex gap-2">
            <button
              type="button"
              className={secondaryButton}
              disabled={disabled}
              aria-label={`Edit ${item.value}`}
              onClick={onEdit}
            >
              Edit
            </button>
            <button
              type="button"
              className={dangerButton}
              disabled={disabled}
              aria-label={`Delete ${item.value}`}
              onClick={() => {
                setAsking(true);
              }}
            >
              Delete
            </button>
          </span>
        )}
      </td>
    </tr>
  );
}

function ItemForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial?: ScopeItem;
  readonly submitLabel: string;
  readonly onSubmit: (body: ScopeItemInput) => Promise<Problem | null>;
  readonly onCancel: () => void;
}) {
  const [type, setType] = useState<ScopeItemType>(initial?.type ?? "domain");
  const [value, setValue] = useState(initial?.value ?? "");
  const [ports, setPorts] = useState(initial?.ports ?? "");
  const [inScope, setInScope] = useState(initial?.in_scope ?? true);
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [pending, setPending] = useState(false);
  const info = typeInfo(type);
  const portsAllowed = info?.ports === true;

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await onSubmit({ type, value, ports: portsAllowed ? ports : "", in_scope: inScope, notes });
    setPending(false);
  }

  return (
    <form
      className={`${cardClass} grid gap-4 sm:grid-cols-2`}
      aria-label={initial === undefined ? "New scope item" : `Edit ${initial.value}`}
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <label className={labelClass}>
        Type
        <select
          className={inputClass}
          value={type}
          onChange={(e: ChangeEvent<HTMLSelectElement>) => {
            setType(e.target.value as ScopeItemType);
          }}
        >
          {types.map((t) => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </select>
      </label>
      <label className={labelClass}>
        In or out of scope
        <select
          className={inputClass}
          value={inScope ? "in" : "out"}
          onChange={(e) => {
            setInScope(e.target.value === "in");
          }}
        >
          <option value="in">In scope</option>
          <option value="out">Out of scope (excluded)</option>
        </select>
      </label>
      <label className={`${labelClass} sm:col-span-2`}>
        Target
        <input
          className={`${inputClass} font-mono`}
          required
          maxLength={limits.value}
          autoComplete="off"
          spellCheck={false}
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">For example: {info?.example}</span>
      </label>
      <label className={labelClass}>
        Ports
        <input
          className={`${inputClass} font-mono`}
          maxLength={limits.ports}
          autoComplete="off"
          disabled={!portsAllowed}
          value={portsAllowed ? ports : ""}
          onChange={(e) => {
            setPorts(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">
          {portsAllowed ? "Optional, e.g. 80,443,8000-8100. Empty means all ports." : "Not used for this type."}
        </span>
      </label>
      <label className={labelClass}>
        Notes
        <textarea
          className={inputClass}
          rows={2}
          maxLength={limits.notes}
          value={notes}
          onChange={(e) => {
            setNotes(e.target.value);
          }}
        />
      </label>
      <div className="flex gap-3 sm:col-span-2">
        <button type="submit" disabled={pending} className={primaryButton}>
          {submitLabel}
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function ImportForm({
  engagementId,
  onDone,
}: {
  readonly engagementId: string;
  readonly onDone: (message?: string) => void;
}) {
  const queryClient = useQueryClient();
  const [csv, setCsv] = useState("");
  const [preview, setPreview] = useState<ScopeImportResult | null>(null);
  const [rows, setRows] = useState<readonly ProblemRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function send(dryRun: boolean): Promise<void> {
    setPending(true);
    setError(null);
    setRows([]);
    try {
      const { data, error: body, response } = await api.POST("/engagements/{id}/scope/import", {
        params: { path: { id: engagementId } },
        body: { csv, dry_run: dryRun },
      });
      if (data !== undefined) {
        if (dryRun) {
          setPreview({ ...data, rows: responseArray(data.rows), warnings: responseArray(data.warnings) });
        } else {
          await queryClient.invalidateQueries({ queryKey: scopeQueryKey(engagementId) });
          onDone(`${String(data.rows.length)} scope items were imported.`);
        }
        return;
      }
      setPreview(null);
      const p = toProblem(response, body);
      setRows(p.rows ?? []);
      setError(scopeErrorMessage(p));
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className={`${cardClass} space-y-4`} role="region" aria-label="Import scope items">
      <p className="text-sm text-ink-muted">
        A CSV file with the header <code>type,value,in_scope</code> and optionally <code>ports</code> and{" "}
        <code>notes</code> (commas, or semicolons). <code>in_scope</code> is yes/no, true/false or in/out. Either every
        line is imported or none.
      </p>
      <label className={labelClass}>
        CSV file
        <input
          className={inputClass}
          type="file"
          accept=".csv,text/csv,text/plain"
          onChange={(e) => {
            const file = e.target.files?.[0];
            setPreview(null);
            if (file === undefined) {
              return;
            }
            if (file.size > limits.csv) {
              setError(reasonText("file", "too_large"));
              return;
            }
            void file.text().then(setCsv);
          }}
        />
      </label>
      <label className={labelClass}>
        Or paste the CSV
        <textarea
          className={`${inputClass} font-mono`}
          rows={6}
          maxLength={limits.csv}
          spellCheck={false}
          value={csv}
          onChange={(e) => {
            setCsv(e.target.value);
            setPreview(null);
          }}
        />
      </label>

      {error !== null && (
        <div role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          <p>{error}</p>
          {rows.length > 0 && (
            <ul className="mt-1 list-disc pl-5">
              {rows.map((r) => (
                <li key={`${String(r.row)}-${r.field}-${r.reason}`}>
                  {r.row === 0 ? "File" : `Line ${String(r.row)}`}: {reasonText(r.field, r.reason)}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {preview !== null && <ImportPreview preview={preview} />}

      <div className="flex flex-wrap gap-3">
        {preview === null ? (
          <button
            type="button"
            className={primaryButton}
            disabled={pending || csv.trim() === ""}
            onClick={() => {
              void send(true);
            }}
          >
            Check file
          </button>
        ) : (
          <button
            type="button"
            className={primaryButton}
            disabled={pending}
            onClick={() => {
              void send(false);
            }}
          >
            Import {preview.rows.length} items
          </button>
        )}
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            onDone();
          }}
        >
          Cancel
        </button>
      </div>
    </div>
  );
}

function ImportPreview({ preview }: { readonly preview: ScopeImportResult }) {
  const byRow = new Map(preview.rows.map((r) => [r.row, r]));
  const describe = (ref: ScopeWarning["in_scope"]) =>
    ref.row === undefined ? "an existing item" : `line ${String(ref.row)} (${byRow.get(ref.row)?.value ?? ""})`;
  return (
    <div className="space-y-2 text-sm">
      <p>
        The file is valid: {preview.rows.length} items. Check the stored values before importing.
      </p>
      {preview.warnings.length > 0 && (
        <ul aria-label="Import warnings" className="space-y-1 rounded-md bg-amber-50 px-4 py-2 text-amber-900">
          {preview.warnings.map((w) => (
            <li
              key={`${w.code}-${w.in_scope.id ?? String(w.in_scope.row)}-${w.out_of_scope.id ?? String(w.out_of_scope.row)}`}
            >
              {w.code === "conflict"
                ? `In scope: ${describe(w.in_scope)} lies within the excluded ${describe(w.out_of_scope)}, so it has no effect.`
                : `Excluded: ${describe(w.out_of_scope)} is excluded from ${describe(w.in_scope)}.`}
            </li>
          ))}
        </ul>
      )}
      <div className="max-h-64 overflow-auto rounded-md border border-line">
        <table className="min-w-full divide-y divide-line">
          <thead className="bg-surface-alt text-left text-ink-muted">
            <tr>
              <th scope="col" className="px-3 py-1 font-medium">Line</th>
              <th scope="col" className="px-3 py-1 font-medium">Scope</th>
              <th scope="col" className="px-3 py-1 font-medium">Type</th>
              <th scope="col" className="px-3 py-1 font-medium">Target as stored</th>
              <th scope="col" className="px-3 py-1 font-medium">Ports</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {preview.rows.map((r) => (
              <tr key={r.row}>
                <td className="px-3 py-1">{r.row}</td>
                <td className="px-3 py-1">{r.in_scope ? "In" : "Out"}</td>
                <td className="px-3 py-1">{typeInfo(r.type)?.label}</td>
                <td className="break-all px-3 py-1 font-mono">
                  {r.value}
                  {r.normalized && <span className="ml-2 font-sans text-xs text-amber-800">(normalized)</span>}
                </td>
                <td className="px-3 py-1 font-mono">{r.ports === "" ? "all" : r.ports}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

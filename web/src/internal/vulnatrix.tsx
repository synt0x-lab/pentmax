// The import of a Vulnatrix release into the finding library (administrators).
// The server checks the files and says what each finding would do; nothing is
// stored until the decisions are sent, together with the same files. Templates
// that were edited here are never chosen by themselves.
import { useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { toProblem, type Problem } from "../shared/problem";
import { cardClass, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";
import { api, responseVulnatrixPreview, type Severity, type VulnatrixImportRequest, type VulnatrixItem, type VulnatrixPreview } from "./api/client";
import { CWEView } from "./cwe";
import { severities } from "./findings";
import { hasNoteEntries, NoteEntries, warningRationale } from "./vulnatrixNote";

const files = [
  { key: "dataset", name: "vulnatrix.json" },
  { key: "schema", name: "vulnatrix.schema.json" },
  { key: "checksums", name: "SHA256SUMS" },
] as const;

type FileKey = (typeof files)[number]["key"];
type Encoded = VulnatrixImportRequest["files"];

/** The unchanged bytes of a file in Base64: a hash is taken of them. */
function encode(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => {
      reject(new Error("the file could not be read"));
    };
    reader.onload = () => {
      const url = typeof reader.result === "string" ? reader.result : "";
      resolve(url.slice(url.indexOf(",") + 1));
    };
    reader.readAsDataURL(file);
  });
}

const fileReasons: Partial<Record<string, string>> = {
  empty: "is empty",
  too_large: "is too large",
  malformed: "cannot be read",
  not_listed: "is not listed in SHA256SUMS",
  mismatch: "does not match its line in SHA256SUMS: it is damaged or belongs to another release",
  unsupported_schema: "uses a schema version that this Pentmax version does not support",
  schema_violation: "does not follow its own schema",
  invalid: "has a field that Pentmax cannot use",
  duplicate: "has an entry twice",
  too_many: "has too many findings",
};

const decisionReasons: Partial<Record<string, string>> = {
  severity_required: "needs a severity",
  unknown_severity: "has an unknown severity",
  not_approved: "was not reviewed by Vulnatrix",
  retired: "was withdrawn by Vulnatrix",
};

/** User-facing message for a refused preview or import. */
export function vulnatrixErrorMessage(p: Problem): string {
  switch (p.code) {
    case "release_invalid": {
      const place = p.fields?.[0]?.field;
      return `${p.field ?? "A file"} ${fileReasons[p.reason ?? ""] ?? "cannot be used"}${place === undefined ? "" : ` (${place})`}. Nothing was imported.`;
    }
    case "decisions_invalid":
      return `Nothing was imported: ${(p.fields ?? []).map((f) => `${f.field} ${decisionReasons[f.reason] ?? "cannot be imported like this"}`).join(", ")}.`;
    case "import_stale": {
      const ids = (p.fields ?? []).map((f) => f.field).join(", ");
      return `Nothing was imported: templates changed since the preview${ids === "" ? "" : ` (${ids})`}. The preview was made again; check your decisions.`;
    }
    case "too_many_records":
      return "Nothing was imported: the library would have more than 2,000 templates.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 413:
      return "The files are too large for a Vulnatrix release.";
    default:
      return "The import failed. Please try again later.";
  }
}

type Choosable = "new" | "changed" | "retire" | "local_edit";
const actions = { new: "create", changed: "update", retire: "retire", local_edit: "overwrite" } as const satisfies Record<Choosable, string>;

const isChoosable = (s: VulnatrixItem["status"]): s is Choosable => s in actions;

/** What is chosen without a decision: everything but templates that were edited here. */
const chosenAtFirst = (p: VulnatrixPreview) => new Set(p.items.filter((i) => isChoosable(i.status) && i.status !== "local_edit").map((i) => i.id));

const groups: readonly { status: Choosable; title: string; text: string }[] = [
  { status: "new", title: "New", text: "Not in the library yet. Each one needs a severity from you: it depends on the environments you test, so Vulnatrix gives none." },
  { status: "changed", title: "Changed in this release", text: "The template gets the new text. Its severity and translations stay; translations are marked when the English text changed." },
  { status: "local_edit", title: "Edited here", text: "The English text or the CWE of these templates was changed in Pentmax. They stay as they are unless you choose to overwrite one: your edit is then lost." },
  { status: "retire", title: "Withdrawn", text: "Vulnatrix withdrew these findings. The templates are marked with the reason and stay in the library." },
];

const fixed: readonly { status: VulnatrixItem["status"]; title: string }[] = [
  { status: "unchanged", title: "Already up to date" },
  { status: "older", title: "The library has a newer release" },
  { status: "retired", title: "Withdrawn and not in the library" },
  { status: "not_approved", title: "Not reviewed by Vulnatrix" },
];

const fieldNames: Record<VulnatrixItem["changes"][number], string> = {
  title: "title",
  description: "description",
  impact: "impact",
  recommendation: "recommendation",
  references: "references",
  cwe: "CWE",
  internal_note: "internal note",
  retired: "withdrawal",
};

const textFields = ["title", "description", "impact", "recommendation", "references"] as const;

/** Markdown source; the lines that other does not have are highlighted. */
function Source({ label, text, other }: { readonly label: string; readonly text: string; readonly other?: string }) {
  const same = new Set(other?.split("\n"));
  return (
    <div className="min-w-0">
      <p className="text-xs font-medium text-ink-muted">{label}</p>
      <pre className="max-h-96 overflow-auto rounded-md bg-slate-50 p-2 text-xs whitespace-pre-wrap text-slate-900">
        {text.split("\n").map((line, i) =>
          other === undefined || same.has(line) ? (
            `${line}\n`
          ) : (
            // eslint-disable-next-line @eslint-react/no-array-index-key -- the lines never move
            <mark key={i} className="block bg-amber-100 text-slate-900">
              {line === "" ? " " : line}
            </mark>
          ),
        )}
      </pre>
    </div>
  );
}

/** The text of a new finding, or both sides of what a release changes. */
function Details({ item }: { readonly item: VulnatrixItem }) {
  const { template } = item;
  const changed = textFields.filter((f) => item.changes.includes(f));
  if (template === undefined) {
    return (
      <div className="space-y-2">
        {textFields.slice(1).map((f) => (
          <Source key={f} label={`${fieldNames[f]} (Markdown)`} text={item.text[f]} />
        ))}
      </div>
    );
  }
  return (
    <div className="space-y-3">
      {changed.map((f) => (
        <div key={f} className="grid gap-2 sm:grid-cols-2">
          <Source label={`${fieldNames[f]} now`} text={template.text[f]} other={item.text[f]} />
          <Source label={`${fieldNames[f]} in the release`} text={item.text[f]} other={template.text[f]} />
        </div>
      ))}
      {item.changes.includes("cwe") && (
        <p>
          CWE now: {template.cwe === undefined ? "none" : `CWE-${String(template.cwe.id)}`}, in the release:{" "}
          {item.cwe === undefined ? "none" : `CWE-${String(item.cwe.id)}`}
        </p>
      )}
    </div>
  );
}

function ItemRow({
  item,
  chosen,
  severity,
  onChoose,
  onSeverity,
}: {
  readonly item: VulnatrixItem;
  readonly chosen: boolean;
  readonly severity: Severity | undefined;
  readonly onChoose: (chosen: boolean) => void;
  readonly onSeverity: (s: Severity) => void;
}) {
  const name = `${item.id} ${item.text.title}`;
  return (
    <li aria-label={name} className="space-y-2 py-3 text-sm">
      <div className="flex flex-wrap items-start gap-3">
        <label className="flex min-w-0 flex-1 items-start gap-2">
          <input
            type="checkbox"
            className="mt-1"
            checked={chosen}
            onChange={(e) => {
              onChoose(e.target.checked);
            }}
          />
          <span>
            <span className="font-mono text-xs text-ink-muted">{item.id}</span> <span className="font-medium">{item.text.title}</span>
            {item.status === "local_edit" && <span className="block text-ink-muted">Overwrite this template and lose the edit</span>}
          </span>
        </label>
        {item.status === "new" && (
          <span className="w-36 shrink-0">
            <select
              className={inputClass}
              aria-label={`Severity of ${item.id}`}
              value={severity ?? ""}
              onChange={(e) => {
                const s = severities.find((x) => x.value === e.target.value);
                if (s !== undefined) {
                  onSeverity(s.value);
                }
              }}
            >
              <option value="" disabled>
                Severity…
              </option>
              {severities.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </span>
        )}
      </div>
      <div className="space-y-2 pl-6">
        {item.template !== undefined && item.changes.length > 0 && item.status !== "retire" && (
          <p className="text-ink-muted">
            Different: {item.changes.map((c) => fieldNames[c]).join(", ")}
            {item.status === "local_edit" && !item.source_changed && " · the text and CWE of the release are the ones you imported before"}
          </p>
        )}
        {item.retired !== undefined && (
          <p>
            Withdrawn in version {item.retired.since}: {item.retired.reason}
            {item.retired.replaced_by !== undefined && ` Replaced by ${item.retired.replaced_by}.`}
          </p>
        )}
        {item.status !== "retire" && (
          <>
            {item.cwe !== undefined && <CWEView cwe={item.cwe} rationale={warningRationale(item.cwe, item.note)} />}
            {item.note.cwe_unknown && (
              <p className="rounded-md bg-amber-50 px-3 py-2 text-amber-900">
                CWE-{item.note.cwe} is not in the CWE List of this Pentmax version. The template is imported without a CWE.
              </p>
            )}
            <details>
              <summary className="cursor-pointer text-accent">{item.template === undefined ? "Text and internal note" : "Compare"}</summary>
              <div className="mt-2 space-y-3">
                <Details item={item} />
                {hasNoteEntries(item.note, item.cwe) && (
                  <div className="space-y-1">
                    <p className="text-xs font-medium text-ink-muted">Internal note, never in a report or on the portal</p>
                    <NoteEntries note={item.note} cwe={item.cwe} />
                  </div>
                )}
              </div>
            </details>
          </>
        )}
      </div>
    </li>
  );
}

function SignatureCheck({
  preview,
  confirmed,
  onConfirm,
}: {
  readonly preview: VulnatrixPreview;
  readonly confirmed: boolean;
  readonly onConfirm: (v: boolean) => void;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <section aria-label="Signature" className="space-y-2 rounded-md border border-line p-4 text-sm">
      <h4 className="font-semibold">Is this release genuine?</h4>
      <p>
        The checksums match, but whoever forges a release can forge them too. Only the signature shows who made it, and Pentmax does not check it. Run
        this where you downloaded the files; it needs cosign and the file SHA256SUMS.sigstore.json of the same release:
      </p>
      <pre aria-label="Command" className="overflow-x-auto rounded-md bg-slate-900 p-3 text-xs text-slate-50">
        {preview.verify_command}
      </pre>
      <button
        type="button"
        className={secondaryButton}
        onClick={() => {
          void navigator.clipboard.writeText(preview.verify_command).then(
            () => {
              setCopied(true);
            },
            () => {
              setCopied(false);
            },
          );
        }}
      >
        {copied ? "Copied" : "Copy the command"}
      </button>
      <p>
        It must print “Verified OK”. The file it checks must be the one you uploaded: <code>sha256sum SHA256SUMS</code> must print
      </p>
      <p className="font-mono text-xs break-all" aria-label="SHA-256 of SHA256SUMS">
        {preview.checksums_sha256}
      </p>
      <label className="flex items-start gap-2">
        <input
          type="checkbox"
          className="mt-1"
          checked={confirmed}
          onChange={(e) => {
            onConfirm(e.target.checked);
          }}
        />
        I ran the command, it printed “Verified OK”, and the SHA-256 is the same. (The audit log records whether you confirm this.)
      </label>
    </section>
  );
}

export function VulnatrixImport({ onDone, onCancel }: { readonly onDone: (text: string) => void; readonly onCancel: () => void }) {
  const queryClient = useQueryClient();
  const errorId = useId();
  const [picked, setPicked] = useState<Partial<Record<FileKey, File>>>({});
  const [sent, setSent] = useState<Encoded | null>(null);
  const [preview, setPreview] = useState<VulnatrixPreview | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [chosen, setChosen] = useState<ReadonlySet<string>>(() => new Set());
  const [severity, setSeverity] = useState<Readonly<Record<string, Severity>>>({});
  const [bulk, setBulk] = useState<Severity | "">("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function load(body: Encoded): Promise<string | null> {
    const { data, error, response } = await api.POST("/library/vulnatrix/preview", { body });
    if (data === undefined) {
      return vulnatrixErrorMessage(toProblem(response, error));
    }
    const p = responseVulnatrixPreview(data);
    setSent(body);
    setPreview(p);
    setChosen(chosenAtFirst(p));
    return null;
  }

  async function run(action: () => Promise<string | null>) {
    setBusy(true);
    setMessage(null);
    try {
      setMessage(await action());
    } catch {
      setMessage("The files could not be read, or the server could not be reached. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  async function check(): Promise<string | null> {
    const { dataset, schema, checksums } = picked;
    if (dataset === undefined || schema === undefined || checksums === undefined) {
      return "Choose all three files.";
    }
    return load({ dataset: await encode(dataset), schema: await encode(schema), checksums: await encode(checksums) });
  }

  async function send(p: VulnatrixPreview, body: Encoded): Promise<string | null> {
    const items = p.items.filter((i) => chosen.has(i.id));
    const missing = items.filter((i) => i.status === "new" && severity[i.id] === undefined);
    if (missing.length > 0) {
      return `Give a severity to: ${missing.map((i) => i.id).join(", ")}.`;
    }
    const { data, error, response } = await api.POST("/library/vulnatrix/import", {
      body: {
        files: body,
        signature_confirmed: confirmed,
        items: items.flatMap((i) => {
          if (!isChoosable(i.status)) {
            return [];
          }
          const s = severity[i.id];
          return [
            {
              id: i.id,
              action: actions[i.status],
              ...(i.template === undefined ? {} : { template_version: i.template.version }),
              ...(i.status === "new" && s !== undefined ? { severity: s } : {}),
            },
          ];
        }),
      },
    });
    await queryClient.invalidateQueries({ queryKey: ["library"] });
    if (data !== undefined) {
      const done = [
        [data.created, "added"],
        [data.updated, "updated"],
        [data.overwritten, "overwritten"],
        [data.retired, "marked as withdrawn"],
        [data.confirmed, "already up to date"],
      ] as const;
      const parts = done.filter(([n]) => n > 0).map(([n, what]) => `${String(n)} ${what}`);
      onDone(`Vulnatrix ${p.version} was imported. Templates: ${parts.length === 0 ? "nothing to change" : parts.join(", ")}.`);
      return null;
    }
    const problem = toProblem(response, error);
    if (problem.code === "import_stale") {
      const failed = await load(body);
      if (failed !== null) {
        return failed;
      }
    }
    return vulnatrixErrorMessage(problem);
  }

  const choose = (ids: readonly string[], on: boolean) => {
    const next = new Set(chosen);
    for (const id of ids) {
      if (on) {
        next.add(id);
      } else {
        next.delete(id);
      }
    }
    setChosen(next);
  };

  const error = message !== null && (
    <p id={errorId} role="alert" className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
      {message}
    </p>
  );
  const cancel = (
    <button type="button" className={secondaryButton} onClick={onCancel}>
      Cancel
    </button>
  );

  if (preview === null || sent === null) {
    return (
      <form
        className={`${cardClass} space-y-4`}
        aria-label="Import from Vulnatrix"
        onSubmit={(e) => {
          e.preventDefault();
          void run(check);
        }}
      >
        <p className="text-sm text-ink-muted">
          Vulnatrix is an open library of finding texts, each bound to a CWE. Download these files of one release from its releases page on GitHub.
          Nothing is imported before you have seen what would change.
        </p>
        {files.map((f) => (
          <label key={f.key} className={labelClass}>
            {f.name}
            <input
              type="file"
              className={inputClass}
              required
              onChange={(e) => {
                const file = e.target.files?.[0];
                const rest = Object.fromEntries(Object.entries(picked).filter(([k]) => k !== f.key));
                setPicked(file === undefined ? rest : { ...rest, [f.key]: file });
              }}
            />
          </label>
        ))}
        {error}
        <div className="flex gap-3">
          <button type="submit" className={primaryButton} disabled={busy}>
            {busy ? "Checking…" : "Check the files"}
          </button>
          {cancel}
        </div>
      </form>
    );
  }

  const chosenItems = preview.items.filter((i) => chosen.has(i.id));
  const overwrites = chosenItems.filter((i) => i.status === "local_edit").length;
  const moves = preview.items.some((i) => i.status === "unchanged" && i.template !== undefined && i.template.release !== preview.version);
  const setMany = (onlyMissing: boolean) => {
    if (bulk === "") {
      return;
    }
    const next = { ...severity };
    for (const i of chosenItems) {
      if (i.status === "new" && !(onlyMissing && next[i.id] !== undefined)) {
        next[i.id] = bulk;
      }
    }
    setSeverity(next);
  };

  return (
    <article className={`${cardClass} space-y-5`} aria-labelledby="vulnatrix-heading">
      <h3 id="vulnatrix-heading" className="text-lg font-semibold">
        Vulnatrix {preview.version}: {preview.items.length} findings
      </h3>
      <SignatureCheck preview={preview} confirmed={confirmed} onConfirm={setConfirmed} />
      {preview.cwe_version !== preview.pinned_cwe_version && (
        <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
          The release was checked against CWE {preview.cwe_version}, this Pentmax version knows CWE {preview.pinned_cwe_version}. Look at the CWE of
          the findings you import.
        </p>
      )}
      {groups.map((g) => {
        const items = preview.items.filter((i) => i.status === g.status);
        if (items.length === 0) {
          return null;
        }
        const ids = items.map((i) => i.id);
        return (
          <section key={g.status} aria-label={g.title} className="space-y-2">
            <h4 className="font-semibold">
              {g.title} ({items.filter((i) => chosen.has(i.id)).length} of {items.length} chosen)
            </h4>
            <p className="text-sm text-ink-muted">{g.text}</p>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              {g.status !== "local_edit" && (
                <>
                  <button
                    type="button"
                    className={secondaryButton}
                    onClick={() => {
                      choose(ids, true);
                    }}
                  >
                    Choose all
                  </button>
                  <button
                    type="button"
                    className={secondaryButton}
                    onClick={() => {
                      choose(ids, false);
                    }}
                  >
                    Choose none
                  </button>
                </>
              )}
              {g.status === "new" && (
                <>
                  <span className="w-52 shrink-0">
                    <select
                      className={inputClass}
                      aria-label="Severity for several findings"
                      value={bulk}
                      onChange={(e) => {
                        setBulk(severities.find((s) => s.value === e.target.value)?.value ?? "");
                      }}
                    >
                      <option value="">Severity for several…</option>
                      {severities.map((s) => (
                        <option key={s.value} value={s.value}>
                          {s.label}
                        </option>
                      ))}
                    </select>
                  </span>
                  <button
                    type="button"
                    className={secondaryButton}
                    disabled={bulk === ""}
                    onClick={() => {
                      setMany(false);
                    }}
                  >
                    Set for all chosen
                  </button>
                  <button
                    type="button"
                    className={secondaryButton}
                    disabled={bulk === ""}
                    onClick={() => {
                      setMany(true);
                    }}
                  >
                    Set where missing
                  </button>
                </>
              )}
            </div>
            <ul className="divide-y divide-line border-y border-line">
              {items.map((i) => (
                <ItemRow
                  key={i.id}
                  item={i}
                  chosen={chosen.has(i.id)}
                  severity={severity[i.id]}
                  onChoose={(on) => {
                    choose([i.id], on);
                  }}
                  onSeverity={(s) => {
                    setSeverity({ ...severity, [i.id]: s });
                  }}
                />
              ))}
            </ul>
          </section>
        );
      })}
      {fixed.map((g) => {
        const items = preview.items.filter((i) => i.status === g.status);
        return (
          items.length > 0 && (
            <details key={g.status} className="text-sm">
              <summary className="cursor-pointer font-medium">
                {g.title} ({items.length})
              </summary>
              <ul className="mt-1 space-y-1 pl-4">
                {items.map((i) => (
                  <li key={i.id}>
                    <span className="font-mono text-xs text-ink-muted">{i.id}</span> {i.text.title}
                  </li>
                ))}
              </ul>
            </details>
          )
        );
      })}
      {error}
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          className={primaryButton}
          disabled={busy || (chosenItems.length === 0 && !moves)}
          onClick={() => {
            void run(() => send(preview, sent));
          }}
        >
          {busy ? "Importing…" : `Import ${String(chosenItems.length)} chosen`}
        </button>
        {cancel}
        {overwrites > 0 && <span className="text-sm text-amber-900">{overwrites} of your own edits will be lost.</span>}
        {!confirmed && <span className="text-sm text-ink-muted">You have not confirmed the signature check.</span>}
      </div>
    </article>
  );
}

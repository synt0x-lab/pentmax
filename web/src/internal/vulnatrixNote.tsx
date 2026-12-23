// Where a template or a finding from Vulnatrix comes from, and the internal
// note of the release. Internal users only: neither reports nor the portal show
// any of it.
import type { ReactNode } from "react";
import type { CWE, VulnatrixNote } from "./api/client";
import { cweLabel } from "./cwe";

/**
 * The reason to show next to the warnings of a CWE: only for the CWE it was
 * written for, not for one that was chosen here afterwards.
 */
export function warningRationale(cwe: CWE | undefined, note: VulnatrixNote | undefined): string | undefined {
  return cwe !== undefined && cwe.warnings.length > 0 && note?.cwe === cwe.id ? note.cwe_rationale : undefined;
}

export function RetiredBadge() {
  return <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs font-medium text-amber-900">Withdrawn by Vulnatrix</span>;
}

/** Whether NoteEntries has anything to say. */
export const hasNoteEntries = (note: VulnatrixNote, cwe: CWE | undefined) =>
  note.cwe_unknown ||
  note.cwe_related.length > 0 ||
  note.typical_cvss !== undefined ||
  (note.cwe_rationale !== "" && warningRationale(cwe, note) === undefined);

/** What the note says about the CWE and the CVSS vector, as list entries. */
export function NoteEntries({ note, cwe }: { readonly note: VulnatrixNote; readonly cwe: CWE | undefined }) {
  return (
    <dl className="space-y-1">
      {note.cwe_unknown && (
        <div>
          <dt className="inline font-medium">CWE of the release: </dt>
          <dd className="inline">
            {cweLabel(note.cwe)}. The CWE List of this Pentmax version does not have this number, so the template was imported without a CWE.
          </dd>
        </div>
      )}
      {note.cwe_rationale !== "" && warningRationale(cwe, note) === undefined && (
        <div>
          <dt className="inline font-medium">Why {cweLabel(note.cwe)}: </dt>
          <dd className="inline">{note.cwe_rationale}</dd>
        </div>
      )}
      {note.cwe_related.length > 0 && (
        <div>
          <dt className="inline font-medium">Related: </dt>
          <dd className="inline">{note.cwe_related.map(cweLabel).join(", ")}</dd>
        </div>
      )}
      {note.typical_cvss !== undefined && (
        <div>
          <dt className="inline font-medium">CVSS of a typical case, not a rating: </dt>
          <dd className="inline">
            <span className="font-mono text-xs break-all">{note.typical_cvss.vector}</span>. {note.typical_cvss.rationale}
          </dd>
        </div>
      )}
    </dl>
  );
}

/** The origin with the internal note; children are further remarks. */
export function InternalNote({
  id,
  version,
  note,
  cwe,
  children,
}: {
  readonly id: string;
  readonly version: string;
  readonly note: VulnatrixNote;
  readonly cwe: CWE | undefined;
  readonly children?: ReactNode;
}) {
  return (
    <section aria-label="Internal note" className="space-y-2 rounded-md border border-line px-3 py-2 text-sm text-ink-soft">
      <p>
        <span className="font-medium">
          Vulnatrix {id}, version {version}
        </span>
        <span className="text-ink-muted"> · internal: never in a report or on the portal</span>
      </p>
      {children}
      {hasNoteEntries(note, cwe) && <NoteEntries note={note} cwe={cwe} />}
    </section>
  );
}

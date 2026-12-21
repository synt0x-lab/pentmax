// Acknowledging warnings with a reason: a change that raises
// warnings goes through only when the user ticks exactly those warnings and
// says why. Used by lifecycle transitions and by findings whose affected
// assets lie outside the scope.
import { useState, type ReactNode, type SyntheticEvent } from "react";
import { cardClass, inputClass, labelClass, primaryButton, secondaryButton } from "../shared/ui";

/** Maximum length of a reason (api/internal.openapi.yaml). */
export const maxReason = 2000;

export function AcknowledgeForm({
  label,
  intro,
  warnings,
  describe,
  busy,
  onSubmit,
  onCancel,
}: {
  /** The accessible name of the form. */
  readonly label: string;
  readonly intro: ReactNode;
  readonly warnings: readonly string[];
  /** What a warning means, in words. */
  readonly describe: (warning: string) => string;
  readonly busy: boolean;
  readonly onSubmit: (reason: string) => void;
  readonly onCancel: () => void;
}) {
  const [checked, setChecked] = useState<ReadonlySet<string>>(() => new Set());
  const [reason, setReason] = useState("");
  const all = warnings.every((w) => checked.has(w));

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    event.stopPropagation();
    if (all && reason.trim() !== "") {
      onSubmit(reason);
    }
  }

  return (
    <form className={`${cardClass} space-y-4 border-amber-300`} aria-label={label} onSubmit={submit}>
      <p className="text-sm font-medium text-amber-900">{intro}</p>
      <fieldset className="space-y-2">
        <legend className="sr-only">Warnings</legend>
        {warnings.map((w) => (
          <label key={w} className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={checked.has(w)}
              onChange={(e) => {
                const next = new Set(checked);
                if (e.target.checked) {
                  next.add(w);
                } else {
                  next.delete(w);
                }
                setChecked(next);
              }}
            />
            <span>
              {describe(w)} <span className="font-mono text-xs text-ink-muted">{w}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <label className={labelClass}>
        Reason
        <textarea
          className={inputClass}
          rows={3}
          required
          maxLength={maxReason}
          value={reason}
          onChange={(e) => {
            setReason(e.target.value);
          }}
        />
        <span className="mt-1 block text-xs font-normal text-ink-muted">E.g. who agreed and why it is acceptable.</span>
      </label>
      <div className="flex gap-3">
        <button type="submit" disabled={busy || !all || reason.trim() === ""} className={primaryButton}>
          Continue despite the warnings
        </button>
        <button type="button" className={secondaryButton} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

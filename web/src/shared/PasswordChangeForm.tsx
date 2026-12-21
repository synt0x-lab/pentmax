import { useState, type ReactNode, type SyntheticEvent } from "react";
import { minPasswordLength } from "./problem";
import { cardClass, inputClass, labelClass, primaryButton } from "./ui";

interface PasswordChangeFormProps {
  readonly heading: string;
  readonly children?: ReactNode;
  /** Changes the password; resolves to an error message, or null on success. */
  readonly onChange: (currentPassword: string, newPassword: string) => Promise<string | null>;
  /** Shown after a successful change; omit when the page is replaced anyway. */
  readonly successMessage?: string;
}

/**
 * Change of the user's own password (current password, new password twice).
 * Used for the forced change after an admin-set password and on the account
 * page of both applications.
 */
export function PasswordChangeForm({ heading, children, onChange, successMessage }: PasswordChangeFormProps) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setDone(false);
    if (next !== repeat) {
      setError("The new passwords do not match.");
      setRepeat("");
      return;
    }
    setPending(true);
    setError(null);
    let failure: string | null;
    try {
      failure = await onChange(current, next);
    } catch {
      failure = "Something went wrong. Please try again later.";
    }
    setPending(false);
    // Never keep passwords around in the form longer than needed.
    setCurrent("");
    if (failure === null) {
      setNext("");
      setRepeat("");
      setDone(true);
    } else {
      setError(failure);
    }
  }

  return (
    <section className={`mx-auto max-w-md ${cardClass}`}>
      <h1 className="mb-2 text-xl font-semibold">{heading}</h1>
      {children !== undefined && <div className="mb-4 text-sm text-ink-muted">{children}</div>}
      <form
        className="space-y-4"
        onSubmit={(e) => {
          void submit(e);
        }}
      >
        <label className={labelClass}>
          Current password
          <input
            className={inputClass}
            type="password"
            name="current-password"
            autoComplete="current-password"
            required
            maxLength={512}
            value={current}
            onChange={(e) => {
              setCurrent(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          New password
          <input
            className={inputClass}
            type="password"
            name="new-password"
            autoComplete="new-password"
            required
            minLength={minPasswordLength}
            maxLength={512}
            aria-describedby="new-password-hint"
            value={next}
            onChange={(e) => {
              setNext(e.target.value);
            }}
          />
        </label>
        <p id="new-password-hint" className="text-xs text-ink-muted">
          At least {minPasswordLength} characters. A few unrelated words make a strong, memorable password.
        </p>
        <label className={labelClass}>
          Repeat new password
          <input
            className={inputClass}
            type="password"
            name="repeat-password"
            autoComplete="new-password"
            required
            maxLength={512}
            value={repeat}
            onChange={(e) => {
              setRepeat(e.target.value);
            }}
          />
        </label>
        {error !== null && (
          <p role="alert" className="text-sm text-red-700">
            {error}
          </p>
        )}
        {done && successMessage !== undefined && (
          <p role="status" className="text-sm text-green-800">
            {successMessage}
          </p>
        )}
        <button type="submit" disabled={pending} className={`w-full ${primaryButton}`}>
          {pending ? "Changing…" : "Change password"}
        </button>
      </form>
    </section>
  );
}

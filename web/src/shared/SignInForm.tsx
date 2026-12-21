import { useState, type ReactNode, type SyntheticEvent } from "react";
import { inputClass, labelClass } from "./ui";

/** Result of a sign-in attempt, as far as the user needs to know. */
export type SignInOutcome = "ok" | "invalid" | "rate_limited" | "error";

/** Maps the HTTP status of a sign-in response to an outcome. */
export function signInOutcome(status: number): SignInOutcome {
  if (status === 201) {
    return "ok";
  }
  if (status === 401) {
    return "invalid";
  }
  if (status === 429) {
    return "rate_limited";
  }
  return "error";
}

// The server never reveals why a sign-in failed (unknown account, wrong
// password, lockout); neither does the UI.
const messages: Record<Exclude<SignInOutcome, "ok">, string> = {
  invalid: "The e-mail address or password is incorrect.",
  rate_limited: "Too many sign-in attempts. Please wait a few minutes and try again.",
  error: "Sign-in is not possible right now. Please try again later.",
};

interface SignInFormProps {
  readonly heading: string;
  readonly onSignIn: (email: string, password: string) => Promise<SignInOutcome>;
  /** Shown below the form, e.g. the link to the password reset. */
  readonly footer?: ReactNode;
  /** The side panel: what the application is for. */
  readonly intro: { readonly title: string; readonly text: string; readonly points: readonly string[] };
}

/** E-mail/password sign-in form shared by the application and the portal. */
export function SignInForm({ heading, onSignIn, footer, intro }: SignInFormProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState<Exclude<SignInOutcome, "ok"> | null>(null);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setFailure(null);
    let outcome: SignInOutcome;
    try {
      outcome = await onSignIn(email, password);
    } catch {
      outcome = "error";
    }
    setPending(false);
    if (outcome !== "ok") {
      // Never keep a rejected password around in the form.
      setPassword("");
      setFailure(outcome);
    }
  }

  const input = inputClass;

  return (
    <section className="mx-auto grid max-w-4xl overflow-hidden rounded-xl border border-line bg-surface shadow-sm md:grid-cols-2">
      <div className="flex flex-col gap-5 bg-nav p-8 text-nav-ink md:p-10">
        <p className="text-2xl font-semibold leading-snug tracking-tight text-nav-strong">{intro.title}</p>
        <p className="text-sm leading-relaxed text-nav-muted">{intro.text}</p>
        <ul className="mt-auto space-y-2 text-sm">
          {intro.points.map((p) => (
            <li key={p} className="flex items-start gap-2">
              <svg viewBox="0 0 24 24" className="mt-0.5 h-4 w-4 shrink-0 text-nav-accent" fill="none" stroke="currentColor" strokeWidth="2.5" aria-hidden="true">
                <path d="M5 12l4 4L19 7" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              {p}
            </li>
          ))}
        </ul>
      </div>
      <div className="p-8 md:p-10">
      <h1 className="text-xl font-semibold text-ink">{heading}</h1>
      <p className="mt-1 mb-6 text-sm text-ink-muted">A second factor follows the password.</p>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          void submit(e);
        }}
      >
        <label className={labelClass}>
          E-mail address
          <input
            className={input}
            type="email"
            name="email"
            autoComplete="username"
            required
            maxLength={254}
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Password
          <input
            className={input}
            type="password"
            name="password"
            autoComplete="current-password"
            required
            maxLength={512}
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
          />
        </label>
        {failure !== null && (
          <p role="alert" className="text-sm text-red-700">
            {messages[failure]}
          </p>
        )}
        <button
          type="submit"
          disabled={pending}
          className="w-full rounded-md bg-accent px-4 py-2 font-medium text-on-accent hover:bg-accent-hover disabled:opacity-60"
        >
          {pending ? "Signing in…" : "Sign in"}
        </button>
      </form>
      {footer !== undefined && <div className="mt-4 text-sm">{footer}</div>}
      <p className="mt-8 border-t border-line pt-4 text-xs leading-relaxed text-ink-muted">
        Every account signs in with a second factor: an authenticator app, a passkey or a security key.
      </p>
      </div>
    </section>
  );
}

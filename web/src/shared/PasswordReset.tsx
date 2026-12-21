// Self-service password reset pages shared by both applications. Each application passes a client bound to its own API surface;
// this file holds no API-surface types.
//
// The request page answers the same way for every address: the server does
// not tell whether an account exists, and neither does the UI. The link a
// user receives is .../reset-password#<token>: the token sits in the
// fragment, which browsers never send to a server, so it reaches no access
// log or Referer header; the page takes it out of the address bar at once.
import { useState, type ReactNode, type SyntheticEvent } from "react";
import { minPasswordLength, newPasswordMessage, toProblem } from "./problem";
import { cardClass, inputClass, labelClass, primaryButton } from "./ui";

/** The calls the reset pages make, bound to one API surface. */
export interface PasswordResetClient {
  /** Whether self-service reset is possible (outbound mail configured). */
  available(): Promise<boolean>;
  /** Asks for a reset link; resolves to the response status. */
  request(email: string): Promise<number>;
  /** Sets the new password; resolves to the response and its body. */
  confirm(token: string, password: string): Promise<{ response: Response; body: unknown }>;
}

/** The token of the current address, read once per page load. */
let pageToken: string | null = null;

/**
 * readResetToken returns the token of the link and removes it from the
 * address bar (and so from the browser history). Exported for tests.
 */
function readResetToken(): string {
  if (pageToken === null || window.location.hash.length > 1) {
    pageToken = window.location.hash.slice(1);
    if (window.location.hash !== "") {
      window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
    }
  }
  return pageToken;
}

const invalidLinkText =
  "This link cannot be used. It may have expired, been used already or been replaced by a newer one. Ask for a new link.";

/** User-facing message for a refused reset. */
function resetErrorMessage(response: Response, body: unknown): string {
  const p = toProblem(response, body);
  const policy = newPasswordMessage(p, "The password");
  if (policy !== null) {
    return policy;
  }
  if (p.code === "password_reset_invalid") {
    return invalidLinkText;
  }
  if (p.status === 429) {
    return "Too many attempts. Please wait a few minutes and try again.";
  }
  return "Something went wrong. Please try again later.";
}

export function ForgotPasswordPage({
  client,
  signInLink,
}: {
  readonly client: PasswordResetClient;
  readonly signInLink: ReactNode;
}) {
  const [email, setEmail] = useState("");
  const [pending, setPending] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setPending(true);
    try {
      const status = await client.request(email);
      if (status === 202) {
        setSent(true);
      } else if (status === 429) {
        setError("Too many attempts. Please wait a few minutes and try again.");
      } else if (status === 400) {
        setError("The e-mail address is not valid.");
      } else if (status === 404) {
        setError("Password reset by e-mail is not available. Ask an administrator to reset your password.");
      } else {
        setError("Something went wrong. Please try again later.");
      }
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  if (sent) {
    return (
      <section className={`${cardClass} mx-auto max-w-sm`} aria-labelledby="forgot-heading">
        <h1 id="forgot-heading" className="mb-2 text-xl font-semibold">
          Check your e-mail
        </h1>
        <p className="mb-4 text-sm text-ink-muted">
          If an account with this address can use password reset, a link to choose a new password is on its way. The
          link works once and expires soon. Nothing arrived? Check your spam folder, wait a few minutes before asking
          again, or ask an administrator.
        </p>
        <p className="text-sm">{signInLink}</p>
      </section>
    );
  }
  return (
    <section className={`${cardClass} mx-auto max-w-sm`} aria-labelledby="forgot-heading">
      <h1 id="forgot-heading" className="mb-2 text-xl font-semibold">
        Reset your password
      </h1>
      <p className="mb-4 text-sm text-ink-muted">
        Enter the e-mail address of your account. We send a link to choose a new password.
      </p>
      {error !== null && (
        <p role="alert" className="mb-4 rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          {error}
        </p>
      )}
      <form
        className="space-y-4"
        onSubmit={(e) => {
          void submit(e);
        }}
      >
        <label className={labelClass}>
          E-mail address
          <input
            className={inputClass}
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
        <button type="submit" disabled={pending} className={`${primaryButton} w-full`}>
          {pending ? "Sending…" : "Send link"}
        </button>
      </form>
      <p className="mt-4 text-sm">{signInLink}</p>
    </section>
  );
}

export function ResetPasswordPage({
  client,
  signInLink,
  forgotLink,
}: {
  readonly client: PasswordResetClient;
  readonly signInLink: ReactNode;
  readonly forgotLink: ReactNode;
}) {
  const [token] = useState(readResetToken);
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [invalid, setInvalid] = useState(token === "");
  const [pending, setPending] = useState(false);
  const [done, setDone] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (password !== repeat) {
      setError("The two passwords do not match.");
      return;
    }
    setPending(true);
    try {
      const { response, body } = await client.confirm(token, password);
      if (response.status === 204) {
        setDone(true);
        return;
      }
      const p = toProblem(response, body);
      if (p.code === "password_reset_invalid") {
        setInvalid(true);
        return;
      }
      setPassword("");
      setRepeat("");
      setError(resetErrorMessage(response, body));
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  if (invalid) {
    return (
      <section className={`${cardClass} mx-auto max-w-sm`} aria-labelledby="reset-heading">
        <h1 id="reset-heading" className="mb-2 text-xl font-semibold">
          Reset your password
        </h1>
        <p className="mb-4 text-sm text-ink-muted">{invalidLinkText}</p>
        <p className="text-sm">{forgotLink}</p>
      </section>
    );
  }
  if (done) {
    return (
      <section className={`${cardClass} mx-auto max-w-sm`} aria-labelledby="reset-heading">
        <h1 id="reset-heading" className="mb-2 text-xl font-semibold">
          Password changed
        </h1>
        <p className="mb-4 text-sm text-ink-muted">
          Your new password is set. Every session of your account has ended; sign in again with the new password.
        </p>
        <p className="text-sm">{signInLink}</p>
      </section>
    );
  }
  return (
    <section className={`${cardClass} mx-auto max-w-sm`} aria-labelledby="reset-heading">
      <h1 id="reset-heading" className="mb-2 text-xl font-semibold">
        Choose a new password
      </h1>
      <p className="mb-4 text-sm text-ink-muted">
        After the change every session of your account ends. Your second factor stays as it is.
      </p>
      {error !== null && (
        <p role="alert" className="mb-4 rounded-md bg-red-50 px-4 py-2 text-sm text-red-800">
          {error}
        </p>
      )}
      <form
        className="space-y-4"
        onSubmit={(e) => {
          void submit(e);
        }}
      >
        <label className={labelClass}>
          New password
          <input
            className={inputClass}
            type="password"
            required
            minLength={minPasswordLength}
            maxLength={512}
            autoComplete="new-password"
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
          />
          <span className="mt-1 block text-xs font-normal text-ink-muted">
            At least {minPasswordLength} characters; a long passphrase is best.
          </span>
        </label>
        <label className={labelClass}>
          Repeat new password
          <input
            className={inputClass}
            type="password"
            required
            maxLength={512}
            autoComplete="new-password"
            value={repeat}
            onChange={(e) => {
              setRepeat(e.target.value);
            }}
          />
        </label>
        <button type="submit" disabled={pending} className={`${primaryButton} w-full`}>
          {pending ? "Saving…" : "Set new password"}
        </button>
      </form>
    </section>
  );
}

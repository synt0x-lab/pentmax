// Second-factor screens shared by the application and the portal: the verification after the password, the mandatory set-up of a
// first factor, the security settings of the account page and the
// re-authentication dialog. Each application passes an MFAClient built on
// its own API client, so no API-surface code is shared.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type ReactNode, type SyntheticEvent } from "react";
import { toProblem, type Problem } from "./problem";
import { cardClass, dangerButton, inputClass, labelClass, primaryButton, secondaryButton } from "./ui";
import { createCredential, getAssertion, webauthnAvailable } from "./webauthn";

type MFAMethod = "totp" | "webauthn" | "recovery_code";

export interface MFAProof {
  readonly method: MFAMethod;
  readonly code?: string;
  readonly credential?: Record<string, unknown>;
}

type Outcome<T> = { readonly ok: true; readonly data: T } | { readonly ok: false; readonly problem: Problem };

interface MFAStatusView {
  readonly totp?: { readonly createdAt: string; readonly lastUsedAt?: string | undefined } | undefined;
  readonly securityKeys: readonly {
    readonly id: string;
    readonly name: string;
    readonly createdAt: string;
    readonly lastUsedAt?: string | undefined;
  }[];
  readonly recoveryCodesRemaining: number;
}

interface TOTPSetupView {
  readonly secret: string;
  readonly qr: { readonly size: number; readonly rows: readonly string[] };
}

/** A confirmed factor: recovery codes when it was the first one. */
interface EnrolmentView {
  readonly recoveryCodes: readonly string[];
  /** Applies the new (full) session, if any; call after the codes were shown. */
  readonly finish: () => void;
}

/** The MFA endpoints of one API surface. */
export interface MFAClient {
  status(): Promise<Outcome<MFAStatusView>>;
  /** Completes the sign-in; the client updates the cached session. */
  verify(proof: MFAProof): Promise<Outcome<null>>;
  assertionOptions(): Promise<Outcome<unknown>>;
  beginTOTP(): Promise<Outcome<TOTPSetupView>>;
  confirmTOTP(code: string): Promise<Outcome<EnrolmentView>>;
  registrationOptions(): Promise<Outcome<unknown>>;
  registerKey(name: string, credential: Record<string, unknown>): Promise<Outcome<EnrolmentView>>;
  removeTOTP(): Promise<Outcome<null>>;
  removeKey(id: string): Promise<Outcome<null>>;
  newRecoveryCodes(): Promise<Outcome<readonly string[]>>;
  reauthenticate(password: string, proof: MFAProof): Promise<Outcome<null>>;
}

/** The parts of an openapi-fetch result an Outcome is made from. */
interface FetchResult<D> {
  readonly data?: D;
  readonly error?: unknown;
  readonly response: Response;
}

/** Maps an openapi-fetch result to an Outcome. */
export function toOutcome<D, T>(r: FetchResult<D>, map: (data: D) => T): Outcome<T> {
  if (r.response.ok) {
    return { ok: true, data: map(r.data as D) };
  }
  return { ok: false, problem: toProblem(r.response, r.error) };
}

/** Message for a failed MFA request. */
function mfaMessage(p: Problem, method?: MFAMethod): string {
  switch (p.code) {
    case "invalid_second_factor":
      if (method === "webauthn") {
        return "The security key could not be verified.";
      }
      return method === "recovery_code"
        ? "The recovery code is incorrect or was already used."
        : "The code is incorrect or was already used. Wait for the next code and try again.";
    case "invalid_password":
      return "The password is incorrect.";
    case "account_locked":
      return "Too many failed attempts. Your account is locked for a few minutes.";
    case "no_security_key":
      return "No security key is registered for your account.";
    case "no_pending_setup":
      return "The set-up expired. Please start again.";
    case "too_many_security_keys":
      return "At most 10 security keys can be registered.";
    case "last_factor":
      return "Your last second factor cannot be removed. Add another one first.";
    case undefined:
    default:
  }
  if (p.status === 429) {
    return "Too many attempts. Please wait a few minutes and try again.";
  }
  if (p.status === 401) {
    return "Your session has ended. Please sign in again.";
  }
  return "Something went wrong. Please try again later.";
}

/** Message for a browser-side WebAuthn failure. */
function browserKeyMessage(err: unknown): string {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError") {
      return "The security key request was cancelled or timed out.";
    }
    if (err.name === "InvalidStateError") {
      return "This security key is already registered.";
    }
  }
  return "The security key could not be used.";
}

/** Runs the assertion ceremony; resolves to a proof or an error message. */
async function securityKeyProof(client: Pick<MFAClient, "assertionOptions">): Promise<MFAProof | string> {
  const opts = await client.assertionOptions();
  if (!opts.ok) {
    return mfaMessage(opts.problem, "webauthn");
  }
  try {
    return { method: "webauthn", credential: await getAssertion(opts.data) };
  } catch (err) {
    return browserKeyMessage(err);
  }
}

function ErrorText({ message }: { readonly message: string | null }) {
  return message === null ? null : (
    <p role="alert" className="text-sm text-red-700">
      {message}
    </p>
  );
}

/** Code input for TOTP and recovery codes. */
function CodeInput(props: {
  readonly label: string;
  readonly value: string;
  readonly onChange: (v: string) => void;
  readonly numeric?: boolean;
  readonly required?: boolean;
  readonly autoFocus?: boolean;
}) {
  return (
    <label className={labelClass}>
      {props.label}
      <input
        className={inputClass}
        type="text"
        name={props.numeric === true ? "one-time-code" : "recovery-code"}
        autoComplete={props.numeric === true ? "one-time-code" : "off"}
        inputMode={props.numeric === true ? "numeric" : "text"}
        spellCheck={false}
        required={props.required ?? true}
        maxLength={64}
        autoFocus={props.autoFocus}
        value={props.value}
        onChange={(e) => {
          props.onChange(e.target.value);
        }}
      />
    </label>
  );
}

/**
 * The second factor after the password: a code from the authenticator app,
 * a security key or a recovery code.
 */
export function SecondFactorForm({ client }: { readonly client: Pick<MFAClient, "verify" | "assertionOptions"> }) {
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(proof: () => Promise<MFAProof | string>) {
    setPending(true);
    setError(null);
    try {
      const p = await proof();
      if (typeof p === "string") {
        setError(p);
        return;
      }
      const res = await client.verify(p);
      if (!res.ok) {
        setError(mfaMessage(res.problem, p.method));
      }
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
      setCode("");
    }
  }

  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const proof: MFAProof = { method: recovery ? "recovery_code" : "totp", code: code.trim() };
    void run(() => Promise.resolve(proof));
  }

  return (
    <section className={`mx-auto max-w-sm ${cardClass}`}>
      <h1 className="mb-2 text-xl font-semibold">Two-step verification</h1>
      <p className="mb-4 text-sm text-ink-muted">
        {recovery
          ? "Enter one of your recovery codes. Each code works only once."
          : "Enter the code from your authenticator app, or use your security key."}
      </p>
      <form className="space-y-4" onSubmit={submit}>
        <CodeInput
          label={recovery ? "Recovery code" : "Authentication code"}
          numeric={!recovery}
          autoFocus
          value={code}
          onChange={setCode}
        />
        <ErrorText message={error} />
        <button type="submit" disabled={pending} className={`w-full ${primaryButton}`}>
          {pending ? "Verifying…" : "Verify"}
        </button>
      </form>
      <div className="mt-4 flex flex-col gap-2">
        {webauthnAvailable() && (
          <button
            type="button"
            disabled={pending}
            className={secondaryButton}
            onClick={() => {
              void run(() => securityKeyProof(client));
            }}
          >
            Use a security key
          </button>
        )}
        <button
          type="button"
          className="text-sm text-ink-soft underline"
          onClick={() => {
            setRecovery(!recovery);
            setError(null);
            setCode("");
          }}
        >
          {recovery ? "Use an authentication code" : "Use a recovery code"}
        </button>
      </div>
    </section>
  );
}

/** A QR code drawn from its module rows ("0" light, "1" dark). */
function QRCode({ size, rows }: { readonly size: number; readonly rows: readonly string[] }) {
  const quiet = 4;
  let path = "";
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] !== "1") {
        continue;
      }
      let end = x;
      while (end + 1 < row.length && row[end + 1] === "1") {
        end++;
      }
      path += `M${String(x + quiet)} ${String(y + quiet)}h${String(end - x + 1)}v1h-${String(end - x + 1)}z`;
      x = end;
    }
  });
  const dim = size + 2 * quiet;
  return (
    <svg
      role="img"
      aria-label="QR code for the authenticator app"
      viewBox={`0 0 ${String(dim)} ${String(dim)}`}
      className="h-48 w-48 bg-surface"
      shapeRendering="crispEdges"
    >
      <rect width={dim} height={dim} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}

/** Runs a factor change, asking for a re-authentication when the server wants one. */
type Guard = <T>(call: () => Promise<Outcome<T>>) => Promise<Outcome<T> | null>;

const noGuard: Guard = (call) => call();

/** Groups a Base32 secret in fours for manual entry. */
function groupSecret(s: string): string {
  return s.replace(/(.{4})(?=.)/g, "$1 ");
}

function TOTPSetup(props: {
  readonly client: MFAClient;
  readonly guard: Guard;
  readonly startLabel: string;
  readonly onDone: (e: EnrolmentView) => void;
}) {
  const { client, guard } = props;
  const [setup, setSetup] = useState<TOTPSetupView | null>(null);
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function begin() {
    setPending(true);
    setError(null);
    try {
      const res = await guard(() => client.beginTOTP());
      if (res === null) {
        return;
      }
      if (res.ok) {
        setSetup(res.data);
      } else {
        setError(mfaMessage(res.problem));
      }
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  async function confirm(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const res = await guard(() => client.confirmTOTP(code.trim()));
      if (res === null) {
        return;
      }
      if (res.ok) {
        setSetup(null);
        props.onDone(res.data);
      } else {
        setError(mfaMessage(res.problem, "totp"));
        if (res.problem.code === "no_pending_setup") {
          setSetup(null);
        }
      }
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
      setCode("");
    }
  }

  if (setup === null) {
    return (
      <div className="space-y-2">
        <button
          type="button"
          disabled={pending}
          className={secondaryButton}
          onClick={() => {
            void begin();
          }}
        >
          {props.startLabel}
        </button>
        <ErrorText message={error} />
      </div>
    );
  }
  return (
    <form className="space-y-4" onSubmit={(e) => void confirm(e)}>
      <p className="text-sm text-ink-muted">
        Scan the QR code with your authenticator app, then enter the code it shows. The set-up expires after 10 minutes.
      </p>
      <QRCode size={setup.qr.size} rows={setup.qr.rows} />
      <p className="text-sm text-ink-muted">
        Cannot scan it? Enter this key in the app:{" "}
        <code className="break-all font-mono text-ink" aria-label="Setup key">
          {groupSecret(setup.secret)}
        </code>
      </p>
      <CodeInput label="Code from the app" numeric value={code} onChange={setCode} />
      <ErrorText message={error} />
      <div className="flex gap-3">
        <button type="submit" disabled={pending} className={primaryButton}>
          {pending ? "Confirming…" : "Confirm"}
        </button>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            setSetup(null);
            setError(null);
          }}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}

function SecurityKeySetup(props: {
  readonly client: MFAClient;
  readonly guard: Guard;
  readonly onDone: (e: EnrolmentView) => void;
}) {
  const { client, guard } = props;
  const [name, setName] = useState("Security key");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function register(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const opts = await guard(() => client.registrationOptions());
      if (opts === null) {
        return;
      }
      if (!opts.ok) {
        setError(mfaMessage(opts.problem, "webauthn"));
        return;
      }
      let credential: Record<string, unknown>;
      try {
        credential = await createCredential(opts.data);
      } catch (err) {
        setError(browserKeyMessage(err));
        return;
      }
      const res = await guard(() => client.registerKey(name.trim(), credential));
      if (res === null) {
        return;
      }
      if (res.ok) {
        setName("Security key");
        props.onDone(res.data);
      } else {
        setError(mfaMessage(res.problem, "webauthn"));
      }
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  if (!webauthnAvailable()) {
    return <p className="text-sm text-ink-muted">This browser does not support security keys.</p>;
  }
  return (
    <form className="space-y-3" onSubmit={(e) => void register(e)}>
      <label className={labelClass}>
        Name of the security key
        <input
          className={inputClass}
          type="text"
          required
          maxLength={64}
          value={name}
          onChange={(e) => {
            setName(e.target.value);
          }}
        />
      </label>
      <ErrorText message={error} />
      <button type="submit" disabled={pending} className={secondaryButton}>
        {pending ? "Waiting for the security key…" : "Register a security key"}
      </button>
    </form>
  );
}

/** Recovery codes, shown once. */
function RecoveryCodes(props: { readonly codes: readonly string[]; readonly onDone: () => void; readonly children?: ReactNode }) {
  return (
    <div className="space-y-4" role="region" aria-label="Recovery codes">
      <p className="text-sm text-ink-soft">
        Save these recovery codes somewhere safe, apart from your devices. Each code signs you in once if you lose your
        authenticator app or security key. They are shown only now.
      </p>
      <ol className="grid grid-cols-2 gap-2 font-mono text-sm">
        {props.codes.map((c) => (
          <li key={c} className="rounded border border-line bg-surface-alt px-2 py-1">
            {c}
          </li>
        ))}
      </ol>
      {props.children}
      <button type="button" className={primaryButton} onClick={props.onDone}>
        I have saved my recovery codes
      </button>
    </div>
  );
}

/** The mandatory set-up of a first factor after the sign-in. */
export function MFAEnrolmentForm({ client }: { readonly client: MFAClient }) {
  const [done, setDone] = useState<EnrolmentView | null>(null);

  function onDone(e: EnrolmentView) {
    if (e.recoveryCodes.length === 0) {
      e.finish();
      return;
    }
    setDone(e);
  }

  return (
    <section className={`mx-auto max-w-lg ${cardClass}`}>
      <h1 className="mb-2 text-xl font-semibold">Set up two-step verification</h1>
      {done === null ? (
        <div className="space-y-6">
          <p className="text-sm text-ink-muted">
            Every account needs a second factor besides the password. Set up an authenticator app or a security key to
            continue.
          </p>
          <div className="space-y-2">
            <h2 className="font-medium">Authenticator app</h2>
            <TOTPSetup client={client} guard={noGuard} startLabel="Set up an authenticator app" onDone={onDone} />
          </div>
          <div className="space-y-2">
            <h2 className="font-medium">Security key</h2>
            <SecurityKeySetup client={client} guard={noGuard} onDone={onDone} />
          </div>
        </div>
      ) : (
        <RecoveryCodes codes={done.recoveryCodes} onDone={done.finish} />
      )}
    </section>
  );
}

function formatDate(s: string | undefined): string {
  return s === undefined ? "never" : new Date(s).toLocaleDateString();
}

/** The own second factors on the account page; changes need a recent re-authentication. */
export function SecuritySettings({ client }: { readonly client: MFAClient }) {
  const queryClient = useQueryClient();
  const status = useQuery({
    queryKey: ["mfa-status"],
    queryFn: async () => {
      const res = await client.status();
      if (!res.ok) {
        throw new Error(String(res.problem.status));
      }
      return res.data;
    },
  });
  const { ask, dialog } = useReauthPrompt(client);
  const [codes, setCodes] = useState<readonly string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  const guard: Guard = async (call) => {
    const first = await call();
    if (first.ok || first.problem.code !== "reauthentication_required") {
      return first;
    }
    if (!(await ask())) {
      return null;
    }
    return call();
  };

  function refresh(message: string | null) {
    setNotice(message);
    setError(null);
    void queryClient.invalidateQueries({ queryKey: ["mfa-status"] });
  }

  async function change(call: () => Promise<Outcome<null>>, success: string) {
    setPending(true);
    setError(null);
    setNotice(null);
    try {
      const res = await guard(call);
      if (res === null) {
        return;
      }
      if (res.ok) {
        refresh(success);
      } else {
        setError(mfaMessage(res.problem));
      }
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  async function regenerate() {
    setPending(true);
    setError(null);
    setNotice(null);
    try {
      const res = await guard(() => client.newRecoveryCodes());
      if (res === null) {
        return;
      }
      if (res.ok) {
        setCodes(res.data);
        refresh(null);
      } else {
        setError(mfaMessage(res.problem));
      }
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  const s = status.data;
  return (
    <section className={`mx-auto max-w-md ${cardClass}`} aria-labelledby="mfa-heading">
      <h2 id="mfa-heading" className="mb-2 text-xl font-semibold">
        Two-step verification
      </h2>
      {status.isPending && <p className="text-sm text-ink-muted">Loading…</p>}
      {status.isError && <p className="text-sm text-red-700">The second factors could not be loaded.</p>}
      {s !== undefined && codes !== null && (
        <RecoveryCodes
          codes={codes}
          onDone={() => {
            setCodes(null);
          }}
        >
          <p className="text-sm text-ink-soft">Your previous recovery codes no longer work.</p>
        </RecoveryCodes>
      )}
      {s !== undefined && codes === null && (
        <div className="space-y-6">
          <p className="text-sm text-ink-muted">
            Changes here ask for your password and second factor again unless you confirmed them in the last 5 minutes.
          </p>
          <div className="space-y-2">
            <h3 className="font-medium">Authenticator app</h3>
            <p className="text-sm text-ink-muted">
              {s.totp === undefined
                ? "Not set up."
                : `Added on ${formatDate(s.totp.createdAt)}, last used ${formatDate(s.totp.lastUsedAt)}.`}
            </p>
            <div className="flex flex-wrap gap-3">
              <TOTPSetup
                client={client}
                guard={guard}
                startLabel={s.totp === undefined ? "Set up an authenticator app" : "Replace the authenticator app"}
                onDone={() => {
                  refresh("The authenticator app was set up.");
                }}
              />
              {s.totp !== undefined && (
                <button
                  type="button"
                  disabled={pending}
                  className={`self-start ${dangerButton}`}
                  onClick={() => {
                    void change(() => client.removeTOTP(), "The authenticator app was removed.");
                  }}
                >
                  Remove the authenticator app
                </button>
              )}
            </div>
          </div>
          <div className="space-y-2">
            <h3 className="font-medium">Security keys</h3>
            {s.securityKeys.length === 0 ? (
              <p className="text-sm text-ink-muted">None registered.</p>
            ) : (
              <ul className="divide-y divide-line text-sm">
                {s.securityKeys.map((k) => (
                  <li key={k.id} className="flex items-center justify-between gap-3 py-2">
                    <span>
                      <span className="font-medium">{k.name}</span>
                      <span className="block text-ink-muted">
                        Added on {formatDate(k.createdAt)}, last used {formatDate(k.lastUsedAt)}
                      </span>
                    </span>
                    <button
                      type="button"
                      disabled={pending}
                      className={dangerButton}
                      aria-label={`Remove ${k.name}`}
                      onClick={() => {
                        void change(() => client.removeKey(k.id), `${k.name} was removed.`);
                      }}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <SecurityKeySetup
              client={client}
              guard={guard}
              onDone={() => {
                refresh("The security key was registered.");
              }}
            />
          </div>
          <div className="space-y-2">
            <h3 className="font-medium">Recovery codes</h3>
            <p className="text-sm text-ink-muted">
              {s.recoveryCodesRemaining === 1 ? "1 unused recovery code." : `${String(s.recoveryCodesRemaining)} unused recovery codes.`}
            </p>
            <button
              type="button"
              disabled={pending}
              className={secondaryButton}
              onClick={() => {
                void regenerate();
              }}
            >
              Create new recovery codes
            </button>
          </div>
          <ErrorText message={error} />
          {notice !== null && (
            <p role="status" className="text-sm text-green-800">
              {notice}
            </p>
          )}
        </div>
      )}
      {dialog}
    </section>
  );
}

/**
 * useReauthPrompt returns ask, which shows the re-authentication dialog and
 * resolves to whether the user confirmed; render dialog in the page.
 */
export function useReauthPrompt(client: Pick<MFAClient, "reauthenticate" | "assertionOptions">): {
  ask: () => Promise<boolean>;
  dialog: ReactNode;
} {
  const [open, setOpen] = useState(false);
  const resolverRef = useRef<((confirmed: boolean) => void) | null>(null);

  function ask(): Promise<boolean> {
    return new Promise((resolve) => {
      resolverRef.current = resolve;
      setOpen(true);
    });
  }

  function finish(confirmed: boolean) {
    setOpen(false);
    resolverRef.current?.(confirmed);
    resolverRef.current = null;
  }

  const dialog = open ? (
    <ReauthDialog
      client={client}
      onConfirmed={() => {
        finish(true);
      }}
      onCancel={() => {
        finish(false);
      }}
    />
  ) : null;
  return { ask, dialog };
}

/** Password and second factor for sensitive actions. */
function ReauthDialog(props: {
  readonly client: Pick<MFAClient, "reauthenticate" | "assertionOptions">;
  readonly onConfirmed: () => void;
  readonly onCancel: () => void;
}) {
  const { client } = props;
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(proof: () => Promise<MFAProof | string>) {
    setPending(true);
    setError(null);
    try {
      const p = await proof();
      if (typeof p === "string") {
        setError(p);
        return;
      }
      const res = await client.reauthenticate(password, p);
      if (res.ok) {
        props.onConfirmed();
        return;
      }
      setError(mfaMessage(res.problem, p.method));
    } catch {
      setError("Something went wrong. Please try again later.");
    } finally {
      setPending(false);
      setPassword("");
      setCode("");
    }
  }

  return (
    <div className="fixed inset-0 z-10 flex items-center justify-center bg-black/50 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="reauth-heading"
        className="w-full max-w-sm rounded-lg border border-line bg-surface p-6 shadow-lg"
      >
        <h2 id="reauth-heading" className="mb-2 text-lg font-semibold">
          Confirm it is you
        </h2>
        <p className="mb-4 text-sm text-ink-muted">
          This change is sensitive. Enter your password and a code from your authenticator app, or use your security key.
          You will not be asked again for 5 minutes.
        </p>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => Promise.resolve({ method: "totp", code: code.trim() }));
          }}
        >
          <label className={labelClass}>
            Your password
            <input
              className={inputClass}
              type="password"
              name="password"
              autoComplete="current-password"
              required
              maxLength={512}
              autoFocus
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
              }}
            />
          </label>
          <CodeInput label="Authentication code" numeric value={code} onChange={setCode} />
          <ErrorText message={error} />
          <div className="flex flex-wrap justify-end gap-3">
            <button type="button" className={secondaryButton} onClick={props.onCancel}>
              Cancel
            </button>
            <button type="submit" disabled={pending} className={primaryButton}>
              {pending ? "Confirming…" : "Confirm"}
            </button>
          </div>
        </form>
        {webauthnAvailable() && (
          <button
            type="button"
            disabled={pending}
            className={`mt-3 w-full ${secondaryButton}`}
            onClick={() => {
              if (password === "") {
                setError("Enter your password first.");
                return;
              }
              void run(() => securityKeyProof(client));
            }}
          >
            Confirm with a security key
          </button>
        )}
      </div>
    </div>
  );
}

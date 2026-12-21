// Accepting a portal invitation. The link is
// /portal/invite#<token>: the token sits in the fragment, which browsers
// never send to a server, so it does not reach access logs or Referer
// headers. The page takes it out of the address bar at once and sends it
// only in request bodies. Accepting creates the account and starts a
// session whose next step is setting up a second factor.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useState, type SyntheticEvent } from "react";
import { ApiError } from "../shared/api";
import { minPasswordLength, newPasswordMessage, toProblem } from "../shared/problem";
import { Notice } from "../shared/Shell";
import { cardClass, inputClass, labelClass, primaryButton } from "../shared/ui";
import { api } from "./api/client";
import { portalSessionQueryKey } from "./session";

/** The token of the current address, read once per page load. */
let pageToken: string | null = null;

/**
 * readInvitationToken returns the token of the link and removes it from the
 * address bar (and so from the browser history). Exported for tests.
 */
function readInvitationToken(): string {
  if (pageToken === null || window.location.hash.length > 1) {
    pageToken = window.location.hash.slice(1);
    if (window.location.hash !== "") {
      window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
    }
  }
  return pageToken;
}

class InvalidInvitation extends Error {}

async function inspect(token: string) {
  const { data, response } = await api.POST("/invitation/inspect", { body: { token } });
  if (data !== undefined) {
    return data;
  }
  if (response.status === 404 || response.status === 400) {
    throw new InvalidInvitation("invalid invitation");
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

const invalidText =
  "This invitation link cannot be used. It may have expired, been used already or been replaced by a newer one. Ask your contact for a new invitation.";

/** User-facing message for a refused acceptance. */
function acceptErrorMessage(response: Response, body: unknown): string {
  const p = toProblem(response, body);
  const policy = newPasswordMessage(p, "The password");
  if (policy !== null) {
    return policy;
  }
  switch (p.code) {
    case "invitation_invalid":
      return invalidText;
    case "email_taken":
      return "An account with this e-mail address exists already. Ask your contact for a new invitation.";
    case "invalid_field":
      return "The name is missing or not valid.";
    case undefined:
    default:
  }
  if (p.status === 429) {
    return "Too many attempts. Please wait a few minutes and try again.";
  }
  return "Something went wrong. Please try again later.";
}

export function InvitePage() {
  const [token] = useState(readInvitationToken);
  const invitation = useQuery({
    queryKey: ["portal-invitation"],
    queryFn: () => inspect(token),
    enabled: token !== "",
    staleTime: Infinity,
  });

  if (token === "") {
    return <Notice heading="Invitation">{invalidText}</Notice>;
  }
  if (invitation.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (invitation.isError) {
    return (
      <Notice heading="Invitation">
        {invitation.error instanceof InvalidInvitation
          ? invalidText
          : "The invitation could not be checked. Please try again later."}
      </Notice>
    );
  }
  return (
    <AcceptForm
      token={token}
      email={invitation.data.email}
      suggestedName={invitation.data.display_name}
      expiresAt={invitation.data.expires_at}
    />
  );
}

function AcceptForm({
  token,
  email,
  suggestedName,
  expiresAt,
}: {
  readonly token: string;
  readonly email: string;
  readonly suggestedName: string;
  readonly expiresAt: string;
}) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [name, setName] = useState(suggestedName);
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (password !== repeat) {
      setError("The two passwords do not match.");
      return;
    }
    setPending(true);
    try {
      const { data, error: body, response } = await api.POST("/invitation/accept", {
        body: { token, password, display_name: name },
      });
      if (data !== undefined) {
        queryClient.setQueryData(portalSessionQueryKey, data);
        await navigate({ to: "/" });
        return;
      }
      setError(acceptErrorMessage(response, body));
    } catch {
      setError("The server could not be reached. Please try again later.");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className={`${cardClass} mx-auto max-w-lg`} aria-labelledby="invite-heading">
      <h1 id="invite-heading" className="mb-2 text-xl font-semibold">
        Set up your portal account
      </h1>
      <p className="mb-4 text-sm text-ink-muted">
        You were invited to the client portal. Your account signs in with <strong>{email}</strong>. Choose a password;
        next you set up a second factor. The invitation is valid until {new Date(expiresAt).toLocaleString()}.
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
        {/* Lets password managers store the new credentials under the right address. */}
        <input type="hidden" name="username" autoComplete="username" value={email} />
        <label className={labelClass}>
          Your name
          <input
            className={inputClass}
            required
            maxLength={200}
            autoComplete="name"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
            }}
          />
        </label>
        <label className={labelClass}>
          Password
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
          Repeat password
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
        <button type="submit" disabled={pending} className={primaryButton}>
          {pending ? "Creating account…" : "Create account"}
        </button>
      </form>
    </section>
  );
}

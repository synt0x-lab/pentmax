// Clients and contacts. Admins manage them; pentesters
// see the clients of their engagements read-only, without the internal
// notes (the server enforces both). Every change carries the version it was based on (If-Match): when
// someone else changed the record in the meantime, the server refuses with
// 412 and the page reloads the current data instead of overwriting it.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type SyntheticEvent } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import { Notice } from "../shared/Shell";
import {
  cardClass,
  dangerButton,
  inputClass,
  labelClass,
  primaryButton,
  secondaryButton,
} from "../shared/ui";
import {
  api,
  type Client,
  type ClientInput,
  type ClientSummary,
  type Contact,
  type ContactInput,
} from "./api/client";
import { usePasswordResetAvailable } from "./passwordReset";
import { useReauth } from "./reauth";

const clientsQueryKey = ["clients"] as const;
const clientQueryKey = (id: string) => ["clients", id] as const;

/** Field limits of the API (api/internal.openapi.yaml). */
const limits = {
  name: 200,
  title: 200,
  email: 254,
  phone: 50,
  notes: 10000,
} as const;

const ifMatch = (version: number) => ({
  header: { "If-Match": `"${String(version)}"` },
});

async function fetchClients(): Promise<readonly ClientSummary[]> {
  const { data, response } = await api.GET("/clients");
  if (data !== undefined) {
    return responseArray(data.clients);
  }
  throw new ApiError(
    response.status,
    response.headers.get("X-Request-ID") ?? undefined,
  );
}

async function fetchClient(id: string): Promise<Client | null> {
  const { data, response } = await api.GET("/clients/{id}", {
    params: { path: { id } },
  });
  if (data !== undefined) {
    return { ...data, contacts: responseArray(data.contacts) };
  }
  if (response.status === 404) {
    return null;
  }
  throw new ApiError(
    response.status,
    response.headers.get("X-Request-ID") ?? undefined,
  );
}

const fieldNames: Partial<Record<string, string>> = {
  name: "name",
  notes: "notes",
  title: "title",
  email: "e-mail address",
  phone: "phone number",
};

/** User-facing message for a refused change of a client or contact. */
function clientErrorMessage(p: Problem): string {
  switch (p.code) {
    case "version_mismatch":
      return "Someone else changed this in the meantime. The current data was loaded; check it and try again.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "email_taken":
      return "This e-mail address already belongs to another contact.";
    case "client_in_use":
      return "This client has engagements. Delete its engagements first.";
    case "portal_access":
      return "This contact has a portal account: its e-mail address cannot be changed, and neither the contact nor its client can be deleted.";
    case "invalid_field": {
      const name = p.field === undefined ? undefined : fieldNames[p.field];
      return name === undefined
        ? "Some of the entered values are not valid."
        : `The ${name} is missing or not valid.`;
    }
    case undefined:
    default:
  }
  switch (p.status) {
    case 400:
      return "Some of the entered values are not valid.";
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "The client or contact no longer exists.";
    default:
      return "The change could not be saved. Please try again later.";
  }
}

interface CallResult {
  readonly error?: unknown;
  readonly response: Response;
}

/** User-facing message for a refused portal invitation or revocation. */
function portalAccessMessage(p: Problem): string | null {
  switch (p.code) {
    case "no_email":
      return "The contact needs an e-mail address to sign in with. Add one first.";
    case "portal_access":
      return "The contact already has portal access.";
    case "email_taken":
      return "An account with the contact's e-mail address exists already. Portal accounts need their own address.";
    case "no_portal_access":
      return "The contact has no portal access.";
    case "no_invitation":
      return "The contact has no pending invitation.";
    case "mail_unavailable":
      return "Outbound mail is not configured. Create a link and hand it over instead.";
    case "reauthentication_required":
      return "Your password confirmation has expired. Please try again.";
    case undefined:
    default:
      return null;
  }
}

/**
 * Runs a change; returns whether it succeeded. Messages go to the page.
 * Changes that need a recent re-authentication ask for it and are repeated
 * once; messages, if given, explains refusals first.
 */
type Perform = (
  success: string,
  call: () => Promise<CallResult>,
  messages?: (p: Problem) => string | null,
) => Promise<boolean>;

function formatTime(s: string): string {
  return new Date(s).toLocaleString();
}

function usePerform(
  setMessage: (m: { ok: boolean; text: string } | null) => void,
  guard: <R extends CallResult>(call: () => Promise<R>) => Promise<R | null>,
): Perform {
  const queryClient = useQueryClient();
  return async (success, call, messages) => {
    setMessage(null);
    let result: CallResult | null;
    try {
      result = await guard(call);
    } catch {
      setMessage({
        ok: false,
        text: "The server could not be reached. Please try again later.",
      });
      return false;
    }
    if (result === null) {
      return false; // password confirmation cancelled
    }
    // Success or not, the shown data may be stale now (412, 404).
    await queryClient.invalidateQueries({ queryKey: clientsQueryKey });
    if (result.response.ok) {
      setMessage({ ok: true, text: success });
      return true;
    }
    const p = toProblem(result.response, result.error);
    setMessage({
      ok: false,
      text: messages?.(p) ?? clientErrorMessage(p),
    });
    return false;
  };
}

/** canEdit shows the admin controls; the server refuses changes from others. */
export function ClientsPage({ canEdit, openId }: { readonly canEdit: boolean; readonly openId?: string | undefined }) {
  const clients = useQuery({
    queryKey: clientsQueryKey,
    queryFn: fetchClients,
  });
  const [selectedId, setSelectedId] = useState<string | null>(openId ?? null);
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(
    null,
  );
  const { guard, dialog } = useReauth();
  const perform = usePerform(setMessage, guard);

  if (clients.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (clients.isError) {
    return (
      <Notice heading="Clients">
        The client list could not be loaded. Please try again later.
      </Notice>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold tracking-tight text-ink">Clients</h1>
        {canEdit && !creating && (
          <button
            type="button"
            className={primaryButton}
            onClick={() => {
              setCreating(true);
              setMessage(null);
            }}
          >
            New client
          </button>
        )}
      </div>

      {message !== null &&
        (message.ok ? (
          <p
            role="status"
            className="rounded-md bg-green-50 px-4 py-2 text-sm text-green-900"
          >
            {message.text}
          </p>
        ) : (
          <p
            role="alert"
            className="rounded-md bg-red-50 px-4 py-2 text-sm text-red-800"
          >
            {message.text}
          </p>
        ))}

      {canEdit && creating && (
        <section className={cardClass} aria-labelledby="create-client-heading">
          <h2 id="create-client-heading" className="mb-4 text-lg font-semibold">
            New client
          </h2>
          <ClientForm
            submitLabel="Create client"
            onCancel={() => {
              setCreating(false);
            }}
            onSubmit={async (body) => {
              let createdId: string | undefined;
              const ok = await perform(
                `${body.name} was created.`,
                async () => {
                  const r = await api.POST("/clients", { body });
                  createdId = r.data?.id;
                  return r;
                },
              );
              if (ok) {
                setCreating(false);
                setSelectedId(createdId ?? null);
              }
              return ok;
            }}
          />
        </section>
      )}

      {clients.data.length === 0 ? (
        <p className="text-ink-muted">
          {canEdit
            ? "There are no clients yet."
            : "None of your engagements has a client yet."}
        </p>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line bg-surface shadow-sm">
          <table className="min-w-full divide-y divide-line text-sm">
            <thead className="bg-surface-alt text-left text-ink-muted">
              <tr>
                <th scope="col" className="px-4 py-2 font-medium">
                  Name
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Contacts
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Last changed
                </th>
                <th scope="col" className="px-4 py-2">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {clients.data.map((c) => (
                <tr
                  key={c.id}
                  className={c.id === selectedId ? "bg-surface-alt" : undefined}
                >
                  <td className="px-4 py-2">{c.name}</td>
                  <td className="px-4 py-2">{c.contact_count}</td>
                  <td className="px-4 py-2 text-ink-muted">
                    {formatTime(c.updated_at)}
                  </td>
                  <td className="px-4 py-2 text-right">
                    <button
                      type="button"
                      className={secondaryButton}
                      aria-label={`Open ${c.name}`}
                      onClick={() => {
                        setSelectedId(c.id);
                        setMessage(null);
                      }}
                    >
                      Open
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selectedId !== null && (
        <ClientDetail
          key={selectedId}
          clientId={selectedId}
          canEdit={canEdit}
          perform={perform}
          onClose={() => {
            setSelectedId(null);
          }}
        />
      )}
      {dialog}
    </div>
  );
}

function TextField({
  label,
  value,
  onChange,
  maxLength,
  required = false,
  type = "text",
  disabled = false,
  hint,
}: {
  readonly label: string;
  readonly value: string;
  readonly onChange: (v: string) => void;
  readonly maxLength: number;
  readonly required?: boolean;
  readonly type?: "text" | "email" | "tel";
  readonly disabled?: boolean;
  readonly hint?: string;
}) {
  return (
    <label className={labelClass}>
      {label}
      <input
        className={inputClass}
        type={type}
        required={required}
        maxLength={maxLength}
        disabled={disabled}
        autoComplete="off"
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
      />
      {hint !== undefined && (
        <span className="mt-1 block text-xs font-normal text-ink-muted">
          {hint}
        </span>
      )}
    </label>
  );
}

function NotesField({
  value,
  onChange,
}: {
  readonly value: string;
  readonly onChange: (v: string) => void;
}) {
  return (
    <label className={`${labelClass} sm:col-span-2`}>
      Notes
      <textarea
        className={inputClass}
        rows={3}
        maxLength={limits.notes}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
      />
    </label>
  );
}

function ClientForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial?: ClientInput;
  readonly submitLabel: string;
  readonly onSubmit: (body: ClientInput) => Promise<boolean>;
  readonly onCancel?: () => void;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [pending, setPending] = useState(false);
  const unchanged = initial?.name === name && notes === (initial.notes ?? "");

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await onSubmit({ name, notes });
    setPending(false);
  }

  return (
    <form
      className="grid gap-4 sm:grid-cols-2"
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <TextField
        label="Name"
        value={name}
        onChange={setName}
        maxLength={limits.name}
        required
      />
      <NotesField value={notes} onChange={setNotes} />
      <div className="flex gap-3 sm:col-span-2">
        <button
          type="submit"
          disabled={pending || unchanged}
          className={primaryButton}
        >
          {submitLabel}
        </button>
        {onCancel !== undefined && (
          <button type="button" className={secondaryButton} onClick={onCancel}>
            Cancel
          </button>
        )}
      </div>
    </form>
  );
}

function ContactForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  readonly initial?: Contact;
  readonly submitLabel: string;
  readonly onSubmit: (body: ContactInput) => Promise<boolean>;
  readonly onCancel: () => void;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [title, setTitle] = useState(initial?.title ?? "");
  const [email, setEmail] = useState(initial?.email ?? "");
  const [phone, setPhone] = useState(initial?.phone ?? "");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [pending, setPending] = useState(false);
  const portal = initial?.portal_access === true;

  async function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    await onSubmit({ name, title, email, phone, notes });
    setPending(false);
  }

  return (
    <form
      className="grid gap-4 sm:grid-cols-2"
      aria-label={
        initial === undefined ? "New contact" : `Edit ${initial.name}`
      }
      onSubmit={(e) => {
        void submit(e);
      }}
    >
      <TextField
        label="Name"
        value={name}
        onChange={setName}
        maxLength={limits.name}
        required
      />
      <TextField
        label="Title"
        value={title}
        onChange={setTitle}
        maxLength={limits.title}
      />
      <TextField
        label="E-mail address"
        type="email"
        value={email}
        onChange={setEmail}
        maxLength={limits.email}
        disabled={portal}
        {...(portal
          ? {
              hint: "This address is the contact's portal sign-in and cannot be changed.",
            }
          : { hint: "Optional. Each address can belong to one contact only." })}
      />
      <TextField
        label="Phone"
        type="tel"
        value={phone}
        onChange={setPhone}
        maxLength={limits.phone}
      />
      <NotesField value={notes} onChange={setNotes} />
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

/** A delete button that asks for confirmation in place. */
function DeleteButton(props: {
  readonly label: string;
  readonly question: string;
  readonly onConfirm: () => void;
  readonly disabled?: boolean;
}) {
  return <ConfirmButton {...props} confirmLabel="Yes, delete" />;
}

/** A destructive button that asks for confirmation in place. */
function ConfirmButton({
  label,
  question,
  confirmLabel,
  onConfirm,
  disabled = false,
}: {
  readonly label: string;
  readonly question: string;
  readonly confirmLabel: string;
  readonly onConfirm: () => void;
  readonly disabled?: boolean;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button
        type="button"
        className={dangerButton}
        disabled={disabled}
        onClick={() => {
          setAsking(true);
        }}
      >
        {label}
      </button>
    );
  }
  return (
    <span
      role="group"
      aria-label={question}
      className="inline-flex flex-wrap items-center gap-2 text-sm"
    >
      <span className="text-red-800">{question}</span>
      <button
        type="button"
        className={dangerButton}
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
      >
        {confirmLabel}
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

interface ClientDetailProps {
  readonly clientId: string;
  readonly canEdit: boolean;
  readonly perform: Perform;
  readonly onClose: () => void;
}

function ClientDetail({
  clientId,
  canEdit,
  perform,
  onClose,
}: ClientDetailProps) {
  const client = useQuery({
    queryKey: clientQueryKey(clientId),
    queryFn: () => fetchClient(clientId),
  });
  // A contact ID, "new" for the add form, or null.
  const [editingContact, setEditingContact] = useState<string | null>(null);
  // The link of the invitation just created; shown once.
  const [invitation, setInvitation] = useState<InvitationLink | null>(null);
  // Outbound mail is configured exactly when self-service reset is
  // available.
  const mailAvailable = usePasswordResetAvailable();

  if (client.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (client.isError) {
    return (
      <Notice heading="Client">
        The client could not be loaded. Please try again later.
      </Notice>
    );
  }
  if (client.data === null) {
    return null; // deleted; the list no longer shows it
  }
  const c = client.data;
  const path = { path: { id: c.id } };
  const hasPortal = c.contacts.some((k) => k.portal_access);

  return (
    <section
      className={`${cardClass} space-y-6`}
      aria-labelledby="client-detail-heading"
    >
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 id="client-detail-heading" className="text-lg font-semibold">
            {c.name}
          </h2>
          <p className="text-sm text-ink-muted">
            Created {formatTime(c.created_at)} · last changed{" "}
            {formatTime(c.updated_at)}
          </p>
        </div>
        <button type="button" className={secondaryButton} onClick={onClose}>
          Close
        </button>
      </div>

      {/* Keyed by version: after a save or a reload the form shows the stored data. */}
      {canEdit && (
        <ClientForm
          key={c.version}
          initial={{ name: c.name, notes: c.notes ?? "" }}
          submitLabel="Save client"
          onSubmit={(body) =>
            perform("The client was saved.", () =>
              api.PUT("/clients/{id}", {
                params: { ...path, ...ifMatch(c.version) },
                body,
              }),
            )
          }
        />
      )}

      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold">Contacts</h3>
          {canEdit && editingContact === null && (
            <button
              type="button"
              className={secondaryButton}
              onClick={() => {
                setEditingContact("new");
              }}
            >
              Add contact
            </button>
          )}
        </div>
        {editingContact === "new" && (
          <ContactForm
            submitLabel="Add contact"
            onCancel={() => {
              setEditingContact(null);
            }}
            onSubmit={async (body) => {
              const ok = await perform(`${body.name} was added.`, () =>
                api.POST("/clients/{id}/contacts", { params: path, body }),
              );
              if (ok) {
                setEditingContact(null);
              }
              return ok;
            }}
          />
        )}
        {invitation !== null && (
          <InvitationLinkBox
            link={invitation}
            onDone={() => {
              setInvitation(null);
            }}
          />
        )}
        {c.contacts.length === 0 ? (
          <p className="text-sm text-ink-muted">No contacts yet.</p>
        ) : (
          <ul className="divide-y divide-line rounded-md border border-line">
            {c.contacts.map((k) => (
              <li key={k.id} className="space-y-3 px-4 py-3">
                {editingContact === k.id ? (
                  <ContactForm
                    key={k.version}
                    initial={k}
                    submitLabel="Save contact"
                    onCancel={() => {
                      setEditingContact(null);
                    }}
                    onSubmit={async (body) => {
                      const ok = await perform("The contact was saved.", () =>
                        api.PUT("/clients/{id}/contacts/{contactId}", {
                          params: {
                            path: { id: c.id, contactId: k.id },
                            ...ifMatch(k.version),
                          },
                          body,
                        }),
                      );
                      if (ok) {
                        setEditingContact(null);
                      }
                      return ok;
                    }}
                  />
                ) : (
                  <ContactRow
                    contact={k}
                    canEdit={canEdit}
                    editDisabled={editingContact !== null}
                    onEdit={() => {
                      setEditingContact(k.id);
                    }}
                    onDelete={() => {
                      void perform(`${k.name} was deleted.`, () =>
                        api.DELETE("/clients/{id}/contacts/{contactId}", {
                          params: {
                            path: { id: c.id, contactId: k.id },
                            ...ifMatch(k.version),
                          },
                        }),
                      );
                    }}
                    mailAvailable={mailAvailable}
                    onInvite={(sendEmail) => {
                      setInvitation(null);
                      let created: InvitationLink | null = null;
                      void perform(
                        sendEmail
                          ? `An invitation e-mail is on its way to ${k.email ?? k.name}.`
                          : `An invitation for ${k.name} was created.`,
                        async () => {
                          const r = await api.POST(
                            "/clients/{id}/contacts/{contactId}/invitation",
                            {
                              params: { path: { id: c.id, contactId: k.id } },
                              body: { send_email: sendEmail },
                            },
                          );
                          // A mailed link is not shown: it went to the contact only.
                          if (r.data?.token !== undefined) {
                            created = {
                              contact: k.name,
                              url: invitationURL(r.data.token, r.data.portal_url),
                              expiresAt: r.data.expires_at,
                            };
                          }
                          return r;
                        },
                        portalAccessMessage,
                      ).then((ok) => {
                        if (ok && created !== null) {
                          setInvitation(created);
                        }
                      });
                    }}
                    onCancelInvitation={() => {
                      void perform(
                        `The invitation for ${k.name} was cancelled; the link no longer works.`,
                        () =>
                          api.DELETE(
                            "/clients/{id}/contacts/{contactId}/invitation",
                            { params: { path: { id: c.id, contactId: k.id } } },
                          ),
                        portalAccessMessage,
                      );
                    }}
                    onRevokeAccess={() => {
                      void perform(
                        `The portal access of ${k.name} was revoked. The portal account was removed and its sessions ended.`,
                        () =>
                          api.POST(
                            "/clients/{id}/contacts/{contactId}/portal-access/revoke",
                            { params: { path: { id: c.id, contactId: k.id } } },
                          ),
                        portalAccessMessage,
                      );
                    }}
                  />
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      {canEdit && (
        <div className="border-t border-line pt-4">
          {hasPortal ? (
            <p className="text-sm text-ink-muted">
              This client cannot be deleted while one of its contacts has a
              portal account. Revoke the portal access first.
            </p>
          ) : (
            <DeleteButton
              label="Delete client"
              question={`Delete ${c.name} and its ${String(c.contacts.length)} contacts?`}
              onConfirm={() => {
                void perform(`${c.name} was deleted.`, () =>
                  api.DELETE("/clients/{id}", {
                    params: { ...path, ...ifMatch(c.version) },
                  }),
                ).then((ok) => {
                  if (ok) {
                    onClose();
                  }
                });
              }}
            />
          )}
        </div>
      )}
    </section>
  );
}

function ContactRow({
  contact: k,
  canEdit,
  editDisabled,
  mailAvailable,
  onEdit,
  onDelete,
  onInvite,
  onCancelInvitation,
  onRevokeAccess,
}: {
  readonly contact: Contact;
  readonly canEdit: boolean;
  readonly editDisabled: boolean;
  /** Whether invitations can go out by e-mail. */
  readonly mailAvailable: boolean;
  readonly onEdit: () => void;
  readonly onDelete: () => void;
  readonly onInvite: (sendEmail: boolean) => void;
  readonly onCancelInvitation: () => void;
  readonly onRevokeAccess: () => void;
}) {
  const invited = k.portal_invitation_expires_at;
  const details = [k.title, k.email, k.phone].filter(
    (s): s is string => s !== undefined && s !== "",
  );
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="text-sm">
        <p className="font-medium">
          {k.name}
          {k.portal_access && (
            <span className="ml-2 rounded bg-slate-200 px-2 py-0.5 text-xs text-slate-800">
              Portal access
            </span>
          )}
          {invited !== undefined && (
            <span className="ml-2 rounded bg-amber-100 px-2 py-0.5 text-xs text-amber-900">
              Invited until {formatTime(invited)}
            </span>
          )}
        </p>
        {details.length > 0 && (
          <p className="text-ink-muted">{details.join(" · ")}</p>
        )}
        {k.notes !== "" && (
          <p className="whitespace-pre-line text-ink-muted">{k.notes}</p>
        )}
      </div>
      {canEdit && (
        <div className="flex gap-2">
          <button
            type="button"
            className={secondaryButton}
            disabled={editDisabled}
            aria-label={`Edit ${k.name}`}
            onClick={onEdit}
          >
            Edit
          </button>
          {!k.portal_access && k.email !== undefined && k.email !== "" && mailAvailable && (
            <button
              type="button"
              className={secondaryButton}
              disabled={editDisabled}
              aria-label={`E-mail ${invited === undefined ? "an invitation" : "a new invitation"} to ${k.name}`}
              onClick={() => {
                onInvite(true);
              }}
            >
              {invited === undefined ? "E-mail invitation" : "E-mail new link"}
            </button>
          )}
          {!k.portal_access && k.email !== undefined && k.email !== "" && (
            <button
              type="button"
              className={secondaryButton}
              disabled={editDisabled}
              aria-label={`${invited === undefined ? "Invite" : "New invitation link for"} ${k.name}`}
              onClick={() => {
                onInvite(false);
              }}
            >
              {invited === undefined ? "Invite to portal" : "New link"}
            </button>
          )}
          {invited !== undefined && (
            <button
              type="button"
              className={secondaryButton}
              disabled={editDisabled}
              aria-label={`Cancel the invitation of ${k.name}`}
              onClick={onCancelInvitation}
            >
              Cancel invitation
            </button>
          )}
          {k.portal_access ? (
            <ConfirmButton
              label="Revoke portal access"
              question={`Revoke the portal access of ${k.name}? The portal account is removed for good.`}
              confirmLabel="Yes, revoke"
              disabled={editDisabled}
              onConfirm={onRevokeAccess}
            />
          ) : (
            <DeleteButton
              label="Delete"
              question={`Delete ${k.name}?`}
              disabled={editDisabled}
              onConfirm={onDelete}
            />
          )}
        </div>
      )}
    </div>
  );
}

interface InvitationLink {
  readonly contact: string;
  readonly url: string;
  readonly expiresAt: string;
}

/**
 * invitationURL builds the link of an invitation. The token goes into the
 * fragment, which browsers never send to a server. Without a
 * configured portal.url the portal is on the origin of this application.
 */
export function invitationURL(token: string, portalURL: string | undefined): string {
  const origin = portalURL ?? window.location.origin;
  return `${origin}/portal/invite#${token}`;
}

/** Shows a new invitation link once, with a copy button. */
function InvitationLinkBox({ link, onDone }: { readonly link: InvitationLink; readonly onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div role="region" aria-label="Invitation link" className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-4 text-sm">
      <p className="font-medium text-amber-900">
        Invitation link for {link.contact}, valid until {formatTime(link.expiresAt)}
      </p>
      <p className="text-amber-900">
        Hand it over through a trusted channel. It is shown only now; anyone with the link can create the account
        until it is used, expires or is cancelled.
      </p>
      <input className={inputClass} readOnly aria-label="Invitation link" value={link.url} onFocus={(e) => { e.target.select(); }} />
      <div className="flex gap-2">
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            void navigator.clipboard.writeText(link.url).then(
              () => {
                setCopied(true);
              },
              () => {
                setCopied(false);
              },
            );
          }}
        >
          {copied ? "Copied" : "Copy link"}
        </button>
        <button type="button" className={secondaryButton} onClick={onDone}>
          Done
        </button>
      </div>
    </div>
  );
}
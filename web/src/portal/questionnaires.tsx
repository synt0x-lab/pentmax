// Scoping questionnaires in the portal. Every portal user
// of the client may answer: the answers are one shared draft, saved with
// If-Match so that two people cannot overwrite each other unnoticed.
// Submitting locks the questionnaire until the team returns it.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { ApiError, responseArray } from "../shared/api";
import { toProblem, type Problem } from "../shared/problem";
import {
  answerReasonText,
  AnswersView,
  parseSpec,
  QuestionnaireFields,
  toAnswers,
  toValues,
  type FormSpec,
  type FormValues,
} from "../shared/questionnaire";
import { Notice } from "../shared/Shell";
import { cardClass, primaryButton, secondaryButton } from "../shared/ui";
import { api, type PortalQuestionnaire, type PortalQuestionnaireSummary } from "./api/client";

const listKey = (engagementId: string) => ["portal-engagements", engagementId, "questionnaires"] as const;

const ifMatch = (version: number) => ({ header: { "If-Match": `"${String(version)}"` } });

function formatDate(s: string | undefined): string {
  return s === undefined ? "" : new Date(s).toLocaleDateString();
}

function statusText(q: PortalQuestionnaireSummary): string {
  if (q.state === "submitted") {
    return `Submitted ${formatDate(q.submitted_at)}`;
  }
  if (q.return_reason !== undefined) {
    return "Returned for changes";
  }
  if (!q.editable) {
    return "Closed";
  }
  return q.answered_at === undefined ? "Waiting for your answers" : "Draft saved";
}

/** The questionnaires of an engagement, on its page. */
export function QuestionnaireList({ engagementId }: { readonly engagementId: string }) {
  const list = useQuery({
    queryKey: listKey(engagementId),
    queryFn: async () => {
      const { data, response } = await api.GET("/engagements/{engagementId}/questionnaires", {
        params: { path: { engagementId } },
      });
      if (data !== undefined) {
        return responseArray(data.questionnaires);
      }
      throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
    },
  });
  if (list.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (list.isError) {
    return <p role="alert">The questionnaires could not be loaded. Please try again later.</p>;
  }
  if (list.data.length === 0) {
    return null;
  }
  return (
    <section className="space-y-2" aria-labelledby="questionnaires-heading">
      <h2 id="questionnaires-heading" className="font-semibold">
        Questionnaires
      </h2>
      <ul className="divide-y divide-line rounded-md border border-line">
        {list.data.map((q) => (
          <li key={q.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-sm">
            <Link
              to="/engagements/$engagementId/questionnaires/$questionnaireId"
              params={{ engagementId, questionnaireId: q.id }}
              className="font-medium text-ink hover:underline"
            >
              {q.title}
            </Link>
            <span className={q.editable ? "font-medium text-amber-800" : "text-ink-muted"}>{statusText(q)}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** User-facing message for a refused save or submission. */
function answerErrorMessage(p: Problem): string {
  switch (p.code) {
    case "invalid_answers":
      return p.fields?.some((f) => f.field === "answers") === true
        ? answerReasonText(p.fields.find((f) => f.field === "answers")?.reason ?? "invalid")
        : "Some answers need your attention; see the marked questions.";
    case "version_mismatch":
      return "Someone else from your organization changed the answers in the meantime. Load their version and apply your changes again.";
    case "questionnaire_submitted":
      return "This questionnaire has been submitted already.";
    case "engagement_state":
      return "This questionnaire can no longer be changed: the testing phase is over.";
    case "precondition_required":
      return "The page is out of date. Reload it and try again.";
    case "rate_limited":
      return "Too many changes in a short time. Wait a moment and try again.";
    case undefined:
    default:
  }
  switch (p.status) {
    case 401:
      return "Your session has ended. Please sign in again.";
    case 404:
      return "This questionnaire no longer exists.";
    default:
      return "The answers could not be saved. Please try again later.";
  }
}

async function fetchQuestionnaire(engagementId: string, questionnaireId: string): Promise<PortalQuestionnaire | null> {
  const { data, response } = await api.GET("/engagements/{engagementId}/questionnaires/{questionnaireId}", {
    params: { path: { engagementId, questionnaireId } },
  });
  if (data !== undefined) {
    return data;
  }
  if (response.status === 404 || response.status === 400) {
    return null;
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

export function QuestionnairePage({
  engagementId,
  questionnaireId,
}: {
  readonly engagementId: string;
  readonly questionnaireId: string;
}) {
  const queryKey = [...listKey(engagementId), questionnaireId];
  const qn = useQuery({ queryKey, queryFn: () => fetchQuestionnaire(engagementId, questionnaireId) });
  if (qn.isPending) {
    return <p className="text-ink-muted">Loading…</p>;
  }
  if (qn.isError) {
    return <Notice heading="Questionnaire">The questionnaire could not be loaded. Please try again later.</Notice>;
  }
  if (qn.data === null) {
    return <Notice heading="Questionnaire">This questionnaire does not exist.</Notice>;
  }
  const q = qn.data;
  const spec = parseSpec(q.schema);
  return (
    <section className={`${cardClass} space-y-4`} aria-labelledby="questionnaire-heading">
      <Link to="/engagements/$engagementId" params={{ engagementId }} className="text-sm text-ink-muted hover:underline">
        ← Back to the engagement
      </Link>
      <h1 id="questionnaire-heading" className="text-xl font-semibold">
        {q.title}
      </h1>
      {spec === null ? (
        <p role="alert">This questionnaire cannot be shown. Please contact the testing team.</p>
      ) : q.editable ? (
        // Keyed by version: loading someone else's answers resets the form.
        <AnswerForm key={q.version} engagementId={engagementId} questionnaire={q} spec={spec} />
      ) : (
        <>
          <p className="text-sm text-ink-muted">
            {q.state === "submitted"
              ? `Submitted on ${formatDate(q.submitted_at)}. The testing team will contact you if anything is missing.`
              : "This questionnaire can no longer be changed."}
          </p>
          <AnswersView spec={spec} answers={q.answers} />
        </>
      )}
    </section>
  );
}

function AnswerForm({
  engagementId,
  questionnaire: q,
  spec,
}: {
  readonly engagementId: string;
  readonly questionnaire: PortalQuestionnaire;
  readonly spec: FormSpec;
}) {
  const queryClient = useQueryClient();
  const [values, setValues] = useState<FormValues>(() => toValues(spec, q.answers));
  const [version, setVersion] = useState(q.version);
  const [errors, setErrors] = useState<Readonly<Record<string, string>>>({});
  const [message, setMessage] = useState<{ ok: boolean; text: string; stale?: boolean } | null>(null);
  const [pending, setPending] = useState(false);
  const params = { path: { engagementId, questionnaireId: q.id } };

  async function send(submit: boolean) {
    setPending(true);
    setMessage(null);
    setErrors({});
    const body = { answers: toAnswers(spec, values) };
    try {
      const call = submit
        ? api.POST("/engagements/{engagementId}/questionnaires/{questionnaireId}/submit", {
            params: { ...params, ...ifMatch(version) },
            body,
          })
        : api.PUT("/engagements/{engagementId}/questionnaires/{questionnaireId}/answers", {
            params: { ...params, ...ifMatch(version) },
            body,
          });
      const { data, error, response } = await call;
      if (data !== undefined) {
        setVersion(data.version);
        if (submit) {
          await queryClient.invalidateQueries({ queryKey: listKey(engagementId) });
          return;
        }
        setMessage({ ok: true, text: "Your answers were saved. You can continue later." });
        await queryClient.invalidateQueries({ queryKey: listKey(engagementId), exact: true });
        return;
      }
      const p = toProblem(response, error);
      const byField: Record<string, string> = {};
      for (const f of p.fields ?? []) {
        if (f.field !== "answers" && byField[f.field] === undefined) {
          byField[f.field] = answerReasonText(f.reason);
        }
      }
      setErrors(byField);
      setMessage({ ok: false, text: answerErrorMessage(p), stale: p.code === "version_mismatch" });
      if (p.code === "questionnaire_submitted" || p.code === "engagement_state") {
        await queryClient.invalidateQueries({ queryKey: listKey(engagementId) });
      }
    } catch {
      setMessage({ ok: false, text: "The server could not be reached. Please try again later." });
    } finally {
      setPending(false);
    }
  }

  return (
    <form
      aria-label={q.title}
      noValidate
      className="space-y-5"
      onSubmit={(e) => {
        e.preventDefault();
        void send(true);
      }}
    >
      {q.return_reason !== undefined && (
        <div className="rounded-md bg-amber-50 px-4 py-3 text-sm text-amber-900">
          <p className="font-medium">The testing team asks you to complete or change your answers:</p>
          <p className="whitespace-pre-line">{q.return_reason}</p>
        </div>
      )}
      <p className="text-sm text-ink-muted">
        Questions marked * must be answered before you submit. Everyone in your organization with portal access sees
        and edits the same answers.
      </p>
      <QuestionnaireFields spec={spec} values={values} onChange={setValues} errors={errors} disabled={pending} />
      {message !== null && (
        <div
          role={message.ok ? "status" : "alert"}
          className={`rounded-md px-4 py-2 text-sm ${message.ok ? "bg-green-50 text-green-900" : "bg-red-50 text-red-800"}`}
        >
          {message.text}
          {message.stale === true && (
            <button
              type="button"
              className="ml-2 underline"
              onClick={() => {
                void queryClient.invalidateQueries({ queryKey: [...listKey(engagementId), q.id] });
              }}
            >
              Load the current answers
            </button>
          )}
        </div>
      )}
      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          className={secondaryButton}
          disabled={pending}
          onClick={() => {
            void send(false);
          }}
        >
          Save draft
        </button>
        <button type="submit" className={primaryButton} disabled={pending}>
          Submit answers
        </button>
      </div>
    </form>
  );
}

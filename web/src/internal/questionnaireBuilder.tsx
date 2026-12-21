// The visual questionnaire template builder: a list of
// questions with a settings form per kind. It edits the model of
// questionnaireModel.ts and hands back the model; the editor writes it as
// JSON text, which stays what is saved.
import { useId, useState } from "react";
import type { QuestionKind, ShowIf } from "../shared/questionnaire";
import { dangerButton, inputClass, labelClass, secondaryButton } from "../shared/ui";
import {
  canBeReferred,
  canMove,
  conditionProblems,
  defaultCondition,
  dependants,
  move,
  nameFor,
  nameProblem,
  newQuestion,
  remove,
  update,
  type BuilderModel,
  type BuilderQuestion,
} from "./questionnaireModel";
import { scopeTypes } from "./scope";

const kindLabels: Readonly<Record<QuestionKind, string>> = {
  text: "Text",
  long_text: "Long text",
  choice: "Choice",
  multi_choice: "Multiple choice",
  boolean: "Yes/no",
  integer: "Whole number",
  date: "Date",
  targets: "Target list",
};

const kinds = Object.keys(kindLabels) as QuestionKind[];

const smallInput = `${inputClass} text-sm`;
const hintClass = "mt-1 block text-xs font-normal text-ink-muted";

/** A number field that keeps what is typed until it is a whole number. */
function NumberField({
  label,
  value,
  onChange,
}: {
  readonly label: string;
  readonly value: number | undefined;
  readonly onChange: (v: number | undefined) => void;
}) {
  const [text, setText] = useState(value === undefined ? "" : String(value));
  return (
    <label className={labelClass}>
      {label}
      <input
        className={smallInput}
        inputMode="numeric"
        value={text}
        onChange={(e) => {
          const t = e.target.value;
          setText(t);
          if (t.trim() === "") {
            onChange(undefined);
          } else if (/^-?\d{1,10}$/.test(t.trim())) {
            onChange(Number(t.trim()));
          }
        }}
      />
    </label>
  );
}

/** The options of a choice, one per line; empty lines are left out. */
function OptionsField({
  options,
  onChange,
}: {
  readonly options: readonly string[];
  readonly onChange: (v: readonly string[]) => void;
}) {
  const [text, setText] = useState(options.join("\n"));
  return (
    <label className={labelClass}>
      Options
      <textarea
        className={`${smallInput} font-mono`}
        rows={Math.min(8, Math.max(3, options.length + 1))}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          onChange(
            e.target.value
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter((l) => l !== ""),
          );
        }}
      />
      <span className={hintClass}>One option per line.</span>
    </label>
  );
}

/** The question name: applied only once it is valid and unused. */
function NameField({
  model,
  index,
  q,
  onRename,
}: {
  readonly model: BuilderModel;
  readonly index: number;
  readonly q: BuilderQuestion;
  readonly onRename: (name: string) => void;
}) {
  const [text, setText] = useState(q.name);
  const id = useId();
  // The name may change from outside (it follows the title).
  const [seen, setSeen] = useState(q.name);
  if (seen !== q.name) {
    setSeen(q.name);
    setText(q.name);
  }
  const problem = text === q.name ? null : nameProblem(model, index, text);
  return (
    <label className={labelClass}>
      Name (the answer's key)
      <input
        className={`${smallInput} font-mono`}
        value={text}
        aria-invalid={problem !== null}
        aria-describedby={`${id}-hint`}
        onChange={(e) => {
          const t = e.target.value;
          setText(t);
          if (t !== q.name && nameProblem(model, index, t) === null) {
            onRename(t);
          }
        }}
      />
      <span id={`${id}-hint`} className={problem === null ? hintClass : "mt-1 block text-xs text-red-800"}>
        {problem ?? "Conditions that use this question follow a new name."}
      </span>
    </label>
  );
}

function ConditionField({
  model,
  index,
  q,
  onChange,
}: {
  readonly model: BuilderModel;
  readonly index: number;
  readonly q: BuilderQuestion;
  readonly onChange: (c: ShowIf | undefined) => void;
}) {
  const id = useId();
  const candidates = model.questions.slice(0, index).filter((r) => canBeReferred(r.kind));
  const c = q.showIf;
  const ref = c === undefined ? undefined : model.questions.find((r) => r.name === c.question);
  return (
    <fieldset className="space-y-2 rounded-md border border-line p-3">
      <legend className="px-1 text-sm font-medium text-ink-soft">Condition</legend>
      <label className={labelClass} htmlFor={`${id}-q`}>
        Show this question
      </label>
      <select
        id={`${id}-q`}
        className={smallInput}
        value={c?.question ?? ""}
        onChange={(e) => {
          const r = model.questions.find((x) => x.name === e.target.value);
          onChange(r === undefined ? undefined : defaultCondition(r));
        }}
      >
        <option value="">Always</option>
        {c !== undefined && !candidates.some((r) => r.name === c.question) && (
          <option value={c.question}>{c.question} (not usable)</option>
        )}
        {candidates.map((r) => (
          <option key={r.name} value={r.name}>
            When “{r.title || r.name}” is answered…
          </option>
        ))}
      </select>
      {candidates.length === 0 && c === undefined && (
        <span className={hintClass}>Add a yes/no or choice question above this one to make it conditional.</span>
      )}
      {c !== undefined && ref?.kind === "boolean" && (
        <label className={labelClass}>
          Answer
          <select
            className={smallInput}
            value={String(c.equals ?? true)}
            onChange={(e) => {
              onChange({ question: c.question, equals: e.target.value === "true" });
            }}
          >
            <option value="true">Yes</option>
            <option value="false">No</option>
          </select>
        </label>
      )}
      {c !== undefined && ref?.kind === "choice" && (
        <fieldset>
          <legend className={labelClass}>Answer is one of</legend>
          <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1">
            {ref.options.map((o) => (
              <label key={o} className="inline-flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={c.in?.includes(o) ?? false}
                  onChange={(e) => {
                    const chosen = c.in ?? [];
                    onChange({
                      question: c.question,
                      // Keep the question's order.
                      in: ref.options.filter((x) => (x === o ? e.target.checked : chosen.includes(x))),
                    });
                  }}
                />
                {o}
              </label>
            ))}
          </div>
        </fieldset>
      )}
      {c !== undefined && ref?.kind === "multi_choice" && (
        <label className={labelClass}>
          Answer includes
          <select
            className={smallInput}
            value={c.contains ?? ""}
            onChange={(e) => {
              onChange({ question: c.question, contains: e.target.value });
            }}
          >
            {!ref.options.includes(c.contains ?? "") && <option value={c.contains ?? ""}>{c.contains ?? ""}</option>}
            {ref.options.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </label>
      )}
      {c !== undefined && q.required && (
        <span className={hintClass}>Required only while it is shown.</span>
      )}
    </fieldset>
  );
}

function KindSettings({
  q,
  set,
}: {
  readonly q: BuilderQuestion;
  readonly set: (patch: Partial<BuilderQuestion>) => void;
}) {
  switch (q.kind) {
    case "text":
    case "long_text":
      return (
        <div className="grid gap-3 sm:grid-cols-2">
          <NumberField
            label="Shortest answer (characters)"
            value={q.minLength}
            onChange={(v) => {
              set({ minLength: v });
            }}
          />
          <NumberField
            label="Longest answer (characters)"
            value={q.maxLength}
            onChange={(v) => {
              set({ maxLength: v });
            }}
          />
        </div>
      );
    case "choice":
      return (
        <OptionsField
          options={q.options}
          onChange={(v) => {
            set({ options: v });
          }}
        />
      );
    case "multi_choice":
      return (
        <div className="space-y-3">
          <OptionsField
            options={q.options}
            onChange={(v) => {
              set({ options: v });
            }}
          />
          <div className="grid gap-3 sm:grid-cols-2">
            <NumberField
              label="Fewest choices"
              value={q.minItems}
              onChange={(v) => {
                set({ minItems: v });
              }}
            />
            <NumberField
              label="Most choices"
              value={q.maxItems}
              onChange={(v) => {
                set({ maxItems: v });
              }}
            />
          </div>
        </div>
      );
    case "integer":
      return (
        <div className="grid gap-3 sm:grid-cols-2">
          <NumberField
            label="Smallest"
            value={q.minimum}
            onChange={(v) => {
              set({ minimum: v });
            }}
          />
          <NumberField
            label="Largest"
            value={q.maximum}
            onChange={(v) => {
              set({ maximum: v });
            }}
          />
        </div>
      );
    case "targets":
      return (
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className={labelClass}>
              Scope type of the lines
              <select
                className={smallInput}
                value={q.scopeType ?? ""}
                onChange={(e) => {
                  set({ scopeType: e.target.value });
                }}
              >
                {scopeTypes.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </label>
            <label className={labelClass}>
              The lines are proposed as
              <select
                className={smallInput}
                value={q.inScope === false ? "out" : "in"}
                onChange={(e) => {
                  set({ inScope: e.target.value === "in" });
                }}
              >
                <option value="in">In scope</option>
                <option value="out">Out of scope</option>
              </select>
            </label>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <NumberField
              label="Fewest lines"
              value={q.minItems}
              onChange={(v) => {
                set({ minItems: v });
              }}
            />
            <NumberField
              label="Most lines"
              value={q.maxItems}
              onChange={(v) => {
                set({ maxItems: v });
              }}
            />
            <NumberField
              label="Longest line (characters)"
              value={q.maxLength}
              onChange={(v) => {
                set({ maxLength: v });
              }}
            />
          </div>
        </div>
      );
    case "boolean":
    case "date":
      return null;
  }
}

function QuestionCard({
  model,
  index,
  onChange,
  onMove,
  onRemove,
}: {
  readonly model: BuilderModel;
  readonly index: number;
  readonly onChange: (m: BuilderModel) => void;
  readonly onMove: (delta: -1 | 1) => void;
  readonly onRemove: () => void;
}) {
  const q = model.questions[index];
  const [asking, setAsking] = useState(false);
  if (q === undefined) {
    return null;
  }
  const label = q.title || q.name;
  const set = (patch: Partial<BuilderQuestion>) => {
    onChange(update(model, index, { ...q, ...patch }));
  };
  const users = dependants(model, q.name);
  const problem = conditionProblems(model).get(index);
  return (
    <li className="space-y-3 rounded-md border border-line p-4" aria-label={`Question ${String(index + 1)}: ${label}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-medium text-slate-800">
          {String(index + 1)}. {kindLabels[q.kind]}
          {q.showIf !== undefined && <span className="ml-2 text-xs text-ink-muted">conditional</span>}
        </span>
        <span className="inline-flex gap-2">
          <button
            type="button"
            className={secondaryButton}
            aria-label={`Move ${label} up`}
            disabled={!canMove(model, index, -1)}
            title={index > 0 && !canMove(model, index, -1) ? "A condition keeps this order." : undefined}
            onClick={() => {
              onMove(-1);
            }}
          >
            ↑
          </button>
          <button
            type="button"
            className={secondaryButton}
            aria-label={`Move ${label} down`}
            disabled={!canMove(model, index, 1)}
            title={index < model.questions.length - 1 && !canMove(model, index, 1) ? "A condition keeps this order." : undefined}
            onClick={() => {
              onMove(1);
            }}
          >
            ↓
          </button>
          <button
            type="button"
            className={dangerButton}
            aria-label={`Delete ${label}`}
            onClick={() => {
              setAsking(true);
            }}
          >
            Delete
          </button>
        </span>
      </div>
      {asking &&
        (users.length > 0 ? (
          <p role="alert" className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-900">
            This question cannot be deleted: the condition of {users.map((u) => `“${u.title || u.name}”`).join(", ")}{" "}
            uses it. Change that condition first.{" "}
            <button
              type="button"
              className="underline"
              onClick={() => {
                setAsking(false);
              }}
            >
              OK
            </button>
          </p>
        ) : (
          <span role="group" aria-label={`Delete ${label}?`} className="inline-flex gap-2">
            <button
              type="button"
              className={dangerButton}
              onClick={() => {
                setAsking(false);
                onRemove();
              }}
            >
              Yes, delete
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
        ))}
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={labelClass}>
          Question
          <input
            className={smallInput}
            value={q.title}
            onChange={(e) => {
              const title = e.target.value;
              // The name follows the title while it is the suggested one.
              const others = model.questions.filter((_, k) => k !== index).map((x) => x.name);
              const follows = q.name === nameFor(q.title, others);
              set({ title, ...(follows ? { name: nameFor(title, others) } : {}) });
            }}
          />
        </label>
        <NameField
          model={model}
          index={index}
          q={q}
          onRename={(name) => {
            set({ name });
          }}
        />
      </div>
      <label className={labelClass}>
        Description
        <textarea
          className={smallInput}
          rows={2}
          value={q.description ?? ""}
          onChange={(e) => {
            set({ description: e.target.value === "" ? undefined : e.target.value });
          }}
        />
      </label>
      <label className="inline-flex items-center gap-2 text-sm text-slate-800">
        <input
          type="checkbox"
          checked={q.required}
          onChange={(e) => {
            set({ required: e.target.checked });
          }}
        />
        Required
      </label>
      <KindSettings q={q} set={set} />
      <ConditionField
        model={model}
        index={index}
        q={q}
        onChange={(showIf) => {
          set({ showIf });
        }}
      />
      {problem !== undefined && (
        <p role="alert" className="text-sm text-red-800">
          {problem}
        </p>
      )}
    </li>
  );
}

/** The builder of a template model. */
export function QuestionnaireBuilder({
  model,
  onChange,
}: {
  readonly model: BuilderModel;
  readonly onChange: (m: BuilderModel) => void;
}) {
  const [kind, setKind] = useState<QuestionKind>("text");
  const id = useId();
  // Stable React keys of the questions (names change while typing). The
  // builder is the only one changing the model while it is shown.
  const [keys, setKeys] = useState<readonly number[]>(() => model.questions.map((_, i) => i));
  const [nextKey, setNextKey] = useState(model.questions.length);
  return (
    <div className="space-y-4">
      <p className="text-xs text-ink-muted">
        Changes made here rewrite the JSON with 2-space indentation. The server checks the template when it is saved.
      </p>
      <label className={labelClass}>
        Title
        <input
          className={smallInput}
          value={model.title}
          onChange={(e) => {
            onChange({ ...model, title: e.target.value });
          }}
        />
      </label>
      <label className={labelClass}>
        Introduction
        <textarea
          className={smallInput}
          rows={2}
          value={model.description ?? ""}
          onChange={(e) => {
            onChange({ ...model, description: e.target.value === "" ? undefined : e.target.value });
          }}
        />
      </label>
      <ol className="space-y-3" aria-label="Questions">
        {model.questions.map((q, i) => (
          <QuestionCard
            key={keys[i] ?? q.name}
            model={model}
            index={i}
            onChange={onChange}
            onMove={(delta) => {
              if (canMove(model, i, delta)) {
                const ks = [...keys];
                const [k] = ks.splice(i, 1);
                if (k !== undefined) {
                  ks.splice(i + delta, 0, k);
                }
                setKeys(ks);
                onChange(move(model, i, delta));
              }
            }}
            onRemove={() => {
              if (dependants(model, q.name).length === 0) {
                setKeys(keys.filter((_, k) => k !== i));
                onChange(remove(model, i));
              }
            }}
          />
        ))}
      </ol>
      <div className="flex flex-wrap items-end gap-2">
        <label className={labelClass} htmlFor={`${id}-kind`}>
          New question of kind
          <select
            id={`${id}-kind`}
            className={smallInput}
            value={kind}
            onChange={(e) => {
              setKind(e.target.value as QuestionKind);
            }}
          >
            {kinds.map((k) => (
              <option key={k} value={k}>
                {kindLabels[k]}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          className={secondaryButton}
          onClick={() => {
            const taken = model.questions.map((q) => q.name);
            setKeys([...keys, nextKey]);
            setNextKey(nextKey + 1);
            onChange({ ...model, questions: [...model.questions, newQuestion(kind, taken)] });
          }}
        >
          Add question
        </button>
      </div>
    </div>
  );
}

// CVSS calculator. The vector string is the only state:
// the metric buttons rewrite it, and a pasted vector selects the buttons.
// The UI never scores: it asks the server (POST /cvss/score), which scores
// with the same code that scores findings when they are saved, so the
// preview and the stored score cannot disagree.
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { toProblem } from "../shared/problem";
import { inputClass, labelClass } from "../shared/ui";
import { api, type CVSSScore, type CVSSVersion } from "./api/client";

interface MetricValue {
  readonly value: string;
  readonly label: string;
}

interface Metric {
  readonly key: string;
  readonly label: string;
  readonly values: readonly MetricValue[];
}

interface MetricGroup {
  readonly label: string;
  /** Base metrics are required; the other groups are optional (X = not defined). */
  readonly required: boolean;
  readonly metrics: readonly Metric[];
}

const v = (value: string, label: string): MetricValue => ({ value, label });
const notDefined = v("X", "Not defined");
const cia = [v("H", "High"), v("L", "Low"), v("N", "None")];
const requirement = [notDefined, v("H", "High"), v("M", "Medium"), v("L", "Low")];

/** The metrics in specification order (CVSS 3.1 §2–4, CVSS 4.0 §2–4). */
export const cvssMetrics: Readonly<Record<CVSSVersion, readonly MetricGroup[]>> = {
  "3.1": [
    {
      label: "Base",
      required: true,
      metrics: [
        { key: "AV", label: "Attack Vector", values: [v("N", "Network"), v("A", "Adjacent"), v("L", "Local"), v("P", "Physical")] },
        { key: "AC", label: "Attack Complexity", values: [v("L", "Low"), v("H", "High")] },
        { key: "PR", label: "Privileges Required", values: [v("N", "None"), v("L", "Low"), v("H", "High")] },
        { key: "UI", label: "User Interaction", values: [v("N", "None"), v("R", "Required")] },
        { key: "S", label: "Scope", values: [v("U", "Unchanged"), v("C", "Changed")] },
        { key: "C", label: "Confidentiality", values: cia },
        { key: "I", label: "Integrity", values: cia },
        { key: "A", label: "Availability", values: cia },
      ],
    },
    {
      label: "Temporal",
      required: false,
      metrics: [
        {
          key: "E",
          label: "Exploit Code Maturity",
          values: [notDefined, v("H", "High"), v("F", "Functional"), v("P", "Proof-of-concept"), v("U", "Unproven")],
        },
        {
          key: "RL",
          label: "Remediation Level",
          values: [notDefined, v("U", "Unavailable"), v("W", "Workaround"), v("T", "Temporary fix"), v("O", "Official fix")],
        },
        { key: "RC", label: "Report Confidence", values: [notDefined, v("C", "Confirmed"), v("R", "Reasonable"), v("U", "Unknown")] },
      ],
    },
    {
      label: "Environmental",
      required: false,
      metrics: [
        { key: "CR", label: "Confidentiality Requirement", values: requirement },
        { key: "IR", label: "Integrity Requirement", values: requirement },
        { key: "AR", label: "Availability Requirement", values: requirement },
        {
          key: "MAV",
          label: "Modified Attack Vector",
          values: [notDefined, v("N", "Network"), v("A", "Adjacent"), v("L", "Local"), v("P", "Physical")],
        },
        { key: "MAC", label: "Modified Attack Complexity", values: [notDefined, v("L", "Low"), v("H", "High")] },
        { key: "MPR", label: "Modified Privileges Required", values: [notDefined, v("N", "None"), v("L", "Low"), v("H", "High")] },
        { key: "MUI", label: "Modified User Interaction", values: [notDefined, v("N", "None"), v("R", "Required")] },
        { key: "MS", label: "Modified Scope", values: [notDefined, v("U", "Unchanged"), v("C", "Changed")] },
        { key: "MC", label: "Modified Confidentiality", values: [notDefined, ...cia] },
        { key: "MI", label: "Modified Integrity", values: [notDefined, ...cia] },
        { key: "MA", label: "Modified Availability", values: [notDefined, ...cia] },
      ],
    },
  ],
  "4.0": [
    {
      label: "Base",
      required: true,
      metrics: [
        { key: "AV", label: "Attack Vector", values: [v("N", "Network"), v("A", "Adjacent"), v("L", "Local"), v("P", "Physical")] },
        { key: "AC", label: "Attack Complexity", values: [v("L", "Low"), v("H", "High")] },
        { key: "AT", label: "Attack Requirements", values: [v("N", "None"), v("P", "Present")] },
        { key: "PR", label: "Privileges Required", values: [v("N", "None"), v("L", "Low"), v("H", "High")] },
        { key: "UI", label: "User Interaction", values: [v("N", "None"), v("P", "Passive"), v("A", "Active")] },
        { key: "VC", label: "Vulnerable System Confidentiality", values: cia },
        { key: "VI", label: "Vulnerable System Integrity", values: cia },
        { key: "VA", label: "Vulnerable System Availability", values: cia },
        { key: "SC", label: "Subsequent System Confidentiality", values: cia },
        { key: "SI", label: "Subsequent System Integrity", values: cia },
        { key: "SA", label: "Subsequent System Availability", values: cia },
      ],
    },
    {
      label: "Threat",
      required: false,
      metrics: [
        {
          key: "E",
          label: "Exploit Maturity",
          values: [notDefined, v("A", "Attacked"), v("P", "Proof-of-concept"), v("U", "Unreported")],
        },
      ],
    },
    {
      label: "Environmental",
      required: false,
      metrics: [
        { key: "CR", label: "Confidentiality Requirement", values: requirement },
        { key: "IR", label: "Integrity Requirement", values: requirement },
        { key: "AR", label: "Availability Requirement", values: requirement },
        {
          key: "MAV",
          label: "Modified Attack Vector",
          values: [notDefined, v("N", "Network"), v("A", "Adjacent"), v("L", "Local"), v("P", "Physical")],
        },
        { key: "MAC", label: "Modified Attack Complexity", values: [notDefined, v("L", "Low"), v("H", "High")] },
        { key: "MAT", label: "Modified Attack Requirements", values: [notDefined, v("N", "None"), v("P", "Present")] },
        { key: "MPR", label: "Modified Privileges Required", values: [notDefined, v("N", "None"), v("L", "Low"), v("H", "High")] },
        {
          key: "MUI",
          label: "Modified User Interaction",
          values: [notDefined, v("N", "None"), v("P", "Passive"), v("A", "Active")],
        },
        { key: "MVC", label: "Modified Vulnerable System Confidentiality", values: [notDefined, ...cia] },
        { key: "MVI", label: "Modified Vulnerable System Integrity", values: [notDefined, ...cia] },
        { key: "MVA", label: "Modified Vulnerable System Availability", values: [notDefined, ...cia] },
        { key: "MSC", label: "Modified Subsequent System Confidentiality", values: [notDefined, ...cia] },
        { key: "MSI", label: "Modified Subsequent System Integrity", values: [notDefined, v("S", "Safety"), ...cia] },
        { key: "MSA", label: "Modified Subsequent System Availability", values: [notDefined, v("S", "Safety"), ...cia] },
      ],
    },
    {
      label: "Supplemental",
      required: false,
      metrics: [
        { key: "S", label: "Safety", values: [notDefined, v("N", "Negligible"), v("P", "Present")] },
        { key: "AU", label: "Automatable", values: [notDefined, v("N", "No"), v("Y", "Yes")] },
        { key: "R", label: "Recovery", values: [notDefined, v("A", "Automatic"), v("U", "User"), v("I", "Irrecoverable")] },
        { key: "V", label: "Value Density", values: [notDefined, v("D", "Diffuse"), v("C", "Concentrated")] },
        {
          key: "RE",
          label: "Vulnerability Response Effort",
          values: [notDefined, v("L", "Low"), v("M", "Moderate"), v("H", "High")],
        },
        {
          key: "U",
          label: "Provider Urgency",
          values: [notDefined, v("Clear", "Clear"), v("Green", "Green"), v("Amber", "Amber"), v("Red", "Red")],
        },
      ],
    },
  ],
};

const prefix = (version: CVSSVersion) => `CVSS:${version}/`;

/** The version a vector names, if it is a supported one. */
export function vectorVersion(vector: string): CVSSVersion | undefined {
  const t = vector.trim();
  return t.startsWith(prefix("3.1")) ? "3.1" : t.startsWith(prefix("4.0")) ? "4.0" : undefined;
}

/** The metrics a vector sets, for selecting buttons. Unknown parts are ignored: the server validates. */
export function parseVector(vector: string): ReadonlyMap<string, string> {
  const version = vectorVersion(vector);
  const out = new Map<string, string>();
  if (version === undefined) {
    return out;
  }
  for (const part of vector.trim().slice(prefix(version).length).split("/")) {
    const [key, value] = part.split(":");
    if (key !== undefined && value !== undefined && key !== "" && !out.has(key)) {
      out.set(key, value);
    }
  }
  return out;
}

/** Writes metrics in specification order; X and unknown metrics are left out. */
export function buildVector(version: CVSSVersion, metrics: ReadonlyMap<string, string>): string {
  const parts: string[] = [];
  for (const group of cvssMetrics[version]) {
    for (const m of group.metrics) {
      const value = metrics.get(m.key);
      if (value !== undefined && value !== "X" && m.values.some((x) => x.value === value)) {
        parts.push(`${m.key}:${value}`);
      }
    }
  }
  return prefix(version) + parts.join("/");
}

/** Whether every base metric of the vector's version is set. */
export function baseComplete(version: CVSSVersion, metrics: ReadonlyMap<string, string>): boolean {
  return cvssMetrics[version][0]?.metrics.every((m) => metrics.has(m.key)) ?? false;
}

export const ratingInfo: Readonly<Record<CVSSScore["rating"], { label: string; tone: string }>> = {
  critical: { label: "Critical", tone: "bg-red-200 text-red-950" },
  high: { label: "High", tone: "bg-orange-100 text-orange-900" },
  medium: { label: "Medium", tone: "bg-amber-100 text-amber-900" },
  low: { label: "Low", tone: "bg-blue-100 text-blue-800" },
  none: { label: "None", tone: "bg-slate-100 text-slate-800" },
};

/** "9.8" for a score the API sends as a number. */
const formatScore = (n: number) => n.toFixed(1);

/** Why the server refused a vector, in words. */
export function cvssReasonText(reason: string | undefined): string {
  switch (reason) {
    case "unsupported_version":
      return "Only CVSS 3.1 and 4.0 vectors are supported.";
    case "too_long":
      return "The CVSS vector is too long.";
    case undefined:
    default:
      return "The CVSS vector is incomplete or not valid.";
  }
}

export function CVSSBadge({ score }: { readonly score: CVSSScore }) {
  const info = ratingInfo[score.rating];
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${info.tone}`} title={score.vector}>
      CVSS {score.version} {formatScore(score.score)}
    </span>
  );
}

type Preview = { ok: true; score: CVSSScore } | { ok: false; text: string };

async function fetchScore(vector: string): Promise<Preview> {
  const { data, error, response } = await api.POST("/cvss/score", { body: { vector } });
  if (data !== undefined) {
    return { ok: true, score: data };
  }
  const p = toProblem(response, error);
  if (p.status === 400) {
    return { ok: false, text: cvssReasonText(p.reason) };
  }
  throw new Error(String(p.status));
}

/** Debounces a value: the result follows it after delay ms without change. */
function useDebounced<T>(value: T, delay: number): T {
  const [current, setCurrent] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => {
      setCurrent(value);
    }, delay);
    return () => {
      clearTimeout(t);
    };
  }, [value, delay]);
  return current;
}

/** The server's score of a vector; undefined while unknown. */
export function useCVSSScore(vector: string, enabled: boolean): Preview | undefined {
  const debounced = useDebounced(vector.trim(), 300);
  const q = useQuery({
    queryKey: ["cvss", debounced],
    queryFn: () => fetchScore(debounced),
    enabled: enabled && debounced !== "",
    retry: false,
    staleTime: Infinity,
  });
  return q.data;
}

/**
 * The calculator: buttons per metric and the vector as text. onChange gets
 * the new vector string.
 */
export function CVSSCalculator({
  version,
  vector,
  preview,
  onChange,
}: {
  readonly version: CVSSVersion;
  readonly vector: string;
  readonly preview: Preview | undefined;
  readonly onChange: (vector: string) => void;
}) {
  const metrics = parseVector(vector);
  const [showOptional, setShowOptional] = useState(() =>
    cvssMetrics[version].some((g) => !g.required && g.metrics.some((m) => (metrics.get(m.key) ?? "X") !== "X")),
  );
  const complete = baseComplete(version, metrics);

  return (
    <div className="space-y-3">
      {cvssMetrics[version]
        .filter((g) => g.required || showOptional)
        .map((group) => (
          <fieldset key={group.label} className="space-y-2">
            <legend className="text-sm font-semibold text-ink-muted">
              {group.label} metrics{group.required ? "" : " (optional)"}
            </legend>
            {group.metrics.map((m) => {
              const selected = metrics.get(m.key) ?? (group.required ? undefined : "X");
              return (
                <div key={m.key} role="radiogroup" aria-label={`${m.label} (${m.key})`} className="flex flex-wrap items-center gap-1">
                  <span className="w-full text-xs text-ink-muted sm:w-64">
                    {m.label} ({m.key})
                  </span>
                  {m.values.map((x) => (
                    <button
                      key={x.value}
                      type="button"
                      role="radio"
                      aria-checked={selected === x.value}
                      className={`rounded border px-2 py-0.5 text-xs ${
                        selected === x.value ? "border-accent bg-accent text-on-accent" : "border-line-strong bg-surface text-ink"
                      }`}
                      onClick={() => {
                        const next = new Map(metrics);
                        next.set(m.key, x.value);
                        onChange(buildVector(version, next));
                      }}
                    >
                      {x.label}
                    </button>
                  ))}
                </div>
              );
            })}
          </fieldset>
        ))}
      <button
        type="button"
        className="text-sm text-accent underline"
        aria-expanded={showOptional}
        onClick={() => {
          setShowOptional(!showOptional);
        }}
      >
        {showOptional ? "Hide optional metrics" : "Show optional metrics"}
      </button>
      <label className={labelClass}>
        Vector
        <input
          className={`${inputClass} font-mono`}
          maxLength={256}
          spellCheck={false}
          autoComplete="off"
          placeholder={prefix(version) + "…"}
          value={vector}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      </label>
      {/* Announced politely; not role="status", which is the editor's result message. */}
      <p aria-live="polite" aria-label="CVSS score" className="text-sm">
        {!complete && vector.trim() !== "" && vectorVersion(vector) === version ? (
          <span className="text-ink-muted">Choose every base metric to get a score.</span>
        ) : preview === undefined ? (
          vector.trim() === "" ? (
            <span className="text-ink-muted">Choose the base metrics or paste a vector.</span>
          ) : null
        ) : preview.ok ? (
          <span className="flex flex-wrap items-center gap-2">
            <span className={`rounded px-2 py-0.5 font-medium ${ratingInfo[preview.score.rating].tone}`}>
              Score {formatScore(preview.score.score)} · {ratingInfo[preview.score.rating].label}
            </span>
            <span className="text-ink-muted">
              {preview.score.kind}
              {preview.score.version === "3.1" && preview.score.kind !== "base" && ` (base ${formatScore(preview.score.base_score)})`}
            </span>
          </span>
        ) : (
          <span className="text-red-800">{preview.text}</span>
        )}
      </p>
    </div>
  );
}

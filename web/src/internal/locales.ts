// Report locales: configured on the server (reports.locales),
// read once per session. Names come from the browser's Intl data; the tag
// itself is shown when the browser does not know it.
import { useQuery } from "@tanstack/react-query";
import { ApiError, responseArray } from "../shared/api";
import { api } from "./api/client";

interface ReportLocales {
  /** Configured locales in configuration order; always contains the fallback. */
  readonly locales: readonly string[];
  /** The locale a finding template falls back to ("en"). */
  readonly fallback: string;
}

const fallbackLocales: ReportLocales = { locales: ["en"], fallback: "en" };

async function fetchReportLocales(): Promise<ReportLocales> {
  const { data, response } = await api.GET("/report-locales");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return { locales: responseArray(data.locales), fallback: data.fallback };
}

/** The configured report locales; only "en" while they load or if they cannot be read. */
export function useReportLocales(): ReportLocales {
  const q = useQuery({ queryKey: ["report-locales"], queryFn: fetchReportLocales, staleTime: Infinity });
  return q.data ?? fallbackLocales;
}

let names: Intl.DisplayNames | undefined;

/** "German (de)": the English name of a locale with its tag. */
export function localeLabel(tag: string): string {
  try {
    names ??= new Intl.DisplayNames(["en"], { type: "language" });
    const name = names.of(tag);
    return name === undefined || name === tag ? tag : `${name} (${tag})`;
  } catch {
    return tag;
  }
}

/** Select options for the configured locales, keeping current if it is no longer configured. */
export function localeOptions(locales: readonly string[], current?: string): { value: string; label: string }[] {
  const all = current === undefined || current === "" || locales.includes(current) ? locales : [...locales, current];
  return all.map((l) => ({ value: l, label: localeLabel(l) }));
}

// About page: the version of the running server, its
// source revision and where the source code of that version is published
// (the source offer of the AGPL).
import { useQuery } from "@tanstack/react-query";
import { ApiError } from "../shared/api";
import { cardClass } from "../shared/ui";
import { api, type SystemVersion } from "./api/client";

const versionKey = ["system", "version"] as const;

async function fetchVersion(): Promise<SystemVersion> {
  const { data, response } = await api.GET("/system/version");
  if (data === undefined) {
    throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
  }
  return data;
}

/** "v0.1.0 (0123456789ab)", "dev (0123456789ab, modified)" */
export function versionText(v: SystemVersion): string {
  const details: string[] = [];
  if (v.revision !== undefined && v.revision !== "") {
    details.push(v.revision.slice(0, 12));
  }
  if (v.modified) {
    details.push("modified");
  }
  return details.length === 0 ? v.version : `${v.version} (${details.join(", ")})`;
}

export function AboutPage() {
  const version = useQuery({ queryKey: versionKey, queryFn: fetchVersion, staleTime: Infinity });

  return (
    <section className={`${cardClass} max-w-2xl space-y-3`} aria-labelledby="about-heading">
      <h1 id="about-heading" className="text-2xl font-semibold tracking-tight text-ink">
        About Pentmax
      </h1>
      <p className="text-ink-soft">Self-hosted penetration-test lifecycle and reporting platform.</p>
      {version.isPending ? (
        <p className="text-sm text-ink-muted">Loading…</p>
      ) : version.isError ? (
        <p role="alert">The version could not be loaded. Please try again later.</p>
      ) : (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="font-medium">Version</dt>
          <dd>{versionText(version.data)}</dd>
          <dt className="font-medium">Go</dt>
          <dd>{version.data.go_version}</dd>
          <dt className="font-medium">Source code</dt>
          <dd>
            <a className="text-blue-700 underline" href={version.data.source_url} rel="noreferrer">
              {version.data.source_url}
            </a>
          </dd>
        </dl>
      )}
      <p className="text-sm text-ink-soft">
        Pentmax is free software under the GNU Affero General Public License, version 3 only; the command-line client
        pentmax-cli is under the Apache License 2.0. The licenses of the third-party parts are listed in{" "}
        <code className="text-xs">THIRD_PARTY_LICENSES</code> in each image.
      </p>
    </section>
  );
}

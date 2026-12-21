// Markdown content: the server parses it into a document tree of
// a closed set of node types; this renders the tree as React elements. No
// HTML string is ever inserted into the page: text is text, unknown node
// types are shown as their text, and links are checked again here so that a
// tree from any source can only link to http, https or mailto URLs. Images
// exist only as evidence references (format 3): the page resolves
// the number to the finding's own re-encoded preview, never to a URL from the
// tree.
import { useQuery } from "@tanstack/react-query";
import { createContext, use, useState, type ReactNode } from "react";
import { inputClass, labelClass } from "../shared/ui";
import { api, responseDoc, type MarkdownNode } from "./api/client";

/** The href of a link if it is an absolute http(s) URL with a host or a mailto: URL; otherwise undefined. */
export function safeHref(href: string | undefined): string | undefined {
  if (href === undefined) {
    return undefined;
  }
  if (href !== href.trim() || hasControl(href)) {
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(href);
  } catch {
    return undefined;
  }
  switch (url.protocol) {
    case "http:":
    case "https:":
      return url.hostname !== "" && url.username === "" && url.password === "" ? url.href : undefined;
    case "mailto:":
      return url.pathname !== "" ? href : undefined;
    default:
      return undefined;
  }
}

/** What a checked href points to, for display: the host of an http(s) URL (punycode for IDNs) or the address of a mailto: URL. */
function linkTarget(href: string): string {
  const url = new URL(href);
  return url.protocol === "mailto:" ? decodeURIComponent(url.pathname) : url.host;
}

// A link's text and target compared without scheme, trailing slash and case.
const bare = (s: string) =>
  s
    .trim()
    .replace(/^(https?:\/\/|mailto:)/i, "")
    .replace(/\/$/, "")
    .toLowerCase();

/** Whether a link's text already says where it goes: the URL itself or exactly its target. Otherwise the target is shown next to it. */
function textNamesTarget(text: string, href: string): boolean {
  const t = bare(text);
  return t === bare(href) || t === bare(linkTarget(href));
}

function hasControl(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      return true;
    }
  }
  return false;
}

/** A piece of evidence an `evidence` node can show. */
export interface EvidenceImage {
  readonly number: number;
  /** Same-origin URL of the re-encoded preview; undefined when there is none. */
  readonly src: string | undefined;
  readonly caption: string;
  readonly width?: number | undefined;
  readonly height?: number | undefined;
}

/** Resolves an evidence number of the finding being shown; null outside a finding. */
export const EvidenceContext = createContext<((n: number) => EvidenceImage | undefined) | null>(null);

/** An evidence reference: the preview with its caption, or a placeholder. Spans only, since it sits inside a paragraph. */
function EvidenceRef({ node }: { readonly node: MarkdownNode }) {
  const resolve = use(EvidenceContext);
  const n = node.number ?? 0;
  const ev = resolve?.(n);
  const alt = (node.text ?? "").trim();
  const label = `Evidence ${String(n)}`;
  if (ev?.src === undefined) {
    const why = resolve === null ? "" : ev === undefined ? " (missing)" : " (no preview)";
    return (
      <span className="my-1 inline-block rounded border border-dashed border-slate-400 px-2 py-1 text-xs text-ink-muted">
        [{label}
        {alt !== "" && `: ${alt}`}
        {why}]
      </span>
    );
  }
  const caption = ev.caption !== "" ? ev.caption : alt;
  return (
    <span className="my-2 block" role="figure" aria-label={caption === "" ? label : `${label}: ${caption}`}>
      <img
        src={ev.src}
        alt={alt !== "" ? alt : caption}
        title={node.title}
        width={ev.width}
        height={ev.height}
        loading="lazy"
        className="h-auto max-w-full rounded border border-line-strong"
      />
      <span className="block text-xs text-ink-muted">
        {label}
        {caption !== "" && `: ${caption}`}
      </span>
    </span>
  );
}

/** The children of a node with their keys. A tree is rendered as a whole and never edited in place, so a node's position is its identity. */
function keyed(nodes: readonly MarkdownNode[] | undefined): readonly { key: string; node: MarkdownNode }[] {
  return (nodes ?? []).map((node, i) => ({ key: String(i), node }));
}

/** The plain text of a subtree. */
function textOf(n: MarkdownNode): string {
  return (n.text ?? "") + (n.children ?? []).map(textOf).join("");
}

function Children({ node }: { readonly node: MarkdownNode }) {
  return (
    <>
      {keyed(node.children).map((c) => (
        <Node key={c.key} node={c.node} />
      ))}
    </>
  );
}

const headingClass = "font-semibold text-ink";

// Headings of content sit below the headings of the page: level 1 becomes h4.
function Heading({ node }: { readonly node: MarkdownNode }) {
  const body = <Children node={node} />;
  if (node.level === 1) {
    return <h4 className={`${headingClass} text-lg`}>{body}</h4>;
  }
  if (node.level === 2) {
    return <h5 className={`${headingClass} text-base`}>{body}</h5>;
  }
  return <h6 className={headingClass}>{body}</h6>;
}

function Table({ node }: { readonly node: MarkdownNode }) {
  const rows = keyed(node.children);
  const head = rows.filter((r) => r.node.header === true);
  const body = rows.filter((r) => r.node.header !== true);
  const cells = (r: MarkdownNode, header: boolean) =>
    keyed(r.children).map(({ key, node: c }) => {
      const style = c.align === undefined ? undefined : { textAlign: c.align };
      return header ? (
        <th key={key} style={style} className="border border-line-strong px-2 py-1">
          <Children node={c} />
        </th>
      ) : (
        <td key={key} style={style} className="border border-line-strong px-2 py-1">
          <Children node={c} />
        </td>
      );
    });
  return (
    <div className="overflow-x-auto">
      <table className="border-collapse text-sm">
        {head.length > 0 && (
          <thead className="bg-surface-alt">
            {head.map((r) => (
              <tr key={r.key}>{cells(r.node, true)}</tr>
            ))}
          </thead>
        )}
        <tbody>
          {body.map((r) => (
            <tr key={r.key}>{cells(r.node, false)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Node({ node }: { readonly node: MarkdownNode }): ReactNode {
  switch (node.type) {
    case "document":
      return <Children node={node} />;
    case "paragraph":
      return (
        <p>
          <Children node={node} />
        </p>
      );
    case "heading":
      return <Heading node={node} />;
    case "blockquote":
      return (
        <blockquote className="border-l-4 border-line-strong pl-3 text-ink-soft">
          <Children node={node} />
        </blockquote>
      );
    case "list":
      return node.ordered === true ? (
        <ol className="list-decimal pl-6" start={node.start}>
          <Children node={node} />
        </ol>
      ) : (
        <ul className="list-disc pl-6">
          <Children node={node} />
        </ul>
      );
    case "list_item":
      return (
        <li>
          <Children node={node} />
        </li>
      );
    case "task":
      return (
        <input
          type="checkbox"
          disabled
          checked={node.checked === true}
          aria-label={node.checked === true ? "done" : "not done"}
          className="mr-1 align-middle"
        />
      );
    case "code_block":
      return (
        <pre className="overflow-x-auto rounded-md bg-slate-100 p-3 text-sm">
          <code data-lang={node.lang}>{node.text ?? ""}</code>
        </pre>
      );
    case "thematic_break":
      return <hr className="border-line-strong" />;
    case "table":
      return <Table node={node} />;
    case "table_row":
    case "table_cell":
      return <Children node={node} />; // only inside a table
    case "text":
      return node.text ?? "";
    case "emphasis":
      return (
        <em>
          <Children node={node} />
        </em>
      );
    case "strong":
      return (
        <strong>
          <Children node={node} />
        </strong>
      );
    case "strikethrough":
      return (
        <del>
          <Children node={node} />
        </del>
      );
    case "code":
      return <code className="rounded bg-slate-100 px-1 text-sm">{node.text ?? ""}</code>;
    case "link": {
      const href = safeHref(node.href);
      if (href === undefined) {
        return textOf(node);
      }
      const link = (
        <a href={href} title={node.title} rel="noopener noreferrer nofollow" target="_blank" className="text-accent underline">
          <Children node={node} />
        </a>
      );
      if (textNamesTarget(textOf(node), href)) {
        return link;
      }
      // The text may name another site than the link opens: show where it goes.
      return (
        <>
          {link}
          <span className="text-xs text-ink-muted"> ({linkTarget(href)})</span>
        </>
      );
    }
    case "break":
      return <br />;
    case "evidence":
      return <EvidenceRef node={node} />;
    default:
      // A type this version does not know: its text, nothing else.
      return textOf(node);
  }
}

/** Renders a document tree. */
export function MarkdownView({ doc, label }: { readonly doc: MarkdownNode; readonly label?: string }) {
  return (
    <div className="space-y-2 break-words text-sm text-slate-800" aria-label={label}>
      <Node node={doc} />
    </div>
  );
}

/** Whether a tree has no content. */
export const isEmptyDoc = (doc: MarkdownNode) => (doc.children ?? []).length === 0;

async function preview(markdown: string): Promise<MarkdownNode | null> {
  const { data } = await api.POST("/markdown/preview", { body: { markdown } });
  return data === undefined ? null : responseDoc(data);
}

/** A Markdown textarea with a Write and a Preview tab; the preview is parsed by the server. */
export function MarkdownField({
  label,
  value,
  onChange,
  maxLength,
  rows = 6,
}: {
  readonly label: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly maxLength: number;
  readonly rows?: number;
}) {
  const [tab, setTab] = useState<"write" | "preview">("write");
  const doc = useQuery({
    queryKey: ["markdown-preview", value],
    queryFn: () => preview(value),
    enabled: tab === "preview",
    staleTime: Infinity,
    gcTime: 60_000,
    retry: false,
  });

  const tabClass = (active: boolean) =>
    `rounded-t-md px-3 py-1 text-sm ${active ? "border border-b-0 border-line-strong bg-surface font-medium" : "text-ink-muted"}`;

  return (
    <div className={labelClass}>
      <div className="flex items-end justify-between">
        <span>{label}</span>
        <div role="tablist" aria-label={`${label} editor`} className="flex gap-1">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "write"}
            className={tabClass(tab === "write")}
            onClick={() => {
              setTab("write");
            }}
          >
            Write
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "preview"}
            className={tabClass(tab === "preview")}
            onClick={() => {
              setTab("preview");
            }}
          >
            Preview
          </button>
        </div>
      </div>
      {tab === "write" ? (
        <textarea
          aria-label={label}
          className={`${inputClass} font-mono text-sm`}
          rows={rows}
          maxLength={maxLength}
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
          }}
        />
      ) : (
        <div role="tabpanel" aria-label={`${label} preview`} className="mt-1 min-h-24 rounded-md border border-line-strong p-3 font-normal">
          {doc.isPending ? (
            <p className="text-sm text-ink-muted">Loading the preview…</p>
          ) : doc.isError || doc.data === null ? (
            <p role="alert" className="text-sm text-red-800">
              The preview could not be loaded.
            </p>
          ) : isEmptyDoc(doc.data) ? (
            <p className="text-sm text-ink-muted">Nothing to preview.</p>
          ) : (
            <MarkdownView doc={doc.data} />
          )}
        </div>
      )}
      <span className="mt-1 block text-xs font-normal text-ink-muted">
        Markdown: **bold**, *italic*, `code`, ``` code blocks, lists, tables, [links](https://example.com), evidence as
        ![alt](evidence:1). HTML is shown as text.
      </span>
    </div>
  );
}

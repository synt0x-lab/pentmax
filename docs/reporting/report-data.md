# Report data for template authors

A report template is a Typst project. pentmax renders it in the isolated
renderer with the files below added. How to
package, translate and upload a template is in [templates.md](templates.md).

## The bundle

| Path | What it is |
|---|---|
| `main.typ` | your template's entry file |
| your other files | e.g. `fonts/`, images of your layout, `i18n/` catalogs |
| `data.json` | the report data, schema 1 |
| `pentmax/doc.typ` | the pentmax library that renders document trees |
| `pentmax/i18n.typ` | messages, dates and numbers in the report's locale ([templates.md](templates.md)) |
| `pentmax/catalog.json` | your catalogs resolved for the report's locale |
| `evidence/…` | evidence images, named by the data |

`data.json`, `pentmax/` and `evidence/` are reserved: a template that
contains them is refused. Typst sees only the bundle: no system fonts, no
packages, no network.

## Rules

1. **Data is text.** Show strings as they are (`#data.engagement.name`,
   `#wrap(s)`). Never pass data to `eval`, `read`, `include`, `json` or
   `image`; show evidence with `evidence-figure`. The upload check
   enforces this ([templates.md](templates.md#the-code-check)).
2. **Render Markdown fields with `doc`.** Finding descriptions, impacts,
   recommendations and references are document trees, not Markdown
   source.
3. **Expect long unbroken strings.** Hashes, tokens and URLs can be
   hundreds of characters long. Use `wrap(s)` for text that may contain
   them; `doc` does this already.
4. **Do not assume a non-empty list.** Every array may be empty.

## Using the library

```typst
#import "pentmax/doc.typ": doc, wrap, evidence-of, evidence-figure
#let data = json("data.json")

#for f in data.findings [
  == #wrap(f.title)
  #doc(f.description, evidence: evidence-of(f))
  #for e in f.evidence { evidence-figure(e) }
]
```

- `doc(tree, evidence: …)` renders a tree. An evidence reference in the
  text (`![alt](evidence:2)`) calls the evidence function. `evidence-of(f)`
  shows the finding's evidence as a figure; without it, a placeholder
  `[evidence 2: alt]` appears.
- Code blocks are highlighted by Typst for their fence language
  (` ```json `); without a known language they are plain monospace. Long
  lines wrap between and inside tokens.
- `wrap(s)` shows a string so that long runs can wrap. No character is
  added.
- `evidence-figure(e)` shows one piece of evidence: its image scaled to
  the available width, or a box naming the file and why it has no image.
- `plain(node)` returns the text of a tree.

An unknown node type stops the render with a compile error: a newer
pentmax with a newer tree format needs a template made for its schema.

## Times

Times are UTC objects:

```json
{"iso": "2026-11-19T10:00:00Z", "year": 2026, "month": 11, "day": 19, "hour": 10, "minute": 0, "second": 0}
```

Format them with `fmt-date` and `fmt-datetime` from `pentmax/i18n.typ`,
which use the locale's patterns ([templates.md](templates.md#messages-and-translations)):

```typst
#import "pentmax/i18n.typ": fmt-date
#fmt-date(data.generated_at)
```

## Schema 1

The authoritative definition is
[`internal/report/schema/report-data.v1.json`](../../internal/report/schema/report-data.v1.json).
In short:

| Field | Content |
|---|---|
| `schema` | `1` |
| `kind` | `report` (a retest report has data of its own, see below) |
| `generated_at` | time the report version is made for |
| `locale` | report locale (BCP 47) |
| `options` | `include_authorizations`: the report asks for the authorization appendix; without it `authorizations` is empty. `final_findings_only`: `findings` holds only final findings. `include_cwe`: the report asks for the CWE of the findings; without it every `cwe` is `null` |
| `engagement` | `id`, `name`, `state`, `client.name`, `owner.name`, `team[].name` |
| `management_summary` | document tree of the summary the team wrote for the engagement's reports; an empty document (no `children`) when there is none. It never shows evidence |
| `scope[]` | `type`, `target`, `ports`, `in_scope` |
| `testing_windows[]` | `starts_at`, `ends_at` |
| `authorizations[]` | `type` (signed_document, email, verbal, other), `granted_by`, `granted_at`, `valid_from`, `valid_until` (or `null`), `documents` (count) |
| `findings[]` | see below; ordered by severity, CVSS score, creation |
| `summary` | `findings`, `by_severity.{critical,high,medium,low,info}` |

A finding:

| Field | Content |
|---|---|
| `id`, `ref` | identifier; position in the report from 1 |
| `title` | text |
| `severity` | info, low, medium, high, critical |
| `severity_source`, `severity_reason` | `cvss` or `manual`; why a manual severity overrides the CVSS rating (empty otherwise) |
| `cvss` | `null` or `version`, `vector`, `score` ("9.8"), `score_tenths` (98), `rating`, `kind` |
| `cwe` | `null` or `id` (79), `name` ("" for a number the CWE List of this Pentmax does not have) |
| `status`, `approved` | draft, in_review, final; approval by a reviewer |
| `description`, `impact`, `recommendation`, `references` | document trees |
| `assets[]` | `type`, `target`, `ports`, `coverage` (in_scope, out_of_scope, not_in_scope) |
| `evidence[]` | `number`, `caption`, `file_name`, `image` (`null` or `path`, `format`, `width`, `height` in pixels), `missing` (why there is no image) |

`options.include_cwe` and `cwe` were added to schema 1 after 0.2.0; a template
that ignores them stays valid. A template that shows the CWE must check
`f.cwe != none`, because the option is off by default.

Not in the data, by design: notes of any kind, client contacts, emergency
contacts, comments, the timeline and e-mail addresses.

## Retest report data

A template of kind `retest`
reads the results of one completed retest round. The definition is
[`internal/report/schema/retest-data.v1.json`](../../internal/report/schema/retest-data.v1.json);
it shares `engagement`, times, persons, severities and document trees with
the report data.

| Field | Content |
|---|---|
| `schema`, `kind` | `1`, `retest` |
| `generated_at`, `locale`, `engagement` | as in the report data |
| `original` | the final report version the results refer to: `number`, `generated_at`, `finalized_at`, `pdf_sha256` and `data_sha256` (hex), `template`, `template_version` |
| `round` | `number`, `requested_via` (portal, internal), `requested_at`, `started_at`, `completed_at` |
| `results[]` | see below; in the order of `ref` |
| `summary` | `findings`, `resolved`, `not_resolved`, `not_tested` |

A result:

| Field | Content |
|---|---|
| `ref`, `title`, `severity` | as the original report version published the finding |
| `result` | resolved, not_resolved, not_tested |
| `tested_by`, `tested_at` | who recorded the result, when |
| `note` | document tree of the team's retest note; it can show the result's evidence |
| `evidence[]` | as a finding's evidence; images are `evidence/r{round}-f{finding}-e{number}.png` or `.jpg` |

Show `original.pdf_sha256`: it is how the reader identifies the report the
results answer. The finding's description and recommendation are not in
the data; the original has them. Client notes are not in it either.

## Document trees

Format 3. Node types: `document`, `paragraph`,
`heading` (`level`), `blockquote`, `list` (`ordered`, `start`),
`list_item`, `task` (`checked`), `code_block` (`text`, `lang`),
`thematic_break`, `table`, `table_row` (`header`), `table_cell`
(`align`), `text` (`text`), `emphasis`, `strong`, `strikethrough`, `code`
(`text`), `link` (`href`: http, https or mailto; `title`), `break`,
`evidence` (`number`, `text` = alternative text). Raw HTML in the source
arrives as text or as an `html` code block.

Control characters and bidirectional formatting characters never reach
the data as such: they appear as their code point, e.g. `[U+202E]`.

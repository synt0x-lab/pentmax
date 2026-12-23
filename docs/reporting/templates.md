# Writing report templates

A report template is a Typst project packed as a ZIP file. Admins upload it
on the **Report templates** page; there is no other way in. What
the report data contains is described in [report-data.md](report-data.md).

The quickest start: download the built-in `default` template from the
page, change `name` in `template.json`, edit, zip and upload it.

## The default template

`default` has a
cover, contents, a management summary (the text the team wrote,
`data.management_summary`, followed by sentences generated from the data),
a risk overview, the scope, a methodology, the findings and, when the report
asks for it (`data.options.include_authorizations`), an authorization
appendix. All of its text is in `i18n/en.json`:

- `methodology.*` is the methodology. Change it in a derived template to
  describe how your organization tests.
- `summary.risk.*` are the sentences for the overall risk, which is the
  highest severity found.
- `report.*` holds the cover, header and footer texts.

The built-in `retest` template is the same for retest reports:
a cover with the round and the
original report's SHA-256, a summary with the original report's details,
a results table and one part per result with the team's note and evidence.

Headings that a finding's text contains are not bookmarks. Use
`heading(outlined: false, bookmarked: false, …)` for headings you add
inside a finding, as `default` does for its parts.

## The package

```
template.json        manifest
main.typ             the entry point
*.typ                more Typst files (optional)
i18n/en.json         the English catalog (required)
i18n/<locale>.json   more catalogs (optional)
fonts/, images …     fonts (ttf, otf, ttc) and images (png, jpg, gif, svg, webp)
docx/reference.docx  Word styles for the DOCX (optional, see below)
```

`template.json`:

```json
{
  "format": 1,
  "name": "acme",
  "title": "ACME penetration test report",
  "description": "Our house style.",
  "data_schema": 1,
  "kind": "report"
}
```

- `name` is the template's identity: lowercase letters, digits and `-`,
  2 to 63 characters. Every version of a template has the same name.
- `data_schema` is the report data schema the template was written for.
  pentmax refuses a template for another schema.
- `kind` (optional, default `report`) says which data the template reads:
  `report` for reports, `retest` for retest reports
  ([report-data.md](report-data.md#retest-report-data)). A report version
  is made only with a template of its kind, and the preview renders the
  sample of the template's kind.
- `format` is 1. `docx_sections` is optional
  ([see below](#declared-docx-sections)).
- Unknown fields are refused.

Package rules:

- Only regular files. Links, encrypted entries and compression methods
  other than store and deflate are refused.
- Paths are plain: no `..`, no hidden files, at most 8 levels and 200
  characters. Names that differ only in case are refused.
- `data.json`, `pentmax/` and `evidence/` are reserved for pentmax.
- `.typ`, `.json`, `.txt` and `.md` files must be valid UTF-8.
- The upload and the unpacked content are each limited by
  `reports.template_max_bytes` (64 MiB by default), and to 500 files.

## Versions

- Every upload is a new version. Versions are numbered from 1 and never
  change.
- Upload a ZIP with a new `name` to create a template. Use "Upload new
  version" on a template to add a version. The name in the ZIP must match.
- Uploading the same content again is refused and names the version you
  already have.
- A version that rendered a report cannot be deleted: the report must stay
  reproducible. Built-in versions cannot be deleted either. The page shows
  the reason next to the disabled button.

## Messages and translations

Templates are written in English. Every text a report shows comes from a
catalog, so a translation is just another catalog file.

`i18n/en.json` is a flat object of keys to strings:

```json
{
  "report.title": "Penetration test report",
  "summary.total.one": "{count} finding",
  "summary.total.other": "{count} findings",
  "severity.high": "High"
}
```

- Keys are dotted lowercase words.
- `{name}` is a placeholder. Pass its value as a named argument.
- For plurals, use separate keys and choose one in the template.
- Catalog files are named by canonical locale tags: `de.json`,
  `pt-BR.json`.

In the template:

```typst
#import "pentmax/i18n.typ": t, locale, fmt-date, fmt-datetime, fmt-decimal
#let data = json("data.json")

#set text(lang: locale.split("-").first())
= #t("report.title")
#let n = data.summary.findings
#t(if n == 1 { "summary.total.one" } else { "summary.total.other" }, count: n)
#t("severity." + f.severity)
#fmt-date(data.generated_at)
#fmt-decimal(f.cvss.score)
```

- `t(key, name: value, …)` returns the message with its placeholders
  replaced. Values are shown as text: an argument containing `{x}` or
  Typst markup is not interpreted.
- A key that neither the locale's catalog nor `en` has **stops the
  render** with an error that names the key. A report never shows a key.
- A key missing from the locale's catalog falls back to `en`.
- `locale` is the report locale (BCP 47).
- `fmt-date(d)` and `fmt-datetime(d)` format a time of the data with the
  `pentmax.date` and `pentmax.datetime` messages. Their placeholders are
  `{day}`, `{month}`, `{month_name}`, `{year}`, `{hour}` and `{minute}`;
  month names are `pentmax.month.1` to `pentmax.month.12`.
- `fmt-decimal(s)` writes a decimal number (`"9.8"`) with
  `pentmax.decimal_separator`.

### Library messages

The library has its own `pentmax.*` messages: dates, months, the decimal
separator and the texts for evidence. `i18n/en.json` must define all of
them. The upload names the ones that are missing. The `default` template's
`en.json` has the complete list to copy.

### What the upload checks

Refused:

- a catalog that is not a flat object of strings, has duplicate or invalid
  keys, or contains control characters;
- a catalog named by a locale that is not canonical;
- a `pentmax.*` key missing from `en`, or using a placeholder pentmax
  does not provide for it;
- a literal key in `t("…")` that `en` does not define.

Stored as warnings and shown with the version:

- keys missing from another catalog (they fall back to `en`);
- keys that `en` does not know;
- placeholders that differ from `en`;
- catalogs for locales that `reports.locales` does not configure.

Keys built at run time (`t("severity." + f.severity)`) cannot be checked
at upload. The preview catches them, because its sample data uses every
severity, status, scope type, authorization type and coverage.

## The code check

Every `.typ` file is checked at upload. The rule behind it: **report data
is text and must never become code or a path**. A template that breaks a
rule is refused with the file, the line and the rule.

| Rule | Allowed | Refused |
|---|---|---|
| No `eval`, `plugin` or `std` | | `eval(x)`, `std.read`, even in comments |
| No packages | | `#import "@preview/…"` |
| Files are read by literal path | `json("data.json")`, `image("logo.svg")` | `image(path)`, `read("a" + b)`, `let f = image`, `image.with(…)` |
| Typst files by literal `.typ` path | `#include "cover.typ"` | `#include name`, `#import "x.json"` |
| `raw` themes and syntaxes | `theme: "dark.tmTheme"`, `none`, `auto` | `theme: data.x` |

This applies to `read`, `json`, `yaml`, `toml`, `csv`, `xml`, `cbor`,
`image`, `bibliography`, `pdf.embed` and `pdf.attach`.

- Field access and dictionary keys are not calls: `ev.image` and
  `(image: none)` pass.
- Show evidence images with the library's `evidence-figure(e)`. It
  builds the path from the data; your template cannot.
- The check is strict on purpose and does not skip strings or comments.
  The word `eval` in a comment is refused; rephrase it.

## Preview

Each version has **Preview PDF with sample data** and **Preview DOCX with
sample data**. They render the version with built-in sample data in the
chosen language and download the PDF, or the DOCX made with the version's
texts and reference document (see [The DOCX](#the-docx)). The sample
covers:

- every severity and finding status;
- CVSS 3.1 and 4.0;
- the CWE of two findings (`options.include_cwe`);
- a finding whose text tries Typst and Markdown injection, very long
  unbroken strings (also in a highlighted code block) and right-to-left
  override characters;
- the authorization appendix (`options.include_authorizations`);
- a written management summary;
- an evidence image and missing evidence.

A version that a report version uses cannot be deleted:
the report must stay
reproducible.

If the template does not render, the page shows Typst's messages. The
preview needs a configured renderer, the DOCX preview one with Pandoc.

## The DOCX

A report version can also be made with a DOCX, an editable copy for the
client. The PDF stays the
document of record. pentmax builds the DOCX itself, with Pandoc in the
renderer; your Typst code is not used for it.

- **Layout:** fixed, after the built-in `default` template (for templates
  of kind `report`) or `retest` template (kind `retest`): a cover (title,
  subtitle, facts, confidentiality note), a table of contents, then
  summary, risk overview, scope, methodology, findings and the
  authorization appendix, or the retest sections. Your Typst code's own
  sections are not used; declare the ones the DOCX should have in the
  manifest ([below](#declared-docx-sections)).
- **Table of contents:** built by pentmax from the headings of level 1 and
  2 (sections and findings), each entry a link to its heading. It has no
  page numbers: only a TOC field knows them, and Word asks to update the
  fields of a document that has one when it opens.
- **Texts:** from your catalogs, with the same keys and `en` fallback as
  the built-in template of your kind. Keys your catalogs do not define at
  all come from the built-in catalog and are counted as fallbacks, so
  finalizing warns with `report.catalog_fallback`. Translate the built-in
  keys if you want a DOCX without that warning.
- **Styles:** `docx/reference.docx` gives fonts, colours, headings, page
  set-up, headers and footers, as in Pandoc's `--reference-doc`. A template
  without one uses the built-in reference document of its kind's built-in
  template. To make your own, **Download** the built-in `default`
  template: its `docx/reference.docx` is the starting point. Change the
  styles in Word (keep their names) and put the file in your package. The
  built-in one uses
  A4 with the PDF's margins and colours, starts every `Heading 1` on a new
  page, and has a footer with "page / pages" (PAGE and NUMPAGES fields) on
  every page but the cover. Besides Pandoc's styles (Title, Subtitle,
  Heading 1–3, Body Text, First Paragraph, Compact, Block Text, Table,
  Hyperlink, Source Code …) the DOCX uses:
  - `Pentmax Contents Title`: the title of the table of contents; it
    starts a new page, which ends the cover (keep **Page break before**);
  - `Pentmax TOC 1`, `Pentmax TOC 2`: the entries of the table of
    contents;
  - `Pentmax Cover Table` (a table style) and `Pentmax Cover Facts`: the
    facts on the cover;
  - `Pentmax Notice`: the confidentiality note on the cover;
  - `Pentmax Severity Critical`, `… High`, `… Medium`, `… Low`, `… Info`:
    character styles of severity labels;
  - `Pentmax Result Resolved`, `… Not Resolved`, `… Not Tested`: character
    styles of retest results;
  - `Pentmax Label`: the labels in finding tables;
  - `Image Caption`: evidence captions.

  A paragraph or character style the reference document does not define
  is created with Word's defaults, so the document renders without them;
  a missing table style falls back to Word's default table.

The upload checks the reference document like an untrusted file and
refuses it, with the reasons, if it is not a plain document: macros,
ActiveX, OLE or embedded objects, `altChunk`, attached or remote
templates, external links other than web and mail addresses, and fields
other than page numbers, dates, document properties, references and
tables of contents are refused, as are malformed packages and packages
over 16 MiB. A `.docx` file anywhere but `docx/reference.docx` is refused.

### Declared DOCX sections

A template can add sections of its own to the DOCX.
They are declarations,
not code: a position, a message key for the title and one content source
from a fixed list. pentmax draws them with the rest of the DOCX, and every
value is shown as text. The PDF is not affected; there your Typst code
decides.

```json
"docx_sections": [
  { "position": "start", "title": "custom.about.title", "text": "custom.about.body" },
  { "position": "after:summary", "title": "custom.critical.title",
    "findings": { "severity": ["critical", "high"], "status": ["final"], "mode": "details" },
    "empty": "custom.critical.none" },
  { "position": "after:scope", "title": "custom.excluded.title", "scope": { "in_scope": false } },
  { "position": "end", "title": "custom.client.title", "data": "engagement.client.name" }
]
```

- **`position`**: where the section goes. At most one section per
  position.
  - Kind `report`: `start` (right after the table of contents),
    `after:summary`, `after:risk`, `after:scope`, `after:methodology`,
    `after:findings` (before the authorization appendix), `end`.
  - Kind `retest`: `start`, `after:summary`, `after:results`, `end`.
- **`title`** (required): a message key. The section starts with a
  heading 1, so it begins on a new page and appears in the table of
  contents.
- **Exactly one content source:**
  - `text`: a message key. Its text is shown with blank lines starting a
    new paragraph. Use it for fixed texts such as "About us" or a
    disclaimer.
  - `data`: `engagement.name`, `engagement.client.name`,
    `engagement.owner.name`, or `management_summary` (the written summary
    as formatted text; kind `report` only).
  - `findings` (kind `report`):
    - `severity` and `status` lists select findings; an empty or missing
      list selects all.
    - `mode` is `table` (the default: the risk overview's table) or
      `details` (each finding in full, as in the findings section, with its
      evidence).
  - `scope` (kind `report`): `in_scope` `true` or `false` selects scope
    items; without it, all of them. Shown as the scope table.
  - `results` (kind `retest`): a `result` list (`resolved`,
    `not_resolved`, `not_tested`) selects results. Shown as the results
    table.
- **`empty`** (optional): a message key shown when the source has nothing.
  Without it, a section with nothing to show is left out.
- **Messages:** every key must be in `i18n/en.json`. The texts take no
  `{placeholders}`, in any locale. Other locales fall back to `en` like
  every message.
- **Checks:** the upload refuses unknown positions or data paths, a
  position used twice, missing or invalid keys, a missing or second
  content source, unknown filter values and unknown fields. It lists every
  problem with its section's index (`docx_sections[2]: …`).

**Preview DOCX with sample data** shows the DOCX of a version with your
texts and reference document. The preview is checked like a report's DOCX
before you get it.

## Checklist

1. Show every string with `#value` or `wrap(value)`; never build code or
   paths from data.
2. Render document trees with `doc` (see [report-data.md](report-data.md)).
3. Take every visible text from the catalog with `t`.
4. Expect empty lists and very long strings.
5. Preview in every configured language before you use the template.
6. If clients get DOCX files: check one in Word with your reference document.

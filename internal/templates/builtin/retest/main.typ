// Pentmax retest report template. It reads retest report data:
// the results of one completed retest round, with the findings as the
// original report version showed them. Every text comes from the catalogs
// in i18n/; every value from data.json, shown as text.
//
// Sections: cover (with the original report's number and SHA-256), summary,
// results table and one part per result with the team's note and evidence.

#import "pentmax/doc.typ": doc, wrap, evidence-of, evidence-figure
#import "pentmax/i18n.typ": t, fmt-date, fmt-datetime, locale

#let data = json("data.json")
#let e = data.engagement
#let o = data.original
#let r = data.round

#let parts = locale.split("-")
#set text(
  lang: parts.first(),
  region: parts.slice(1).filter(p => p.len() == 2 and upper(p) == p).at(0, default: none),
  size: 10pt,
)
#set par(justify: false, leading: 0.65em)
#set document(title: t("retest.title") + ": " + e.name, author: e.owner.name)

#let colors = (
  critical: rgb("#7b1fa2"),
  high: rgb("#c62828"),
  medium: rgb("#ef6c00"),
  low: rgb("#2e7d32"),
  info: rgb("#1565c0"),
)
#let result-colors = (
  resolved: rgb("#2e7d32"),
  not_resolved: rgb("#c62828"),
  not_tested: rgb("#616161"),
)
#let accent = rgb("#263238")

#let pill(fill, body) = box(
  fill: fill,
  inset: (x: 5pt, y: 2pt),
  radius: 2pt,
  text(fill: white, weight: "bold", size: 8.5pt, body),
)
#let badge(sev) = pill(colors.at(sev), t("severity." + sev))
#let result-badge(res) = pill(result-colors.at(res), t("result." + res))
#let label-cell(key) = table.cell(fill: luma(240), text(weight: "bold", t(key)))
#let plural(base, n) = t(base + if n == 1 { ".one" } else { ".other" }, count: n)

// The evidence numbers a document tree refers to.
#let refs(n) = (
  (if n.type == "evidence" { (n.number,) } else { () })
    + n.at("children", default: ()).map(refs).flatten()
)

#let sub(key) = heading(level: 3, outlined: false, bookmarked: false, t(key))

#set page(
  paper: "a4",
  margin: (x: 2.2cm, top: 2.6cm, bottom: 2.4cm),
  header: context {
    set text(size: 8pt, fill: luma(110))
    wrap(e.name)
    h(1fr)
    t("retest.confidential.short")
  },
  footer: context {
    set text(size: 8pt, fill: luma(110))
    wrap(e.client.name)
    h(1fr)
    t("retest.page", page: counter(page).get().first(), total: counter(page).final().first())
  },
)

#set heading(numbering: "1")
#show heading.where(level: 2): set heading(numbering: none)
#show heading.where(level: 3): set heading(numbering: none)
#show heading: set text(fill: accent)
#show heading.where(level: 1): it => {
  pagebreak(weak: true)
  set text(size: 16pt)
  block(above: 0em, below: 1.2em, it)
}
#show heading.where(level: 2): set text(size: 12.5pt)
#show heading.where(level: 2): set block(above: 1.6em, below: 0.9em)
#show heading.where(level: 3): set text(size: 10.5pt)
#show heading.where(level: 3): set block(above: 1.2em, below: 0.6em)
#set table(stroke: 0.5pt + luma(180), inset: 5pt)
#show table: set par(justify: false)

// The original report: number, dates and the SHA-256 of its PDF, which
// identifies exactly the document the results refer to.
#let original-table = table(
  columns: (auto, 1fr),
  label-cell("original.number"), t("original.version", number: o.number),
  label-cell("original.finalized_at"), fmt-date(o.finalized_at),
  label-cell("original.pdf_sha256"), text(font: "DejaVu Sans Mono", size: 8.5pt, wrap(o.pdf_sha256)),
  label-cell("original.data_sha256"), text(font: "DejaVu Sans Mono", size: 8.5pt, wrap(o.data_sha256)),
)

// Cover
#page(header: none, footer: none)[
  #v(4.5cm)
  #text(size: 12pt, fill: luma(90), t("retest.title"))
  #v(0.4em)
  #text(size: 24pt, weight: "bold", fill: accent, wrap(e.name))
  #v(0.6em)
  #text(size: 13pt, fill: luma(60), t("retest.round", number: r.number))
  #v(1.5em)
  #grid(
    columns: (auto, 1fr),
    gutter: 0.8em,
    text(weight: "bold", t("retest.client")), wrap(e.client.name),
    text(weight: "bold", t("retest.period")), t("retest.period.range", start: fmt-date(r.started_at), end: fmt-date(r.completed_at)),
    text(weight: "bold", t("retest.date")), fmt-date(data.generated_at),
    text(weight: "bold", t("retest.prepared_by")), wrap(e.owner.name),
    text(weight: "bold", t("retest.original")), t("original.version", number: o.number),
  )
  #v(1.2em)
  #block(width: 100%, inset: 8pt, radius: 2pt, stroke: 0.5pt + luma(180), {
    text(size: 8.5pt, t("original.cover", number: o.number))
    v(0.3em)
    text(font: "DejaVu Sans Mono", size: 8pt, wrap(o.pdf_sha256))
  })
  #v(1fr)
  #text(size: 8pt, fill: luma(110), t("retest.confidential"))
]

#outline(title: t("retest.contents"), depth: 2)

= #t("section.summary")

#t("summary.intro", engagement: e.name, client: e.client.name, round: r.number, number: o.number)
#t("summary.requested." + r.requested_via, date: fmt-date(r.requested_at))
#t("summary.tested", start: fmt-datetime(r.started_at), end: fmt-datetime(r.completed_at))

#block(
  width: 100%,
  inset: 10pt,
  radius: 3pt,
  stroke: 0.5pt + luma(180),
  {
    plural("summary.total", data.summary.findings)
    parbreak()
    grid(
      columns: (auto, auto),
      column-gutter: 10pt,
      row-gutter: 6pt,
      align: (left + horizon, right + horizon),
      result-badge("resolved"), str(data.summary.resolved),
      result-badge("not_resolved"), str(data.summary.not_resolved),
      result-badge("not_tested"), str(data.summary.not_tested),
    )
  },
)

#if data.summary.not_resolved > 0 [
  #t("summary.open")
]

== #t("section.original")

#t("original.intro")

#original-table

= #t("section.results")

#t("results.intro")

#if data.results.len() == 0 [
  #t("results.none")
] else {
  table(
    columns: (auto, 1fr, auto, auto),
    table.header(label-cell("results.ref"), label-cell("results.title"), label-cell("results.severity"), label-cell("results.result")),
    ..data.results.map(x => (str(x.ref), wrap(x.title), badge(x.severity), result-badge(x.result))).flatten(),
  )
}

#for x in data.results [
  #heading(level: 2)[#x.ref. #wrap(x.title)]

  #table(
    columns: (auto, 1fr),
    label-cell("result.original_severity"), badge(x.severity),
    label-cell("result.result"), result-badge(x.result),
    label-cell("result.tested"), t("result.tested.by", name: x.tested_by.name, date: fmt-datetime(x.tested_at)),
  )

  #if x.note.at("children", default: ()).len() > 0 [
    #sub("result.note")
    #doc(x.note, evidence: evidence-of(x))
  ]

  // Evidence the note does not show already.
  #let shown = refs(x.note)
  #let rest = x.evidence.filter(ev => ev.number not in shown)
  #if rest.len() > 0 [
    #sub("result.evidence")
    #for ev in rest {
      evidence-figure(ev)
    }
  ]
]

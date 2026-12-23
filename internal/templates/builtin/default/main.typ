// Pentmax default report template. Every text comes
// from the catalogs in i18n/; every value from data.json, shown as text.
//
// Sections: cover, contents, management summary (the written one, then the
// generated facts), risk overview, scope,
// methodology, findings and, when the report asks for it, the authorization
// appendix.

#import "pentmax/doc.typ": doc, wrap, evidence-of, evidence-figure
#import "pentmax/i18n.typ": t, fmt-date, fmt-datetime, fmt-decimal, locale

#let data = json("data.json")
#let e = data.engagement

#let parts = locale.split("-")
#set text(
  lang: parts.first(),
  region: parts.slice(1).filter(p => p.len() == 2 and upper(p) == p).at(0, default: none),
  size: 10pt,
)
#set par(justify: false, leading: 0.65em)
#set document(title: t("report.title") + ": " + e.name, author: e.owner.name)

// Severities from the most severe, with their colors.
#let severities = ("critical", "high", "medium", "low", "info")
#let colors = (
  critical: rgb("#7b1fa2"),
  high: rgb("#c62828"),
  medium: rgb("#ef6c00"),
  low: rgb("#2e7d32"),
  info: rgb("#1565c0"),
)
#let accent = rgb("#263238")

#let badge(sev) = box(
  fill: colors.at(sev),
  inset: (x: 5pt, y: 2pt),
  radius: 2pt,
  text(fill: white, weight: "bold", size: 8.5pt, t("severity." + sev)),
)
#let label-cell(key) = table.cell(fill: luma(240), text(weight: "bold", t(key)))
#let plural(base, n) = t(base + if n == 1 { ".one" } else { ".other" }, count: n)

// The evidence numbers a document tree refers to.
#let refs(n) = (
  (if n.type == "evidence" { (n.number,) } else { () })
    + n.at("children", default: ()).map(refs).flatten()
)

// A heading that structures a finding: not in the contents or the
// bookmarks, which list sections and findings only.
#let sub(key) = heading(level: 3, outlined: false, bookmarked: false, t(key))

// Facts the summary and the cover share.
#let counts = data.summary.by_severity
#let risk = severities.find(s => counts.at(s) > 0)
#let not-final = data.findings.filter(f => f.status != "final").len()
#let starts = data.testing_windows.map(w => w.starts_at).sorted(key: x => x.iso)
#let ends = data.testing_windows.map(w => w.ends_at).sorted(key: x => x.iso)
#let period = if starts.len() > 0 {
  t("report.period.range", start: fmt-date(starts.first()), end: fmt-date(ends.last()))
}

#set page(
  paper: "a4",
  margin: (x: 2.2cm, top: 2.6cm, bottom: 2.4cm),
  header: context {
    set text(size: 8pt, fill: luma(110))
    wrap(e.name)
    h(1fr)
    t("report.confidential.short")
  },
  footer: context {
    set text(size: 8pt, fill: luma(110))
    wrap(e.client.name)
    h(1fr)
    t("report.page", page: counter(page).get().first(), total: counter(page).final().first())
  },
)

// Sections are numbered; findings carry their own number (ref).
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

// Cover
#page(header: none, footer: none)[
  #v(4.5cm)
  #text(size: 12pt, fill: luma(90), t("report.title"))
  #v(0.4em)
  #text(size: 24pt, weight: "bold", fill: accent, wrap(e.name))
  #v(1.5em)
  #grid(
    columns: (auto, 1fr),
    gutter: 0.8em,
    text(weight: "bold", t("report.client")), wrap(e.client.name),
    ..(if period != none { (text(weight: "bold", t("report.period")), period) } else { () }),
    text(weight: "bold", t("report.date")), fmt-date(data.generated_at),
    text(weight: "bold", t("report.prepared_by")), wrap(e.owner.name),
    ..(if e.team.len() > 0 {
      (text(weight: "bold", t("report.team")), e.team.map(p => wrap(p.name)).join(", "))
    } else { () }),
  )
  #if not-final > 0 {
    v(2em)
    block(stroke: 1pt + colors.high, inset: 8pt, radius: 2pt,
      text(fill: colors.high, weight: "bold", plural("report.draft", not-final)))
  }
  #v(1fr)
  #text(size: 8pt, fill: luma(110), t("report.confidential"))
]

#outline(title: t("report.contents"), depth: 2)

= #t("section.summary")

#t("summary.intro", engagement: e.name, client: e.client.name)
#if period != none [ #t("summary.period", period: period)]

// The summary the team wrote comes first; the facts generated
// from the data follow. It refers to no evidence.
#if data.management_summary.at("children", default: ()).len() > 0 {
  doc(data.management_summary)
}

#block(
  width: 100%,
  inset: 10pt,
  radius: 3pt,
  stroke: 0.5pt + luma(180),
  {
    text(weight: "bold", t("summary.overall"))
    h(0.6em)
    if risk != none { badge(risk) } else { text(weight: "bold", t("severity.none")) }
    parbreak()
    t("summary.risk." + if risk != none { risk } else { "none" })
  },
)

#plural("summary.total", data.summary.findings)
#if data.summary.findings > 0 [
  #t("summary.breakdown",
    critical: counts.critical, high: counts.high, medium: counts.medium, low: counts.low, info: counts.info)
]

== #t("summary.key_findings")

#let key = data.findings.filter(f => f.severity in ("critical", "high"))
#if key.len() == 0 [
  #t("summary.key_findings.none")
] else [
  #t("summary.key_findings.intro")
  #for f in key [
    - #badge(f.severity) #h(0.3em) #f.ref. #wrap(f.title)
  ]
]

#if not-final > 0 [
  #text(fill: colors.high, plural("report.draft", not-final))
]

= #t("section.risk")

#t("risk.intro")

#figure(
  {
    let most = calc.max(1, ..severities.map(s => counts.at(s)))
    grid(
      columns: (auto, 1fr, 2.5em),
      column-gutter: 8pt,
      row-gutter: 6pt,
      align: (left + horizon, left + horizon, right + horizon),
      ..severities
        .map(s => {
          let n = counts.at(s)
          (
            badge(s),
            if n > 0 { box(width: n / most * 100%, height: 10pt, fill: colors.at(s), radius: 1pt) } else { [] },
            str(n),
          )
        })
        .flatten(),
    )
  },
  caption: t("risk.chart"),
  kind: "chart",
  supplement: none,
  numbering: none,
)

#if data.findings.len() == 0 [
  #t("findings.none")
] else {
  table(
    columns: (auto, 1fr, auto, auto, auto),
    table.header(
      label-cell("risk.ref"),
      label-cell("risk.title"),
      label-cell("risk.severity"),
      label-cell("risk.cvss"),
      label-cell("risk.status"),
    ),
    ..data
      .findings
      .map(f => (
        str(f.ref),
        wrap(f.title),
        badge(f.severity),
        if f.cvss != none { fmt-decimal(f.cvss.score) } else { t("risk.no_cvss") },
        t("status." + f.status),
      ))
      .flatten(),
  )
}

= #t("section.scope")

#t("scope.intro")

#if data.scope.len() == 0 [
  #t("scope.none")
] else {
  table(
    columns: (1fr, auto, auto, auto),
    table.header(label-cell("scope.target"), label-cell("scope.type"), label-cell("scope.ports"), label-cell("scope.in_scope")),
    ..data
      .scope
      .map(s => (
        wrap(s.target),
        t("scope.type." + s.type),
        wrap(s.ports),
        if s.in_scope { t("scope.yes") } else { t("scope.no") },
      ))
      .flatten(),
  )
}

== #t("section.windows")

#if data.testing_windows.len() == 0 [
  #t("windows.none")
] else {
  for w in data.testing_windows [
    - #t("windows.range", start: fmt-datetime(w.starts_at), end: fmt-datetime(w.ends_at))
  ]
}

= #t("section.methodology")

#t("methodology.intro")

#for p in ("preparation", "discovery", "testing", "analysis", "reporting") [
  + #strong(t("methodology.phase." + p + ".title")): #t("methodology.phase." + p + ".text")
]

#t("methodology.standards")

== #t("methodology.rating")

#t("methodology.rating.intro")

#let ranges = (
  critical: ("9.0", "10.0"),
  high: ("7.0", "8.9"),
  medium: ("4.0", "6.9"),
  low: ("0.1", "3.9"),
)
#table(
  columns: (auto, auto, 1fr),
  table.header(label-cell("risk.severity"), label-cell("methodology.rating.score"), label-cell("methodology.rating.meaning")),
  ..severities
    .map(s => (
      badge(s),
      if s in ranges {
        t("methodology.rating.range", from: fmt-decimal(ranges.at(s).first()), to: fmt-decimal(ranges.at(s).last()))
      } else {
        t("methodology.rating.info", score: fmt-decimal("0.0"))
      },
      t("methodology.rating.meaning." + s),
    ))
    .flatten(),
)

#t("methodology.override")

== #t("methodology.limits")

#t("methodology.limits.text")

= #t("section.findings")

#if data.findings.len() == 0 [
  #t("findings.none")
]

#for f in data.findings [
  #heading(level: 2)[#f.ref. #wrap(f.title)]

  #table(
    columns: (auto, 1fr),
    label-cell("finding.severity"), badge(f.severity),
    ..(if f.cvss != none {
      (label-cell("finding.cvss"), [#fmt-decimal(f.cvss.score) (#t("severity." + f.cvss.rating)) · #wrap(f.cvss.vector)])
    } else { () }),
    ..(if f.cwe != none {
      let name = if f.cwe.name != "" { ": " + f.cwe.name } else { "" }
      (label-cell("finding.cwe"), wrap("CWE-" + str(f.cwe.id) + name))
    } else { () }),
    ..(if f.severity_reason != "" {
      (label-cell("finding.severity_reason"), wrap(f.severity_reason))
    } else { () }),
    label-cell("finding.status"),
    t("status." + f.status) + (if f.approved { " · " + t("status.approved") } else { "" }),
    label-cell("finding.assets"),
    if f.assets.len() == 0 { t("finding.no_assets") } else {
      f
        .assets
        .map(a => {
          let ports = if a.ports != "" { " (" + a.ports + ")" } else { "" }
          wrap(a.target + ports + " — " + t("coverage." + a.coverage))
        })
        .join(linebreak())
    },
  )

  #sub("finding.description")
  #doc(f.description, evidence: evidence-of(f))

  #if f.impact.at("children", default: ()).len() > 0 [
    #sub("finding.impact")
    #doc(f.impact, evidence: evidence-of(f))
  ]

  #if f.recommendation.at("children", default: ()).len() > 0 [
    #sub("finding.recommendation")
    #doc(f.recommendation, evidence: evidence-of(f))
  ]

  #if f.references.at("children", default: ()).len() > 0 [
    #sub("finding.references")
    #doc(f.references, evidence: evidence-of(f))
  ]

  // Evidence the text does not show already.
  #let shown = (f.description, f.impact, f.recommendation, f.references).map(refs).flatten()
  #let rest = f.evidence.filter(ev => ev.number not in shown)
  #if rest.len() > 0 [
    #sub("finding.evidence")
    #for ev in rest {
      evidence-figure(ev)
    }
  ]
]

// Appendix: only when the report asks for it (data.options).
#if data.options.include_authorizations {
  counter(heading).update(0)
  set heading(numbering: (..n) => t("report.appendix", letter: numbering("A", ..n)))
  heading(level: 1, t("section.authorizations"))
  if data.authorizations.len() == 0 {
    t("authorizations.none")
  } else {
    t("authorizations.intro")
    let valid(a) = if a.valid_from != none and a.valid_until != none {
      t("authorizations.valid.range", from: fmt-date(a.valid_from), until: fmt-date(a.valid_until))
    } else if a.valid_from != none {
      t("authorizations.valid.from", from: fmt-date(a.valid_from))
    } else if a.valid_until != none {
      t("authorizations.valid.until", until: fmt-date(a.valid_until))
    } else {
      t("authorizations.valid.open")
    }
    table(
      columns: (auto, 1fr, auto, auto, auto),
      table.header(
        label-cell("authorizations.type"),
        label-cell("authorizations.granted_by"),
        label-cell("authorizations.granted_at"),
        label-cell("authorizations.valid"),
        label-cell("authorizations.documents"),
      ),
      ..data
        .authorizations
        .map(a => (
          t("authorizations.type." + a.type),
          wrap(a.granted_by),
          fmt-date(a.granted_at),
          valid(a),
          str(a.documents),
        ))
        .flatten(),
    )
  }
}

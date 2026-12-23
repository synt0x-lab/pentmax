// A template that shows every field of the report data (schema 1), so that
// tests can check that all of it arrives as text. Not a report layout.
#import "pentmax/doc.typ": doc, wrap, evidence-of, evidence-figure

#let data = json("data.json")
#let when(t) = if t == none { "open" } else {
  datetime(year: t.year, month: t.month, day: t.day, hour: t.hour, minute: t.minute, second: t.second)
    .display("[year]-[month]-[day] [hour]:[minute]:[second]")
}

#set document(title: data.engagement.name)
#set text(lang: data.locale)
#set page(paper: "a4", margin: 2cm)

Schema #data.schema, generated #when(data.generated_at), locale #data.locale

Engagement: #wrap(data.engagement.name) (#data.engagement.state)

Client: #wrap(data.engagement.client.name)

Owner: #wrap(data.engagement.owner.name)

Team: #data.engagement.team.map(p => wrap(p.name)).join(", ")

Options: #data.options.include_authorizations #data.options.final_findings_only #data.options.include_cwe

Management summary:
#doc(data.management_summary)

#for s in data.scope [
  Scope: #s.type #wrap(s.target) ports #wrap(s.ports) #if s.in_scope [in] else [out]

]
#for w in data.testing_windows [
  Window: #when(w.starts_at) to #when(w.ends_at)

]
#for a in data.authorizations [
  Authorization: #a.type by #wrap(a.granted_by) at #when(a.granted_at) from #when(a.valid_from) until #when(a.valid_until), #a.documents documents

]
Summary: #data.summary.findings findings, #data.summary.by_severity.critical critical, #data.summary.by_severity.high high

#for f in data.findings [
  #pagebreak(weak: true)
  Finding #f.ref: #wrap(f.title)

  Severity #f.severity (#f.severity_source) #wrap(f.severity_reason) #f.status #if f.approved [approved]

  #if f.cvss != none [CVSS #f.cvss.version #wrap(f.cvss.vector) #f.cvss.score #f.cvss.rating #f.cvss.kind]
  #if f.cwe != none [CWE #f.cwe.id #wrap(f.cwe.name)]

  #for a in f.assets [
    Asset: #a.type #wrap(a.target) #wrap(a.ports) #a.coverage

  ]
  Description:
  #doc(f.description, evidence: evidence-of(f))
  Impact:
  #doc(f.impact, evidence: evidence-of(f))
  Recommendation:
  #doc(f.recommendation, evidence: evidence-of(f))
  References:
  #doc(f.references, evidence: evidence-of(f))
  #for e in f.evidence [
    Evidence #e.number: #wrap(e.file_name)
    #evidence-figure(e)
  ]
]

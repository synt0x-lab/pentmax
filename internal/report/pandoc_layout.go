package report

import (
	"strconv"

	"github.com/synt0x-lab/pentmax/internal/markdown"
)

// The DOCX layouts follow the built-in templates (internal/templates/
// builtin/default and …/retest) section by section and use their message
// keys. What a Pandoc document cannot say without raw markup comes from
// the reference document's styles: page breaks (before every
// heading 1 and the contents' title, which ends the cover), colours,
// footers with the page number. The bar chart is a table of counts; the
// table of contents is static, built from the headings (pandoc.go).
// Each layout returns the cover and the body; the contents go in between.

var severities = []string{"critical", "high", "medium", "low", "info"}

var ratingRanges = map[string][2]string{
	"critical": {"9.0", "10.0"},
	"high":     {"7.0", "8.9"},
	"medium":   {"4.0", "6.9"},
	"low":      {"0.1", "3.9"},
}

// kv is a two-column table of labels and values.
func (l *layout) kv(rows ...[2][]pd) pd {
	out := make([][][]pd, 0, len(rows))
	for _, r := range rows {
		out = append(out, [][]pd{{{T: "Plain", C: r[0]}}, {{T: "Plain", C: r[1]}}})
	}
	return table(2, nil, out)
}

func plain(in ...pd) []pd { return []pd{{T: "Plain", C: in}} }

func (l *layout) headRow(keys ...string) [][]pd {
	out := make([][]pd, 0, len(keys))
	for _, k := range keys {
		out = append(out, plain(l.label(k)...))
	}
	return out
}

func (l *layout) count(sev string, d *Data) int {
	c := d.Summary.BySeverity
	return map[string]int{"critical": c.Critical, "high": c.High, "medium": c.Medium, "low": c.Low, "info": c.Info}[sev]
}

// report lays out the data of a report like the default template.
func (l *layout) report(d *Data) (m map[string]any, cover, body []pd) {
	e := d.Engagement
	notFinal := 0
	for _, f := range d.Findings {
		if f.Status != "final" {
			notFinal++
		}
	}
	var period string
	if len(d.TestingWindows) > 0 {
		first, last := d.TestingWindows[0].StartsAt, d.TestingWindows[0].EndsAt
		for _, w := range d.TestingWindows {
			if w.StartsAt.Before(first.Time) {
				first = w.StartsAt
			}
			if w.EndsAt.After(last.Time) {
				last = w.EndsAt
			}
		}
		period = l.t("report.period.range", "start", l.date(first), "end", l.date(last))
	}
	var risk string
	for _, s := range severities {
		if l.count(s, d) > 0 {
			risk = s
			break
		}
	}

	facts := [][2][]pd{{l.label("report.client"), str(e.Client.Name)}}
	if period != "" {
		facts = append(facts, [2][]pd{l.label("report.period"), str(period)})
	}
	facts = append(facts,
		[2][]pd{l.label("report.date"), str(l.date(d.GeneratedAt))},
		[2][]pd{l.label("report.prepared_by"), str(e.Owner.Name)})
	if len(e.Team) > 0 {
		names := make([]pd, 0, 2*len(e.Team))
		for i, p := range e.Team {
			if i > 0 {
				names = append(names, pd{T: "Str", C: ","}, pd{T: "Space"})
			}
			names = append(names, str(p.Name)...)
		}
		facts = append(facts, [2][]pd{l.label("report.team"), names})
	}
	cover = append(cover, l.coverFacts(facts...))
	if notFinal > 0 {
		cover = append(cover, para(strong(str(l.plural("report.draft", notFinal))...)))
	}
	cover = append(cover, notice(l.tx("report.confidential")...))

	// Management summary: the written one, then the generated facts.
	var b []pd
	b = append(b, header(1, l.tx("section.summary")))
	intro := l.tx("summary.intro", "engagement", e.Name, "client", e.Client.Name)
	if period != "" {
		intro = join(intro, []pd{{T: "Space"}}, l.tx("summary.period", "period", period))
	}
	b = append(b, para(intro...))
	b = append(b, l.blocks(d.ManagementSummary, nil)...)
	overall := []pd{strong(l.tx("summary.overall")...), {T: "Space"}}
	if risk != "" {
		overall = append(overall, l.severity(risk)...)
		b = append(b, para(overall...), para(l.tx("summary.risk."+risk)...))
	} else {
		overall = append(overall, strong(l.tx("severity.none")...))
		b = append(b, para(overall...), para(l.tx("summary.risk.none")...))
	}
	total := str(l.plural("summary.total", d.Summary.Findings))
	if d.Summary.Findings > 0 {
		c := d.Summary.BySeverity
		total = join(total, []pd{{T: "Space"}}, l.tx("summary.breakdown",
			"critical", c.Critical, "high", c.High, "medium", c.Medium, "low", c.Low, "info", c.Info))
	}
	b = append(b, para(total...))
	b = append(b, header(2, l.tx("summary.key_findings")))
	var key [][]pd
	for _, f := range d.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			key = append(key, plain(join(l.severity(f.Severity), []pd{{T: "Space"}}, str(strconv.Itoa(f.Ref)+". "+f.Title))...))
		}
	}
	if len(key) == 0 {
		b = append(b, para(l.tx("summary.key_findings.none")...))
	} else {
		b = append(b, para(l.tx("summary.key_findings.intro")...), bullets(key))
	}
	if notFinal > 0 {
		b = append(b, para(str(l.plural("report.draft", notFinal))...))
	}

	// Risk overview.
	l.mark("after:summary", len(b))
	b = append(b, header(1, l.tx("section.risk")), para(l.tx("risk.intro")...), para(strong(l.tx("risk.chart")...)))
	counts := make([][][]pd, 0, len(severities))
	for _, s := range severities {
		counts = append(counts, [][]pd{plain(l.severity(s)...), plain(pd{T: "Str", C: strconv.Itoa(l.count(s, d))})})
	}
	b = append(b, table(2, nil, counts))
	if len(d.Findings) == 0 {
		b = append(b, para(l.tx("findings.none")...))
	} else {
		b = append(b, l.findingsTable(d.Findings))
	}

	// Scope and testing windows.
	l.mark("after:risk", len(b))
	b = append(b, header(1, l.tx("section.scope")), para(l.tx("scope.intro")...))
	if len(d.Scope) == 0 {
		b = append(b, para(l.tx("scope.none")...))
	} else {
		b = append(b, l.scopeTable(d.Scope))
	}
	b = append(b, header(2, l.tx("section.windows")))
	if len(d.TestingWindows) == 0 {
		b = append(b, para(l.tx("windows.none")...))
	} else {
		items := make([][]pd, 0, len(d.TestingWindows))
		for _, w := range d.TestingWindows {
			items = append(items, plain(l.tx("windows.range", "start", l.datetime(w.StartsAt), "end", l.datetime(w.EndsAt))...))
		}
		b = append(b, bullets(items))
	}

	// Methodology.
	l.mark("after:scope", len(b))
	b = append(b, header(1, l.tx("section.methodology")), para(l.tx("methodology.intro")...))
	phases := make([][]pd, 0, 5)
	for _, p := range []string{"preparation", "discovery", "testing", "analysis", "reporting"} {
		phases = append(phases, plain(join([]pd{strong(l.tx("methodology.phase." + p + ".title")...), {T: "Str", C: ":"}, {T: "Space"}},
			l.tx("methodology.phase."+p+".text"))...))
	}
	b = append(b, pd{T: "OrderedList", C: []any{[]any{1, pd{T: "Decimal"}, pd{T: "Period"}}, phases}})
	b = append(b, para(l.tx("methodology.standards")...), header(2, l.tx("methodology.rating")), para(l.tx("methodology.rating.intro")...))
	ratings := make([][][]pd, 0, len(severities))
	for _, s := range severities {
		var score string
		if r, ok := ratingRanges[s]; ok {
			score = l.t("methodology.rating.range", "from", l.decimal(r[0]), "to", l.decimal(r[1]))
		} else {
			score = l.t("methodology.rating.info", "score", l.decimal("0.0"))
		}
		ratings = append(ratings, [][]pd{plain(l.severity(s)...), plain(str(score)...), plain(l.tx("methodology.rating.meaning." + s)...)})
	}
	b = append(b, table(3, l.headRow("risk.severity", "methodology.rating.score", "methodology.rating.meaning"), ratings))
	b = append(b, para(l.tx("methodology.override")...), header(2, l.tx("methodology.limits")), para(l.tx("methodology.limits.text")...))

	// Findings.
	l.mark("after:methodology", len(b))
	b = append(b, header(1, l.tx("section.findings")))
	if len(d.Findings) == 0 {
		b = append(b, para(l.tx("findings.none")...))
	}
	for i := range d.Findings {
		b = append(b, l.finding(&d.Findings[i])...)
	}

	// Appendix: only when the report asks for it.
	l.mark("after:findings", len(b))
	if d.Options.IncludeAuthorizations {
		b = append(b, header(1, join(l.tx("report.appendix", "letter", "A"), []pd{{T: "Space"}}, l.tx("section.authorizations"))))
		if len(d.Authorizations) == 0 {
			b = append(b, para(l.tx("authorizations.none")...))
		} else {
			b = append(b, para(l.tx("authorizations.intro")...))
			rows := make([][][]pd, 0, len(d.Authorizations))
			for _, a := range d.Authorizations {
				var valid string
				switch {
				case a.ValidFrom != nil && a.ValidUntil != nil:
					valid = l.t("authorizations.valid.range", "from", l.date(*a.ValidFrom), "until", l.date(*a.ValidUntil))
				case a.ValidFrom != nil:
					valid = l.t("authorizations.valid.from", "from", l.date(*a.ValidFrom))
				case a.ValidUntil != nil:
					valid = l.t("authorizations.valid.until", "until", l.date(*a.ValidUntil))
				default:
					valid = l.t("authorizations.valid.open")
				}
				rows = append(rows, [][]pd{
					plain(l.tx("authorizations.type." + a.Type)...), plain(str(a.GrantedBy)...), plain(str(l.date(a.GrantedAt))...),
					plain(str(valid)...), plain(pd{T: "Str", C: strconv.Itoa(a.Documents)}),
				})
			}
			b = append(b, table(5, l.headRow("authorizations.type", "authorizations.granted_by", "authorizations.granted_at",
				"authorizations.valid", "authorizations.documents"), rows))
		}
	}
	return meta(e.Name, l.t("report.title"), "", ""), cover, b
}

func (l *layout) finding(f *Finding) []pd {
	b := []pd{header(2, str(strconv.Itoa(f.Ref)+". "+f.Title))}
	rows := [][2][]pd{{l.label("finding.severity"), l.severity(f.Severity)}}
	if f.CVSS != nil {
		rows = append(rows, [2][]pd{l.label("finding.cvss"), join(
			str(l.decimal(f.CVSS.Score)+" ("+l.t("severity."+f.CVSS.Rating)+")"),
			[]pd{{T: "Space"}, {T: "Code", C: []any{attr(), f.CVSS.Vector}}})})
	}
	if f.CWE != nil {
		text := "CWE-" + strconv.Itoa(f.CWE.ID)
		if f.CWE.Name != "" {
			text += ": " + f.CWE.Name
		}
		rows = append(rows, [2][]pd{l.label("finding.cwe"), str(text)})
	}
	if f.SeverityReason != "" {
		rows = append(rows, [2][]pd{l.label("finding.severity_reason"), str(f.SeverityReason)})
	}
	status := l.tx("status." + f.Status)
	if f.Approved {
		status = join(status, []pd{{T: "Space"}, {T: "Str", C: "·"}, {T: "Space"}}, l.tx("status.approved"))
	}
	rows = append(rows, [2][]pd{l.label("finding.status"), status})
	var assets []pd
	if len(f.Assets) == 0 {
		assets = l.tx("finding.no_assets")
	}
	for i, a := range f.Assets {
		if i > 0 {
			assets = append(assets, pd{T: "LineBreak"})
		}
		target := a.Target
		if a.Ports != "" {
			target += " (" + a.Ports + ")"
		}
		assets = append(assets, str(target+" — "+l.t("coverage."+a.Coverage))...)
	}
	rows = append(rows, [2][]pd{l.label("finding.assets"), assets})
	b = append(b, l.kv(rows...))

	ev := l.evidenceOf(f.Evidence)
	b = append(b, header(3, l.tx("finding.description")))
	b = append(b, l.blocks(f.Description, ev)...)
	for _, part := range []struct {
		key  string
		tree markdown.Node
	}{{"finding.impact", f.Impact}, {"finding.recommendation", f.Recommendation}, {"finding.references", f.References}} {
		if nonEmpty(part.tree) {
			b = append(b, header(3, l.tx(part.key)))
			b = append(b, l.blocks(part.tree, ev)...)
		}
	}
	if r := rest(f.Evidence, f.Description, f.Impact, f.Recommendation, f.References); len(r) > 0 {
		b = append(b, header(3, l.tx("finding.evidence")))
		for _, e := range r {
			b = append(b, l.figure(e)...)
		}
	}
	return b
}

func (l *layout) result(res string) []pd {
	return []pd{span(styleResult+titleCase(res), strong(l.tx("result."+res)...))}
}

// retest lays out the data of a retest report like the retest template.
func (l *layout) retest(d *RetestData) (m map[string]any, cover, body []pd) {
	e, o, r := d.Engagement, d.Original, d.Round
	sha := func(s string) []pd { return []pd{{T: "Code", C: []any{attr(), s}}} }

	cover = []pd{para(strong(l.tx("retest.round", "number", r.Number)...))}
	cover = append(cover, l.coverFacts(
		[2][]pd{l.label("retest.client"), str(e.Client.Name)},
		[2][]pd{l.label("retest.period"), l.tx("retest.period.range", "start", l.date(r.StartedAt), "end", l.date(r.CompletedAt))},
		[2][]pd{l.label("retest.date"), str(l.date(d.GeneratedAt))},
		[2][]pd{l.label("retest.prepared_by"), str(e.Owner.Name)},
		[2][]pd{l.label("retest.original"), l.tx("original.version", "number", o.Number)},
	))
	cover = append(cover, para(join(l.tx("original.cover", "number", o.Number), []pd{{T: "LineBreak"}}, sha(o.PDFSHA256))...))
	cover = append(cover, notice(l.tx("retest.confidential")...))

	b := []pd{header(1, l.tx("section.summary"))}
	b = append(b, para(join(
		l.tx("summary.intro", "engagement", e.Name, "client", e.Client.Name, "round", r.Number, "number", o.Number),
		[]pd{{T: "Space"}}, l.tx("summary.requested."+r.RequestedVia, "date", l.date(r.RequestedAt)),
		[]pd{{T: "Space"}}, l.tx("summary.tested", "start", l.datetime(r.StartedAt), "end", l.datetime(r.CompletedAt)),
	)...))
	b = append(b, para(str(l.plural("summary.total", d.Summary.Findings))...))
	b = append(b, table(2, nil, [][][]pd{
		{plain(l.result("resolved")...), plain(pd{T: "Str", C: strconv.Itoa(d.Summary.Resolved)})},
		{plain(l.result("not_resolved")...), plain(pd{T: "Str", C: strconv.Itoa(d.Summary.NotResolved)})},
		{plain(l.result("not_tested")...), plain(pd{T: "Str", C: strconv.Itoa(d.Summary.NotTested)})},
	}))
	if d.Summary.NotResolved > 0 {
		b = append(b, para(l.tx("summary.open")...))
	}
	b = append(b, header(2, l.tx("section.original")), para(l.tx("original.intro")...))
	b = append(b, l.kv(
		[2][]pd{l.label("original.number"), l.tx("original.version", "number", o.Number)},
		[2][]pd{l.label("original.finalized_at"), str(l.date(o.FinalizedAt))},
		[2][]pd{l.label("original.pdf_sha256"), sha(o.PDFSHA256)},
		[2][]pd{l.label("original.data_sha256"), sha(o.DataSHA256)},
	))

	l.mark("after:summary", len(b))
	b = append(b, header(1, l.tx("section.results")), para(l.tx("results.intro")...))
	if len(d.Results) == 0 {
		b = append(b, para(l.tx("results.none")...))
	} else {
		b = append(b, l.resultsTable(d.Results))
	}
	for _, x := range d.Results {
		b = append(b, header(2, str(strconv.Itoa(x.Ref)+". "+x.Title)))
		b = append(b, l.kv(
			[2][]pd{l.label("result.original_severity"), l.severity(x.Severity)},
			[2][]pd{l.label("result.result"), l.result(x.Result)},
			[2][]pd{l.label("result.tested"), l.tx("result.tested.by", "name", x.TestedBy.Name, "date", l.datetime(x.TestedAt))},
		))
		if nonEmpty(x.Note) {
			b = append(b, header(3, l.tx("result.note")))
			b = append(b, l.blocks(x.Note, l.evidenceOf(x.Evidence))...)
		}
		if r := rest(x.Evidence, x.Note); len(r) > 0 {
			b = append(b, header(3, l.tx("result.evidence")))
			for _, ev := range r {
				b = append(b, l.figure(ev)...)
			}
		}
	}
	l.mark("after:results", len(b))
	return meta(e.Name, l.t("retest.title"), "", ""), cover, b
}

// findingsTable is the risk overview's table of findings.
func (l *layout) findingsTable(fs []Finding) pd {
	rows := make([][][]pd, 0, len(fs))
	for _, f := range fs {
		score := l.t("risk.no_cvss")
		if f.CVSS != nil {
			score = l.decimal(f.CVSS.Score)
		}
		rows = append(rows, [][]pd{
			plain(pd{T: "Str", C: strconv.Itoa(f.Ref)}), plain(str(f.Title)...), plain(l.severity(f.Severity)...),
			plain(str(score)...), plain(l.tx("status." + f.Status)...),
		})
	}
	return table(5, l.headRow("risk.ref", "risk.title", "risk.severity", "risk.cvss", "risk.status"), rows)
}

// scopeTable is the scope section's table.
func (l *layout) scopeTable(items []ScopeItem) pd {
	rows := make([][][]pd, 0, len(items))
	for _, s := range items {
		in := "scope.no"
		if s.InScope {
			in = "scope.yes"
		}
		rows = append(rows, [][]pd{plain(str(s.Target)...), plain(l.tx("scope.type." + s.Type)...), plain(str(s.Ports)...), plain(l.tx(in)...)})
	}
	return table(4, l.headRow("scope.target", "scope.type", "scope.ports", "scope.in_scope"), rows)
}

// resultsTable is the retest results' table.
func (l *layout) resultsTable(rs []Result) pd {
	rows := make([][][]pd, 0, len(rs))
	for _, x := range rs {
		rows = append(rows, [][]pd{
			plain(pd{T: "Str", C: strconv.Itoa(x.Ref)}), plain(str(x.Title)...), plain(l.severity(x.Severity)...), plain(l.result(x.Result)...),
		})
	}
	return table(4, l.headRow("results.ref", "results.title", "results.severity", "results.result"), rows)
}

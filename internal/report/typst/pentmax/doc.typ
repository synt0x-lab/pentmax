// pentmax report library: renders the document trees of report data
// (schema 1, tree format 1) as Typst content.
//
// Every string comes from data.json and is shown as text. Nothing here
// evaluates, includes or reads anything a string names, and templates must
// not either: no eval, no read, no include, and image only with the paths
// the data gives for evidence.
//
// Usage in a template:
//
//   #import "pentmax/doc.typ": doc, wrap, evidence-of
//   #let data = json("data.json")
//   #for f in data.findings {
//     doc(f.description, evidence: evidence-of(f))
//   }
//
// The library's own texts are pentmax.* messages of the template's
// catalogs.

#import "i18n.typ": t

// The longest run of characters without a break opportunity: longer runs
// (hashes, tokens, base64, URLs) are cut into boxes of this many grapheme
// clusters, so they wrap instead of running off the page.
#let piece = 24

// The pieces of s: runs of non-space characters longer than piece are cut
// into boxes made by mk. No character is added, so copied text stays exact.
#let _pieces(s, mk) = {
  let out = ()
  let last = 0
  for m in s.matches(regex("\\S{" + str(piece + 1) + ",}")) {
    if m.start > last {
      out.push(mk(s.slice(last, m.start)))
    }
    let cs = m.text.clusters()
    for i in range(0, cs.len(), step: piece) {
      out.push(box(mk(cs.slice(i, calc.min(i + piece, cs.len())).join())))
    }
    last = m.end
  }
  if last < s.len() {
    out.push(mk(s.slice(last)))
  }
  out.join()
}

// Text that wraps even inside long unbroken runs.
#let wrap(s) = _pieces(s, t => t)

// Inline code that wraps the same way.
#let _code(s) = _pieces(s, t => raw(t))

// The plain text of a node and its descendants.
#let plain(n) = {
  let t = n.at("text", default: "")
  t + n.at("children", default: ()).map(plain).join(default: "")
}

// The placeholder of an evidence reference when the template gives no
// evidence function.
#let _evidence-placeholder(n) = wrap(t("pentmax.evidence.reference", number: n.number, text: n.at("text", default: "")))

// Renders one node. evidence is a function from an evidence node to
// content. An unknown node type stops the render: a report must never
// silently lose content.
#let _node(n, evidence) = {
  let t = n.type
  let kids = n.at("children", default: ())
  // Rendered only where used: rows and cells render inside their table.
  let all() = kids.map(c => _node(c, evidence)).join()
  if t == "document" {
    all()
  } else if t == "paragraph" {
    [#all()#parbreak()]
  } else if t == "heading" {
    // Not a document heading: finding text must not reach the outline or
    // the bookmarks.
    let size = (1.25em, 1.15em, 1.05em, 1em, 1em, 1em).at(calc.clamp(n.level, 1, 6) - 1)
    block(sticky: true, above: 1em, below: 0.6em, text(weight: "bold", size: size, all()))
  } else if t == "blockquote" {
    quote(block: true, all())
  } else if t == "list" {
    let items = kids.map(c => _node(c, evidence))
    if n.at("ordered", default: false) {
      enum(start: n.at("start", default: 1), ..items)
    } else {
      list(..items)
    }
  } else if t == "list_item" {
    all()
  } else if t == "task" {
    if n.at("checked", default: false) { "[x] " } else { "[ ] " }
  } else if t == "code_block" {
    // Highlighted by Typst for the fence's language (none: plain). The
    // language only picks a built-in syntax; the code is never run. Every
    // highlighted token is boxed, and tokens longer than piece are cut into
    // boxes, so long lines wrap between and inside tokens without an added
    // character.
    let lang = n.at("lang", default: "")
    block(width: 100%, fill: luma(245), inset: 6pt, radius: 2pt, breakable: true, {
      show regex("(?:\\S\\p{M}*){1," + str(piece) + "}"): box
      raw(n.at("text", default: "").trim("\n", at: end), lang: if lang == "" { none } else { lang }, block: true)
    })
  } else if t == "thematic_break" {
    line(length: 100%, stroke: 0.5pt + luma(160))
  } else if t == "table" {
    let ncol = calc.max(1, ..kids.map(r => r.at("children", default: ()).len()))
    let cells(row) = {
      let cs = row.at("children", default: ())
      let out = cs.map(c => {
        let a = c.at("align", default: "")
        let al = if a == "center" { center } else if a == "right" { right } else { left }
        table.cell(align: al, c.at("children", default: ()).map(x => _node(x, evidence)).join())
      })
      out + range(ncol - cs.len()).map(_ => [])
    }
    let head = kids.filter(r => r.at("header", default: false))
    let body = kids.filter(r => not r.at("header", default: false))
    table(
      columns: (1fr,) * ncol,
      ..if head.len() > 0 { (table.header(..head.map(cells).flatten()),) } else { () },
      ..body.map(cells).flatten(),
    )
  } else if t == "table_row" or t == "table_cell" {
    panic("pentmax doc: " + t + " outside a table")
  } else if t == "text" {
    // A soft line break is a space, as in the web view.
    wrap(n.text.replace("\n", " "))
  } else if t == "emphasis" {
    emph(all())
  } else if t == "strong" {
    strong(all())
  } else if t == "strikethrough" {
    strike(all())
  } else if t == "code" {
    _code(n.at("text", default: ""))
  } else if t == "link" {
    let href = n.href
    let shown = plain(n)
    let target = if href.starts-with("mailto:") { href.slice(7) } else { href }
    // On paper the destination is invisible: show it unless the text is it.
    if shown == href or shown == target {
      link(href, all())
    } else {
      [#link(href, all()) #text(size: 0.85em)[(#wrap(href))]]
    }
  } else if t == "break" {
    linebreak()
  } else if t == "evidence" {
    evidence(n)
  } else {
    panic("pentmax doc: unknown node type " + repr(t))
  }
}

// Renders a document tree. evidence turns an evidence reference into
// content; evidence-of(finding) shows the finding's evidence images.
#let doc(tree, evidence: _evidence-placeholder) = _node(tree, evidence)

// The figure of one piece of evidence: its image (scaled down to the
// available width, never up beyond 96 dpi) or, without one, why not.
// Image paths are relative to the bundle root, hence the leading slash
// (Typst resolves other paths from the calling file).
#let evidence-figure(ev) = {
  let caption = if ev.caption != "" { wrap(ev.caption) } else { none }
  if ev.image != none {
    figure(
      layout(size => image("/" + ev.image.path, format: ev.image.format,
        width: calc.min(size.width, ev.image.width * 0.75pt))),
      caption: caption,
      kind: "evidence",
      supplement: none,
      numbering: none,
    )
  } else {
    figure(
      block(stroke: 0.5pt + luma(160), inset: 8pt,
        wrap(t("pentmax.evidence.missing", number: ev.number, file: ev.file_name,
          reason: t("pentmax.evidence.reason." + ev.missing)))),
      caption: caption,
      kind: "evidence",
      supplement: none,
      numbering: none,
    )
  }
}

// The evidence function for a finding: a reference shows the referenced
// evidence; an unknown number (impossible for stored findings) shows the
// placeholder.
#let evidence-of(finding) = n => {
  let found = finding.evidence.filter(e => e.number == n.number)
  if found.len() == 0 { _evidence-placeholder(n) } else { evidence-figure(found.first()) }
}

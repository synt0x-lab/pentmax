// pentmax report library: messages, dates and numbers in the report's
// locale.
//
// pentmax resolves the template's catalogs for the engagement's locale
// (falling back to en) into catalog.json. Message arguments are values:
// placeholders are replaced in one pass, so an argument that contains
// "{x}" stays text, and the result is a string, shown as text.
//
// Usage in a template:
//
//   #import "pentmax/i18n.typ": t, fmt-date, fmt-decimal
//   #t("findings.title", count: data.summary.findings)
//   #fmt-date(data.generated_at)

#let _catalog = json("/pentmax/catalog.json")

// The report locale (BCP 47), e.g. for text(lang: …).
#let locale = _catalog.locale

// The message key with its {name} placeholders replaced by the named
// arguments. A missing message or argument stops the render: a report must
// never show a key instead of text.
#let t(key, ..args) = {
  let msg = _catalog.messages.at(key, default: none)
  if msg == none {
    panic("pentmax i18n: no message " + repr(key))
  }
  if args.pos().len() > 0 {
    panic("pentmax i18n: the arguments of " + repr(key) + " must be named")
  }
  let named = args.named()
  msg.replace(regex("\\{([a-z0-9_]+)\\}"), m => {
    let name = m.captures.first()
    if name not in named {
      panic("pentmax i18n: message " + repr(key) + " needs the argument " + repr(name))
    }
    str(named.at(name))
  })
}

#let _pad(n) = if n < 10 { "0" + str(n) } else { str(n) }

#let _date-args(d) = (
  day: d.day,
  month: d.month,
  month_name: t("pentmax.month." + str(d.month)),
  year: d.year,
  hour: _pad(d.hour),
  minute: _pad(d.minute),
)

// A date of the report data (a time object) in the locale's form.
#let fmt-date(d) = t("pentmax.date", .._date-args(d))

// A date and time (UTC) of the report data in the locale's form.
#let fmt-datetime(d) = t("pentmax.datetime", .._date-args(d))

// A decimal number written with a point (e.g. a CVSS score, "9.8") with the
// locale's decimal separator.
#let fmt-decimal(s) = str(s).replace(".", t("pentmax.decimal_separator"))

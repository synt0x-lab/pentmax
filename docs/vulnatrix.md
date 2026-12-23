# Importing finding texts from Vulnatrix

[Vulnatrix](https://github.com/synt0x-lab/vulnatrix) is an open library of
finding texts in English, each bound to a CWE. An administrator can import
its releases into the finding library of Pentmax. Imported templates are
ordinary templates: they can be edited, translated and copied into findings.

Pentmax never contacts Vulnatrix. You download a release and upload its files.

## Importing a release

1. Download these files of one release from the releases page of Vulnatrix:
   `vulnatrix.json`, `vulnatrix.schema.json`, `SHA256SUMS` and, for the
   signature, `SHA256SUMS.sigstore.json`.
2. In Pentmax, open **Library → Import from Vulnatrix** and choose the first
   three. Pentmax checks them and shows what would change. Nothing is stored
   yet.
3. Check the signature (below).
4. Choose what to import, give each new finding a severity, and import. Either
   everything you chose is imported or nothing.

If somebody changed one of the chosen templates since the preview, the import
is refused and the preview is made again.

## Is the release genuine?

Pentmax checks that both JSON files are listed in `SHA256SUMS` with the right
hash. This finds damaged files and files of different releases. It does not
find a forged release, because whoever forges the files can forge the hashes.
Only the signature shows who made the release.

Pentmax does not check the signature. It shows the finished
[cosign](https://github.com/sigstore/cosign) command; run it where you
downloaded the files. It must print `Verified OK`. Then compare the output of
`sha256sum SHA256SUMS` with the value Pentmax shows: this ties the file you
checked to the file you uploaded.

You can import without confirming the check. The audit log records whether you
confirmed it, with the hashes of `SHA256SUMS` and of the dataset.

## What becomes what

| Vulnatrix | Pentmax |
|---|---|
| `title` | Title |
| `summary`, then `description` | Description; the summary is its first paragraph |
| `impact` | Impact |
| `remediation` | Recommendation |
| `references` | References, as links |
| `cwe.primary` | CWE |
| `cwe.rationale`, `cwe.related`, `typicalCvss` | Internal note |
| `id` and the version of the release | Origin of the template |

These fields are not imported: `owasp`, `asvs`, `gobreakx`, `variantOf`,
`changelog` and `review`. Findings that Vulnatrix has not reviewed
(`review.status` other than `approved`) are listed but cannot be imported.

**Severity.** Vulnatrix gives none, because it depends on the environment.
Pentmax asks for one per new finding and has no default. The CVSS vector of a
typical case is only in the internal note; it never becomes a rating.

**Internal note.** The note and the origin are shown on the template and on
findings created from it, to internal users only. They are never in a report
or on the client portal. A template saved from a finding takes over the CWE
but not the origin.

**CWE warnings.** MITRE advises against some CWE entries for mapping. Vulnatrix
sometimes uses one on purpose and says why. Pentmax then shows this reason next
to the warning. In release 0.1.0 this is the case for one finding, VX-MISC-03
(CWE-693).

**Another CWE List.** If the release was made with another version of the CWE
List than the one built into Pentmax, the preview says so. A finding whose CWE
Pentmax does not know is imported without a CWE; the number stays in the
internal note. Importing the release again after an update of Pentmax can add
it.

## Importing a later release

The preview groups the findings:

| Group | What happens |
|---|---|
| New | Imported if chosen; needs a severity. |
| Changed in this release | The template gets the new content and a new version. Its severity and translations stay. |
| Edited here | The English text or the CWE was changed in Pentmax. The template stays unless you choose to overwrite it. Each one must be chosen by itself. |
| Withdrawn | The template is marked with the reason and the successor. It stays and can still be used. |
| Already up to date | Only the version of the release is recorded. |
| The library has a newer release | Nothing; an older release never overwrites a newer one. |

A changed severity or a new translation is not an edit in this sense, so such
templates are updated.

When the English text changes, translations stay as they are and are marked.
Compare them with the new text, correct them if needed, and choose **It
matches the original**. Saving a translation does not remove the mark.

Findings already created from a template never change.

## Using a template that is withdrawn or out of date

Before a finding is made from a withdrawn template, Pentmax shows the reason
and the successor. It also warns when the text that would be copied is a
translation marked as older than its original. You can use the template anyway.

# Exporting findings as SARIF

Pentmax can write the findings of an engagement as a
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)
file, to hand them to a tool that imports this format, such as a vulnerability
management system. It is not a report and not a backup.

**The file holds client data:** the full text of the findings and the names of
the affected assets, unencrypted. Give it only to people and tools that may see
them. Every export is recorded in the audit log with the user, the number of
findings and the SHA-256 of the file.

## Exporting

- **In the browser:** open the engagement, then **Findings → Export SARIF**.
- **On the command line,** with a token that can read:

  ```sh
  pentmax-cli findings export <engagement> -output findings.sarif
  ```

  The file is readable by you only. Without `-output` it goes to standard
  output.
- **Over the API:** `GET /api/internal/engagements/{id}/sarif`.

Only final findings are exported. **Include findings that are not final**
(`-drafts`, `?include_drafts=true`) adds those in draft and in review.

Everybody who can see the engagement can export it, also after it was closed.
A purged engagement has nothing to export. Findings with more than 16 MiB of
text in total are refused (`export_too_large`).

## What is in the file

| Pentmax | SARIF |
|---|---|
| Finding | One rule and one result. `ruleId` and the fingerprint `pentmaxFindingId/v1` are the ID of the finding, which never changes. |
| Title | `message.text` of the result, `shortDescription` of the rule |
| Description, impact, recommendation, references, affected assets | `fullDescription` of the rule, one after the other |
| Recommendation, references | also `help` of the rule |
| Severity | `level`: critical and high are `error`, medium is `warning`, low and info are `note`. The exact severity is the property `severity`. |
| CVSS | Property `cvss` (version, vector, score) of the result, `security-severity` of the rule. Only when the finding has a CVSS score. If somebody overrode the severity and it differs from the rating of the score, the rule has no `security-severity`: tools rank by it first and would undo the override. |
| CWE | `taxa` of the result and the taxonomy `CWE` of the run, which lists only the entries in use; property `cwe` |
| Affected assets | Logical locations: the target as `fullyQualifiedName`, the type as `kind`, ports as a property |
| Status | Property `findingStatus`: `draft`, `in_review`, `final` |
| Remediation status | Property `remediationStatus`: `open`, `fix_reported`, `retest_pending`, `resolved`, `not_resolved`, `risk_accepted`. The same as a tag, `remediation/resolved`. |

**Resolved findings and accepted risks are in the file.** They are not marked
as suppressed, because several tools then hide them. Read the remediation
status.

**Text** is plain text. Code keeps its backticks; other formatting is dropped,
and a link becomes "text (address)". SARIF gives braces a meaning in messages,
so `{` in a title is written `{{` there; the rule has the title as it is.

**Never in the file:** evidence with its captions and file names, comments, the
internal note and origin of a library text, the reason of a severity override,
notes on the remediation, and the names of users, the client and the
engagement. Where a text shows evidence, the file says "(evidence 3, not
included in this file)". What somebody typed into a finding is exported as it
is: a client name in a description is in the file.

The same findings exported by the same version of Pentmax give the same bytes.

## Which tools read it

SARIF was made for source code analysis, and tools differ in what they read of
it. Only what is listed here was tried.

### DefectDojo 3.6.200

Tried with invented findings: import with the scan type **SARIF**, and
re-import.

- Each finding arrives once, with title, full text, CWE, score and tags. Its
  Pentmax ID is the "unique ID from tool".
- **Every finding arrives as active,** resolved ones and accepted risks too.
  DefectDojo ignores the property; the tag shows the status.
- **Re-importing into the same test does not update a finding.** The same IDs
  are recognized and nothing is duplicated, but text and tags stay as they were
  at the first import, so a finding resolved since then keeps its old
  tag. Findings that are no longer in the file are closed. To see the current
  state, import into a new test.
- A finding with a CVSS score that agrees with its severity gets the severity
  of the score. Any other finding gets it from the `level`, which has three
  steps: critical and high show as **High**, medium as **Medium**, low and info
  as **Info**.
- **An overridden severity is kept, within these three steps:** a finding with
  score 9.8 set to medium by hand shows as Medium. DefectDojo then shows no
  score for it; the score is only in the file.
- A CVSS 4.0 score is shown in the field for CVSS 3.
- Affected assets are in the text only; DefectDojo reads no logical locations
  and creates no endpoints.
- Titles are capitalized by DefectDojo, and braces in them show doubled.

### GitHub code scanning

Not supported. It shows results at a line of a file in the repository, and the
findings of a penetration test have none.

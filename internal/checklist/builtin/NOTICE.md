# Built-in checklist content

Pentmax ships methodology checklists built from the files in this
directory. The files are kept
byte for byte as published; Pentmax converts them into checklist templates
when it starts. The tests pin each file's SHA-256.

All of this content is © OWASP Foundation and the contributors of the
respective project, licensed under the Creative Commons
Attribution-ShareAlike 4.0 International license (CC BY-SA 4.0,
<https://creativecommons.org/licenses/by-sa/4.0/>, full text in
`LICENSE-CC-BY-SA-4.0.txt`). It is provided as-is, without warranties of
any kind; see sections 5 and 6 of the license.

The checklist templates Pentmax builds from it are adaptations: the
content is split into sections and items, long titles are shortened (the
full text is kept in the guidance), and links to the source are added.
These adaptations are licensed under CC BY-SA 4.0 as well. The license
covers this content only, not the Pentmax software.

| File | Project | Version | Origin | SHA-256 |
|---|---|---|---|---|
| `wstg-checklist.json` | OWASP Web Security Testing Guide (WSTG) | latest, commit `0664c683870fb6fb12bdf3e23e9c593b838a4ff6` (2026-11-27) | <https://github.com/OWASP/wstg/blob/0664c683870fb6fb12bdf3e23e9c593b838a4ff6/checklists/checklist.json> | `b86e3e98ce2646d051105be7cbe00d79b14048b3268b1e4ef7bc6697c2250f84` |
| `asvs-5.0.0.flat.json` | OWASP Application Security Verification Standard (ASVS) | 5.0.0 | <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json> | `8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311` |
| `masvs-2.1.0.yaml` | OWASP Mobile Application Security Verification Standard (MASVS) | 2.1.0 | <https://github.com/OWASP/masvs/releases/download/v2.1.0/OWASP_MASVS.yaml> | `1175fe92ddb846c327b48f8efbd3fcb0148397cfb1ae0bb5a06f8c169e5e34a8` |
| `LICENSE-CC-BY-SA-4.0.txt` | Creative Commons legal code | 4.0 | <https://creativecommons.org/licenses/by-sa/4.0/legalcode.txt> | `28a9529c7d0bb4dc51f4bf5c116a3d16ef247a052f7591466768ddf563fd1cf5` |

To update a source, replace its file, update this table, the version
constants in `internal/checklist/builtin.go` and the pinned digests and
counts in `builtin_test.go`. A new source version keeps the template's key:
Pentmax replaces the template's content at the next start, and checklists
made earlier keep the items they copied.

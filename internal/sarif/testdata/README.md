# Test data of the SARIF export

`sarif-schema-2.1.0.json` is the official JSON schema of SARIF 2.1.0 with
errata 01, unchanged, from
<https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json>.
SHA-256: `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`,
checked by the tests, which load nothing from the network.

Copyright © OASIS Open 2023. All Rights Reserved. From the notices of the
standard: "This document and translations of it may be copied and furnished to
others, and derivative works that comment on or otherwise explain it or assist
in its implementation may be prepared, copied, published, and distributed, in
whole or in part, without restriction of any kind, provided that the above
copyright notice and this section are included on all such copies and
derivative works." The full notices, with the disclaimer of warranties, are in
the [standard](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html).

`sample.sarif` is what the export makes of invented findings. After an
intended change: `go test ./internal/sarif -run TestSample -update`.

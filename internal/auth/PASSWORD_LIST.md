# Bundled common-password list

`passwords.txt.gz` is the list of common and breached passwords that the
password policy rejects (NIST SP 800-63B §3.1.1.2). It is bundled so that the check works offline; Pentmax never
sends passwords or password hashes anywhere.

## Contents

- Sorted, de-duplicated, one entry per line, lower case, NFKC-normalized.
- Only entries of 12–128 characters: shorter passwords are rejected by the
  length rule anyway, so they would only make the list larger.
- 72,985 entries, 461,944 bytes compressed.
- SHA-256 of `passwords.txt.gz`:
  `215e8379e71640f5631da1adb14b34bc0b15f0cc98b6e890656d531904ea229e`

## Sources

From [SecLists](https://github.com/danielmiessler/SecLists), directory
`Passwords/Common-Credentials/`, downloaded 2026-11-15. Each list is sorted by
frequency; the first 1,000,000 lines of each were used.

| File | SHA-256 of the downloaded file |
|---|---|
| `Pwdb_top-10000000.txt` | `18dc49ca32b62455a61e3398f4ab9f93eb700ff142fa0d4b9fd11a727f3b80e4` |
| `xato-net-10-million-passwords-1000000.txt` | `424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51` |
| `100k-most-used-passwords-NCSC.txt` | `c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0` |

## Regenerating

```sh
go run ./scripts/blocklistgen -limit 1000000 -out internal/auth/passwords.txt.gz \
  Pwdb_top-10000000.txt xato-net-10-million-passwords-1000000.txt 100k-most-used-passwords-NCSC.txt
```

Update the counts and checksums above in the same change.

## License

SecLists is distributed under the MIT License (also in
`LICENSE.SecLists`, which the third-party notices reproduce):

```
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

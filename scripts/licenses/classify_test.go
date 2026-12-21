package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The GNU and MPL texts are the SPDX license list's (testdata, license-list-data
// text/<id>.txt, fetched 2026-12-08).
var (
	gplText  = readTestdata("GPL-3.0-only.txt")
	lgplText = readTestdata("LGPL-2.1-only.txt")
)

func readTestdata(name string) string {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

const (
	mitText = `MIT License

Copyright (c) 2026 Example

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.`

	bsd3Text = `Copyright (c) 2009 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.`

	bsd2Text = `Copyright (c) 2026 Example

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice.
2. Redistributions in binary form must reproduce the above copyright notice.`

	iscText = `ISC License

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.`

	zeroBSDText = `Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES.`

	mplText = `Mozilla Public License Version 2.0
==================================

1.12. "Secondary License"
    means either the GNU General Public License, Version 2.0, the GNU Lesser
    General Public License, Version 2.1, the GNU Affero General Public
    License, Version 3.0, or any later versions of those licenses.`

	// A README-style mention is not a license text.
	mentionText = `This project is licensed under the terms of the MIT license, see the website.`
)

func TestClassify(t *testing.T) {
	t.Parallel()

	repoLicense := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	tests := []struct {
		name string
		text string
		want []string
	}{
		{"MIT", mitText, []string{"MIT"}},
		{"MIT with CRLF and Markdown", "# " + strings.ReplaceAll(mitText, "\n", "\r\n"), []string{"MIT"}},
		{"MIT-0", strings.SplitN(mitText, "The above copyright", 2)[0], []string{"MIT-0"}},
		{"BSD-3-Clause", bsd3Text, []string{"BSD-3-Clause"}},
		{"BSD-2-Clause", bsd2Text, []string{"BSD-2-Clause"}},
		{"BSD-4-Clause", bsd3Text + "\nAll advertising materials mentioning features or use of this software must display", []string{"BSD-4-Clause"}},
		{"ISC", iscText, []string{"ISC"}},
		{"0BSD", zeroBSDText, []string{"0BSD"}},
		{"GPL-3.0", gplText, []string{"GPL"}},
		{"GPL-2.0 (recommends the Library GPL)", readTestdata("GPL-2.0-only.txt"), []string{"GPL"}},
		{"LGPL-2.0", readTestdata("LGPL-2.0-only.txt"), []string{"LGPL"}},
		{"LGPL-2.1", lgplText, []string{"LGPL"}},
		// SPDX's LGPL-3.0 text carries the GPL-3.0 it incorporates.
		{"LGPL-3.0 with the GPL-3.0", readTestdata("LGPL-3.0-only.txt"), []string{"GPL", "LGPL"}},
		{"AGPL-3.0 (names the GPL)", readTestdata("AGPL-3.0-only.txt"), []string{"AGPL-3.0"}},
		{"MPL-2.0 (full text)", readTestdata("MPL-2.0.txt"), []string{"MPL-2.0"}},
		{"a GNU license only named", "Licensed under the GNU General Public License v3.0 or later.", nil},
		{"MPL-2.0 naming GNU licenses as secondary", mplText, []string{"MPL-2.0"}},
		{"dual MIT and GPL in one file", mitText + "\n\n" + gplText, []string{"GPL", "MIT"}},
		{"mention only", mentionText, nil},
		{"empty", "", nil},
		// The repository's own license files are the real, unabridged texts.
		{"AGPL-3.0 (repository LICENSE)", repoLicense("../../LICENSE"), []string{"AGPL-3.0"}},
		{"Apache-2.0 (pentmax-cli LICENSE)", repoLicense("../../cmd/pentmax-cli/LICENSE"), []string{"Apache-2.0"}},
		{"Apache-2.0 (generic text)", genericText("Apache-2.0"), []string{"Apache-2.0"}},
		{"MIT (generic text)", genericText("MIT"), []string{"MIT"}},
		{"BSD-2-Clause (generic text)", genericText("BSD-2-Clause"), []string{"BSD-2-Clause"}},
		{"0BSD (generic text)", genericText("0BSD"), []string{"0BSD"}},
		{"BSD-2-Clause (FIRST CVSS calculator)", repoLicense("../../internal/cvss/LICENSE.FIRST"), []string{"BSD-2-Clause"}},
		{"GPL (Pandoc COPYING.md)", repoLicense("../../deploy/licenses/pandoc/COPYING.md"), []string{"GPL"}},
		// Fontsource's text: the font's copyright line before the OFL.
		{"OFL-1.1 (not MIT-0)", readTestdata("OFL-1.1.txt"), []string{"OFL-1.1"}},
		{"CC0-1.0", "Creative Commons Legal Code\n\nCC0 1.0 Universal\n\nStatement of Purpose\n... Waiver ...", []string{"CC0-1.0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := classify(tt.text); !slices.Equal(got, tt.want) {
				t.Errorf("classify() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestCheck plants the violations the build must refuse: copyleft dependencies, an
// unrecognized license file, a package without one, and an override that names a
// license that is not allowed.
func TestCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		comp    component
		problem string // substring of the only problem; empty: none
	}{
		{"allowed", component{Name: "ok", Files: []file{{Name: "LICENSE", Text: mitText}}}, ""},
		{"dual Apache-2.0 and MIT files", component{Name: "dual", Files: []file{{Name: "LICENSE-APACHE", Text: "Apache License\nVersion 2.0, January 2004\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION"}, {Name: "LICENSE-MIT", Text: mitText}}}, ""},
		{"notice files are not classified", component{Name: "n", Files: []file{{Name: "LICENSE", Text: bsd3Text}, {Name: "NOTICE", Text: "Example includes software by others."}}}, ""},
		{"GPL", component{Name: "gpl", Files: []file{{Name: "COPYING", Text: gplText}}}, "GPL is not allowed"},
		{"AGPL", component{Name: "agpl", Files: []file{{Name: "LICENSE", Text: readTestdata("AGPL-3.0-only.txt")}}}, "AGPL-3.0 is not allowed"},
		{"LGPL", component{Name: "lgpl", Files: []file{{Name: "LICENSE", Text: lgplText}}}, "LGPL is not allowed"},
		{"unrecognized", component{Name: "odd", Files: []file{{Name: "LICENSE", Text: mentionText}}}, "LICENSE not recognized"},
		{"no license file", component{Name: "bare", Declared: "MIT"}, `no license file (declared: "MIT")`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := tt.comp
			got := check(&c)
			switch {
			case tt.problem == "" && len(got) != 0:
				t.Errorf("check() = %v, want no problem", got)
			case tt.problem != "" && (len(got) != 1 || !strings.Contains(got[0], tt.problem)):
				t.Errorf("check() = %v, want one problem containing %q", got, tt.problem)
			}
		})
	}
}

func TestCheckOverride(t *testing.T) {
	// Not parallel: it changes the package-level overrides.
	saved := overrides
	t.Cleanup(func() { overrides = saved })

	overrides = map[string]override{
		"chosen":  {license: "MIT", reason: "dual MIT / GPL, MIT chosen"},
		"refused": {license: "GPL", reason: "test"},
	}

	c := component{Name: "chosen", Files: []file{{Name: "LICENSE", Text: mitText + gplText}}}
	if got := check(&c); len(got) != 0 || !slices.Equal(c.Licenses, []string{"MIT"}) {
		t.Errorf("override to MIT: problems %v, licenses %v", got, c.Licenses)
	}
	c = component{Name: "refused", Files: []file{{Name: "LICENSE", Text: gplText}}}
	if got := check(&c); len(got) != 1 || !strings.Contains(got[0], "override names GPL") {
		t.Errorf("override to GPL: problems %v", got)
	}
}

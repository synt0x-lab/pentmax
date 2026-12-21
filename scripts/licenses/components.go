package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// manifest is a reviewed list of components that are not Go modules or npm packages:
// bundled programs, content and vendored code (deploy/licenses/*.json).
// Every file is pinned by its SHA-256, so a changed license text fails the build
// until the manifest is reviewed again.
type manifest struct {
	Components []struct {
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		Version string `json:"version"`
		License string `json:"license"` // SPDX expression
		Source  string `json:"source"`
		Reason  string `json:"reason"`
		Files   []struct {
			Name   string `json:"name"`
			Path   string `json:"path"` // relative to the manifest
			SHA256 string `json:"sha256"`
		} `json:"files"`
	} `json:"components"`
}

func manifestComponents(path string) ([]component, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // A build input named by the caller.
	if err != nil {
		return nil, err
	}
	var m manifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(m.Components) == 0 {
		return nil, fmt.Errorf("%s lists no components", path)
	}
	base := filepath.Dir(path)
	comps := make([]component, 0, len(m.Components))
	for _, c := range m.Components {
		switch c.Kind {
		case kindProgram, kindContent, kindVendored:
		default:
			return nil, fmt.Errorf("%s: %s: unknown kind %q", path, c.Name, c.Kind)
		}
		comp := component{Kind: c.Kind, Name: c.Name, Version: c.Version, Declared: c.License, Reason: c.Reason, Source: c.Source}
		for _, f := range c.Files {
			text, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(f.Path))) //nolint:gosec // A path of a reviewed manifest.
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", path, c.Name, err)
			}
			sum := sha256.Sum256(text)
			if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
				return nil, fmt.Errorf("%s: %s: %s has SHA-256 %s, the manifest pins %s; review the change",
					path, c.Name, f.Path, got, f.SHA256)
			}
			comp.Files = append(comp.Files, file{Name: f.Name, Text: string(text)})
		}
		comps = append(comps, comp)
	}
	return comps, nil
}

// crateInventory is written by scripts/cratesinventory: the Rust crates compiled into
// one bundled program, with the license expression of each Cargo.toml and the license
// and notice files the crate ships.
type crateInventory struct {
	Program string `json:"program"`
	Version string `json:"version"`
	Crates  []struct {
		Name    string   `json:"name"`
		Version string   `json:"version"`
		License string   `json:"license"`
		Authors []string `json:"authors"`
		Files   []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	} `json:"crates"`
	Texts map[string]string `json:"texts"` // by SHA-256
}

func crateComponents(path string) ([]component, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // A build input named by the caller.
	if err != nil {
		return nil, err
	}
	var inv crateInventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(inv.Crates) == 0 {
		return nil, fmt.Errorf("%s lists no crates", path)
	}
	for h, text := range inv.Texts {
		sum := sha256.Sum256([]byte(text))
		if hex.EncodeToString(sum[:]) != h {
			return nil, fmt.Errorf("%s: text %s does not match its SHA-256", path, h)
		}
	}
	comps := make([]component, 0, len(inv.Crates))
	for _, c := range inv.Crates {
		comp := component{
			Kind: kindCrate, Name: c.Name, Version: c.Version, Declared: c.License, Authors: c.Authors,
			Source: fmt.Sprintf("https://crates.io/crates/%s/%s (in %s %s)", c.Name, c.Version, inv.Program, inv.Version),
		}
		for _, f := range c.Files {
			text, ok := inv.Texts[f.SHA256]
			if !ok {
				return nil, fmt.Errorf("%s: %s %s: no text %s", path, c.Name, c.Version, f.SHA256)
			}
			comp.Files = append(comp.Files, file{Name: f.Name, Text: text})
		}
		comps = append(comps, comp)
	}
	return comps, nil
}

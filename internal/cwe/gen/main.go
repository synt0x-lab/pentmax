// Command gen writes internal/cwe/cwe.json from the pinned archive of the MITRE
// CWE List (task cwe:generate, network). The output depends only on the archive,
// so running it again gives the same file. For a new CWE version, change version
// and digest here and check the diff.
package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	version = "5.0"
	url     = "https://cwe.mitre.org/data/xml/cwec_v" + version + ".xml.zip"
	digest  = "bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc"
)

// maxXML bounds the unpacked list (CWE 5.0 has about 16 MB).
const maxXML = 128 << 20

type entry struct {
	ID     int    `xml:"ID,attr" json:"id"`
	Name   string `xml:"Name,attr" json:"name"`
	Kind   string `xml:"-" json:"kind"`
	Status string `xml:"Status,attr" json:"status"`
	Usage  string `xml:"Mapping_Notes>Usage" json:"usage"`
	// Terms are the usual names (XSS, SQL Injection), which CWE 5.0 no
	// longer has in Name.
	Terms []string `xml:"Alternate_Terms>Alternate_Term>Term" json:"terms,omitempty"`
}

type catalog struct {
	Version    string  `xml:"Version,attr"`
	Weaknesses []entry `xml:"Weaknesses>Weakness"`
	Groupings  []entry `xml:"Groupings>Grouping"` // called Category before CWE 5.0
	Views      []entry `xml:"Views>View"`
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: gen <output file>")
	}
	if err := run(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func run(path string) error {
	data, err := download()
	if err != nil {
		return err
	}
	out, err := convert(data)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o644) //nolint:gosec // G306: a source file of the repository.
}

func download() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("%s: SHA-256 %x, pinned %s", url, sum, digest)
	}
	return data, nil
}

func convert(data []byte) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	f, err := z.Open("cwec_v" + version + ".xml")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var c catalog
	if err := xml.NewDecoder(io.LimitReader(f, maxXML)).Decode(&c); err != nil {
		return nil, err
	}
	if c.Version != version || len(c.Weaknesses) == 0 || len(c.Groupings) == 0 || len(c.Views) == 0 {
		return nil, fmt.Errorf("%s: unexpected content", url)
	}
	var all []entry
	for _, g := range []struct {
		kind    string
		entries []entry
	}{{"weakness", c.Weaknesses}, {"category", c.Groupings}, {"view", c.Views}} {
		for _, e := range g.entries {
			e.Kind, e.Name = g.kind, strings.Join(strings.Fields(e.Name), " ")
			if e.ID <= 0 || e.Name == "" || e.Status == "" || e.Usage == "" {
				return nil, fmt.Errorf("CWE-%d is incomplete", e.ID)
			}
			for i, t := range e.Terms {
				if e.Terms[i] = strings.Join(strings.Fields(t), " "); e.Terms[i] == "" {
					return nil, fmt.Errorf("CWE-%d has an empty term", e.ID)
				}
			}
			all = append(all, e)
		}
	}
	slices.SortFunc(all, func(a, b entry) int { return cmp.Compare(a.ID, b.ID) })

	// One line per entry, so that a new CWE version gives a readable diff.
	var out bytes.Buffer
	fmt.Fprintf(&out, "{\n\"version\": %q,\n\"url\": %q,\n\"sha256\": %q,\n\"entries\": [\n", version, url, digest)
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	for i, e := range all {
		if i > 0 {
			out.Truncate(out.Len() - 1) // the encoder's line break
			out.WriteString(",\n")
		}
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
	}
	out.WriteString("]\n}\n")
	return out.Bytes(), nil
}

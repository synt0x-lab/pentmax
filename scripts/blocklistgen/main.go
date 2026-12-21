// Command blocklistgen builds the bundled list of common passwords used by
// the password policy (internal/auth/passwords.txt.gz) from
// published password lists. It is run by hand when the list is refreshed;
// the sources and their checksums are recorded in
// internal/auth/PASSWORD_LIST.md.
//
// Usage:
//
//	go run ./scripts/blocklistgen -limit 1000000 -out internal/auth/passwords.txt.gz list1.txt list2.txt ...
//
// From each input the first -limit lines (the lists are sorted by
// frequency) are read. Only entries the policy would otherwise accept by
// length (12–128 characters after NFKC normalization) are kept, lower-cased,
// de-duplicated and sorted, so that the policy can binary-search the list.
// The gzip stream carries no name or timestamp, so the output is
// reproducible.
package main

import (
	"bufio"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	minRunes = 12
	maxRunes = 128
)

func main() {
	limit := flag.Int("limit", 1_000_000, "number of lines read from each input (most frequent first)")
	out := flag.String("out", "internal/auth/passwords.txt.gz", "output file")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: blocklistgen [-limit n] [-out file] list.txt...")
		os.Exit(2)
	}
	if err := run(*out, *limit, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "blocklistgen:", err)
		os.Exit(1)
	}
}

func run(out string, limit int, inputs []string) error {
	seen := make(map[string]struct{})
	for _, path := range inputs {
		n, err := read(path, limit, seen)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %d entries kept\n", path, n)
	}

	list := make([]string, 0, len(seen))
	for s := range seen {
		list = append(list, s)
	}
	slices.Sort(list)

	f, err := os.Create(out) //nolint:gosec // G304: developer-provided output path.
	if err != nil {
		return err
	}
	zw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return errors.Join(err, f.Close())
	}
	w := bufio.NewWriter(zw)
	for _, s := range list {
		_, _ = w.WriteString(s)
		_ = w.WriteByte('\n')
	}
	if err := errors.Join(w.Flush(), zw.Close(), f.Close()); err != nil {
		return err
	}
	fmt.Printf("%s: %d entries\n", out, len(list))
	return nil
}

func read(path string, limit int, seen map[string]struct{}) (int, error) {
	f, err := os.Open(path) //nolint:gosec // G304: developer-provided input path.
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	kept := 0
	for line := 0; line < limit && sc.Scan(); line++ {
		s := Normalize(strings.TrimRight(sc.Text(), "\r"))
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			kept++
		}
	}
	return kept, sc.Err()
}

// Normalize applies the policy's normalization (NFKC, lower case) and returns
// "" for entries the policy rejects anyway (length, control characters).
// It must stay in sync with internal/auth (a test there checks the bundled
// file against the policy's rules).
func Normalize(s string) string {
	if !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	s = strings.ToLower(norm.NFKC.String(s))
	if n := utf8.RuneCountInString(s); n < minRunes || n > maxRunes {
		return ""
	}
	return s
}

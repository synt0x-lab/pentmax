// Command samefile exits non-zero if two files differ. It is used by Task
// drift checks (generated code vs. committed code) because `cmp`/`diff` are
// not available on every development platform.
package main

import (
	"bytes"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: samefile fresh committed")
		os.Exit(2)
	}
	a, errA := os.ReadFile(os.Args[1]) //nolint:gosec // G703: developer tool, paths from the Taskfile.
	b, errB := os.ReadFile(os.Args[2]) //nolint:gosec // G703: developer tool, paths from the Taskfile.
	if errA != nil || errB != nil {
		fmt.Fprintln(os.Stderr, "samefile:", errA, errB)
		os.Exit(2)
	}
	// Line endings may differ on Windows checkouts.
	a = bytes.ReplaceAll(a, []byte("\r\n"), []byte("\n"))
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(a, b) {
		fmt.Fprintf(os.Stderr, "%s is out of date; run `task gen`\n", os.Args[2])
		os.Exit(1)
	}
}

//go:build integration

package scope_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestLargestImport imports the largest file a request may carry (999 rows
// after the header): every row is stored. The duration is logged; the item
// INSERTs reuse one prepared statement (db.StmtCache).
func TestLargestImport(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	var b strings.Builder
	b.WriteString("type,value,in_scope,ports,notes\n")
	for i := range 999 {
		fmt.Fprintf(&b, "ip,10.1.%d.%d,yes,,\n", i/250, i%250+1)
	}
	start := time.Now()
	res, err := e.svc.Import(t.Context(), e.peteSc, e.pete, e.own, b.String(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("import of %d rows: %v", len(res.Rows), time.Since(start))
	if l, err := e.svc.List(t.Context(), e.all, e.own); err != nil || len(l.Items) != 999 {
		t.Fatalf("%d items stored, %v", len(l.Items), err)
	}
}

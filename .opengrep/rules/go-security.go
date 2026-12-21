// Test cases for go-security.yaml (run with `task lint:sast:test`). Never
// compiled: Go tooling ignores directories that start with a dot.
package fixtures

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"os/exec"

	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
)

// ruleid: pentmax.go.weak-random
import "math/rand"

func sqlCases(ctx context.Context, db *sql.DB, name string) {
	// ruleid: pentmax.go.sql-built-from-strings
	db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", name))
	// ruleid: pentmax.go.sql-built-from-strings
	db.ExecContext(ctx, "DELETE FROM t WHERE name = '"+name+"'")
	// ruleid: pentmax.go.sql-built-from-strings
	db.Query("SELECT * FROM " + name)
	// ok: pentmax.go.sql-built-from-strings
	db.QueryContext(ctx, "SELECT * FROM t WHERE name = ?", name)
}

func tlsCases() {
	// ruleid: pentmax.go.tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	// ok: pentmax.go.tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
	_ = rand.Int()
}

func serverCases(h http.Handler) {
	// ruleid: pentmax.go.listen-without-timeouts
	_ = http.ListenAndServe(":8080", h)
	// ok: pentmax.go.listen-without-timeouts
	_ = (&http.Server{Addr: ":8080", Handler: h}).ListenAndServe()
	// ruleid: pentmax.go.route-outside-registry
	http.Handle("/", h)
	// ruleid: pentmax.go.route-outside-registry
	_ = http.NewServeMux()
}

func execCases(ctx context.Context, arg string) {
	// ruleid: pentmax.go.shell-exec
	_ = exec.Command("sh", "-c", "echo "+arg)
	// ruleid: pentmax.go.shell-exec
	_ = exec.CommandContext(ctx, "bash", "-c", arg)
	// ok: pentmax.go.shell-exec
	_ = exec.CommandContext(ctx, "docker", "exec", "c", "sh", "-c", "true")
}

func templateCases(s string) {
	// ruleid: pentmax.go.unescaped-template-content
	_ = template.HTML(s)
	// ok: pentmax.go.unescaped-template-content
	_ = template.HTMLEscapeString(s)
}

func permissionCases(p identity.Principal, role string) bool {
	// ruleid: pentmax.go.permission-check-outside-policy
	if p.Role == identity.RoleAdmin {
		return true
	}
	// ruleid: pentmax.go.permission-check-outside-policy
	if identity.RolePentester != p.Role {
		return false
	}
	// ruleid: pentmax.go.permission-check-outside-policy
	if role == string(identity.RoleClient) {
		return false
	}
	switch p.Role {
	// ruleid: pentmax.go.permission-check-outside-policy
	case identity.RoleAdmin:
		return true
	}
	switch role {
	case "x":
		return false
	// ruleid: pentmax.go.permission-check-outside-policy
	case identity.RoleClient, identity.RolePentester:
		return true
	default:
	}
	// ruleid: pentmax.go.permission-check-outside-policy
	if identity.SurfaceInternal.Allows(p.Role) {
		return true
	}
	// ruleid: pentmax.go.permission-check-outside-policy
	if role == "admin" {
		return true
	}
	// ok: pentmax.go.permission-check-outside-policy
	if role == "auditor" {
		return false
	}
	// ok: pentmax.go.permission-check-outside-policy
	_, ok := policy.InternalScopeFor(p)
	// ok: pentmax.go.permission-check-outside-policy
	return p.State == identity.StateFull && ok
}

type secret struct{}

func (secret) Reveal() string { return "" }

func secretCases(s secret) {
	// ruleid: pentmax.go.secret-revealed
	fmt.Println(s.Reveal())
}

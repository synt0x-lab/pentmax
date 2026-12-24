package server

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/pentmax/internal/policy"
)

// TestAdminRoutesMatchContract keeps the contract and the route policies
// together: a route is for admins only exactly when its summary in the
// contract ends in "(admin)", "(admins)" or "(admins only)", which may
// continue after a comma.
func TestAdminRoutesMatchContract(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../api/internal.openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	contract := map[string]bool{} // route to whether it is for admins only
	for path, item := range spec.Paths {
		for method, node := range item {
			if method == "parameters" {
				continue
			}
			var op struct {
				Summary string `yaml:"summary"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			contract[strings.ToUpper(method)+" /api/internal"+path] = adminsOnly(op.Summary)
		}
	}

	admins := 0
	for pattern, p := range internalPolicies {
		documented, ok := contract[pattern]
		if !ok {
			t.Errorf("route %s is not in the contract", pattern)
			continue
		}
		admin := p.Name() == policy.Admin.Name()
		if admin != documented {
			t.Errorf("route %s: only for admins = %v, the contract says %v", pattern, admin, documented)
		}
		if admin {
			admins++
		}
	}
	if admins == 0 {
		t.Error("no route is only for admins")
	}
}

// adminsOnly reads from the end of a summary whether only admins may use it.
func adminsOnly(summary string) bool {
	i := strings.LastIndex(summary, "(")
	if i < 0 || !strings.HasSuffix(summary, ")") {
		return false
	}
	who, _, _ := strings.Cut(summary[i+1:len(summary)-1], ",")
	return slices.Contains([]string{"admin", "admins", "admins only"}, who)
}

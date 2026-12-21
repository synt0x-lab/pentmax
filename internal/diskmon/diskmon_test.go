package diskmon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func fakeSpace(m map[string]Space) func(string) (Space, error) {
	return func(p string) (Space, error) {
		s, ok := m[p]
		if !ok {
			return Space{}, errors.New("no such directory")
		}
		return s, nil
	}
}

// TestFilesystems: below the threshold is low, at it is not; 0 turns the
// warning off; duplicates and empty paths are dropped; an unreadable
// location is reported in its entry.
func TestFilesystems(t *testing.T) {
	t.Parallel()
	spaces := map[string]Space{
		"/low":  {Total: 1000, Free: 99},
		"/edge": {Total: 1000, Free: 100},
		"/full": {Total: 1000, Free: 0},
	}
	locs := []Location{
		{Name: LocationFiles, Path: "/low"},
		{Name: LocationReportTemplates, Path: "/edge"},
		{Name: "again", Path: "/low"},
		{Name: "empty", Path: ""},
		{Name: "missing", Path: "/missing"},
	}
	m := New(Options{Locations: locs, MinFreePercent: 10, Space: fakeSpace(spaces), Log: slog.New(slog.DiscardHandler)})
	fs := m.Filesystems()
	if len(fs) != 3 {
		t.Fatalf("got %d locations: %+v", len(fs), fs)
	}
	if !fs[0].Low || fs[0].FreePercent() != 9.9 {
		t.Errorf("9.9%% free = %+v", fs[0])
	}
	if fs[1].Low {
		t.Errorf("exactly 10%% free is low: %+v", fs[1])
	}
	if fs[2].Err == "" || fs[2].Low || fs[2].FreePercent() != 0 {
		t.Errorf("unreadable = %+v", fs[2])
	}

	off := New(Options{Locations: []Location{{Name: LocationFiles, Path: "/full"}}, Space: fakeSpace(spaces), Log: slog.New(slog.DiscardHandler)})
	if off.Filesystems()[0].Low {
		t.Error("low with the warning off")
	}
}

// TestCheckLogs: a low location is a warning an alert can match, an
// unreadable one an error, a healthy one nothing; Run checks at start,
// before it looks at the context.
func TestCheckLogs(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	m := New(Options{
		Locations: []Location{
			{Name: LocationFiles, Path: "/low"},
			{Name: LocationReportTemplates, Path: "/ok"},
			{Name: "missing", Path: "/missing"},
		},
		MinFreePercent: 10,
		Space:          fakeSpace(map[string]Space{"/low": {Total: 1000, Free: 50}, "/ok": {Total: 1000, Free: 500}}),
		Log:            slog.New(slog.NewJSONHandler(&buf, nil)),
	})
	// Run checks once at start; with a cancelled context it returns after it.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.Run(ctx, time.Hour)
	out := buf.String()
	if !strings.Contains(out, `"level":"WARN","msg":"disk space low","disk_low":true,"location":"files","path":"/low","free_bytes":50,"total_bytes":1000,"free_percent":5,"min_free_percent":10`) {
		t.Errorf("warning missing:\n%s", out)
	}
	if strings.Contains(out, `"/ok"`) {
		t.Errorf("healthy location logged:\n%s", out)
	}
	if !strings.Contains(out, `"level":"ERROR","msg":"disk space could not be read","location":"missing"`) {
		t.Errorf("error missing:\n%s", out)
	}
}

// TestSpace reads the real file system of a temporary directory.
func TestSpace(t *testing.T) {
	t.Parallel()
	s, err := space(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s.Total == 0 || s.Free > s.Total {
		t.Errorf("space = %+v", s)
	}
	if _, err := space(t.TempDir() + "/does-not-exist"); err == nil {
		t.Error("missing directory read")
	}
}

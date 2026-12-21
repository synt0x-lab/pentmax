package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestParseLevel(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError,
	} {
		got, err := ParseLevel(name)
		if err != nil || got != want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := ParseLevel("INFO"); err == nil {
		t.Error("ParseLevel accepts unknown level")
	}
}

func TestNewRejectsUnknownFormat(t *testing.T) {
	t.Parallel()

	if _, err := New(&bytes.Buffer{}, "xml", slog.LevelInfo); err == nil {
		t.Error("New accepts unknown format")
	}
}

func TestRequestIDIsAddedToRecords(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	log, err := New(&buf, FormatJSON, slog.LevelInfo)
	if err != nil {
		t.Fatal(err)
	}

	ctx := WithRequestID(context.Background(), "req-123")
	log.With("component", "test").WithGroup("g").InfoContext(ctx, "hello", "k", "v")
	log.InfoContext(context.Background(), "no id")
	log.DebugContext(ctx, "filtered by level")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2:\n%s", len(lines), buf.String())
	}

	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["component"] != "test" {
		t.Errorf("WithAttrs lost: %v", first)
	}
	// The request ID is added inside the open group.
	if g, _ := first["g"].(map[string]any); g == nil || g[KeyRequestID] != "req-123" {
		t.Errorf("request ID missing from record: %s", lines[0])
	}
	if strings.Contains(lines[1], KeyRequestID) {
		t.Errorf("record without request context contains a request ID: %s", lines[1])
	}
}

func TestRequestIDRoundTrip(t *testing.T) {
	t.Parallel()

	if got := RequestID(context.Background()); got != "" {
		t.Errorf("RequestID(empty) = %q", got)
	}
	if got := RequestID(WithRequestID(context.Background(), "x")); got != "x" {
		t.Errorf("RequestID = %q, want x", got)
	}
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
)

type fakeAnchors struct {
	a   audit.Anchor
	err error
}

func (f fakeAnchors) Anchor(context.Context) (audit.Anchor, error) { return f.a, f.err }

// TestAuditAnchorDownload: the body is an anchor file that `audit verify
// -anchor-file` accepts; an empty chain gives position 0 and a zero hash.
func TestAuditAnchorDownload(t *testing.T) {
	t.Parallel()
	const path = "/api/internal/system/audit-anchor"
	inst := mustID("01900000-0000-7000-8000-0000000000b1")
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	head, err := audit.ParseAnchor("12:" + "ab" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd")
	if err != nil {
		t.Fatal(err)
	}
	head.InstanceID, head.RecordedAt = inst, at

	for name, tc := range map[string]struct {
		anchors AuditAnchorReader
		status  int
		seq     uint64
	}{
		"head":    {fakeAnchors{a: head}, http.StatusOK, 12},
		"empty":   {fakeAnchors{a: audit.Anchor{InstanceID: inst, RecordedAt: at}}, http.StatusOK, 0},
		"failure": {fakeAnchors{err: errors.New("db down")}, http.StatusInternalServerError, 0},
		"not set": {nil, http.StatusNotFound, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			auth := newFakeAuth()
			s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
				Sessions: auth, Auth: auth, SPA: testSPA(), AuditAnchor: tc.anchors,
			})
			e := &authEnv{h: s.Handler(), fake: auth, srv: s}
			rec := e.do(t, http.MethodGet, path, "", withCookie(tokenAdmin))
			if rec.Code != tc.status {
				t.Fatalf("status %d %s", rec.Code, rec.Body)
			}
			if tc.status != http.StatusOK {
				return
			}
			if tc.seq == 0 {
				// Nothing to verify against yet; the shape is still the file.
				var got internalapi.AuditAnchor
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Seq != 0 ||
					got.Hash != strings.Repeat("0", 64) || got.InstanceId != inst {
					t.Errorf("empty chain body %s (%v)", rec.Body, err)
				}
				return
			}
			got, err := audit.ParseAnchorFile(rec.Body.Bytes())
			if err != nil || got.Seq != tc.seq || got.String() != head.String() || got.InstanceID != inst || !got.RecordedAt.Equal(at) {
				t.Errorf("anchor file = %+v, %v\n%s", got, err, rec.Body)
			}
		})
	}
}

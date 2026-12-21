package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/attachments"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/identity"
	"github.com/synt0x-lab/pentmax/internal/policy"
	"github.com/synt0x-lab/pentmax/internal/reports"
)

// fakeDelivery answers the delivery routes with the error chosen by the
// test.
type fakeDelivery struct {
	noReports
	err    error
	reason string
}

const deliveryPDF = "%PDF-1.7 delivered"

func (f *fakeDelivery) Open(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (*attachments.Download, error) {
	if f.err != nil {
		return nil, f.err
	}
	sum := sha256.Sum256([]byte(deliveryPDF))
	return attachments.NewDownload(attachments.File{
		ID: scopedItem, Filename: "report-v1-en.pdf", ContentType: "application/pdf", Size: int64(len(deliveryPDF)), SHA256: sum[:],
	}, strings.NewReader(deliveryPDF), io.NopCloser(nil)), nil
}

func (f *fakeDelivery) Publish(context.Context, policy.InternalScope, audit.Actor, id.ID, id.ID) (reports.Version, error) {
	return reports.Version{ID: scopedItem, Status: reports.StatusReady, Version: 2}, f.err
}

func (f *fakeDelivery) Withdraw(_ context.Context, _ policy.InternalScope, _ audit.Actor, _, _ id.ID, reason string) (reports.Version, error) {
	f.reason = reason
	return reports.Version{ID: scopedItem, Status: reports.StatusReady, Version: 2}, f.err
}

func TestReportDelivery(t *testing.T) {
	t.Parallel()
	fake := newFakeAuth()
	fake.sessions[tokenAdminFresh] = identity.Principal{
		UserID: testUserID, Email: "admin@example.test", Role: identity.RoleAdmin, State: identity.StateFull,
		AuthenticatedAt: usersNow, HasMFA: true,
	}
	fd := &fakeDelivery{}
	s := New(config.Default().Server, slog.New(slog.DiscardHandler), Options{
		Sessions: fake, Auth: fake, Reports: fd, SPA: testSPA(), Now: func() time.Time { return usersNow },
	})
	e := &authEnv{h: s.Handler(), fake: fake, srv: s}
	base := "/api/internal/engagements/" + scopedOwn.String() + "/reports/" + scopedItem.String()

	// The download carries the PDF's digest (RFC 9530).
	rec := e.do(t, http.MethodGet, base+"/content", "", withCookie(tokenAdminFresh))
	sum := sha256.Sum256([]byte(deliveryPDF))
	if rec.Code != http.StatusOK || rec.Body.String() != deliveryPDF ||
		rec.Header().Get("Repr-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":" {
		t.Errorf("download = %d %q Repr-Digest %q", rec.Code, rec.Body, rec.Header().Get("Repr-Digest"))
	}

	rec = e.do(t, http.MethodPost, base+"/withdraw", `{"reason":"Wrong contact."}`, withCookie(tokenAdminFresh))
	if rec.Code != http.StatusOK || fd.reason != "Wrong contact." {
		t.Errorf("withdraw = %d %s (reason %q)", rec.Code, rec.Body, fd.reason)
	}

	for _, c := range []struct {
		path, body string
		err        error
		status     int
		code       string
	}{
		{"/publish", "", reports.ErrNotFinal, http.StatusConflict, codeReportNotFinal},
		{"/publish", "", reports.ErrPublished, http.StatusConflict, codeReportPublished},
		{"/publish", "", reports.ErrEngagementState, http.StatusConflict, codeEngagementState},
		{"/publish", "", reports.ErrNotFound, http.StatusNotFound, ""},
		{"/publish", "", reports.ErrOriginalNotPublished, http.StatusConflict, codeOriginalNotPublished},
		{"/withdraw", `{"reason":"x"}`, reports.ErrNotPublished, http.StatusConflict, codeReportNotPublished},
		{"/withdraw", `{"reason":"x"}`, &reports.RetestReportsPublishedError{Count: 2}, http.StatusConflict, codeRetestReportsPublished},
		{"/withdraw", `{"reason":""}`, &reports.FieldError{Field: "reason", Reason: reports.ReasonRequired}, http.StatusBadRequest, codeInvalidField},
		{"/content", "", attachments.ErrUnavailable, http.StatusInternalServerError, codeFileUnavailable},
	} {
		fd.err = c.err
		method := http.MethodPost
		if c.path == "/content" {
			method = http.MethodGet
		}
		rec := e.do(t, method, base+c.path, c.body, withCookie(tokenAdminFresh))
		if p := readProblem(t, rec.Body.String()); rec.Code != c.status || p.Code != c.code {
			t.Errorf("%s %v = %d %s", c.path, c.err, rec.Code, rec.Body)
		}
	}
}

package server

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/audit"
)

// AuditAnchorReader reads the current head of the audit chain as an anchor
// (audit.Log).
type AuditAnchorReader interface {
	Anchor(ctx context.Context) (audit.Anchor, error)
}

// auditAnchorAPI implements GET /system/audit-anchor for admins. The body
// is the anchor file `pentmax audit verify -anchor-file` reads. Nothing is
// stored or audited: the head is no secret, and it is in the daily
// checkpoint anyway.
type auditAnchorAPI struct {
	anchors AuditAnchorReader
	log     *slog.Logger
}

func (a *auditAnchorAPI) get(w http.ResponseWriter, r *http.Request) {
	if a.anchors == nil {
		writeProblem(w, r, http.StatusNotFound, "")
		return
	}
	an, err := a.anchors.Anchor(r.Context())
	if err != nil {
		a.log.ErrorContext(r.Context(), "reading the audit anchor failed", slog.String("error", err.Error()))
		writeProblem(w, r, http.StatusInternalServerError, "")
		return
	}
	hash := hex.EncodeToString(an.Hash)
	if len(an.Hash) == 0 {
		hash = hex.EncodeToString(make([]byte, 32))
	}
	writeJSON(w, http.StatusOK, internalapi.AuditAnchor{
		Format: internalapi.PentmaxAuditAnchor1, InstanceId: an.InstanceID, Seq: int64(an.Seq), //nolint:gosec // G115: positions stay far below 2^63.
		Hash: hash, RecordedAt: an.RecordedAt,
	})
}

package checklist

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"

	"github.com/go-sql-driver/mysql"

	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
)

// builtinParser is the markdown.ParseFor key of the built-in templates'
// guidance checks.
const builtinParser = "builtin-checklists"

// InstallBuiltins installs every built-in template that is missing and
// replaces one whose content differs from this release's.
// Checklists made from an earlier content keep their items.
// Several instances may start at once: the unique key lets one insert win,
// and an update locks the row and compares again. Installs are logged, not
// audited: they are part of the release, like the built-in report
// templates.
func (s *Service) InstallBuiltins(ctx context.Context, log *slog.Logger) error {
	list, err := Builtins()
	if err != nil {
		return err
	}
	for _, b := range list {
		if err := s.installBuiltin(ctx, log, b); err != nil {
			return fmt.Errorf("installing the built-in checklist template %q: %w", b.Key, err)
		}
	}
	return nil
}

func (s *Service) installBuiltin(ctx context.Context, log *slog.Logger, b Builtin) error {
	in, err := normalize(TemplateInput{Name: b.Name, Description: b.Description, Content: b.Content})
	if err != nil {
		return err
	}
	content, err := json.Marshal(in.Content)
	if err != nil {
		return err
	}
	sum, err := builtinSum(in, b.Source, content)
	if err != nil {
		return err
	}
	cur, err := s.q.GetBuiltinChecklistTemplate(ctx, sql.NullString{String: b.Key, Valid: true})
	missing := errors.Is(err, sql.ErrNoRows)
	switch {
	case missing:
	case err != nil:
		return err
	case bytes.Equal(cur.ContentSha256, sum):
		return nil // installed before
	}
	// The guidance is parsed only when it is written: up to MaxItems parses.
	if _, err := parseGuidance(ctx, builtinParser, in.Content); err != nil {
		return err
	}
	if missing {
		tid, err := id.New()
		if err != nil {
			return err
		}
		err = s.q.CreateBuiltinChecklistTemplate(ctx, store.CreateBuiltinChecklistTemplateParams{
			ID: tid, BuiltinKey: sql.NullString{String: b.Key, Valid: true}, Name: in.Name, Description: in.Description,
			Content: string(content), ItemCount: uint16(in.Content.ItemCount()), //nolint:gosec // at most MaxItems
			SourceName: b.Source.Name, SourceVersion: b.Source.Version, SourceUrl: b.Source.URL,
			License: b.Source.License, LicenseUrl: b.Source.LicenseURL, ContentSha256: sum,
		})
		if isDuplicate(err) {
			return nil // another instance installed it just now
		}
		if err != nil {
			return err
		}
		log.InfoContext(ctx, "built-in checklist template installed", slog.String("key", b.Key),
			slog.String("source_version", b.Source.Version), slog.Int("items", in.Content.ItemCount()))
		return nil
	}
	var version uint32
	err = s.audit.Atomic(ctx, func(tx *sql.Tx, _ func(audit.Event)) error {
		q := s.q.WithTx(tx)
		row, err := q.LockChecklistTemplate(ctx, cur.ID)
		if err != nil {
			return err
		}
		now, err := q.GetBuiltinChecklistTemplate(ctx, sql.NullString{String: b.Key, Valid: true})
		if err != nil {
			return err
		}
		if bytes.Equal(now.ContentSha256, sum) {
			return nil // another instance updated it just now
		}
		version = row.Version + 1
		return q.UpdateBuiltinChecklistTemplate(ctx, store.UpdateBuiltinChecklistTemplateParams{
			Name: in.Name, Description: in.Description, Content: string(content),
			ItemCount:  uint16(in.Content.ItemCount()), //nolint:gosec // at most MaxItems
			SourceName: b.Source.Name, SourceVersion: b.Source.Version, SourceUrl: b.Source.URL,
			License: b.Source.License, LicenseUrl: b.Source.LicenseURL, ContentSha256: sum, ID: cur.ID,
		})
	})
	if err != nil {
		return err
	}
	if version > 0 {
		log.InfoContext(ctx, "built-in checklist template updated", slog.String("key", b.Key),
			slog.String("source_version", b.Source.Version), slog.String("version", strconv.FormatUint(uint64(version), 10)),
			slog.Int("items", in.Content.ItemCount()))
	}
	return nil
}

// builtinSum is the SHA-256 of everything an install writes, so that any
// change in a release, including the attribution, is installed.
func builtinSum(in TemplateInput, src Source, content []byte) ([]byte, error) {
	b, err := json.Marshal(struct {
		Name, Description string
		Source            Source
		Content           json.RawMessage
	}{in.Name, in.Description, src, content})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// mysqlDuplicateEntry is ER_DUP_ENTRY.
const mysqlDuplicateEntry = 1062

func isDuplicate(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == mysqlDuplicateEntry
}

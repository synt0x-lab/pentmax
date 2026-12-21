package useradmin

import (
	"context"
	"fmt"

	"github.com/synt0x-lab/pentmax/internal/apitoken"
	"github.com/synt0x-lab/pentmax/internal/audit"
	"github.com/synt0x-lab/pentmax/internal/db/store"
	"github.com/synt0x-lab/pentmax/internal/id"
	"github.com/synt0x-lab/pentmax/internal/session"
)

// Ended counts what EndSessions and EndAllSessions revoked.
type Ended struct {
	Sessions int64
	Tokens   int64
}

func (e Ended) details(tokens bool) map[string]string {
	d := map[string]string{"sessions_revoked": fmt.Sprint(e.Sessions)}
	if tokens {
		d["tokens_revoked"] = fmt.Sprint(e.Tokens)
	}
	return d
}

// EndSessions ends every session of one account and, with tokens, revokes
// its API tokens. The account keeps its password and second
// factors and can sign in again; deactivate it to keep it out.
func (s *Service) EndSessions(ctx context.Context, a Actor, uid id.ID, tokens bool) (Ended, error) {
	var ended Ended
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		if _, err := s.lockTarget(ctx, q, uid, false); err != nil {
			return err
		}
		var err error
		if ended, err = revoke(q, tokens, func(q *store.Queries) (int64, error) { return session.RevokeUser(ctx, q, uid) },
			func(q *store.Queries) (int64, error) { return apitoken.RevokeUser(ctx, q, uid) }); err != nil {
			return err
		}
		record(s.event(a, audit.ActionUserEndSessions, audit.OutcomeSuccess, uid, ended.details(tokens)))
		return nil
	})
	return ended, err
}

// EndAllSessions ends the sessions of every account and, with tokens,
// revokes every API token: the operator's emergency stop after a suspected
// compromise. Passwords and second factors stay; everyone signs
// in again. The command line is the only caller: an administrator in the
// web application would end their own session with everybody else's.
func (s *Service) EndAllSessions(ctx context.Context, a Actor, tokens bool) (Ended, error) {
	var ended Ended
	err := s.inTx(ctx, func(q *store.Queries, record func(audit.Event)) error {
		var err error
		if ended, err = revoke(q, tokens, func(q *store.Queries) (int64, error) { return session.RevokeAll(ctx, q) },
			func(q *store.Queries) (int64, error) { return apitoken.RevokeAll(ctx, q) }); err != nil {
			return err
		}
		record(s.event(a, audit.ActionUserEndAllSessions, audit.OutcomeSuccess, id.ID{}, ended.details(tokens)))
		return nil
	})
	return ended, err
}

func revoke(q *store.Queries, tokens bool, sessions, apiTokens func(*store.Queries) (int64, error)) (Ended, error) {
	var e Ended
	var err error
	if e.Sessions, err = sessions(q); err != nil {
		return Ended{}, err
	}
	if tokens {
		if e.Tokens, err = apiTokens(q); err != nil {
			return Ended{}, err
		}
	}
	return e, nil
}

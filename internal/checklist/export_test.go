package checklist

import (
	"context"
	"log/slog"
)

// InstallBuiltinForTest installs one built-in template, so that the
// integration tests can play a release with other content.
func (s *Service) InstallBuiltinForTest(ctx context.Context, log *slog.Logger, b Builtin) error {
	return s.installBuiltin(ctx, log, b)
}

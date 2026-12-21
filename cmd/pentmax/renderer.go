package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/render"
)

const rendererUsage = `Usage: pentmax renderer check [-config FILE]

Checks the connection to the renderer container: the renderer
answers, accepts the token from PENTMAX_RENDERER_TOKEN_FILE, and renders a
built-in self-test document. Prints the versions, the render time and the
document's SHA-256 (the same on every renderer with the same Typst version).

Needs only the renderer settings (PENTMAX_RENDERER_URL and the token), no
database.

Exit status: 0 the renderer works; 1 it does not; 78 invalid configuration.
`

// runRenderer implements `pentmax renderer`.
func runRenderer(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(e.stderr, rendererUsage)
		return exitUsage
	}
	switch args[0] {
	case "check":
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(e.stdout, rendererUsage)
		return exitOK
	default:
		_, _ = fmt.Fprintf(e.stderr, "pentmax renderer: unknown subcommand %q\n\n%s", args[0], rendererUsage)
		return exitUsage
	}

	fs := flag.NewFlagSet("renderer check", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	configFile := fs.String("config", "", "path to the YAML configuration file (default: $"+config.EnvConfigFile+")")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintf(e.stderr, "pentmax renderer check: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return exitUsage
	}
	cfg, err := loadConfig(*configFile, e.environ, config.PurposeRenderer)
	if err != nil {
		printConfigError(e, err)
		return exitConfig
	}
	client, err := render.NewClientFromConfig(cfg.Renderer)
	if err != nil || client == nil {
		printConfigError(e, fmt.Errorf("renderer.url: %w", err))
		return exitConfig
	}

	res, err := client.SelfTestRun(ctx)
	if res.Version.Typst != "" {
		_, _ = fmt.Fprintf(e.stdout, "renderer: %s, %s\n", res.Version.Renderer, res.Version.Typst)
	}
	if err != nil {
		_, _ = fmt.Fprintf(e.stdout, "FAILED: %s\n", rendererFailure(err))
		return exitError
	}
	_, _ = fmt.Fprintf(e.stdout, "OK: self-test rendered in %s, %d bytes, sha256 %s\n",
		res.Duration.Round(1e6), res.Bytes, res.SHA256)
	return exitOK
}

// rendererFailure explains a failed check to an operator.
func rendererFailure(err error) string {
	var e *render.Error
	if !errors.As(err, &e) {
		return err.Error()
	}
	switch e.Code {
	case render.CodeUnauthorized:
		return "the renderer refused the token (PENTMAX_RENDERER_TOKEN_FILE and the renderer's RENDERER_TOKEN_FILE differ)"
	case render.CodeUnavailable:
		return "the renderer is unreachable: " + e.Detail
	case render.CodeBusy:
		return "the renderer is busy with another document; try again"
	default:
		return e.Error()
	}
}

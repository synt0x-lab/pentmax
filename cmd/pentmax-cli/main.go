// Command pentmax-cli is the command-line client of pentmax: it reads
// engagements, scope items, findings and evidence, and
// creates draft findings and uploads evidence, with a personal API token.
// It talks to the internal API only through the client
// generated from the contract and contains no server code.
//
// Configuration comes from the environment, so that the token never
// appears in a command line (shell history, process list):
//
//	PENTMAX_URL         the base URL, e.g. https://pentmax.example.com
//	PENTMAX_TOKEN       the API token (pmx_…), or
//	PENTMAX_TOKEN_FILE  a file holding it
//	PENTMAX_CA_FILE     PEM certificates to trust instead of the system roots
package main

import (
	"context"
	"os"
	"os/signal"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

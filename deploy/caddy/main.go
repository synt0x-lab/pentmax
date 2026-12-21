// Command caddy is the Pentmax build of the Caddy web server:
// the standard Caddy modules, compiled with the project's Go toolchain and
// dependency versions so that security fixes in Go and golang.org/x/... reach
// the internet-facing proxy without waiting for an upstream release, plus a
// `healthcheck` subcommand for the distroless image (no shell, no wget).
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	// The standard module set of the official Caddy distribution.
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

// healthURL is served by the loopback-only site in the Caddyfile.
const healthURL = "http://127.0.0.1:2020/health"

func main() {
	caddycmd.RegisterCommand(caddycmd.Command{
		Name:  "healthcheck",
		Short: "Exit 0 if the local health endpoint answers 200 (container health checks)",
		Long:  "Requests " + healthURL + " and exits with status 0 only on HTTP 200.",
		Func:  healthcheck,
	})
	caddycmd.Main()
}

func healthcheck(caddycmd.Flags) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, http.NoBody)
	if err != nil {
		return 1, err
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return 1, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1, errors.New("health endpoint answered " + fmt.Sprint(resp.StatusCode))
	}
	return 0, nil
}

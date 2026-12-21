//go:build integration

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
)

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// stopTree stops the test server and what it started (pentmax serve, the
// renderer). Windows has no interrupt signal for another process, and
// killing the parent alone would leave pentmax serve running, so the whole
// tree is ended there.
func stopTree(ctx context.Context, p *os.Process) error {
	if runtime.GOOS == "windows" {
		//nolint:gosec // G204: a process ID of our own child.
		return exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(p.Pid)).Run()
	}
	return p.Signal(os.Interrupt)
}

// portFree refuses to start when something already listens on the port:
// a server left over from an earlier run would answer the readiness check
// with the wrong database.
func portFree(ctx context.Context, port int) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return fmt.Errorf("port %d is in use (a server left over from an earlier run?): %w", port, err)
	}
	return ln.Close()
}

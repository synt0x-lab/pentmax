//go:build !unix

package report

import (
	"os/exec"
	"time"
)

// ownGroup bounds the wait for cmd's output after cancellation.
func ownGroup(cmd *exec.Cmd) { cmd.WaitDelay = 10 * time.Second }

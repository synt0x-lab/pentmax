//go:build unix

package report

import (
	"os/exec"
	"syscall"
	"time"
)

// ownGroup runs cmd in its own process group and kills the whole group on
// cancellation: soffice is a launcher whose soffice.bin child would
// otherwise survive the deadline.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
}

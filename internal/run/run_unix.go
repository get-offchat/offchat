//go:build unix

package run

import (
	"os"
	"syscall"
)

const canExec = true

var forwardedSignals = []os.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT}

func execve(path string, argv, env []string) error {
	return syscall.Exec(path, argv, env) //nolint:gosec // running the approved command is the point
}

func isInterrupt(s os.Signal) bool { return s == syscall.SIGINT }

func signaled(ps *os.ProcessState) (int, bool) {
	ws, ok := ps.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return 0, false
	}
	return int(ws.Signal()), true
}

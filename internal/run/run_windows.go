//go:build windows

package run

import (
	"errors"
	"os"
)

// On Windows, exec starts a new process and exits; a child that offchat waits for behaves better.
const canExec = false

// Ctrl-C reaches the command through the console. offchat only catches it so that it keeps waiting
// for the command instead of exiting first.
var forwardedSignals = []os.Signal{os.Interrupt}

func execve(string, []string, []string) error { return errors.New("exec is not supported on Windows") }

func isInterrupt(os.Signal) bool { return true }

func signaled(*os.ProcessState) (int, bool) { return 0, false }

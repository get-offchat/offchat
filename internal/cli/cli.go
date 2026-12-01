// Package cli implements the offchat command line.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

// Exit codes besides the command's own (see docs/cli.md).
const (
	ExitUsage    = 2
	ExitDenied   = 3 // the person refused, or an allowed-commands list did
	ExitExpired  = 4 // the request expired, or --timeout passed
	ExitFailure  = 5 // server, network or protocol error
	ExitNotFound = 127
)

// ExitError ends offchat with Code after printing Err (if any).
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

func exitf(code int, format string, args ...any) error {
	return &ExitError{Code: code, Err: fmt.Errorf(format, args...)}
}

// AskpassName is the name under which offchat behaves as `offchat askpass`, for SUDO_ASKPASS and
// SSH_ASKPASS, which take a program path without arguments.
const AskpassName = "offchat-askpass"

// Execute runs offchat with args (without the program name) and returns the process exit status.
// argv0 is the name it was started under.
func Execute(version, argv0 string, args []string, stderr io.Writer) int {
	if name := strings.TrimSuffix(filepath.Base(argv0), ".exe"); name == AskpassName {
		args = append([]string{"askpass", "--"}, args...)
	}
	root := newRoot(version)
	root.SetArgs(args)
	root.SetErr(stderr)
	err := root.Execute()
	if err == nil {
		return 0
	}
	var exit *ExitError
	if errors.As(err, &exit) {
		if exit.Err != nil {
			say(stderr, "%s", exit.Err)
		}
		return exit.Code
	}
	say(stderr, "%s", err)
	return ExitUsage // cobra's own errors are usage errors
}

func say(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, "offchat: "+format+"\n", args...)
}

func newRoot(version string) *cobra.Command {
	root := &cobra.Command{
		Use:   "offchat",
		Short: "askpass for AI agents: give a command a secret without putting it in the chat",
		Long: `offchat asks a person for a password, a card PIN or a code, and hands it to exactly one
command, never to the agent's chat or logs. The person answers in a browser on this computer, on a
phone through a tunnel, or on a self-hosted offchat server.`,
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("offchat {{.Version}}\n")
	root.AddCommand(newAskCmd(), newAnswerCmd(), newAskpassCmd(), newRunCmd(), newListCmd(), newSetupCmd(), newServerCmd())
	return root
}

func stderrOf(cmd *cobra.Command) io.Writer {
	if w := cmd.ErrOrStderr(); w != nil {
		return w
	}
	return os.Stderr
}

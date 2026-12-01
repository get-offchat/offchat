package cli

import (
	"errors"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/get-offchat/offchat/internal/run"
)

// deliveryFlags are shared by every command that runs a command with a secret.
type deliveryFlags struct {
	shell  string
	envVar string
	stdin  bool
	mask   bool
	noMask bool
}

func (d *deliveryFlags) register(cmd *cobra.Command) {
	shell := "/bin/sh -c"
	if runtime.GOOS == "windows" {
		shell = "cmd /c"
	}
	f := cmd.Flags()
	f.StringVarP(&d.shell, "command", "c", "", "run COMMAND with "+shell+" instead of the command after --")
	f.StringVar(&d.envVar, "env", "OFFCHAT_SECRET", "environment variable that receives the secret")
	f.BoolVar(&d.stdin, "stdin", false, "write the secret to the command's standard input instead")
	f.BoolVar(&d.mask, "mask", false, "mask the secret in the command's output (default: where it is not a terminal)")
	f.BoolVar(&d.noMask, "no-mask", false, "never mask the command's output")
	cmd.MarkFlagsMutuallyExclusive("mask", "no-mask")
	cmd.MarkFlagsMutuallyExclusive("env", "stdin")
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// commandLine returns the command as shown to the approver and as run, from the arguments after "--"
// or from -c.
func (d *deliveryFlags) commandLine(cmd *cobra.Command, args []string) (shown string, argv []string, err error) {
	var after []string
	if dash := cmd.ArgsLenAtDash(); dash >= 0 {
		after = args[dash:]
	}
	if (len(after) > 0) == (d.shell != "") {
		return "", nil, &ExitError{Code: ExitUsage, Err: errors.New("give the command either after -- or with -c, not both")}
	}
	if !envNameRE.MatchString(d.envVar) {
		return "", nil, exitf(ExitUsage, "not a valid environment variable name: %q", d.envVar)
	}
	if d.shell != "" {
		if runtime.GOOS == "windows" {
			comspec := os.Getenv("COMSPEC")
			if comspec == "" {
				comspec = "cmd.exe"
			}
			return d.shell, []string{comspec, "/c", d.shell}, nil
		}
		return d.shell, []string{"/bin/sh", "-c", d.shell}, nil
	}
	return shellJoin(after), after, nil
}

// positional returns the arguments before "--".
func positional(cmd *cobra.Command, args []string) []string {
	if dash := cmd.ArgsLenAtDash(); dash >= 0 {
		return args[:dash]
	}
	return args
}

func (d *deliveryFlags) options(argv []string, secret []byte) run.Options {
	mask := "auto"
	switch {
	case d.mask:
		mask = "always"
	case d.noMask:
		mask = "never"
	}
	return run.Options{Argv: argv, Secret: secret, EnvVar: d.envVar, Stdin: d.stdin, Mask: mask}
}

var safeWordRE = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

// shellJoin quotes argv for a POSIX shell, like Python's shlex.join: the approver reads it as one line.
func shellJoin(argv []string) string {
	quoted := make([]string, len(argv))
	for i, a := range argv {
		if safeWordRE.MatchString(a) {
			quoted[i] = a
		} else {
			quoted[i] = "'" + strings.ReplaceAll(a, "'", `'"'"'`) + "'"
		}
	}
	return strings.Join(quoted, " ")
}

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/get-offchat/offchat/internal/ask"
	"github.com/get-offchat/offchat/internal/config"
	"github.com/get-offchat/offchat/internal/protocol"
)

func newAskpassCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "askpass [PROMPT]",
		Short: "an askpass helper for sudo and ssh: they ask a person through offchat",
		Long: `Use offchat as the askpass helper of sudo or ssh, so that a password they need is typed by a
person instead of pasted into an agent's chat:

  export SUDO_ASKPASS="$(command -v offchat-askpass)"
  sudo -A apt install foo

offchat-askpass is offchat under another name (a link installed next to it): sudo and ssh take the path
of a program, without arguments.

sudo and ssh run the helper with the prompt as its argument and read the answer from its standard
output. The person sees the prompt and the command that asks (read from the parent process).

Where the question is answered comes from the settings file (askpass = "local", "tunnel",
"tunnel:<provider>" or "server") or $OFFCHAT_ASKPASS; the default is a browser on this computer.`,
		Args:          cobra.MaximumNArgs(1),
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt := "Password:"
			if len(args) == 1 {
				prompt = args[0]
			}
			return runAskpass(cmd, prompt)
		},
	}
}

func runAskpass(cmd *cobra.Command, prompt string) error {
	cfg, err := config.Load()
	if err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	w := where{timeout: 5 * time.Minute, keyBits: 3072, listen: "127.0.0.1:0"}
	mode := firstNonEmpty(os.Getenv("OFFCHAT_ASKPASS"), cfg.Askpass, "local")
	switch kind, provider, _ := strings.Cut(mode, ":"); kind {
	case "local":
		w.local = true
	case "tunnel":
		w.tunnel = firstNonEmpty(provider, tunnelDefault)
	case "server":
		w.server = firstNonEmpty(provider, os.Getenv("OFFCHAT_SERVER"), cfg.Server)
		if w.server == "" {
			return exitf(ExitUsage, "askpass = \"server\" needs a server: run 'offchat setup' first")
		}
	default:
		return exitf(ExitUsage, "askpass must be local, tunnel, tunnel:<provider> or server, not %q", mode)
	}

	parent, command := parentCommand(cmd.Context())
	q := ask.Question{Name: parent, Prompt: cleanPrompt(prompt), Input: "text", Command: command}
	answer, err := obtainAnswer(cmd.Context(), stderrOf(cmd), q, &w)
	if err != nil {
		return err
	}
	defer clear(answer)
	// The askpass contract: the answer and a newline on standard output, read by sudo or ssh.
	if _, err := fmt.Fprintf(os.Stdout, "%s\n", answer); err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	return nil
}

var notName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// parentCommand names the program that asks (for example "sudo") and its command line, as shown to the
// person. Without them the question still works, with a generic description.
func parentCommand(ctx context.Context) (name, command string) {
	name, command = "askpass", "a command that runs offchat askpass"
	if runtime.GOOS == "windows" {
		return name, command
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-o", "args=", "-p", strconv.Itoa(os.Getppid())).Output() //nolint:gosec // fixed program, our parent pid
	line := strings.TrimSpace(string(out))
	if err != nil || line == "" || protocol.ValidateCommand(line) != nil {
		return name, command
	}
	first, _, _ := strings.Cut(line, " ")
	if n := strings.Trim(notName.ReplaceAllString(filepath.Base(first), "-"), "-"); protocol.NameRE.MatchString(n) {
		name = n
	}
	return name, line
}

// cleanPrompt turns a tool's prompt into one line that the question accepts: ssh, for one, asks
// multi-line questions.
func cleanPrompt(prompt string) string {
	var b strings.Builder
	for _, r := range prompt {
		if protocol.HasForbiddenChars(string(r)) {
			r = ' '
		}
		b.WriteRune(r)
	}
	clean := strings.Join(strings.Fields(b.String()), " ")
	if r := []rune(clean); len(r) > protocol.MaxMetaChars {
		clean = string(r[:protocol.MaxMetaChars-1]) + "…"
	}
	if clean == "" {
		return "Password:"
	}
	return clean
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

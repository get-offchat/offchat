package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/get-offchat/offchat/internal/ask"
	"github.com/get-offchat/offchat/internal/run"
)

type askFlags struct {
	deliveryFlags
	digits  bool
	timeout time.Duration
	keyBits int
	listen  string
	noOpen  bool
}

func newAskCmd() *cobra.Command {
	var f askFlags
	cmd := &cobra.Command{
		Use:   "ask NAME PROMPT (-- COMMAND [ARG...] | -c 'SHELL COMMAND')",
		Short: "ask a person to type a value, then run one command with it",
		Long: `Ask a person to type a value (a password, a card PIN, a code) and run one command with it.
Nothing is stored. The person sees PROMPT, quoted as your question, and the exact command; the value
reaches that command only, through $OFFCHAT_SECRET or (with --stdin) its standard input.

By default the question is answered in a browser on this computer, or with 'offchat answer' in another
terminal.`,
		Example: `  offchat ask card-pin "First two digits of the card PIN" --digits --stdin -- ./pay.py
  offchat ask otp "SMS code from the bank" --digits -c 'login --otp "$OFFCHAT_SECRET"'`,
		Args: func(cmd *cobra.Command, args []string) error {
			if n := len(positional(cmd, args)); n != 2 {
				return fmt.Errorf("want NAME and PROMPT before the command, got %d argument(s)", n)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error { return runAsk(cmd, args, &f) },
	}
	f.register(cmd)
	fl := cmd.Flags()
	fl.BoolVar(&f.digits, "digits", false, "the answer is digits (numeric keyboard; iOS offers codes from Messages)")
	fl.DurationVar(&f.timeout, "timeout", 5*time.Minute, "how long the question stays open")
	fl.IntVar(&f.keyBits, "key-bits", 3072, "size of the one-time RSA key (2048, 3072 or 4096)")
	fl.StringVar(&f.listen, "listen", "127.0.0.1:0", "address of the answer page (loopback only, unless you know why)")
	fl.BoolVar(&f.noOpen, "no-open", false, "do not open the answer page in a browser")
	return cmd
}

func runAsk(cmd *cobra.Command, args []string, f *askFlags) error {
	stderr := stderrOf(cmd)
	shown, argv, err := f.commandLine(cmd, args)
	if err != nil {
		return err
	}
	if f.keyBits != 2048 && f.keyBits != 3072 && f.keyBits != 4096 {
		return exitf(ExitUsage, "--key-bits must be 2048, 3072 or 4096")
	}
	pos := positional(cmd, args)
	input := "text"
	if f.digits {
		input = "digits"
	}
	q := ask.Question{Name: pos[0], Prompt: pos[1], Input: input, Command: shown}
	if err := q.Validate(); err != nil {
		return exitf(ExitUsage, "%w", err)
	}

	server, err := ask.New(q, f.keyBits, f.timeout)
	if err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	base, err := server.Start(f.listen)
	if err != nil {
		return exitf(ExitFailure, "cannot start the answer page: %w", err)
	}
	unpublish, err := server.Publish(base)
	if err != nil {
		_ = server.Close()
		return exitf(ExitFailure, "cannot list the question for 'offchat answer': %w", err)
	}
	link := server.Link(base)
	say(stderr, "answer %q for this command: %s", q.Prompt, link)
	say(stderr, "or run 'offchat answer' in another terminal (open until %s)", server.Expires().Local().Format(time.Kitchen))
	if !f.noOpen {
		openBrowser(cmd.Context(), link)
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	answer, waitErr := server.Wait(ctx)
	stop()
	unpublish()
	_ = server.Close()
	if waitErr != nil {
		return waitExit(waitErr)
	}
	return deliver(cmd.Context(), stderr, f.options(argv, answer), "answered")
}

func waitExit(err error) error {
	switch {
	case errors.Is(err, ask.ErrDenied):
		return &ExitError{Code: ExitDenied, Err: err}
	case errors.Is(err, ask.ErrExpired):
		return &ExitError{Code: ExitExpired, Err: err}
	case errors.Is(err, context.Canceled):
		return &ExitError{Code: run.ExitInterrupted}
	default:
		return &ExitError{Code: ExitFailure, Err: err}
	}
}

// deliver runs the command once with the secret. With exec it does not return.
func deliver(ctx context.Context, stderr io.Writer, opts run.Options, what string) error {
	maskOut, maskErr, warning := run.Streams(opts)
	if warning != "" {
		say(stderr, "%s", warning)
	}
	say(stderr, "%s; running the command once", what)
	code, err := run.Run(ctx, opts, maskOut, maskErr)
	clear(opts.Secret)
	if err != nil {
		return &ExitError{Code: max(code, 1), Err: err}
	}
	if code != 0 {
		return &ExitError{Code: code}
	}
	return nil
}

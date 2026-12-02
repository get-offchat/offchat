package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/get-offchat/offchat/internal/ask"
	"github.com/get-offchat/offchat/internal/client"
	"github.com/get-offchat/offchat/internal/config"
	"github.com/get-offchat/offchat/internal/protocol"
	"github.com/get-offchat/offchat/internal/run"
	"github.com/get-offchat/offchat/internal/tunnel"
)

// where says where a question is answered: locally (default), through a tunnel, or on a server.
type where struct {
	timeout    time.Duration
	keyBits    int
	listen     string
	noOpen     bool
	tunnel     string // provider name; "" means no tunnel, tunnelDefault the configured default
	tunnelCmd  string // ad hoc provider: start command
	tunnelURL  string // ad hoc provider: where its address comes from
	tunnelStop string // ad hoc provider: stop command
	server     string // a self-hosted server's requester URL
	local      bool   // answer locally even if a server is configured
}

const tunnelDefault = "default"

func (w *where) register(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.DurationVar(&w.timeout, "timeout", 5*time.Minute, "how long the question stays open")
	keyBitsFlag(fl, &w.keyBits)
	fl.StringVar(&w.listen, "listen", "127.0.0.1:0", "address of the local answer page")
	fl.BoolVar(&w.noOpen, "no-open", false, "do not open the answer page in a browser")
	fl.StringVar(&w.tunnel, "tunnel", "", "answer from another device through a tunnel: cloudflare (default), "+
		"tailscale, tailscale-funnel, or one defined in the config file")
	fl.Lookup("tunnel").NoOptDefVal = tunnelDefault
	fl.StringVar(&w.tunnelCmd, "tunnel-cmd", "", "a tunnel command of your own, with {port} and {path}")
	fl.StringVar(&w.tunnelURL, "tunnel-url", `regex:https://\S+`, "with --tunnel-cmd: regex:<expr>, cmd:<command> or fixed:<url>")
	fl.StringVar(&w.tunnelStop, "tunnel-stop", "", "with --tunnel-cmd: a command that removes the tunnel")
	fl.StringVar(&w.server, "server", "", "ask through a self-hosted offchat server (default: the one 'offchat setup' saved) [OFFCHAT_SERVER]")
	fl.BoolVar(&w.local, "local", false, "answer on this computer even if a server is configured")
	cmd.MarkFlagsMutuallyExclusive("tunnel", "tunnel-cmd", "server", "local")
}

// useServer reports whether the question goes to a self-hosted server.
func (w *where) useServer() (bool, error) {
	if w.server != "" {
		return true, nil
	}
	if w.local || w.tunnel != "" || w.tunnelCmd != "" {
		return false, nil
	}
	cfg, err := config.Effective()
	return err == nil && cfg.Server != "", err
}

func (w *where) check() error {
	if err := checkKeyBits(w.keyBits); err != nil {
		return err
	}
	return nil
}

type askFlags struct {
	deliveryFlags
	where
	digits bool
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
terminal. With --tunnel it is answered on a phone or another device.`,
		Example: `  offchat ask card-pin "First two digits of the card PIN" --digits --stdin -- ./pay.py
  offchat ask otp "SMS code from the bank" --digits --tunnel -c 'login --otp "$OFFCHAT_SECRET"'
  offchat ask otp "SMS code" --tunnel=tailscale --stdin -- ./login.sh`,
		Args: func(cmd *cobra.Command, args []string) error {
			if n := len(positional(cmd, args)); n != 2 {
				return fmt.Errorf("want NAME and PROMPT before the command, got %d argument(s)", n)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error { return runAsk(cmd, args, &f) },
	}
	f.deliveryFlags.register(cmd)
	f.where.register(cmd)
	cmd.Flags().BoolVar(&f.digits, "digits", false, "the answer is digits (numeric keyboard; iOS offers codes from Messages)")
	return cmd
}

func runAsk(cmd *cobra.Command, args []string, f *askFlags) error {
	shown, argv, err := f.commandLine(cmd, args)
	if err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	pos := positional(cmd, args)
	input := "text"
	if f.digits {
		input = "digits"
	}
	q := protocol.Question{Name: pos[0], Prompt: pos[1], Input: input, Command: shown}
	if err := q.Validate(); err != nil {
		return exitf(ExitUsage, "%w", err)
	}
	answer, err := obtainAnswer(cmd.Context(), stderrOf(cmd), q, &f.where)
	if err != nil {
		return err
	}
	return deliver(cmd.Context(), stderrOf(cmd), f.options(argv, answer), "answered")
}

// obtainAnswer opens the question where w says, waits for the answer and closes everything again.
func obtainAnswer(ctx context.Context, stderr io.Writer, q protocol.Question, w *where) ([]byte, error) {
	if remote, err := w.useServer(); err != nil {
		return nil, exitf(ExitFailure, "%w", err)
	} else if remote {
		return fromServer(ctx, stderr, w.server, w.timeout+30*time.Second, func(c *client.Client) (*client.Pending, error) {
			return c.Ask(ctx, q, w.keyBits)
		}, fmt.Sprintf("answer %q for this command", q.Prompt))
	}
	server, err := ask.New(q, w.keyBits, w.timeout)
	if err != nil {
		return nil, exitf(ExitFailure, "%w", err)
	}
	base, err := server.Start(ctx, w.listen)
	if err != nil {
		return nil, exitf(ExitFailure, "cannot start the answer page: %w", err)
	}
	defer func() { _ = server.Close(ctx) }()
	unpublish, err := server.Publish(base)
	if err != nil {
		return nil, exitf(ExitFailure, "cannot list the question for 'offchat answer': %w", err)
	}
	defer unpublish()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	link := server.Link(base)
	if w.tunnel != "" || w.tunnelCmd != "" {
		tun, err := openTunnel(ctx, stderr, w, base, server.ID())
		if err != nil {
			return nil, err
		}
		defer func() {
			// The decision's answer must reach the other device before the tunnel goes: finish the
			// page's requests first, then give the provider a moment to relay the last response.
			_ = server.Close(ctx)
			time.Sleep(tunnelDrain)
			if err := tun.Close(ctx); err != nil {
				say(stderr, "%s", err)
			}
		}()
		link = server.Link(tun.Base)
	} else if !w.noOpen {
		openBrowser(ctx, link)
	}
	say(stderr, "answer %q for this command: %s", q.Prompt, link)
	say(stderr, "or run 'offchat answer' in another terminal (open until %s)", server.Expires().Local().Format(time.Kitchen))

	answer, err := server.Wait(ctx)
	if err != nil {
		return nil, waitExit(err)
	}
	return answer, nil
}

func openTunnel(ctx context.Context, stderr io.Writer, w *where, base, id string) (*tunnel.Tunnel, error) {
	var spec tunnel.Spec
	name := "your tunnel"
	if w.tunnelCmd != "" {
		spec = tunnel.Spec{Start: w.tunnelCmd, URL: w.tunnelURL, Stop: w.tunnelStop, Mounted: strings.Contains(w.tunnelCmd, "{path}")}
	} else {
		cfg, err := config.Effective()
		if err != nil {
			return nil, exitf(ExitFailure, "%w", err)
		}
		provider := w.tunnel
		if provider == tunnelDefault {
			provider = ""
		}
		if spec, name, err = cfg.TunnelSpec(provider); err != nil {
			return nil, exitf(ExitUsage, "%w", err)
		}
	}
	port, err := portOf(base)
	if err != nil {
		return nil, exitf(ExitFailure, "%w", err)
	}
	say(stderr, "opening a tunnel (%s)...", name)
	for attempt := 1; ; attempt++ {
		tun, err := tunnel.Open(ctx, spec, port, "/offchat/"+id)
		if err == nil {
			// The page has no secret in it, so probing its address is harmless.
			say(stderr, "waiting until the tunnel address answers...")
			if err := tunnel.WaitReachable(ctx, tun.Base+"/approve", tunnelReachTimeout); err != nil {
				say(stderr, "%s; the link may need a minute before it opens", err)
			}
			return tun, nil
		}
		// Cloudflare's free quick tunnels often answer "429 Too Many Requests" for a minute.
		if !strings.Contains(err.Error(), "status 429") || attempt == tunnelAttempts {
			return nil, exitf(ExitFailure, "%w", err)
		}
		say(stderr, "the tunnel provider is busy (429); trying again in %s", tunnelRetryWait)
		select {
		case <-time.After(tunnelRetryWait):
		case <-ctx.Done():
			return nil, waitExit(ctx.Err())
		}
	}
}

const (
	tunnelAttempts  = 4
	tunnelRetryWait = 20 * time.Second
	// tunnelReachTimeout bounds the wait for a new tunnel address to start working.
	tunnelReachTimeout = 90 * time.Second
	// tunnelDrain is how long a tunnel stays up after the page's last response, so it reaches the device.
	tunnelDrain = 1500 * time.Millisecond
)

func portOf(base string) (int, error) {
	u, err := url.Parse(base)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Port())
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

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/get-offchat/offchat/internal/client"
	"github.com/get-offchat/offchat/internal/config"
)

const defaultServer = "http://127.0.0.1:8741"

// serverSettings resolves the server and token: flag, then OFFCHAT_SERVER / OFFCHAT_TOKEN, then the
// settings file, then the default.
func serverSettings(flag string) (url, token string, err error) {
	cfg, err := config.Load()
	if err != nil {
		return "", "", err
	}
	return firstNonEmpty(flag, os.Getenv("OFFCHAT_SERVER"), cfg.Server, defaultServer),
		firstNonEmpty(os.Getenv("OFFCHAT_TOKEN"), cfg.Token), nil
}

func newSetupCmd() *cobra.Command {
	var serverURL string
	var tokenStdin bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "connect to a self-hosted offchat server: save its URL and requester token after checking them",
		Long: `Save the requester URL and token of a self-hosted offchat server, after checking both against it.
The URL is the server's requester door (port 8741 by default), not the approval page. The token is in the
server's data directory (requester-token).`,
		Example: `  offchat setup                                                       # asks for both
  OFFCHAT_TOKEN=<token> offchat setup --server https://offchat.example.com # non-interactive`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load()
			if err != nil {
				return exitf(ExitFailure, "%w", err)
			}
			in := bufio.NewReader(os.Stdin)
			interactive := term.IsTerminal(int(os.Stdin.Fd()))
			url := firstNonEmpty(serverURL, os.Getenv("OFFCHAT_SERVER"))
			if url == "" && interactive {
				fmt.Fprintf(cmd.ErrOrStderr(), "Server URL [%s]: ", firstNonEmpty(cfg.Server, defaultServer))
				line, _ := in.ReadString('\n')
				url = strings.TrimSpace(line)
			}
			url = firstNonEmpty(url, cfg.Server, defaultServer)
			token := os.Getenv("OFFCHAT_TOKEN")
			switch {
			case token != "":
			case tokenStdin:
				line, _ := in.ReadString('\n')
				token = strings.TrimSpace(line)
			case interactive:
				fmt.Fprint(cmd.ErrOrStderr(), "Requester token (empty if the server has none): ")
				raw, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintln(cmd.ErrOrStderr())
				if err != nil {
					return exitf(ExitFailure, "%w", err)
				}
				token = strings.TrimSpace(string(raw))
			default:
				token = cfg.Token
			}

			stderr := stderrOf(cmd)
			secrets, err := client.New(url, token).ListSecrets(cmd.Context())
			var apiErr *client.APIError
			switch {
			case errors.As(err, &apiErr) && apiErr.Code == "vault_not_initialized":
				say(stderr, "connected to %s; its vault is not set up yet (open the approval page to set it up)", url)
			case err != nil:
				return exitf(ExitFailure, "not saved: %w", err)
			default:
				say(stderr, "connected to %s: %d secret(s)", url, len(secrets))
			}
			cfg.Server, cfg.Token = url, token
			path, err := config.Save(cfg)
			if err != nil {
				return exitf(ExitFailure, "%w", err)
			}
			say(stderr, "saved to %s", path)
			return nil
		},
	}
	cmd.Flags().StringVar(&serverURL, "server", "", "the server's requester URL [OFFCHAT_SERVER]")
	cmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read the requester token from standard input [or OFFCHAT_TOKEN]")
	return cmd
}

func newListCmd() *cobra.Command {
	var serverURL string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "list the secrets a self-hosted server's vault holds (names only, never values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, token, err := serverSettings(serverURL)
			if err != nil {
				return exitf(ExitFailure, "%w", err)
			}
			secrets, err := client.New(url, token).ListSecrets(cmd.Context())
			if err != nil {
				return exitf(ExitFailure, "%w", err)
			}
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(secrets)
			}
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tSITE\tACCOUNT")
			for _, s := range secrets {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", s.Name, s.Site, s.Account)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&serverURL, "server", "", "the server's requester URL [OFFCHAT_SERVER]")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

type runFlags struct {
	deliveryFlags
	serverURL string
	timeout   time.Duration
	keyBits   int
}

func newRunCmd() *cobra.Command {
	var f runFlags
	cmd := &cobra.Command{
		Use:   "run SECRET (-- COMMAND [ARG...] | -c 'SHELL COMMAND')",
		Short: "use a secret stored on a self-hosted server for one command, after a passkey approval",
		Long: `Request a secret stored in a self-hosted server's vault for one command, wait while it is approved
with a passkey, then run the command once with it ($OFFCHAT_SECRET, or its standard input with --stdin).`,
		Example: `  offchat run github --stdin -- gh auth login --with-token
  offchat run backup-token -c 'restic -r s3:example/backups backup /srv'`,
		Args: func(cmd *cobra.Command, args []string) error {
			if n := len(positional(cmd, args)); n != 1 {
				return fmt.Errorf("want SECRET before the command, got %d argument(s)", n)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			shown, argv, err := f.commandLine(cmd, args)
			if err != nil {
				return err
			}
			if f.keyBits != 2048 && f.keyBits != 3072 && f.keyBits != 4096 {
				return exitf(ExitUsage, "--key-bits must be 2048, 3072 or 4096")
			}
			name := positional(cmd, args)[0]
			secret, err := fromServer(cmd.Context(), stderrOf(cmd), f.serverURL, f.timeout, func(c *client.Client) (*client.Pending, error) {
				return c.Request(cmd.Context(), name, shown, f.keyBits)
			}, fmt.Sprintf("approve using %s for this command", name))
			if err != nil {
				return err
			}
			return deliver(cmd.Context(), stderrOf(cmd), f.options(argv, secret), "approved")
		},
	}
	f.register(cmd)
	cmd.Flags().StringVar(&f.serverURL, "server", "", "the server's requester URL [OFFCHAT_SERVER]")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 330*time.Second, "stop waiting for a decision after this long")
	cmd.Flags().IntVar(&f.keyBits, "key-bits", 3072, "size of the one-time RSA key (2048, 3072 or 4096)")
	return cmd
}

// fromServer creates a request with create, prints its link and waits for the secret.
func fromServer(ctx context.Context, stderr interface{ Write([]byte) (int, error) }, flag string, timeout time.Duration,
	create func(*client.Client) (*client.Pending, error), what string) ([]byte, error) {
	url, token, err := serverSettings(flag)
	if err != nil {
		return nil, exitf(ExitFailure, "%w", err)
	}
	p, err := create(client.New(url, token))
	if err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.Code == "command_not_allowed" {
			return nil, exitf(ExitDenied, "refused by the vault's allowed-commands list, without asking: %s", apiErr.Message)
		}
		return nil, exitf(ExitFailure, "%w", err)
	}
	say(stderr, "%s: %s", what, p.ApproveURL)
	say(stderr, "waiting (the link expires at %s)", p.ExpiresAt)
	secret, err := p.Wait(ctx, timeout)
	switch {
	case err == nil:
		return secret, nil
	case errors.Is(err, client.ErrDenied):
		return nil, &ExitError{Code: ExitDenied, Err: err}
	case errors.Is(err, client.ErrExpired), errors.Is(err, client.ErrTimeout):
		return nil, &ExitError{Code: ExitExpired, Err: err}
	case errors.Is(err, context.Canceled):
		return nil, &ExitError{Code: 130}
	default:
		return nil, exitf(ExitFailure, "%w", err)
	}
}

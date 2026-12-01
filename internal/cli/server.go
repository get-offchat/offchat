package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/get-offchat/offchat/internal/server"
)

func newServerCmd() *cobra.Command {
	cfg := server.Config{}
	var hosts string
	var noToken, dev bool
	cmd := &cobra.Command{
		Use:   "server",
		Short: "run a self-hosted offchat server: one HTTPS address for every question, and a vault",
		Long: `Run the self-hosted offchat server. People answer questions and approve stored secrets on one
fixed HTTPS address (its approver door, behind an HTTPS reverse proxy); offchat clients reach it on the
requester door with 'offchat setup'.

Every option can also come from the environment (in brackets), which suits containers.`,
		Example: `  offchat server --origin https://vault.example.com --data-dir /var/lib/offchat
  offchat server --dev        # http://localhost:8740, data in ./data, setup code printed`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg.RequesterAuth = !noToken && !strings.EqualFold(os.Getenv("OFFCHAT_REQUESTER_AUTH"), "off")
			cfg.RequesterToken = os.Getenv("OFFCHAT_REQUESTER_TOKEN")
			cfg.Storage = firstNonEmpty(cfg.Storage, os.Getenv("OFFCHAT_STORAGE"))
			for _, h := range strings.Split(firstNonEmpty(hosts, os.Getenv("OFFCHAT_REQUESTER_HOSTS")), ",") {
				if h = strings.TrimSpace(h); h != "" {
					cfg.RequesterHosts = append(cfg.RequesterHosts, h)
				}
			}
			cfg.Dev = dev
			if dev {
				cfg.Origin = firstNonEmpty(cfg.Origin, "http://localhost:8740")
				cfg.DataDir = firstNonEmpty(cfg.DataDir, "data")
			}
			if cfg.Origin == "" || cfg.DataDir == "" {
				return exitf(ExitUsage, "--origin and --data-dir are required (or --dev for local development)")
			}
			return runServer(cmd.Context(), cfg)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfg.Origin, "origin", os.Getenv("OFFCHAT_ORIGIN"), "where the approval page is served, e.g. https://vault.example.com [OFFCHAT_ORIGIN]")
	f.StringVar(&cfg.DataDir, "data-dir", os.Getenv("OFFCHAT_DATA_DIR"), "directory for the setup code and token, and the vault with file storage [OFFCHAT_DATA_DIR]")
	f.StringVar(&cfg.Storage, "storage", "", "file (default), postgresql://... or mongodb://... [OFFCHAT_STORAGE, preferred: keeps passwords out of ps]")
	f.StringVar(&hosts, "requester-hosts", "", "host names besides loopback that offchat clients use, comma-separated [OFFCHAT_REQUESTER_HOSTS]")
	f.BoolVar(&noToken, "no-requester-token", false, "let clients call without the requester token [OFFCHAT_REQUESTER_AUTH=off]")
	f.StringVar(&cfg.Bind, "bind", firstNonEmpty(os.Getenv("OFFCHAT_BIND"), "127.0.0.1"), "address of both doors (0.0.0.0 only inside a container) [OFFCHAT_BIND]")
	f.IntVar(&cfg.ApproverPort, "approver-port", 8740, "port of the approver door (approval page)")
	f.IntVar(&cfg.RequesterPort, "requester-port", 8741, "port of the requester door (offchat clients)")
	f.BoolVar(&dev, "dev", false, "development: origin http://localhost:8740, data in ./data, print the setup code and token")
	cmd.AddCommand(newServerShowCmd())
	return cmd
}

// newServerShowCmd prints the setup code and the requester token from the data directory, for images
// without a shell: docker compose exec offchat offchat server show
func newServerShowCmd() *cobra.Command {
	var dataDir string
	cmd := &cobra.Command{
		Use:   "show",
		Short: "print the one-time setup code (until setup) and the requester token from the data directory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dataDir == "" {
				return exitf(ExitUsage, "--data-dir is required [OFFCHAT_DATA_DIR]")
			}
			out := cmd.OutOrStdout()
			code, err := os.ReadFile(filepath.Join(dataDir, "setup-code")) //nolint:gosec // the operator's data directory
			switch {
			case err == nil:
				fmt.Fprintf(out, "setup code:      %s\n", strings.TrimSpace(string(code)))
			case errors.Is(err, os.ErrNotExist):
				fmt.Fprintln(out, "setup code:      none (the vault is set up, or the server has not started yet)")
			default:
				return exitf(ExitFailure, "%w", err)
			}
			token, err := os.ReadFile(filepath.Join(dataDir, "requester-token")) //nolint:gosec // the operator's data directory
			switch {
			case err == nil:
				fmt.Fprintf(out, "requester token: %s\n", strings.TrimSpace(string(token)))
			case errors.Is(err, os.ErrNotExist):
				fmt.Fprintln(out, "requester token: none in the data directory (configured, or turned off)")
			default:
				return exitf(ExitFailure, "%w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", os.Getenv("OFFCHAT_DATA_DIR"), "the server's data directory [OFFCHAT_DATA_DIR]")
	return cmd
}

func runServer(ctx context.Context, cfg server.Config) error {
	cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := server.New(ctx, cfg)
	if err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	if err := app.Start(ctx); err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	if err := app.Announce(ctx); err != nil {
		_ = app.Shutdown(context.WithoutCancel(ctx))
		return exitf(ExitFailure, "%w", err)
	}
	<-ctx.Done()
	cfg.Logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := app.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return exitf(ExitFailure, "%w", err)
	}
	return nil
}

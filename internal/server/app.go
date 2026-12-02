// Package server is the self-hosted offchat server: an inbox for questions and secret requests that is
// always at the same HTTPS address, and a vault of secrets that are released with a passkey approval.
//
// It listens on two doors. The approver door serves the approval page and its API and belongs behind an
// HTTPS reverse proxy; the requester door serves the requester API to offchat clients.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/get-offchat/offchat/internal/fsutil"
	"github.com/get-offchat/offchat/internal/protocol"
	"github.com/get-offchat/offchat/internal/store"
)

// minTokenLength is the shortest requester token accepted from the configuration.
const minTokenLength = 32

// Config configures a server. See `offchat server --help`.
type Config struct {
	Origin         string   // where the approval page is served, e.g. https://vault.example.com
	DataDir        string   // setup code, requester token, and the vault with file storage
	Storage        string   // "", "file", postgresql://... or mongodb://...
	RequesterHosts []string // host names besides loopback that requesters use
	Bind           string
	ApproverPort   int
	RequesterPort  int
	RequesterAuth  bool   // require the requester token (default true)
	RequesterToken string // a fixed token; empty means generated into the data directory
	Dev            bool   // print the setup code and token
	Logger         *slog.Logger

	// RPID is derived from Origin by Normalize.
	RPID string
}

// Normalize checks the origin and fills RPID, the way browsers see the page.
func (c *Config) Normalize() error {
	u, err := url.Parse(c.Origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("origin must look like https://host[:port], got %q", c.Origin)
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && host != "localhost" {
		return errors.New("an http origin is only allowed for localhost: WebAuthn needs a secure context")
	}
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	c.RPID = host
	c.Origin = u.Scheme + "://" + host
	if strings.Contains(host, ":") {
		c.Origin = u.Scheme + "://[" + host + "]"
	}
	if port != "" {
		c.Origin += ":" + port
	}
	for i, h := range c.RequesterHosts {
		c.RequesterHosts[i] = hostName(strings.TrimSpace(h))
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return nil
}

// App is a running server.
type App struct {
	cfg    Config
	now    func() time.Time
	vault  *vault
	queue  *queue
	nonces *nonces
	audit  *auditLog
	token  string // empty when requester authentication is off

	storeVault store.Vault
	storeAudit store.Audit
	servers    []*http.Server
	listeners  []net.Listener
}

// New opens the storage and checks that the vault belongs to this origin.
func New(ctx context.Context, cfg Config) (*App, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil { //nolint:gosec // G302: a directory needs the x bit
		return nil, err
	}
	sv, sa, err := store.Open(ctx, cfg.Storage, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, now: time.Now, storeVault: sv, storeAudit: sa}
	a.audit = &auditLog{sink: sa, log: cfg.Logger}
	if a.vault, err = openVault(ctx, sv, cfg.RPID, filepath.Join(cfg.DataDir, "setup-code")); err != nil {
		_ = a.closeStores()
		return nil, err
	}
	if a.token, err = loadRequesterToken(cfg); err != nil {
		_ = a.closeStores()
		return nil, err
	}
	a.queue = newQueue(a.audit, func() time.Time { return a.now() })
	a.nonces = newNonces(func() time.Time { return a.now() })
	return a, nil
}

// loadRequesterToken returns the token requesters must send ("" when authentication is off). A configured
// token wins; otherwise one is generated on first start into the data directory (mode 0600).
func loadRequesterToken(cfg Config) (string, error) {
	if !cfg.RequesterAuth {
		return "", nil
	}
	if cfg.RequesterToken != "" {
		if len(cfg.RequesterToken) < minTokenLength {
			return "", fmt.Errorf("the requester token must be at least %d characters", minTokenLength)
		}
		return cfg.RequesterToken, nil
	}
	path := filepath.Join(cfg.DataDir, "requester-token")
	if raw, err := os.ReadFile(path); err == nil { //nolint:gosec // our own data directory
		return strings.TrimSpace(string(raw)), nil
	}
	token := "offr_" + protocol.B64(protocol.RandomBytes(32))
	return token, fsutil.WriteFileAtomic(path, []byte(token+"\n"))
}

// Start listens on both doors and serves in the background until Shutdown.
func (a *App) Start(ctx context.Context) error {
	for _, door := range []struct {
		port    int
		handler http.Handler
	}{{a.cfg.ApproverPort, a.approverHandler()}, {a.cfg.RequesterPort, a.requesterHandler()}} {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(a.cfg.Bind, strconv.Itoa(door.port)))
		if err != nil {
			_ = a.Shutdown(ctx)
			return err
		}
		srv := &http.Server{
			Handler:           door.handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      (maxWaitSeconds + 30) * time.Second, // long polls wait up to 30 s
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    32 << 10,
			ErrorLog:          slog.NewLogLogger(a.cfg.Logger.Handler(), slog.LevelWarn),
		}
		a.listeners = append(a.listeners, ln)
		a.servers = append(a.servers, srv)
		go func() { _ = srv.Serve(ln) }()
	}
	return nil
}

// Ports are the approver and requester ports actually in use.
func (a *App) Ports() (approver, requester int) {
	return a.listeners[0].Addr().(*net.TCPAddr).Port, a.listeners[1].Addr().(*net.TCPAddr).Port
}

// RequesterToken is the token requesters must send ("" when authentication is off).
func (a *App) RequesterToken() string { return a.token }

// SetupCode returns the one-time setup code while the vault does not exist yet (creating it), else "".
func (a *App) SetupCode(ctx context.Context) (string, error) { return a.vault.ensureSetupCode(ctx) }

// Shutdown stops both doors and closes the storage.
func (a *App) Shutdown(ctx context.Context) error {
	var errs []error
	for _, srv := range a.servers {
		errs = append(errs, srv.Shutdown(ctx))
	}
	errs = append(errs, a.closeStores())
	return errors.Join(errs...)
}

func (a *App) closeStores() error {
	return errors.Join(a.storeVault.Close(), a.storeAudit.Close())
}

// Announce logs where the server listens, and the setup code or token files to read.
func (a *App) Announce(ctx context.Context) error {
	log := a.cfg.Logger
	approver, requester := a.Ports()
	log.Info("offchat server", "rp_id", a.cfg.RPID, "origin", a.cfg.Origin, "storage", store.Backend(a.cfg.Storage))
	log.Info("approver door (put it behind an HTTPS reverse proxy)", "address", net.JoinHostPort(a.cfg.Bind, strconv.Itoa(approver)))
	hosts := strings.Join(a.cfg.RequesterHosts, ", ")
	if hosts == "" {
		hosts = "loopback only"
	}
	log.Info("requester door", "address", net.JoinHostPort(a.cfg.Bind, strconv.Itoa(requester)), "accepted_hosts", hosts)
	switch {
	case a.token == "":
		log.Warn("requester token disabled: anyone who can reach the requester door can create requests")
	case a.cfg.RequesterToken != "":
		log.Info("requester token: taken from the configuration")
	default:
		log.Info("requester token", "file", filepath.Join(a.cfg.DataDir, "requester-token"))
		if a.cfg.Dev {
			log.Info("[dev] requester token", "token", a.token)
		}
	}
	code, err := a.SetupCode(ctx)
	if err != nil {
		return err
	}
	if code != "" {
		log.Info("no vault yet", "setup_code_file", filepath.Join(a.cfg.DataDir, "setup-code"))
		if a.cfg.Dev {
			log.Info("[dev] setup code", "code", code)
		}
	}
	doc, err := a.vault.snapshot(ctx)
	if err != nil {
		return err
	}
	a.audit.record(ctx, "server_started", fields{"rp_id": a.cfg.RPID, "origin": a.cfg.Origin, "initialized": doc != nil})
	return nil
}

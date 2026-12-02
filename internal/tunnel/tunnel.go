// Package tunnel makes the local answer page reachable from another device: through a provider built in
// (cloudflare, tailscale, tailscale-funnel) or one the user defines with commands.
package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/get-offchat/offchat/internal/protocol"
)

// startTimeout bounds how long a provider may take to report its address.
const startTimeout = 60 * time.Second

// Spec defines a provider with commands. In Start and Stop, {port} is the local port of the answer
// page and {path} a path unique to the request (for providers that mount several services on one
// host name); both are substituted shell-quoted. URL says where the public address comes from:
//
//	"regex:<expr>"  the first match of <expr> in the output of Start (for a process that keeps running)
//	"cmd:<command>" the trimmed output of <command>, run after Start returned (for --bg style commands)
//	"fixed:<url>"   always <url>
//	"tailscale:"    https://<this machine's MagicDNS name>, from `tailscale status --json`
//
// The page is then at <address><path>/approve.
type Spec struct {
	Start string `toml:"start"`
	URL   string `toml:"url"`
	Stop  string `toml:"stop"`
	// Mounted is true when the provider serves the page under {path} (tailscale --set-path); false
	// when the address belongs to this request alone (a cloudflare quick tunnel).
	Mounted bool `toml:"mounted"`
}

// Builtin providers. They are Specs too, so a user-defined provider can do anything they do.
var Builtin = map[string]Spec{
	"cloudflare": {
		Start: "cloudflared tunnel --no-autoupdate --url http://127.0.0.1:{port}",
		URL:   `regex:https://[a-z0-9-]+\.trycloudflare\.com`,
	},
	"tailscale": {
		Start:   "tailscale serve --bg --https=443 --set-path={path} http://127.0.0.1:{port}",
		URL:     "tailscale:",
		Stop:    "tailscale serve --https=443 --set-path={path} off",
		Mounted: true,
	},
	"tailscale-funnel": {
		Start:   "tailscale funnel --bg --https=443 --set-path={path} http://127.0.0.1:{port}",
		URL:     "tailscale:",
		Stop:    "tailscale funnel --https=443 --set-path={path} off",
		Mounted: true,
	},
}

// Tunnel is an open tunnel. Close it when the question is over.
type Tunnel struct {
	// Base is the public URL under which the answer page is served (with the mount path, if any).
	Base string

	spec Spec
	vars map[string]string
	proc *exec.Cmd
}

// Open starts spec for a local answer page on port. path is unique to the request.
func Open(ctx context.Context, spec Spec, port int, path string) (*Tunnel, error) {
	t := &Tunnel{spec: spec, vars: map[string]string{"port": strconv.Itoa(port), "path": path}}
	startCtx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()

	kind, arg, _ := strings.Cut(spec.URL, ":")
	var address string
	var err error
	switch kind {
	case "regex":
		address, err = t.startAndWatch(ctx, startCtx, arg)
	case "cmd", "fixed", "tailscale":
		if out, runErr := shell(startCtx, t.expand(spec.Start)).CombinedOutput(); runErr != nil {
			return nil, fmt.Errorf("tunnel start failed: %w: %s", runErr, lastLines(string(out)))
		}
		switch kind {
		case "fixed":
			address = arg
		case "tailscale":
			address, err = addressFrom(startCtx, "tailscale status --json", tailscaleAddress)
		default:
			address, err = addressFrom(startCtx, arg, urlAddress)
		}
	default:
		return nil, fmt.Errorf("tunnel url must start with regex:, cmd:, fixed: or tailscale:, got %q", spec.URL)
	}
	if err != nil {
		_ = t.Close(ctx)
		return nil, err
	}
	t.Base = strings.TrimRight(address, "/")
	if spec.Mounted {
		t.Base += path
	}
	return t, nil
}

// startAndWatch runs Start as a long-lived process and returns the first match of expr in its output.
func (t *Tunnel) startAndWatch(ctx, startCtx context.Context, expr string) (string, error) {
	re, err := regexp.Compile(expr)
	if err != nil {
		return "", fmt.Errorf("tunnel url regex: %w", err)
	}
	// The process outlives Open, so it is bound to ctx (the whole question), not to startCtx.
	t.proc = shell(ctx, t.expand(t.spec.Start))
	r, w := io.Pipe()
	t.proc.Stdout, t.proc.Stderr = w, w
	if err := t.proc.Start(); err != nil {
		return "", fmt.Errorf("cannot start the tunnel: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = t.proc.Wait(); _ = w.Close(); close(exited) }()

	found := make(chan string, 1)
	scanned := make(chan struct{}) // closed once the output up to the match or the end is read
	var mu sync.Mutex
	var output strings.Builder
	go func() {
		defer func() { _, _ = io.Copy(io.Discard, r) }() // keep draining so the provider never blocks
		defer close(scanned)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			if m := re.FindString(line); m != "" {
				found <- m
				break
			}
			mu.Lock()
			output.WriteString(line + "\n")
			mu.Unlock()
		}
	}()
	select {
	case address := <-found:
		return address, nil
	case <-exited:
		<-scanned // the pipe is closed, so this is quick: read its last lines for the error
		select {
		case address := <-found:
			return address, nil
		default:
		}
	case <-startCtx.Done():
	}
	mu.Lock()
	defer mu.Unlock()
	return "", fmt.Errorf("the tunnel did not report its address: %s", lastLines(output.String()))
}

// addressFrom runs command and reads the address from its output with parse.
func addressFrom(ctx context.Context, command string, parse func([]byte) (string, error)) (string, error) {
	out, err := shell(ctx, command).Output()
	if err != nil {
		return "", fmt.Errorf("cannot get the tunnel address: %w", err)
	}
	return parse(out)
}

// urlAddress takes the trimmed output as the address.
func urlAddress(out []byte) (string, error) {
	address := strings.TrimSpace(string(out))
	if !strings.HasPrefix(address, "https://") && !strings.HasPrefix(address, "http://") {
		return "", fmt.Errorf("the tunnel address is not a URL: %q", address)
	}
	return address, nil
}

// Close stops the provider: the long-lived process, then the Stop command. It runs even if ctx is
// already cancelled (an interrupted question still has to remove its tailscale mapping).
func (t *Tunnel) Close(ctx context.Context) error {
	var errs []error
	if t.proc != nil && t.proc.Process != nil {
		_ = t.proc.Process.Kill()
	}
	if t.spec.Stop != "" {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if out, err := shell(ctx, t.expand(t.spec.Stop)).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("tunnel stop failed: %w: %s", err, lastLines(string(out))))
		}
	}
	return errors.Join(errs...)
}

func (t *Tunnel) expand(template string) string {
	for k, v := range t.vars {
		template = strings.ReplaceAll(template, "{"+k+"}", protocol.ShellQuote(v))
	}
	return template
}

func shell(ctx context.Context, command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd", "/c", command) //nolint:gosec // the user's own tunnel command
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", command) //nolint:gosec // the user's own tunnel command
}

func lastLines(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-5):], " | ")
}

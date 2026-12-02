package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/get-offchat/offchat/internal/tunnel"
)

func TestSaveLoadAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.toml")
	t.Setenv("OFFCHAT_CONFIG", path)
	c, err := Load()
	if err != nil || c.Server != "" {
		t.Fatalf("missing file: %+v %v", c, err)
	}
	c = Config{Tunnel: "ngrok", Server: "https://vault.example", Token: "offr_x",
		Tunnels: map[string]tunnel.Spec{"ngrok": {Start: "ngrok http {port}", URL: `regex:https://\S+`}}}
	if got, err := Save(c); err != nil || got != path {
		t.Fatalf("Save: %q %v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600: the file holds the requester token", info.Mode().Perm())
		}
	}
	back, err := Load()
	if err != nil || back.Server != c.Server || back.Tunnels["ngrok"].Start != "ngrok http {port}" {
		t.Errorf("round trip: %+v %v", back, err)
	}
}

func TestTunnelSpec(t *testing.T) {
	c := Config{Tunnels: map[string]tunnel.Spec{"mine": {Start: "x", URL: "fixed:https://x"}}}
	if _, name, err := c.TunnelSpec(""); err != nil || name != "cloudflare" {
		t.Errorf("default: %q %v", name, err)
	}
	c.Tunnel = "tailscale"
	if s, name, err := c.TunnelSpec(""); err != nil || name != "tailscale" || !s.Mounted {
		t.Errorf("configured default: %q %+v %v", name, s, err)
	}
	if s, _, err := c.TunnelSpec("mine"); err != nil || s.Start != "x" {
		t.Errorf("user-defined: %+v %v", s, err)
	}
	if _, _, err := c.TunnelSpec("nope"); err == nil {
		t.Error("unknown names must fail")
	}
}

func TestEffective(t *testing.T) {
	t.Setenv("OFFCHAT_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	if _, err := Save(Config{Server: "https://file.example", Tunnel: "tailscale"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OFFCHAT_SERVER", "https://env.example")
	t.Setenv("OFFCHAT_TUNNEL", "")
	c, err := Effective()
	if err != nil || c.Server != "https://env.example" || c.Tunnel != "tailscale" {
		t.Errorf("the environment wins only where it is set: %+v %v", c, err)
	}
}

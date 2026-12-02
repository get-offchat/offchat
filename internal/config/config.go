// Package config reads and writes offchat's settings file:
// $XDG_CONFIG_HOME/offchat/config.toml (usually ~/.config/offchat/config.toml),
// %APPDATA%\offchat\config.toml on Windows, or the path in $OFFCHAT_CONFIG.
//
// Precedence everywhere: command-line flag, then environment variable, then this file, then the default.
package config

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/pelletier/go-toml/v2"

	"github.com/get-offchat/offchat/internal/fsutil"
	"github.com/get-offchat/offchat/internal/tunnel"
)

// Config is the settings file. It may hold the requester token, so it is written with mode 0600.
type Config struct {
	// Tunnel is the provider that a bare --tunnel uses (default "cloudflare").
	Tunnel string `toml:"tunnel,omitempty"`
	// Tunnels are user-defined providers, by name.
	Tunnels map[string]tunnel.Spec `toml:"tunnels,omitempty"`
	// Askpass says where `offchat askpass` asks: "local" (default), "tunnel" or "server".
	Askpass string `toml:"askpass,omitempty"`
	// Server is a self-hosted offchat server's requester URL, and Token its requester token.
	Server string `toml:"server,omitempty"`
	Token  string `toml:"token,omitempty"`
}

// Path is where the settings file lives.
func Path() (string, error) {
	if p := os.Getenv("OFFCHAT_CONFIG"); p != "" {
		return p, nil
	}
	if runtime.GOOS == "windows" {
		if d := os.Getenv("APPDATA"); d != "" {
			return filepath.Join(d, "offchat", "config.toml"), nil
		}
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "offchat", "config.toml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "offchat", "config.toml"), nil
}

// Load reads the settings file; a missing file is an empty Config.
func Load() (Config, error) {
	var c Config
	p, err := Path()
	if err != nil {
		return c, err
	}
	raw, err := os.ReadFile(p) //nolint:gosec // the user's own settings file
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := toml.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("%s: %w", p, err)
	}
	return c, nil
}

// Effective is the settings file with the environment on top: OFFCHAT_SERVER, OFFCHAT_TOKEN,
// OFFCHAT_TUNNEL and OFFCHAT_ASKPASS win over the file. Use Load to change and Save the file itself.
func Effective() (Config, error) {
	c, err := Load()
	c.Server = cmp.Or(os.Getenv("OFFCHAT_SERVER"), c.Server)
	c.Token = cmp.Or(os.Getenv("OFFCHAT_TOKEN"), c.Token)
	c.Tunnel = cmp.Or(os.Getenv("OFFCHAT_TUNNEL"), c.Tunnel)
	c.Askpass = cmp.Or(os.Getenv("OFFCHAT_ASKPASS"), c.Askpass)
	return c, err
}

// Save writes c atomically with mode 0600 in a 0700 directory, and returns the path.
func Save(c Config) (string, error) {
	p, err := Path()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	raw, err := toml.Marshal(c)
	if err != nil {
		return "", err
	}
	return p, fsutil.WriteFileAtomic(p, raw)
}

// TunnelSpec resolves a provider name ("" means the configured default, then "cloudflare").
// User-defined providers may override built-in names.
func (c Config) TunnelSpec(name string) (tunnel.Spec, string, error) {
	if name == "" {
		name = cmp.Or(c.Tunnel, "cloudflare")
	}
	if s, ok := c.Tunnels[name]; ok {
		return s, name, nil
	}
	if s, ok := tunnel.Builtin[name]; ok {
		return s, name, nil
	}
	return tunnel.Spec{}, name, fmt.Errorf("unknown tunnel %q (known: %v)", name, c.tunnelNames())
}

func (c Config) tunnelNames() []string {
	var names []string
	for n := range tunnel.Builtin {
		names = append(names, n)
	}
	for n := range c.Tunnels {
		if _, builtin := tunnel.Builtin[n]; !builtin {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

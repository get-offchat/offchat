//go:build unix

package tunnel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRegexProviderKeepsRunningUntilClose(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "stopped")
	spec := Spec{
		Start: `echo "starting on {port}"; echo "ready at https://abc-def.example.net"; sleep 30`,
		URL:   `regex:https://[a-z-]+\.example\.net`,
		Stop:  "echo {path} > " + marker,
	}
	tun, err := Open(t.Context(), spec, 4321, "/offchat/x y")
	if err != nil {
		t.Fatal(err)
	}
	if tun.Base != "https://abc-def.example.net" {
		t.Errorf("Base = %q", tun.Base)
	}
	if err := tun.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(marker)
	if err != nil || strings.TrimSpace(string(got)) != "/offchat/x y" {
		t.Errorf("stop command saw %q (%v); {path} must be substituted shell-quoted", got, err)
	}
}

func TestCommandAndFixedAddresses(t *testing.T) {
	tun, err := Open(t.Context(), Spec{Start: "true", URL: "cmd:echo https://host.example/", Mounted: true}, 1, "/offchat/id")
	if err != nil {
		t.Fatal(err)
	}
	if tun.Base != "https://host.example/offchat/id" {
		t.Errorf("Base = %q", tun.Base)
	}
	tun, err = Open(t.Context(), Spec{Start: "true", URL: "fixed:https://fixed.example"}, 1, "/p")
	if err != nil || tun.Base != "https://fixed.example" {
		t.Errorf("fixed: %q %v", tun.Base, err)
	}
}

func TestFailuresSayWhy(t *testing.T) {
	start := time.Now()
	_, err := Open(t.Context(), Spec{Start: `echo "failed with status 429"; exit 1`, URL: `regex:https://\S+`}, 1, "/p")
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("err = %v; the provider's own message must be shown", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("a provider that exited must not be waited for")
	}
	if _, err := Open(t.Context(), Spec{Start: "exit 3", URL: "cmd:echo https://x"}, 1, "/p"); err == nil {
		t.Error("a failing start command must fail")
	}
	if _, err := Open(t.Context(), Spec{Start: "true", URL: "cmd:echo not-a-url"}, 1, "/p"); err == nil {
		t.Error("an address that is not a URL must fail")
	}
	if _, err := Open(t.Context(), Spec{Start: "true", URL: "nonsense"}, 1, "/p"); err == nil {
		t.Error("an unknown url kind must fail")
	}
}

func TestTailscaleAddress(t *testing.T) {
	got, err := tailscaleAddress([]byte(`{"BackendState":"Running","Self":{"DNSName":"laptop.tail1234.ts.net."}}`))
	if err != nil || got != "https://laptop.tail1234.ts.net" {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := tailscaleAddress([]byte(`{"BackendState":"Stopped","Self":{"DNSName":"x."}}`)); err == nil {
		t.Error("a stopped tailscale must fail")
	}
	if _, err := tailscaleAddress([]byte(`{"BackendState":"Running","Self":{}}`)); err == nil {
		t.Error("no DNS name must fail")
	}
}

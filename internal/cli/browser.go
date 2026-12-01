package cli

import (
	"context"
	"os"
	"os/exec"
	"runtime"
)

// openBrowser opens url in the default browser, best effort: offchat has already printed the link.
func openBrowser(ctx context.Context, url string) {
	var name string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		name, args = "open", []string{url}
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return // no desktop session, e.g. over ssh
		}
		name, args = "xdg-open", []string{url}
	}
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed program, our own loopback URL
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

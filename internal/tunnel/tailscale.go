package tunnel

import (
	"encoding/json"
	"errors"
	"strings"
)

// tailscaleAddress reads https://<this machine's MagicDNS name> from `tailscale status --json`.
// Serving over HTTPS needs MagicDNS and HTTPS certificates enabled for the tailnet.
func tailscaleAddress(statusJSON []byte) (string, error) {
	var status struct {
		BackendState string
		Self         struct{ DNSName string }
	}
	if err := json.Unmarshal(statusJSON, &status); err != nil {
		return "", err
	}
	if status.BackendState != "" && status.BackendState != "Running" {
		return "", errors.New("tailscale is not running (state " + status.BackendState + ")")
	}
	name := strings.TrimSuffix(status.Self.DNSName, ".")
	if name == "" {
		return "", errors.New("tailscale reports no DNS name for this machine; enable MagicDNS for the tailnet")
	}
	return "https://" + name, nil
}

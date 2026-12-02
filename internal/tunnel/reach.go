package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// probeInterval is how often WaitReachable tries the address.
const probeInterval = 2 * time.Second

// publicDNS answers the reachability probe's lookups. A provider's new host name takes a while to
// appear in DNS; asking the system resolver before then would make this computer cache "no such host"
// for the name, and the link would not open here for minutes after it works everywhere else.
const publicDNS = "1.1.1.1:53"

// WaitReachable polls url until it answers 200, so a link is shown only once it opens: providers print
// their address before their edge connection and DNS name exist (a cloudflare quick tunnel answers 530
// or does not resolve for up to a minute).
func WaitReachable(ctx context.Context, url string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = probeDial
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	var last error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("HTTP %d", res.StatusCode)
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("the tunnel address does not answer yet: %w", last)
		case <-time.After(probeInterval):
		}
	}
}

// probeDial resolves through publicDNS, and through the system resolver only when publicDNS cannot be
// reached (a network that blocks outside DNS).
func probeDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips := []string{host}
	if net.ParseIP(host) == nil {
		if ips, err = lookup(ctx, host); err != nil {
			return nil, err
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, net.JoinHostPort(ips[0], port))
}

func lookup(ctx context.Context, host string) ([]string, error) {
	public := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, publicDNS)
	}}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := public.LookupHost(lctx, host)
	var dnsErr *net.DNSError
	if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		return ips, err
	}
	return net.DefaultResolver.LookupHost(ctx, host)
}

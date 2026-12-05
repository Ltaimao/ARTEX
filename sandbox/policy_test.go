package sandbox

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
)

// TestDomainAllowedWildcard covers the operator-approved "*" scope marker:
// a scope entry of exactly "*" allows any (public) domain, while literal-IP
// targets and domains resolving only to private/IMDS/IPv6 addresses stay
// denied (SSRF protection is unchanged).
func TestDomainAllowedWildcard(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress-wildcard.jsonl")
	var stdoutBuf bytes.Buffer
	logger := NewEgressLogger("task-7", logFile, &stdoutBuf)
	defer logger.Close()

	pol, err := NewEgressPolicy("task-7", []string{"*"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Domains) != 1 || pol.Domains[0] != "*" {
		t.Fatalf("NewEgressPolicy(%q).Domains = %v, want [\"*\"]", "*", pol.Domains)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "www.google.com":
			return []netip.Addr{netip.MustParseAddr("142.250.72.4")}, nil
		case "web.archive.org":
			return []netip.Addr{netip.MustParseAddr("207.241.224.2")}, nil
		case "apihub-ai.shop":
			return []netip.Addr{netip.MustParseAddr("15.204.109.56")}, nil
		case "rebind.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "ipv6.example":
			return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	// Any public domain is allowed.
	for _, h := range []string{"www.google.com", "web.archive.org", "apihub-ai.shop", "example.com"} {
		if !pol.domainAllowed(h) {
			t.Errorf("domainAllowed(%q) = false, want true (wildcard scope)", h)
		}
	}
	// CheckURL allows public HTTPS targets (including a .gov host: the egress
	// layer never enforced asset-interception rules; those live in the
	// target/asset gate).
	for _, u := range []string{
		"https://www.google.com/search?q=site%3Aapihub-ai.shop",
		"https://web.archive.org/cdx/search/cdx?url=apihub-ai.shop",
		"https://apihub-ai.shop/",
		"https://www.usa.gov/",
	} {
		if err := pol.CheckURL(context.Background(), u); err != nil {
			t.Errorf("CheckURL(%q) = %v, want nil (wildcard scope)", u, err)
		}
	}
	// ResolveAndCheck pins a public IP for a wildcard-allowed domain.
	if ip, err := pol.ResolveAndCheck(context.Background(), "www.google.com"); err != nil || ip.String() != "142.250.72.4" {
		t.Errorf("ResolveAndCheck(www.google.com) = %v %v, want 142.250.72.4", ip, err)
	}
	// SSRF protection is unchanged: literal IPs, IMDS rebinding and
	// IPv6-only resolutions are still denied.
	for _, h := range []string{
		"169.254.169.254",
		"127.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"rebind.example",
		"ipv6.example",
	} {
		if _, err := pol.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("ResolveAndCheck(%q) unexpectedly allowed (wildcard scope must not open IP/private targets)", h)
		}
	}
	if err := pol.CheckURL(context.Background(), "https://169.254.169.254/latest/meta-data/"); err == nil {
		t.Errorf("CheckURL(https://169.254.169.254/...) unexpectedly allowed")
	}
	// A policy without "*" keeps the old behaviour (no wildcard).
	strict, err := NewEgressPolicy("task-7", []string{"apihub-ai.shop"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	if strict.domainAllowed("www.google.com") {
		t.Errorf("domainAllowed(www.google.com) = true without wildcard, want false")
	}
	if !strict.domainAllowed("apihub-ai.shop") {
		t.Errorf("domainAllowed(apihub-ai.shop) = false, want true")
	}
}

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestProxyCACertBind covers the recording-proxy CA cert mount that lets the
// worker verify HTTPS through the MITM proxy. Regression test: before the
// fix the worker container had no /app mount at all, so the injected
// CURL_CA_BUNDLE pointed at a nonexistent path and every TLS request failed
// with curl exit 77.
func TestProxyCACertBind(t *testing.T) {
	ctx := context.Background()
	hostData := t.TempDir()
	hostTasks := filepath.Join(hostData, "tasks")
	hostCert := filepath.Join(hostData, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	if err := os.MkdirAll(filepath.Dir(hostCert), 0o755); err != nil {
		t.Fatalf("mkdir host _ca: %v", err)
	}
	if err := os.WriteFile(hostCert, []byte("dummy cert"), 0o644); err != nil {
		t.Fatalf("write host cert: %v", err)
	}
	be := NewDockerBackend(DockerConfig{
		WorkspaceRoot:     "/app/data/tasks",
		HostWorkspaceRoot: hostTasks,
	})

	caCert := "/app/data/traffic/_ca/mitmproxy-ca-cert.pem"

	t.Run("mounts single cert file read-only", func(t *testing.T) {
		got, ok := be.proxyCACertBind(ctx, caCert)
		if !ok {
			t.Fatalf("expected bind, got none")
		}
		want := hostCert + ":" + caCert + ":ro"
		if got != want {
			t.Fatalf("bind = %q, want %q", got, want)
		}
	})

	t.Run("empty CA mounts nothing", func(t *testing.T) {
		if _, ok := be.proxyCACertBind(ctx, ""); ok {
			t.Fatalf("empty caCert must not mount")
		}
	})

	t.Run("unexpected path is refused", func(t *testing.T) {
		for _, p := range []string{
			"/etc/ssl/certs/ca-certificates.crt",
			"/app/data/traffic/_ca/other.pem",
			"/app/data/traffic/_ca/mitmproxy-ca.pem",
		} {
			if _, ok := be.proxyCACertBind(ctx, p); ok {
				t.Fatalf("path %q must be refused", p)
			}
		}
	})

	t.Run("missing host file mounts nothing", func(t *testing.T) {
		if err := os.Remove(hostCert); err != nil {
			t.Fatalf("remove host cert: %v", err)
		}
		if _, ok := be.proxyCACertBind(ctx, caCert); ok {
			t.Fatalf("missing host cert must not mount")
		}
	})
}

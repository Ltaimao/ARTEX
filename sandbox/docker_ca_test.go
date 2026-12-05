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
	// WorkspaceRoot is the panel-side tasks dir; the CA cert lives at
	// <parent>/traffic/_ca/mitmproxy-ca-cert.pem, which the runner sees
	// through its own read-only mount of the single file (see the
	// artex-runner volumes in docker-compose.yml). The test reproduces
	// that layout under temp dirs.
	wsData := t.TempDir()
	wsRoot := filepath.Join(wsData, "tasks")
	destCert := filepath.Join(wsData, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	if err := os.MkdirAll(filepath.Dir(destCert), 0o755); err != nil {
		t.Fatalf("mkdir dest _ca: %v", err)
	}
	if err := os.WriteFile(destCert, []byte("dummy cert"), 0o644); err != nil {
		t.Fatalf("write dest cert: %v", err)
	}
	hostData := t.TempDir()
	hostTasks := filepath.Join(hostData, "tasks")
	hostCert := filepath.Join(hostData, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	be := NewDockerBackend(DockerConfig{
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: hostTasks,
	})

	caCert := destCert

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
			filepath.Join(wsData, "traffic", "_ca", "other.pem"),
			filepath.Join(wsData, "traffic", "_ca", "mitmproxy-ca.pem"),
		} {
			if _, ok := be.proxyCACertBind(ctx, p); ok {
				t.Fatalf("path %q must be refused", p)
			}
		}
	})

	t.Run("missing file mounts nothing", func(t *testing.T) {
		if err := os.Remove(destCert); err != nil {
			t.Fatalf("remove dest cert: %v", err)
		}
		if _, ok := be.proxyCACertBind(ctx, caCert); ok {
			t.Fatalf("missing cert must not mount")
		}
	})
}

// TestPanelPathBind covers the second worker mount that exposes the task's
// own directory at its panel path (/app/data/tasks/<id>) alongside
// /workspace. Regression test: before the fix the worker container had no
// /app/data/tasks at all, so any verification or copy step that used the
// panel path failed with FileNotFoundError (task 6 #61, task 8 #96).
func TestPanelPathBind(t *testing.T) {
	ctx := context.Background()
	wsData := t.TempDir()
	wsRoot := filepath.Join(wsData, "tasks")
	hostData := t.TempDir()
	hostTasks := filepath.Join(hostData, "tasks")
	be := NewDockerBackend(DockerConfig{
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: hostTasks,
	})

	t.Run("mounts only this task's own directory read-write", func(t *testing.T) {
		got := be.panelPathBind(ctx, "8")
		want := filepath.Join(hostTasks, "8") + ":" + filepath.Join(wsRoot, "8") + ":rw"
		if got != want {
			t.Fatalf("bind = %q, want %q", got, want)
		}
	})

	t.Run("destination is the panel path, never hardcoded", func(t *testing.T) {
		got := be.panelPathBind(ctx, "123")
		if got != filepath.Join(hostTasks, "123")+":"+filepath.Join(wsRoot, "123")+":rw" {
			t.Fatalf("bind = %q, want panel path under WorkspaceRoot", got)
		}
		// The destination must be exactly this task's directory: no
		// workspace root, no other task's directory, no parent.
		dest := filepath.Join(wsRoot, "123")
		if dest == wsRoot || filepath.Dir(dest) != wsRoot {
			t.Fatalf("destination %q escapes the task's own directory", dest)
		}
	})
}

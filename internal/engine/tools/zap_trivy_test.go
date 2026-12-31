package tools

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrivyCacheDirDetection(t *testing.T) {
	dir := t.TempDir()
	// Without db files the cache is treated as absent.
	if d, ok := trivyCacheDir(); ok && d == dir {
		t.Fatalf("unexpected cache hit")
	}
	dbdir := filepath.Join(dir, "db")
	if err := os.MkdirAll(dbdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbdir, "trivy.db"), []byte("db"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbdir, "metadata.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRIVY_CACHE_DIR", dir)
	got, ok := trivyCacheDir()
	if !ok || got != dir {
		t.Fatalf("expected cache %s got %s ok=%v", dir, got, ok)
	}
	// The trivy adapter must switch to offline flags when the DB exists.
	args := DefaultAdapters()[2].BuildArgs("target-dir")
	_ = args
	for _, a := range DefaultAdapters() {
		if a.Name == "trivy" {
			args := a.BuildArgs("x")
			foundOffline := false
			for _, arg := range args {
				if arg == "--skip-db-update" || arg == "--offline-scan" {
					foundOffline = true
				}
			}
			if !foundOffline {
				t.Fatalf("trivy args do not include offline flags when DB present: %v", args)
			}
		}
	}
}

func TestZAPBaseURLDefaultAndEnv(t *testing.T) {
	t.Setenv("ZAP_API_URL", "")
	if got := ZapBaseURL(); got != "http://127.0.0.1:8090" {
		t.Fatalf("default zap url = %q", got)
	}
	t.Setenv("ZAP_API_URL", "http://zap.internal:9000/")
	if got := ZapBaseURL(); got != "http://zap.internal:9000" {
		t.Fatalf("env zap url = %q", got)
	}
}

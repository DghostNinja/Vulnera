package importer

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeZip(t *testing.T, path string, files map[string]string, symlink string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if symlink != "" {
		hdr := &zip.FileHeader{Name: symlink, Method: zip.Store}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("/etc/passwd"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractZipStripsSingleRoot(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "src.zip")
	writeZip(t, archive, map[string]string{
		"repo-main/app.py":     "print('hi')\n",
		"repo-main/sub/x.js":   "console.log(1)\n",
		"repo-main/.git/HEAD":  "ref: refs/heads/main\n",
		"__MACOSX/._app.py":    "junk",
	}, "")
	dest := filepath.Join(dir, "out")
	res, err := ExtractArchive(archive, dest, Options{})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if res.Files != 2 {
		t.Fatalf("want 2 files, got %d", res.Files)
	}
	if _, err := os.Stat(filepath.Join(dest, "app.py")); err != nil {
		t.Fatalf("expected stripped root file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "sub", "x.js")); err != nil {
		t.Fatalf("expected nested file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "repo-main")); !os.IsNotExist(err) {
		t.Fatalf("top level directory should have been stripped")
	}
}

func TestExtractZipRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "bad.zip")
	writeZip(t, archive, map[string]string{"../evil.txt": "boom"}, "")
	dest := filepath.Join(dir, "out")
	if _, err := ExtractArchive(archive, dest, Options{}); err == nil {
		t.Fatal("expected traversal archive to be rejected")
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
		t.Fatal("traversal file must not be written")
	}
}

func TestExtractZipSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "link.zip")
	writeZip(t, archive, map[string]string{"app.py": "x"}, "link")
	dest := filepath.Join(dir, "out")
	res, err := ExtractArchive(archive, dest, Options{})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("symlink should be skipped, files=%d", res.Files)
	}
	if _, err := os.Lstat(filepath.Join(dest, "link")); !os.IsNotExist(err) {
		t.Fatal("symlink entry should not be extracted")
	}
}

func TestExtractTarGz(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "src.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := []byte("hello\n")
	if err := tw.WriteHeader(&tar.Header{Name: "proj/main.go", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	f.Close()
	dest := filepath.Join(dir, "out")
	res, err := ExtractArchive(archive, dest, Options{})
	if err != nil {
		t.Fatalf("extract tar.gz: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("want 1 file, got %d", res.Files)
	}
	if _, err := os.Stat(filepath.Join(dest, "main.go")); err != nil {
		t.Fatal("expected main.go at stripped root")
	}
}

func TestExtractRespectsSizeLimit(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "big.zip")
	writeZip(t, archive, map[string]string{"a.txt": strings.Repeat("x", 2048)}, "")
	if _, err := ExtractArchive(archive, filepath.Join(dir, "out"), Options{MaxBytes: 512}); err == nil {
		t.Fatal("expected size limit error")
	}
}

func TestValidateGitURL(t *testing.T) {
	good := []string{"https://github.com/org/repo.git", "http://example.com/x.git", "ssh://git@host/x.git", "git@github.com:org/repo.git"}
	for _, u := range good {
		if err := ValidateGitURL(u); err != nil {
			t.Errorf("expected valid URL %q: %v", u, err)
		}
	}
	bad := []string{"", "file:///etc/passwd", "-upload-pack=touch /tmp/x", "ftp://host/a.git", "/local/path", "git@hostonly"}
	for _, u := range bad {
		if err := ValidateGitURL(u); err == nil {
			t.Errorf("expected invalid URL %q to be rejected", u)
		}
	}
}

func TestCloneGitInvalidURL(t *testing.T) {
	if _, err := CloneGit(t.Context(), filepath.Join(t.TempDir(), "x"), "file:///etc", "", "", "", 0); err == nil {
		t.Fatal("file:// URLs must be rejected")
	}
}

// TestCloneGitLocal exercises the real clone path using a local repository
// served from disk by setting a git URL that passes validation through a
// temporary git daemon is out of scope; instead we verify a bad remote fails
// cleanly and leaves no partial directory.
func TestCloneGitBadRemoteCleansUp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dest := filepath.Join(t.TempDir(), "work")
	_, err := CloneGit(t.Context(), dest, "http://127.0.0.1:1/nope.git", "main", "", "", 0)
	if err == nil {
		t.Fatal("expected clone failure against closed port")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatal("failed clone should remove destination")
	}
}

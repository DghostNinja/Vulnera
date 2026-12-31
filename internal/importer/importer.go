// Package importer brings source code into Vulnera workspaces from archives
// (zip, tar.gz) and git repositories. Every extraction is bounded and checked
// against path traversal and symlink escapes.
package importer

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type Options struct {
	MaxArchiveBytes int64 // compressed input size cap
	MaxBytes        int64 // total uncompressed size cap
	MaxFiles        int   // entry count cap
}

func DefaultOptions() Options {
	return Options{
		MaxArchiveBytes: 256 << 20, // 256 MB
		MaxBytes:        1 << 30,   // 1 GB extracted
		MaxFiles:        20000,
	}
}

type Result struct {
	Dest    string   `json:"dest"`
	Files   int      `json:"files"`
	Bytes   int64    `json:"bytes"`
	Skipped []string `json:"skipped,omitempty"`
}

func (o Options) norm() Options {
	d := DefaultOptions()
	if o.MaxArchiveBytes <= 0 {
		o.MaxArchiveBytes = d.MaxArchiveBytes
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = d.MaxBytes
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = d.MaxFiles
	}
	return o
}

// ExtractArchive inspects the archive file and extracts zip or tar.gz content
// into dest. dest is replaced atomically enough for workspace use: it is
// removed first, then created fresh.
func ExtractArchive(archivePath, dest string, opts Options) (Result, error) {
	opts = opts.norm()
	st, err := os.Stat(archivePath)
	if err != nil {
		return Result{}, err
	}
	if st.Size() == 0 {
		return Result{}, errors.New("archive is empty")
	}
	if st.Size() > opts.MaxArchiveBytes {
		return Result{}, fmt.Errorf("archive is larger than the %d MB limit", opts.MaxArchiveBytes>>20)
	}
	kind, err := sniffArchive(archivePath)
	if err != nil {
		return Result{}, err
	}
	if err := prepareDest(dest); err != nil {
		return Result{}, err
	}
	switch kind {
	case "zip":
		return extractZip(archivePath, dest, opts)
	case "tar.gz":
		return extractTarGz(archivePath, dest, opts)
	}
	return Result{}, errors.New("unsupported archive format; use zip or tar.gz")
}

func sniffArchive(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	if len(head) >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4 {
		return "zip", nil
	}
	if len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		return "tar.gz", nil
	}
	return "", errors.New("unrecognized archive format; upload a zip or tar.gz")
}

func prepareDest(dest string) error {
	if dest == "" {
		return errors.New("empty destination")
	}
	clean := filepath.Clean(dest)
	if len(clean) < 4 {
		return errors.New("destination path is too short")
	}
	if err := os.RemoveAll(clean); err != nil {
		return err
	}
	return os.MkdirAll(clean, 0o755)
}

// cleanRel validates an archive entry name and returns a safe relative path.
// Returns "" for entries that should be skipped (root dir, metadata noise).
func cleanRel(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "/")
	if name == "" {
		return "", nil
	}
	clean := path.Clean(name)
	if clean == "." || clean == "" {
		return "", nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", fmt.Errorf("unsafe path in archive: %q", name)
	}
	if strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("absolute path in archive: %q", name)
	}
	return clean, nil
}

func isMetadataNoise(rel string) bool {
	base := path.Base(rel)
	if base == ".DS_Store" || base == "Thumbs.db" {
		return true
	}
	return strings.HasPrefix(rel, "__MACOSX/")
}

func safeJoin(dest, rel string) (string, error) {
	target := filepath.Join(dest, filepath.FromSlash(rel))
	prefix := filepath.Clean(dest) + string(os.PathSeparator)
	if !strings.HasPrefix(target, prefix) {
		return "", fmt.Errorf("archive entry escapes destination: %q", rel)
	}
	return target, nil
}

func extractZip(archivePath, dest string, opts Options) (Result, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return Result{}, fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	var files []*zip.File
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			continue
		}
		rel, err := cleanRel(f.Name)
		if err != nil {
			return Result{}, err
		}
		if rel == "" || isMetadataNoise(rel) {
			continue
		}
		files = append(files, f)
	}
	nameMap := make(map[string]string, len(files))
	names := make([]string, 0, len(files))
	for _, f := range files {
		rel, _ := cleanRel(f.Name)
		nameMap[f.Name] = rel
		names = append(names, rel)
	}
	strip := commonTopDir(names)

	res := Result{Dest: dest}
	if len(files) > opts.MaxFiles {
		return res, fmt.Errorf("archive has %d files, over the %d file limit", len(files), opts.MaxFiles)
	}
	var total int64
	for _, f := range files {
		rel := nameMap[f.Name]
		if strip != "" {
			rel = strings.TrimPrefix(rel, strip+"/")
		}
		if rel == "" {
			continue
		}
		if strings.HasPrefix(rel, ".git/") {
			res.Skipped = append(res.Skipped, rel)
			continue
		}
		target, err := safeJoin(dest, rel)
		if err != nil {
			return res, err
		}
		rc, err := f.Open()
		if err != nil {
			return res, err
		}
		remaining := opts.MaxBytes - total
		if remaining <= 0 {
			rc.Close()
			return res, fmt.Errorf("archive expands past the %d MB limit", opts.MaxBytes>>20)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			rc.Close()
			return res, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			rc.Close()
			return res, err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, remaining+1))
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return res, copyErr
		}
		if closeErr != nil {
			return res, closeErr
		}
		if n > remaining {
			return res, fmt.Errorf("archive expands past the %d MB limit", opts.MaxBytes>>20)
		}
		total += n
		res.Files++
		res.Bytes += n
	}
	if res.Files == 0 {
		return res, errors.New("archive contains no extractable files")
	}
	return res, nil
}

func extractTarGz(archivePath, dest string, opts Options) (Result, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return Result{}, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	// First pass: collect headers to support top-level directory stripping.
	type entry struct {
		hdr *tar.Header
		rel string
	}
	var entries []entry
	var names []string
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		rel, err := cleanRel(hdr.Name)
		if err != nil {
			return Result{}, err
		}
		if rel == "" || isMetadataNoise(rel) {
			continue
		}
		count++
		if count > opts.MaxFiles {
			return Result{}, fmt.Errorf("archive has more than %d files", opts.MaxFiles)
		}
		entries = append(entries, entry{hdr: hdr, rel: rel})
		names = append(names, rel)
	}
	if len(entries) == 0 {
		return Result{Dest: dest}, errors.New("archive contains no extractable files")
	}
	strip := commonTopDir(names)
	res := Result{Dest: dest}
	var total int64
	for _, e := range entries {
		rel := e.rel
		if strip != "" {
			rel = strings.TrimPrefix(rel, strip+"/")
		}
		if rel == "" {
			continue
		}
		if strings.HasPrefix(rel, ".git/") {
			res.Skipped = append(res.Skipped, rel)
			continue
		}
		target, err := safeJoin(dest, rel)
		if err != nil {
			return res, err
		}
		remaining := opts.MaxBytes - total
		if remaining <= 0 {
			return res, fmt.Errorf("archive expands past the %d MB limit", opts.MaxBytes>>20)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return res, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return res, err
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, remaining+1))
		closeErr := out.Close()
		if copyErr != nil {
			return res, copyErr
		}
		if closeErr != nil {
			return res, closeErr
		}
		if n > remaining {
			return res, fmt.Errorf("archive expands past the %d MB limit", opts.MaxBytes>>20)
		}
		total += n
		res.Files++
		res.Bytes += n
	}
	if res.Files == 0 {
		return res, errors.New("archive contains no extractable files")
	}
	return res, nil
}

// commonTopDir returns the single shared top-level directory of the given
// relative paths, or "" when paths span multiple roots.
func commonTopDir(rels []string) string {
	if len(rels) == 0 {
		return ""
	}
	first := ""
	for _, r := range rels {
		i := strings.IndexByte(r, '/')
		if i <= 0 {
			return ""
		}
		top := r[:i]
		if first == "" {
			first = top
		} else if top != first {
			return ""
		}
	}
	return first
}

// IsGitURL reports whether the string looks like a remote git URL.
func IsGitURL(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "ssh://") || strings.HasPrefix(s, "git@")
}

// ValidateGitURL rejects schemes that could read local files or pass odd
// arguments to git.
func ValidateGitURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("git URL is required")
	}
	if len(raw) > 1024 {
		return errors.New("git URL is too long")
	}
	if strings.HasPrefix(raw, "-") {
		return errors.New("invalid git URL")
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "git@") {
		if !strings.Contains(raw, ":") {
			return errors.New("invalid git SSH URL")
		}
		return nil
	}
	for _, scheme := range []string{"https://", "http://", "ssh://"} {
		if strings.HasPrefix(lower, scheme) {
			return nil
		}
	}
	return errors.New("git URL must use https://, ssh://, or git@")
}

// CloneGit shallow-clones a repository into dest. Credentials are supplied to
// git through a temporary askpass helper that reads environment variables, so
// the token never appears in the process command line or stored URL.
func CloneGit(ctx context.Context, dest, repoURL, branch, username, token string, timeout time.Duration) (Result, error) {
	if err := ValidateGitURL(repoURL); err != nil {
		return Result{}, err
	}
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	if err := prepareDest(dest); err != nil {
		return Result{}, err
	}
	args := []string{"-c", "credential.helper="}
	args = append(args, "clone", "--depth", "1", "--single-branch")
	if strings.TrimSpace(branch) != "" {
		if strings.HasPrefix(branch, "-") {
			return Result{}, errors.New("invalid branch name")
		}
		args = append(args, "--branch", branch)
	}
	args = append(args, "--", repoURL, dest)

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", args...)
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=")
	if token != "" {
		scriptDir, err := os.MkdirTemp("", "vulnera-askpass-")
		if err != nil {
			return Result{}, err
		}
		defer os.RemoveAll(scriptDir)
		script := filepath.Join(scriptDir, "askpass.sh")
		body := "#!/bin/sh\ncase \"$1\" in\n  *sername*) printf '%s\\n' \"$VULNERA_GIT_USER\" ;;\n  *) printf '%s\\n' \"$VULNERA_GIT_TOKEN\" ;;\nesac\n"
		if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
			return Result{}, err
		}
		if username == "" {
			username = "x-access-token"
		}
		env = append(env, "GIT_ASKPASS="+script)
		env = append(env, "VULNERA_GIT_USER="+username, "VULNERA_GIT_TOKEN="+token)
	}
	cmd.Env = env
	var stderr strings.Builder
	cmd.Stderr = &stderr
	cmd.Stdout = io.Discard
	if err := cmd.Run(); err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			_ = os.RemoveAll(dest)
			return Result{}, fmt.Errorf("git clone timed out after %s", timeout.Round(time.Second))
		}
		_ = os.RemoveAll(dest)
		msg := strings.TrimSpace(stderr.String())
		// Never echo credentials that a git error might contain.
		if token != "" {
			msg = strings.ReplaceAll(msg, token, "***")
		}
		if len(msg) > 400 {
			msg = msg[:400]
		}
		if msg == "" {
			msg = err.Error()
		}
		return Result{}, fmt.Errorf("git clone failed: %s", msg)
	}
	// Drop .git so scans do not index history and the token/config do not
	// linger in the workspace.
	_ = os.RemoveAll(filepath.Join(dest, ".git"))
	res := Result{Dest: dest}
	_ = filepath.Walk(dest, func(p string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		res.Files++
		res.Bytes += info.Size()
		return nil
	})
	return res, nil
}

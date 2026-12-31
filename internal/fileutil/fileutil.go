package fileutil

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

type Options struct {
	Excludes      []string
	MaxFileBytes  int64
	IncludeTests  bool
}

type SourceFile struct {
	RelPath string
	AbsPath string
	Lang    string
	Content string
	Lines   []string
}

type Stats struct {
	FilesScanned int
	LinesScanned int
	Skipped      int
	BytesScanned int64
}

var defaultSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".venv": true, "venv": true, "__pycache__": true, ".tox": true, "target": true,
	".idea": true, ".vscode": true, ".hg": true, ".svn": true, "coverage": true,
}

func SkipDir(name string) bool { return defaultSkipDirs[name] }

// Walk collects text source files under root. Binary files and files larger
// than MaxFileBytes are skipped. Result order is deterministic.
func Walk(root string, opts Options) ([]SourceFile, Stats, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, Stats{}, err
	}
	info, err := os.Stat(rootAbs)
	if err != nil {
		return nil, Stats{}, err
	}
	if !info.IsDir() {
		// Single file target.
		f, ok, err := readFile(rootAbs, filepath.Base(rootAbs), opts)
		if err != nil {
			return nil, Stats{}, err
		}
		if !ok {
			return nil, Stats{Skipped: 1}, nil
		}
		return []SourceFile{f}, Stats{FilesScanned: 1, LinesScanned: len(f.Lines), BytesScanned: int64(len(f.Content))}, nil
	}
	excludeSet := map[string]bool{}
	for _, e := range opts.Excludes {
		e = strings.Trim(strings.TrimSpace(e), "/")
		if e != "" {
			excludeSet[e] = true
		}
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	var files []SourceFile
	var stats Stats
	err = filepath.WalkDir(rootAbs, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(rootAbs, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			name := d.Name()
			if path != rootAbs && (SkipDir(name) || excludeSet[name] || excludeSet[rel]) {
				return filepath.SkipDir
			}
			if !opts.IncludeTests && (name == "testdata" || name == "tests" || name == "__tests__") && path != rootAbs {
				return filepath.SkipDir
			}
			return nil
		}
		if excludeSet[rel] || excludeSet[d.Name()] {
			stats.Skipped++
			return nil
		}
		if !opts.IncludeTests && strings.HasSuffix(d.Name(), "_test.go") {
			stats.Skipped++
			return nil
		}
		finfo, err := d.Info()
		if err != nil {
			return nil
		}
		if finfo.Size() > maxBytes || finfo.Size() == 0 {
			stats.Skipped++
			return nil
		}
		f, ok, err := readFile(path, rel, opts)
		if err != nil || !ok {
			stats.Skipped++
			return nil
		}
		files = append(files, f)
		stats.FilesScanned++
		stats.LinesScanned += len(f.Lines)
		stats.BytesScanned += int64(len(f.Content))
		return nil
	})
	if err != nil {
		return nil, stats, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return files, stats, nil
}

func readFile(abs, rel string, opts Options) (SourceFile, bool, error) {
	data, err := os.ReadFile(abs)
	if err != nil {
		return SourceFile{}, false, err
	}
	if !IsText(data) {
		return SourceFile{}, false, nil
	}
	content := string(data)
	return SourceFile{
		RelPath: rel,
		AbsPath: abs,
		Lang:    LanguageFor(rel),
		Content: content,
		Lines:   SplitLines(content),
	}, true, nil
}

func IsText(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	check := data
	if len(check) > 4096 {
		check = check[:4096]
	}
	if !utf8.Valid(check) {
		return false
	}
	return true
}

func SplitLines(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// LanguageFor maps a file path to a canonical language id.
func LanguageFor(path string) string {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))
	switch {
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile"):
		return "dockerfile"
	case strings.HasPrefix(base, "docker-compose") && (ext == ".yml" || ext == ".yaml"):
		return "docker-compose"
	case ext == ".py" || ext == ".pyw":
		return "python"
	case ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" || ext == ".ts" || ext == ".tsx":
		return "javascript"
	case ext == ".php":
		return "php"
	case ext == ".java" || ext == ".kt" || ext == ".kts":
		return "java"
	case ext == ".go":
		return "go"
	case ext == ".rb":
		return "ruby"
	case ext == ".cs":
		return "csharp"
	case ext == ".tf" || ext == ".tfvars":
		return "terraform"
	case ext == ".yml" || ext == ".yaml":
		return "yaml"
	case ext == ".json":
		return "json"
	case ext == ".toml":
		return "toml"
	case ext == ".xml":
		return "xml"
	case ext == ".md":
		return "markdown"
	case ext == ".lock" || base == "gemfile.lock" || base == "cargo.lock":
		return "lock"
	case ext == ".txt" || base == "requirements.txt":
		return "text"
	case ext == "":
		if base == ".env" || strings.HasPrefix(base, ".env.") {
			return "env"
		}
		return "text"
	default:
		return "text"
	}
}

func IsCodeLang(lang string) bool {
	switch lang {
	case "python", "javascript", "php", "java", "go", "ruby", "csharp":
		return true
	}
	return false
}

// Snippet joins lines [start,end] (1-based inclusive) into text.
func Snippet(lines []string, start, end int) string {
	if len(lines) == 0 {
		return ""
	}
	if start < 1 {
		start = 1
	}
	if end < start {
		end = start
	}
	if start > len(lines) {
		return ""
	}
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start-1:end], "\n")
}

func LineAt(lines []string, n int) string {
	if n < 1 || n > len(lines) {
		return ""
	}
	return lines[n-1]
}

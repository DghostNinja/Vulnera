package remediate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

// ApplyPatch writes an approved deterministic single-location patch to the
// project file. The caller must verify approval first. The patch is validated
// against the finding location before writing.
func ApplyPatch(f *model.Finding, root string) error {
	if f == nil || f.Patch == nil || !f.Patch.Available {
		return fmt.Errorf("no patch available for this finding")
	}
	if root == "" {
		return fmt.Errorf("project root is not configured")
	}
	if f.Location.File == "" || f.Location.Line < 1 {
		return fmt.Errorf("finding has no file location")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	rel := filepath.FromSlash(f.Location.File)
	abs := filepath.Join(rootAbs, rel)
	if !strings.HasPrefix(abs, rootAbs+string(filepath.Separator)) && abs != rootAbs {
		return fmt.Errorf("finding path escapes project root")
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return fmt.Errorf("read target file: %w", err)
	}
	info, _ := os.Stat(abs)
	mode := os.FileMode(0o644)
	if info != nil {
		mode = info.Mode()
	}
	lines := strings.Split(string(data), "\n")
	if f.Location.Line > len(lines) {
		return fmt.Errorf("finding line %d is out of range for %s", f.Location.Line, f.Location.File)
	}
	var oldLine string
	var newLines []string
	for _, dl := range strings.Split(f.Patch.Diff, "\n") {
		switch {
		case strings.HasPrefix(dl, "---"), strings.HasPrefix(dl, "+++"), strings.HasPrefix(dl, "@@"):
			continue
		case strings.HasPrefix(dl, "-"):
			oldLine = strings.TrimPrefix(dl, "-")
		case strings.HasPrefix(dl, "+"):
			newLines = append(newLines, strings.TrimPrefix(dl, "+"))
		}
	}
	if len(newLines) == 0 {
		return fmt.Errorf("patch contains no replacement line")
	}
	cur := lines[f.Location.Line-1]
	if oldLine != "" && cur != oldLine {
		if !strings.Contains(oldLine, "****") && !strings.Contains(oldLine, "REDACTED") {
			return fmt.Errorf("target file changed since the patch was generated")
		}
	}
	replacement := strings.Join(newLines, "\n")
	if cur == "" && replacement != "" {
		lines[f.Location.Line-1] = replacement
	} else {
		lines = append(lines[:f.Location.Line-1], append([]string{replacement}, lines[f.Location.Line:]...)...)
	}
	out := strings.Join(lines, "\n")
	if err := os.WriteFile(abs, []byte(out), mode); err != nil {
		return fmt.Errorf("write patched file: %w", err)
	}
	_ = fileutil.SplitLines
	return nil
}

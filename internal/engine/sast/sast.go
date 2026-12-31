package sast

import (
	"context"
	"fmt"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

// Scan runs the SAST engine over root. It uses lightweight statement-level
// taint analysis, an interprocedural function index, sanitizer recognition and
// heuristic rules for business logic and authorization issues.
func Scan(ctx context.Context, root string, opts Options) ([]model.Finding, fileutil.Stats, []string) {
	allFiles, allStats, err := fileutil.Walk(root, fileutil.Options{
		Excludes: opts.Excludes, MaxFileBytes: opts.MaxFileBytes, IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, allStats, []string{fmt.Sprintf("sast: %v", err)}
	}
	var files []fileutil.SourceFile
	var stats fileutil.Stats
	for _, f := range allFiles {
		if !fileutil.IsCodeLang(f.Lang) {
			continue
		}
		files = append(files, f)
		stats.FilesScanned++
		stats.LinesScanned += len(f.Lines)
		stats.BytesScanned += int64(len(f.Content))
	}
	if len(files) == 0 {
		return nil, stats, nil
	}
	idx := buildFuncIndex(files)
	fa := newFlowAnalyzer(files, idx)
	fa.run(ctx)
	findingsMap := fa.findings
	runHeuristics(files, idx, findingsMap)
	return sortedFindings(findingsMap), stats, nil
}

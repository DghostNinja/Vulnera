package sast

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

// VerifyFinding performs an independent re-check of a SAST finding against the
// repository on disk. It ignores the finding's initial status.
func VerifyFinding(root string, f *model.Finding) (checks []model.VerifyCheck, status string, confidence int, notes string) {
	if root == "" {
		return []model.VerifyCheck{{Name: "source_available", Passed: false, Detail: "repository root not available"}}, model.StatusHighConfidence, 70, "no repository root for independent check"
	}
	abs := filepath.Join(root, filepath.FromSlash(f.Location.File))
	data, err := os.ReadFile(abs)
	if err != nil {
		return []model.VerifyCheck{{Name: "file_exists", Passed: false, Detail: err.Error()}}, model.StatusPotential, 45, "source file missing"
	}
	lines := fileutil.SplitLines(string(data))
	checks = append(checks, model.VerifyCheck{Name: "file_exists", Passed: true, Detail: f.Location.File})
	kind, _ := f.Metadata["rule_kind"].(string)
	if kind == "heur" || kind == "" {
		kind = metadataString(f, "rule_kind")
	}
	if kind == "heuristic" || f.Metadata["verify_pattern"] != nil {
		return verifyHeuristic(f, lines, checks)
	}
	return verifyFlow(root, f, lines, checks)
}

func verifyHeuristic(f *model.Finding, lines []string, checks []model.VerifyCheck) ([]model.VerifyCheck, string, int, string) {
	pat := metadataString(f, "verify_pattern")
	if pat == "" {
		checks = append(checks, model.VerifyCheck{Name: "pattern_defined", Passed: false, Detail: "no verification pattern stored"})
		return checks, model.StatusNeedsInvestigation, 35, "heuristic rule without stored pattern"
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		checks = append(checks, model.VerifyCheck{Name: "pattern_valid", Passed: false, Detail: err.Error()})
		return checks, model.StatusNeedsInvestigation, 35, "invalid verification pattern"
	}
	lineNo := f.Location.Line
	if v, ok := intMeta(f, "line"); ok && v > 0 {
		lineNo = v
	}
	if lineNo < 1 || lineNo > len(lines) {
		checks = append(checks, model.VerifyCheck{Name: "line_exists", Passed: false, Detail: fmt.Sprintf("line %d out of range", lineNo)})
		return checks, model.StatusRejected, 15, "finding line no longer exists"
	}
	line := lines[lineNo-1]
	matched := re.MatchString(line)
	checks = append(checks, model.VerifyCheck{Name: "pattern_present", Passed: matched, Detail: fmt.Sprintf("line %d", lineNo)})
	if !matched {
		// Sometimes line numbers shifted slightly; look nearby.
		found := false
		for d := -2; d <= 2; d++ {
			n := lineNo + d
			if n >= 1 && n <= len(lines) && re.MatchString(lines[n-1]) {
				found = true
				break
			}
		}
		if found {
			checks[len(checks)-1] = model.VerifyCheck{Name: "pattern_present", Passed: true, Detail: fmt.Sprintf("pattern found near line %d", lineNo)}
			matched = true
		}
	}
	deterministic, _ := f.Metadata["deterministic"].(bool)
	if !matched {
		return checks, model.StatusRejected, 15, "pattern no longer present in file"
	}
	if deterministic {
		checks = append(checks, model.VerifyCheck{Name: "deterministic_pattern", Passed: true, Detail: "configuration or code pattern confirms issue"})
		return checks, model.StatusConfirmed, 90, "deterministic pattern still present"
	}
	status := model.StatusPotential
	if f.Status == model.StatusNeedsInvestigation {
		status = model.StatusNeedsInvestigation
	}
	checks = append(checks, model.VerifyCheck{Name: "runtime_confirmation", Passed: false, Detail: "heuristic rule requires manual or runtime confirmation"})
	return checks, status, 50, "pattern present; heuristic rule requires investigation"
}

func verifyFlow(root string, f *model.Finding, lines []string, checks []model.VerifyCheck) ([]model.VerifyCheck, string, int, string) {
	srcLine, ok1 := intMeta(f, "source_line")
	sinkLine, ok2 := intMeta(f, "sink_line")
	if !ok2 {
		sinkLine = f.Location.Line
		ok2 = sinkLine > 0
	}
	if !ok1 {
		srcLine = sinkLine
		ok1 = srcLine > 0
	}
	lineExists := ok1 && ok2 && srcLine >= 1 && srcLine <= len(lines) && sinkLine >= 1 && sinkLine <= len(lines)
	checks = append(checks, model.VerifyCheck{Name: "source_and_sink_lines_exist", Passed: lineExists, Detail: fmt.Sprintf("source line %d, sink line %d", srcLine, sinkLine)})
	if !lineExists {
		return checks, model.StatusRejected, 15, "source or sink lines no longer exist"
	}
	srcText := lines[srcLine-1]
	sinkText := lines[sinkLine-1]
	srcMarker := metadataString(f, "source_marker")
	sinkMarker := metadataString(f, "sink_marker")
	// Markers were stored as concrete code tokens (case-insensitive check).
	srcOK := srcMarker == "" || strings.Contains(strings.ToLower(srcText), strings.ToLower(srcMarker))
	sinkOK := sinkMarker == "" || strings.Contains(strings.ToLower(sinkText), strings.ToLower(sinkMarker))
	// For direct source at sink line both markers appear on sink.
	if !srcOK && sinkOK && srcLine == sinkLine {
		srcOK = true
	}
	checks = append(checks, model.VerifyCheck{Name: "source_line_contains_marker", Passed: srcOK, Detail: srcMarker})
	checks = append(checks, model.VerifyCheck{Name: "sink_line_contains_marker", Passed: sinkOK, Detail: sinkMarker})
	// Check sanitizer between source and sink.
	sanitized := false
	lang := fileutil.LanguageFor(f.Location.File)
	for ln := srcLine + 1; ln < sinkLine; ln++ {
		line := lines[ln-1]
		if _, special := applySanitizers(line, f.Category, lang); special {
			sanitized = true
			break
		}
		if m := allowlistCheckRe.FindStringSubmatch(line); m != nil {
			if v := firstNonEmpty(m[1], m[2]); v != "" && metadataString(f, "tainted_var") == v {
				sanitized = true
				break
			}
		}
		if validatesCallRe.MatchString(line) {
			sanitized = true
			break
		}
	}
	checks = append(checks, model.VerifyCheck{Name: "no_sanitizer_between", Passed: !sanitized, Detail: fmt.Sprintf("lines %d to %d", srcLine+1, sinkLine-1)})
	if sanitized {
		return checks, model.StatusPotential, 40, "a sanitizer appears between source and sink"
	}
	// Variable linkage: the tainted variable or source pattern should appear at sink.
	taintedVar := metadataString(f, "tainted_var")
	linkOK := true
	if taintedVar != "" {
		linkOK = strings.Contains(sinkText, taintedVar) || sinkLine == srcLine
		if linkOK {
			checks = append(checks, model.VerifyCheck{Name: "tainted_variable_reaches_sink", Passed: true, Detail: taintedVar})
		} else {
			checks = append(checks, model.VerifyCheck{Name: "tainted_variable_reaches_sink", Passed: false, Detail: taintedVar})
		}
	} else {
		// Direct source expression on sink line.
		linkOK = srcLine == sinkLine || strings.Contains(sinkText, strings.TrimSpace(srcText))
		if !linkOK {
			// Accept if sink line itself contains a known source pattern label marker.
			linkOK = strings.Contains(strings.ToLower(sinkText), strings.ToLower(srcMarker))
		}
		checks = append(checks, model.VerifyCheck{Name: "tainted_variable_reaches_sink", Passed: linkOK, Detail: "direct source at sink"})
	}
	if !srcOK || !sinkOK || !linkOK {
		return checks, model.StatusHighConfidence, 75, "source/sink evidence partially re-confirmed"
	}
	// Interprocedural verification.
	analysis := metadataString(f, "analysis")
	if analysis == "interprocedural" {
		callerFile := metadataString(f, "caller_file")
		callerLine, hasCL := intMeta(f, "caller_line")
		callee := metadataString(f, "function")
		callerOK := false
		if callerFile != "" && hasCL && callerLine > 0 {
			if cdata, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(callerFile))); err == nil {
				clines := fileutil.SplitLines(string(cdata))
				if callerLine <= len(clines) && callee != "" && strings.Contains(clines[callerLine-1], callee) {
					callerOK = true
				}
			}
		}
		checks = append(checks, model.VerifyCheck{Name: "call_site_verified", Passed: callerOK, Detail: fmt.Sprintf("%s:%d", callerFile, callerLine)})
		if !callerOK {
			return checks, model.StatusHighConfidence, 72, "interprocedural call site could not be independently verified"
		}
	}
	checks = append(checks, model.VerifyCheck{Name: "taint_flow_confirmed", Passed: true, Detail: "source, propagation, and sink verified"})
	return checks, model.StatusConfirmed, 95, "deterministic data flow re-confirmed from source"
}

func metadataString(f *model.Finding, key string) string {
	if f.Metadata == nil {
		return ""
	}
	v, ok := f.Metadata[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	if s != "" {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func intMeta(f *model.Finding, key string) (int, bool) {
	if f.Metadata == nil {
		return 0, false
	}
	v, ok := f.Metadata[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case float32:
		return int(n), true
	}
	return 0, false
}

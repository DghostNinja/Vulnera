package sca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

func TestOfflineAdvisoryTyposquatAndEOL(t *testing.T) {
	dir := t.TempDir()
	req := "requests==2.19.0\nreqeusts==1.0.0\nflask==0.12.0\n"
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(req), 0o644); err != nil {
		t.Fatal(err)
	}
	adv := `{
  "vulns": [{
    "id": "GHSA-test-0001",
    "summary": "Test advisory",
    "aliases": ["CVE-2024-9999"],
    "affected": [{
      "package": {"ecosystem": "PyPI", "name": "requests"},
      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]
    }],
    "database_specific": {"severity": "HIGH"}
  }]
}`
	if err := os.WriteFile(filepath.Join(dir, "offline_intel.json"), []byte(adv), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, _, warnings := Scan(context.Background(), dir, Options{Offline: true, AllowNetwork: false})
	if len(warnings) > 0 {
		t.Logf("warnings: %v", warnings)
	}
	rules := map[string]model.Finding{}
	for _, f := range findings {
		rules[f.RuleID] = f
	}
	vuln, ok := rules["SCA-VULN"]
	if !ok {
		t.Fatalf("missing SCA-VULN, got %v", rules)
	}
	if vuln.Package == nil || vuln.Package.FixedVersion != "2.31.0" || vuln.Package.Version != "2.19.0" {
		t.Fatalf("unexpected package metadata: %+v", vuln.Package)
	}
	if _, ok := rules["SCA-TYPOSQUAT"]; !ok {
		t.Fatalf("missing typosquat finding for reqeusts")
	}
	if _, ok := rules["SCA-EOL"]; !ok {
		t.Fatalf("missing EOL finding for flask 0.12.0")
	}
}

func TestVersionComparisonAndAffected(t *testing.T) {
	if CompareVersions("1.2.3", "1.10.0") >= 0 {
		t.Fatalf("expected 1.2.3 < 1.10.0")
	}
	if CompareVersions("v2.0.0", "2.0.0") != 0 {
		t.Fatalf("expected v prefix ignored")
	}
	adv := &model.Advisory{Affected: []model.AffectedRange{{Introduced: "0", Fixed: "2.31.0"}}}
	if !VersionAffected(adv, "2.19.0") {
		t.Fatalf("expected 2.19.0 affected")
	}
	if VersionAffected(adv, "2.31.0") {
		t.Fatalf("expected 2.31.0 not affected")
	}
	if closest, dist, ok := TyposquatMatch("PyPI", "reqeusts"); !ok || dist > 2 || closest != "requests" {
		t.Fatalf("typosquat match = %q %d %v, want requests <=2 true", closest, dist, ok)
	}
	if _, _, ok := TyposquatMatch("PyPI", "requests"); ok {
		t.Fatalf("exact top package must not be flagged as typosquat")
	}
	if ok, _ := EOLMatch("PyPI", "flask", "0.12.0"); !ok {
		t.Fatalf("expected flask 0.12.0 EOL")
	}
	if ok, _ := EOLMatch("PyPI", "flask", "2.3.0"); ok {
		t.Fatalf("expected flask 2.3.0 not EOL")
	}
}

func TestManifestParserCoverage(t *testing.T) {
	files := []fileutil.SourceFile{
		{RelPath: "requirements.txt", Lang: "text", Content: "requests==2.19.0\nflask>=2.0.0\n", Lines: []string{"requests==2.19.0", "flask>=2.0.0"}},
		{RelPath: "package.json", Lang: "json", Content: `{"dependencies":{"lodash":"4.17.20"},"devDependencies":{"jest":"29.0.0"}}`, Lines: []string{`{"dependencies":{"lodash":"4.17.20"},"devDependencies":{"jest":"29.0.0"}}`}},
		{RelPath: "go.mod", Lang: "go", Content: "module app\nrequire github.com/gin-gonic/gin v1.9.0\n", Lines: []string{"module app", "require github.com/gin-gonic/gin v1.9.0"}},
	}
	deps, warnings := parseManifests(files)
	if len(warnings) > 0 {
		t.Logf("warnings: %v", warnings)
	}
	if len(deps) < 4 {
		t.Fatalf("expected parsed dependencies, got %d: %+v", len(deps), deps)
	}
	seen := map[string]bool{}
	for _, d := range deps {
		seen[d.Name] = true
	}
	for _, name := range []string{"requests", "flask", "lodash", "jest"} {
		if !seen[name] {
			t.Errorf("missing parsed dependency %s (all: %v)", name, seen)
		}
	}
}

type fakeAdvisoryResearcher struct {
	calls int
}

func (f *fakeAdvisoryResearcher) Name() string { return "fake-ai" }
func (f *fakeAdvisoryResearcher) ResearchAdvisories(ctx context.Context, ecosystem, pkg, version string) ([]AIAdvisory, error) {
	f.calls++
	return []AIAdvisory{{ID: "CVE-2099-9999", Summary: "AI reported issue", Severity: "high", Provider: "fake-ai"}}, nil
}

func TestAIAdvisoryResearchIsMarkedUnverified(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("somepkg==1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAdvisoryResearcher{}
	findings, _, _ := Scan(context.Background(), dir, Options{Offline: true, AllowNetwork: false, AI: fake})
	if fake.calls != 1 {
		t.Fatalf("AI researcher calls = %d, want 1", fake.calls)
	}
	var aiFinding *model.Finding
	for i := range findings {
		if findings[i].RuleID == "SCA-AI-ADVISORY" {
			aiFinding = &findings[i]
		}
	}
	if aiFinding == nil {
		t.Fatalf("missing SCA-AI-ADVISORY finding: %+v", findings)
	}
	if aiFinding.Status != model.StatusNeedsInvestigation {
		t.Fatalf("AI advisory status = %s", aiFinding.Status)
	}
	if aiFinding.Metadata["ai_unverified"] != true || !strings.Contains(aiFinding.Title, "AI-reported, unverified") {
		t.Fatalf("AI advisory not marked unverified: %+v", aiFinding)
	}
}

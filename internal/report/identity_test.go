package report

import (
	"strings"
	"testing"

	"vulnera/internal/model"
)

func TestReportCarriesCodebaseIdentity(t *testing.T) {
	in := sampleInput()
	in.Project = &model.Project{
		ID: "prj_pay", Name: "payments-api",
		RepoURL:   "https://github.com/acme/payments-api",
		Path:      "/srv/code/payments-api",
		SourceRef: "main@abc1234", SourceType: "git",
	}
	htmlData, err := Build(KindTechnical, FormatHTML, in)
	if err != nil {
		t.Fatalf("html build: %v", err)
	}
	if !strings.Contains(string(htmlData), `class="vulnera-mark"`) {
		t.Fatalf("html report cover missing Vulnera logo mark")
	}
	for _, want := range []string{"Scan date", "02 Jan 2026 03:04 UTC", "Scan duration", "1.24s"} {
		if !strings.Contains(string(htmlData), want) {
			t.Errorf("html report cover missing %q", want)
		}
	}
	for _, format := range []string{FormatHTML, FormatPDF, FormatMarkdown, FormatJSON} {
		data, err := Build(KindTechnical, format, in)
		if err != nil {
			t.Fatalf("%s build: %v", format, err)
		}
		out := string(data)
		for _, want := range []string{
			"payments-api", "github.com/acme/payments-api", "/srv/code/payments-api", "main@abc1234",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s report missing %q", format, want)
			}
		}
	}
}

func TestCodebaseIdentityFallbacks(t *testing.T) {
	doc := &Document{Project: &model.Project{Name: "uploaded", SourceType: "upload", SourceRef: "app.zip"}}
	if got := codebaseRepository(doc); !strings.Contains(got, "app.zip") {
		t.Fatalf("upload repo = %q", got)
	}
	doc.Project = &model.Project{Name: "local", SourceType: "local"}
	if got := codebaseRepository(doc); got != "Local codebase" {
		t.Fatalf("local repo = %q", got)
	}
	doc.Project = nil
	if codebaseRepository(doc) != "n/a" || codebaseLocation(doc) != "n/a" || codebaseRevision(doc) != "n/a" {
		t.Fatalf("nil project fallbacks wrong")
	}
}

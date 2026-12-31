package threatmodel

import (
	"os"
	"path/filepath"
	"testing"

	"vulnera/internal/model"
)

func TestGenerateDetectsRouteStoresAndThreats(t *testing.T) {
	dir := t.TempDir()
	app := `from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    return "ok"

@app.get("/users")
def users():
    uid = request.args.get("id")
    con = sqlite3.connect("app.db")
    return con.execute("SELECT * FROM users WHERE id = %s" % uid).fetchall()

@app.delete("/admin/users/<id>")
def delete_user(id):
    token = request.headers.get("Authorization")
    return "deleted"
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(app), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==2.3.0\nsqlalchemy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM python:3.11\nUSER root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := &model.Project{ID: "prj_test", Name: "demo-app", Path: dir, SourceType: "local"}
	findings := []model.Finding{
		{ID: "f1", Engine: "sast", Category: "sql_injection", RuleID: "SAST-SQLI", Title: "SQL injection", Severity: "critical", Location: model.Location{File: "app.py", Line: 11}},
	}
	tm, err := Generate(p, findings, Options{})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(tm.EntryPoints) < 3 {
		t.Fatalf("expected at least 3 routes, got %d", len(tm.EntryPoints))
	}
	if len(tm.Nodes) == 0 || len(tm.Edges) == 0 {
		t.Fatal("expected graph nodes and edges")
	}
	if tm.ThreatCounts["Tampering"] == 0 {
		t.Fatal("expected Tampering threats")
	}
	var sqlThreat *Threat
	for i := range tm.Threats {
		if tm.Threats[i].Title == "Injection through untrusted request input" {
			sqlThreat = &tm.Threats[i]
		}
	}
	if sqlThreat == nil {
		t.Fatal("expected injection threat")
	}
	if sqlThreat.RelatedFindings == 0 {
		t.Fatal("injection threat should reference the SQL injection finding")
	}
	if sqlThreat.Risk < 10 {
		t.Fatalf("injection threat risk too low: %d", sqlThreat.Risk)
	}
	if len(tm.Controls) == 0 {
		t.Fatal("expected controls list")
	}
	if tm.Summary == "" || tm.Methodology == "" {
		t.Fatal("expected summary and methodology")
	}
}

func TestGenerateEmptyProjectIsHonest(t *testing.T) {
	p := &model.Project{ID: "prj_empty", Name: "empty", Path: filepath.Join(t.TempDir(), "missing")}
	tm, err := Generate(p, nil, Options{})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(tm.Threats) != 0 {
		t.Fatal("missing source should not produce invented threats")
	}
	if len(tm.Gaps) == 0 {
		t.Fatal("missing source should be reported as a gap")
	}
}

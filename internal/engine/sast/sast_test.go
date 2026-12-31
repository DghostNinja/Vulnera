package sast

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"vulnera/internal/model"
)

func hasRule(findings []model.Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestPythonFlowAndSanitizer(t *testing.T) {
	dir := t.TempDir()
	src := `from flask import request

def bad():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")

def good():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = ?", (q,))
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, stats, warnings := Scan(context.Background(), dir, Options{})
	if len(warnings) > 0 {
		t.Logf("warnings: %v", warnings)
	}
	if stats.FilesScanned != 1 {
		t.Fatalf("files scanned = %d, want 1", stats.FilesScanned)
	}
	var sqlFindings []model.Finding
	for _, f := range findings {
		if f.RuleID == "SAST-SQLI" {
			sqlFindings = append(sqlFindings, f)
		}
	}
	if len(sqlFindings) != 1 {
		t.Fatalf("expected 1 SQL injection finding for unsafe query, got %d", len(sqlFindings))
	}
	f := sqlFindings[0]
	if f.Category != "sql_injection" || f.Location.Line != 5 {
		t.Fatalf("unexpected SQLi finding: category=%s line=%d", f.Category, f.Location.Line)
	}
	checks, status, _, notes := VerifyFinding(dir, &f)
	if status != model.StatusConfirmed {
		t.Fatalf("verify status = %s (%s), want confirmed; checks=%+v", status, notes, checks)
	}
	if len(checks) == 0 {
		t.Fatalf("expected verification checks")
	}
}

func TestHeuristicsJWTWeakRandomAndMassAssignment(t *testing.T) {
	dir := t.TempDir()
	src := `import random
from flask import request

def decode(token):
    return jwt.decode(token, options={"verify_signature": False})

def reset():
    token = str(random.randint(100000, 999999))
    return token

def register():
    user = User(**request.json)
    return user
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, _, _ := Scan(context.Background(), dir, Options{})
	for _, rule := range []string{"SAST-JWT", "SAST-WEAK-RANDOM", "SAST-MASS-ASSIGN"} {
		if !hasRule(findings, rule) {
			t.Errorf("missing expected rule %s in %v", rule, ruleIDs(findings))
		}
	}
}

func ruleIDs(findings []model.Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func TestJavaTypedAssignmentAndPHPConcatenation(t *testing.T) {
	dir := t.TempDir()
	javaSrc := `import javax.servlet.http.HttpServletRequest;
public class Controller {
    @GetMapping("/users")
    @PreAuthorize("hasRole('USER')")
    public String getUser(HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
        return rs.toString();
    }
}
`
	phpSrc := `<?php
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
echo $_GET['name'];
`
	if err := os.WriteFile(filepath.Join(dir, "UserController.java"), []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.php"), []byte(phpSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, _, _ := Scan(context.Background(), dir, Options{})
	javaOK, phpOK := false, false
	for _, f := range findings {
		if f.RuleID == "SAST-SQLI" && f.Location.File == "UserController.java" {
			javaOK = true
		}
		if f.RuleID == "SAST-SQLI" && f.Location.File == "index.php" {
			phpOK = true
		}
	}
	if !javaOK {
		t.Errorf("expected Java SQLi finding, got %v", ruleIDs(findings))
	}
	if !phpOK {
		t.Errorf("expected PHP SQLi finding, got %v", ruleIDs(findings))
	}
}

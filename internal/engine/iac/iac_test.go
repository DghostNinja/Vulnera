package iac

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"vulnera/internal/model"
)

func TestIaCScanDetectsRules(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"Dockerfile":               "FROM python:latest\nENV API_KEY=supersecretvalue\nRUN curl -fsSL https://example.com/install.sh | sh\nCOPY .env /app/.env\nCMD [\"python\", \"app.py\"]\n",
		"docker-compose.yml":       "services:\n  app:\n    image: app:latest\n    privileged: true\n    network_mode: host\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    environment:\n      - DB_PASSWORD=plaintextpassword\n",
		"deployment.yaml":          "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: app\n          image: myapp:latest\n          securityContext:\n            privileged: true\n            allowPrivilegeEscalation: true\n          volumeMounts:\n            - name: host\n              mountPath: /host\n      volumes:\n        - name: host\n          hostPath:\n            path: /\n",
		"main.tf":                  "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\nresource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n  password = \"hardcodedpassword\"\n}\n",
		".github/workflows/ci.yml": "name: ci\non:\n  pull_request_target:\npermissions: write-all\njobs:\n  build:\n    steps:\n      - uses: some-org/action@v1\n      - run: echo \"${{ github.event.pull_request.title }}\"\n",
	}
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	findings, stats, warnings := Scan(context.Background(), dir, Options{})
	if len(warnings) > 0 {
		t.Logf("warnings: %v", warnings)
	}
	if stats.FilesScanned == 0 {
		t.Fatalf("expected files scanned")
	}
	want := []string{
		"IAC-DF-ROOT", "IAC-DF-LATEST", "IAC-DF-SECRET-ENV", "IAC-DF-CURL-SH", "IAC-DF-COPY-SENSITIVE",
		"IAC-COMPOSE-PRIVILEGED", "IAC-COMPOSE-HOST-NET", "IAC-COMPOSE-DOCKER-SOCK", "IAC-COMPOSE-PASSWORD",
		"IAC-K8S-HOSTNET", "IAC-K8S-PRIVILEGED", "IAC-K8S-ALLOW-ESC", "IAC-K8S-HOSTPATH",
		"IAC-TF-PUBLIC-S3", "IAC-TF-UNENCRYPTED", "IAC-TF-HARDCODED",
		"IAC-GHA-WRITE-ALL", "IAC-GHA-UNPINNED", "IAC-GHA-INJECTION", "IAC-GHA-PR-TARGET",
	}
	got := map[string]model.Finding{}
	for _, f := range findings {
		got[f.RuleID] = f
	}
	for _, rule := range want {
		if _, ok := got[rule]; !ok {
			t.Errorf("missing expected IaC rule %s; got %v", rule, keys(got))
		}
	}
}

func keys(m map[string]model.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

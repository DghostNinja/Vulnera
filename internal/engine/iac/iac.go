package iac

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"vulnera/internal/fileutil"
	"vulnera/internal/model"
)

type Options struct {
	Excludes     []string
	MaxFileBytes int64
	IncludeTests bool
}

type ruleSpec struct {
	ID          string
	Category    string
	Title       string
	Severity    string
	CWE         string
	Description string
	Remediation string
	Fix         string
}

var rules = map[string]ruleSpec{
	"IAC-DF-ROOT": {"IAC-DF-ROOT", "dockerfile", "Container runs as root", model.SeverityHigh, "CWE-250",
		"The Dockerfile does not switch to a non-root user before running the application.",
		"Create a dedicated unprivileged user and switch to it with USER before CMD or ENTRYPOINT.",
		"RUN useradd -r -u 10001 appuser\nUSER appuser"},
	"IAC-DF-LATEST": {"IAC-DF-LATEST", "dockerfile", "Base image uses latest or untagged tag", model.SeverityMedium, "CWE-1104",
		"The base image is not pinned to a specific version, making builds non-reproducible and potentially pulling vulnerable images.",
		"Pin the base image to a specific version or digest.",
		"FROM python:3.12.4-slim@sha256:<digest>"},
	"IAC-DF-UNPINNED": {"IAC-DF-UNPINNED", "dockerfile", "Base image not pinned by digest", model.SeverityLow, "CWE-1104",
		"The base image tag can be moved without changing the Dockerfile.",
		"Pin the base image by sha256 digest for supply chain integrity.",
		"FROM node:20.15.0-bookworm-slim@sha256:<digest>"},
	"IAC-DF-ADD-URL": {"IAC-DF-ADD-URL", "dockerfile", "ADD fetches remote URL", model.SeverityMedium, "CWE-494",
		"ADD with a remote URL downloads unverified content at build time.",
		"Use curl or wget with checksum verification, or COPY a pinned artifact.",
		"ADD https://example.com/app.tar.gz /tmp/app.tar.gz\nRUN echo '<sha256>  /tmp/app.tar.gz' | sha256sum -c -"},
	"IAC-DF-SECRET-ENV": {"IAC-DF-SECRET-ENV", "dockerfile", "Secret stored in Dockerfile ENV or ARG", model.SeverityHigh, "CWE-798",
		"A secret-like value is embedded in an ENV or ARG instruction and becomes part of the image.",
		"Pass secrets at runtime with a secret manager or build secret mounts, never ENV or ARG.",
		"RUN --mount=type=secret,id=api_key ...\n# inject at runtime via environment or file"},
	"IAC-DF-CURL-SH": {"IAC-DF-CURL-SH", "dockerfile", "Remote script piped to shell", model.SeverityHigh, "CWE-494",
		"Build downloads a script and executes it directly in a shell without integrity verification.",
		"Download the script, verify a checksum or signature, then execute it.",
		"RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh && echo '<sha256>  /tmp/install.sh' | sha256sum -c - && sh /tmp/install.sh"},
	"IAC-DF-COPY-SENSITIVE": {"IAC-DF-COPY-SENSITIVE", "dockerfile", "Sensitive file copied into image", model.SeverityHigh, "CWE-538",
		"COPY or ADD includes files such as .env, private keys, or .git metadata in the image layer.",
		"Add them to .dockerignore and copy only the required application files.",
		"COPY app/ /app/\n# .dockerignore: .env, .git, id_rsa, credentials"},
	"IAC-DF-HEALTHCHECK": {"IAC-DF-HEALTHCHECK", "dockerfile", "Missing HEALTHCHECK instruction", model.SeverityInfo, "CWE-693",
		"The image does not define a health check for detecting unhealthy containers.",
		"Add a HEALTHCHECK that tests application liveness.",
		"HEALTHCHECK --interval=30s --timeout=3s CMD curl -f http://localhost:8000/healthz || exit 1"},
	"IAC-COMPOSE-PRIVILEGED": {"IAC-COMPOSE-PRIVILEGED", "docker_compose", "Container runs privileged", model.SeverityCritical, "CWE-250",
		"privileged: true gives the container nearly all host capabilities and device access.",
		"Remove privileged mode and add only the specific capabilities required.",
		"services:\n  app:\n    security_opt:\n      - no-new-privileges:true"},
	"IAC-COMPOSE-HOST-NET": {"IAC-COMPOSE-HOST-NET", "docker_compose", "Container uses host network", model.SeverityHigh, "CWE-284",
		"network_mode: host exposes all host network interfaces and services to the container.",
		"Use a dedicated bridge network and map only required ports.",
		"services:\n  app:\n    ports:\n      - \"8080:8080\""},
	"IAC-COMPOSE-DOCKER-SOCK": {"IAC-COMPOSE-DOCKER-SOCK", "docker_compose", "Docker socket mounted into container", model.SeverityCritical, "CWE-250",
		"Mounting /var/run/docker.sock allows the container to control the Docker daemon and effectively the host.",
		"Do not mount the Docker socket. Use a restricted API or a dedicated privileged helper with least privilege.",
		"# remove: - /var/run/docker.sock:/var/run/docker.sock"},
	"IAC-COMPOSE-CAP": {"IAC-COMPOSE-CAP", "docker_compose", "Dangerous Linux capability added", model.SeverityHigh, "CWE-250",
		"The service adds a powerful capability such as SYS_ADMIN, NET_ADMIN, or ALL.",
		"Remove the capability and grant only the minimum required capability.",
		"cap_drop:\n  - ALL\ncap_add:\n  - NET_BIND_SERVICE"},
	"IAC-COMPOSE-PASSWORD": {"IAC-COMPOSE-PASSWORD", "docker_compose", "Plaintext password in compose environment", model.SeverityHigh, "CWE-798",
		"A password or secret is written directly in the compose environment section.",
		"Reference an environment variable or Docker secret instead of a literal value.",
		"environment:\n  - DB_PASSWORD=${DB_PASSWORD}\nsecrets:\n  - db_password"},
	"IAC-K8S-RUNASROOT": {"IAC-K8S-RUNASROOT", "kubernetes", "Workload runs as root", model.SeverityHigh, "CWE-250",
		"The pod or container explicitly runs as UID 0 or with runAsRoot enabled.",
		"Set runAsNonRoot: true and a non-zero runAsUser in the securityContext.",
		"securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001"},
	"IAC-K8S-NOROOT": {"IAC-K8S-NOROOT", "kubernetes", "Workload does not enforce runAsNonRoot", model.SeverityHigh, "CWE-250",
		"No runAsNonRoot: true setting was found for the workload containers.",
		"Set runAsNonRoot: true in pod and container securityContext.",
		"securityContext:\n  runAsNonRoot: true"},
	"IAC-K8S-PRIVILEGED": {"IAC-K8S-PRIVILEGED", "kubernetes", "Privileged container", model.SeverityCritical, "CWE-250",
		"privileged: true grants full host device and kernel capability access.",
		"Set privileged: false and use the minimum required securityContext and capabilities.",
		"securityContext:\n  privileged: false"},
	"IAC-K8S-ALLOW-ESC": {"IAC-K8S-ALLOW-ESC", "kubernetes", "Privilege escalation allowed", model.SeverityHigh, "CWE-250",
		"allowPrivilegeEscalation: true lets processes gain more privileges through setuid or capabilities.",
		"Set allowPrivilegeEscalation: false in the container securityContext.",
		"securityContext:\n  allowPrivilegeEscalation: false"},
	"IAC-K8S-HOSTPATH": {"IAC-K8S-HOSTPATH", "kubernetes", "Host path mounted into pod", model.SeverityHigh, "CWE-284",
		"The pod mounts a hostPath volume, which can expose host filesystem or runtime sockets.",
		"Avoid hostPath mounts or restrict them to a dedicated read-only path with Pod Security Admission.",
		"volumes:\n  - name: data\n    emptyDir: {}"},
	"IAC-K8S-HOSTNET": {"IAC-K8S-HOSTNET", "kubernetes", "Pod uses host network", model.SeverityHigh, "CWE-284",
		"hostNetwork: true shares the node network namespace and can reach node-local services.",
		"Remove hostNetwork or isolate the workload in its own pod network.",
		"spec:\n  hostNetwork: false"},
	"IAC-K8S-SECCTX": {"IAC-K8S-SECCTX", "kubernetes", "Missing securityContext", model.SeverityMedium, "CWE-693",
		"The workload does not define a pod or container securityContext.",
		"Define securityContext with runAsNonRoot, allowPrivilegeEscalation: false, and readOnlyRootFilesystem: true.",
		"securityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false"},
	"IAC-K8S-SA-AUTOMOUNT": {"IAC-K8S-SA-AUTOMOUNT", "kubernetes", "Service account token auto-mounted", model.SeverityMedium, "CWE-522",
		"automountServiceAccountToken is not set to false, so the default service account token is mounted into pods.",
		"Set automountServiceAccountToken: false unless the workload needs Kubernetes API access.",
		"spec:\n  automountServiceAccountToken: false"},
	"IAC-K8S-LATEST": {"IAC-K8S-LATEST", "kubernetes", "Container image is unpinned or uses latest", model.SeverityMedium, "CWE-1104",
		"The container image has no tag or uses the latest tag.",
		"Pin the image to an immutable version or digest.",
		"image: registry.example.com/app:1.4.2@sha256:<digest>"},
	"IAC-TF-PUBLIC-S3": {"IAC-TF-PUBLIC-S3", "terraform", "Public S3 bucket configuration", model.SeverityHigh, "CWE-284",
		"Bucket ACL or public access block settings allow public access to bucket data.",
		"Use acl = \"private\" and enable block_public_acls, block_public_policy, ignore_public_acls, and restrict_public_buckets.",
		"resource \"aws_s3_bucket_acl\" \"this\" {\n  acl = \"private\"\n}"},
	"IAC-TF-OPEN-INGRESS": {"IAC-TF-OPEN-INGRESS", "terraform", "Security group ingress open to the internet", model.SeverityHigh, "CWE-284",
		"Ingress allows 0.0.0.0/0 on a sensitive or all-ports range.",
		"Restrict cidr_blocks to trusted networks and limit ports to those required.",
		"cidr_blocks = [\"10.0.0.0/8\"]\nfrom_port = 443\nto_port = 443"},
	"IAC-TF-WILDCARD-IAM": {"IAC-TF-WILDCARD-IAM", "terraform", "IAM policy allows wildcard action and resource", model.SeverityCritical, "CWE-269",
		"An IAM policy grants Action * on Resource *, violating least privilege.",
		"Limit actions and resources to the specific operations and ARNs required.",
		"actions = [\"s3:GetObject\"]\nresources = [\"arn:aws:s3:::my-bucket/*\"]"},
	"IAC-TF-UNENCRYPTED": {"IAC-TF-UNENCRYPTED", "terraform", "Storage encryption disabled", model.SeverityHigh, "CWE-311",
		"Encryption is explicitly disabled for a storage or database resource.",
		"Set encrypted = true / storage_encrypted = true and use a managed KMS key.",
		"storage_encrypted = true\nkms_key_id = aws_kms_key.data.arn"},
	"IAC-TF-HARDCODED": {"IAC-TF-HARDCODED", "terraform", "Hardcoded credential in Terraform", model.SeverityHigh, "CWE-798",
		"A password, token, or key is stored as a literal string in Terraform code.",
		"Use a secret manager data source or variables marked sensitive and supplied from the environment.",
		"variable \"db_password\" {\n  type = string\n  sensitive = true\n}"},
	"IAC-GHA-INJECTION": {"IAC-GHA-INJECTION", "github_actions", "GitHub event data used directly in run script", model.SeverityHigh, "CWE-94",
		"Untrusted github.event fields are interpolated directly into a shell run step, allowing script injection.",
		"Pass event values through environment variables and quote them in the script.",
		"env:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo \"$TITLE\""},
	"IAC-GHA-UNPINNED": {"IAC-GHA-UNPINNED", "github_actions", "Third-party action not pinned to commit SHA", model.SeverityMedium, "CWE-1357",
		"A third-party action is referenced by a mutable tag instead of a full commit SHA.",
		"Pin third-party actions to a full 40-character commit SHA.",
		"uses: some-org/some-action@0123456789abcdef0123456789abcdef01234567"},
	"IAC-GHA-PR-TARGET": {"IAC-GHA-PR-TARGET", "github_actions", "pull_request_target trigger can expose secrets", model.SeverityHigh, "CWE-284",
		"Workflows triggered by pull_request_target run with base repository secrets and permissions.",
		"Use pull_request for untrusted code, or avoid checking out and executing PR code.",
		"on: [pull_request]"},
	"IAC-GHA-WRITE-ALL": {"IAC-GHA-WRITE-ALL", "github_actions", "Workflow permissions set to write-all", model.SeverityHigh, "CWE-250",
		"permissions: write-all grants every available write scope to all jobs.",
		"Set explicit least-privilege permissions per job.",
		"permissions:\n  contents: read"},
}

func Scan(ctx context.Context, root string, opts Options) ([]model.Finding, fileutil.Stats, []string) {
	files, stats, err := fileutil.Walk(root, fileutil.Options{
		Excludes: opts.Excludes, MaxFileBytes: opts.MaxFileBytes, IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, stats, []string{fmt.Sprintf("iac: %v", err)}
	}
	findings := map[string]model.Finding{}
	var warnings []string
	for i := range files {
		f := files[i]
		select {
		case <-ctx.Done():
			return mapToSlice(findings), stats, append(warnings, "iac: cancelled")
		default:
		}
		switch {
		case f.Lang == "dockerfile":
			scanDockerfile(&f, findings)
		case f.Lang == "docker-compose":
			scanCompose(&f, findings)
		case f.Lang == "terraform":
			scanTerraform(&f, findings)
		case isWorkflowPath(f.RelPath) && (f.Lang == "yaml"):
			scanWorkflow(&f, findings)
		case f.Lang == "yaml" && looksLikeKubernetes(f.Content):
			scanKubernetes(&f, findings)
		}
	}
	return mapToSlice(findings), stats, warnings
}

func mapToSlice(m map[string]model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(m))
	for _, f := range m {
		out = append(out, f)
	}
	// stable sort
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Location.File < out[i].Location.File || (out[j].Location.File == out[i].Location.File && out[j].Location.Line < out[i].Location.Line) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func addFinding(findings map[string]model.Finding, f *fileutil.SourceFile, ruleID string, lineNo int, line, verifyPattern string, extra map[string]any) {
	spec, ok := rules[ruleID]
	if !ok {
		return
	}
	if lineNo < 1 {
		lineNo = 1
	}
	if lineNo > len(f.Lines) {
		lineNo = len(f.Lines)
	}
	ctxLabel := blockContext(f.Lines, lineNo-1)
	start := lineNo - 2
	if start < 1 {
		start = 1
	}
	end := lineNo + 2
	if end > len(f.Lines) {
		end = len(f.Lines)
	}
	snippet := numberedSnippet(f.Lines, start, end)
	meta := map[string]any{
		"verify_pattern": verifyPattern,
		"iac_kind":       spec.Category,
		"line":           lineNo,
	}
	for k, v := range extra {
		meta[k] = v
	}
	finding := model.Finding{
		Engine:      model.EngineIaC,
		RuleID:      spec.ID,
		Category:    spec.Category,
		Title:       spec.Title,
		Severity:    spec.Severity,
		Status:      model.StatusPotential,
		Confidence:  80,
		CWEs:        []string{spec.CWE},
		Location:    model.Location{File: f.RelPath, Line: lineNo, EndLine: lineNo},
		Code:        strings.TrimSpace(line),
		Source:      spec.Category,
		Sink:        strings.TrimSpace(ctxLabel + "|" + line),
		Description: spec.Description,
		Impact:      "This configuration weakens the security posture of the deployed workload or infrastructure.",
		Remediation: spec.Remediation,
		FixExample:  spec.Fix,
		References:  []string{spec.CWE},
		Evidence: []model.Evidence{
			{Kind: "config", Label: "Configuration snippet", Content: snippet, File: f.RelPath, Line: lineNo},
		},
		Metadata: meta,
	}
	finding.Fingerprint = model.ComputeFingerprint(model.EngineIaC, ruleID, f.RelPath, spec.Category+"|"+normalizeWS(ctxLabel), normalizeWS(line))
	if _, exists := findings[finding.Fingerprint]; !exists {
		findings[finding.Fingerprint] = finding
	}
}

func normalizeWS(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func numberedSnippet(lines []string, start, end int) string {
	if start < 1 {
		start = 1
	}
	if end > len(lines) {
		end = len(lines)
	}
	var b strings.Builder
	for n := start; n <= end; n++ {
		fmt.Fprintf(&b, "%4d | %s\n", n, lines[n-1])
	}
	return strings.TrimRight(b.String(), "\n")
}

func blockContext(lines []string, idx int) string {
	if idx < 0 || idx >= len(lines) {
		return ""
	}
	indent := leadingSpaces(lines[idx])
	for j := idx; j >= 0 && j >= idx-20; j-- {
		trim := strings.TrimSpace(lines[j])
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if j != idx && leadingSpaces(lines[j]) < indent && strings.HasSuffix(trim, ":") {
			return trim
		}
	}
	return ""
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// ---------- Dockerfile ----------

var (
	dfFromRe     = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?`)
	dfUserRe     = regexp.MustCompile(`(?i)^\s*USER\s+(\S+)`)
	dfAddURLRe   = regexp.MustCompile(`(?i)^\s*ADD\s+.*(?:https?://|git@)`)
	dfSecretRe   = regexp.MustCompile(`(?i)^\s*(?:ENV|ARG)\s+.*?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*=?\s*([^\s]+)`)
	dfCurlShRe   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|ash)\b`)
	dfCopySensRe = regexp.MustCompile(`(?i)^\s*(?:COPY|ADD)\s+.*(?:\.env\b|id_rsa|id_ed25519|\.ssh\b|\.git\b|credentials|\.aws\b|secret)`)
	dfHealthRe   = regexp.MustCompile(`(?i)^\s*HEALTHCHECK\b`)
)

func scanDockerfile(f *fileutil.SourceFile, findings map[string]model.Finding) {
	hasUser := false
	nonRootUser := false
	hasHealth := false
	firstInstruction := 1
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		ln := i + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := dfFromRe.FindStringSubmatch(line); m != nil {
			image := m[1]
			if image != "scratch" {
				checkImage := image
				if at := strings.Index(checkImage, "@"); at >= 0 {
					checkImage = checkImage[:at]
				}
				lastSlash := strings.LastIndex(checkImage, "/")
				lastColon := strings.LastIndex(checkImage, ":")
				hasTag := lastColon > lastSlash
				tag := ""
				if hasTag {
					tag = checkImage[lastColon+1:]
				}
				if !hasTag || tag == "latest" {
					addFinding(findings, f, "IAC-DF-LATEST", ln, raw, `(?i)^\s*FROM\s+\S+`, nil)
				} else if !strings.Contains(image, "@sha256:") {
					addFinding(findings, f, "IAC-DF-UNPINNED", ln, raw, `(?i)^\s*FROM\s+\S+`, nil)
				}
			}
		}
		if m := dfUserRe.FindStringSubmatch(line); m != nil {
			hasUser = true
			u := strings.ToLower(m[1])
			if u != "root" && u != "0" {
				nonRootUser = true
			} else {
				addFinding(findings, f, "IAC-DF-ROOT", ln, raw, dfUserRe.String(), nil)
			}
		}
		if dfAddURLRe.MatchString(line) {
			addFinding(findings, f, "IAC-DF-ADD-URL", ln, raw, dfAddURLRe.String(), nil)
		}
		if m := dfSecretRe.FindStringSubmatch(line); m != nil {
			val := strings.Trim(m[1], `"'`)
			if !strings.HasPrefix(val, "$") && !strings.HasPrefix(val, "{") && strings.ToLower(val) != "value" && len(val) >= 4 {
				addFinding(findings, f, "IAC-DF-SECRET-ENV", ln, raw, dfSecretRe.String(), nil)
			}
		}
		if dfCurlShRe.MatchString(line) {
			addFinding(findings, f, "IAC-DF-CURL-SH", ln, raw, dfCurlShRe.String(), nil)
		}
		if dfCopySensRe.MatchString(line) {
			addFinding(findings, f, "IAC-DF-COPY-SENSITIVE", ln, raw, dfCopySensRe.String(), nil)
		}
		if dfHealthRe.MatchString(line) {
			hasHealth = true
		}
	}
	if !hasHealth {
		addFinding(findings, f, "IAC-DF-HEALTHCHECK", firstInstruction, dfHealthRe.String(), `(?i)^\s*HEALTHCHECK\b`, map[string]any{"absence_check": "healthcheck"})
	}
	if !nonRootUser && !hasUser {
		// No USER instruction means root is the effective user.
		ln := 1
		for i, l := range f.Lines {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(l)), "FROM ") {
				ln = i + 1
				break
			}
		}
		addFinding(findings, f, "IAC-DF-ROOT", ln, f.Lines[ln-1], `(?i)^\s*USER\s+`, map[string]any{"absence_check": "user"})
	}
}

// ---------- docker-compose ----------

var (
	composePrivRe  = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b`)
	composeHostNet = regexp.MustCompile(`(?i)^\s*network_mode\s*:\s*["']?host["']?`)
	composeSockRe  = regexp.MustCompile(`/var/run/docker\.sock`)
	composePassRe  = regexp.MustCompile(`(?i)(?:^|[\s"'\-])(?:[A-Z0-9_]*?(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY))\s*[:=]\s*["']?([^\s"']+)`)
	composeCapName = regexp.MustCompile(`(?i)\b(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_READ_SEARCH|NET_RAW|SYS_MODULE)\b`)
)

func scanCompose(f *fileutil.SourceFile, findings map[string]model.Finding) {
	inCapAdd := false
	capIndent := 0
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		ln := i + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ind := leadingSpaces(raw)
		if composePrivRe.MatchString(line) {
			addFinding(findings, f, "IAC-COMPOSE-PRIVILEGED", ln, raw, composePrivRe.String(), nil)
		}
		if composeHostNet.MatchString(line) {
			addFinding(findings, f, "IAC-COMPOSE-HOST-NET", ln, raw, composeHostNet.String(), nil)
		}
		if composeSockRe.MatchString(line) {
			addFinding(findings, f, "IAC-COMPOSE-DOCKER-SOCK", ln, raw, composeSockRe.String(), nil)
		}
		if m := composePassRe.FindStringSubmatch(line); m != nil {
			val := m[1]
			if !strings.HasPrefix(val, "$") && !strings.HasPrefix(val, "{") && val != "''" && val != `""` && len(val) >= 3 {
				addFinding(findings, f, "IAC-COMPOSE-PASSWORD", ln, raw, composePassRe.String(), nil)
			}
		}
		if strings.HasPrefix(line, "cap_add:") {
			inCapAdd = true
			capIndent = ind
			if composeCapName.MatchString(line) && strings.Contains(line, "[") {
				addFinding(findings, f, "IAC-COMPOSE-CAP", ln, raw, `(?i)cap_add\s*:\s*\[`, nil)
				inCapAdd = false
			}
			continue
		}
		if inCapAdd {
			if ind <= capIndent {
				inCapAdd = false
			} else if composeCapName.MatchString(line) {
				addFinding(findings, f, "IAC-COMPOSE-CAP", ln, raw, composeCapName.String(), nil)
			}
		}
	}
}

// ---------- Kubernetes ----------

var (
	k8sRunAsRootRe = regexp.MustCompile(`(?i)^\s*(?:runAsUser\s*:\s*0\b|runAsRoot\s*:\s*true\b)`)
	k8sPrivRe      = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b`)
	k8sEscRe       = regexp.MustCompile(`(?i)^\s*allowPrivilegeEscalation\s*:\s*true\b`)
	k8sHostPathRe  = regexp.MustCompile(`(?i)^\s*hostPath\s*:`)
	k8sHostNetRe   = regexp.MustCompile(`(?i)^\s*hostNetwork\s*:\s*true\b`)
	k8sImageRe     = regexp.MustCompile(`(?i)^\s*(?:-\s*)?image\s*:\s*(\S+)`)
	k8sNonRootRe   = regexp.MustCompile(`(?i)^\s*runAsNonRoot\s*:\s*true\b`)
	k8sRunUserRe   = regexp.MustCompile(`(?i)^\s*runAsUser\s*:\s*(\d+)`)
	k8sSecCtxRe    = regexp.MustCompile(`(?i)^\s*securityContext\s*:`)
	k8sAutomountNo = regexp.MustCompile(`(?i)^\s*automountServiceAccountToken\s*:\s*false\b`)
	k8sKindRe      = regexp.MustCompile(`(?m)^\s*kind\s*:\s*(\w+)`)
)

func looksLikeKubernetes(content string) bool {
	return regexp.MustCompile(`(?m)^\s*apiVersion\s*:`).MatchString(content) && regexp.MustCompile(`(?m)^\s*kind\s*:`).MatchString(content)
}

func isWorkloadKind(kind string) bool {
	switch kind {
	case "Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "ReplicationController":
		return true
	}
	return false
}

func scanKubernetes(f *fileutil.SourceFile, findings map[string]model.Finding) {
	kind := ""
	if m := k8sKindRe.FindStringSubmatch(f.Content); m != nil {
		kind = m[1]
	}
	hasNonRoot := false
	hasSecCtx := false
	hasAutomountFalse := false
	firstContainerLine := 0
	firstImageLine := 0
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		ln := i + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k8sRunAsRootRe.MatchString(line) {
			addFinding(findings, f, "IAC-K8S-RUNASROOT", ln, raw, k8sRunAsRootRe.String(), nil)
		}
		if k8sPrivRe.MatchString(line) {
			addFinding(findings, f, "IAC-K8S-PRIVILEGED", ln, raw, k8sPrivRe.String(), nil)
		}
		if k8sEscRe.MatchString(line) {
			addFinding(findings, f, "IAC-K8S-ALLOW-ESC", ln, raw, k8sEscRe.String(), nil)
		}
		if k8sHostPathRe.MatchString(line) {
			addFinding(findings, f, "IAC-K8S-HOSTPATH", ln, raw, k8sHostPathRe.String(), nil)
		}
		if k8sHostNetRe.MatchString(line) {
			addFinding(findings, f, "IAC-K8S-HOSTNET", ln, raw, k8sHostNetRe.String(), nil)
		}
		if k8sNonRootRe.MatchString(line) {
			hasNonRoot = true
		}
		if m := k8sRunUserRe.FindStringSubmatch(line); m != nil && m[1] != "0" {
			hasNonRoot = true
		}
		if k8sSecCtxRe.MatchString(line) {
			hasSecCtx = true
		}
		if k8sAutomountNo.MatchString(line) {
			hasAutomountFalse = true
		}
		if regexp.MustCompile(`(?i)^\s*containers\s*:`).MatchString(line) && firstContainerLine == 0 {
			firstContainerLine = ln
		}
		if m := k8sImageRe.FindStringSubmatch(line); m != nil {
			if firstImageLine == 0 {
				firstImageLine = ln
			}
			img := m[1]
			if !hasDigestOrTag(img) || imageTag(img) == "latest" {
				addFinding(findings, f, "IAC-K8S-LATEST", ln, raw, k8sImageRe.String(), nil)
			}
		}
	}
	if !isWorkloadKind(kind) {
		return
	}
	if !hasNonRoot {
		ln := firstContainerLine
		if ln == 0 {
			ln = firstImageLine
		}
		if ln == 0 {
			ln = 1
		}
		pat := `(?i)^\s*runAsNonRoot\s*:\s*true\b`
		addFinding(findings, f, "IAC-K8S-NOROOT", ln, f.Lines[ln-1], pat, map[string]any{"absence_check": "runAsNonRoot"})
	}
	if !hasSecCtx {
		ln := firstContainerLine
		if ln == 0 {
			ln = 1
		}
		pat := `(?i)^\s*securityContext\s*:`
		addFinding(findings, f, "IAC-K8S-SECCTX", ln, f.Lines[ln-1], pat, map[string]any{"absence_check": "securityContext"})
	}
	if !hasAutomountFalse {
		ln := 1
		pat := `(?i)^\s*automountServiceAccountToken\s*:\s*false\b`
		addFinding(findings, f, "IAC-K8S-SA-AUTOMOUNT", ln, f.Lines[ln-1], pat, map[string]any{"absence_check": "automountServiceAccountToken"})
	}
}

func hasDigestOrTag(image string) bool {
	if strings.Contains(image, "@sha256:") {
		return true
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	return lastColon > lastSlash
}

func imageTag(image string) string {
	if at := strings.Index(image, "@"); at >= 0 {
		return ""
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon > lastSlash {
		return image[lastColon+1:]
	}
	return ""
}

// ---------- Terraform ----------

var (
	tfPublicACLRe   = regexp.MustCompile(`(?i)^\s*acl\s*=\s*["']public-read(?:-write)?["']`)
	tfBlockPublicRe = regexp.MustCompile(`(?i)^\s*block_public_acls\s*=\s*false\b`)
	tfTightenRe     = regexp.MustCompile(`(?i)^\s*(?:block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b`)
	tfCIDRRe        = regexp.MustCompile(`(?i)cidr_blocks\s*=\s*\[[^\]]*0\.0\.0\.0/0`)
	tfPortRe        = regexp.MustCompile(`(?i)from_port\s*=\s*(\d+)`)
	tfProtoRe       = regexp.MustCompile(`(?i)protocol\s*=\s*["'](-1|all)["']`)
	tfActionRe      = regexp.MustCompile(`(?i)^\s*(?:actions\s*=\s*\[[^\]]*["']\*["']|"Action"\s*:\s*"\*")`)
	tfResourceRe    = regexp.MustCompile(`(?i)^\s*(?:resources\s*=\s*\[[^\]]*["']\*["']|"Resource"\s*:\s*"\*")`)
	tfEncFalseRe    = regexp.MustCompile(`(?i)^\s*(?:encrypted|storage_encrypted)\s*=\s*false\b`)
	tfHardcodedRe   = regexp.MustCompile(`(?i)^\s*(password|passwd|secret|secret_key|access_key|api_key|token|db_password)\s*=\s*"([^"$][^"]{3,})"`)
)

func scanTerraform(f *fileutil.SourceFile, findings map[string]model.Finding) {
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		ln := i + 1
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if tfPublicACLRe.MatchString(line) {
			addFinding(findings, f, "IAC-TF-PUBLIC-S3", ln, raw, tfPublicACLRe.String(), nil)
		}
		if tfBlockPublicRe.MatchString(line) || tfTightenRe.MatchString(line) {
			addFinding(findings, f, "IAC-TF-PUBLIC-S3", ln, raw, `(?i)block_public_acls\s*=\s*false`, nil)
		}
		if tfCIDRRe.MatchString(line) {
			openPort := false
			portDesc := "any"
			for j := i - 10; j <= i+10; j++ {
				if j < 0 || j >= len(f.Lines) {
					continue
				}
				if pm := tfPortRe.FindStringSubmatch(f.Lines[j]); pm != nil {
					if pm[1] == "22" || pm[1] == "3389" || pm[1] == "0" {
						openPort = true
						portDesc = "port " + pm[1]
					}
				}
				if tfProtoRe.MatchString(f.Lines[j]) {
					openPort = true
					portDesc = "all protocols"
				}
			}
			if openPort {
				addFinding(findings, f, "IAC-TF-OPEN-INGRESS", ln, raw, tfCIDRRe.String(), map[string]any{"detail": portDesc})
			}
		}
		if tfActionRe.MatchString(line) {
			for j := i - 10; j <= i+10; j++ {
				if j < 0 || j >= len(f.Lines) {
					continue
				}
				if tfResourceRe.MatchString(f.Lines[j]) {
					addFinding(findings, f, "IAC-TF-WILDCARD-IAM", ln, raw, tfActionRe.String(), nil)
					break
				}
			}
		}
		if tfResourceRe.MatchString(line) {
			// Also catch when resource precedes action.
			for j := i - 10; j <= i+10; j++ {
				if j < 0 || j >= len(f.Lines) {
					continue
				}
				if tfActionRe.MatchString(f.Lines[j]) {
					addFinding(findings, f, "IAC-TF-WILDCARD-IAM", j+1, f.Lines[j], tfActionRe.String(), nil)
					break
				}
			}
		}
		if tfEncFalseRe.MatchString(line) {
			addFinding(findings, f, "IAC-TF-UNENCRYPTED", ln, raw, tfEncFalseRe.String(), nil)
		}
		if m := tfHardcodedRe.FindStringSubmatch(line); m != nil {
			val := m[2]
			if !strings.HasPrefix(val, "var.") && !strings.HasPrefix(val, "data.") && !strings.Contains(val, "${") {
				addFinding(findings, f, "IAC-TF-HARDCODED", ln, raw, tfHardcodedRe.String(), nil)
			}
		}
	}
}

// ---------- GitHub Actions ----------

var (
	ghaRunEventRe = regexp.MustCompile(`(?i)^\s*(?:-\s*)?run\s*:.*\$\{\{\s*(?:github\.event\.|github\.head_ref)`)
	ghaUsesRe     = regexp.MustCompile(`(?i)^\s*(?:-\s*)?uses\s*:\s*([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)@(\S+)`)
	ghaPRTargetRe = regexp.MustCompile(`(?i)^\s*pull_request_target\s*:`)
	ghaWriteAllRe = regexp.MustCompile(`(?i)^\s*permissions\s*:\s*write-all\b`)
	sha40Re       = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

func isWorkflowPath(rel string) bool {
	p := filepath.ToSlash(rel)
	return strings.Contains(p, ".github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"))
}

func scanWorkflow(f *fileutil.SourceFile, findings map[string]model.Finding) {
	for i, raw := range f.Lines {
		line := strings.TrimSpace(raw)
		ln := i + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if ghaRunEventRe.MatchString(line) {
			addFinding(findings, f, "IAC-GHA-INJECTION", ln, raw, `\$\{\{\s*github\.event\.`, nil)
		}
		if m := ghaUsesRe.FindStringSubmatch(line); m != nil {
			owner, ref := strings.ToLower(m[1]), m[3]
			if owner != "actions" && owner != "github" && !sha40Re.MatchString(ref) {
				addFinding(findings, f, "IAC-GHA-UNPINNED", ln, raw, ghaUsesRe.String(), nil)
			}
		}
		if ghaPRTargetRe.MatchString(line) {
			addFinding(findings, f, "IAC-GHA-PR-TARGET", ln, raw, ghaPRTargetRe.String(), nil)
		}
		if ghaWriteAllRe.MatchString(line) {
			addFinding(findings, f, "IAC-GHA-WRITE-ALL", ln, raw, ghaWriteAllRe.String(), nil)
		}
	}
}

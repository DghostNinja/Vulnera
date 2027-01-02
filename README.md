<p align="center">
  <img src="assets/logo.svg" alt="Vulnera logo" width="96" height="96">
</p>

<h1 align="center">Vulnera</h1>

<p align="center">
  <strong>Application security testing platform</strong><br>
  Find, understand and fix security issues in your code, dependencies, infrastructure and live applications.
</p>

<p align="center">
  <sub>Runs locally · Your source code stays on your machine unless you explicitly enable an external AI provider</sub>
</p>

---

Vulnera is an application security tool you run on your own computer. Point it at an application and it looks for security problems in the code, the libraries it uses, the infrastructure files around it, and (optionally) the live website or API. It explains each problem, how to fix it, and helps you stay organised while you fix them.

Everything runs locally. Your source code never leaves your machine unless you, as admin, turn on an external AI provider and approve data sharing.

New to security tooling? That is fine. This page walks through everything you need to start using Vulnera. For a longer step-by-step guide with screenshots (installing, creating users, getting an AI key, enabling AI review), see the [illustrated user guide](doc/docs.md).


> **AI data warning:** Vulnera does **not** control where your codebase or findings go once they are sent to a cloud or third-party AI provider, or how that provider stores, logs, exposes or trains on them. Redaction reduces risk but is not a guarantee. If your source code is sensitive or you cannot accept that exposure, use a local AI model (Ollama or a local OpenAI-compatible server) or your own self-hosted model or gateway instead. External AI providers stay off until an admin explicitly enables them and approves data sharing.

![Overview](doc/img/02-overview.png)

## What you get

- **Code scanning (SAST)**: finds risky code patterns in Python, JavaScript/TypeScript, PHP, Java, Go, Ruby and C#, such as SQL injection, command injection, XSS, path traversal, weak auth, hardcoded secrets and more.
- **Secrets**: finds passwords, API keys and tokens accidentally written in code. Values are never shown or stored in plain text.
- **Dependencies (SCA)**: checks library versions against vulnerability databases (OSV, NVD, CISA KEV), flags typosquatting and end-of-life frameworks.
- **Infrastructure as code (IaC)**: reviews Dockerfiles, Docker Compose, Kubernetes, Terraform and GitHub Actions files.
- **Web and API testing (DAST / API security)**: checks a URL you own or a host you are allowed to test, safe and non-destructive. API checks can read an OpenAPI spec and look for auth and access control issues.
- **Verification**: each finding is re-checked and labelled. Only real evidence makes a finding "Confirmed".
- **Optional live app test**: if a project has a simple top-level `Dockerfile` with an `EXPOSE` port, the New scan form offers one checkbox to start the app in a disposable, resource-limited container and run a separate **Live app scan**. It is opt-in, uses fixed rules with no AI deciding anything, runs after the normal static scan without changing it, never mounts host folders or enables privileged mode, and always removes the container and image. Unsupported apps show a plain reason and you can paste a target URL instead. Available on host installs where Docker is available; the provided Docker images do not include a Docker client, so the option is shown disabled with the reason.
- **Threat modelling**: builds a threat model (STRIDE) for each project from the code, with a graph of assets, entry points, data stores and controls.
- **AI code review and validation (optional, with a clear setup warning)**: start with the local options (Ollama or a local OpenAI-compatible server) so code never leaves your machine, or connect your own self-hosted model or gateway. External APIs such as OpenCode Go with DeepSeek are also supported but send data to a third party you do not control; see the AI data warning above. When enabled, AI reads priority source files, reports its own grounded findings, validates every finding from all engines including its own, runs a second opinion on high/critical findings and merges duplicate root causes. AI findings are labelled AI review, require a real evidence quote from the file, stay in needs investigation and are never confirmed automatically. Every finished, cancelled, failed or interrupted scan has a **Rescan** button that queues a new scan with the same target and settings. Interrupted scans also get **Continue**, which resumes the same scan record from its last saved checkpoint. Completed AI review chunks, validation batches, triage and benchmark steps are not sent to the model again; only an in-flight call can repeat. A model must pass the built-in AI review benchmark (5 planted issues plus safe decoys) before it can automatically validate, reject or merge findings; unbenchmarked or failed models stay in suggestion-only mode. The benchmark runs automatically on the first scan that uses a new provider/model, so there is no button to click; it can also be re-run manually from AI analysis or with `vulnera ai benchmark --model <name>`. Every scan shows a pipeline status with the current step, the next step, and All stages complete when finished. Every scan page shows its own AI token total, prompt/completion split, calls, cost and models, and AI analysis shows the all-time token total across scans, chat, benchmarks and AI assistance. AI can reject false positives only with high confidence and evidence, never override a deterministically confirmed finding. All requests are redacted first and logged. A monthly AI budget cap can block external spend while leaving local models working. If no AI model is configured or a configured local endpoint is not reachable, the Projects and New scan pages show a warning that scans will rely on the built-in pattern engines only, and AI code review starts unticked.
- **CVE exposure dashboard**: the Overview page has a CVE intelligence card with a severity mix donut chart and a CVEs by project bar chart (stacked by severity), plus unique CVE counts, per-project exposure, vulnerability type/name, severity, affected package and fixed version, intel sources (OSV, NVD, CISA KEV, GitHub Advisory, Trivy DB, built-in SCA), exploit status, and remediation. The same CVE table is included in executive and technical reports.
- **Reports and CI**: export JSON, SARIF, CSV, Markdown, HTML, XML, PDF or a CycloneDX SBOM, with OWASP Top 10 compliance mapping and CVE exposure in reports. Reports identify the scanned project/codebase (name, repository, path, source ref, scan ID, scan date, scan duration and report generation date) on the cover and headers, download with descriptive file names, and stale reports can be deleted from the Reports table. The Overview and Projects dashboard pages show when each scan last ran. The HTML and PDF reports are styled, client-ready documents with a cover page, executive summary, charts, remediation priorities and full technical findings under your organisation's name and colour. Use the CLI in pipelines too.
- **Dashboard**: a web interface with projects, a plain Recent scans list showing each scan's project, engines, finding count and date, plus findings, filters, bulk actions, threat models, AI chat, audit log and settings.

## Install and start

You need one of: Docker, or Go 1.24 or newer.

### Option A: Docker, small core image (easiest)

This image (about 97 MB) contains Vulnera with its built-in scanning engines.

Prefer not to build? Pull the published image instead. It is built and pushed by CI from `main` and from release tags:

    docker pull ghcr.io/dghostninja/vulnera:latest
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
      -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
      ghcr.io/dghostninja/vulnera:latest

Or build it yourself:

    docker build -t vulnera:latest .
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
      -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
      vulnera:latest

Or with Compose:

    docker compose up -d vulnera

### Option B: Docker with extra free scanners included

This image (about 1.1 GB) also bundles semgrep, gitleaks, trivy, checkov and osv-scanner, and turns them on automatically.

Prefer not to build? Pull the published image (about 1.1 GB):

    docker pull ghcr.io/dghostninja/vulnera-tools:latest

Or build it yourself:

    docker build -t vulnera:tools -f Dockerfile.tools .
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
      -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
      vulnera:tools

Trivy needs a vulnerability database (about 157 MB compressed, 2 GB extracted). The image does not bake it in. Either let Trivy download it on the first online scan (can be slow), or supply a cache:

    # one-time populate: either download it inside the image, or load an
    # already-downloaded trivy-db.tar.gz / extracted directory
    scripts/setup-trivy-db.sh --download
    scripts/setup-trivy-db.sh /path/to/trivy-db.tar.gz
    # then run with the cache mounted; the adapter detects it and runs offline
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 -v vulnera-data:/data \
      -v vulnera-trivy:/opt/trivy-cache:ro -e VULNERA_ADMIN_PASSWORD=change-me vulnera:tools

When `/opt/trivy-cache/db/trivy.db` and `metadata.json` exist, Vulnera automatically adds `--skip-db-update --skip-java-db-update --offline-scan` so trivy never stalls on the network. The Compose tools profile already mounts the `vulnera-trivy` volume at `/opt/trivy-cache`; populate it once with `scripts/setup-trivy-db.sh`.

ZAP is not bundled in the image. Vulnera talks to a ZAP daemon over its REST API (native, no zap-cli needed). Start a daemon and point `ZAP_API_URL` at it:

    zaproxy -daemon -silent -host 127.0.0.1 -port 8090 -config api.disablekey=true

    export ZAP_API_URL=http://127.0.0.1:8090
    export ZAP_API_KEY=your-api-key        # only if the daemon requires one

Run the CLI or server with those environment variables set (inside Docker, use `--network host` or a routable ZAP address). By default Vulnera runs ZAP spider plus passive scan (safe). Set `ZAP_ACTIVE_SCAN=1` to opt in to active scanning. The Integrations page reports ZAP as available when the daemon answers.

### Option C: Run from source

    go build -o vulnera ./cmd/vulnera
    VULNERA_ADMIN_PASSWORD=change-me ./vulnera serve --addr 127.0.0.1:8080

### Open the dashboard

Go to http://127.0.0.1:8080 and sign in as user `admin` with the password you passed in `VULNERA_ADMIN_PASSWORD`. If you did not set a password, Vulnera prints a random one once in the terminal on first start.

Data is stored in `/data` in Docker, or `~/.vulnera` when running the binary. Change that with `VULNERA_DATA_DIR`. Back up that folder to keep your findings and keys.

## Your first scan in five minutes

1. **Add your code.** Open **Projects**. Pick how you want to add the codebase:
   - **Local folder**: type the full path of a folder on the machine running Vulnera.
   - **Git repository**: paste a public or private repository URL (plus a token for private repos).
   - **Upload archive**: upload a `.zip` or `.tar.gz` of the project. Handy when the repo is private or the code lives on another machine.
2. **Run a scan.** Open **New scan**, choose the project, keep the scan types you want (SAST, SCA, Secrets, Infrastructure for source code), then click to start. Progress is shown live and you can cancel it.
3. **Read the results.** Go to **Vulnerabilities** or a specific page such as **SAST**. Use the tabs (Confirmed, High confidence, Potential, Needs investigation, Rejected, Fixed) and click any row to see details.
4. **Fix it.** Each finding shows the file and line, the risky code, why it matters, and a suggested fix with an example. You can change status, assign it to someone, leave comments and ask for an AI review.

## What the finding statuses mean

- **Confirmed**: Vulnera re-checked it and found solid evidence it is real.
- **High confidence**: strong evidence, worth fixing.
- **Potential**: a pattern match that needs a human look.
- **Needs investigation**: depends on how your app really works.
- **Rejected**: false positive or a duplicate of another finding, with a recorded reason.
- **Fixed**: you marked it as fixed.

Only deterministic evidence ever makes something Confirmed. AI cannot do that.

## Optional: turn on AI

AI is off by default. You need three things: a provider, a key, and two privacy switches.

Quick version for OpenCode Go with DeepSeek:

1. Sign in at opencode.ai, create an API key in the Go console, copy it.
2. In Vulnera open **Settings**.
3. Under **AI providers**, click **Add provider**:
   - Name: `opencode-go`
   - Type: `External OpenAI compatible`
   - Base URL: `https://opencode.ai/inference/go/openai/v1`
   - Model: `deepseek-v4.1-flash`, Fast model: `deepseek-v4.1-flash-fast`
   - Extra headers (JSON): `{"x-opencode-session":"vulnera-scanner"}`
   - Tick **External provider**
4. Turn on **Enable external providers** and **Approve data sharing** (both required, and Vulnera asks you to confirm).
5. Scroll to **BYOK keys**, click **Add key**, choose provider `opencode-go`, owner `workspace`, paste the key. After saving, only the last 4 characters are shown.
6. Tick **AI code review and validation** when creating a scan (or pass `--ai` to the CLI), or click **Request AI review** on any finding.

What AI does during a scan:

- Reads redacted snippets around findings and writes investigation notes. It cannot confirm findings.
- Reviews low-confidence and external tool findings for false positives. If it is strongly sure (75% or more) that a finding is a false positive, the finding is set to Rejected with the model's reason saved as evidence.
- Every request is redacted, checked again for leaked secrets, and logged under **AI analysis**.

No budget? Use Ollama with a local model instead: run `ollama serve`, pull a model, add a provider of type `Ollama` at `http://127.0.0.1:11434`, and no key or external sharing is needed.

## Using the command line

The same engine is available without the dashboard.

    ./vulnera scan ./my-project                          # scan a folder
    ./vulnera scan ./my-project --type sast,secrets      # pick scan types
    ./vulnera scan ./my-project --ai --tools             # with AI and external tools
    ./vulnera scan ./my-project --format json --out result.json
    ./vulnera scan --type dast --target https://staging.example.com --max-req 200
    ./vulnera import --zip app.zip --name my-app         # import an archive
    ./vulnera import --git https://github.com/org/repo.git --name my-app --token-env GITHUB_TOKEN
    ./vulnera threatmodel --project my-app               # build the threat model
    ./vulnera gate --scan latest --fail-on high         # fail CI on high or worse
    ./vulnera report --format sarif --kind tech --scan latest --out results.sarif
    ./vulnera benchmark                                  # run the test suite
    ./vulnera intel sync                                 # update vulnerability data

Exit codes for automation: 0 means pass, 1 means the gate failed, 2 means an error happened.

Use `./vulnera <command> --help` for every flag.

## Keeping track of findings

- **Filters**: filter by project, severity, status, engine, or search text. Filters stay in the URL so you can bookmark or share them.
- **Bulk actions**: tick several rows, then set a status or assign an owner for all of them at once.
- **Project context**: the bar at the top shows which project you are working in. On Overview you can scope the whole page to one project using the Project selector.
- **Threat modelling**: open **Threat modelling** (after Threat intel) or click **Threat model** on a project to see the system graph, threats by STRIDE category, controls and gaps.
- **Reports**: open **Reports** to generate a clean summary for managers or a technical report for engineers.

## Docker images

| Image | Size | What is inside |
| --- | --- | --- |
| `vulnera:latest` | about 97 MB | Vulnera with built-in engines |
| `vulnera:tools` | about 1.1 GB | The same plus semgrep, gitleaks, trivy, checkov, osv-scanner |

Use one service at a time on a data volume. The tools image targets linux/amd64. ZAP is not bundled: the zap-cli adapter works when `zap-cli` is on PATH and a ZAP daemon is running.

## Privacy and safety

- Source code stays local unless an admin turns on external providers and approves data sharing.
- Prompts sent to AI are redacted, then scanned again for escaped secrets. If anything slips through, the call is stopped.
- Provider keys are encrypted at rest with AES-256-GCM. The API only returns metadata and the last 4 characters.
- Passwords use PBKDF2-HMAC-SHA256 (210,000 rounds). Sessions use HttpOnly cookies. Actions that change data need the `X-Vulnera-Request: 1` header.
- Vulnera never edits your code on its own. Patches need explicit approval, and risky actions ask for confirmation first.

## If something goes wrong

- **"AI unavailable"**: no usable provider. Add a provider and its key in Settings, then turn on both external switches for external providers.
- **External provider blocked**: both "Enable external providers" and "Approve data sharing" must be on.
- **Forgot the admin password**: if this is a fresh install with no admin yet, start again with `VULNERA_ADMIN_PASSWORD`. Otherwise ask another admin to create a new admin account.
- **Port already in use**: start with another address, for example `--addr 127.0.0.1:8081`.
- **Trivy slow on first run**: it is downloading its vulnerability database.

## Automation, triage and proof

- **Proof-based confirmation**: DAST and API findings carry reproduction proof (request, response excerpt, HTTP status, timing). Safe GET proofs can be replayed from the finding page to confirm they still reproduce.
- **Pull-request scanning**: `vulnera scan . --diff-base origin/main --pr owner/repo#123 --fail-on high` scans only changed lines, posts inline GitHub review comments, and fails the gate only on new or changed findings.

## CI/CD

Ready-to-copy templates live in `ci/`, with a complete setup guide in `doc/docs.md` under **CI/CD pipeline setup**.

- **GitHub Actions**: copy `ci/github-actions.yml` to `.github/workflows/vulnera.yml`. It builds Vulnera on the runner, scans changed PR lines with inline review comments, gates on high severity, uploads SARIF to code scanning, and always publishes `vulnera-reports` as an artifact with technical and executive PDF and HTML reports. The workflow is verified end to end on a real pull request.
- **Prebuilt image in your CI**: `ci/github-actions-prebuilt.yml` runs the same PR diff scan, gate, reports and SARIF upload by pulling `ghcr.io/dghostninja/vulnera-tools:<tag>` instead of building Vulnera on the runner, so it saves build time and CI minutes (useful on private repositories with metered minutes). Pin a release tag or digest instead of `latest` for repeatable scans. The image is published by `.github/workflows/publish.yml` on every push to `main` and on `v*` tags: to GHCR always, and to Docker Hub as well when the repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` are set. A package must be Public in the repository's Packages section for anonymous pulls from other repositories. The prebuilt template is verified end to end on a real fork (pull request diff scan and full push scan, including the gate failing on high findings with reports and SARIF still uploaded).
- **AI is optional in CI**: all default templates run with AI off, no provider and no API key; gate, reports, SARIF and dashboard upload are complete without it. For a ready AI-enabled copy use `ci/github-actions-ai.yml` or the **with AI review** cards on the CI/CD page: they add `--ai` and need a provider config plus key in the runner (see section 6 of `doc/docs.md`).
- **Token and permissions**: normal GitHub Actions use the built-in `secrets.GITHUB_TOKEN` passed as `GITHUB_TOKEN`; the workflow declares `contents: read`, `pull-requests: write` and `security-events: write`. For restricted organisations or a private Vulnera fork, use repository secrets named `VULNERA_GITHUB_TOKEN` and `VULNERA_REPO_TOKEN`; never put tokens on command lines or commit them. For private repositories imported into the server, use `vulnera import --git ... --token-env GITHUB_TOKEN`.
- **Send CI scans to your own Vulnera server**: create a personal access token in Settings, add repository secrets `VULNERA_URL` and `VULNERA_TOKEN` (optional `VULNERA_PROJECT`), and the workflow's final step uploads the scan to your self-hosted dashboard even when the gate fails. See **Send CI scans to your own Vulnera server** in `doc/docs.md` under CI/CD pipeline setup. Verified end to end on a real GitHub Actions run against a temporary self-hosted server (token auth, scan uploaded, duplicate upload deduped).
- **Gate behaviour**: `--fail-on high` exits 1 on a failing finding; exit 0 passes and exit 2 is an error. The workflow keeps report generation and artifact upload running even when the gate fails, then fails in a separate final gate step so a red check is clear.
- **GitLab, Bitbucket, Jenkins and generic runners**: templates use the same CLI commands. GitLab CI scans merge request diffs and stores SARIF plus reports as artifacts; GitLab/Bitbucket/Jenkins do not receive GitHub inline PR comments from the CLI. See `ci/gitlab-ci.yml`, `ci/bitbucket-pipelines.yml`, `ci/generic.sh` and the CI/CD page snippets.
- **Triage workflow**: findings get SLA due dates by severity, can be assigned, accepted-risk waived with an expiry date, and pushed to GitHub Issues in one click. Waived findings stop alerting and gate failures until expiry.
- **Scheduled scans and alerts**: schedule recurring scans per project from Settings, and send alerts through generic HMAC-signed webhooks, Slack, Discord, Telegram or email. Events: `scan.completed`, `finding.new_high`.
- **AI budget cap**: optional monthly USD limit for external AI providers only. Local providers keep working when the cap is hit.

## Known limits

- Code scanning uses heuristic parsing rather than full compiler analysis, so always review findings. Accuracy claims only cover the included benchmark fixtures, not every real codebase.
- Web scanning probes are safe, non-destructive checks. Vulnera does not try to exploit anything.
- Threat model controls are observations from the code, not proof that a control is complete.
- The PDF writer is minimal.

## For developers

    go build ./...
    go vet ./...
    go test -count=1 ./...
    ./vulnera benchmark

The codebase is Go with only two outside dependencies (`mattn/go-sqlite3` and `yaml.v3`). The dashboard is plain embedded JavaScript and CSS with no build step. User and operator documentation lives in `doc/docs.md`.

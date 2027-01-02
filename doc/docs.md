# Vulnera user guide

> **AI data warning:** Vulnera cannot control where your codebase or findings go after they are sent to a cloud or third-party AI provider, or how that provider stores, logs, exposes or trains on them. Redaction lowers risk but is not a guarantee. For sensitive code use a local AI model (Ollama or local OpenAI-compatible server) or your own self-hosted model or gateway. External providers are off until an admin enables them and approves data sharing.

Vulnera is an application security platform you run yourself. It scans source code, dependencies, infrastructure files, web targets and APIs, verifies what it finds, explains how to fix it, and lets an AI model you choose help with investigation and false-positive review.

This guide covers the everyday tasks: signing in, creating users, adding code, running scans, enabling AI, and reading results. Every screenshot is from the running product.

## 1. Start Vulnera

Pick one of these.

**Docker, lightweight core image (about 97 MB):**

Published image, built and pushed by CI from `main` and release tags:

    docker pull ghcr.io/dghostninja/vulnera:latest
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
      -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
      ghcr.io/dghostninja/vulnera:latest

Or build it yourself:

    docker build -t vulnera:latest .
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
      -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
      vulnera:latest

**Docker with external scanners bundled (semgrep, gitleaks, trivy, checkov, osv-scanner):**

Published image (about 1.1 GB):

    docker pull ghcr.io/dghostninja/vulnera-tools:latest

Or build it yourself:

    docker build -t vulnera:tools -f Dockerfile.tools .
    docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
      -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
      vulnera:tools

**Docker Compose:**

    docker compose up -d vulnera                 # core on http://127.0.0.1:8080
    docker compose --profile tools up -d vulnera-tools   # tools on http://127.0.0.1:8081

Use either `vulnera` or `vulnera-tools`, not both on the same data volume at once.

**From source (Go 1.24):**

    go build -o vulnera ./cmd/vulnera
    VULNERA_ADMIN_PASSWORD=change-me ./vulnera serve --addr 127.0.0.1:8080

Open the URL in a browser. Data is stored in `~/.vulnera` by default, or `/data` in Docker, or wherever `VULNERA_DATA_DIR` points.

## 2. Sign in

![Login page](img/01-login.png)

The first time the server starts it creates an `admin` account.

- If you started it with `VULNERA_ADMIN_PASSWORD`, use that password.
- If you did not set it, a random password is printed once in the server console on first start.

After signing in you land on the Overview page.

![Overview](img/02-overview.png)

Use the **Project** selector at the top of Overview to scope every number and chart to one project. Choose "All projects" to go back to the global view.

![CVE exposure dashboard](img/15-cve-dashboard.png)

The **CVE exposure** card lists known CVEs in project dependencies: unique CVE count, critical/high totals, CISA KEV and known-exploit counts, intel sources, a per-project summary and a CVE table with the CVE ID and aliases, CVE name and vulnerability type, severity, affected package with fixed version, affected projects, intel flags, and plain remediation text. It respects the project filter and looks the same on mobile (rows stack into labelled cards). The card also includes two charts that follow the same project filter: a CVE severity mix donut with a colour legend and counts, and a CVEs by project bar chart with each bar stacked by severity (critical, high, medium, low) and a count axis from 0 to the highest project total.

## 3. Create users and roles

Go to **Settings** and scroll to **Users**. Administrators and analysts can work with projects; only administrators can manage users, keys and settings.

![Users](img/06-users.png)

To add a person:

1. Open **Users** in the sidebar (or the Users section in Settings).
2. Enter a username, a password of at least 8 characters, and pick a role.
3. Click **Create user**.

Roles in plain terms:

- **admin** sees every project and can change settings, AI providers, keys, users, and approve or apply patches.
- **analyst** can create projects and scans, triage findings, comment, and run AI review on findings.
- **viewer** can only read.

A non-admin user only sees projects they are a member of. To give access, an admin adds the user as a project member (`POST /api/projects/<project-id>/members` with `{"user_id":"usr_..."}`).

## 4. Add a codebase

Open **Projects**. There are three ways to add code.

![Projects and import options](img/03-projects-import.png)

**A. Folder already on this machine**

Choose **Local path**, give the project a name and the absolute folder path, then **Create project**.

**B. Git repository, public or private**

Choose **Git repository**, paste the repository URL, optionally a branch, and for private repositories paste a personal access token (GitHub: Settings, Developer settings, Personal access tokens, fine-grained or classic with read access to the repo; GitLab uses a Project or Personal access token with `read_repository`).

Click **Clone and import**. The token is sent to git through a temporary askpass helper (it never appears in the URL or process list), stored encrypted in Vulnera's key manager, and never displayed again. Later use **Sync repository** on the project page to pull the latest code.

**C. Zip or tar.gz archive**

Choose **Upload archive**, pick the file (zip or tar.gz, up to 256 MB), and click **Upload and import**. A single top-level folder such as `repo-main/` is removed automatically. Unsafe entries (path traversal, symlinks) are blocked. **Replace archive** on the project page swaps in new code later.

You can also import from the CLI:

    ./vulnera import --zip app.zip --name my-app
    ./vulnera import --git https://github.com/org/private-repo.git --name my-app --token-env GITHUB_TOKEN
    ./vulnera import --git https://github.com/org/private-repo.git --name my-app --username me --token-env GIT_TOKEN

## 5. Run a scan

Open **New scan**, pick the project, choose scan types, and run it.

- **SAST**, **SCA**, **Secrets**, **Infrastructure** work on source code.
- **DAST** and **API security** need a target URL (and an OpenAPI file for API checks).
- Tick **Use installed external tools** to run semgrep, gitleaks, trivy, checkov, osv-scanner or zap-cli when they are on PATH (the tools Docker image has them).
- Tick **AI code review and validation** to let the configured model review priority source files itself, validate every finding from all engines including its own, run a second opinion on high/critical findings and merge duplicate root causes. AI-discovered findings are marked **AI review**, must quote real code at real lines, stay as needs investigation and are never confirmed automatically. AI can reject a finding only with a confidence of 85 or higher plus a written reason and evidence, and it can never override a deterministically confirmed finding. Limits per scan: 16 chunks of up to 9 KB from priority files, at most 32 model calls and 6 AI findings per chunk. The scan page shows what the AI reviewed, proposed, validated, rejected and merged. This is the AI-first layer on top of the deterministic engines; weak local models may be noisy, so use the best model you have and review AI-only findings before fixing. A benchmark of AI accuracy is still future work.
- If no AI model is configured or a configured local model is not reachable, the Projects page, project page and New scan page show a **No AI model is configured / AI model is not reachable** warning. Scans will then use only the built-in pattern engines, which can produce more false positives and weaker fix suggestions. AI assistance is unticked by default in that state; connect a local model or add a provider key in **Settings** to enable it.
- **Also start the app in a safe container and test it live** appears when the project has a simple top-level `Dockerfile` with an `EXPOSE` port and Vulnera can reach Docker. Leave it unticked and nothing changes. When ticked, the normal static scan runs first exactly as before, then Vulnera builds the image, starts the app in a disposable container with dropped capabilities, no-new-privileges, memory/CPU/process limits and a random localhost-only port, waits for it to answer, runs a separate DAST scan and removes the container and image. The extra scan appears as **Live app scan** with its own scan ID and date. If the build or startup fails, you get a clear failed scan with the reason and the static scan stays untouched. No AI is involved in starting the app or choosing its URL. This first version skips apps that need databases, migrations or Docker Compose, and it is disabled in the provided Docker images because they do not include a Docker client.

![Optional live app test on New scan](img/18-live-app-scan.png)

![AI setup warning on New scan](img/19-ai-setup-warning.png)

Scan progress is live on the scan page with a pipeline status showing the current step and next step, and you can cancel at any time (it asks for confirmation first). Finished, cancelled, failed or interrupted scans have a **Rescan** button on the scan page and in Scan history that queues a new scan with the same project, target and settings. Only scans with status **Interrupted** also get a **Continue** button; it resumes the same scan record with the same settings, keeps its ID and links, and continues from the last saved checkpoint instead of restarting finished work. Checkpoints are saved after verification, investigation, AI triage, AI review progress (per reviewed chunk and validation batch) and benchmark progress. Completed AI review chunks and benchmark steps are not sent to the model again; only a call that was in flight when the server stopped is repeated. Interrupted scans created before checkpoint support restart once. Viewer accounts see neither button. Scans also run from the CLI:

    ./vulnera scan ./my-project
    ./vulnera scan ./my-project --type sast,secrets
    ./vulnera scan ./my-project --ai --tools
    ./vulnera scan ./my-project --run-app
    ./vulnera gate --scan latest --fail-on high

![Scan history](img/09-scan-history.png)

## 6. Enable AI (optional, bring your own key)

Vulnera ships with AI off for external services and never sends code anywhere without permission. You only need three things: a provider block, a key, and the two privacy switches.

### 6a. Get a key (OpenCode Go example)

Vulnera works with any OpenAI-compatible endpoint, Ollama, or OpenCode Go.

For OpenCode Go with DeepSeek:

1. Sign in at https://opencode.ai and open the Console (the Go section, https://opencode.ai/v2/docs/console/go/).
2. Create an API key and copy it. You will not see the full key again.
3. Note the base URL: `https://opencode.ai/inference/go/openai/v1`
4. OpenCode Go requires a session header on each request. Vulnera supports extra headers per provider; use `x-opencode-session` with any short value, for example `vulnera-scanner`.
5. Models used here: `deepseek-v4.1-flash` (main) and `deepseek-v4.1-flash-fast` (fast tasks).

Using Ollama instead? Run `ollama serve` and pull a model such as `qwen2.5-coder:7b`; leave the base URL as `http://127.0.0.1:11434` and no key is needed.

### 6b. Add the provider in the dashboard

Go to **Settings**, section **AI providers**.

![Settings and AI providers](img/05-settings.png)

1. Click **Add provider**.
2. Name: `opencode-go`
3. Type: `External OpenAI compatible`
4. Base URL: `https://opencode.ai/inference/go/openai/v1`
5. Model: `deepseek-v4.1-flash`; Fast model: `deepseek-v4.1-flash-fast`
6. Extra headers (JSON): `{"x-opencode-session":"vulnera-scanner"}`
7. Tick **External provider**.
8. Turn on **Enable external providers** and **Approve data sharing**. Because these allow data to leave the machine, Vulnera asks you to confirm in a dialog.
9. Click **Save AI settings**.

Then scroll to **BYOK keys** and click **Add key**: provider `opencode-go`, owner `workspace`, paste the API key. Keys are write-only in the interface: after saving you only see the last four characters.

![BYOK keys](img/05b-settings-keys.png)

You can test the provider with **Test** on the key row, or from the CLI with `./vulnera ai test`. The same settings can be applied with the API:

    curl -X POST http://127.0.0.1:8080/api/keys \
      -H 'X-Vulnera-Request: 1' -H 'Content-Type: application/json' \
      -b cookies.txt -d '{"owner":"workspace","provider":"opencode-go","label":"OpenCode Go","value":"YOUR_KEY"}'

### 6c. What AI does during a scan

When **AI code review and validation** is ticked (or `--ai` on the CLI):

1. **AI code review**: the model reads selected priority source files in line-numbered chunks and proposes its own findings. Each candidate must quote exact code at the claimed lines; anything that cannot be grounded in the real file is dropped before it becomes a finding. AI candidates are marked **AI review**, stay as needs investigation and are never confirmed automatically.
2. **Investigation**: the model reads redacted snippets around findings and records hypotheses and missing evidence. It never confirms a finding.
3. **False-positive triage**: for low-confidence findings (and findings from external tools and DAST), the model is asked for a JSON verdict using only the supplied evidence: `true_positive`, `false_positive`, or `uncertain`.
   - `false_positive` with at least 75% confidence downgrades the finding to **Rejected**, with the model's reason stored as evidence and in the verification checks.
   - `true_positive` is recorded as supporting evidence but does **not** confirm the finding. Only deterministic evidence confirms a finding.
   - `uncertain` leaves the status alone.
4. **Validation of all findings**: the AI review layer checks every surviving finding from every engine and its own candidates. A rejection needs 85% or higher confidence, a written reason and cited evidence; deterministically confirmed findings are protected. High and critical findings get an adversarial second opinion; a first-pass false-positive verdict only becomes Rejected if the second opinion agrees. High/critical findings the second opinion thinks are overstated can be downgraded one severity level.
5. **AI duplicate merging**: deterministic duplicate suppression runs before AI and always. After validation, AI groups remaining findings that share a root cause, only within the same file or category, and merges their evidence and sources onto one finding.
6. **Provenance**: the finding detail page shows the AI verdict, confidence, reason, cited evidence, second opinion and merged sources.

7. **Model quality gate**: before a model can automatically validate, reject false positives or merge duplicates, it must pass the fixed benchmark in `benchmarks/ai-review` (5 planted issues in vulnerable/app.py, safe decoys in safe/app.py, seeded true and false findings). It runs **automatically** inside the first scan that uses a new provider/model, right after the deterministic engines finish and before AI review, so no manual button is required. The result is stored and reused on later scans. It can also be re-run manually from **AI analysis > Model benchmark** or with `vulnera ai benchmark --provider <name> --model <small-model>`. When testing manually, use a small or local model so you do not burn your main paid model quota. A model passes when recall is at least 50%, precision at least 70%, false rejections of true positives at most 20%, safe-file false positives are zero and fix quality is at least 60%. Qualified models get the full pipeline above. Unbenchmarked or failed models run in suggestion-only mode: they may still propose grounded findings labelled AI suggestion, but they cannot reject existing findings or merge duplicates. The gate is stored per provider and model.
8. **Token usage display**: every scan page shows an AI token usage card with total tokens, prompt and completion tokens, number of calls, cost and models used for that scan. **AI analysis** shows the all-time total across all scans, chat, benchmarks and AI assistance, plus the per-call audit log. Token counts come from the provider response and all AI calls during a scan are tagged with its scan ID.

![AI model benchmark and total token usage](img/21-ai-usage-analysis.png)

![AI token usage for one scan](img/22-ai-usage-scan.png)

9. **Pipeline progress and next step**: scan pages and the scan history table show a stepper: Engines, AI benchmark, AI review, Finalizing (AI steps appear only when AI is enabled for that scan). Active scans show the current step and a next-step line such as "Next: AI review"; queued scans show "Queued · Next: Engines"; finished scans show "All stages complete"; failed or cancelled scans say where they stopped. The page refreshes automatically while a scan is active, so the step and next line update live, including during the automatic AI benchmark.

![Scan pipeline status](img/23-scan-pipeline.png)

![AI review details on a finding](img/20-ai-review-finding.png) Rejected findings stay visible under Rejected with the reason. Scan warnings report how many files and chunks were reviewed, candidates proposed and accepted, findings validated, false positives rejected, duplicates merged and calls used. Limits protect cost and time: 16 chunks of up to 9 KB from priority files, 6 AI findings per chunk and 32 model calls per scan.

Every AI request is redacted first and scanned again after redaction; if a secret pattern survives, the call is aborted. Every call is listed under **AI analysis** with provider, model, task, tokens and any error.

![AI analysis and audit](img/10-ai-analysis.png)

**One finding at a time**: open any finding and click **Request AI review** in the Actions panel. You get the verdict back in a few seconds and the timeline records it.

## 7. Work with findings

Open **Vulnerabilities** (or a single engine page like SAST). With a project filter the page shows a context bar with the project name.

![Findings for one project](img/07-findings-project.png)

- Status tabs: Confirmed, High confidence, Potential, Needs investigation, Rejected, Fixed, New in latest scan, Regressed. Counts are live.
- Select rows with checkboxes to open the bulk bar: set a status or assign an owner.
- Click a row for the finding detail.

![Finding detail](img/08-finding-detail.png)

On the detail page you see the code, source and sink, execution path, evidence, verification checks, AI triage notes, remediation guidance with a corrected example, patch preview, comments, assignment, timeline and related findings.

Statuses in plain terms:

- **Confirmed**: deterministic evidence proves the issue.
- **High confidence**: strong evidence, small residual doubt.
- **Potential**: pattern or heuristic match worth reviewing.
- **Needs investigation**: business logic or context-dependent.
- **Rejected**: false positive or duplicate, with a reason recorded.
- **Fixed**: you marked it fixed.

Patches are never applied automatically. **Approve patch** and **Apply patch** both ask for confirmation; applying changes files only after approval, and only admins can do it. Status changes, deletes, scan cancellation and enabling external AI also ask for confirmation.

## 8. AI chat

Open **AI chat** in the sidebar. Pick a provider and model, optionally attach a project, finding or scan as context, and ask a question. Replies come only from the configured provider; if no provider is reachable you get a clear error, never a made-up answer.

![AI chat](img/11-ai-chat.png)

## 9. Threat modelling

**Threat modelling** sits right after Threat intel. Pick a project (or open the project and click **Threat model**).

![Threat modelling](img/04-threat-model.png)

Vulnera builds a STRIDE model from repository evidence: detected stack and frameworks, discovered routes, auth checks near each route, data stores and external integrations, and security controls found in code. You get a system graph with trust boundaries, risk summed by STRIDE category, a threat register with evidence and mitigations, observed controls, gaps and the entry point list. It regenerates automatically after server scans; use **Regenerate model** to refresh on demand.

## 9b. Automation, triage and proof

- **Reproduction proof**: DAST and API findings store the safe request, response excerpt, HTTP status and timing. Open a finding and use **Replay proof** to resend a safe GET request and re-check the result.
- **Triage workflow**: on any finding you can set a due date (new findings get one from the severity SLA: critical 7 days, high 14, medium 30, low 90), accept risk with a waiver that expires on a chosen date, and create a GitHub issue. Waived findings do not trigger alerts or fail gates until the waiver expires.
- **Scheduled scans**: in Settings add a schedule per project (every N minutes, scan types, AI and tools toggles). The server runs due schedules automatically.
- **Alert webhooks**: in Settings add channels. Generic webhooks are signed with `X-Vulnera-Signature: sha256=...` using your secret. Slack, Discord and Telegram use their incoming webhook URLs (Telegram also needs a chat id). Email uses an `smtp://user:pass@host:port?to=you@example.com` URL. Use **Test** to send a test message. Events: `scan.completed` and `finding.new_high`.
- **AI budget**: set a monthly USD cap for external providers; local providers keep working when the cap is reached.
- **Pull-request scanning in CI**: `vulnera scan . --diff-base origin/main --pr owner/repo#123 --fail-on high` scans only changed lines, posts inline GitHub comments and gates only on changed findings.
- **SBOM and compliance**: the Reports page can generate a CycloneDX SBOM JSON, and HTML/PDF reports include an OWASP Top 10 compliance mapping.

## 10. Reports, CI/CD and CLI

**Reports** exports executive or technical reports as JSON, SARIF, CSV, Markdown, HTML, XML, PDF or a CycloneDX SBOM. Every report identifies the codebase it scanned: the cover shows the project/codebase name, repository URL, codebase location (path or uploaded archive), branch/source ref, scan ID, scan date, scan duration, report generation time and report type, and the running page header/footer repeat the project name. The Overview KPI strip shows the last scan date/time, a Recent scans card lists the latest scans with project, engines, finding count and date, and the Projects table shows each project's last scan date and time. Downloaded file names include the project, report kind, scan ID and date (for example `vulnera-deps-technical-scan_af371eb36c83-20261231.html`). The HTML and PDF reports are client-ready documents: a branded cover with severity cards, an executive summary with KPI cards, severity and status charts, remediation priorities, methodology note, OWASP Top 10 compliance mapping, a CVE exposure table (CVE, name/type, severity, package, fixed version, remediation, known-exploit flag), optional baseline comparison, a top concerns table for executives, and a full findings register for technical readers with code excerpts, structured remediation, verification checks and pass/fail evidence. Reports use your organisation name and accent colour from Settings, so they carry your brand rather than looking like a raw tool dump. A small monochrome Vulnera mark sits beside the organisation name in the cover band of both HTML and PDF reports.

![Executive report](img/12-report-executive.png)

![CVE exposure in a report](img/16-cve-report.png)

![Technical report](img/13-report-technical.png)

![Report remediation section](img/14-report-remediation.png)

The **Stored reports** table shows which codebase and scan each report belongs to: columns are Codebase (project name plus repository/path), Report (kind and format plus report ID), Scan (scan ID and engines), Size, Created by, Created and Actions. Click **Download** to save the report or **Delete** to remove a stale report (admin or analyst role). Deleting asks for confirmation, removes the stored record and deletes the report file from the data directory; it cannot be undone. On phones each report row becomes a labelled card so the fields and buttons stay readable.

![Stored reports](img/17-reports.png)

**CI/CD** shows copy-paste workflow snippets for GitHub Actions, GitLab CI, Jenkins, Bitbucket and generic pipelines. The same gate works from the CLI with exit code 0 (pass), 1 (failed) or 2 (error).

### CI/CD pipeline setup

Ready-to-copy templates live in the repository under `ci/`: `ci/github-actions.yml`, `ci/github-actions-prebuilt.yml`, `ci/github-actions-ai.yml`, `ci/gitlab-ci.yml`, `ci/bitbucket-pipelines.yml` and `ci/generic.sh`. The **CI/CD** page in the dashboard shows the same templates, each with an AI-off and an AI-review variant.

**No AI key is needed in CI.** Every default template runs the built-in engines, verification and (in the tools image) the bundled external scanners with AI off: no provider, no API key and no outbound AI call. The gate, the reports, the SARIF upload and the dashboard upload are complete without AI (section 6 covers the optional AI layer).

**AI-enabled variant (optional, for polished reports).** `ci/github-actions-ai.yml` (and the **with AI review** cards on the CI/CD page, plus the AI variant of the other templates) adds `--ai` to the scan command. To use it, give the runner a usable provider: commit a `vulnera.yaml` at the repository root with your provider block and the two privacy switches, and put the key in a repository secret mapped to the variable named by `api_key_env` (or use a local Ollama provider, which needs no key). Without a usable provider the scan still runs deterministic engines and prints a warning. AI adds runtime and token cost per scan and is never enabled by default. The AI-enabled templates are provided for copy/paste and are not run live with a paid provider in the Vulnera CI.

#### GitHub Actions

The GitHub Actions workflow is verified end to end on a real pull request. It does four things in one job:

1. Checks out your repository with full git history, then checks out the public `DghostNinja/Vulnera` source and builds the `vulnera` binary on the runner. Go 1.24 and CGO are required; the `ubuntu-latest` runner already has a C compiler.
2. On pull requests, fetches the base branch, scans only changed lines with `--diff-base origin/<base>`, posts inline review comments with `--pr owner/repo#number`, and fails the gate only on findings in changed code. Pre-existing findings outside the changed lines are reported in the log as hidden and do not fail the PR.
3. On pushes to `main` and manual `workflow_dispatch`, scans the whole checkout.
4. Always generates and uploads the `vulnera-reports` artifact with technical and executive PDF and HTML reports, even when the gate fails. It also uploads `vulnera.sarif` to GitHub code scanning.

Copy `ci/github-actions.yml` to `.github/workflows/vulnera.yml`, commit it, push a branch and open a pull request. To install the workflow without copying it by hand, create the file in `.github/workflows/` from the repository copy.

The complete workflow is:

```yaml
name: Vulnera Security Scan

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  vulnera:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout target repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Checkout Vulnera scanner
        uses: actions/checkout@v4
        with:
          repository: DghostNinja/Vulnera
          ref: main
          path: .vulnera-src

      - name: Setup Go
        uses: actions/setup-go@v5
        with:
          go-version: "1.24"
          cache: false

      - name: Build Vulnera
        run: |
          cd .vulnera-src
          CGO_ENABLED=1 go build -o "$GITHUB_WORKSPACE/vulnera" ./cmd/vulnera
          cd "$GITHUB_WORKSPACE"
          rm -rf .vulnera-src

      - name: Fetch base branch for pull request diff
        if: github.event_name == 'pull_request'
        run: git fetch --no-tags origin "${{ github.base_ref }}"

      - name: Scan and enforce gate
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          VULNERA_DATA_DIR: ${{ runner.temp }}/vulnera-data
        run: |
          set +e
          if [ "${{ github.event_name }}" = "pull_request" ]; then
            ./vulnera scan . \
              --data-dir "$VULNERA_DATA_DIR" \
              --diff-base "origin/${{ github.base_ref }}" \
              --pr "${{ github.repository }}#${{ github.event.pull_request.number }}" \
              --token-env GITHUB_TOKEN \
              --format sarif \
              --out vulnera.sarif \
              --fail-on high
          else
            ./vulnera scan . \
              --data-dir "$VULNERA_DATA_DIR" \
              --format sarif \
              --out vulnera.sarif \
              --fail-on high
          fi
          status=$?
          echo "SCAN_EXIT=$status" >> "$GITHUB_ENV"
          exit 0

      - name: Generate technical and executive reports
        if: always()
        env:
          VULNERA_DATA_DIR: ${{ runner.temp }}/vulnera-data
        run: |
          mkdir -p vulnera-reports
          if [ -f "$VULNERA_DATA_DIR/vulnera.db" ]; then
            ./vulnera report --data-dir "$VULNERA_DATA_DIR" --scan latest --kind tech --format pdf --out vulnera-reports/vulnera-technical.pdf
            ./vulnera report --data-dir "$VULNERA_DATA_DIR" --scan latest --kind exec --format pdf --out vulnera-reports/vulnera-executive.pdf
            ./vulnera report --data-dir "$VULNERA_DATA_DIR" --scan latest --kind tech --format html --out vulnera-reports/vulnera-technical.html
            ./vulnera report --data-dir "$VULNERA_DATA_DIR" --scan latest --kind exec --format html --out vulnera-reports/vulnera-executive.html
          else
            echo "No scan database found; skipping report generation."
          fi

      - name: Upload technical and executive reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: vulnera-reports
          path: vulnera-reports/
          if-no-files-found: warn
          retention-days: 14

      - name: Upload SARIF results
        if: always()
        continue-on-error: true
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: vulnera.sarif
          category: vulnera

      - name: Fail when the security gate fails
        if: env.SCAN_EXIT != '0'
        run: |
          echo "Vulnera scan or gate failed (exit $SCAN_EXIT). Review the PR review, workflow log and vulnera-reports artifact."
          exit 1
```

**CI token and permissions**

- No personal access token is needed for normal GitHub Actions use. The workflow uses the built-in `secrets.GITHUB_TOKEN` and passes it to the scanner as the environment variable `GITHUB_TOKEN`. The scanner reads it with `--token-env GITHUB_TOKEN`; the token is never put on the command line.
- The workflow must declare these permissions: `contents: read`, `pull-requests: write` to post the review and inline comments, and `security-events: write` to upload SARIF. They are already in the YAML above.
- If your organisation restricts `GITHUB_TOKEN`, or you want a dedicated token, create a secret named `VULNERA_GITHUB_TOKEN` with pull request write and contents read access. Replace the scan step env with `GITHUB_TOKEN: ${{ secrets.VULNERA_GITHUB_TOKEN }}`; `--token-env GITHUB_TOKEN` stays the same.
- If you work from a private Vulnera fork instead of the public `DghostNinja/Vulnera` repository, add `token: ${{ secrets.VULNERA_REPO_TOKEN }}` to the `Checkout Vulnera scanner` step and point `repository:` at your fork. Use a read-only token scoped to that repository.
- Do not commit tokens, pass them in workflow command arguments, or print them in logs. Secrets should be stored in GitHub repository or organisation secrets and referenced through `${{ secrets.NAME }}`.
- The same token pattern applies outside CI when importing a private repository into the Vulnera server: create an environment variable holding the token and pass `--token-env GITHUB_TOKEN` to `vulnera import --git ...`. Never embed a token in a repository URL.

**Reports and SARIF artifacts**

- Open the workflow run page, scroll to **Artifacts**, and download `vulnera-reports`. It contains `vulnera-technical.pdf`, `vulnera-executive.pdf`, `vulnera-technical.html` and `vulnera-executive.html`, retained for 14 days.
- Reports are generated with `vulnera report --scan latest --kind tech|exec --format pdf|html` against the same `--data-dir` used by the scan. Reports are generated even when the gate fails, so users can download evidence before fixing findings.
- SARIF is uploaded to GitHub code scanning when the repository supports it. The upload step has `continue-on-error: true` so a repository without code scanning enabled does not break the rest of the pipeline; reports and gate still work.

**Gate behaviour**

- `--fail-on high` makes the scan return exit code 1 when a finding at or above high severity is in scope. On pull requests, only changed lines count. On push and manual runs, the whole checkout counts.
- The workflow captures the scan exit code and keeps running the report and SARIF steps, then fails in a separate final step named `Fail when the security gate fails`. A red check therefore means the security gate failed, not that the build or report steps were skipped. Check the job steps to confirm: build, scan, reports, report upload, SARIF upload and gate failure are separate steps.
- Exit codes from the CLI are 0 for pass, 1 for gate failure and 2 for an error. On a pull request with no high or critical changed findings, the gate step is skipped and the check is green.
- Important: the sample workflow opens a pull request review only when `--pr` is supplied and the token can write pull requests. `--diff-base` must point at a fetched ref. On GitHub Actions, `fetch-depth: 0` and the `git fetch origin <base>` step provide this.

#### Prebuilt images (skip building in CI)

`.github/workflows/publish.yml` builds both images and pushes them on every push to `main` and on `v*` release tags:

- `ghcr.io/dghostninja/vulnera` is the small core image (built-in engines only).
- `ghcr.io/dghostninja/vulnera-tools` adds semgrep, gitleaks, trivy, checkov and osv-scanner.

Pushes to `main` that only change Markdown files, anything under `doc/` or `LICENSE` do not trigger CI or image publishing; `v*` tags are always published. Both images are `linux/amd64`. Tags are `latest` and the branch name on `main`, `1.2.3` and `1.2` on `v1.2.3` tags, and `sha-<short>` for every commit. Pin a release tag or a digest instead of `latest` when you want repeatable scans. The workflow uses the built-in `GITHUB_TOKEN`. If a package is still private, set it to Public in the repository's Packages section, or anonymous pulls from other repositories fail with 403. To also push the same images to Docker Hub, add repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`; the workflow logs in and mirrors both images only when those secrets exist.

`ci/github-actions-prebuilt.yml` is a variant of the verified GitHub Actions workflow that pulls `ghcr.io/dghostninja/vulnera-tools:<tag>` and runs the scan, gate, reports and SARIF upload with `docker run` instead of checking out and building Vulnera on the runner. It saves build time and CI minutes, which matters on private repositories with metered minutes. It mounts the checkout at `/scan`, passes `--project` with the repository name so reports and findings are labelled with it instead of `scan`, writes the four reports and `vulnera.sarif` to `vulnera-out/` (so the reports artifact also carries the SARIF file), and passes `safe.directory=*` to git inside the container so `--diff-base` works on a mounted repository owned by another user. Copy it to `.github/workflows/vulnera.yml` like the build-from-source template.

Want the smaller image? Change `VULNERA_IMAGE` to `ghcr.io/dghostninja/vulnera:<tag>`; you lose the five external scanners but keep every built-in engine.

#### Send CI scans to your own Vulnera server

If a company runs a self-hosted Vulnera server (`vulnera serve`), CI scans can be uploaded into its dashboard instead of staying only in the runner's local `--data-dir` database. Both `ci/github-actions.yml` and `ci/github-actions-prebuilt.yml` include an optional final step named **Upload scan to self-hosted Vulnera dashboard**. It is dormant unless both secrets below are set.

1. Run the Vulnera server on a machine the CI runners can reach. The published image is enough:

       docker pull ghcr.io/dghostninja/vulnera:latest
       docker run -d --name vulnera -p 127.0.0.1:8080:8080 \
         -v vulnera-data:/data -e VULNERA_ADMIN_PASSWORD=change-me \
         ghcr.io/dghostninja/vulnera:latest

   Keep the `vulnera-data` volume so projects, scans and tokens survive restarts. `VULNERA_ADMIN_PASSWORD` only creates the first `admin` user on an empty database; change the password in the dashboard after signing in. To let GitHub-hosted runners reach the server, put it behind a reverse proxy with HTTPS on a public hostname (for example `https://vulnera.example.com`) or use a self-hosted runner on the same network as the server. Do not expose port 8080 directly to the internet without TLS. Section 1 has the core and tools image choices and the Compose file.
2. In the dashboard, open **Settings** and use the **Personal access tokens** card, **Create token** (name it `ci` or similar; expiry optional). A token belonging to an admin or analyst can upload scans; viewer tokens are read-only and get a 403. Copy the token when it is shown: it is displayed only once.
3. Add repository (or organisation) secrets to the target GitHub repository:
   - `VULNERA_URL`: the base URL of the Vulnera server, for example `https://vulnera.example.com`.
   - `VULNERA_TOKEN`: the personal access token. Never commit it or pass it as a command-line flag; the CLI reads it from the environment variable named by `--token-env`.
   - `VULNERA_PROJECT` (optional): the project name to upload under. It defaults to the repository name, which is also the project name the workflow gives the scan.
4. Run the workflow as usual. When both secrets are set, the final step runs `vulnera upload --server "$VULNERA_URL" --project "$VULNERA_PROJECT" --token-env VULNERA_TOKEN --data-dir <scan data dir>` (the prebuilt template runs the same command in the scanner container). In the prebuilt template the token is forwarded into the container as an environment variable and is never echoed.

The uploaded scan appears in the dashboard under the project name: the project shows in the Projects table with the scan date, the Overview's Recent scans card lists it with trigger `ci`, and the scan page shows its findings, severity counts and summary. Uploading the same scan again updates the existing findings instead of duplicating them. The upload step is combined with `if: always()` and the secret check, so it still runs when the security gate failed and the workflow is failing.

**What has been tested:** the upload path was verified end to end in GitHub Actions on the vuln-bank fork using a temporary Vulnera server started from the published `ghcr.io/dghostninja/vulnera` image: the workflow created an API token, ran the prebuilt tools image scan (182 findings), uploaded it (`182 new, 0 existing`), uploaded the same scan again (`0 new, 182 existing`), and the dashboard API showed the `vuln-bank` project with both scans and 182 project findings, no duplicates. Unit tests cover the server handler (auth, 403 for viewers, validation, 64 MiB/50k limits, dedupe), store and CLI payload/client error paths. The templates' secret-gated upload step was exercised with the same commands and env-var token handling; the only untested part is a company's own secret wiring and network path to their server.

#### GitLab CI

Copy `ci/gitlab-ci.yml` to `.gitlab-ci.yml`. It builds Vulnera from the public repository in a `golang:1.24-bookworm` job, scans merge request diffs using `CI_MERGE_REQUEST_DIFF_BASE_SHA` when available, scans full branches on the default branch, and always stores `vulnera.sarif` and the four report files as job artifacts for 14 days. The CLI gate exits 1 in the job on failing findings.

GitLab does not use the GitHub pull request review API, so inline merge request comments are not posted by this template. Its gate and artifacts use the same commands verified in the GitHub workflow. If you clone a private Vulnera repository in GitLab, use a masked CI/CD variable and a deploy token or `CI_JOB_TOKEN` in the clone URL instead of a literal token.

#### Bitbucket Pipelines and generic runners

- `ci/bitbucket-pipelines.yml` runs the same build, full scan, gate, and report/SARIF artifact export. It uses the `golang:1.24-bookworm` image and clones the public Vulnera repository. Adjust the clone source for a private fork. It does not include a Bitbucket pull request diff gate; pass your own diff base if you add one.
- `ci/generic.sh` expects the `vulnera` binary already on `PATH` and uses `VULNERA_DATA_DIR` for the shared data directory. It scans, runs the gate, and writes the SARIF and four reports even when the gate fails.
- The Jenkinsfile and other snippets shown on the CI/CD page use the same CLI commands. They are starting points for self-hosted runners; install or build Vulnera before running them.

As with all scanners, a green PR check only means no in-scope changed finding met the severity threshold. Existing findings on unchanged lines are outside the pull request scope by design.

**What has been tested:** the prebuilt-image workflow in `ci/github-actions-prebuilt.yml` was verified end to end on a real fork (vuln-bank) on a pull request and on a push to main: the job pulled the published tools image, ran the scan with semgrep, trivy and osv-scanner findings included, generated all four reports and the SARIF file, uploaded the artifact, and failed the gate on high findings for the full push scan while the report and SARIF steps stayed green. The GitHub Actions workflow below was run live on pull requests, covering build from source, changed-line scanning, inline PR review comments, the security gate failing on a high finding, the gate passing on a clean PR, the `vulnera-reports` artifact with technical and executive PDF/HTML reports, and SARIF upload to code scanning. The generic shell script was run locally with the built binary, including report generation after a gate failure. GitLab CI and Bitbucket Pipelines pass YAML syntax checks and use the same CLI commands. The Jenkinsfile is a starter snippet. None of the GitLab, Bitbucket or Jenkins templates has been run on those hosted CI services; treat them as starting points and run one pipeline before relying on them for enforcement.


Common CLI commands:

    vulnera scan ./project
    vulnera scan ./project --ai --tools --format sarif --out out.sarif
    vulnera threatmodel --project my-app
    vulnera report --format sarif --kind tech --scan latest --out report.sarif
    vulnera gate --scan latest --fail-on high
    vulnera benchmark
    vulnera intel sync
    vulnera keys add --provider opencode-go --label my-key --key-env MY_KEY

## 11. Docker notes

- `vulnera:latest` is the small core image (about 97 MB). Built-in engines only.
- `vulnera:tools` bundles semgrep, gitleaks, trivy, checkov and osv-scanner and sets `VULNERA_USE_TOOLS=true`, so scans use them automatically.
- Trivy needs a vulnerability database (about 157 MB compressed, 2 GB extracted). The image does not bake it in. Mount a cache at `/opt/trivy-cache`: the Vulnera adapter detects `/opt/trivy-cache/db/trivy.db` and runs trivy offline automatically. The Compose tools profile already mounts the `vulnera-trivy` volume there. Populate it once with `scripts/setup-trivy-db.sh --download` or `scripts/setup-trivy-db.sh /path/to/trivy-db.tar.gz` (or a directory containing `trivy.db` and `metadata.json`). Without a cache, trivy tries to download its DB on the first online scan and may time out on slow links.
- ZAP is not bundled. Vulnera uses the ZAP daemon REST API directly (no zap-cli needed): run `zaproxy -daemon -silent -host 127.0.0.1 -port 8090 -config api.disablekey=true` and optionally set `ZAP_API_URL` / `ZAP_API_KEY`. Default mode is spider plus passive scan (safe); `ZAP_ACTIVE_SCAN=1` opts into active scanning. The Integrations page shows ZAP as available when the daemon answers.
- The tools image targets linux/amd64; both published images are linux/amd64 only.
- Prebuilt images are published to `ghcr.io/dghostninja/vulnera` and `ghcr.io/dghostninja/vulnera-tools` by `.github/workflows/publish.yml` on pushes to `main`, `v*` tags and manual runs. Pull them instead of building when you do not need local changes.

## 12. Troubleshooting

- **"AI unavailable" or chat returns 503**: no usable provider. Add a provider in Settings, add its API key under BYOK keys, and turn on external providers plus data sharing if the provider is external.
- **External provider blocked**: both switches must be on (`Enable external providers` and `Approve data sharing`).
- **Old failed scan says "database is locked"**: writes are now serialized with immediate transactions and a longer busy timeout, so parallel scans no longer fail this way. Delete the old failed scan from Scan history if it still shows.
- **Forgot admin password**: stop the server, start it again with `VULNERA_ADMIN_PASSWORD=new-password` only if the admin does not exist yet; otherwise create another admin through an existing admin account.
- **Data and keys**: everything lives under the data directory (`vulnera.db`, `workspaces/`, `master.key`, reports). Back up that folder to keep findings and keys. `master.key` is created with mode 0600 and encrypts provider keys at rest; keep it private.
- **Tunnel or port**: the server listens on 127.0.0.1:8080 by default. Change with `--addr` or `VULNERA_ADDR`.

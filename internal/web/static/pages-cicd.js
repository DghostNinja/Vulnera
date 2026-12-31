import { h, pageHeader, card, copyText, toast } from './common.js';

const COMMANDS = [
  '# Generate SARIF for the latest completed scan',
  'vulnera report --kind technical --format sarif --scan latest --out vulnera.sarif',
  '',
  '# Fail the pipeline when findings at or above high are open',
  'vulnera gate --scan latest --fail-on high',
].join('\n');

const GITHUB_ACTIONS = [
  'name: Vulnera security scan',
  'on:',
  '  push:',
  '    branches: [main]',
  '  pull_request:',
  '  schedule:',
  '    - cron: "0 3 * * 1"',
  'permissions:',
  '  contents: read',
  '  pull-requests: write',
  'jobs:',
  '  vulnera:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - uses: actions/checkout@v4',
  '        with:',
  '          fetch-depth: 0',
  '      - name: Install Vulnera',
  '        run: |',
  '          go build -o /usr/local/bin/vulnera ./cmd/vulnera',
  '      - name: Run scan (full scan on push, diff scan with PR comments on pull requests)',
  '        env:',
  '          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}',
  '        run: |',
  '          if [ "${{ github.event_name }}" = "pull_request" ]; then',
  '            PR="${{ github.repository }}#${{ github.event.pull_request.number }}"',
  '            vulnera scan . --type sast,secrets,sca,iac --diff-base origin/${{ github.base_ref }} --pr "$PR" --fail-on high',
  '          else',
  '            vulnera scan . --type sast,secrets,sca,iac --format sarif --out vulnera.sarif --fail-on high',
  '          fi',
  '      - name: Upload SARIF',
  '        if: always()',
  '        uses: actions/upload-artifact@v4',
  '        with:',
  '          name: vulnera-sarif',
  '          path: vulnera.sarif',
].join('\n');

const GITLAB_CI = [
  'stages:',
  '  - security',
  '',
  'vulnera:',
  '  stage: security',
  '  image: golang:1.24',
  '  script:',
  '    - go build -o /usr/local/bin/vulnera ./cmd/vulnera',
  '    - vulnera scan . --type sast,secrets,sca,iac --format sarif --out vulnera.sarif --fail-on high',
  '    - vulnera gate --scan latest --fail-on high',
  '  artifacts:',
  '    when: always',
  '    paths:',
  '      - vulnera.sarif',
  '  rules:',
  '    - if: $CI_PIPELINE_SOURCE == "schedule"',
  '    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH',
].join('\n');

const JENKINSFILE = [
  'pipeline {',
  '  agent any',
  '  triggers { cron(\'H 3 * * 1\') }',
  '  stages {',
  '    stage(\'Vulnera scan\') {',
  '      steps {',
  '        sh \'go build -o vulnera ./cmd/vulnera\'',
  '        sh \'./vulnera scan . --type sast,secrets,sca,iac --format sarif --out vulnera.sarif --fail-on high\'',
  '        sh \'./vulnera gate --scan latest --fail-on high\'',
  '      }',
  '      post {',
  '        always {',
  '          archiveArtifacts artifacts: \'vulnera.sarif\', allowEmptyArchive: true',
  '        }',
  '      }',
  '    }',
  '  }',
  '}',
].join('\n');

const BITBUCKET = [
  'pipelines:',
  '  default:',
  '    - step:',
  '        name: Vulnera scan',
  '        image: golang:1.24',
  '        script:',
  '          - go build -o vulnera ./cmd/vulnera',
  '          - ./vulnera scan . --type sast,secrets,sca,iac --format sarif --out vulnera.sarif --fail-on high',
  '          - ./vulnera gate --scan latest --fail-on high',
  '        artifacts:',
  '          - vulnera.sarif',
  '  custom:',
  '    nightly:',
  '      - step:',
  '          name: Nightly security scan',
  '          image: golang:1.24',
  '          script:',
  '            - go build -o vulnera ./cmd/vulnera',
  '            - ./vulnera scan . --type sast,secrets,sca,iac --format sarif --out vulnera.sarif --fail-on high',
].join('\n');

const GENERIC = [
  '#!/usr/bin/env bash',
  'set -euo pipefail',
  '# Place the vulnera binary on PATH before running this script.',
  'SCAN_ARGS=(scan . --type sast,secrets,sca,iac --format sarif --out vulnera.sarif --fail-on high)',
  'if [ -n "${VULNERA_BASELINE_SCAN:-}" ]; then',
  '  SCAN_ARGS+=(--baseline "${VULNERA_BASELINE_SCAN}")',
  'fi',
  'vulnera "${SCAN_ARGS[@]}"',
  'vulnera gate --scan latest --fail-on high',
].join('\n');

function templateCard(title, subtitle, text) {
  const copyBtn = h('button', {
    class: 'btn btn-secondary btn-small', type: 'button',
    onClick: async () => {
      const ok = await copyText(text);
      toast(ok ? `${title} template copied.` : 'Could not copy to clipboard.', ok ? 'success' : 'error');
    },
  }, 'Copy');
  const body = h('div', { class: 'template-block' },
    h('div', { class: 'template-head' },
      h('div', {}, h('div', { class: 'card-title' }, title),
        subtitle ? h('div', { class: 'card-subtitle' }, subtitle) : null),
      copyBtn,
    ),
    h('pre', { class: 'pre-block template-code' }, text),
  );
  return card(title, body);
}

export async function renderCICD(root, ctx) {
  ctx.setTitle('CI/CD');
  root.replaceChildren(
    pageHeader('CI/CD', 'Copyable pipeline templates for running Vulnera scans, uploading SARIF, and gating on severity.'),
    h('div', { class: 'stack' },
      templateCard('Report and gate commands', 'Use on any CI runner with the vulnera binary on PATH.', COMMANDS),
      templateCard('GitHub Actions', 'github-actions.yml with push, pull request, and weekly scheduled scans.', GITHUB_ACTIONS),
      templateCard('GitLab CI', 'gitlab-ci.yml with branch and scheduled pipelines.', GITLAB_CI),
      templateCard('Jenkinsfile', 'Declarative pipeline with weekly trigger and SARIF archive.', JENKINSFILE),
      templateCard('Bitbucket Pipelines', 'bitbucket-pipelines.yml with default and nightly custom pipeline.', BITBUCKET),
      templateCard('Generic shell', 'Portable script with optional baseline scan.', GENERIC),
    ),
  );
}

import {
  aiWarningBanner, aiSetupWarning,
  api, h, pageHeader, breadcrumb, card, dataList, emptyState, errorState, loadingState,
  toast, selectEl, fmtTokens, fmtInt, fmtRisk, fmtTimestamp, fmtDateTime, fmtDurationMs, fmtNumber1,
  statusChip, severityChip, labelEngine, labelStatus, truncate, confirmModal,
  deltaChip, labelDelta,
} from './common.js';

// scanPipeline turns a scan's current stage into ordered steps plus a clear
// next-step line, so users can see what is running, what comes next, and when
// everything is complete.
function canContinueScan(sc) {
  if (!sc) return false;
  if (sc.status === 'interrupted') return true;
  return sc.status === 'failed' && /internal scan error/i.test(sc.error || '');
}

function scanPipeline(sc) {
  const ai = Boolean(sc && sc.config && sc.config.ai);
  const steps = ai ? ['Engines', 'AI benchmark', 'AI review', 'Finalizing'] : ['Engines', 'Finalizing'];
  const stage = String((sc && sc.stage) || 'queued').toLowerCase();
  const status = String((sc && sc.status) || '').toLowerCase();
  const finalStages = ['remediate', 'finalize', 'done', 'storing', 'reporting', 'complete', 'completed'];
  let idx = 0;
  if (ai) {
    if (stage === 'ai-benchmark') idx = 1;
    else if (stage === 'ai-review') idx = 2;
    else if (finalStages.includes(stage)) idx = 3;
  } else if (finalStages.includes(stage)) {
    idx = 1;
  }
  const completed = status === 'completed';
  const stopped = ['failed', 'cancelled', 'canceled', 'error', 'interrupted'].includes(status);
  let next;
  if (completed) next = 'All stages complete';
  else if (stopped) next = (status === 'interrupted' || canContinueScan(sc)) ? `Interrupted at ${steps[idx]} · Continue available` : `Stopped at ${steps[idx]}`;
  else if (status === 'queued' || stage === 'queued') next = `Queued · Next: ${steps[0]}`;
  else if (stage === 'ai-benchmark') next = 'Next: AI review';
  else if (idx < steps.length - 1) next = `Next: ${steps[idx + 1]}`;
  else next = 'Finishing up';
  return { steps, idx, completed, stopped, next, stage, status };
}

function scanPipelineStrip(sc) {
  const p = scanPipeline(sc);
  const list = h('ol', { class: 'scan-steps', 'aria-label': 'Scan pipeline' }, p.steps.map((label, i) => {
    let state = 'pending';
    if (p.completed) state = 'done';
    else if (i < p.idx) state = 'done';
    else if (i === p.idx) state = p.stopped ? 'failed' : (p.status === 'queued' || p.stage === 'queued' ? 'pending' : 'active');
    return h('li', { class: `scan-step ${state}` },
      h('span', { class: 'scan-step-dot', 'aria-hidden': 'true' }),
      h('span', { class: 'scan-step-label' }, label));
  }));
  return h('div', { class: 'scan-pipeline' }, list,
    h('div', { class: `scan-next${p.completed ? ' done' : p.stopped ? ' failed' : ''}` }, p.next));
}

function scanNextNote(sc) {
  const p = scanPipeline(sc);
  return h('div', { class: `scan-mini-next${p.completed ? ' done' : p.stopped ? ' failed' : ''}` }, p.next);
}

// uploadArchive posts a multipart file (plus optional text fields) to a
// Vulnera import endpoint. api() JSON-encodes bodies, so this uses fetch
// directly while keeping the CSRF header and cookie credentials.
async function uploadArchive(url, file, fields = {}) {
  const form = new FormData();
  form.append('file', file);
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') form.append(k, String(v));
  }
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'X-Vulnera-Request': '1', Accept: 'application/json' },
    credentials: 'same-origin',
    body: form,
  });
  let data = null;
  try { data = await res.json(); } catch { data = null; }
  if (!res.ok) {
    throw new Error((data && data.error) || `Upload failed (${res.status})`);
  }
  return data;
}

function sourceChip(sourceType) {
  const t = String(sourceType || 'local');
  return h('span', { class: 'chip plain' }, t);
}

function projectRow(p, ctx) {
  const row = h('tr', {
    class: 'clickable',
    tabindex: '0',
    onClick: () => { location.hash = `#/projects/${encodeURIComponent(p.id)}`; },
    onKeydown: (e) => {
      if (e.target !== e.currentTarget) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        location.hash = `#/projects/${encodeURIComponent(p.id)}`;
      }
    },
  });
  row.appendChild(h('td', {}, h('div', { class: 'cell-main' }, p.name || 'Untitled project', ' ', sourceChip(p.source_type)),
    p.description ? h('div', { class: 'cell-sub' }, truncate(p.description, 80)) : null));
  row.appendChild(h('td', {}, h('span', { class: 'mono' }, truncate(p.path || 'n/a', 44))));
  row.appendChild(h('td', { class: 'num' }, fmtInt(p.open_findings ?? 0)));
  row.appendChild(h('td', { class: 'num' }, fmtInt(p.critical ?? 0)));
  row.appendChild(h('td', { class: 'num' }, fmtInt(p.high ?? 0)));
  row.appendChild(h('td', { class: 'num' }, fmtRisk(p.risk_score ?? 0)));
  row.appendChild(h('td', { class: 'nowrap', title: p.last_scan_at || '' }, fmtDateTime(p.last_scan_at)));
  row.appendChild(h('td', { class: 'nowrap' }, fmtTimestamp(p.updated_at || p.created_at)));
  row.appendChild(h('td', { class: 'nowrap' }, ctx && ctx.isAdmin()
    ? h('button', {
      class: 'btn btn-danger btn-small', type: 'button',
      onClick: (e) => {
        e.stopPropagation();
        confirmModal('Delete project', `Delete project "${p.name || p.id}" and all of its scans, findings, reports, chats and threat models? This cannot be undone.`, 'Delete project', async () => {
          try {
            await api(`/api/projects/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
            toast('Project deleted.', 'success');
            await ctx.refresh();
          } catch (err) {
            toast(err.message || 'Could not delete project.', 'error');
          }
        });
      },
    }, 'Delete')
    : null));
  return row;
}

export async function renderProjects(root, ctx) {
  ctx.setTitle('Projects');
  ctx.setTopbarTitle('Projects');
  const [projectsData, aiData] = await Promise.all([
    api('/api/projects'),
    api('/api/ai/providers').catch(() => null),
  ]);
  if (!ctx.alive()) return;
  const projects = projectsData.projects || [];
  const aiMode = aiData && aiData.ai_mode;

  // Three import sources: local path, git repository (public or private), or
  // uploaded archive. Only one form is shown at a time.
  const localName = h('input', { type: 'text', placeholder: 'Project name', 'aria-label': 'Project name' });
  const localDesc = h('input', { type: 'text', placeholder: 'Short description', 'aria-label': 'Description' });
  const localPath = h('input', { type: 'text', placeholder: '/path/to/repository', 'aria-label': 'Repository path' });
  const localBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Create project');
  const localForm = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      if (!localName.value.trim()) { toast('Project name is required.', 'error'); return; }
      localBtn.disabled = true;
      try {
        const created = await api('/api/projects', {
          method: 'POST',
          body: {
            name: localName.value.trim(),
            description: localDesc.value.trim(),
            path: localPath.value.trim(),
            source_type: 'local',
          },
        });
        toast('Project created.', 'success');
        location.hash = `#/projects/${encodeURIComponent(created.id)}`;
      } catch (err) {
        localBtn.disabled = false;
        toast(err.message || 'Could not create project.', 'error');
      }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Name'), localName),
  h('div', { class: 'field' }, h('label', {}, 'Description'), localDesc),
  h('div', { class: 'field full' }, h('label', {}, 'Repository path on this machine'), localPath),
  h('div', { class: 'full btn-row' }, localBtn),
  );

  const gitName = h('input', { type: 'text', placeholder: 'Project name', 'aria-label': 'Project name' });
  const gitDesc = h('input', { type: 'text', placeholder: 'Short description', 'aria-label': 'Description' });
  const gitURL = h('input', { type: 'text', placeholder: 'https://github.com/org/private-repo.git', 'aria-label': 'Git repository URL' });
  const gitBranch = h('input', { type: 'text', placeholder: 'main (default branch if empty)', 'aria-label': 'Git branch' });
  const gitUser = h('input', { type: 'text', placeholder: 'x-access-token (or your username)', 'aria-label': 'Git username' });
  const gitToken = h('input', { type: 'password', placeholder: 'Access token. Stored encrypted, never shown again', autocomplete: 'new-password', 'aria-label': 'Git access token' });
  const gitBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Clone and import');
  const gitForm = h('form', {
    class: 'form-grid',
    hidden: true,
    onSubmit: async (e) => {
      e.preventDefault();
      if (!gitName.value.trim()) { toast('Project name is required.', 'error'); return; }
      if (!gitURL.value.trim()) { toast('Repository URL is required.', 'error'); return; }
      gitBtn.disabled = true;
      gitBtn.textContent = 'Cloning...';
      try {
        const created = await api('/api/projects', {
          method: 'POST',
          body: {
            name: gitName.value.trim(),
            description: gitDesc.value.trim(),
            source_type: 'git',
            repo_url: gitURL.value.trim(),
            git_branch: gitBranch.value.trim(),
            git_username: gitUser.value.trim(),
            git_token: gitToken.value,
          },
        });
        gitToken.value = '';
        toast('Repository cloned and imported.', 'success');
        location.hash = `#/projects/${encodeURIComponent(created.id)}`;
      } catch (err) {
        gitBtn.disabled = false;
        gitBtn.textContent = 'Clone and import';
        toast(err.message || 'Could not import repository.', 'error');
      }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Name'), gitName),
  h('div', { class: 'field' }, h('label', {}, 'Description'), gitDesc),
  h('div', { class: 'field full' }, h('label', {}, 'Repository URL'), gitURL),
  h('div', { class: 'field' }, h('label', {}, 'Branch'), gitBranch),
  h('div', { class: 'field' }, h('label', {}, 'Username (optional)'), gitUser),
  h('div', { class: 'field full' }, h('label', {}, 'Access token (optional for public repositories)'), gitToken),
  h('div', { class: 'full hint' }, 'Private repositories: use a personal access token with read access. It is encrypted at rest and never displayed again.'),
  h('div', { class: 'full btn-row' }, gitBtn),
  );

  const upName = h('input', { type: 'text', placeholder: 'Project name (defaults to archive name)', 'aria-label': 'Project name' });
  const upDesc = h('input', { type: 'text', placeholder: 'Short description', 'aria-label': 'Description' });
  const upFile = h('input', { type: 'file', accept: '.zip,.tar.gz,.tgz,application/zip,application/gzip', 'aria-label': 'Source archive' });
  const upBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Upload and import');
  const upForm = h('form', {
    class: 'form-grid',
    hidden: true,
    onSubmit: async (e) => {
      e.preventDefault();
      const file = upFile.files && upFile.files[0];
      if (!file) { toast('Choose a zip or tar.gz archive.', 'error'); return; }
      upBtn.disabled = true;
      upBtn.textContent = 'Uploading...';
      try {
        const res = await uploadArchive('/api/import', file, {
          name: upName.value.trim(),
          description: upDesc.value.trim(),
        });
        toast(`Imported ${fmtInt(res.import.files)} files.`, 'success');
        location.hash = `#/projects/${encodeURIComponent(res.project.id)}`;
      } catch (err) {
        upBtn.disabled = false;
        upBtn.textContent = 'Upload and import';
        toast(err.message || 'Could not import archive.', 'error');
      }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Name'), upName),
  h('div', { class: 'field' }, h('label', {}, 'Description'), upDesc),
  h('div', { class: 'field full' }, h('label', {}, 'Source archive (zip or tar.gz, up to 256 MB)'), upFile),
  h('div', { class: 'full hint' }, 'The archive is extracted into an isolated workspace. Top-level folders are stripped automatically.'),
  h('div', { class: 'full btn-row' }, upBtn),
  );

  const forms = { local: localForm, git: gitForm, upload: upForm };
  const tabButtons = {};
  const setImportTab = (key) => {
    for (const [k, form] of Object.entries(forms)) form.hidden = k !== key;
    for (const [k, btn] of Object.entries(tabButtons)) {
      btn.classList.toggle('active', k === key);
      btn.setAttribute('aria-selected', k === key ? 'true' : 'false');
    }
  };
  const tabStrip = h('div', { class: 'seg-tabs', role: 'tablist', 'aria-label': 'Import source' },
    ['local', 'git', 'upload'].map((key) => {
      const labels = { local: 'Local path', git: 'Git repository', upload: 'Upload archive' };
      const btn = h('button', {
        class: 'seg-tab', type: 'button', role: 'tab', 'aria-selected': 'false',
        onClick: () => setImportTab(key),
      }, labels[key]);
      tabButtons[key] = btn;
      return btn;
    }),
  );
  const importCard = card('Add project', h('div', { class: 'stack-sm' }, tabStrip, localForm, gitForm, upForm),
    { subtitle: 'Scan a folder on this machine, clone a public or private git repository, or upload a zip or tar.gz archive.' });
  setImportTab('local');

  let listNode;
  if (projects.length === 0) {
    listNode = emptyState('No projects yet. Create a project to start scanning.');
  } else {
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Project'), h('th', {}, 'Path'),
      h('th', { class: 'num' }, 'Open'), h('th', { class: 'num' }, 'Critical'),
      h('th', { class: 'num' }, 'High'), h('th', { class: 'num' }, 'Risk'),
      h('th', {}, 'Last scan'), h('th', {}, 'Updated'),
      h('th', {}, ctx.isAdmin() ? 'Actions' : ''),
    ));
    const tbody = h('tbody', {}, projects.map((p) => projectRow(p, ctx)));
    listNode = h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
  }

  root.replaceChildren(
    pageHeader('Projects', 'Projects visible to your account. Row click opens project detail.'),
    aiSetupWarning(aiMode),
    h('div', { class: 'stack' },
      importCard,
      card('All projects', listNode, { subtitle: `${fmtInt(projects.length)} projects` }),
    ),
  );
}

export async function renderProjectDetail(root, ctx, id) {
  ctx.setTitle('Project');
  const [project, scansData, aiData] = await Promise.all([
    api(`/api/projects/${encodeURIComponent(id)}`),
    api(`/api/scans?project_id=${encodeURIComponent(id)}`),
    api('/api/ai/providers').catch(() => null),
  ]);
  if (!ctx.alive()) return;
  const scans = scansData.scans || [];
  const aiMode = aiData && aiData.ai_mode;

  const actionLinks = h('div', { class: 'page-actions' },
    h('a', { class: 'btn btn-secondary', href: `#/overview?project=${encodeURIComponent(project.id)}` }, 'Project overview'),
    h('a', { class: 'btn btn-secondary', href: `#/vulnerabilities?project=${encodeURIComponent(project.id)}` }, 'View findings'),
    h('a', { class: 'btn btn-secondary', href: `#/threat-model?project=${encodeURIComponent(project.id)}` }, 'Threat model'),
    h('a', { class: 'btn btn-primary', href: `#/new-scan?project=${encodeURIComponent(project.id)}` }, 'New scan'),
  );
  const sourceType = project.source_type || 'local';
  if (sourceType === 'git' && ctx.canWrite()) {
    actionLinks.appendChild(h('button', {
      class: 'btn btn-secondary', type: 'button',
      onClick: () => {
        confirmModal('Sync repository', `Clone the latest ${project.source_ref || 'default'} branch into the workspace and replace the current files? New scans will use the refreshed code.`, 'Sync repository', async () => {
          try {
            const res = await api(`/api/projects/${encodeURIComponent(project.id)}/sync`, { method: 'POST' });
            toast(`Synced ${fmtInt((res.import && res.import.files) || 0)} files.`, 'success');
            ctx.refresh();
          } catch (err) {
            toast(err.message || 'Could not sync repository.', 'error');
          }
        });
      },
    }, 'Sync repository'));
  }
  if (sourceType === 'upload' && ctx.canWrite()) {
    const replaceInput = h('input', {
      type: 'file', accept: '.zip,.tar.gz,.tgz,application/zip,application/gzip', hidden: true,
      onChange: () => {
        const file = replaceInput.files && replaceInput.files[0];
        if (!file) return;
        confirmModal('Replace project archive', `Replace all files for ${project.name} with ${file.name}? Existing findings stay, new scans analyze the new code.`, 'Replace archive', async () => {
          try {
            const res = await uploadArchive(`/api/projects/${encodeURIComponent(project.id)}/upload`, file);
            toast(`Replaced with ${fmtInt(res.import.files)} files.`, 'success');
            ctx.refresh();
          } catch (err) {
            toast(err.message || 'Could not replace archive.', 'error');
          }
          replaceInput.value = '';
        });
      },
    });
    actionLinks.appendChild(replaceInput);
    actionLinks.appendChild(h('button', {
      class: 'btn btn-secondary', type: 'button',
      onClick: () => replaceInput.click(),
    }, 'Replace archive'));
  }
  if (ctx.isAdmin()) {
    actionLinks.appendChild(h('button', {
      class: 'btn btn-danger', type: 'button',
      onClick: () => {
        confirmModal('Delete project', `Delete project "${project.name || project.id}" and all of its scans, findings, reports, chats and threat models? This cannot be undone.`, 'Delete project', async () => {
          try {
            await api(`/api/projects/${encodeURIComponent(project.id)}`, { method: 'DELETE' });
            toast('Project deleted.', 'success');
            ctx.refresh();
          } catch (err) {
            toast(err.message || 'Could not delete project.', 'error');
          }
        });
      },
    }, 'Delete project'));
  }

  const stats = h('div', { class: 'kpi-strip' },
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Findings'), h('div', { class: 'kpi-value' }, fmtInt(project.findings ?? 0))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Open findings'), h('div', { class: 'kpi-value' }, fmtInt(project.open_findings ?? 0))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Critical'), h('div', { class: 'kpi-value' }, fmtInt(project.critical ?? 0))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'High'), h('div', { class: 'kpi-value' }, fmtInt(project.high ?? 0))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Risk score'), h('div', { class: 'kpi-value' }, fmtRisk(project.risk_score ?? 0))),
  );

  const info = card('Project metadata', dataList([
    { label: 'Source', value: sourceChip(sourceType) },
    { label: 'Source reference', value: project.source_ref || 'n/a' },
    { label: 'Path', value: h('span', { class: 'mono break' }, project.path || 'n/a') },
    { label: 'Repository URL', value: project.repo_url || 'n/a' },
    { label: 'Description', value: project.description || 'n/a' },
    { label: 'Created', value: fmtTimestamp(project.created_at) },
    { label: 'Updated', value: fmtTimestamp(project.updated_at) },
    { label: 'Project ID', value: h('span', { class: 'mono' }, project.id) },
  ]));

  let scansNode;
  if (scans.length === 0) {
    scansNode = emptyState('No scans yet. Run a scan to populate findings.');
  } else {
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Scan'), h('th', {}, 'Types'), h('th', {}, 'Status'),
      h('th', {}, 'Progress'), h('th', { class: 'num' }, 'Findings'),
      h('th', { class: 'num' }, 'Risk'), h('th', {}, 'Created'),
    ));
    const tbody = h('tbody', {}, scans.map((sc) => {
      const row = h('tr', {
        class: 'clickable',
        tabindex: '0',
        onClick: () => { location.hash = `#/scans/${encodeURIComponent(sc.id)}`; },
        onKeydown: (e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            location.hash = `#/scans/${encodeURIComponent(sc.id)}`;
          }
        },
      });
      const pct = Math.round((Number(sc.progress) || 0) * 100);
      row.appendChild(h('td', {}, h('span', { class: 'mono' }, sc.id)));
      row.appendChild(h('td', {},
        (sc.types || []).map((t) => labelEngine(t)).join(', ') || 'n/a',
        sc.trigger === 'app_run' ? h('span', { class: 'chip plain', style: 'margin-left:6px' }, 'Live app scan') : null,
      ));
      row.appendChild(h('td', {}, statusChip(sc.status), scanNextNote(sc)));
      row.appendChild(h('td', {}, h('div', { class: 'progress', title: `${pct}%` }, h('div', { class: 'progress-bar', style: { width: `${pct}%` } }))));
      row.appendChild(h('td', { class: 'num' }, fmtInt(sc.summary ? sc.summary.total : 0)));
      row.appendChild(h('td', { class: 'num' }, sc.summary ? fmtNumber1(sc.summary.risk_score) : 'n/a'));
      row.appendChild(h('td', { class: 'nowrap' }, fmtTimestamp(sc.created_at)));
      return row;
    }));
    scansNode = h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
  }

  root.replaceChildren(
    breadcrumb([{ label: 'Projects', href: '#/projects' }, { label: project.name || project.id }]),
    pageHeader(project.name || 'Project', project.description || 'Project detail and scans.', actionLinks),
    aiSetupWarning(aiMode),
    h('div', { class: 'stack' }, stats, info, card('Scans', scansNode, { subtitle: `${fmtInt(scans.length)} scans` })),
  );
}

function buildAuthFields(authType, host) {
  const inputs = {};
  const add = (label, key, type = 'text', placeholder = '') => {
    const input = h('input', { type, placeholder, 'aria-label': label });
    inputs[key] = input;
    host.appendChild(h('div', { class: 'field' }, h('label', {}, label), input));
  };
  host.replaceChildren();
  switch (authType) {
    case 'bearer':
      add('Bearer token', 'token', 'password', 'Token value');
      break;
    case 'basic':
      add('Username', 'username');
      add('Password', 'password', 'password');
      break;
    case 'header':
      add('Header name', 'header_name', 'text', 'Authorization');
      inputs.header_name.value = 'Authorization';
      add('Header value', 'token', 'password', 'Header value');
      break;
    case 'cookie':
      add('Cookie header', 'token', 'password', 'name=value; name2=value2');
      break;
    case 'form':
      add('Login URL', 'login_url', 'text', 'https://example.com/login');
      add('Username', 'username');
      add('Password', 'password', 'password');
      add('Success marker', 'success_marker', 'text', 'Text present after login');
      break;
    default:
      host.appendChild(h('div', { class: 'hint full' }, 'No authentication profile.'));
      break;
  }
  return inputs;
}

function collectAuth(authType, inputs) {
  if (!authType || authType === 'none') return null;
  const val = (key) => (inputs[key] ? inputs[key].value.trim() : '');
  const auth = { type: authType };
  if (authType === 'bearer') {
    if (val('token')) auth.token = val('token');
  } else if (authType === 'basic') {
    if (val('username')) auth.username = val('username');
    if (val('password')) auth.password = val('password');
  } else if (authType === 'header') {
    auth.header_name = val('header_name') || 'Authorization';
    if (val('token')) auth.token = val('token');
  } else if (authType === 'cookie') {
    if (val('token')) auth.token = val('token');
  } else if (authType === 'form') {
    if (val('login_url')) auth.login_url = val('login_url');
    if (val('username')) auth.username = val('username');
    if (val('password')) auth.password = val('password');
    if (val('success_marker')) auth.success_marker = val('success_marker');
  }
  return auth;
}

export async function renderNewScan(root, ctx) {
  ctx.setTitle('New scan');
  const [projectsData, scansData, aiData] = await Promise.all([
    api('/api/projects'),
    api('/api/scans?limit=100'),
    api('/api/ai/providers').catch(() => null),
  ]);
  if (!ctx.alive()) return;
  const projects = projectsData.projects || [];
  const allScans = scansData.scans || [];
  const aiMode = aiData && aiData.ai_mode;
  if (projects.length === 0) {
    root.replaceChildren(
      pageHeader('New scan', 'Create a project before running a scan.'),
      emptyState('No projects yet. Create a project to start scanning.'),
      h('div', { class: 'btn-row', style: { marginTop: '12px' } }, h('a', { class: 'btn btn-primary', href: '#/projects' }, 'Go to projects')),
    );
    return;
  }
  const initialProject = ctx.params.get('project') || projects[0].id;
  const projectSel = selectEl(projects.map((p) => ({ value: p.id, label: p.name || p.id })), initialProject, () => {
    onProjectChange();
  }, { 'aria-label': 'Project' });
  const pathInput = h('input', { type: 'text', placeholder: '/path/to/repository', 'aria-label': 'Repository path' });
  const targetInput = h('input', { type: 'text', placeholder: 'https://target.example', 'aria-label': 'Target URL' });
  const openapiInput = h('input', { type: 'text', placeholder: 'specs/openapi.json', 'aria-label': 'OpenAPI file' });
  const depthInput = h('input', { type: 'number', min: '0', value: '2', 'aria-label': 'Crawl depth' });
  const maxReqInput = h('input', { type: 'number', min: '0', value: '300', 'aria-label': 'Maximum requests' });
  const intensitySel = selectEl([
    { value: 'light', label: 'Light' },
    { value: 'standard', label: 'Standard' },
    { value: 'thorough', label: 'Thorough' },
  ], 'standard', null, { 'aria-label': 'Intensity' });
  const authTypeSel = selectEl([
    { value: 'none', label: 'None' },
    { value: 'bearer', label: 'Bearer token' },
    { value: 'basic', label: 'Basic auth' },
    { value: 'header', label: 'Header' },
    { value: 'cookie', label: 'Cookie' },
    { value: 'form', label: 'Form login' },
  ], 'none', () => {
    authInputs = buildAuthFields(authTypeSel.value, authFieldsHost);
  }, { 'aria-label': 'Auth profile' });
  const authFieldsHost = h('div', { class: 'form-grid full' });
  let authInputs = buildAuthFields('none', authFieldsHost);
  const aiCheck = h('input', { type: 'checkbox', id: 'scan-ai' });
  aiCheck.checked = Boolean(aiMode && aiMode.ready);
  const toolsCheck = h('input', { type: 'checkbox', id: 'scan-tools' });
  const appRunCheck = h('input', { type: 'checkbox', id: 'scan-run-app' });
  const appRunText = h('span', {}, 'Also start the app in a safe container and test it live');
  const appRunHint = h('div', { class: 'hint' });
  const appRunHost = h('div', { class: 'field full', hidden: true },
    h('label', { class: 'checkbox-row', for: 'scan-run-app' }, appRunCheck, appRunText),
    appRunHint,
  );
  let appRunInfo = null;
  let appRunSeq = 0;
  async function loadAppRunInfo(pid) {
    const seq = ++appRunSeq;
    appRunInfo = null;
    appRunCheck.checked = false;
    appRunCheck.disabled = true;
    appRunHost.hidden = true;
    if (!pid) return;
    try {
      const info = await api(`/api/projects/${encodeURIComponent(pid)}/app-run`);
      if (!ctx.alive() || seq !== appRunSeq || !info) return;
      appRunInfo = info;
      if (!info.dockerfile) return;
      appRunHost.hidden = false;
      if (info.available) {
        appRunCheck.disabled = false;
        appRunText.textContent = `Also start the app in a safe container and test it live (Dockerfile port ${info.port})`;
        appRunHint.textContent = 'Runs after the normal static scan as a separate Live app scan. No host folders, resource limits, removed automatically. Ignored if a Target URL is set.';
      } else {
        appRunCheck.disabled = true;
        appRunText.textContent = 'Start the app and test it live';
        appRunHint.textContent = info.reason || 'Automatic app startup is not available for this project.';
      }
    } catch {
      // Leave the option hidden when detection is unavailable.
    }
  }
  const baselineHost = h('div', { class: 'field' });
  const baselineSel = selectEl([{ value: '', label: 'No baseline' }], '', null, { 'aria-label': 'Baseline scan' });
  baselineHost.appendChild(h('label', {}, 'Baseline scan'));
  baselineHost.appendChild(baselineSel);

  function updateBaselineOptions() {
    const pid = projectSel.value;
    const current = baselineSel.value;
    baselineSel.replaceChildren(h('option', { value: '' }, 'No baseline'));
    for (const sc of allScans) {
      if (sc.project_id && sc.project_id !== pid) continue;
      baselineSel.appendChild(h('option', { value: sc.id }, `${sc.id} / ${(sc.types || []).join(',')} / ${sc.status}`));
    }
    baselineSel.value = current;
    if (baselineSel.selectedIndex < 0) baselineSel.selectedIndex = 0;
  }
  function onProjectChange() {
    const p = projects.find((x) => x.id === projectSel.value);
    if (p && p.path) pathInput.value = p.path;
    updateBaselineOptions();
    loadAppRunInfo(projectSel.value);
  }
  updateBaselineOptions();
  onProjectChange();

  const typeDefs = ['sast', 'secrets', 'sca', 'iac', 'dast', 'api'];
  const typeChecks = {};
  const typeBoxes = h('div', { class: 'chip-row full' });
  for (const t of typeDefs) {
    const cb = h('input', { type: 'checkbox', id: `type-${t}` });
    cb.checked = ['sast', 'secrets', 'sca', 'iac'].includes(t);
    typeChecks[t] = cb;
    typeBoxes.appendChild(h('label', { class: 'checkbox-row', for: `type-${t}` }, cb, labelEngine(t)));
  }

  const submitBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Start scan');
  const formError = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      formError.hidden = true;
      const types = typeDefs.filter((t) => typeChecks[t].checked);
      if (types.length === 0) {
        formError.textContent = 'Select at least one scan type.';
        formError.hidden = false;
        return;
      }
      const body = {
        project_id: projectSel.value,
        types,
        path: pathInput.value.trim(),
        target: targetInput.value.trim(),
        openapi: openapiInput.value.trim(),
        intensity: intensitySel.value,
        ai: aiCheck.checked,
        use_tools: toolsCheck.checked,
        run_app: Boolean(appRunInfo && appRunInfo.available && appRunCheck.checked && !targetInput.value.trim()),
      };
      const depth = Number(depthInput.value);
      if (Number.isFinite(depth) && depth > 0) body.depth = depth;
      const maxReq = Number(maxReqInput.value);
      if (Number.isFinite(maxReq) && maxReq > 0) body.max_requests = maxReq;
      const auth = collectAuth(authTypeSel.value, authInputs);
      if (auth) body.auth = auth;
      if (baselineSel.value) body.baseline_scan_id = baselineSel.value;
      submitBtn.disabled = true;
      try {
        const created = await api('/api/scans', { method: 'POST', body });
        toast('Scan queued.', 'success');
        location.hash = `#/scans/${encodeURIComponent(created.id)}`;
      } catch (err) {
        submitBtn.disabled = false;
        formError.textContent = err.message || 'Could not create scan.';
        formError.hidden = false;
        toast(err.message || 'Could not create scan.', 'error');
      }
    },
  },
  h('div', { class: 'field' }, h('label', {}, 'Project'), projectSel),
  baselineHost,
  h('div', { class: 'field full' }, h('label', {}, 'Scan types'), typeBoxes),
  h('div', { class: 'field' }, h('label', {}, 'Repository path'), pathInput),
  h('div', { class: 'field' }, h('label', {}, 'Target URL (DAST/API)'), targetInput),
  h('div', { class: 'field' }, h('label', {}, 'OpenAPI file'), openapiInput),
  h('div', { class: 'field' }, h('label', {}, 'Depth'), depthInput),
  h('div', { class: 'field' }, h('label', {}, 'Max requests'), maxReqInput),
  h('div', { class: 'field' }, h('label', {}, 'Intensity'), intensitySel),
  h('div', { class: 'field' }, h('label', {}, 'Auth profile'), authTypeSel),
  authFieldsHost,
  aiWarningBanner(),
  h('label', { class: 'checkbox-row full', for: 'scan-ai' }, aiCheck, 'AI code review and validation'),
  h('div', { class: 'hint full' }, 'AI reviews code itself, validates every finding from all engines (including its own), runs a second opinion on high/critical findings and removes duplicates. It can reject false positives but never confirms a finding.'),
  h('div', { class: 'hint full', hidden: !(aiMode && aiMode.ready) }, aiMode && aiMode.model_qualified
    ? `Model ${aiMode.default_model || ''} is benchmark-qualified: automatic validation, rejection and duplicate merging are enabled.`
    : `Model ${(aiMode && aiMode.default_model) || 'default'} is not benchmark-qualified yet. AI findings will be unverified suggestions and automatic rejection or duplicate merging stays off. Run the benchmark in Settings > AI analysis to qualify it.`),
  h('label', { class: 'checkbox-row full', for: 'scan-tools' }, toolsCheck, 'Use installed external tools'),
  appRunHost,
  formError,
  h('div', { class: 'btn-row full' },
    submitBtn,
    h('a', { class: 'btn btn-secondary', href: '#/scans' }, 'Cancel'),
  ),
  );

  root.replaceChildren(
    pageHeader('New scan', 'Queue a scan for a project. Local engines run on the repository path. DAST and API scans need a target or OpenAPI file.'),
    aiSetupWarning(aiMode),
    card('Scan configuration', form),
  );
}

export async function renderScans(root, ctx) {
  ctx.setTitle('Scan history');
  const projectsData = await api('/api/projects').catch(() => ({ projects: [] }));
  if (!ctx.alive()) return;
  const projectMap = new Map((projectsData.projects || []).map((p) => [p.id, p.name || p.id]));
  let timer = null;
  let requestSeq = 0;
  ctx.onCleanup(() => clearTimeout(timer));
  const tableHost = h('div', {});

  async function load() {
    const seq = ++requestSeq;
    clearTimeout(timer);
    try {
      const data = await api('/api/scans?limit=100');
      if (!ctx.alive() || seq !== requestSeq) return;
      const scans = data.scans || [];
      if (scans.length === 0) {
        tableHost.replaceChildren(emptyState('No scans yet. Run a scan to populate findings.'));
      } else {
        const thead = h('thead', {}, h('tr', {},
          h('th', {}, 'Scan'), h('th', {}, 'Project'), h('th', {}, 'Types'),
          h('th', {}, 'Target / path'), h('th', {}, 'Status'), h('th', {}, 'Progress'),
          h('th', { class: 'num' }, 'Findings'), h('th', { class: 'num' }, 'Risk'),
          h('th', {}, 'Created'), h('th', {}, 'Actions'),
        ));
        const tbody = h('tbody');
        for (const sc of scans) {
          const active = sc.status === 'queued' || sc.status === 'running';
          const row = h('tr', {
            class: 'clickable',
            tabindex: '0',
            onClick: () => { location.hash = `#/scans/${encodeURIComponent(sc.id)}`; },
            onKeydown: (e) => {
              if (e.target !== e.currentTarget) return;
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                location.hash = `#/scans/${encodeURIComponent(sc.id)}`;
              }
            },
          });
          const pct = Math.round((Number(sc.progress) || 0) * 100);
          row.appendChild(h('td', {}, h('span', { class: 'mono' }, sc.id)));
          row.appendChild(h('td', {}, projectMap.get(sc.project_id) || sc.project_id || 'n/a'));
          row.appendChild(h('td', {},
            (sc.types || []).map((t) => labelEngine(t)).join(', ') || 'n/a',
            sc.trigger === 'app_run' ? h('span', { class: 'chip plain', style: 'margin-left:6px' }, 'Live app scan') : null,
          ));
          row.appendChild(h('td', {}, h('span', { class: 'mono' }, truncate(sc.target || sc.path || 'n/a', 40))));
          row.appendChild(h('td', {}, statusChip(sc.status), scanNextNote(sc)));
          row.appendChild(h('td', {}, h('div', { class: 'progress', title: `${pct}%` }, h('div', { class: 'progress-bar', style: { width: `${pct}%` } }))));
          row.appendChild(h('td', { class: 'num' }, fmtInt(sc.summary ? sc.summary.total : 0)));
          row.appendChild(h('td', { class: 'num' }, sc.summary ? fmtNumber1(sc.summary.risk_score) : 'n/a'));
          row.appendChild(h('td', { class: 'nowrap' }, fmtTimestamp(sc.created_at)));
          const actionCell = h('td', {});
          if (canContinueScan(sc) && ctx.canWrite()) {
            actionCell.appendChild(h('button', {
              class: 'btn btn-primary btn-small', type: 'button',
              style: { marginRight: '6px' },
              title: 'Resume this interrupted scan from its last saved checkpoint',
              onClick: async (e) => {
                e.stopPropagation();
                try {
                  await api(`/api/scans/${encodeURIComponent(sc.id)}/continue`, { method: 'POST' });
                  toast('Scan continued.', 'success');
                  load();
                } catch (err) {
                  toast(err.message || 'Could not continue scan.', 'error');
                }
              },
            }, 'Continue'));
          }
          if (!active && ctx.canWrite()) {
            actionCell.appendChild(h('button', {
              class: 'btn btn-secondary btn-small', type: 'button',
              style: { marginRight: '6px' },
              title: 'Run a new scan with the same project, target and settings',
              onClick: async (e) => {
                e.stopPropagation();
                try {
                  const fresh = await api(`/api/scans/${encodeURIComponent(sc.id)}/rescan`, { method: 'POST' });
                  toast('Rescan queued.', 'success');
                  location.hash = `#/scans/${encodeURIComponent(fresh.id)}`;
                } catch (err) {
                  toast(err.message || 'Could not start rescan.', 'error');
                }
              },
            }, 'Rescan'));
          }
          if (active && ctx.canWrite()) {
            actionCell.appendChild(h('button', {
              class: 'btn btn-danger btn-small',
              type: 'button',
              onClick: (e) => {
                e.stopPropagation();
                confirmModal('Cancel scan', `Stop scan ${sc.id}? Findings found so far stay, but the scan will not complete.`, 'Cancel scan', async () => {
                  try {
                    await api(`/api/scans/${encodeURIComponent(sc.id)}/cancel`, { method: 'POST' });
                    toast('Scan cancellation requested.', 'success');
                    load();
                  } catch (err) {
                    toast(err.message || 'Could not cancel scan.', 'error');
                  }
                });
              },
            }, 'Cancel'));
          }
          if (ctx.isAdmin()) {
            actionCell.appendChild(h('button', {
              class: 'btn btn-danger btn-small', type: 'button',
              onClick: (e) => {
                e.stopPropagation();
                confirmModal('Delete scan', `Delete scan ${sc.id} and its scan links and reports?`, 'Delete scan', async () => {
                  try {
                    await api(`/api/scans/${encodeURIComponent(sc.id)}`, { method: 'DELETE' });
                    toast('Scan deleted.', 'success');
                    load();
                  } catch (err) {
                    toast(err.message || 'Could not delete scan.', 'error');
                  }
                });
              },
            }, 'Delete'));
          }
          if (active && !ctx.canWrite()) {
            actionCell.appendChild(h('span', { class: 'muted' }, 'Active'));
          } else if (!active && !ctx.isAdmin()) {
            actionCell.appendChild(h('span', { class: 'muted' }, '-'));
          }
          row.appendChild(actionCell);
          tbody.appendChild(row);
        }
        tableHost.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody)));
      }
      if (scans.some((sc) => sc.status === 'queued' || sc.status === 'running')) {
        timer = setTimeout(load, 2000);
      }
    } catch (err) {
      if (!ctx.alive() || seq !== requestSeq) return;
      tableHost.replaceChildren(errorState(err.message || 'Could not load scans.', load));
    }
  }

  root.replaceChildren(
    pageHeader('Scan history', 'Queued and completed scans. Active scans refresh automatically.', [
      h('a', { class: 'btn btn-primary', href: '#/new-scan' }, 'New scan'),
    ]),
    tableHost,
  );
  await load();
}

export async function renderScanDetail(root, ctx, id) {
  ctx.setTitle('Scan');
  let projectName = '';
  try {
    const sc0 = await api(`/api/scans/${encodeURIComponent(id)}`);
    if (sc0 && sc0.project_id) {
      const p = await api(`/api/projects/${encodeURIComponent(sc0.project_id)}`).catch(() => null);
      if (p) projectName = p.name || '';
    }
  } catch {
    // The main load below shows the error state.
  }
  if (!ctx.alive()) return;
  let timer = null;
  let requestSeq = 0;
  ctx.onCleanup(() => clearTimeout(timer));
  const detailHost = h('div', { class: 'stack' });
  let headerHost = h('div', {});

  async function load() {
    const seq = ++requestSeq;
    clearTimeout(timer);
    try {
      const [sc, findingsData] = await Promise.all([
        api(`/api/scans/${encodeURIComponent(id)}`),
        api(`/api/scans/${encodeURIComponent(id)}/findings`).catch(() => ({ findings: [] })),
      ]);
      if (!ctx.alive() || seq !== requestSeq) return;
      const active = sc.status === 'queued' || sc.status === 'running';
      const findings = findingsData.findings || [];
      const pct = Math.round((Number(sc.progress) || 0) * 100);
      const headerActions = [
        h('a', { class: 'btn btn-secondary', href: '#/scans' }, 'Scan history'),
      ];
      if (active && ctx.canWrite()) {
        headerActions.push(h('button', {
          class: 'btn btn-danger',
          type: 'button',
          onClick: () => {
            confirmModal('Cancel scan', `Stop scan ${sc.id}? Findings found so far stay, but the scan will not complete.`, 'Cancel scan', async () => {
              try {
                await api(`/api/scans/${encodeURIComponent(sc.id)}/cancel`, { method: 'POST' });
                toast('Scan cancellation requested.', 'success');
                load();
              } catch (err) {
                toast(err.message || 'Could not cancel scan.', 'error');
              }
            });
          },
        }, 'Cancel scan'));
      }
      if (canContinueScan(sc) && ctx.canWrite()) {
        headerActions.push(h('button', {
          class: 'btn btn-primary', type: 'button',
          title: 'Resume this interrupted scan from its last saved checkpoint',
          onClick: async () => {
            try {
              await api(`/api/scans/${encodeURIComponent(sc.id)}/continue`, { method: 'POST' });
              toast('Scan continued.', 'success');
              await load();
            } catch (err) {
              toast(err.message || 'Could not continue scan.', 'error');
            }
          },
        }, 'Continue'));
      }
      if (!active && ctx.canWrite()) {
        headerActions.push(h('button', {
          class: 'btn btn-secondary', type: 'button',
          title: 'Run a new scan with the same project, target and settings',
          onClick: async () => {
            try {
              const fresh = await api(`/api/scans/${encodeURIComponent(sc.id)}/rescan`, { method: 'POST' });
              toast('Rescan queued.', 'success');
              location.hash = `#/scans/${encodeURIComponent(fresh.id)}`;
            } catch (err) {
              toast(err.message || 'Could not start rescan.', 'error');
            }
          },
        }, 'Rescan'));
      }
      if (ctx.isAdmin()) {
        headerActions.push(h('button', {
          class: 'btn btn-danger', type: 'button',
          onClick: () => {
            confirmModal('Delete scan', `Delete scan ${sc.id} and its scan links and reports?`, 'Delete scan', async () => {
              try {
                await api(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
                toast('Scan deleted.', 'success');
                location.hash = '#/scans';
              } catch (err) {
                toast(err.message || 'Could not delete scan.', 'error');
              }
            });
          },
        }, 'Delete scan'));
      }
      headerHost.replaceChildren(
        breadcrumb(projectName
          ? [{ label: 'Projects', href: '#/projects' }, { label: projectName, href: `#/projects/${encodeURIComponent(sc.project_id)}` }, { label: 'Scan history', href: '#/scans' }, { label: sc.id }]
          : [{ label: 'Scan history', href: '#/scans' }, { label: sc.id }]),
        pageHeader(projectName ? `${projectName} scan` : 'Scan', sc.trigger === 'app_run' ? `${sc.id} · Live app scan` : sc.id, headerActions),
      );

      const summary = sc.summary || null;
      const metrics = h('div', { class: 'kpi-strip' },
        h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Status'), h('div', { class: 'kpi-value text' }, statusChip(sc.status))),
        h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Progress'), h('div', { class: 'kpi-value' }, `${pct}%`)),
        h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Findings'), h('div', { class: 'kpi-value' }, fmtInt(summary ? summary.total : 0))),
        h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Confirmed'), h('div', { class: 'kpi-value' }, fmtInt(summary ? summary.confirmed : 0))),
        h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Risk score'), h('div', { class: 'kpi-value' }, summary ? fmtNumber1(summary.risk_score) : 'n/a')),
      );

      const metaItems = [
        { label: 'Project', value: projectName || sc.project_id || 'n/a' },
        { label: 'Types', value: (sc.types || []).map((t) => labelEngine(t)).join(', ') || 'n/a' },
        { label: 'Status', value: statusChip(sc.status) },
        { label: 'Stage', value: sc.stage || 'n/a' },
        ...(sc.error ? [{ label: 'Failure reason', value: h('span', { class: 'break' }, sc.error) }] : []),
        { label: 'Target', value: h('span', { class: 'mono break' }, sc.target || 'n/a') },
        { label: 'Path', value: h('span', { class: 'mono break' }, sc.path || 'n/a') },
        { label: 'Trigger', value: sc.trigger === 'app_run' ? 'Live app scan (started automatically)' : (sc.trigger || 'n/a') },
        { label: 'Origin', value: sc.origin || 'n/a' },
        { label: 'Created', value: fmtTimestamp(sc.created_at) },
        { label: 'Started', value: fmtTimestamp(sc.started_at) },
        { label: 'Finished', value: fmtTimestamp(sc.finished_at) },
        { label: 'Duration', value: sc.duration_ms ? fmtDurationMs(sc.duration_ms) : 'n/a' },
      ];
      if (sc.config) {
        if (sc.config.intensity) metaItems.push({ label: 'Intensity', value: sc.config.intensity });
        if (sc.config.auth && sc.config.auth.type) metaItems.push({ label: 'Auth profile', value: sc.config.auth.type });
        if (sc.config.baseline_scan_id) metaItems.push({ label: 'Baseline', value: h('a', { href: `#/scans/${encodeURIComponent(sc.config.baseline_scan_id)}` }, sc.config.baseline_scan_id) });
        if (sc.config.openapi) metaItems.push({ label: 'OpenAPI', value: h('span', { class: 'mono break' }, sc.config.openapi) });
        metaItems.push({ label: 'AI assistance', value: sc.config.ai ? 'Enabled' : 'Disabled' });
      }
      const progressBar = h('div', { class: 'progress' }, h('div', { class: 'progress-bar', style: { width: `${pct}%` } }));
      const deltaCounts = {};
      for (const f of findings) {
        if (f.baseline_delta) deltaCounts[f.baseline_delta] = (deltaCounts[f.baseline_delta] || 0) + 1;
      }
      const deltaRow = Object.keys(deltaCounts).length
        ? h('div', { class: 'chip-row' }, Object.entries(deltaCounts).map(([delta, count]) =>
          h('span', { class: `chip delta-${delta.replace(/[^a-z0-9_]/g, '')}` }, `${labelDelta(delta)} ${fmtInt(count)}`)))
        : null;
      const detail = h('div', { class: 'stack' },
        h('div', {}, progressBar),
        dataList(metaItems),
        deltaRow,
        sc.error ? h('div', { class: 'alert alert-danger' }, sc.error) : null,
        summary && Array.isArray(summary.errors) && summary.errors.length
          ? h('div', { class: 'alert alert-warning' }, `Warnings: ${summary.errors.join('; ')}`)
          : null,
      );

      let findingsNode;
      if (findings.length === 0) {
        findingsNode = emptyState(active ? 'Scan is still running. Findings will appear when complete.' : 'No findings recorded for this scan.');
      } else {
        const thead = h('thead', {}, h('tr', {},
          h('th', {}, 'Severity'), h('th', {}, 'Status'), h('th', {}, 'Finding'),
          h('th', {}, 'Engine'), h('th', {}, 'Location'), h('th', {}, 'Baseline'),
          h('th', { class: 'num' }, 'Confidence'),
        ));
        const tbody = h('tbody', {}, findings.map((f) => {
          const row = h('tr', {
            class: 'clickable',
            tabindex: '0',
            onClick: () => { location.hash = `#/findings/${encodeURIComponent(f.id)}`; },
            onKeydown: (e) => {
              if (e.target !== e.currentTarget) return;
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                location.hash = `#/findings/${encodeURIComponent(f.id)}`;
              }
            },
          });
          const loc = f.location && f.location.file ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ''}` : 'n/a';
          row.appendChild(h('td', {}, severityChip(f.severity)));
          row.appendChild(h('td', {}, statusChip(f.status)));
          row.appendChild(h('td', {}, f.title || f.rule_id || 'Finding'));
          row.appendChild(h('td', {}, labelEngine(f.engine)));
          row.appendChild(h('td', {}, h('span', { class: 'mono break', title: loc }, truncate(loc, 44))));
          row.appendChild(h('td', {}, deltaChip(f.baseline_delta) || h('span', { class: 'muted' }, 'n/a')));
          row.appendChild(h('td', { class: 'num' }, fmtInt(f.confidence ?? 0)));
          return row;
        }));
        findingsNode = h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
      }

      const scanCards = [metrics];
      if (sc.error) {
        const prefix = sc.status === 'cancelled' ? 'Cancelled:' : sc.status === 'failed' ? 'Failed:' : sc.status === 'interrupted' ? 'Interrupted:' : 'Stopped:';
        scanCards.push(h('div', { class: `alert ${sc.status === 'cancelled' ? 'alert-warning' : 'alert-danger'}`, role: 'alert' },
          h('strong', {}, prefix), ' ', sc.error));
      }
      scanCards.push(card('Pipeline status', scanPipelineStrip(sc), { subtitle: scanPipeline(sc).next }));
      if (sc.ai_usage && sc.ai_usage.calls > 0) {
        const u = sc.ai_usage;
        const usageCell = (label, value, sub) => h('div', { class: 'ai-usage-cell' },
          h('span', { class: 'ai-usage-label' }, label),
          h('strong', { class: 'ai-usage-value', title: fmtInt(value) }, fmtTokens(value)),
          sub ? h('span', { class: 'ai-usage-sub' }, sub) : null);
        const usageGrid = h('div', { class: 'ai-usage-grid' },
          usageCell('Total tokens', u.total_tokens || 0, `${fmtInt(u.calls || 0)} AI calls`),
          usageCell('Prompt tokens', u.prompt_tokens || 0, 'input'),
          usageCell('Completion tokens', u.completion_tokens || 0, 'output'),
          h('div', { class: 'ai-usage-cell' },
            h('span', { class: 'ai-usage-label' }, 'Cost'),
            h('strong', { class: 'ai-usage-value' }, `$${Number(u.cost_usd || 0).toFixed(4)}`),
            h('span', { class: 'ai-usage-sub' }, (u.models || []).join(', ') || 'n/a')),
        );
        scanCards.push(card('AI token usage', usageGrid, { subtitle: `${fmtInt(u.calls || 0)} calls for this scan` }));
      }
      scanCards.push(
        card('Scan', detail),
        card('Findings', findingsNode, { subtitle: `${fmtInt(findings.length)} findings` }),
      );
      detailHost.replaceChildren(...scanCards);
      if (active) timer = setTimeout(load, 1500);
    } catch (err) {
      if (!ctx.alive() || seq !== requestSeq) return;
      detailHost.replaceChildren(errorState(err.message || 'Could not load scan.', load));
    }
  }

  root.replaceChildren(headerHost, detailHost);
  await load();
}

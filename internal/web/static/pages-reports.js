import {
  api, h, pageHeader, card, emptyState, errorState, selectEl, toast, confirmModal,
  fmtTimestamp, fmtBytes, fmtInt, labelEngine, truncate,
} from './common.js';

const KINDS = [
  { value: 'executive', label: 'Executive' },
  { value: 'technical', label: 'Technical' },
];

const FORMATS = [
  { value: 'json', label: 'JSON' },
  { value: 'sarif', label: 'SARIF' },
  { value: 'csv', label: 'CSV' },
  { value: 'md', label: 'Markdown' },
  { value: 'html', label: 'HTML' },
  { value: 'xml', label: 'XML' },
  { value: 'pdf', label: 'PDF' },
  { value: 'sbom', label: 'SBOM (CycloneDX JSON)' },
];

function kindLabel(kind) {
  return kind === 'executive' ? 'Executive' : kind === 'technical' ? 'Technical' : (kind || 'n/a');
}

function formatLabel(format) {
  const f = String(format || '').toLowerCase();
  if (f === 'markdown') return 'Markdown';
  if (f === 'sarif') return 'SARIF';
  if (f === 'json') return 'JSON';
  if (f === 'csv') return 'CSV';
  if (f === 'html') return 'HTML';
  if (f === 'xml') return 'XML';
  if (f === 'pdf') return 'PDF';
  if (f === 'sbom') return 'SBOM (CycloneDX)';
  return f || 'n/a';
}

export async function renderReports(root, ctx) {
  ctx.setTitle('Reports');
  const [scansData, reportsData, projectsData] = await Promise.all([
    api('/api/scans?limit=100').catch(() => ({ scans: [] })),
    api('/api/reports?limit=100').catch((err) => ({ reports: [], error: err })),
    api('/api/projects').catch(() => ({ projects: [] })),
  ]);
  if (!ctx.alive()) return;
  const scans = (scansData.scans || []).filter((s) => s.status !== 'queued' && s.status !== 'running' && !(s.status === 'failed' && !(s.summary && s.summary.total > 0)));
  let reports = reportsData.reports || [];
  const projects = projectsData.projects || [];
  const projectMap = new Map(projects.map((p) => [p.id, p]));
  const scanMap = new Map(scans.map((s) => [s.id, s]));

  const projectNameFor = (r) => {
    if (r.project_name && r.project_name !== 'n/a') return r.project_name;
    const p = projectMap.get(r.project_id);
    if (p && p.name) return p.name;
    const sc = scanMap.get(r.scan_id);
    const sp = sc && projectMap.get(sc.project_id);
    return (sp && sp.name) || 'Unknown project';
  };
  const projectSourceFor = (r) => {
    if (r.project_repo) return r.project_repo;
    if (r.project_path) return r.project_path;
    const p = projectMap.get(r.project_id);
    if (p) return p.repo_url || p.path || '';
    const sc = scanMap.get(r.scan_id);
    const sp = sc && projectMap.get(sc.project_id);
    return (sp && (sp.repo_url || sp.path)) || '';
  };

  const scanSel = selectEl(
    scans.length
      ? scans.map((s) => {
        const p = projectMap.get(s.project_id);
        const pname = (p && p.name) || 'Unknown project';
        return {
          value: s.id,
          label: `${pname} / ${s.id} / ${(s.types || []).map((t) => labelEngine(t)).join(', ')} / ${s.status} / ${s.summary && s.summary.total != null ? `${s.summary.total} findings` : 'findings n/a'}`,
        };
      })
      : [{ value: '', label: 'No scans available' }],
    scans.length ? (scans.find((s) => s.status === 'completed' && s.summary && s.summary.total > 0) || scans[0]).id : '',
    null,
    { id: 'report-scan', 'aria-label': 'Scan' },
  );
  const kindSel = selectEl(KINDS, 'technical', null, { id: 'report-kind', 'aria-label': 'Report kind' });
  const formatSel = selectEl(FORMATS, 'sarif', null, { id: 'report-format', 'aria-label': 'Report format' });
  const formError = h('div', { class: 'form-error full', role: 'alert', hidden: true });
  const generateBtn = h('button', {
    class: 'btn btn-primary', type: 'submit', disabled: scans.length === 0,
  }, 'Generate report');

  const listHost = h('div', {});

  function renderList(items) {
    if (items.length === 0) {
      listHost.replaceChildren(emptyState('No reports yet. Generate a report for a scan.', true));
      return;
    }
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Codebase'),
      h('th', {}, 'Report'),
      h('th', {}, 'Scan'),
      h('th', { class: 'num' }, 'Size'),
      h('th', {}, 'Created by'),
      h('th', {}, 'Created'),
      h('th', {}, 'Actions'),
    ));
    const tbody = h('tbody', {}, items.map((r) => {
      const pname = projectNameFor(r);
      const psource = projectSourceFor(r);
      const sc = scanMap.get(r.scan_id);
      const types = (r.scan_types && r.scan_types.length ? r.scan_types : (sc && sc.types) || []);
      const actions = h('div', { class: 'btn-row reports-actions' },
        h('a', {
          class: 'btn btn-secondary btn-small',
          href: `/api/reports/${encodeURIComponent(r.id)}/download`,
          title: `Download ${kindLabel(r.kind)} ${formatLabel(r.format)} report for ${pname}`,
        }, 'Download'),
      );
      if (ctx.canWrite()) {
        actions.appendChild(h('button', {
          class: 'btn btn-danger btn-small',
          type: 'button',
          title: `Delete this report for ${pname}`,
          onClick: () => {
            confirmModal(
              'Delete report',
              `Delete the ${kindLabel(r.kind)} ${formatLabel(r.format)} report for "${pname}"${r.scan_id ? ` (scan ${r.scan_id})` : ''}? The stored file is removed permanently.`,
              'Delete report',
              async () => {
                try {
                  await api(`/api/reports/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
                  toast('Report deleted.', 'success');
                  reports = reports.filter((x) => x.id !== r.id);
                  if (ctx.alive()) renderList(reports);
                } catch (err) {
                  toast(err.message || 'Could not delete report.', 'error');
                }
              },
            );
          },
        }, 'Delete'));
      }
      return h('tr', {},
        h('td', { 'data-label': 'Codebase' },
          h('div', { class: 'cell-main' }, pname),
          psource ? h('div', { class: 'cell-sub mono', title: psource }, truncate(psource, 46)) : null,
        ),
        h('td', { 'data-label': 'Report' },
          h('div', { class: 'cell-main' }, `${kindLabel(r.kind)} · ${formatLabel(r.format)}`),
          h('div', { class: 'cell-sub mono', title: r.id }, truncate(r.id, 26)),
        ),
        h('td', { 'data-label': 'Scan' },
          r.scan_id ? h('a', { href: `#/scans/${encodeURIComponent(r.scan_id)}`, class: 'mono' }, r.scan_id) : 'n/a',
          types.length ? h('div', { class: 'cell-sub' }, types.map((t) => labelEngine(t)).join(', ')) : null,
        ),
        h('td', { class: 'num', 'data-label': 'Size' }, fmtBytes(r.size ?? 0)),
        h('td', { 'data-label': 'Created by' }, r.created_by || 'n/a'),
        h('td', { class: 'nowrap', 'data-label': 'Created' }, fmtTimestamp(r.created_at)),
        h('td', { 'data-label': 'Actions' }, actions),
      );
    }));
    listHost.replaceChildren(
      h('div', { class: 'hint', style: 'margin-bottom:8px' }, `${fmtInt(items.length)} stored reports`),
      h('div', { class: 'table-wrap' }, h('table', { class: 'data-table reports-table' }, thead, tbody)),
    );
  }

  const form = h('form', {
    class: 'form-grid',
    onSubmit: async (e) => {
      e.preventDefault();
      formError.hidden = true;
      if (!scanSel.value) {
        formError.textContent = 'Select a scan to generate a report.';
        formError.hidden = false;
        return;
      }
      generateBtn.disabled = true;
      try {
        await api('/api/reports', {
          method: 'POST',
          body: {
            scan_id: scanSel.value,
            kind: kindSel.value,
            format: formatSel.value,
          },
        });
        toast('Report generated.', 'success');
        const fresh = await api('/api/reports?limit=100').catch(() => null);
        if (!ctx.alive()) return;
        if (fresh && Array.isArray(fresh.reports)) {
          reports = fresh.reports;
          renderList(reports);
        }
        generateBtn.disabled = scans.length === 0;
      } catch (err) {
        generateBtn.disabled = scans.length === 0;
        formError.textContent = err.message || 'Could not generate report.';
        formError.hidden = false;
        toast(err.message || 'Could not generate report.', 'error');
      }
    },
  },
  h('div', { class: 'field' }, h('label', { for: 'report-scan' }, 'Scan'), scanSel),
  h('div', { class: 'field' }, h('label', { for: 'report-kind' }, 'Kind'), kindSel),
  h('div', { class: 'field' }, h('label', { for: 'report-format' }, 'Format'), formatSel),
  h('div', { class: 'field' }, h('label', {}, 'Branding'),
    h('div', { class: 'hint' }, 'Organization name and color come from Settings branding.')),
  h('div', { class: 'hint full' }, 'Each report is labelled with the project name, repository or codebase path, source ref, and scan ID. The downloaded file name includes the project, report kind and scan ID.'),
  formError,
  h('div', { class: 'btn-row full' }, generateBtn),
  );

  renderList(reports);
  if (reportsData.error) {
    listHost.replaceChildren(errorState(reportsData.error.message || 'Could not load reports.', ctx.refresh));
  }

  root.replaceChildren(
    pageHeader('Reports', 'Generate executive and technical reports in JSON, SARIF, CSV, Markdown, HTML, XML, PDF, or a CycloneDX SBOM.'),
    h('div', { class: 'stack' },
      card('Generate report', scans.length === 0
        ? h('div', { class: 'stack-sm' },
          emptyState('No finished scans yet. Wait for a scan to finish before generating a report.'),
          h('div', { class: 'btn-row' }, h('a', { class: 'btn btn-secondary btn-small', href: '#/new-scan' }, 'New scan')))
        : form),
      card('Stored reports', listHost, { subtitle: 'Each row shows the codebase, scan, report kind/format and actions' }),
    ),
  );
}

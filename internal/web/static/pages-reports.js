import {
  api, h, pageHeader, card, emptyState, errorState, loadingState, selectEl, toast,
  fmtTimestamp, fmtBytes, fmtInt, labelEngine, statusChip,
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
  const [scansData, reportsData] = await Promise.all([
    api('/api/scans?limit=100').catch(() => ({ scans: [] })),
    api('/api/reports?limit=100').catch((err) => ({ reports: [], error: err })),
  ]);
  if (!ctx.alive()) return;
  const scans = scansData.scans || [];
  const reports = reportsData.reports || [];

  const scanSel = selectEl(
    scans.length
      ? scans.map((s) => ({
        value: s.id,
        label: `${s.id} / ${(s.types || []).map((t) => labelEngine(t)).join(', ')} / ${s.status}`,
      }))
      : [{ value: '', label: 'No scans available' }],
    scans.length ? scans[0].id : '',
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
      h('th', {}, 'Report'),
      h('th', {}, 'Kind'),
      h('th', {}, 'Format'),
      h('th', {}, 'Scan'),
      h('th', { class: 'num' }, 'Size'),
      h('th', {}, 'Created by'),
      h('th', {}, 'Created'),
      h('th', {}, 'Action'),
    ));
    const tbody = h('tbody', {}, items.map((r) => h('tr', {},
      h('td', {}, h('span', { class: 'mono' }, r.id)),
      h('td', {}, kindLabel(r.kind)),
      h('td', {}, formatLabel(r.format)),
      h('td', {}, r.scan_id ? h('a', { href: `#/scans/${encodeURIComponent(r.scan_id)}`, class: 'mono' }, r.scan_id) : 'n/a'),
      h('td', { class: 'num' }, fmtBytes(r.size ?? 0)),
      h('td', {}, r.created_by || 'n/a'),
      h('td', { class: 'nowrap' }, fmtTimestamp(r.created_at)),
      h('td', {}, h('a', {
        class: 'btn btn-secondary btn-small',
        href: `/api/reports/${encodeURIComponent(r.id)}/download`,
      }, 'Download')),
    )));
    listHost.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody)));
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
        if (fresh && Array.isArray(fresh.reports)) renderList(fresh.reports);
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
          emptyState('No scans yet. Run a scan before generating a report.'),
          h('div', { class: 'btn-row' }, h('a', { class: 'btn btn-secondary btn-small', href: '#/new-scan' }, 'New scan')))
        : form),
      card('Stored reports', listHost, { subtitle: `${fmtInt(reports.length)} reports` }),
    ),
  );
}

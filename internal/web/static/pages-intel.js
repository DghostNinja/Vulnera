import {
  api, h, pageHeader, card, emptyState, errorState, loadingState, toast,
  fmtInt, fmtAge, fmtTimestamp, severityChip, statusChip, labelEngine,
} from './common.js';

function kpiCell(label, value, isText = false) {
  return h('div', { class: 'kpi-cell' },
    h('div', { class: 'kpi-label' }, label),
    h('div', { class: `kpi-value${isText ? ' text' : ''}` }, value),
  );
}

export async function renderIntel(root, ctx) {
  ctx.setTitle('Threat intel');
  const content = h('div', { class: 'stack' });

  const syncBtn = h('button', {
    class: 'btn btn-primary', type: 'button', disabled: !ctx.isAdmin(),
    onClick: async () => {
      syncBtn.disabled = true;
      const original = syncBtn.textContent;
      syncBtn.textContent = 'Syncing...';
      try {
        const res = await api('/api/intel/sync', { method: 'POST', body: { days: 7, limit: 50 } });
        const errors = Array.isArray(res.errors) ? res.errors : [];
        if (errors.length) toast(`Sync completed with ${errors.length} errors.`, 'error');
        else toast('Intel sync completed.', 'success');
        await load();
      } catch (err) {
        toast(err.message || 'Could not sync threat intel.', 'error');
        syncBtn.disabled = !ctx.isAdmin();
        syncBtn.textContent = original;
      }
    },
  }, 'Sync intel');

  const headerActions = [syncBtn];
  if (!ctx.isAdmin()) {
    headerActions.push(h('span', { class: 'hint' }, 'Intel sync requires the admin role.'));
  }

  async function load() {
    content.replaceChildren(loadingState('Loading threat intel status.'));
    try {
      const [status, findingsData] = await Promise.all([
        api('/api/intel/status'),
        api('/api/findings?engine=sca&limit=200').catch(() => ({ findings: [] })),
      ]);
      if (!ctx.alive()) return;
      const sources = status.sources || [];
      const ageSeconds = Number(status.cache_age_seconds) || 0;
      const flagged = (findingsData.findings || []).filter((f) => {
        if (!f.package) return false;
        if (f.package.malicious || f.package.exploit_known) return true;
        if (Array.isArray(f.package.advisory_ids) && f.package.advisory_ids.length > 0) return true;
        return ['SCA-MALICIOUS', 'SCA-TYPOSQUAT', 'SCA-EOL', 'SCA-VULN'].includes(f.rule_id);
      });

      const kpis = h('div', { class: 'kpi-strip' },
        kpiCell('Advisories', fmtInt(status.advisories ?? 0)),
        kpiCell('KEV entries', fmtInt(status.kev ?? 0)),
        kpiCell('Cache age', fmtAge(ageSeconds)),
        kpiCell('Last sync', status.last_sync ? fmtTimestamp(status.last_sync) : 'Never', true),
      );

      const stale = status.last_sync && ageSeconds > 86400
        ? h('div', { class: 'alert alert-warning' }, 'Intel cache is older than 24 hours. Run sync to refresh.')
        : null;

      const sourcesBody = sources.length
        ? h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
          h('thead', {}, h('tr', {},
            h('th', {}, 'Source'),
            h('th', {}, 'Last sync'),
            h('th', { class: 'num' }, 'Items'),
            h('th', {}, 'Last error'),
          )),
          h('tbody', {}, sources.map((s) => h('tr', {},
            h('td', {}, s.source || 'n/a'),
            h('td', { class: 'nowrap' }, s.last_sync ? fmtTimestamp(s.last_sync) : 'Never'),
            h('td', { class: 'num' }, fmtInt(s.items ?? 0)),
            h('td', {}, s.last_error ? h('span', { class: 'break' }, s.last_error) : '-'),
          ))),
        ))
        : emptyState('No intel sync sources recorded.', true);

      const flaggedBody = flagged.length
        ? h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
          h('thead', {}, h('tr', {},
            h('th', {}, 'Package'),
            h('th', {}, 'Version'),
            h('th', {}, 'Ecosystem'),
            h('th', {}, 'Finding'),
            h('th', {}, 'Flags'),
            h('th', {}, 'Severity'),
            h('th', {}, 'Status'),
          )),
          h('tbody', {}, flagged.map((f) => {
            const pkg = f.package || {};
            const flags = [];
            if (pkg.malicious) flags.push(String(pkg.malicious).replace(/_/g, ' '));
            if (pkg.exploit_known) flags.push('KEV');
            if (Array.isArray(pkg.advisory_ids) && pkg.advisory_ids.length) flags.push(`${pkg.advisory_ids.length} advisories`);
            if (f.rule_id === 'SCA-EOL') flags.push('end of life');
            return h('tr', {},
              h('td', {}, h('a', { href: `#/findings/${encodeURIComponent(f.id)}` }, pkg.name || f.title || f.id)),
              h('td', {}, h('span', { class: 'mono' }, pkg.version || 'n/a')),
              h('td', {}, pkg.ecosystem || 'n/a'),
              h('td', {}, h('span', { class: 'mono' }, f.rule_id || 'n/a')),
              h('td', {}, flags.length ? h('span', { class: 'break' }, flags.join(', ')) : '-'),
              h('td', {}, severityChip(f.severity)),
              h('td', {}, statusChip(f.status)),
            );
          })),
        ))
        : emptyState('No flagged packages. Run a dependency scan to populate findings.', true);

      content.replaceChildren(
        kpis,
        stale,
        card('Sync status', sourcesBody, { subtitle: `${fmtInt(sources.length)} sources` }),
        card('Flagged packages', flaggedBody, {
          subtitle: `${fmtInt(flagged.length)} packages from SCA findings`,
        }),
      );
      syncBtn.textContent = 'Sync intel';
      syncBtn.disabled = !ctx.isAdmin();
    } catch (err) {
      if (!ctx.alive()) return;
      content.replaceChildren(errorState(err.message || 'Could not load threat intel status.', load));
    }
  }

  root.replaceChildren(
    pageHeader('Threat intel', 'Advisory cache, KEV counts, sync sources, and flagged dependency packages.', headerActions),
    content,
  );
  await load();
}

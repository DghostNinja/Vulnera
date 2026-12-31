import { api, h, pageHeader, card, emptyState, errorState, fmtTimestamp, fmtInt } from './common.js';

export async function renderAudit(root, ctx) {
  ctx.setTitle('Audit');
  if (!ctx.isAdmin()) {
    root.replaceChildren(
      pageHeader('Audit', 'Audit log of authentication, settings, keys, and finding changes.'),
      emptyState('Admin role required to view the audit log.'),
    );
    return;
  }
  let data;
  try {
    data = await api('/api/audit?limit=200');
  } catch (err) {
    if (!ctx.alive()) return;
    root.replaceChildren(
      pageHeader('Audit', 'Audit log of authentication, settings, keys, and finding changes.'),
      errorState(err.message || 'Could not load audit log.', ctx.refresh),
    );
    return;
  }
  if (!ctx.alive()) return;
  const entries = data.entries || [];
  let body;
  if (entries.length === 0) {
    body = emptyState('No audit entries recorded yet.', true);
  } else {
    const thead = h('thead', {}, h('tr', {},
      h('th', {}, 'Time'),
      h('th', {}, 'Actor'),
      h('th', {}, 'Action'),
      h('th', {}, 'Resource'),
      h('th', {}, 'Detail'),
      h('th', {}, 'IP'),
    ));
    const tbody = h('tbody', {}, entries.map((e) => h('tr', {},
      h('td', { class: 'nowrap', title: e.timestamp || '' }, fmtTimestamp(e.timestamp)),
      h('td', {}, e.actor || 'n/a'),
      h('td', {}, h('span', { class: 'mono' }, e.action || 'n/a')),
      h('td', {}, h('span', { class: 'mono break' }, e.resource || 'n/a')),
      h('td', {}, e.detail ? h('span', { class: 'break' }, e.detail) : '-'),
      h('td', {}, h('span', { class: 'mono' }, e.ip || 'n/a')),
    )));
    body = h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' }, thead, tbody));
  }
  root.replaceChildren(
    pageHeader('Audit', 'Audit log of authentication, settings, keys, and finding changes.', [
      h('button', { class: 'btn btn-secondary', type: 'button', onClick: () => ctx.refresh() }, 'Refresh'),
    ]),
    card('Audit entries', body, { subtitle: `${fmtInt(entries.length)} entries` }),
  );
}

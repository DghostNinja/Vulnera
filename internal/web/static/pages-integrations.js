import {
  api, h, pageHeader, card, emptyState, errorState, toast,
} from './common.js';

export async function renderIntegrations(root, ctx) {
  ctx.setTitle('Integrations');
  let data;
  try {
    data = await api('/api/integrations');
  } catch (err) {
    if (!ctx.alive()) return;
    root.replaceChildren(
      pageHeader('Integrations', 'Detected external scanner tools and adapter policy.'),
      errorState(err.message || 'Could not load integrations.', ctx.refresh),
    );
    return;
  }
  if (!ctx.alive()) return;
  const tools = data.tools || [];
  const useTools = Boolean(data.use_tools);

  const policyCheck = h('input', {
    type: 'checkbox', id: 'integration-use-tools', checked: useTools, disabled: !ctx.isAdmin(),
  });
  policyCheck.addEventListener('change', async () => {
    const desired = policyCheck.checked;
    policyCheck.disabled = true;
    try {
      await api('/api/settings', { method: 'PUT', body: { scan: { use_tools: desired } } });
      toast(desired ? 'External tools enabled for scans.' : 'External tools disabled for scans.', 'success');
    } catch (err) {
      policyCheck.checked = !desired;
      toast(err.message || 'Could not update tool policy.', 'error');
    } finally {
      policyCheck.disabled = !ctx.isAdmin();
    }
  });
  const policyBody = h('div', { class: 'stack-sm' },
    h('label', { class: 'checkbox-row', for: 'integration-use-tools' },
      policyCheck,
      h('span', {}, 'Use installed external tools during scans'),
    ),
    h('div', { class: 'hint' }, ctx.isAdmin()
      ? 'Tool adapters are optional. Missing tools are skipped and failures are recorded as warnings.'
      : 'Changing the scanner tool policy requires the admin role.'),
  );

  const toolsBody = tools.length
    ? h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
      h('thead', {}, h('tr', {},
        h('th', {}, 'Tool'),
        h('th', {}, 'Kind'),
        h('th', {}, 'Installed'),
        h('th', {}, 'Enabled'),
        h('th', {}, 'Version'),
        h('th', {}, 'Path'),
        h('th', {}, 'Note'),
      )),
      h('tbody', {}, tools.map((t) => h('tr', {},
        h('td', {}, h('div', { class: 'cell-main' }, t.name || 'n/a')),
        h('td', {}, t.kind || 'n/a'),
        h('td', {}, h('span', { class: `chip ${t.installed ? 'status-confirmed' : 'status-rejected'}` }, t.installed ? 'Yes' : 'No')),
        h('td', {}, t.enabled ? 'Yes' : 'No'),
        h('td', {}, t.version || 'n/a'),
        h('td', {}, h('span', { class: 'mono break' }, t.path || 'n/a')),
        h('td', {}, t.note ? h('span', { class: 'break' }, t.note) : '-'),
      ))),
    ))
    : emptyState('No external tool adapters reported.', true);

  root.replaceChildren(
    pageHeader('Integrations', 'Detected external scanner tools, adapter status, and scanner tool enable policy.'),
    h('div', { class: 'stack' },
      card('Scanner tool policy', policyBody),
      card('Detected tools', toolsBody, { subtitle: `${tools.length} adapters checked on PATH` }),
    ),
  );
}

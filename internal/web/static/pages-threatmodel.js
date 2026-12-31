import {
  api, h, svgEl, pageHeader, card, emptyState, loadingState, errorState,
  selectEl, severityChip, toast, fmtInt, fmtTimestamp, fmtNumber1, truncate,
} from './common.js';
import { barChartHorizontal } from './charts.js';

const KIND_COLORS = {
  actor: '#9AA3B2',
  process: '#4F8CFF',
  datastore: '#3FB27F',
  external: '#D4A72C',
};

function statusNote(model) {
  const counts = model.threat_counts || {};
  return Object.entries(counts).map(([k, v]) => `${k} ${v}`).join(', ');
}

function graphSVG(model) {
  const nodes = Array.isArray(model.nodes) ? model.nodes : [];
  const edges = Array.isArray(model.edges) ? model.edges : [];
  if (nodes.length === 0) return emptyState('No assets were discovered to draw a system model.', true);
  const actors = nodes.filter((n) => n.kind === 'actor');
  const processes = nodes.filter((n) => n.kind === 'process');
  const right = nodes.filter((n) => n.kind === 'datastore' || n.kind === 'external');
  const rows = Math.max(actors.length, processes.length, right.length, 1);
  const W = 880;
  const nodeW = 176;
  const nodeH = 54;
  const gapY = 26;
  const top = 46;
  const cols = { actor: 16, process: 336, right: 690 };
  const H = top + rows * (nodeH + gapY) + 16;
  const pos = new Map();
  const place = (list, colKey) => {
    const x = cols[colKey];
    const totalH = list.length * nodeH + Math.max(0, list.length - 1) * gapY;
    let y = top + Math.max(0, ((rows * (nodeH + gapY) - gapY) - totalH) / 2);
    for (const n of list) {
      pos.set(n.id, { x, y, w: nodeW, h: nodeH, node: n });
      y += nodeH + gapY;
    }
  };
  place(actors, 'actor');
  place(processes, 'process');
  place(right, 'right');

  const svg = svgEl('svg', {
    class: 'tm-graph', viewBox: `0 0 ${W} ${H}`, role: 'img',
    'aria-label': 'Threat model system graph showing actors, application process, data stores and external services',
  });
  const defs = svgEl('defs');
  const marker = svgEl('marker', { id: 'tm-arrow', viewBox: '0 0 10 10', refX: '8', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' },
    svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: '#5D6B82' }));
  defs.appendChild(marker);
  svg.appendChild(defs);

  // Trust boundary between actors and application.
  const bx = 264;
  svg.appendChild(svgEl('line', { x1: bx, y1: 24, x2: bx, y2: H - 10, stroke: '#3A4456', 'stroke-width': 1.2, 'stroke-dasharray': '5 5' }));
  svg.appendChild(svgEl('text', { x: bx, y: 14, class: 'tm-graph-label', 'text-anchor': 'middle' }, 'trust boundary'));

  // Column captions.
  svg.appendChild(svgEl('text', { x: cols.actor, y: 30, class: 'tm-graph-caption' }, 'ACTORS'));
  svg.appendChild(svgEl('text', { x: cols.process, y: 30, class: 'tm-graph-caption' }, 'APPLICATION'));
  svg.appendChild(svgEl('text', { x: cols.right, y: 30, class: 'tm-graph-caption' }, 'DATA / EXTERNAL'));

  // Edges.
  const drawn = [];
  for (const e of edges) {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (!a || !b) continue;
    let x1, y1, x2, y2;
    if (a.x < b.x) { x1 = a.x + a.w; y1 = a.y + a.h / 2; x2 = b.x - 2; y2 = b.y + b.h / 2; }
    else if (a.x > b.x) { x1 = a.x; y1 = a.y + a.h / 2; x2 = b.x + b.w + 2; y2 = b.y + b.h / 2; }
    else { x1 = a.x + a.w / 2; y1 = a.y + a.h; x2 = b.x + b.w / 2; y2 = b.y - 2; }
    const dx = Math.max(36, Math.abs(x2 - x1) * 0.45);
    const c1x = a.x < b.x ? x1 + dx : x1 - dx;
    const c2x = a.x < b.x ? x2 - dx : x2 + dx;
    const path = svgEl('path', {
      d: `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`,
      fill: 'none', stroke: e.boundary ? '#4F8CFF' : '#5D6B82', 'stroke-width': 1.3,
      'stroke-dasharray': e.boundary ? '4 3' : null, 'marker-end': 'url(#tm-arrow)', opacity: 0.85,
    });
    const label = e.count ? `${e.label} (${e.count})` : e.label;
    const t = svgEl('text', { x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 6, class: 'tm-edge-label', 'text-anchor': 'middle' }, truncate(label, 26));
    drawn.push(path, t);
  }
  for (const d of drawn) svg.appendChild(d);

  // Nodes.
  for (const { x, y, w, h: nh, node } of pos.values()) {
    const color = KIND_COLORS[node.kind] || '#9AA3B2';
    const g = svgEl('g', {});
    g.appendChild(svgEl('title', {}, `${node.label} (${node.kind})${node.detail ? ': ' + node.detail : ''}${node.files && node.files.length ? ' | files: ' + node.files.join(', ') : ''}`));
    g.appendChild(svgEl('rect', { x, y, width: w, height: nh, rx: 6, fill: '#131820', stroke: '#2A3341' }));
    g.appendChild(svgEl('rect', { x, y: y + 6, width: 3, height: nh - 12, rx: 1.5, fill: color }));
    g.appendChild(svgEl('text', { x: x + 14, y: y + 22, class: 'tm-node-title' }, truncate(node.label, 22)));
    g.appendChild(svgEl('text', { x: x + 14, y: y + 39, class: 'tm-node-sub' }, node.kind));
    svg.appendChild(g);
  }
  const wrap = h('div', { class: 'tm-graph-wrap' }, svg);
  return wrap;
}

function threatCard(t, projectId) {
  const related = Number(t.related_findings) || 0;
  const details = h('details', { class: 'threat-item', open: (t.risk || 0) >= 15 });
  const summary = h('summary', { class: 'threat-summary' },
    h('span', { class: `chip severity-${t.risk_label || 'low'}` }, `${t.risk_label || 'low'} risk`),
    h('span', { class: 'chip plain' }, t.stride),
    h('span', { class: 'threat-title' }, t.title),
    h('span', { class: 'threat-score tabular' }, `L${t.likelihood} x I${t.impact} = ${t.risk}`),
  );
  details.appendChild(summary);
  const body = h('div', { class: 'threat-body' });
  body.appendChild(h('p', { class: 'break' }, t.description));
  const meta = h('div', { class: 'chip-row' },
    h('span', { class: 'chip plain' }, `status: ${String(t.status || 'open').replace(/_/g, ' ')}`),
    h('span', { class: 'chip plain' }, `asset: ${t.asset || 'n/a'}`),
    t.max_severity ? h('span', { class: `chip severity-${t.max_severity}` }, `top finding: ${t.max_severity}`) : null,
    related > 0 ? h('a', { class: 'chip plain', href: `#/vulnerabilities?project=${encodeURIComponent(projectId)}` }, `${related} related finding${related === 1 ? '' : 's'}`) : null,
  );
  body.appendChild(meta);
  if (Array.isArray(t.evidence) && t.evidence.length) {
    body.appendChild(h('div', { class: 'section-label' }, 'Evidence'));
    body.appendChild(h('ul', { class: 'plain-list evidence-list' }, t.evidence.map((e) => h('li', { class: 'mono break' }, e))));
  }
  if (Array.isArray(t.mitigations) && t.mitigations.length) {
    body.appendChild(h('div', { class: 'section-label' }, 'Mitigations'));
    body.appendChild(h('ul', { class: 'plain-list' }, t.mitigations.map((m) => h('li', {}, m))));
  }
  details.appendChild(body);
  return details;
}

function renderModel(model, projectId, ctx, projects, selectedId) {
  const root = h('div', { class: 'stack' });
  const riskItems = Object.entries(model.risk_by_stride || {})
    .sort((a, b) => b[1] - a[1])
    .map(([name, value]) => ({ label: name, value: Number(value) || 0 }));
  const countByStride = model.threat_counts || {};

  const selector = selectEl(
    [{ value: '', label: 'Select a project' }].concat(projects.map((p) => ({ value: p.id, label: p.name || p.id }))),
    selectedId || '',
    (e) => { location.hash = `#/threat-model?project=${encodeURIComponent(e.target.value)}`; },
    { 'aria-label': 'Project' },
  );

  const kpis = h('div', { class: 'kpi-strip tm-kpis' },
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Assets'), h('div', { class: 'kpi-value' }, fmtInt((model.assets || []).length))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Entry points'), h('div', { class: 'kpi-value' }, fmtInt((model.entry_points || []).length))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Threats'), h('div', { class: 'kpi-value' }, fmtInt((model.threats || []).length))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'High or critical'), h('div', { class: 'kpi-value' }, fmtInt((model.threats || []).filter((t) => (t.risk || 0) >= 10).length))),
    h('div', { class: 'kpi-cell' }, h('div', { class: 'kpi-label' }, 'Files analyzed'), h('div', { class: 'kpi-value' }, fmtInt((model.stats && model.stats.files_scanned) || 0))),
  );

  const header = pageHeader('Threat modelling', `Evidence-based STRIDE model for ${model.project_name || 'the selected project'}.`, [
    h('button', { class: 'btn btn-secondary', type: 'button', disabled: !ctx.canWrite(), onClick: () => regenerate(projectId, ctx) }, 'Regenerate model'),
    h('a', { class: 'btn btn-secondary', href: `#/projects/${encodeURIComponent(projectId)}` }, 'Open project'),
    h('a', { class: 'btn btn-primary', href: `#/vulnerabilities?project=${encodeURIComponent(projectId)}` }, 'View findings'),
  ]);

  root.appendChild(header);
  root.appendChild(h('div', { class: 'panel tm-selector-panel' },
    h('div', { class: 'field' }, h('label', { for: 'tm-project' }, 'Project'), selector),
    h('div', { class: 'tm-meta secondary' }, `Generated ${fmtTimestamp(model.generated_at)}. ${model.methodology || ''}`),
  ));
  root.appendChild(kpis);
  root.appendChild(h('div', { class: 'panel' }, h('div', { class: 'section-label' }, 'Summary'), h('p', { class: 'break' }, model.summary || 'n/a')));

  if (model.stack && model.stack.length || model.frameworks && model.frameworks.length) {
    const chips = h('div', { class: 'chip-row' },
      (model.frameworks || []).map((f) => h('span', { class: 'chip plain' }, f)),
      (model.auth_methods || []).map((a) => h('span', { class: 'chip plain', }, `auth: ${a}`)),
      (model.stack || []).map((s) => h('span', { class: 'chip plain' }, s)),
    );
    root.appendChild(h('div', { class: 'panel' }, h('div', { class: 'section-label' }, 'Detected stack'), chips));
  }

  root.appendChild(card('System model', graphSVG(model), { subtitle: 'Discovered actors, application process, data stores and external services. Dashed edges cross a trust boundary.' }));

  const chartGrid = h('div', { class: 'overview-chart-grid' },
    card('Risk by STRIDE category', riskItems.length
      ? barChartHorizontal(riskItems, { ariaLabel: 'Threat risk score summed by STRIDE category' })
      : emptyState('No STRIDE risk scores yet.', true), { subtitle: 'Sum of likelihood x impact scores per STRIDE category' }),
    card('Threat counts by STRIDE', h('div', { class: 'threat-counts' },
      Object.entries(countByStride).sort((a, b) => b[1] - a[1]).map(([k, v]) => h('div', { class: 'threat-count-row' },
        h('span', {}, k), h('span', { class: 'tabular' }, fmtInt(v)),
      )),
      Object.keys(countByStride).length === 0 ? emptyState('No threats generated.', true) : null,
    ), { subtitle: 'Threats raised per STRIDE category' }),
  );
  root.appendChild(chartGrid);

  const threatsHost = h('div', { class: 'stack-sm' },
    (model.threats || []).length
      ? h('div', {}, (model.threats || []).map((t) => threatCard(t, projectId)))
      : emptyState('No threats were generated from the discovered structure.', true),
  );
  root.appendChild(card('Threat register', threatsHost, { subtitle: `${fmtInt((model.threats || []).length)} threats ordered by risk. Expand an item for evidence and mitigations.` }));

  const controlRows = (model.controls || []).map((c) => h('tr', {},
    h('td', {}, c.name),
    h('td', {}, h('span', { class: `chip ${c.present ? 'status-confirmed' : 'plain'}` }, c.present ? 'observed' : 'not observed')),
    h('td', { class: 'break secondary' }, c.present ? (c.evidence || []).join(', ') : (c.note || '')),
  ));
  root.appendChild(card('Security controls', h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Control'), h('th', {}, 'Status'), h('th', {}, 'Evidence / gap'))),
    h('tbody', {}, controlRows.length ? controlRows : h('tr', {}, h('td', { colspan: '3' }, 'No controls analyzed.'))),
  )), { subtitle: 'Deterministic controls observed in source. "Observed" means a matching pattern exists, not that the control is complete.' }));

  const gaps = model.gaps || [];
  if (gaps.length) {
    root.appendChild(card('Gaps and open questions', h('ul', { class: 'plain-list' }, gaps.map((g) => h('li', { class: 'break' }, g))), {}));
  }

  const entryPoints = model.entry_points || [];
  if (entryPoints.length) {
    root.appendChild(card('Discovered entry points', h('div', { class: 'table-wrap' }, h('table', { class: 'data-table findings-table' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Method'), h('th', {}, 'Path'), h('th', {}, 'Framework'), h('th', {}, 'Auth check'), h('th', {}, 'Location'))),
      h('tbody', {}, entryPoints.map((ep) => h('tr', {},
        h('td', {}, h('span', { class: 'chip plain' }, ep.method || 'ANY')),
        h('td', { class: 'mono break' }, ep.path),
        h('td', {}, ep.framework || 'n/a'),
        h('td', {}, h('span', { class: `chip ${ep.auth_detected ? 'status-confirmed' : 'severity-high'}` }, ep.auth_detected ? 'detected' : 'none found')),
        h('td', { class: 'mono break' }, `${ep.file}:${ep.line}`),
      ))),
    )), { subtitle: 'Routes located in source. Auth column reflects nearby auth checks and may require manual review.' }));
  }

  const searches = [];
  return root;
}

async function regenerate(projectId, ctx) {
  try {
    await api(`/api/projects/${encodeURIComponent(projectId)}/threat-model`, { method: 'POST' });
    toast('Threat model regenerated.', 'success');
    ctx.refresh();
  } catch (err) {
    toast(err.message || 'Could not generate threat model.', 'error');
  }
}

export async function renderThreatModel(root, ctx) {
  ctx.setTitle('Threat modelling');
  ctx.setTopbarTitle('Threat modelling');
  const projectsData = await api('/api/projects').catch(() => ({ projects: [] }));
  if (!ctx.alive()) return;
  const projects = projectsData.projects || [];
  let selected = ctx.params.get('project') || '';
  if (!selected && projects.length === 1) selected = projects[0].id;
  if (!selected) {
    const selector = selectEl(
      [{ value: '', label: projects.length ? 'Select a project' : 'No projects' }].concat(projects.map((p) => ({ value: p.id, label: p.name || p.id }))),
      '',
      (e) => { location.hash = `#/threat-model?project=${encodeURIComponent(e.target.value)}`; },
      { 'aria-label': 'Project' },
    );
    root.replaceChildren(
      pageHeader('Threat modelling', 'Pick a project to view or generate its STRIDE threat model.'),
      card('Project', h('div', { class: 'stack-sm' },
        h('div', { class: 'field' }, h('label', { for: 'tm-project' }, 'Project'), selector),
        projects.length === 0 ? emptyState('No projects yet. Create or import a project first.') : emptyState('Select a project above to load its threat model.', true),
      )),
    );
    return;
  }
  root.replaceChildren(pageHeader('Threat modelling', 'Loading threat model.'), loadingState('Loading.'));
  let model = null;
  try {
    model = await api(`/api/projects/${encodeURIComponent(selected)}/threat-model`);
  } catch (err) {
    if (!ctx.alive()) return;
    if (err && (err.status === 404 || /no threat model/i.test(err.message || ''))) {
      const p = projects.find((x) => x.id === selected);
      root.replaceChildren(
        pageHeader('Threat modelling', `No threat model has been generated for ${p ? p.name : 'this project'} yet.`),
        card('Generate threat model', h('div', { class: 'stack-sm' },
          h('p', { class: 'secondary' }, 'The model is built deterministically from repository structure, framework manifests, discovered routes, security controls and stored findings.'),
          h('div', { class: 'btn-row' },
            h('button', { class: 'btn btn-primary', type: 'button', disabled: !ctx.canWrite(), onClick: () => regenerate(selected, ctx) }, 'Generate threat model'),
            h('a', { class: 'btn btn-secondary', href: `#/projects/${encodeURIComponent(selected)}` }, 'Open project'),
          ),
        )),
      );
      return;
    }
    root.replaceChildren(pageHeader('Threat modelling', 'Could not load threat model.'), errorState(err.message || 'Could not load threat model.', () => ctx.refresh()));
    return;
  }
  if (!ctx.alive()) return;
  root.replaceChildren(renderModel(model, selected, ctx, projects, selected));
}

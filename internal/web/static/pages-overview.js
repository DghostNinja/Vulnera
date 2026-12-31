import {
  api, h, pageHeader, card, emptyState, errorState, fmtInt, fmtNumber1, fmtPct,
  labelEngine, selectEl, SEVERITY_ORDER, SEVERITY_COLORS, PALETTE,
  severityChip, truncate, fmtShortDateTime, fmtDateTime,
} from './common.js';
import { barChartHorizontal, groupedBarChart, lineChart, donutChart } from './charts.js';

function cap(value) {
  const s = String(value || 'n/a');
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

function kpiLink(label, value, href) {
  return h('a', { class: 'kpi-cell kpi-link', href },
    h('div', { class: 'kpi-label' }, label),
    h('div', { class: 'kpi-value' }, value),
  );
}

function chartCard(title, subtitle, body, hasData, emptyMessage) {
  return card(title, h('div', { class: 'chart-body' },
    hasData ? body : emptyState(emptyMessage, true),
  ), { subtitle, className: 'chart-card' });
}

function verificationItem(key, label, count, projectQuery = '') {
  return h('a', {
    class: 'verification-item',
    href: `#/vulnerabilities?tab=${encodeURIComponent(key)}${projectQuery}`,
  },
  h('div', { class: 'verification-label' }, label),
  h('div', { class: 'verification-value tabular' }, fmtInt(count ?? 0)),
  );
}

export async function renderOverview(root, ctx) {
  ctx.setTitle('Overview');
  ctx.setTopbarTitle('Overview');
  const projectId = ctx.params.get('project') || '';
  let data;
  let projects = [];
  try {
    const [dash, proj] = await Promise.all([
      api(projectId ? `/api/dashboard?project_id=${encodeURIComponent(projectId)}` : '/api/dashboard'),
      api('/api/projects').catch(() => ({ projects: [] })),
    ]);
    data = dash;
    projects = proj.projects || [];
  } catch (err) {
    if (!ctx.alive()) return;
    root.replaceChildren(
      pageHeader('Overview', 'Security posture across all projects.'),
      errorState(err.message || 'Could not load dashboard.', ctx.refresh),
    );
    return;
  }
  if (!ctx.alive()) return;
  const activeProject = projects.find((p) => p.id === projectId) || null;
  const subtitle = activeProject
    ? `Security posture for ${activeProject.name}.`
    : 'Security posture across all projects.';
  const projectQuery = projectId ? `&project=${encodeURIComponent(projectId)}` : '';
  ctx.setTitle(activeProject ? `Overview - ${activeProject.name}` : 'Overview');
  ctx.setTopbarTitle(activeProject ? `Overview - ${activeProject.name}` : 'Overview');

  let latestNew = null;
  try {
    const latest = await api(projectId ? `/api/findings?delta=new&limit=1&project_id=${encodeURIComponent(projectId)}` : '/api/findings?delta=new&limit=1');
    if (!ctx.alive()) return;
    latestNew = Number(latest && latest.total) || 0;
  } catch {
    latestNew = null;
  }
  if (!ctx.alive()) return;

  const totals = data.totals || {};
  const severity = data.severity || {};
  const statuses = data.statuses || {};
  const posture = cap(totals.posture_label || 'n/a');
  const postureKey = String(totals.posture_label || 'minimal').toLowerCase();
  const riskScore = Number(totals.risk_score);
  const riskText = Number.isFinite(riskScore) ? `${fmtNumber1(riskScore)}/100` : 'n/a';

  const findingsHref = (tab) => tab
    ? `#/vulnerabilities?tab=${tab}${projectQuery}`
    : `#/vulnerabilities${projectId ? `?project=${encodeURIComponent(projectId)}` : ''}`;
  const kpis = h('div', { class: 'kpi-strip' },
    kpiLink('Projects', fmtInt(totals.projects ?? 0), '#/projects'),
    kpiLink('Scans', fmtInt(totals.scans ?? 0), '#/scans'),
    kpiLink('Open findings', fmtInt(totals.open ?? 0), findingsHref('')),
    kpiLink('Resolved', fmtInt(totals.resolved ?? 0), findingsHref('fixed')),
    kpiLink('New in latest scan', latestNew === null ? 'n/a' : fmtInt(latestNew), findingsHref('new')),
    kpiLink('Last scan', totals.last_scan_at ? fmtShortDateTime(totals.last_scan_at) : 'Never', '#/scans'),
  );

  const postureCard = card('Posture status', h('div', { class: 'posture-body' },
    h('div', { class: 'posture-line' },
      h('span', { class: `posture-word posture-${postureKey}` }, posture),
      h('span', { class: 'posture-score tabular' }, riskText),
    ),
    h('div', { class: 'posture-scale' }, 'Risk score scale 0 to 100. Higher is worse.'),
  ), { subtitle: 'Current risk across open findings', className: 'posture-card' });

  const verificationCard = card('Verification status', h('div', { class: 'verification-strip' },
    verificationItem('confirmed', 'Confirmed', statuses.confirmed, projectQuery),
    verificationItem('high_confidence', 'High confidence', statuses.high_confidence, projectQuery),
    verificationItem('potential', 'Potential', statuses.potential, projectQuery),
    verificationItem('needs_investigation', 'Needs investigation', statuses.needs_investigation, projectQuery),
  ), { subtitle: 'Finding verification state across all projects', className: 'verification-card' });

  const severityItems = SEVERITY_ORDER.map((sev) => ({
    label: cap(sev),
    value: Number(severity[sev] || 0),
    color: SEVERITY_COLORS[sev],
  }));
  const severityTotal = severityItems.reduce((sum, item) => sum + item.value, 0);
  const severityChart = donutChart(severityItems, {
    size: 150,
    stroke: 15,
    showLegend: false,
    centerLabel: 'open',
    centerValue: fmtInt(severityTotal),
    ariaLabel: `Open findings by severity, total ${severityTotal}`,
  });
  const severityLegend = h('div', { class: 'severity-legend' },
    SEVERITY_ORDER.map((sev, i) => {
      const item = severityItems[i];
      const fraction = severityTotal > 0 ? item.value / severityTotal : 0;
      return      h('a', {
        class: 'severity-legend-row',
        href: `#/vulnerabilities?severity=${encodeURIComponent(sev)}${projectQuery}`,
      },
      h('span', { class: 'legend-swatch', style: { background: SEVERITY_COLORS[sev] } }),
      h('span', { class: 'severity-legend-name' }, cap(sev)),
      h('span', { class: 'severity-legend-count tabular' }, fmtInt(item.value)),
      h('span', { class: 'severity-legend-pct tabular' }, fmtPct(fraction)),
      );
    }),
  );
  const severityBody = h('div', { class: 'severity-layout' },
    h('div', { class: 'compact-donut' }, severityChart),
    severityLegend,
  );

  const trend = Array.isArray(data.trend) ? data.trend : [];
  const scanDays = trend.filter((p) => Number(p.scans) > 0);
  const riskPoints = scanDays.map((p) => ({
    label: String(p.date || '').slice(5),
    tooltipLabel: p.date || '',
    value: Number(p.risk) || 0,
  }));
  const riskChart = lineChart(riskPoints, {
    min: 0,
    max: 100,
    yTicks: 5,
    integerTicks: true,
    tickFormat: (v) => fmtInt(v),
    valueFormat: (v) => `${fmtNumber1(v)}/100`,
    maxXLabels: 6,
    xLabelMax: 5,
    ariaLabel: 'Average scan risk score per day with scan data over the last 14 days',
    color: PALETTE.series[0],
    singleNote: riskPoints.length === 1 ? '1 day with scan data in this range' : '',
  });

  const engines = Array.isArray(data.engines) ? data.engines : [];
  const shortEngine = (eng) => {
    const key = String(eng || '').toLowerCase();
    if (key === 'iac') return 'Infra';
    if (key === 'api') return 'API';
    if (key === 'tool') return 'Tools';
    return labelEngine(eng);
  };
  const engineRows = engines.map((e) => ({
    label: shortEngine(e.engine),
    values: [Number(e.findings) || 0, Number(e.confirmed) || 0, Number(e.scans) || 0],
  }));
  const hasEngines = engineRows.some((r) => r.values.some((v) => v > 0));
  const engineChart = groupedBarChart(engineRows, [
    { name: 'Findings', color: PALETTE.series[0] },
    { name: 'Confirmed', color: PALETTE.series[1] },
    { name: 'Scans', color: PALETTE.series[2] },
  ], {
    ariaLabel: 'Findings, confirmed findings, and scans by engine',
    integerTicks: true,
    maxLabel: 12,
  });

  const scanPoints = (Array.isArray(data.scan_activity) ? data.scan_activity : [])
    .filter((p) => Number(p.scans) > 0)
    .map((p) => ({
      label: String(p.date || '').slice(5),
      tooltipLabel: p.date || '',
      value: Number(p.scans) || 0,
    }));
  const scanChart = lineChart(scanPoints, {
    integerTicks: true,
    valueFormat: (v) => `${fmtInt(v)} scans`,
    maxXLabels: 6,
    xLabelMax: 5,
    ariaLabel: 'Scans run per day over the last 14 days',
    color: PALETTE.series[0],
    singleNote: scanPoints.length === 1 ? '1 day with scan data in this range' : '',
  });

  const categoryItems = (data.categories || []).map((c) => ({ label: c.name || 'other', value: Number(c.count) || 0 }));
  const categoryChart = barChartHorizontal(categoryItems, {
    ariaLabel: 'Open findings by category',
  });

  const activityRows = trend.map((p) => ({
    label: String(p.date || '').slice(5),
    values: [Number(p.found) || 0, Number(p.resolved) || 0],
  }));
  const hasFoundResolved = trend.some((p) => (Number(p.found) || 0) > 0 || (Number(p.resolved) || 0) > 0);
  const foundResolvedChart = groupedBarChart(activityRows, [
    { name: 'Found', color: PALETTE.series[0] },
    { name: 'Resolved', color: PALETTE.series[1] },
  ], {
    ariaLabel: 'Findings first seen and marked fixed over the last 14 days',
    integerTicks: true,
    maxXLabels: 6,
    maxLabel: 5,
  });

  const projectItems = (data.top_projects || []).map((p) => ({
    label: p.name || p.id,
    value: Number(p.findings) || 0,
  }));
  const hasProjects = projectItems.some((p) => p.value > 0);
  const projectChart = barChartHorizontal(projectItems, {
    ariaLabel: 'Findings by project',
  });

  const componentItems = (data.top_components || []).map((c) => ({
    label: c.name || 'unknown',
    value: Number(c.count) || 0,
  }));
  const depItems = (data.dependency_risk || []).map((d) => ({
    label: cap(d.name),
    value: Number(d.count) || 0,
    color: SEVERITY_COLORS[d.name] || undefined,
  }));
  const depTotal = depItems.reduce((sum, item) => sum + item.value, 0);
  const depChart = donutChart(depItems, {
    size: 120,
    stroke: 12,
    showLegend: false,
    centerLabel: 'open',
    centerValue: fmtInt(depTotal),
    ariaLabel: `Dependency risk by severity, total ${depTotal}`,
  });
  const depLegend = h('div', { class: 'mini-legend' },
    depItems.filter((item) => item.value > 0).map((item) => h('div', { class: 'mini-legend-row' },
      h('span', { class: 'legend-swatch', style: { background: item.color || PALETTE.series[0] } }),
      h('span', { class: 'mini-legend-name' }, item.label),
      h('span', { class: 'tabular' }, fmtInt(item.value)),
    )),
  );
  const depLeft = depTotal > 0
    ? h('div', { class: 'dep-summary' }, h('div', { class: 'compact-donut' }, depChart), depLegend)
    : emptyState('No open dependency findings.', true);
  const componentList = componentItems.length
    ? h('ul', { class: 'plain-list dep-list' }, componentItems.map((c) => h('li', { class: 'dep-item' },
      h('span', { class: 'dep-name', title: c.label }, c.label),
      h('span', { class: 'tabular dep-count' }, fmtInt(c.value)),
    )))
    : h('div', { class: 'hint' }, 'No vulnerable components detected.');
  const depBody = h('div', { class: 'dependencies-layout' },
    depLeft,
    h('div', { class: 'dep-components' },
      h('div', { class: 'section-label' }, 'Vulnerable components'),
      componentList,
    ),
  );
  const hasDependencies = depTotal > 0 || componentItems.length > 0;

  const projectNameMap = new Map(projects.map((p) => [p.id, p.name]));
  const recentScans = (data.recent_scans || []).slice(0, 6);
  const scanTime = (sc) => sc.finished_at || sc.started_at || sc.created_at;
  const recentScansBody = recentScans.length
    ? h('div', { class: 'recent-scan-list' }, ...recentScans.map((sc) => {
      const total = Number(sc.summary && sc.summary.total) || 0;
      return h('a', {
        class: 'recent-scan-row',
        href: `#/scans/${encodeURIComponent(sc.id)}`,
        title: `Open scan ${sc.id}`,
      },
      h('div', { class: 'recent-scan-main' },
        h('div', { class: 'cell-main' }, projectNameMap.get(sc.project_id) || sc.project_id),
        h('div', { class: 'cell-sub' }, `${(sc.types || []).map((t) => labelEngine(t)).join(', ')} · ${sc.status}${sc.trigger === 'app_run' ? ' · Live app scan' : ''}`),
      ),
      h('div', { class: 'recent-scan-meta' },
        h('div', { class: 'cell-main' }, `${fmtInt(total)} finding${total === 1 ? '' : 's'}`),
        h('div', { class: 'cell-sub', title: scanTime(sc) || '' }, fmtDateTime(scanTime(sc))),
      ));
    }))
    : emptyState('No scans yet. Run a scan to see it here with its date and findings.', true);

  const cveBody = renderCVEExposure(data.cve, projectQuery);

  const projectOptions = [{ value: '', label: 'All projects' }].concat(
    projects.map((p) => ({ value: p.id, label: p.name || p.id })),
  );
  const projectSel = selectEl(projectOptions, projectId, (e) => {
    const v = e.target.value;
    location.hash = v ? `#/overview?project=${encodeURIComponent(v)}` : '#/overview';
  }, { 'aria-label': 'Filter overview by project', id: 'overview-project' });
  const scopeControl = h('div', { class: 'field overview-project-field' },
    h('label', { for: 'overview-project' }, 'Project'),
    projectSel,
  );
  root.replaceChildren(
    pageHeader('Overview', subtitle, [
      scopeControl,
      h('a', { class: 'btn btn-secondary', href: '#/scans' }, 'Scan history'),
      h('a', { class: 'btn btn-primary', href: activeProject ? `#/new-scan?project=${encodeURIComponent(activeProject.id)}` : '#/new-scan' }, 'New scan'),
    ]),
    kpis,
    h('div', { class: 'overview-summary-grid' }, postureCard, verificationCard),
    card('Recent scans', recentScansBody, {
      subtitle: activeProject ? `Latest scans for ${activeProject.name} with when they ran` : 'Latest scans with when they ran and how many findings they produced',
      className: 'recent-scans-card',
    }),
    card('CVE exposure', cveBody, {
      subtitle: 'Known CVEs in project dependencies, threat-intel sources, exploit status and remediation',
      className: 'cve-card',
    }),
    h('div', { class: 'overview-chart-grid' },
      chartCard('Severity breakdown', 'Open findings by severity', severityBody, severityTotal > 0, 'No open findings by severity yet.'),
      chartCard('Scan risk trend', 'Average risk score per day with completed scans over the last 14 days', riskChart, riskPoints.length > 0, 'No scan risk history yet. Run a scan to record a posture score.'),
      chartCard('Engine coverage', 'Findings, confirmed findings, and scans by engine', engineChart, hasEngines, 'No engine activity yet. Run a scan to populate metrics.'),
      chartCard('Scan activity', 'Scans run per day over the last 14 days', scanChart, scanPoints.length > 0, 'No scan activity in the last 14 days.'),
      chartCard('Top categories', 'Open findings by category', categoryChart, categoryItems.length > 0, 'No finding categories yet.'),
      chartCard('Activity trend', 'Findings first seen and marked fixed over the last 14 days', foundResolvedChart, hasFoundResolved, 'No findings found or resolved in the last 14 days.'),
      chartCard('Findings by project', 'Total findings recorded per project', projectChart, hasProjects, 'No findings recorded for projects yet.'),
      chartCard('Dependencies', 'Open SCA findings by severity and top vulnerable components', depBody, hasDependencies, 'No dependency risk data yet.'),
    ),
  );
}


function renderCVEExposure(cve, projectQuery) {
  if (!cve || !cve.items || cve.items.length === 0) {
    return emptyState('No CVEs detected in dependencies. Run a dependency (SCA) scan with threat intel synced to populate CVE data.', true);
  }
  const t = cve.totals || {};
  const stat = (label, value, cls) => {
    const v = Number(value) || 0;
    return h('div', { class: `cve-stat ${v > 0 ? (cls || '') : ''}` },
      h('div', { class: 'cve-stat-value' }, fmtInt(v)),
      h('div', { class: 'cve-stat-label' }, label),
    );
  };
  const stats = h('div', { class: 'cve-stats' },
    stat('Unique CVEs', t.unique),
    stat('Critical', t.critical, 'cve-critical'),
    stat('High', t.high, 'cve-high'),
    stat('CISA KEV', t.kev, 'cve-kev'),
    stat('Exploit known', t.exploited, 'cve-exploited'),
    stat('Projects affected', t.projects),
    stat('Findings', t.findings),
  );
  const sourceChips = (cve.sources || []).length
    ? h('div', { class: 'cve-sources' },
      h('span', { class: 'cve-sources-label' }, 'Intel sources'),
      ...(cve.sources || []).map((src) => h('span', { class: 'chip plain' }, `${src.name} ${fmtInt(src.count)}`)),
    )
    : null;

  // Per-project exposure table.
  const projectRows = (cve.by_project || []).map((p) => h('tr', {},
    h('td', { 'data-label': 'Project' }, h('a', { class: 'cve-project-link', href: `#/projects/${encodeURIComponent(p.project_id)}` }, p.project_name || p.project_id)),
    h('td', { class: 'num', 'data-label': 'CVEs' }, fmtInt(p.cves)),
    h('td', { class: 'num', 'data-label': 'Critical' }, fmtInt(p.critical)),
    h('td', { class: 'num', 'data-label': 'High' }, fmtInt(p.high)),
    h('td', { class: 'num', 'data-label': 'CISA KEV' }, fmtInt(p.kev)),
    h('td', { class: 'num', 'data-label': 'Exploited' }, fmtInt(p.exploited)),
    h('td', { class: 'mono', 'data-label': 'Top CVE' }, p.top_cve || '-'),
  ));
  // CVE charts: severity donut and per-project exposure bars.
  const sevData = [
    { label: 'Critical', value: Number(t.critical) || 0, color: SEVERITY_COLORS.critical },
    { label: 'High', value: Number(t.high) || 0, color: SEVERITY_COLORS.high },
    { label: 'Medium', value: Number(t.medium) || 0, color: SEVERITY_COLORS.medium },
    { label: 'Low', value: Number(t.low) || 0, color: SEVERITY_COLORS.low },
  ].filter((x) => x.value > 0);
  const severityChart = sevData.length
    ? h('div', { class: 'cve-donut' }, donutChart(sevData, {
      size: 188, centerValue: fmtInt(t.unique), centerLabel: (Number(t.unique) || 0) === 1 ? 'CVE' : 'CVEs',
      showLegend: false, ariaLabel: 'CVE severity distribution',
    }))
    : emptyState('No severity data for CVEs yet.', true);
  const donutLegend = sevData.length
    ? h('div', { class: 'cve-bars-legend cve-donut-legend' },
      ...sevData.map((item) => h('span', {},
        h('span', { class: 'cve-legend-dot', style: { background: item.color } }),
        `${item.label} ${fmtInt(item.value)}`,
      )),
    )
    : null;

  const chartProjects = (cve.by_project || []).slice(0, 8);
  const maxCves = Math.max(1, ...chartProjects.map((p) => Number(p.cves) || 0));
  const cveTicks = (() => {
    const step = Math.max(1, Math.ceil(maxCves / 4));
    const out = [];
    for (let v = 0; v <= maxCves; v += step) out.push(v);
    if (out[out.length - 1] !== maxCves) out.push(maxCves);
    return out;
  })();
  const projectBars = chartProjects.map((p) => {
    const total = Number(p.cves) || 0;
    const segs = [
      ['critical', Number(p.critical) || 0],
      ['high', Number(p.high) || 0],
      ['medium', Number(p.medium) || 0],
      ['low', Number(p.low) || 0],
    ].filter(([, v]) => v > 0).map(([key, v]) => h('div', {
      class: 'cve-bar-seg',
      style: { width: `${(v / Math.max(total, 1)) * 100}%`, background: SEVERITY_COLORS[key] },
      title: `${p.project_name || p.project_id}: ${v} ${cap(key)}`,
    }));
    return h('div', { class: 'cve-bar-row' },
      h('a', {
        class: 'cve-bar-label', href: `#/projects/${encodeURIComponent(p.project_id)}`,
        title: p.project_name || p.project_id,
      }, truncate(p.project_name || p.project_id, 22)),
      h('div', { class: 'cve-bar-track' },
        h('div', { class: 'cve-bar-fill', style: { width: `${Math.max(4, (total / maxCves) * 100)}%` } }, ...segs),
      ),
      h('div', { class: 'cve-bar-count tabular' }, fmtInt(total)),
    );
  });
  const axis = h('div', { class: 'cve-bars-axis-row' },
    h('div', {}),
    h('div', { class: 'cve-axis' },
      ...cveTicks.map((v) => h('span', {
        style: { left: `${(v / maxCves) * 100}%` },
      }, fmtInt(v))),
    ),
    h('div', {}),
  );
  const charts = h('div', { class: 'cve-charts' },
    h('div', { class: 'cve-chart-panel' },
      h('div', { class: 'cve-chart-title' }, 'CVE severity mix'),
      severityChart,
      donutLegend,
    ),
    h('div', { class: 'cve-chart-panel' },
      h('div', { class: 'cve-chart-title' }, 'CVEs by project'),
      chartProjects.length
        ? h('div', { class: 'cve-bars' }, ...projectBars, axis)
        : emptyState('No project CVE data yet.', true),
    ),
  );

  const projectTable = projectRows.length
    ? h('div', { class: 'table-wrap cve-project-table' },
      h('table', { class: 'data-table' },
        h('thead', {}, h('tr', {},
          h('th', {}, 'Project'), h('th', { class: 'num' }, 'CVEs'), h('th', { class: 'num' }, 'Critical'),
          h('th', { class: 'num' }, 'High'), h('th', { class: 'num' }, 'KEV'), h('th', { class: 'num' }, 'Exploited'),
          h('th', {}, 'Top CVE'),
        )),
        h('tbody', {}, projectRows),
      ))
    : null;

  // CVE list table (top 25, sorted by exploit status then severity).
  const shown = (cve.items || []).slice(0, 25);
  const cveRows = shown.map((c) => {
    const pkgs = (c.packages || []).map((p) => `${p.name} ${p.version}${(p.fixed_version || c.fixed_version) ? ` (fix: ${p.fixed_version || c.fixed_version})` : ''}`).join(', ');
    const projNames = (c.projects || []).map((p) => p.name || p.id).join(', ');
    const flags = [];
    if (c.kev) flags.push(h('span', { class: 'cve-flag kev', title: 'Listed in CISA Known Exploited Vulnerabilities' }, 'CISA KEV'));
    if (c.exploited) flags.push(h('span', { class: 'cve-flag exploited', title: 'Known exploit availability in intelligence data' }, 'Exploit known'));
    for (const src of (c.sources || [])) flags.push(h('span', { class: 'chip plain' }, src));
    return h('tr', {},
      h('td', { 'data-label': 'CVE' },
        h('div', { class: 'mono cve-id' }, c.cve),
        (c.aliases || []).length ? h('div', { class: 'cell-sub cve-aliases', title: (c.aliases || []).join(', ') }, truncate((c.aliases || []).join(', '), 34)) : null,
      ),
      h('td', { 'data-label': 'Finding' },
        h('div', { class: 'cell-main' }, truncate(c.title || c.cve, 140)),
        h('div', { class: 'cell-sub' }, c.type || 'Vulnerable dependency'),
      ),
      h('td', { 'data-label': 'Severity' }, severityChip(c.severity)),
      h('td', { class: 'cve-package', 'data-label': 'Package' }, truncate(pkgs || 'n/a', 60)),
      h('td', { 'data-label': 'Projects' }, truncate(projNames || 'n/a', 60)),
      h('td', { 'data-label': 'Intel' }, h('div', { class: 'cve-flags' }, flags.length ? flags : h('span', { class: 'cell-sub' }, 'n/a'))),
      h('td', { class: 'cve-remediation', 'data-label': 'Remediation' }, c.remediation || 'Update the dependency to a patched version.'),
    );
  });
  const cveTable = h('div', { class: 'table-wrap cve-list-table' },
    h('table', { class: 'data-table' },
      h('thead', {}, h('tr', {},
        h('th', {}, 'CVE'), h('th', {}, 'Name and type'), h('th', {}, 'Severity'),
        h('th', {}, 'Package'), h('th', {}, 'Projects'), h('th', {}, 'Intel'), h('th', {}, 'Remediation'),
      )),
      h('tbody', {}, cveRows),
    ));

  return h('div', { class: 'cve-exposure' },
    stats,
    sourceChips,
    charts,
    projectTable,
    h('div', { class: 'section-label' }, `CVEs detected (${fmtInt((cve.items || []).length)}${(cve.items || []).length > 25 ? ', top 25 shown' : ''})`),
    cveTable,
  );
}

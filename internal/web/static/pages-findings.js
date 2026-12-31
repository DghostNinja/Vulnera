import {
  api, h, pageHeader, breadcrumb, severityChip, statusChip, engineChip,
  labelEngine, emptyState, loadingState, errorState,
  card, dataList, selectEl, toast, fmtTimestamp, fmtInt, fmtAgeDays,
  truncate, SEVERITY_ORDER, STATUS_LABELS, ENGINE_OPTIONS, deltaChip, confirmModal,
} from './common.js';

const STATUS_OPTIONS = Object.entries(STATUS_LABELS).map(([value, label]) => ({ value, label }));
const STATUS_KEYS = ['confirmed', 'high_confidence', 'potential', 'needs_investigation', 'rejected', 'fixed'];

const TAB_DEFS = [
  { key: 'all', label: 'All' },
  { key: 'confirmed', label: 'Confirmed', status: 'confirmed' },
  { key: 'high_confidence', label: 'High confidence', status: 'high_confidence' },
  { key: 'potential', label: 'Potential', status: 'potential' },
  { key: 'needs_investigation', label: 'Needs investigation', status: 'needs_investigation' },
  { key: 'rejected', label: 'Rejected', status: 'rejected' },
  { key: 'fixed', label: 'Fixed', status: 'fixed' },
  { key: 'new', label: 'New in latest scan', delta: 'new' },
  { key: 'regressed', label: 'Regressed', delta: 'regressed' },
];

export function renderFindingListPage(root, ctx, opts) {
  const title = opts.title;
  ctx.setTitle(title);
  const engine = opts.engine || '';
  const params = ctx.params;

  const tabParam = params.get('tab') || '';
  let initialTab = TAB_DEFS.some((t) => t.key === tabParam) ? tabParam : '';
  if (!initialTab) {
    const statusParam = params.get('status') || '';
    initialTab = STATUS_KEYS.includes(statusParam) ? statusParam : 'all';
  }
  const initialDef = TAB_DEFS.find((t) => t.key === initialTab);
  const state = {
    tab: initialTab,
    project: params.get('project') || '',
    severity: params.get('severity') || '',
    status: initialDef && initialDef.status ? initialDef.status : (params.get('status') || ''),
    engine: engine || params.get('engine') || '',
    category: params.get('category') || '',
    assignee: params.get('assignee') || '',
    q: params.get('q') || '',
    from: params.get('from') || '',
    to: params.get('to') || '',
    sort: params.get('sort') || '',
    limit: [25, 50, 100].includes(Number(params.get('limit'))) ? Number(params.get('limit')) : 25,
    offset: Math.max(0, Number(params.get('offset')) || 0),
    total: 0,
    counts: {},
  };
  if (state.tab === 'all' && state.status && STATUS_KEYS.includes(state.status)) {
    state.tab = state.status;
  }
  const resolvedDef = TAB_DEFS.find((t) => t.key === state.tab);
  if (resolvedDef && resolvedDef.status) state.status = resolvedDef.status;
  if (resolvedDef && resolvedDef.delta) state.status = '';
  let requestSeq = 0;
  let searchTimer = null;
  let currentFindings = [];
  const selected = new Set();
  const rowRefs = new Map();

  const baseRoute = location.hash.split('?')[0] || '#/vulnerabilities';

  function syncUrl() {
    const qs = new URLSearchParams();
    if (state.tab && state.tab !== 'all') qs.set('tab', state.tab);
    if (state.project) qs.set('project', state.project);
    if (!engine && state.engine) qs.set('engine', state.engine);
    if (state.severity) qs.set('severity', state.severity);
    if (state.status) qs.set('status', state.status);
    if (state.category) qs.set('category', state.category);
    if (state.assignee) qs.set('assignee', state.assignee);
    if (state.q) qs.set('q', state.q);
    if (state.from) qs.set('from', state.from);
    if (state.to) qs.set('to', state.to);
    if (state.sort) qs.set('sort', state.sort);
    if (state.limit !== 25) qs.set('limit', String(state.limit));
    if (state.offset > 0) qs.set('offset', String(state.offset));
    const query = qs.toString();
    history.replaceState(null, '', baseRoute + (query ? `?${query}` : ''));
  }

  const contextBar = h('div', { class: 'project-context', hidden: true });
  let projectList = [];
  function refreshContext() {
    const p = projectList.find((x) => x.id === state.project);
    if (!p) {
      contextBar.hidden = true;
      contextBar.replaceChildren();
      ctx.setTitle(title);
      return;
    }
    contextBar.hidden = false;
    ctx.setTitle(`${title} - ${p.name}`);
    contextBar.replaceChildren(
      h('span', { class: 'project-context-label' }, 'Project'),
      h('span', { class: 'project-context-name' }, p.name || p.id),
      h('span', { class: 'project-context-meta' }, `${p.source_type || 'local'} source`),
      h('span', { class: 'project-context-links' },
        h('a', { href: `#/projects/${encodeURIComponent(p.id)}` }, 'Open project'),
        h('a', { href: `#/overview?project=${encodeURIComponent(p.id)}` }, 'Project overview'),
        h('a', { href: '#/vulnerabilities' }, 'Show all projects'),
      ),
    );
  }
  const projectSel = selectEl([{ value: '', label: 'All projects' }], state.project, () => {
    state.project = projectSel.value;
    state.offset = 0;
    syncUrl();
    updateClearState();
    refreshContext();
    load(0);
  }, { id: 'finding-project', 'aria-label': 'Filter by project' });
  const severitySel = selectEl([
    { value: '', label: 'All severities' },
    ...SEVERITY_ORDER.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) })),
  ], state.severity, () => {
    state.severity = severitySel.value;
    state.offset = 0;
    syncUrl();
    updateClearState();
    load(0);
  }, { id: 'finding-severity', 'aria-label': 'Filter by severity' });
  const statusSel = selectEl([
    { value: '', label: 'All statuses' },
    ...STATUS_OPTIONS,
  ], state.status, () => {
    state.status = statusSel.value;
    if (state.status && STATUS_KEYS.includes(state.status)) {
      state.tab = state.status;
    } else if (TAB_DEFS.find((t) => t.key === state.tab && t.status)) {
      state.tab = 'all';
    }
    state.offset = 0;
    syncUrl();
    updateClearState();
    updateTabs();
    load(0);
  }, { id: 'finding-status', 'aria-label': 'Filter by status' });
  let engineSel = null;
  if (!engine) {
    engineSel = selectEl([
      { value: '', label: 'All engines' },
      ...ENGINE_OPTIONS.map((e) => ({ value: e, label: labelEngine(e) })),
    ], state.engine, () => {
      state.engine = engineSel.value;
      state.offset = 0;
      syncUrl();
      updateClearState();
      load(0);
    }, { id: 'finding-engine', 'aria-label': 'Filter by engine' });
  }
  function ensureOption(sel, value, label) {
    if (!value) return;
    const exists = Array.from(sel.options).some((o) => o.value === value);
    if (!exists) sel.appendChild(h('option', { value }, label || value));
  }

  const categorySel = selectEl([{ value: '', label: 'All categories' }], state.category, () => {
    state.category = categorySel.value;
    state.offset = 0;
    syncUrl();
    updateClearState();
    load(0);
  }, { id: 'finding-category', 'aria-label': 'Filter by category' });
  ensureOption(categorySel, state.category, state.category.replace(/_/g, ' '));
  categorySel.value = state.category;

  const assigneeSel = selectEl([{ value: '', label: 'Any assignee' }], state.assignee, () => {
    state.assignee = assigneeSel.value;
    state.offset = 0;
    syncUrl();
    updateClearState();
    load(0);
  }, { id: 'finding-assignee', 'aria-label': 'Filter by assignee' });
  ensureOption(assigneeSel, state.assignee, state.assignee);
  assigneeSel.value = state.assignee;

  const searchInput = h('input', {
    type: 'search', value: state.q, placeholder: 'Title, file, rule',
    id: 'finding-search',
    'aria-label': 'Search findings',
    onInput: () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.q = searchInput.value.trim();
        state.offset = 0;
        syncUrl();
        updateClearState();
        load(0);
      }, 280);
    },
    onKeydown: (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        clearTimeout(searchTimer);
        state.q = searchInput.value.trim();
        state.offset = 0;
        syncUrl();
        updateClearState();
        load(0);
      }
    },
  });
  const fromInput = h('input', {
    type: 'date', value: state.from, id: 'finding-from', 'aria-label': 'First seen from',
    onChange: () => {
      state.from = fromInput.value;
      state.offset = 0;
      syncUrl();
      updateClearState();
      load(0);
    },
  });
  const toInput = h('input', {
    type: 'date', value: state.to, id: 'finding-to', 'aria-label': 'First seen to',
    onChange: () => {
      state.to = toInput.value;
      state.offset = 0;
      syncUrl();
      updateClearState();
      load(0);
    },
  });
  const sortSel = selectEl([
    { value: '', label: 'Severity' },
    { value: 'severity', label: 'Severity' },
    { value: 'updated', label: 'Updated' },
    { value: 'confidence', label: 'Confidence' },
    { value: 'file', label: 'Location' },
    { value: 'age', label: 'Age' },
    { value: 'title', label: 'Title' },
  ], state.sort, () => {
    state.sort = sortSel.value;
    state.offset = 0;
    syncUrl();
    load(0);
  }, { id: 'finding-sort', 'aria-label': 'Sort findings' });
  ctx.onCleanup(() => clearTimeout(searchTimer));

  const clearAllBtn = h('button', {
    type: 'button', class: 'btn btn-ghost btn-small',
    disabled: true,
    onClick: () => resetFilters(),
  }, 'Clear all');

  function updateClearState() {
    clearAllBtn.disabled = !filteredActive();
  }

  function resetFilters() {
    state.tab = 'all';
    state.project = '';
    state.severity = '';
    state.status = '';
    if (!engine) state.engine = '';
    state.category = '';
    state.assignee = '';
    state.q = '';
    state.from = '';
    state.to = '';
    state.sort = '';
    state.limit = 25;
    state.offset = 0;
    selected.clear();
    projectSel.value = '';
    severitySel.value = '';
    statusSel.value = '';
    if (engineSel) engineSel.value = '';
    categorySel.value = '';
    assigneeSel.value = '';
    searchInput.value = '';
    fromInput.value = '';
    toInput.value = '';
    sortSel.value = '';
    updateClearState();
    syncUrl();
    updateTabs();
    load(0);
  }

  const filterGrid = h('div', { class: `filter-grid${engineSel ? '' : ' no-engine'}` },
    h('div', { class: 'field filter-field' }, h('label', { for: 'finding-project' }, 'Project'), projectSel),
    h('div', { class: 'field filter-field' }, h('label', { for: 'finding-severity' }, 'Severity'), severitySel),
    h('div', { class: 'field filter-field' }, h('label', { for: 'finding-status' }, 'Status'), statusSel),
    engineSel ? h('div', { class: 'field filter-field' }, h('label', { for: 'finding-engine' }, 'Engine'), engineSel) : null,
    h('div', { class: 'field filter-field' }, h('label', { for: 'finding-sort' }, 'Sort'), sortSel),
    h('div', { class: 'field filter-field filter-field-search' }, h('label', { for: 'finding-search' }, 'Search'), searchInput),
    h('div', { class: 'field filter-field filter-field-category' }, h('label', { for: 'finding-category' }, 'Category'), categorySel),
    h('div', { class: 'field filter-field filter-field-assignee' }, h('label', { for: 'finding-assignee' }, 'Assignee'), assigneeSel),
    h('div', { class: 'field filter-field' }, h('label', { for: 'finding-from' }, 'From'), fromInput),
    h('div', { class: 'field filter-field' }, h('label', { for: 'finding-to' }, 'To'), toInput),
    h('div', { class: 'field filter-field filter-field-clear' }, clearAllBtn),
  );

  const tabButtons = [];
  const tabsHost = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Finding status views' });
  for (const def of TAB_DEFS) {
    const countEl = h('span', { class: 'tab-count' });
    const btn = h('button', {
      type: 'button', class: 'tab', role: 'tab', 'aria-selected': 'false',
      onClick: () => {
        state.tab = def.key;
        if (def.status) state.status = def.status;
        else if (!def.delta) state.status = '';
        else state.status = '';
        statusSel.value = state.status;
        state.offset = 0;
        syncUrl();
        updateClearState();
        updateTabs();
        load(0);
      },
    }, h('span', {}, def.label), countEl);
    tabButtons.push({ def, btn, countEl });
    tabsHost.appendChild(btn);
  }

  function updateTabs() {
    for (const { def, btn, countEl } of tabButtons) {
      const active = def.key === state.tab;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      if (Object.prototype.hasOwnProperty.call(state.counts, def.key)) {
        countEl.textContent = fmtInt(state.counts[def.key] || 0);
      } else {
        countEl.textContent = '';
      }
    }
  }

  const bulkCount = h('span', { class: 'bulk-count' }, '0 selected');
  const bulkAssignInput = h('input', {
    id: 'bulk-assign', type: 'text', placeholder: 'Username', 'aria-label': 'Bulk assignee',
  });
  const bulkAssignBtn = h('button', {
    type: 'button', class: 'btn btn-secondary btn-small', disabled: true,
    onClick: () => runBulk('assign', bulkAssignInput.value.trim(), bulkAssignBtn),
  }, 'Assign');
  const bulkStatusSel = selectEl([
    { value: 'confirmed', label: 'Confirm' },
    { value: 'rejected', label: 'Reject' },
    { value: 'fixed', label: 'Mark fixed' },
    { value: 'reopen', label: 'Reopen' },
  ], 'confirmed', null, { id: 'bulk-status', 'aria-label': 'Bulk status' });
  const bulkStatusBtn = h('button', {
    type: 'button', class: 'btn btn-secondary btn-small', disabled: true,
    onClick: () => runBulk('status', bulkStatusSel.value, bulkStatusBtn),
  }, 'Apply status');
  const bulkClearBtn = h('button', {
    type: 'button', class: 'btn btn-ghost btn-small',
    onClick: () => { selected.clear(); updateSelectionUi(); },
  }, 'Clear selection');
  const bulkBar = h('div', { class: 'bulk-bar', hidden: true },
    bulkCount,
    h('div', { class: 'bulk-group' },
      h('label', { class: 'bulk-label', for: 'bulk-status' }, 'Status'),
      bulkStatusSel,
      bulkStatusBtn,
    ),
    h('div', { class: 'bulk-group' },
      h('label', { class: 'bulk-label', for: 'bulk-assign' }, 'Assign'),
      bulkAssignInput,
      bulkAssignBtn,
    ),
    bulkClearBtn,
  );

  async function runBulk(action, value, btn) {
    if (selected.size === 0) return;
    const ids = Array.from(selected);
    btn.disabled = true;
    try {
      await api('/api/findings/bulk', {
        method: 'POST',
        body: { ids, action, value },
      });
      toast(action === 'status' ? 'Status updated for selected findings.' : 'Assignment updated for selected findings.', 'success');
      selected.clear();
      updateSelectionUi();
      syncUrl();
      await load(state.offset);
    } catch (err) {
      btn.disabled = false;
      toast(err.message || 'Bulk update failed.', 'error');
    }
  }

  const tableHost = h('div', {});
  const footer = h('div', { class: 'table-footer' });

  const columns = [
    { key: 'severity', label: 'Severity', sort: 'severity' },
    { key: 'title', label: 'Finding', sort: 'title' },
    { key: 'status', label: 'Status', sort: 'status' },
    { key: 'engine', label: 'Engine' },
    { key: 'location', label: 'Location', sort: 'file' },
    { key: 'age', label: 'Age', sort: 'age', numeric: true },
    { key: 'confidence', label: 'Confidence', sort: 'confidence', numeric: true },
    { key: 'updated', label: 'Updated', sort: 'updated' },
  ];

  function updateSelectionUi() {
    const visibleIds = currentFindings.map((f) => f.id);
    for (const id of Array.from(selected)) {
      if (!visibleIds.includes(id)) selected.delete(id);
    }
    for (const [id, ref] of rowRefs.entries()) {
      const isSelected = selected.has(id);
      ref.checkbox.checked = isSelected;
      ref.row.classList.toggle('selected', isSelected);
    }
    const headerBox = tableHost.querySelector('input[data-select-all]');
    if (headerBox) {
      headerBox.checked = visibleIds.length > 0 && visibleIds.every((id) => selected.has(id));
      headerBox.indeterminate = selected.size > 0 && !headerBox.checked;
    }
    bulkBar.hidden = selected.size === 0;
    bulkCount.textContent = `${fmtInt(selected.size)} selected`;
    bulkAssignBtn.disabled = selected.size === 0;
    bulkStatusBtn.disabled = selected.size === 0;
  }

  function renderTable(findings) {
    rowRefs.clear();
    const thead = h('thead');
    const trHead = h('tr');
    const selectAll = h('input', {
      type: 'checkbox', 'aria-label': 'Select all findings on this page', 'data-select-all': '1',
      onChange: (e) => {
        if (e.target.checked) findings.forEach((f) => selected.add(f.id));
        else findings.forEach((f) => selected.delete(f.id));
        updateSelectionUi();
      },
    });
    trHead.appendChild(h('th', { class: 'checkbox-col' }, selectAll));
    for (const col of columns) {
      const th = h('th', {
        class: `${col.numeric ? 'num ' : ''}${col.sort ? 'sortable' : ''}`.trim(),
        scope: 'col',
      });
      const caret = col.sort ? (state.sort === col.sort ? ' ▴' : ' ▾') : '';
      th.appendChild(document.createTextNode(col.label + caret));
      if (col.sort) {
        th.addEventListener('click', () => {
          state.sort = state.sort === col.sort ? '' : col.sort;
          sortSel.value = state.sort;
          state.offset = 0;
          syncUrl();
          load(0);
        });
      }
      trHead.appendChild(th);
    }
    thead.appendChild(trHead);
    const colgroup = h('colgroup', null,
      h('col', { class: 'col-check' }),
      h('col', { class: 'col-severity' }),
      h('col', { class: 'col-finding' }),
      h('col', { class: 'col-status' }),
      h('col', { class: 'col-engine' }),
      h('col', { class: 'col-location' }),
      h('col', { class: 'col-age' }),
      h('col', { class: 'col-confidence' }),
      h('col', { class: 'col-updated' }),
    );
    const tbody = h('tbody');
    for (const f of findings) {
      const loc = f.location && f.location.file
        ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ''}`
        : 'n/a';
      const row = h('tr', {
        class: `clickable${selected.has(f.id) ? ' selected' : ''}`,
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
      const checkbox = h('input', {
        type: 'checkbox', 'aria-label': `Select ${f.title || f.id}`,
        checked: selected.has(f.id),
        onClick: (e) => e.stopPropagation(),
        onChange: (e) => {
          if (e.target.checked) selected.add(f.id);
          else selected.delete(f.id);
          updateSelectionUi();
        },
      });
      rowRefs.set(f.id, { row, checkbox });
      row.appendChild(h('td', { class: 'checkbox-col', onClick: (e) => e.stopPropagation() }, checkbox));
      row.appendChild(h('td', {}, severityChip(f.severity)));
      const titleText = f.title || 'Untitled finding';
      const titleLink = h('a', {
        class: 'cell-link finding-title',
        href: `#/findings/${encodeURIComponent(f.id)}`,
        title: titleText,
        onClick: (e) => e.stopPropagation(),
      }, titleText);
      const meta = h('div', { class: 'finding-meta' },
        h('span', { class: 'rule-id mono', title: f.rule_id || '' }, f.rule_id || 'n/a'),
      );
      const delta = deltaChip(f.baseline_delta);
      if (delta) meta.appendChild(delta);
      row.appendChild(h('td', { class: 'finding-cell' }, titleLink, meta));
      row.appendChild(h('td', {}, statusChip(f.status)));
      row.appendChild(h('td', {}, engineChip(f.engine)));
      row.appendChild(h('td', { class: 'location-cell' },
        h('span', { class: 'cell-location mono', title: loc }, loc),
      ));
      row.appendChild(h('td', { class: 'num nowrap', title: f.first_seen ? `First seen ${f.first_seen}` : '' }, fmtAgeDays(f.first_seen || f.created_at)));
      row.appendChild(h('td', { class: 'num nowrap' }, `${fmtInt(f.confidence ?? 0)}%`));
      row.appendChild(h('td', { class: 'nowrap' }, fmtTimestamp(f.updated_at || f.last_seen)));
      tbody.appendChild(row);
    }
    const table = h('table', { class: 'data-table findings-table' }, colgroup, thead, tbody);
    tableHost.replaceChildren(h('div', { class: 'table-wrap findings-table-wrap' }, table));
    updateSelectionUi();
  }

  function renderFooter() {
    const start = state.total === 0 ? 0 : state.offset + 1;
    const end = Math.min(state.total, state.offset + state.limit);
    const prevBtn = h('button', {
      class: 'btn btn-secondary btn-small', type: 'button',
      disabled: state.offset <= 0,
      onClick: () => { state.offset = Math.max(0, state.offset - state.limit); syncUrl(); load(state.offset); },
    }, 'Previous');
    const nextBtn = h('button', {
      class: 'btn btn-secondary btn-small', type: 'button',
      disabled: state.offset + state.limit >= state.total,
      onClick: () => { state.offset = state.offset + state.limit; syncUrl(); load(state.offset); },
    }, 'Next');
    const limitSel = selectEl([
      { value: '25', label: '25 per page' },
      { value: '50', label: '50 per page' },
      { value: '100', label: '100 per page' },
    ], String(state.limit), () => {
      state.limit = Number(limitSel.value) || 25;
      state.offset = 0;
      syncUrl();
      load(0);
    }, { 'aria-label': 'Rows per page' });
    footer.replaceChildren(
      h('span', {}, `Showing ${fmtInt(start)}-${fmtInt(end)} of ${fmtInt(state.total)}`),
      h('div', { class: 'pagination' }, limitSel, prevBtn, nextBtn),
    );
  }

  function filteredActive() {
    const tabActive = state.tab !== 'all';
    return tabActive || Boolean(state.project || state.severity || state.status || state.engine || state.category || state.assignee || state.q || state.from || state.to);
  }

  async function load(offset) {
    state.offset = Math.max(0, offset || 0);
    const seq = ++requestSeq;
    tableHost.replaceChildren(loadingState('Loading findings.'));
    footer.replaceChildren();
    const qs = new URLSearchParams();
    if (state.project) qs.set('project_id', state.project);
    if (state.severity) qs.set('severity', state.severity);
    const def = TAB_DEFS.find((t) => t.key === state.tab);
    if (state.status) qs.set('status', state.status);
    else if (def && def.status) qs.set('status', def.status);
    if (def && def.delta) qs.set('delta', def.delta);
    if (state.engine) qs.set('engine', state.engine);
    if (state.category) qs.set('category', state.category);
    if (state.assignee) qs.set('assignee', state.assignee);
    if (state.q) qs.set('q', state.q);
    if (state.from) qs.set('from', state.from);
    if (state.to) qs.set('to', state.to);
    if (state.sort) qs.set('sort', state.sort);
    qs.set('limit', String(state.limit));
    qs.set('offset', String(state.offset));
    try {
      const data = await api(`/api/findings?${qs.toString()}`);
      if (!ctx.alive() || seq !== requestSeq) return;
      const findings = data.findings || [];
      currentFindings = findings;
      state.total = Number(data.total) || 0;
      state.counts = data.counts || {};
      for (const f of findings) {
        if (f.category) ensureOption(categorySel, f.category, String(f.category).replace(/_/g, ' '));
        if (f.assignee) ensureOption(assigneeSel, f.assignee, f.assignee);
      }
      ensureOption(categorySel, state.category, state.category ? state.category.replace(/_/g, ' ') : '');
      ensureOption(assigneeSel, state.assignee, state.assignee);
      categorySel.value = state.category;
      assigneeSel.value = state.assignee;
      updateClearState();
      updateTabs();
      for (const id of Array.from(selected)) {
        if (!findings.some((f) => f.id === id)) selected.delete(id);
      }
      if (findings.length === 0) {
        const filtered = filteredActive();
        const msg = filtered
          ? 'No findings match these filters.'
          : (engine ? `No ${title} findings yet. Run a scan to populate findings.` : 'No findings yet. Run a scan to populate findings.');
        const action = filtered
          ? h('button', { type: 'button', class: 'btn btn-secondary btn-small', onClick: resetFilters }, 'Clear all filters')
          : h('a', { class: 'btn btn-secondary btn-small', href: '#/new-scan' }, 'New scan');
        tableHost.replaceChildren(h('div', { class: 'stack-sm' }, emptyState(msg), h('div', { class: 'btn-row' }, action)));
        updateSelectionUi();
        renderFooter();
        return;
      }
      renderTable(findings);
      renderFooter();
    } catch (err) {
      if (!ctx.alive() || seq !== requestSeq) return;
      tableHost.replaceChildren(errorState(err.message || 'Could not load findings.', () => load(state.offset)));
    }
  }

  const container = h('div', { class: 'stack' }, filterGrid, tabsHost, bulkBar, tableHost, footer);
  root.replaceChildren(pageHeader(title, opts.description), contextBar, container);
  updateTabs();
  updateClearState();
  load(state.offset);
  (async () => {
    const [projectsData, optionsData, usersData] = await Promise.all([
      api('/api/projects').catch(() => null),
      api('/api/findings?limit=100&offset=0').catch(() => null),
      ctx.isAdmin() ? api('/api/users').catch(() => null) : Promise.resolve(null),
    ]);
    if (!ctx.alive()) return;
    if (projectsData) {
      projectList = projectsData.projects || [];
      for (const p of projectList) {
        projectSel.appendChild(h('option', { value: p.id }, p.name || p.id));
      }
      projectSel.value = state.project;
      if (projectSel.selectedIndex < 0) projectSel.selectedIndex = 0;
      refreshContext();
    }
    if (optionsData && Array.isArray(optionsData.findings)) {
      for (const f of optionsData.findings) {
        if (f.category) ensureOption(categorySel, f.category, String(f.category).replace(/_/g, ' '));
        if (f.assignee) ensureOption(assigneeSel, f.assignee, f.assignee);
      }
    }
    if (usersData && Array.isArray(usersData.users)) {
      for (const u of usersData.users) {
        if (u && u.username) ensureOption(assigneeSel, u.username, u.username);
      }
    }
    ensureOption(categorySel, state.category, state.category ? state.category.replace(/_/g, ' ') : '');
    ensureOption(assigneeSel, state.assignee, state.assignee);
    categorySel.value = state.category;
    assigneeSel.value = state.assignee;
  })();
}

export function parseCodeLines(code, startLine) {
  const raw = String(code ?? '').replace(/\r\n/g, '\n').split('\n');
  const numbered = raw.length > 0 && raw.some((line) => /^\s*\d+\s*\|/.test(line));
  if (numbered) {
    const out = [];
    for (const line of raw) {
      const m = line.match(/^\s*(\d+)\s*\|\s?(.*)$/);
      if (m) out.push({ num: Number(m[1]), text: m[2] });
      else out.push({ num: 0, text: line });
    }
    return out;
  }
  const start = Number(startLine) > 0 ? Number(startLine) : 1;
  return raw.map((text, i) => ({ num: start + i, text }));
}

export function renderCodeBlock(code, opts = {}) {
  const lines = parseCodeLines(code, opts.startLine || 1);
  const highlight = Number(opts.highlightLine) || 0;
  const sev = String(opts.severity || 'critical').toLowerCase();
  const block = h('div', { class: 'code-block' });
  for (const line of lines) {
    const isHit = highlight > 0 && line.num === highlight;
    const row = h('div', { class: `code-line${isHit ? ` highlight sev-${sev}` : ''}` });
    row.appendChild(h('span', { class: 'code-ln' }, line.num > 0 ? String(line.num) : ''));
    row.appendChild(h('span', { class: 'code-text' }, line.text));
    block.appendChild(row);
  }
  return block;
}

const STATUS_TRANSITIONS = {
  confirmed: ['high_confidence', 'potential', 'needs_investigation', 'rejected', 'fixed'],
  high_confidence: ['confirmed', 'potential', 'needs_investigation', 'rejected', 'fixed'],
  potential: ['confirmed', 'high_confidence', 'needs_investigation', 'rejected', 'fixed'],
  needs_investigation: ['confirmed', 'high_confidence', 'potential', 'rejected', 'fixed'],
  rejected: ['potential', 'needs_investigation', 'confirmed'],
  fixed: ['reopen'],
};

function transitionLabel(status) {
  switch (status) {
    case 'confirmed': return 'Confirm';
    case 'high_confidence': return 'High confidence';
    case 'potential': return 'Potential';
    case 'needs_investigation': return 'Needs investigation';
    case 'rejected': return 'Reject';
    case 'fixed': return 'Mark fixed';
    case 'reopen': return 'Reopen';
    default: return STATUS_LABELS[status] || status;
  }
}

export async function renderFindingDetail(root, ctx, id) {
  ctx.setTitle('Finding');
  const f = await api(`/api/findings/${encodeURIComponent(id)}`);
  if (!ctx.alive()) return;
  const correlatedIds = Array.isArray(f.metadata && f.metadata.correlated_ids)
    ? f.metadata.correlated_ids.filter((v) => typeof v === 'string')
    : [];
  const [eventsData, investigation, related, project] = await Promise.all([
    api(`/api/findings/${encodeURIComponent(id)}/events`).catch(() => null),
    f.scan_id ? api(`/api/investigations/${encodeURIComponent(f.scan_id)}`).catch(() => null) : Promise.resolve(null),
    Promise.all(correlatedIds.map((cid) => api(`/api/findings/${encodeURIComponent(cid)}`).catch(() => null))),
    f.project_id ? api(`/api/projects/${encodeURIComponent(f.project_id)}`).catch(() => null) : Promise.resolve(null),
  ]);
  if (!ctx.alive()) return;
  const events = eventsData && Array.isArray(eventsData.events) ? eventsData.events : [];
  const relatedFindings = related.filter(Boolean);
  const canWrite = ctx.canWrite();
  const isAdmin = ctx.isAdmin();

  const backHref = f.engine === 'sast' ? '#/sast'
    : f.engine === 'dast' ? '#/dast'
    : f.engine === 'sca' ? '#/sca'
    : f.engine === 'secrets' ? '#/secrets'
    : f.engine === 'iac' ? '#/infra'
    : f.engine === 'api' ? '#/api'
    : '#/vulnerabilities';

  const scopedBack = project ? `${backHref}${backHref.includes('?') ? '&' : '?'}project=${encodeURIComponent(project.id)}` : backHref;
  if (project) {
    ctx.setTitle(`${f.title || 'Finding'} - ${project.name}`);
    ctx.setTopbarTitle(`${project.name} - Finding`);
  }
  const header = pageHeader(
    f.title || 'Finding',
    `${labelEngine(f.engine)} / ${f.category || 'uncategorized'}${project ? ` / ${project.name}` : ''}`,
    h('a', { class: 'btn btn-secondary', href: scopedBack }, 'Back to findings'),
  );

  const chips = h('div', { class: 'chip-row' },
    severityChip(f.severity),
    statusChip(f.status),
    engineChip(f.engine),
    deltaChip(f.baseline_delta),
    project ? h('a', { class: 'chip plain', href: `#/projects/${encodeURIComponent(project.id)}` }, `project: ${project.name}`) : null,
  );

  const locationText = f.location && f.location.file
    ? `${f.location.file}${f.location.line ? `:${f.location.line}${f.location.end_line && f.location.end_line !== f.location.line ? `-${f.location.end_line}` : ''}` : ''}`
    : 'n/a';
  const overviewItems = [
    { label: 'Rule ID', value: f.rule_id || 'n/a' },
    { label: 'Category', value: f.category || 'n/a' },
    { label: 'Confidence', value: `${fmtInt(f.confidence ?? 0)} / 100` },
    { label: 'Age', value: fmtAgeDays(f.first_seen || f.created_at) },
    { label: 'Location', value: h('span', { class: 'mono' }, locationText) },
    { label: 'CWEs', value: f.cwes && f.cwes.length ? f.cwes.join(', ') : 'n/a' },
    { label: 'OWASP', value: f.owasp || 'n/a' },
    { label: 'First seen', value: fmtTimestamp(f.first_seen) },
    { label: 'Last seen', value: fmtTimestamp(f.last_seen) },
    { label: 'Assignee', value: f.assignee || 'Unassigned' },
  ];
  const overviewBody = h('div', { class: 'stack' },
    chips,
    f.description ? h('p', { class: 'break' }, f.description) : null,
    f.impact ? h('div', {}, h('div', { class: 'section-label' }, 'Impact'), h('p', { class: 'break' }, f.impact)) : null,
    dataList(overviewItems),
    f.source ? h('div', { class: 'kv-row' }, h('div', { class: 'meta-label' }, 'Source'), h('div', { class: 'mono break' }, f.source)) : null,
    f.sink ? h('div', { class: 'kv-row' }, h('div', { class: 'meta-label' }, 'Sink'), h('div', { class: 'mono break' }, f.sink)) : null,
    Array.isArray(f.execution_path) && f.execution_path.length
      ? h('div', {}, h('div', { class: 'section-label' }, 'Execution path'),
        h('ol', { class: 'path-list' }, f.execution_path.map((step) => h('li', {}, String(step)))))
      : null,
  );
  const main = h('div', { class: 'detail-main' },
    card('Overview', overviewBody),
  );

  if (f.verification) {
    const v = f.verification;
    const checks = Array.isArray(v.checks) ? v.checks : [];
    const checkList = h('ul', { class: 'plain-list' });
    for (const ch of checks) {
      checkList.appendChild(h('li', {},
        h('div', { class: 'chip-row' },
          h('span', { class: `chip plain ${ch.passed ? 'status-confirmed' : 'status-rejected'}` }, ch.passed ? 'Passed' : 'Failed'),
          h('span', { class: 'cell-main' }, ch.name || 'check'),
        ),
        ch.detail ? h('div', { class: 'cell-sub break' }, ch.detail) : null,
      ));
    }
    main.appendChild(card('Verification', h('div', { class: 'stack' },
      dataList([
        { label: 'Method', value: v.method || 'n/a' },
        { label: 'Independent status', value: v.independent_status ? statusChip(v.independent_status) : 'n/a' },
        { label: 'Initial status', value: v.initial_status ? statusChip(v.initial_status) : 'n/a' },
        { label: 'Verified at', value: fmtTimestamp(v.verified_at) },
        { label: 'Notes', value: v.notes || 'n/a' },
      ]),
      checks.length ? checkList : emptyState('No verification checks recorded.', true),
    )));
  }

  const md = f.metadata || {};
  if (md.ai_reviewed || md.ai_verdict || md.ai_second_verdict || md.ai_dedup_merged || md.ai_rejected_reason) {
    const verdictText = (v) => String(v || '').replace(/_/g, ' ');
    const aiItems = [];
    if (md.ai_verdict) aiItems.push({ label: 'AI verdict', value: verdictText(md.ai_verdict) });
    if (md.ai_confidence !== undefined) aiItems.push({ label: 'AI confidence', value: `${fmtInt(Number(md.ai_confidence) || 0)}%` });
    if (md.ai_reason) aiItems.push({ label: 'Why', value: md.ai_reason });
    if (md.ai_evidence) aiItems.push({ label: 'Cited evidence', value: h('span', { class: 'mono break' }, md.ai_evidence) });
    if (md.ai_model) aiItems.push({ label: 'Model', value: md.ai_model });
    if (md.ai_second_verdict) aiItems.push({ label: 'Second opinion', value: verdictText(md.ai_second_verdict) });
    if (md.ai_second_confidence !== undefined) aiItems.push({ label: 'Second opinion confidence', value: `${fmtInt(Number(md.ai_second_confidence) || 0)}%` });
    if (md.ai_second_reason) aiItems.push({ label: 'Second opinion reason', value: md.ai_second_reason });
    if (md.ai_rejected_reason) aiItems.push({ label: 'Rejected because', value: md.ai_rejected_reason });
    if (Array.isArray(md.ai_dedup_merged) && md.ai_dedup_merged.length) aiItems.push({ label: 'Merged duplicates', value: md.ai_dedup_merged.join('; ') });
    if (Array.isArray(md.corroborated_by) && md.corroborated_by.length) aiItems.push({ label: 'Corroborated by', value: md.corroborated_by.join(', ') });
    if (md.ai_generated) aiItems.push({ label: 'Note', value: 'AI-discovered candidate (needs investigation, never automatically confirmed)' });
    main.appendChild(card('AI review', dataList(aiItems)));
  }

  if (f.code) {
    main.appendChild(card('Code', renderCodeBlock(f.code, {
      startLine: (f.location && f.location.line) || 1,
      highlightLine: (f.location && f.location.line) || 0,
      severity: f.severity,
    })));
  }

  if (Array.isArray(f.evidence) && f.evidence.length) {
    const evList = h('div', { class: 'stack-sm' });
    for (const ev of f.evidence) {
      const head = h('div', { class: 'evidence-head' },
        h('span', { class: 'evidence-title' }, ev.label || ev.kind || 'Evidence'),
        h('span', { class: 'chip plain' }, ev.kind || 'evidence'),
        ev.file ? h('span', { class: 'mono' }, `${ev.file}${ev.line ? `:${ev.line}` : ''}`) : null,
        ev.redacted ? h('span', { class: 'chip plain' }, 'Redacted') : null,
      );
      const body = ev.kind === 'code' && ev.content
        ? renderCodeBlock(ev.content, {
          startLine: ev.line || 1,
          highlightLine: ev.line || 0,
          severity: f.severity,
        })
        : (ev.content ? h('pre', { class: 'pre-block' }, ev.content) : emptyState('No content recorded.', true));
      evList.appendChild(h('div', { class: 'evidence-item' }, head, body));
    }
    main.appendChild(card('Evidence', evList));
  }

  if (f.remediation || f.fix_example) {
    const rem = h('div', { class: 'stack' });
    if (f.remediation) rem.appendChild(h('p', { class: 'break' }, f.remediation));
    if (f.fix_example) {
      rem.appendChild(h('div', {},
        h('div', { class: 'section-label' }, 'Fix example'),
        h('pre', { class: 'pre-block' }, f.fix_example),
      ));
    }
    if (Array.isArray(f.references) && f.references.length) {
      rem.appendChild(h('div', {},
        h('div', { class: 'section-label' }, 'References'),
        h('ul', { class: 'plain-list' }, f.references.map((ref) => h('li', { class: 'break' }, String(ref)))),
      ));
    }
    main.appendChild(card('Remediation', rem));
  }

  const patch = f.patch;
  const patchBody = h('div', { class: 'stack' });
  if (patch && patch.available) {
    patchBody.appendChild(h('div', { class: 'chip-row' },
      h('span', { class: 'chip plain' }, patch.applied ? 'Applied' : (patch.approved_by ? 'Approved' : 'Awaiting approval')),
      patch.approved_by ? h('span', { class: 'chip plain' }, `Approved by ${patch.approved_by}`) : null,
      patch.applied_at ? h('span', { class: 'chip plain' }, `Applied ${fmtTimestamp(patch.applied_at)}`) : null,
    ));
    if (patch.summary) patchBody.appendChild(h('p', { class: 'secondary break' }, patch.summary));
    if (patch.diff) patchBody.appendChild(h('pre', { class: 'pre-block' }, patch.diff));
    const buttons = h('div', { class: 'btn-row' });
    if (isAdmin) {
      if (!patch.approved_by) {
        buttons.appendChild(h('button', {
          class: 'btn btn-primary', type: 'button',
          onClick: () => {
            confirmModal('Approve patch', 'Approve the generated diff for this finding? Approving marks the patch ready, but no source file changes until the patch is applied.', 'Approve patch', async () => {
              try {
                await api(`/api/findings/${encodeURIComponent(id)}/patch`, { method: 'POST', body: { action: 'approve' } });
                toast('Patch approved.', 'success');
                ctx.refresh();
              } catch (err) { toast(err.message || 'Could not approve patch.', 'error'); }
            });
          },
        }, 'Approve patch'));
      }
      if (patch.approved_by && !patch.applied) {
        buttons.appendChild(h('button', {
          class: 'btn btn-secondary', type: 'button',
          onClick: () => {
            confirmModal('Apply patch to source', 'This modifies files in the project directory by applying the approved diff. Review the diff first. You can verify with a rescan afterwards.', 'Apply patch', async () => {
              try {
                await api(`/api/findings/${encodeURIComponent(id)}/patch`, { method: 'POST', body: { action: 'apply' } });
                toast('Patch applied.', 'success');
                ctx.refresh();
              } catch (err) { toast(err.message || 'Could not apply patch.', 'error'); }
            });
          },
        }, 'Apply patch'));
      }
    } else {
      buttons.appendChild(h('span', { class: 'hint' }, 'Patch approval requires the admin role.'));
    }
    patchBody.appendChild(buttons);
  } else {
    patchBody.appendChild(emptyState('No deterministic patch is available. Apply the remediation guidance manually.'));
  }
  main.appendChild(card('Patch', patchBody));

  const comments = Array.isArray(f.comments) ? f.comments : [];
  const commentBody = h('div', { class: 'stack' });
  if (comments.length === 0) {
    commentBody.appendChild(emptyState('No comments yet.', true));
  } else {
    for (const c of comments) {
      commentBody.appendChild(h('div', { class: 'comment-item' },
        h('div', { class: 'comment-head' },
          h('span', { class: 'comment-author' }, c.author || 'unknown'),
          h('span', { title: c.created_at || '' }, fmtTimestamp(c.created_at)),
        ),
        h('div', { class: 'comment-body' }, c.body || ''),
      ));
    }
  }
  if (canWrite) {
    const commentInput = h('textarea', { placeholder: 'Add a comment', 'aria-label': 'New comment' });
    const addBtn = h('button', {
      class: 'btn btn-secondary', type: 'button',
      onClick: async () => {
        const body = commentInput.value.trim();
        if (!body) { toast('Comment body is required.', 'error'); return; }
        addBtn.disabled = true;
        try {
          await api(`/api/findings/${encodeURIComponent(id)}/comments`, { method: 'POST', body: { body } });
          toast('Comment added.', 'success');
          ctx.refresh();
        } catch (err) {
          addBtn.disabled = false;
          toast(err.message || 'Could not add comment.', 'error');
        }
      },
    }, 'Add comment');
    commentBody.appendChild(h('div', { class: 'form-stack' }, commentInput, h('div', { class: 'btn-row' }, addBtn)));
  } else {
    commentBody.appendChild(h('span', { class: 'hint' }, 'Read-only role. Comments require analyst or admin.'));
  }
  main.appendChild(card('Comments', commentBody));

  const relatedBody = relatedFindings.length
    ? h('div', { class: 'stack-sm' }, relatedFindings.map((rf) => h('a', {
      class: 'session-item',
      href: `#/findings/${encodeURIComponent(rf.id)}`,
    },
    h('div', { class: 'session-main' },
      h('div', { class: 'session-title' }, rf.title || rf.id),
      h('div', { class: 'session-meta' }, `${labelEngine(rf.engine)} / ${rf.category || 'uncategorized'}`),
    ),
    severityChip(rf.severity),
    statusChip(rf.status),
    )))
    : emptyState('No correlated findings.', true);
  main.appendChild(card('Correlated findings', relatedBody));

  if (investigation) {
    const tasks = Array.isArray(investigation.tasks) ? investigation.tasks : [];
    const invBody = h('div', { class: 'investigation-box stack' },
      dataList([
        { label: 'Status', value: investigation.status || 'n/a' },
        { label: 'Budget used', value: `${fmtInt(investigation.used ?? 0)} / ${fmtInt(investigation.budget ?? 0)}` },
        { label: 'Provider', value: investigation.provider || 'n/a' },
        { label: 'Summary', value: investigation.summary || 'n/a' },
      ]),
      Array.isArray(investigation.hypotheses) && investigation.hypotheses.length
        ? h('div', {}, h('div', { class: 'section-label' }, 'Hypotheses'),
          h('ul', { class: 'plain-list' }, investigation.hypotheses.map((hyp) => h('li', {},
            h('div', { class: 'chip-row' },
              h('span', { class: 'chip plain' }, hyp.status || 'open'),
              h('span', { class: 'cell-main break' }, hyp.statement || ''),
            ),
            hyp.reason ? h('div', { class: 'cell-sub break' }, hyp.reason) : null,
          ))))
        : null,
      tasks.length
        ? h('div', {}, h('div', { class: 'section-label' }, 'Tasks'),
          h('ul', { class: 'plain-list' }, tasks.map((t) => h('li', {},
            h('div', { class: 'chip-row' },
              h('span', { class: 'chip plain' }, t.status || 'pending'),
              h('span', { class: 'cell-main break' }, `${t.kind || 'task'} / ${t.target || 'n/a'}`),
            ),
            t.result ? h('div', { class: 'cell-sub break' }, t.result) : null,
          ))))
        : null,
      Array.isArray(investigation.questions) && investigation.questions.length
        ? h('div', {}, h('div', { class: 'section-label' }, 'Unresolved questions'),
          h('ul', { class: 'plain-list' }, investigation.questions.map((q) => h('li', { class: 'break' }, String(q)))))
        : null,
    );
    main.appendChild(card('Investigation state', invBody));
  } else {
    main.appendChild(card('Investigation state', emptyState('No investigation recorded for this scan.', true)));
  }

  const actionsBody = h('div', { class: 'stack' });
  const transitions = STATUS_TRANSITIONS[f.status] || ['confirmed', 'potential', 'rejected'];
  const transitionButtons = h('div', { class: 'btn-row' });
  const noteInput = h('input', { type: 'text', placeholder: 'Optional status note', 'aria-label': 'Status note', disabled: !canWrite });
  for (let i = 0; i < transitions.length; i++) {
    const target = transitions[i];
    const btn = h('button', {
      type: 'button',
      class: `btn btn-small ${i === 0 ? 'btn-primary' : 'btn-secondary'}`,
      disabled: !canWrite,
      onClick: async () => {
        const status = target === 'reopen' ? 'potential' : target;
        btn.disabled = true;
        try {
          await api(`/api/findings/${encodeURIComponent(id)}/status`, {
            method: 'POST',
            body: { status, note: noteInput.value.trim() },
          });
          toast('Status updated.', 'success');
          ctx.refresh();
        } catch (err) {
          btn.disabled = false;
          toast(err.message || 'Could not update status.', 'error');
        }
      },
    }, transitionLabel(target));
    transitionButtons.appendChild(btn);
  }
  actionsBody.appendChild(h('div', { class: 'section-label' }, 'Status'));
  actionsBody.appendChild(transitionButtons);
  actionsBody.appendChild(h('div', { class: 'field' }, h('label', {}, 'Note'), noteInput));
  actionsBody.appendChild(h('div', { class: 'divider' }));
  const assignInput = h('input', {
    type: 'text', value: f.assignee || '', placeholder: 'Username', 'aria-label': 'Assignee', disabled: !canWrite,
  });
  const assignBtn = h('button', {
    class: 'btn btn-secondary', type: 'button', disabled: !canWrite,
    onClick: async () => {
      assignBtn.disabled = true;
      try {
        await api(`/api/findings/${encodeURIComponent(id)}/assign`, {
          method: 'POST',
          body: { assignee: assignInput.value.trim() },
        });
        toast('Assignment updated.', 'success');
        ctx.refresh();
      } catch (err) {
        assignBtn.disabled = false;
        toast(err.message || 'Could not update assignment.', 'error');
      }
    },
  }, 'Save assignee');
  actionsBody.appendChild(h('div', { class: 'field' }, h('label', {}, 'Assignee'), assignInput));
  actionsBody.appendChild(h('div', { class: 'btn-row' }, assignBtn));
  actionsBody.appendChild(h('div', { class: 'divider' }));
  const aiReviewBtn = h('button', {
    class: 'btn btn-secondary', type: 'button', disabled: !canWrite,
    onClick: async () => {
      aiReviewBtn.disabled = true;
      aiReviewBtn.textContent = 'Reviewing...';
      try {
        const res = await api(`/api/findings/${encodeURIComponent(id)}/ai-review`, { method: 'POST' });
        const v = (res && res.verdict) || {};
        toast(`AI verdict: ${String(v.verdict || 'reviewed').replace(/_/g, ' ')} (${fmtInt(v.confidence || 0)}%)`, v.verdict === 'false_positive' ? 'success' : 'info');
        ctx.refresh();
      } catch (err) {
        aiReviewBtn.disabled = false;
        aiReviewBtn.textContent = 'Request AI review';
        toast(err.message || 'AI review failed.', 'error');
      }
    },
  }, 'Request AI review');
  actionsBody.appendChild(h('div', { class: 'section-label' }, 'AI triage'));
  actionsBody.appendChild(aiReviewBtn);
  actionsBody.appendChild(h('div', { class: 'hint' }, 'Asks the configured model to check this finding for false positives using redacted code context. The model can reject a clear false positive; it never confirms a finding.'));
  actionsBody.appendChild(h('div', { class: 'divider' }));
  actionsBody.appendChild(h('div', { class: 'section-label' }, 'Reproduction proof'));
  if (f.proof) {
    const p = f.proof;
    const stateText = p.reproduced ? 'Reproduced' : 'Observed';
    let line = `${p.method || 'GET'} ${p.url || ''}`;
    if (p.status_code) line += ` -> HTTP ${p.status_code}`;
    if (p.duration_ms) line += ` (${p.duration_ms} ms)`;
    actionsBody.appendChild(h('div', { class: 'chip-row' },
      h('span', { class: `chip ${p.reproduced ? 'status-confirmed' : 'status-potential'}` }, stateText),
      h('span', { class: 'cell-sub break' }, p.checked_at ? `checked ${fmtTimestamp(p.checked_at)}` : ''),
    ));
    actionsBody.appendChild(h('div', { class: 'cell-sub break mono' }, line));
    if (p.response_excerpt) {
      actionsBody.appendChild(h('pre', { class: 'code-block' }, p.response_excerpt));
    }
    if (p.replayable) {
      const replayBtn = h('button', { class: 'btn btn-secondary', type: 'button', disabled: !canWrite }, 'Replay proof');
      replayBtn.addEventListener('click', async () => {
        replayBtn.disabled = true;
        replayBtn.textContent = 'Replaying...';
        try {
          const res = await api(`/api/findings/${encodeURIComponent(id)}/replay`, { method: 'POST' });
          toast(res.reproduced ? `Reproduced: HTTP ${res.proof.status_code}` : `Observed again: HTTP ${res.proof.status_code}`, res.reproduced ? 'success' : 'info');
          ctx.refresh();
        } catch (err) {
          replayBtn.disabled = false;
          replayBtn.textContent = 'Replay proof';
          toast(err.message || 'Could not replay proof.', 'error');
        }
      });
      actionsBody.appendChild(h('div', { class: 'btn-row' }, replayBtn));
      actionsBody.appendChild(h('div', { class: 'hint' }, 'Re-sends the recorded safe GET request and records the response status and timing.'));
    } else {
      actionsBody.appendChild(h('div', { class: 'hint' }, 'This proof is observed from the original scan. Only safe GET requests can be replayed automatically.'));
    }
  } else {
    actionsBody.appendChild(h('div', { class: 'hint' }, 'No HTTP reproduction proof is recorded for this finding (only DAST and API findings carry one).'));
  }

  actionsBody.appendChild(h('div', { class: 'divider' }));
  actionsBody.appendChild(h('div', { class: 'section-label' }, 'Remediation tracking'));
  if (f.waiver) {
    actionsBody.appendChild(h('div', { class: 'chip-row' },
      h('span', { class: 'chip status-potential' }, `Risk accepted until ${String(f.waiver.until || '').slice(0, 10)}`),
    ));
    actionsBody.appendChild(h('div', { class: 'cell-sub break' }, `Reason: ${f.waiver.reason || ''}${f.waiver.accepted_by ? ` (${f.waiver.accepted_by})` : ''}`));
    if (canWrite) {
      const revokeBtn = h('button', { class: 'btn btn-secondary btn-small', type: 'button' }, 'Revoke waiver');
      revokeBtn.addEventListener('click', async () => {
        revokeBtn.disabled = true;
        try {
          await api(`/api/findings/${encodeURIComponent(id)}/waiver`, { method: 'DELETE' });
          toast('Risk waiver revoked.', 'success');
          ctx.refresh();
        } catch (err) {
          revokeBtn.disabled = false;
          toast(err.message || 'Could not revoke waiver.', 'error');
        }
      });
      actionsBody.appendChild(h('div', { class: 'btn-row' }, revokeBtn));
    }
  } else {
    actionsBody.appendChild(h('div', { class: 'hint' }, 'No accepted-risk waiver. Active waivers stop alerting and gate failures until they expire.'));
  }
  const dueInput = h('input', { type: 'date', value: f.due_date ? String(f.due_date).slice(0, 10) : '', disabled: !canWrite, 'aria-label': 'Due date' });
  const dueBtn = h('button', { class: 'btn btn-secondary btn-small', type: 'button', disabled: !canWrite }, 'Save due date');
  dueBtn.addEventListener('click', async () => {
    dueBtn.disabled = true;
    try {
      await api(`/api/findings/${encodeURIComponent(id)}/workflow`, { method: 'PATCH', body: { due_date: dueInput.value } });
      toast(dueInput.value ? `Due date set to ${dueInput.value}.` : 'Due date cleared.', 'success');
      ctx.refresh();
    } catch (err) {
      dueBtn.disabled = false;
      toast(err.message || 'Could not save due date.', 'error');
    }
  });
  actionsBody.appendChild(h('div', { class: 'field' }, h('label', {}, 'Remediation due date'), dueInput));
  actionsBody.appendChild(h('div', { class: 'btn-row' }, dueBtn));
  if (!f.waiver && canWrite) {
    const untilInput = h('input', { type: 'date', 'aria-label': 'Waiver expiry' });
    const reasonInput = h('input', { type: 'text', placeholder: 'Why is this risk accepted?', 'aria-label': 'Waiver reason' });
    const waiverBtn = h('button', { class: 'btn btn-secondary btn-small', type: 'button' }, 'Accept risk until date');
    waiverBtn.addEventListener('click', async () => {
      if (!untilInput.value || !reasonInput.value.trim()) {
        toast('Expiry date and reason are required for a waiver.', 'error');
        return;
      }
      waiverBtn.disabled = true;
      try {
        await api(`/api/findings/${encodeURIComponent(id)}/waiver`, { method: 'POST', body: { waiver_until: untilInput.value, waiver_reason: reasonInput.value.trim() } });
        toast('Risk accepted with expiry.', 'success');
        ctx.refresh();
      } catch (err) {
        waiverBtn.disabled = false;
        toast(err.message || 'Could not record waiver.', 'error');
      }
    });
    actionsBody.appendChild(h('div', { class: 'field' }, h('label', {}, 'Waiver expiry'), untilInput));
    actionsBody.appendChild(h('div', { class: 'field' }, h('label', {}, 'Waiver reason'), reasonInput));
    actionsBody.appendChild(h('div', { class: 'btn-row' }, waiverBtn));
  }
  if (f.issue_url) {
    actionsBody.appendChild(h('div', { class: 'hint' }, 'Tracking issue: ', h('a', { href: f.issue_url, target: '_blank', rel: 'noopener noreferrer' }, f.issue_url)));
  } else if (canWrite) {
    const issueBtn = h('button', { class: 'btn btn-secondary', type: 'button' }, 'Create GitHub issue');
    issueBtn.addEventListener('click', async () => {
      issueBtn.disabled = true;
      issueBtn.textContent = 'Creating...';
      try {
        const res = await api(`/api/findings/${encodeURIComponent(id)}/issue`, { method: 'POST', body: {} });
        toast(`Issue #${res.issue_number} created.`, 'success');
        ctx.refresh();
      } catch (err) {
        issueBtn.disabled = false;
        issueBtn.textContent = 'Create GitHub issue';
        toast(err.message || 'Could not create issue.', 'error');
      }
    });
    actionsBody.appendChild(h('div', { class: 'btn-row' }, issueBtn));
    actionsBody.appendChild(h('div', { class: 'hint' }, 'Uses the project GitHub repository and the server GITHUB_TOKEN environment variable.'));
  }

  if (!canWrite) {
    actionsBody.appendChild(h('div', { class: 'hint' }, 'Status and assignment changes require analyst or admin.'));
  }

  const timeline = events.length
    ? h('ul', { class: 'event-list' }, events.map((ev) => h('li', { class: 'event-item' },
      h('div', { class: 'event-head' },
        h('span', { class: 'event-action' }, ev.action || 'event'),
        h('span', {}, ev.actor || 'system'),
        h('span', { title: ev.created_at || '' }, fmtTimestamp(ev.created_at)),
      ),
      ev.note ? h('div', { class: 'event-note' }, ev.note) : null,
    )))
    : emptyState('No events recorded.', true);

  const aside = h('div', { class: 'detail-aside' },
    card('Actions', actionsBody),
    card('Event timeline', timeline),
  );

  const crumbs = [{ label: 'Projects', href: '#/projects' }];
  if (project) crumbs.push({ label: project.name || project.id, href: `#/projects/${encodeURIComponent(project.id)}` });
  crumbs.push({ label: 'Findings', href: project ? `#/vulnerabilities?project=${encodeURIComponent(project.id)}` : '#/vulnerabilities' });
  crumbs.push({ label: f.id || id });
  root.replaceChildren(
    breadcrumb(crumbs),
    header,
    h('div', { class: 'detail-layout' }, main, aside),
  );
}

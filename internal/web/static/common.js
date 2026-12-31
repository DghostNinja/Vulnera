export const PALETTE = {
  canvas: '#0B0D10',
  surface: '#11141A',
  raised: '#171B22',
  inset: '#0E1116',
  border: '#222833',
  borderHover: '#2E3644',
  text: '#E7EAF0',
  secondary: '#9AA3B2',
  muted: '#7F8898',
  accent: '#4F8CFF',
  accentHover: '#6BA0FF',
  accentPressed: '#3C78EA',
  critical: '#E5484D',
  high: '#D9822B',
  medium: '#D4A72C',
  low: '#5C7C99',
  info: '#6B7280',
  success: '#3FB27F',
  warning: '#D9822B',
  danger: '#E5484D',
  grid: '#1C222B',
  series: ['#4F8CFF', '#3FB27F', '#D4A72C', '#D9822B', '#E5484D', '#9AA3B2'],
};

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_COLORS = {
  critical: PALETTE.critical,
  high: PALETTE.high,
  medium: PALETTE.medium,
  low: PALETTE.low,
  info: PALETTE.info,
};
export const STATUS_LABELS = {
  confirmed: 'Confirmed',
  high_confidence: 'High confidence',
  potential: 'Potential',
  needs_investigation: 'Needs investigation',
  rejected: 'Rejected',
  fixed: 'Fixed',
};
export const SCAN_STATUS_LABELS = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
  cancelled: 'Cancelled',
  interrupted: 'Interrupted',
};
export const ENGINE_LABELS = {
  sast: 'SAST',
  dast: 'DAST',
  sca: 'SCA',
  secrets: 'Secrets',
  iac: 'Infrastructure',
  api: 'API security',
  tool: 'Tool',
  'ai-review': 'AI review',
};
export const ENGINE_OPTIONS = ['sast', 'dast', 'sca', 'secrets', 'iac', 'api', 'tool'];
export const DELTA_LABELS = {
  new: 'New',
  existing: 'Existing',
  regressed: 'Regressed',
  not_detected_in_latest_scan: 'Not detected in latest scan',
  fixed: 'Fixed',
};

export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

let unauthorizedHandler = null;
let activeSignal = null;
export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}
export function setRequestSignal(signal) {
  activeSignal = signal || null;
}

export async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { Accept: 'application/json', ...(opts.headers || {}) };
  if (method !== 'GET' && method !== 'HEAD') {
    headers['X-Vulnera-Request'] = '1';
  }
  let body;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const signal = opts.signal !== undefined
    ? opts.signal
    : ((method === 'GET' || method === 'HEAD') ? (activeSignal || undefined) : undefined);
  const res = await fetch(path, {
    method,
    headers,
    body,
    credentials: 'same-origin',
    signal,
  });
  let data = null;
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    try { data = await res.json(); } catch { data = null; }
  } else {
    const text = await res.text();
    if (text) {
      try { data = JSON.parse(text); } catch { data = { error: text }; }
    }
  }
  if (!res.ok) {
    if (res.status === 401 && !opts.allow401) {
      if (unauthorizedHandler) unauthorizedHandler();
    }
    const message = data && data.error ? data.error : `Request failed with status ${res.status}`;
    throw new ApiError(message, res.status, data);
  }
  return data;
}

export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') {
        el.className = value;
      } else if (key === 'text') {
        el.textContent = value;
      } else if (key === 'dataset' && typeof value === 'object') {
        Object.assign(el.dataset, value);
      } else if (key === 'style' && typeof value === 'object') {
        Object.assign(el.style, value);
      } else if (key.startsWith('on') && typeof value === 'function') {
        el.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key === 'for') {
        el.setAttribute('for', String(value));
      } else if (key.startsWith('aria-') || key.startsWith('data-') || key === 'role' || key === 'list') {
        el.setAttribute(key, value === true ? '' : String(value));
      } else if (key in el) {
        try { el[key] = value; } catch { el.setAttribute(key, String(value)); }
      } else {
        el.setAttribute(key, value === true ? '' : String(value));
      }
    }
  }
  appendChildren(el, children);
  return el;
}

export function appendChildren(parent, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false || child === true) continue;
    if (Array.isArray(child)) {
      appendChildren(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
  return parent;
}

export function svgEl(tag, attrs, ...children) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'text') {
        el.textContent = value;
      } else {
        el.setAttribute(key, String(value));
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) {
      for (const item of child) {
        if (item instanceof Node) el.appendChild(item);
        else if (item !== null && item !== undefined) el.appendChild(document.createTextNode(String(item)));
      }
    } else if (child instanceof Node) {
      el.appendChild(child);
    } else {
      el.appendChild(document.createTextNode(String(child)));
    }
  }
  return el;
}

const ICON_PATHS = {
  overview: ['M4 4h6v6H4z', 'M14 4h6v6h-6z', 'M4 14h6v6H4z', 'M14 14h6v6h-6z'],
  projects: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  sast: ['M8 6l-5 6 5 6', 'M16 6l5 6-5 6', 'M13 4l-2 16'],
  dast: ['M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18z', 'M3 12h18', 'M12 3c3 3 3 15 0 18', 'M12 3c-3 3-3 15 0 18'],
  sca: ['M12 3l8 4v6c0 4-3 7-8 8c-5-1-8-4-8-8V7z', 'M9 12l2 2 4-4'],
  api: ['M9 4c-2 0-2 2-2 4s0 3-2 4c2 1 2 2 2 4s0 4 2 4', 'M15 4c2 0 2 2 2 4s0 3 2 4c-2 1-2 2-2 4s0 4-2 4'],
  secrets: ['M14 10a5 5 0 1 0-4 4l1-1', 'M14 10l6 0', 'M17 10v3', 'M20 10v2', 'M10 14l-6 6'],
  infra: ['M4 4h16v6H4z', 'M4 14h16v6H4z', 'M7 7h.01', 'M7 17h.01'],
  vulnerabilities: ['M12 4l9 16H3z', 'M12 10v4', 'M12 17h.01'],
  scans: ['M3 12a9 9 0 1 0 3-6.7', 'M3 4v5h5', 'M12 7v5l3 2'],
  chat: ['M4 5h16v11H9l-5 4z', 'M8 9h8', 'M8 12h5'],
  analysis: ['M4 19V5', 'M4 19h16', 'M8 15v-4', 'M12 15V7', 'M16 15v-6', 'M20 15v-2'],
  intel: ['M12 3l8 3v6c0 4-3 7-8 9c-5-2-8-5-8-9V6z', 'M12 8v4', 'M12 15h.01'],
  threatmodel: ['M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18z', 'M12 12l5-5', 'M12 12v6', 'M12 12H6', 'M19 12h2'],
  benchmark: ['M4 20V10', 'M10 20V4', 'M16 20v-7', 'M22 20H2'],
  reports: ['M6 3h8l4 4v14H6z', 'M14 3v4h4', 'M9 12h6', 'M9 16h6'],
  cicd: ['M6 3v6a3 3 0 0 0 3 3h6', 'M18 21v-6a3 3 0 0 0-3-3H9', 'M6 3h3v3H6z', 'M15 18h3v3h-3z'],
  integrations: ['M9 7V3', 'M15 7V3', 'M7 7h10v4a5 5 0 0 1-10 0z', 'M12 16v5'],
  settings: ['M4 7h10', 'M18 7h2', 'M4 17h2', 'M10 17h10', 'M14 5v4', 'M8 15v4'],
  audit: ['M5 4h14v16H5z', 'M9 8h6', 'M9 12h6', 'M9 16h4'],
  users: ['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M9 11a4 4 0 1 0 0-8a4 4 0 0 0 0 8z', 'M22 21v-2a4 4 0 0 0-3-3.8', 'M16 3.2a4 4 0 0 1 0 7.6'],
  menu: ['M4 7h16', 'M4 12h16', 'M4 17h16'],
  plus: ['M12 5v14', 'M5 12h14'],
  refresh: ['M20 11a8 8 0 1 0-2 6', 'M20 4v7h-7'],
  download: ['M12 4v11', 'M7 11l5 5 5-5', 'M4 20h16'],
  copy: ['M9 9h10v12H9z', 'M5 15V3h10'],
  trash: ['M4 7h16', 'M9 7V4h6v3', 'M7 7l1 13h8l1-13'],
  close: ['M6 6l12 12', 'M18 6L6 18'],
  check: ['M5 12l4 4l10-10'],
  send: ['M4 12l16-8l-6 16l-3-7z'],
  play: ['M7 4l13 8l-13 8z'],
  link: ['M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1', 'M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1'],
};

export function icon(name, cls = '') {
  const paths = ICON_PATHS[name] || ICON_PATHS.overview;
  const el = svgEl('svg', {
    class: `icon ${cls}`.trim(),
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '1.6',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  });
  for (const d of paths) el.appendChild(svgEl('path', { d }));
  return el;
}

export function clear(node) {
  if (node) node.replaceChildren();
}

export function fmtInt(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '0';
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(n);
}

export function fmtPct(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 'n/a';
  return `${(n * 100).toFixed(1)}%`;
}

export function fmtRisk(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '0.0';
  return n.toFixed(1);
}

export function fmtNumber1(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 'n/a';
  return n.toFixed(1);
}

export function fmtBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return 'n/a';
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

export function fmtTokens(value) {
  const n = Number(value) || 0;
  if (Math.abs(n) >= 1e9) return `${(n / 1e9).toFixed(2).replace(/\.00$/, '')}B`;
  if (Math.abs(n) >= 1e6) return `${(n / 1e6).toFixed(2).replace(/\.00$/, '')}M`;
  if (Math.abs(n) >= 1e4) return `${(n / 1e3).toFixed(1).replace(/\.0$/, '')}k`;
  return fmtInt(n);
}

export function fmtDurationMs(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n < 0) return 'n/a';
  if (n < 60000) return `${(n / 1000).toFixed(2)}s`;
  const mins = Math.floor(n / 60000);
  const secs = Math.round((n % 60000) / 1000);
  return `${mins}m ${secs}s`;
}

export function fmtAge(seconds) {
  const n = Number(seconds);
  if (!Number.isFinite(n) || n < 0) return 'n/a';
  if (n < 60) return `${Math.round(n)}s`;
  if (n < 3600) return `${Math.floor(n / 60)}m ${Math.round(n % 60)}s`;
  if (n < 86400) return `${Math.floor(n / 3600)}h ${Math.floor((n % 3600) / 60)}m`;
  return `${Math.floor(n / 86400)}d ${Math.floor((n % 86400) / 3600)}h`;
}

function parseDate(value) {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function fmtDateOnly(value) {
  const d = parseDate(value);
  if (!d) return 'n/a';
  return d.toISOString().slice(0, 10);
}

export function fmtDateTime(value) {
  const d = parseDate(value);
  if (!d) return 'n/a';
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export function fmtShortDateTime(value) {
  const d = parseDate(value);
  if (!d) return 'n/a';
  return d.toLocaleString(undefined, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}

export function fmtTimestamp(value) {
  const d = parseDate(value);
  if (!d) return 'n/a';
  const diff = Date.now() - d.getTime();
  if (diff >= 0 && diff < 7 * 24 * 3600 * 1000) {
    if (diff < 60000) return `${Math.max(0, Math.floor(diff / 1000))}s ago`;
    if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
    return `${Math.floor(diff / 86400000)}d ago`;
  }
  return d.toISOString().slice(0, 10);
}

export function truncate(value, max) {
  const s = String(value ?? '');
  if (s.length <= max) return s;
  return `${s.slice(0, Math.max(0, max - 1))}...`;
}

export function labelStatus(status) {
  if (SCAN_STATUS_LABELS[status]) return SCAN_STATUS_LABELS[status];
  if (STATUS_LABELS[status]) return STATUS_LABELS[status];
  if (!status) return 'n/a';
  return String(status).replace(/_/g, ' ');
}

export function labelEngine(engine) {
  if (!engine) return 'n/a';
  return ENGINE_LABELS[engine] || engine;
}

export function labelDelta(delta) {
  if (!delta) return '';
  return DELTA_LABELS[delta] || String(delta).replace(/_/g, ' ');
}

export function deltaChip(delta) {
  if (!delta) return null;
  return h('span', { class: `chip delta-${String(delta).replace(/[^a-z0-9_]/g, '')}` }, labelDelta(delta));
}

export function fmtAgeDays(value) {
  if (!value) return 'n/a';
  const d = parseDate(value);
  if (!d) return 'n/a';
  const days = Math.max(0, Math.floor((Date.now() - d.getTime()) / 86400000));
  return `${days}d`;
}

export function severityChip(severity) {
  const sev = String(severity || 'info').toLowerCase();
  return h('span', { class: `chip severity-${sev}` }, sev);
}

export function statusChip(status) {
  const s = String(status || '').toLowerCase();
  return h('span', { class: `chip status-${s}` }, labelStatus(s));
}

export function engineChip(engine) {
  return h('span', { class: 'chip plain' }, labelEngine(engine));
}

export function pageHeader(title, description, actions) {
  const left = h('div', { class: 'page-heading' },
    h('h1', { class: 'page-title' }, title),
    description ? h('p', { class: 'page-desc' }, description) : null,
  );
  const right = h('div', { class: 'page-actions' });
  if (Array.isArray(actions)) {
    actions.forEach((a) => { if (a) right.appendChild(a); });
  } else if (actions) {
    right.appendChild(actions);
  }
  return h('div', { class: 'page-header' }, left, right.childNodes.length ? right : null);
}

export function breadcrumb(items) {
  const el = h('div', { class: 'breadcrumb' });
  items.forEach((item, idx) => {
    if (idx > 0) el.appendChild(h('span', { 'aria-hidden': 'true' }, '/'));
    if (item.href) el.appendChild(h('a', { href: item.href }, item.label));
    else el.appendChild(h('span', {}, item.label));
  });
  return el;
}

export function emptyState(message, compact = false) {
  return h('div', { class: `empty-state${compact ? ' compact' : ''}` }, message);
}

export function loadingState(message = 'Loading.') {
  return h('div', { class: 'loading loading-rich', role: 'status', 'aria-live': 'polite' },
    h('img', { class: 'loading-logo', src: '/logo.svg', alt: '', 'aria-hidden': 'true' }),
    h('span', { class: 'loading-text' }, message),
    h('span', { class: 'loading-dots', 'aria-hidden': 'true' }, h('i', {}, '.'), h('i', {}, '.'), h('i', {}, '.')),
  );
}

export function errorState(message, retryFn) {
  const box = h('div', { class: 'error-box' }, h('span', {}, message || 'Request failed.'));
  if (typeof retryFn === 'function') {
    box.appendChild(h('button', { class: 'btn btn-secondary btn-small', type: 'button', onClick: retryFn }, 'Retry'));
  }
  return box;
}

export function card(title, body, opts = {}) {
  const head = h('div', { class: 'card-header' },
    h('div', {},
      h('div', { class: 'card-title' }, title),
      opts.subtitle ? h('div', { class: 'card-subtitle' }, opts.subtitle) : null,
    ),
    opts.actions ? h('div', { class: 'page-actions' }, opts.actions) : null,
  );
  return h('section', { class: `panel card ${opts.className || ''}`.trim() }, head, body);
}

export function selectEl(options, value, onChange, attrs = {}) {
  const sel = h('select', { ...attrs, onChange: onChange || undefined });
  for (const opt of options) {
    const valueStr = opt.value !== undefined ? String(opt.value) : String(opt);
    const label = opt.label !== undefined ? opt.label : opt;
    const disabled = opt.disabled ? true : false;
    sel.appendChild(h('option', { value: valueStr, disabled }, label));
  }
  sel.value = value !== undefined && value !== null ? String(value) : '';
  if (sel.selectedIndex < 0 && sel.options.length > 0) sel.selectedIndex = 0;
  return sel;
}

export function field(labelText, control, hint) {
  return h('div', { class: 'field' },
    h('label', {}, labelText),
    control,
    hint ? h('div', { class: 'hint' }, hint) : null,
  );
}

export function toast(message, kind = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const el = h('div', { class: `toast ${kind}` }, message);
  container.appendChild(el);
  setTimeout(() => { el.remove(); }, 4000);
}

export function openModal({ title, body, actions }) {
  const root = document.getElementById('modal-root');
  if (!root) return;
  const close = () => {
    root.replaceChildren();
    document.removeEventListener('keydown', onKey);
  };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const modal = h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title });
  modal.appendChild(h('div', { class: 'modal-title' }, title));
  const bodyNode = h('div', { class: 'modal-body' });
  if (typeof body === 'string') bodyNode.textContent = body;
  else if (body instanceof Node) bodyNode.appendChild(body);
  modal.appendChild(bodyNode);
  const actionsEl = h('div', { class: 'modal-actions' });
  const actionList = actions || [{ label: 'Close', class: 'btn-secondary', onClick: close }];
  for (const action of actionList) {
    actionsEl.appendChild(h('button', {
      class: `btn ${action.class || 'btn-secondary'}`,
      type: 'button',
      onClick: () => {
        if (action.onClick) action.onClick(close);
        else close();
      },
    }, action.label));
  }
  modal.appendChild(actionsEl);
  const scrim = h('div', {
    class: 'modal-scrim',
    onClick: (e) => { if (e.target === scrim) close(); },
  }, modal);
  root.replaceChildren(scrim);
  document.addEventListener('keydown', onKey);
  return close;
}

export function confirmModal(title, message, confirmLabel, onConfirm) {
  const close = openModal({
    title,
    body: message,
    actions: [
      { label: 'Cancel', class: 'btn-secondary', onClick: (closeFn) => closeFn() },
      {
        label: confirmLabel || 'Confirm',
        class: 'btn-danger',
        onClick: async (closeFn) => {
          closeFn();
          await onConfirm();
        },
      },
    ],
  });
  return close;
}

export async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to fallback
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

export function dataList(items, labelKey, valueKey) {
  const dl = h('dl', { class: 'meta-grid' });
  for (const item of items) {
    if (!item) continue;
    dl.appendChild(h('div', { class: 'meta-item' },
      h('div', { class: 'meta-label' }, item.label),
      h('div', { class: 'meta-value' }, item.value instanceof Node ? item.value : String(item.value ?? 'n/a')),
    ));
  }
  return dl;
}


// aiWarningBanner renders the mandatory notice about third-party/cloud AI data
// handling. Vulnera cannot control where data goes after it leaves the machine,
// so local models or user-owned gateways are the safe option for sensitive code.
// aiSetupWarning is shown when no usable AI model is configured, so users
// know scans will rely on built-in pattern engines only.
export function aiSetupWarning(aiMode) {
  if (aiMode && aiMode.ready) return h('div', { hidden: true });
  const configured = Boolean(aiMode && aiMode.available);
  const title = configured ? 'AI model is not reachable' : 'No AI model is configured';
  const lead = configured
    ? 'Your AI provider settings exist, but nothing answered on the configured address. '
    : 'No AI provider or local model is set up. ';
  return h('div', { class: 'ai-warning ai-setup-warning', role: 'note', 'aria-label': 'AI not configured' },
    h('div', { class: 'ai-warning-title' }, title),
    h('div', { class: 'ai-warning-body' },
      lead,
      'Scans will use only the built-in pattern engines, which can produce more false positives and weaker fix suggestions. ',
      'Connect a local model or add a provider API key in ',
      h('a', { href: '#/settings' }, 'Settings'),
      ' to enable AI review and remediation.',
    ),
  );
}

export function aiWarningBanner() {
  return h('div', { class: 'ai-warning', role: 'note', 'aria-label': 'AI data warning' },
    h('div', { class: 'ai-warning-title' }, 'AI data warning'),
    h('div', { class: 'ai-warning-body' },
      'Vulnera does not control where your codebase or findings go once they are sent to a cloud or third-party AI provider, or how that provider stores, logs, exposes or trains on them. Redaction lowers risk but is not a guarantee. If your code is sensitive or you cannot accept that exposure, use a local AI model (Ollama or a local OpenAI-compatible server) or your own self-hosted model or gateway instead.'),
  );
}

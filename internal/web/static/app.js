import {
  api, setUnauthorizedHandler, setRequestSignal, h, icon, clear, toast, loadingState, errorState,
  pageHeader, emptyState,
} from './common.js';
import {
  renderProjects, renderProjectDetail, renderNewScan, renderScans, renderScanDetail,
} from './pages-projects.js';
import { renderFindingListPage, renderFindingDetail } from './pages-findings.js';
import { renderChat, renderAnalysis } from './pages-ai.js';
import { renderOverview } from './pages-overview.js';
import { renderReports } from './pages-reports.js';
import { renderIntel } from './pages-intel.js';
import { renderBenchmark } from './pages-benchmark.js';
import { renderCICD } from './pages-cicd.js';
import { renderIntegrations } from './pages-integrations.js';
import { renderSettings, renderUsersPage } from './pages-settings.js';
import { renderAudit } from './pages-audit.js';
import { renderThreatModel } from './pages-threatmodel.js';

const NAV_SECTIONS = [
  {
    label: 'Core',
    items: [
      { key: 'overview', label: 'Overview', href: '#/overview', icon: 'overview' },
      { key: 'projects', label: 'Projects', href: '#/projects', icon: 'projects' },
    ],
  },
  {
    label: 'Engines',
    items: [
      { key: 'sast', label: 'SAST', href: '#/sast', icon: 'sast' },
      { key: 'dast', label: 'DAST', href: '#/dast', icon: 'dast' },
      { key: 'sca', label: 'SCA', href: '#/sca', icon: 'sca' },
      { key: 'api', label: 'API security', href: '#/api', icon: 'api' },
      { key: 'secrets', label: 'Secrets', href: '#/secrets', icon: 'secrets' },
      { key: 'infra', label: 'Infrastructure', href: '#/infra', icon: 'infra' },
      { key: 'vulnerabilities', label: 'Vulnerabilities', href: '#/vulnerabilities', icon: 'vulnerabilities' },
    ],
  },
  {
    label: 'Operations',
    items: [
      { key: 'scans', label: 'Scan history', href: '#/scans', icon: 'scans' },
      { key: 'chat', label: 'AI chat', href: '#/chat', icon: 'chat' },
      { key: 'analysis', label: 'AI analysis', href: '#/analysis', icon: 'analysis' },
      { key: 'intel', label: 'Threat intel', href: '#/intel', icon: 'intel' },
      { key: 'threatmodel', label: 'Threat modelling', href: '#/threat-model', icon: 'threatmodel' },
      { key: 'benchmark', label: 'Benchmark', href: '#/benchmark', icon: 'benchmark' },
      { key: 'reports', label: 'Reports', href: '#/reports', icon: 'reports' },
      { key: 'cicd', label: 'CI/CD', href: '#/ci-cd', icon: 'cicd' },
      { key: 'integrations', label: 'Integrations', href: '#/integrations', icon: 'integrations' },
    ],
  },
  {
    label: 'Administration',
    items: [
      { key: 'settings', label: 'Settings', href: '#/settings', icon: 'settings' },
      { key: 'audit', label: 'Audit', href: '#/audit', icon: 'audit', admin: true },
      { key: 'users', label: 'Users', href: '#/users', icon: 'users', admin: true },
    ],
  },
];

const bootView = document.getElementById('boot-view');
const loginView = document.getElementById('login-view');
const appView = document.getElementById('app-view');
const loginForm = document.getElementById('login-form');
const loginUsername = document.getElementById('login-username');
const loginPassword = document.getElementById('login-password');
const loginError = document.getElementById('login-error');
const loginSubmit = document.getElementById('login-submit');
const navEl = document.getElementById('nav');
const menuBtn = document.getElementById('menu-btn');
const drawerCloseBtn = document.getElementById('drawer-close');
const sidebarOverlay = document.getElementById('sidebar-overlay');
const pageContent = document.getElementById('page-content');
const topbarTitle = document.getElementById('topbar-title');
const userName = document.getElementById('user-name');
const userRole = document.getElementById('user-role');
const logoutBtn = document.getElementById('logout-btn');
const modalRoot = document.getElementById('modal-root');

const state = {
  user: null,
  gen: 0,
  cleanups: [],
  abortController: null,
};

function abortActiveRequests() {
  if (state.abortController) {
    try { state.abortController.abort(); } catch { /* ignore abort errors */ }
    state.abortController = null;
  }
  setRequestSignal(null);
}

function setTopbar(title) {
  if (topbarTitle) topbarTitle.textContent = title || '';
}

function cleanupCurrent() {
  const list = state.cleanups.splice(0);
  for (const fn of list) {
    try { fn(); } catch { /* ignore cleanup errors */ }
  }
}

function setDrawer(open) {
  if (!appView || !menuBtn) return;
  const isOpen = Boolean(open);
  appView.classList.toggle('nav-open', isOpen);
  document.body.classList.toggle('drawer-open', isOpen);
  menuBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
  menuBtn.setAttribute('aria-label', isOpen ? 'Close navigation' : 'Open navigation');
}

function initStaticIcons() {
  document.querySelectorAll('.icon-slot[data-icon]').forEach((slot) => {
    const name = slot.getAttribute('data-icon');
    if (name && slot.childElementCount === 0) slot.replaceChildren(icon(name));
  });
}

function renderNav(user) {
  if (!navEl) return;
  clear(navEl);
  const isAdmin = user && user.role === 'admin';
  for (const section of NAV_SECTIONS) {
    const items = section.items.filter((item) => !item.admin || isAdmin);
    if (items.length === 0) continue;
    navEl.appendChild(h('div', { class: 'nav-section-label' }, section.label));
    for (const item of items) {
      const link = h('a', {
        class: 'nav-link',
        href: item.href,
        'data-nav': item.key,
        onClick: () => setDrawer(false),
      },
        h('span', { class: 'icon-slot' }, icon(item.icon)),
        h('span', {}, item.label),
      );
      navEl.appendChild(link);
    }
  }
}

function updateActiveNav(key) {
  if (!navEl) return;
  for (const link of navEl.querySelectorAll('.nav-link')) {
    const active = Boolean(key) && link.dataset.nav === key;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
}

function navKeyForRoute(seg) {
  switch (seg) {
    case '':
    case 'overview': return 'overview';
    case 'projects': return 'projects';
    case 'new-scan': return 'scans';
    case 'scans': return 'scans';
    case 'sast': return 'sast';
    case 'dast': return 'dast';
    case 'sca': return 'sca';
    case 'api': return 'api';
    case 'secrets': return 'secrets';
    case 'infra': return 'infra';
    case 'vulnerabilities':
    case 'findings': return 'vulnerabilities';
    case 'chat': return 'chat';
    case 'analysis': return 'analysis';
    case 'intel': return 'intel';
    case 'threat-model': return 'threatmodel';
    case 'benchmark': return 'benchmark';
    case 'reports': return 'reports';
    case 'ci-cd': return 'cicd';
    case 'integrations': return 'integrations';
    case 'settings': return 'settings';
    case 'audit': return 'audit';
    case 'users': return 'users';
    default: return '';
  }
}

function navLabel(key) {
  for (const section of NAV_SECTIONS) {
    for (const item of section.items) {
      if (item.key === key) return item.label;
    }
  }
  return '';
}

function parseRoute() {
  const raw = (location.hash || '').replace(/^#/, '') || '/overview';
  const qIndex = raw.indexOf('?');
  const pathPart = qIndex >= 0 ? raw.slice(0, qIndex) : raw;
  const queryPart = qIndex >= 0 ? raw.slice(qIndex + 1) : '';
  const path = pathPart.startsWith('/') ? pathPart : `/${pathPart}`;
  let segs = [];
  try {
    segs = path.split('/').filter(Boolean).map((part) => decodeURIComponent(part));
  } catch {
    segs = [];
  }
  return { segs, params: new URLSearchParams(queryPart), path };
}

function renderNotFound(root, ctx) {
  ctx.setTitle('Page not found');
  ctx.setTopbarTitle('Page not found');
  root.replaceChildren(
    pageHeader('Page not found', `No page matches ${location.hash || 'this address'}.`, [
      h('a', { class: 'btn btn-primary', href: '#/overview' }, 'Go to overview'),
    ]),
    emptyState('Check the address or use the sidebar navigation.'),
  );
}

function renderForbidden(root, ctx, title) {
  ctx.setTitle(title);
  ctx.setTopbarTitle(title);
  root.replaceChildren(
    pageHeader(title, 'This page requires the admin role.', [
      h('a', { class: 'btn btn-secondary', href: '#/overview' }, 'Go to overview'),
    ]),
    emptyState('Your account does not have permission to view this page.'),
  );
}

async function route() {
  if (!state.user) return;
  cleanupCurrent();
  abortActiveRequests();
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  state.abortController = controller;
  setRequestSignal(controller ? controller.signal : null);
  const gen = ++state.gen;
  const parsed = parseRoute();
  const seg = parsed.segs[0] || '';
  const id = parsed.segs[1] || '';
  const activeKey = navKeyForRoute(seg);
  updateActiveNav(activeKey);
  setTopbar(navLabel(activeKey));
  if (modalRoot) modalRoot.replaceChildren();

  const ctx = {
    user: state.user,
    params: parsed.params,
    setTitle(title) {
      document.title = title ? `${title} - Vulnera` : 'Vulnera';
      setTopbar(title);
    },
    setTopbarTitle(title) {
      setTopbar(title);
    },
    canWrite() {
      return Boolean(state.user && (state.user.role === 'admin' || state.user.role === 'analyst'));
    },
    isAdmin() {
      return Boolean(state.user && state.user.role === 'admin');
    },
    alive() {
      return gen === state.gen;
    },
    onCleanup(fn) {
      if (typeof fn !== 'function') return;
      if (gen === state.gen) state.cleanups.push(fn);
      else {
        try { fn(); } catch { /* ignore */ }
      }
    },
    refresh() {
      if (gen === state.gen) route();
    },
  };

  pageContent.replaceChildren(loadingState('Loading.'));
  let result;
  try {
    switch (seg) {
      case '':
      case 'overview':
        result = renderOverview(pageContent, ctx);
        break;
      case 'projects':
        result = id ? renderProjectDetail(pageContent, ctx, id) : renderProjects(pageContent, ctx);
        break;
      case 'new-scan':
        result = renderNewScan(pageContent, ctx);
        break;
      case 'scans':
        result = id ? renderScanDetail(pageContent, ctx, id) : renderScans(pageContent, ctx);
        break;
      case 'sast':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'SAST',
          engine: 'sast',
          description: 'Static application security findings from source scans.',
        });
        break;
      case 'dast':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'DAST',
          engine: 'dast',
          description: 'Dynamic application security findings from target scans.',
        });
        break;
      case 'sca':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'SCA',
          engine: 'sca',
          description: 'Software composition findings for vulnerable, malicious, and outdated dependencies.',
        });
        break;
      case 'api':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'API security',
          engine: 'api',
          description: 'API security findings from OpenAPI and endpoint checks.',
        });
        break;
      case 'secrets':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'Secrets',
          engine: 'secrets',
          description: 'Hardcoded secret and credential findings.',
        });
        break;
      case 'infra':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'Infrastructure',
          engine: 'iac',
          description: 'Infrastructure as code findings for Docker, Kubernetes, Terraform, and workflows.',
        });
        break;
      case 'vulnerabilities':
        result = renderFindingListPage(pageContent, ctx, {
          title: 'Vulnerabilities',
          engine: '',
          description: 'All findings across projects with filters, bulk triage, and workflow status.',
        });
        break;
      case 'findings':
        if (id) result = renderFindingDetail(pageContent, ctx, id);
        else result = Promise.resolve(renderNotFound(pageContent, ctx));
        break;
      case 'chat':
        result = renderChat(pageContent, ctx, id || null);
        break;
      case 'analysis':
        result = renderAnalysis(pageContent, ctx);
        break;
      case 'reports':
        result = renderReports(pageContent, ctx);
        break;
      case 'intel':
        result = renderIntel(pageContent, ctx);
        break;
      case 'threat-model':
        result = renderThreatModel(pageContent, ctx);
        break;
      case 'benchmark':
        result = renderBenchmark(pageContent, ctx);
        break;
      case 'ci-cd':
        result = renderCICD(pageContent, ctx);
        break;
      case 'integrations':
        result = renderIntegrations(pageContent, ctx);
        break;
      case 'settings':
        result = renderSettings(pageContent, ctx);
        break;
      case 'audit':
        result = ctx.isAdmin() ? renderAudit(pageContent, ctx) : Promise.resolve(renderForbidden(pageContent, ctx, 'Audit'));
        break;
      case 'users':
        result = ctx.isAdmin() ? renderUsersPage(pageContent, ctx) : Promise.resolve(renderForbidden(pageContent, ctx, 'Users'));
        break;
      default:
        result = Promise.resolve(renderNotFound(pageContent, ctx));
    }
    await result;
  } catch (err) {
    if (!ctx.alive()) return;
    pageContent.replaceChildren(errorState(err && err.message ? err.message : 'Could not load this page.', () => route()));
  }
}

function hideBoot() {
  if (bootView) bootView.hidden = true;
}

function showLogin(message) {
  hideBoot();
  if (appView) appView.hidden = true;
  if (loginView) loginView.hidden = false;
  if (loginForm) loginForm.reset();
  if (loginSubmit) loginSubmit.disabled = false;
  if (loginError) {
    if (message) {
      loginError.textContent = message;
      loginError.hidden = false;
    } else {
      loginError.textContent = '';
      loginError.hidden = true;
    }
  }
  document.title = 'Vulnera';
  setDrawer(false);
  if (loginUsername) {
    setTimeout(() => { try { loginUsername.focus(); } catch { /* ignore */ } }, 0);
  }
}

function showApp(user) {
  state.user = user;
  hideBoot();
  if (loginView) loginView.hidden = true;
  if (appView) appView.hidden = false;
  if (userName) userName.textContent = user.display_name || user.username || '';
  if (userRole) userRole.textContent = user.role || '';
  renderNav(user);
  if (!location.hash || location.hash === '#') {
    history.replaceState(null, '', '#/overview');
  }
  route();
}

function handleUnauthorized() {
  if (!state.user) {
    showLogin();
    return;
  }
  state.gen++;
  cleanupCurrent();
  abortActiveRequests();
  state.user = null;
  if (pageContent) clear(pageContent);
  if (modalRoot) clear(modalRoot);
  showLogin('Session expired. Sign in again.');
}

async function onLoginSubmit(event) {
  event.preventDefault();
  if (!loginForm || !loginUsername || !loginPassword) return;
  const username = loginUsername.value.trim();
  const password = loginPassword.value;
  if (!username || !password) {
    if (loginError) {
      loginError.textContent = 'Username and password are required.';
      loginError.hidden = false;
    }
    return;
  }
  if (loginError) loginError.hidden = true;
  if (loginSubmit) loginSubmit.disabled = true;
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: { username, password },
      allow401: true,
    });
    if (data && data.user) {
      showApp(data.user);
      toast('Signed in.', 'success');
    } else {
      if (loginError) {
        loginError.textContent = 'Sign in failed.';
        loginError.hidden = false;
      }
    }
  } catch (err) {
    if (loginError) {
      loginError.textContent = err.message || 'Sign in failed.';
      loginError.hidden = false;
    }
  } finally {
    if (loginSubmit) loginSubmit.disabled = false;
  }
}

async function onLogout() {
  if (logoutBtn) logoutBtn.disabled = true;
  try {
    await api('/api/auth/logout', { method: 'POST' });
  } catch {
    // The local session view still resets if the request fails.
  }
  state.gen++;
  cleanupCurrent();
  abortActiveRequests();
  state.user = null;
  if (pageContent) clear(pageContent);
  if (modalRoot) clear(modalRoot);
  if (logoutBtn) logoutBtn.disabled = false;
  showLogin();
}

async function bootstrap() {
  setUnauthorizedHandler(handleUnauthorized);
  if (loginForm) loginForm.addEventListener('submit', onLoginSubmit);
  if (logoutBtn) logoutBtn.addEventListener('click', onLogout);
  if (menuBtn) menuBtn.addEventListener('click', () => setDrawer(!appView.classList.contains('nav-open')));
  if (sidebarOverlay) sidebarOverlay.addEventListener('click', () => setDrawer(false));
  if (drawerCloseBtn) drawerCloseBtn.addEventListener('click', () => setDrawer(false));
  initStaticIcons();
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') setDrawer(false);
  });
  // Charts are sized from the viewport breakpoint, so re-render when the
  // width crosses into or out of the phone layout.
  let lastNarrow = window.innerWidth < 640;
  let resizeTimer = null;
  window.addEventListener('resize', () => {
    const narrow = window.innerWidth < 640;
    if (window.innerWidth >= 1024) setDrawer(false);
    if (narrow !== lastNarrow) {
      lastNarrow = narrow;
      if (state.user) {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(() => { route(); }, 150);
      }
    }
  });
  window.addEventListener('hashchange', () => {
    setDrawer(false);
    if (state.user) route();
  });
  try {
    const data = await api('/api/auth/me', { allow401: true });
    if (data && data.user) {
      showApp(data.user);
    } else {
      showLogin();
    }
  } catch (err) {
    if (err && err.status === 401) showLogin();
    else showLogin(err && err.message ? err.message : 'Could not reach the Vulnera server.');
  }
}

bootstrap();

import { api, state, errText, setUnauthorizedHandler } from './api.js';
import { h, clear, toast, toggleTheme, badge, closeAllModals, $id } from './ui.js';
import { views } from './views.js';

const app = $id('app');
const viewRoot = $id('view');
const sidebar = $id('sidebar');
const drawerBackdrop = $id('drawerBackdrop');

let menuData = null;
let currentRoute = '';
let viewToken = 0;
let timers = [];
let cleanups = [];
let pollCallbacks = [];
let chromeTimer = null;
let currentStatus = null;

function redirectLogin() {
  closeAllModals();
  document.body.style.visibility = 'hidden';
  const next = encodeURIComponent(location.pathname + location.hash);
  location.replace('/login?next=' + next);
}

function destroyView() {
  for (const t of timers) clearInterval(t);
  timers = [];
  for (const fn of cleanups) { try { fn(); } catch (e) { /* ignore */ } }
  cleanups = [];
  pollCallbacks = [];
  viewToken++;
  clear(viewRoot);
  clearAllModals();
}
function clearAllModals() { closeAllModals(); }

setUnauthorizedHandler(() => { clear(app); redirectLogin(); });

function closeDrawer() { sidebar.classList.remove('open'); drawerBackdrop.classList.remove('open'); }

function buildMenu() {
  if (!menuData) return;
  clear(sidebar);
  const tree = menuData.tree || [];
  const hidden = new Set(menuData.hidden || []);
  const order = menuData.order || {};
  const sortNodes = (nodes, parent) => {
    const ord = order[parent] || [];
    return [...nodes].sort((a, b) => {
      const ia = ord.indexOf(a.id), ib = ord.indexOf(b.id);
      return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib);
    });
  };
  const activeRoute = () => {
    const r = (location.hash || '').replace(/^#/, '');
    return r || menuData.home || '/overview';
  };
  const renderNode = (node) => {
    if (hidden.has(node.id)) return null;
    if (node.type === 'page') {
      const href = `#${node.id}`;
      const a = h('a', { class: 'nav-item' + (activeRoute() === node.id ? ' active' : ''), href }, node.label);
      return a;
    }
    const kids = sortNodes(node.children || [], node.id).map(renderNode).filter(Boolean);
    if (!kids.length) return null;
    return h('div', null,
      h('div', { class: 'group-title' }, node.label),
      h('div', { class: 'nav-children' }, kids));
  };
  let first = true;
  for (const node of sortNodes(tree, '/')) {
    if (node.type === 'page') {
      const a = renderNode(node);
      if (a) { sidebar.append(a); first = false; }
    } else {
      const group = renderNode(node);
      if (group) { if (!first) sidebar.append(h('div', { style: 'height:6px' })); sidebar.append(group); first = false; }
    }
  }
}

function updateActiveNav() {
  const r = currentRoute;
  sidebar.querySelectorAll('.nav-item').forEach(el => {
    el.classList.toggle('active', el.getAttribute('href') === '#' + r);
  });
}

function updateChips(status) {
  const wifi = status && status.wifi ? status.wifi : null;
  const tun = status && status.tunnel ? status.tunnel : null;
  const chipWifi = $id('chipWifi');
  const chipTun = $id('chipTunnel');
  if (wifi) {
    chipWifi.textContent = wifi.staState === 'online' ? `Wi-Fi: ${wifi.ip || '在线'}` : `Wi-Fi: ${wifi.staState}`;
    chipWifi.className = 'badge ' + (wifi.staState === 'online' ? 'ok' : (wifi.staState === 'backoff' ? 'warn' : ''));
  } else {
    chipWifi.textContent = 'Wi-Fi 未知'; chipWifi.className = 'badge';
  }
  if (tun) {
    chipTun.textContent = `穿透: ${tun.state}${tun.networkReviewRequired ? '（需复核）' : ''}`;
    chipTun.className = 'badge ' + (tun.state === 'online' ? 'ok' : (tun.state === 'wait_review' ? 'warn' : ''));
  } else {
    chipTun.textContent = '穿透 未知'; chipTun.className = 'badge';
  }
  const devName = status && status.deviceName ? status.deviceName : 'YeeBox';
  $id('deviceName').textContent = devName;
}

function findMenuLabel(route) {
  if (!menuData || !Array.isArray(menuData.tree)) return '';
  const walk = (nodes) => {
    for (const node of nodes || []) {
      if (!node) continue;
      if (node.type === 'page' && node.id === route) return node.label || '';
      if (node.children) {
        const label = walk(node.children);
        if (label) return label;
      }
    }
    return '';
  };
  return walk(menuData.tree);
}

function updateTitle() {
  const label = findMenuLabel(currentRoute) || '管理后台';
  document.title = `${label} - YeeBox`;
}

async function refreshChrome() {
  const r = await api('GET', '/system/status');
  if (!r.ok) {
    if (r.status === 401) { redirectLogin(); return; }
    return null;
  }
  currentStatus = r.data;
  updateChips(currentStatus);
  const secure = currentStatus.config || {};
  return currentStatus;
}

async function refreshMenu() {
  const r = await api('GET', '/system/menu');
  if (!r.ok) return;
  menuData = r.data;
  buildMenu();
  updateTitle();
}

const ctx = {
  root: viewRoot,
  get status() { return currentStatus; },
  get menu() { return menuData; },
  navigate(hash) { if (location.hash === hash) renderCurrent(); else location.hash = hash; },
  every(ms, fn) {
    pollCallbacks.push(fn);
    const id = setInterval(() => { if (!document.hidden) fn(); }, ms);
    timers.push(id);
  },
  cleanup(fn) { cleanups.push(fn); },
  refreshChrome,
  refreshMenu,
  reload() { renderCurrent(); },
};

const ROUTES = Object.keys(views);

function routeFromHash() {
  const raw = (location.hash || '').replace(/^#/, '');
  if (!raw || raw === '/') return menuData ? (menuData.home || '/overview') : '/overview';
  return raw;
}

async function renderCurrent(force = false) {
  const route = routeFromHash();
  if (!ROUTES.includes(route)) {
    toast('页面不存在', 'bad');
    ctx.navigate('#' + (menuData ? menuData.home : '/overview'));
    return;
  }
  if (!force && route === currentRoute && viewRoot.childElementCount > 0 && false) return;
  destroyView();
  currentRoute = route;
  updateActiveNav();
  updateTitle();
  clear(viewRoot);
  const token = ++viewToken;
  try {
    await views[route](ctx);
  } catch (e) {
    if (token === viewToken) {
      clear(viewRoot);
      viewRoot.append(h('div', { class: 'card' }, h('div', { class: 'banner bad' }, '页面渲染失败：' + (e && e.message ? e.message : String(e)))));
    }
  }
  if (token === viewToken) {
    window.scrollTo(0, 0);
    closeDrawer();
    // refresh chrome with latest menu home if needed
    if (menuData && !menuData.home) refreshMenu();
  }
}

async function handleHash() {
  await refreshChrome();
  await renderCurrent();
}

window.addEventListener('hashchange', () => {
  if (!state.authenticated) return;
  handleHash();
});

$id('themeBtn').addEventListener('click', toggleTheme);
$id('drawerBtn').addEventListener('click', () => {
  sidebar.classList.toggle('open');
  drawerBackdrop.classList.toggle('open');
});
drawerBackdrop.addEventListener('click', closeDrawer);
$id('accountMenu').addEventListener('change', async (ev) => {
  const v = ev.target.value;
  ev.target.value = 'admin';
  if (v === 'password') { location.hash = '#/system/account'; }
  else if (v === 'logout') {
    await api('POST', '/auth/logout', { body: {}, csrf: true });
    clear(app);
    location.replace('/login');
  }
});

document.addEventListener('visibilitychange', async () => {
  if (document.hidden || !state.authenticated) return;
  const r = await api('GET', '/auth/status', { handleUnauthorized: false });
  if (!r.ok || !r.data || !r.data.authenticated) { clear(app); redirectLogin(); return; }
  state.csrfToken = r.data.csrfToken;
  state.defaultPasswordInUse = !!r.data.defaultPasswordInUse;
  for (const fn of pollCallbacks) { try { fn(); } catch (e) { /* ignore */ } }
  refreshChrome();
});

async function checkSessionAndStart() {
  const r = await api('GET', '/auth/status', { handleUnauthorized: false });
  if (!r.ok || !r.data || !r.data.authenticated) {
    redirectLogin();
    return false;
  }
  state.authenticated = true;
  state.csrfToken = r.data.csrfToken;
  state.username = r.data.username;
  state.defaultPasswordInUse = !!r.data.defaultPasswordInUse;
  if (r.data.accountRecoveryRequired) {
    toast('账户记录异常，需要本地恢复', 'bad');
  }
  return true;
}

async function boot() {
  if (!(await checkSessionAndStart())) return;
  await refreshChrome();
  await refreshMenu();
  app.classList.remove('hidden');
  document.body.style.visibility = 'visible';
  const raw = (location.hash || '').replace(/^#/, '');
  if (!raw || raw === '/') {
    const home = (menuData && menuData.home) || '/overview';
    history.replaceState(null, '', '/admin#' + home);
  }
  await renderCurrent();
  chromeTimer = setInterval(() => {
    if (!document.hidden) refreshChrome();
  }, 5000);
}

window.addEventListener('pageshow', async (ev) => {
  if (!ev.persisted) return;
  // Hide old content before re-validating restored page from history.
  app.classList.add('hidden');
  if (!(await checkSessionAndStart())) return;
  await refreshChrome();
  await refreshMenu();
  app.classList.remove('hidden');
  await renderCurrent(true);
});

boot().catch(() => redirectLogin());

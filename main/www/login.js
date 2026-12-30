import { api, state, errText } from './api.js';

const form = document.getElementById('loginForm');
const msg = document.getElementById('msg');
const pass = document.getElementById('password');
const user = document.getElementById('username');
const btn = document.getElementById('loginBtn');
const showPw = document.getElementById('showPw');
const setupLink = document.getElementById('setupLink');
const themeBtn = document.getElementById('themeBtn');

function setTheme(t) { document.documentElement.dataset.theme = t; try { localStorage.setItem('yeebox-theme', t); } catch (e) {} }
themeBtn.addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'));
showPw.addEventListener('click', () => {
  const isPw = pass.type === 'password';
  pass.type = isPw ? 'text' : 'password';
  showPw.textContent = isPw ? '隐藏' : '显示';
});

function safeNext() {
  const params = new URLSearchParams(location.search);
  const next = params.get('next') || '';
  if (/^\/admin#\/(overview|wifi\/connection|wifi\/hotspot|tunnel\/server|tunnel\/rules|tunnel\/sessions|tools\/wifi|tools\/diagnostics|tools\/tasks|system\/device|system\/settings|system\/menu|system\/account|system\/logs|system\/ota|system\/maintenance)$/.test(next)) return next;
  return '/admin';
}

function showError(text) { msg.textContent = text; msg.classList.remove('hidden'); }
function clearError() { msg.textContent = ''; msg.classList.add('hidden'); }

let rateTimer = null;
function startRateCountdown(sec) {
  clearInterval(rateTimer);
  let left = Math.max(1, Number(sec) || 60);
  btn.disabled = true;
  const tick = () => {
    if (left <= 0) { clearInterval(rateTimer); btn.disabled = false; btn.textContent = '登录'; clearError(); return; }
    btn.textContent = `请稍候 ${left}s`;
    left--;
  };
  tick();
  rateTimer = setInterval(tick, 1000);
}

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  clearError();
  btn.disabled = true;
  btn.textContent = '登录中，请稍候…';
  const r = await api('POST', '/auth/login', {
    body: { username: user.value.trim(), password: pass.value },
    handleUnauthorized: false,
  });
  pass.value = '';
  if (r.ok && r.data && r.data.authenticated) {
    state.csrfToken = r.data.csrfToken;
    state.authenticated = true;
    location.replace(safeNext());
    return;
  }
  btn.disabled = false;
  btn.textContent = '登录';
  if (r.status === 429) {
    const ra = parseInt(r.headers.get('Retry-After') || '60', 10);
    showError('尝试过于频繁，请稍后再试。');
    startRateCountdown(ra);
  } else if (r.status === 401) {
    showError('账户或密码错误');
  } else if (r.networkError) {
    showError('登录请求超时或连接中断，请确认与设备在同一网络后重试');
  } else {
    showError(errText(r));
  }
});

// Show "免登录配置 Wi-Fi" only when reachable from the SoftAP side.
(async () => {
  try {
    const r = await fetch('/api/v1/provision/status', { credentials: 'same-origin' });
    if (r.ok) setupLink.classList.remove('hidden');
  } catch (e) { /* ignore */ }
  try {
    const r = await api('GET', '/auth/status', { handleUnauthorized: false });
    if (r.ok && r.data && r.data.authenticated) location.replace(safeNext());
  } catch (e) { /* ignore */ }
})();

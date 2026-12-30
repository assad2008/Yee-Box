export const state = {
  csrfToken: '',
  username: '',
  defaultPasswordInUse: false,
  revision: 0,
  authenticated: false,
};

let unauthorizedHandler = null;
export function setUnauthorizedHandler(fn) { unauthorizedHandler = fn; }

export async function api(method, path, opts = {}) {
  const headers = { Accept: 'application/json' };
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (opts.csrf) headers['X-CSRF-Token'] = state.csrfToken;
  if (opts.ifMatch !== undefined && opts.ifMatch !== null) headers['If-Match'] = `"${opts.ifMatch}"`;
  if (opts.confirm) headers['X-Confirm-Token'] = opts.confirm;
  if (opts.token) headers['X-Provision-Token'] = opts.token;
  if (opts.headers) Object.assign(headers, opts.headers);
  let res;
  try {
    res = await fetch('/api/v1' + path, {
      method,
      headers,
      credentials: 'same-origin',
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal,
    });
  } catch (e) {
    return { ok: false, status: 0, data: null, error: { code: 'NETWORK_ERROR', message: '网络请求失败' }, networkError: true };
  }
  let json = null;
  try { json = await res.json(); } catch (e) { /* ignore */ }
  if (json && typeof json.revision === 'number') state.revision = json.revision;
  if (res.status === 401 && opts.handleUnauthorized !== false && unauthorizedHandler) unauthorizedHandler();
  return {
    ok: res.ok,
    status: res.status,
    data: json ? json.data : null,
    error: json ? json.error : null,
    revision: json ? json.revision : state.revision,
    requestId: json ? json.requestId : null,
    headers: res.headers,
    raw: json,
  };
}

export function errText(r) {
  if (!r) return '操作失败';
  if (r.networkError) return '网络连接失败，请检查与设备的连接';
  if (r.error && r.error.message) return r.error.message + (r.error.code ? ` (${r.error.code})` : '');
  return `请求失败 (HTTP ${r.status})`;
}

export function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

export function pollJob(jobId, { interval = 1000, timeout = 60000, onUpdate, signal } = {}) {
  let stopped = false;
  return new Promise(async (resolve) => {
    const start = Date.now();
    while (!stopped && Date.now() - start < timeout) {
      if (signal && signal.aborted) { stopped = true; break; }
      const r = await api('GET', `/jobs/${encodeURIComponent(jobId)}`, { handleUnauthorized: false });
      if (r.ok && r.data) {
        if (onUpdate) onUpdate(r.data);
        if (['succeeded', 'failed', 'canceled'].includes(r.data.state)) { resolve(r.data); return; }
      } else if (r.status === 404) {
        resolve({ state: 'missing', error: { code: 'JOB_GONE', message: '作业已失效' } });
        return;
      }
      await sleep(interval);
    }
    resolve(null);
  });
}

export function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text).then(() => true).catch(() => fallbackCopy(text));
  }
  return Promise.resolve(fallbackCopy(text));
}
function fallbackCopy(text) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy');
    document.body.removeChild(ta); return ok;
  } catch (e) { return false; }
}

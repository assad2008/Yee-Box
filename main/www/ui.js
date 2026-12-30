import { api, state, errText } from './api.js';

export function h(tag, props, ...children) {
  const e = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k === 'html') e.innerHTML = v; // only used with static trusted strings
      else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'style' && typeof v === 'object') Object.assign(e.style, v);
      else if (k === 'value') e.value = v;
      else if (k === 'checked') e.checked = !!v;
      else if (k === 'disabled') e.disabled = !!v;
      else if (v === true) e.setAttribute(k, '');
      else e.setAttribute(k, v);
    }
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

export function clear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }
export function $(sel, root = document) { return root.querySelector(sel); }
export function $id(id) { return document.getElementById(id); }

export function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem('yeebox-theme', theme); } catch (e) { /* ignore */ }
}
export function toggleTheme() {
  applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
}

export function toast(msg, type = '') {
  const root = document.getElementById('toastRoot');
  if (!root) return;
  const t = h('div', { class: `toast ${type}` }, msg);
  root.append(t);
  setTimeout(() => t.remove(), 4200);
}

export function fmtTime(v) {
  if (!v) return '—';
  const d = new Date(v);
  if (isNaN(d.getTime())) return String(v);
  return d.toLocaleString();
}
export function fmtDuration(ms) {
  if (ms === null || ms === undefined || isNaN(ms)) return '—';
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${ms} ms`;
  const d = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
  return (d ? `${d}天 ` : '') + (hh ? `${hh}时 ` : '') + (mm ? `${mm}分 ` : '') + `${ss}秒`;
}
export function fmtBytes(v) {
  let n = Number(v || 0);
  if (!isFinite(n)) return String(v);
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i === 0 ? 0 : n >= 100 ? 0 : 1)} ${units[i]}`;
}
export function fmtUptime(ms) { return fmtDuration(Math.round(ms || 0)); }

export function pageHead(title, subtitle, ...actions) {
  const acts = actions.flat(Infinity).filter(Boolean);
  return h('div', { class: 'page-head' },
    h('div', { class: 'page-head-text' },
      h('h1', { class: 'page-title' }, title),
      subtitle ? h('div', { class: 'page-sub' }, subtitle) : null),
    acts.length ? h('div', { class: 'page-actions' }, acts) : null);
}

export function cardHead(title, right, subtitle) {
  return h('div', { class: 'card-head' },
    h('div', null,
      h('div', { class: 'card-head-title' }, typeof title === 'string' ? h('h2', null, title) : title),
      subtitle ? h('div', { class: 'card-head-sub' }, subtitle) : null),
    right ? h('div', { class: 'row' }, right) : null);
}

export function statCard(label, value, { sub, badgeEl, tone = '', extra } = {}) {
  return h('div', { class: `stat-card${tone ? ' tone-' + tone : ''}` },
    h('div', { class: 'stat-top' },
      h('span', { class: 'stat-label' }, label),
      badgeEl || null),
    h('div', { class: 'stat-val' }, value === null || value === undefined ? '—' : value),
    sub ? h('div', { class: 'stat-sub' }, sub) : null,
    extra || null);
}

export function meterBar(pct, cls = '') {
  const w = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  return h('div', { class: `meter${cls ? ' ' + cls : ''}` }, h('i', { style: `width:${w}%` }));
}

export function signalBar(rssi) {
  if (rssi === null || rssi === undefined || isNaN(rssi)) return null;
  const w = Math.max(8, Math.min(96, Math.round(((Number(rssi) + 95) * 100) / 55)));
  return h('span', { class: 'sig', style: `--w:${w}%`, title: `${rssi} dBm` });
}

export function emptyState(text) {
  return h('div', { class: 'empty-state' }, text);
}

export function kvList(pairs) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of pairs) {
    if (v === undefined) continue;
    dl.append(h('dt', null, k), h('dd', null, v === null ? '—' : (v instanceof Node ? v : String(v))));
  }
  return dl;
}

export function kvGrid(pairs) {
  const wrap = h('div', { class: 'kv-grid' });
  for (const [k, v] of pairs) {
    if (v === undefined) continue;
    wrap.append(h('div', { class: 'kv-item' },
      h('div', { class: 'kv-item-k' }, k),
      h('div', { class: 'kv-item-v' }, v === null ? '—' : (v instanceof Node ? v : String(v)))));
  }
  return wrap;
}

export function badge(text, cls = '') { return h('span', { class: `badge ${cls}` }, text); }

export function openModal({ title, content, actions = [], wide = false, onClose }) {
  const root = document.getElementById('modalRoot');
  const close = () => { backdrop.remove(); if (onClose) onClose(); };
  const body = h('div', { class: 'modal-body' }, content);
  const foot = h('div', { class: 'modal-actions' });
  for (const a of actions) {
    const btn = h('button', { type: a.type || 'button', class: a.class || '', disabled: !!a.disabled, onClick: async () => {
      if (a.onClick) {
        const r = await a.onClick(close, body);
        if (r === false) return;
      }
      if (a.close !== false) close();
    } }, a.label);
    foot.append(btn);
    if (a.ref) a.ref(btn, body);
  }
  const modal = h('div', { class: `modal ${wide ? 'wide' : ''}` },
    h('div', { class: 'modal-head' },
      h('h2', null, title),
      h('button', { type: 'button', class: 'ghost sm', onClick: close, 'aria-label': '关闭' }, '✕')),
    body, foot);
  const backdrop = h('div', { class: 'modal-backdrop', onClick: (ev) => { if (ev.target === backdrop) close(); } }, modal);
  root.append(backdrop);
  return { close, backdrop, body };
}

export function closeAllModals() { const root = document.getElementById('modalRoot'); if (root) clear(root); }

export async function requestPasswordConfirm(action, message, title = '管理员确认') {
  return new Promise((resolve, reject) => {
    const input = h('input', { type: 'password', autocomplete: 'current-password', placeholder: '请输入当前管理员密码' });
    const err = h('div', { class: 'field-error' });
    let done = false;
    const modal = openModal({
      title,
      content: h('div', null,
        h('div', { class: 'banner warn', style: 'margin-top:0' }, message || '该操作需要二次确认，请输入管理员密码。'),
        h('label', null, '管理员密码'), input, err,
        h('div', { class: 'small muted', style: 'margin-top:6px' }, '确认票据 60 秒内有效，仅可用于本次操作。')),
      actions: [
        { label: '取消', onClick: (close) => { done = true; close(); reject(new Error('已取消')); } },
        { label: '确认', class: 'primary', onClick: async (close) => {
            err.textContent = '';
            const r = await api('POST', '/auth/confirm', { body: { password: input.value, action }, csrf: true });
            input.value = '';
            if (!r.ok) { err.textContent = errText(r); return false; }
            done = true;
            close();
            resolve({ token: r.data.confirmToken, revision: r.data.revision });
          } },
      ],
      onClose: () => { if (!done) reject(new Error('已取消')); },
    });
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        const confirmBtn = modal.backdrop.querySelector('.modal-actions button.primary');
        if (confirmBtn) confirmBtn.click();
      }
    });
    setTimeout(() => input.focus(), 30);
  });
}

export function fieldRow(label, input, hint) {
  const wrap = h('div', null, h('label', null, label), input, hint ? h('div', { class: 'small muted' }, hint) : null,
    h('div', { class: 'field-error' }));
  return wrap;
}
export function setFieldError(input, msg) {
  const wrap = input.closest('div');
  const e = wrap ? wrap.querySelector('.field-error') : null;
  if (e) e.textContent = msg || '';
  if (msg) input.setAttribute('aria-invalid', 'true'); else input.removeAttribute('aria-invalid');
}
export { api, state, errText };

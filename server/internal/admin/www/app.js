'use strict';
(function () {
  // ---------------------------------------------------------------------------
  // Menu, constants and state
  // ---------------------------------------------------------------------------
  const MENU = [
    { id: 'overview', title: '工作台', icon: '▦', items: [{ path: '/overview', label: '总览' }] },
    { id: 'devices', title: '设备管理', icon: '▣', items: [
      { path: '/devices', label: '设备列表' }, { path: '/groups', label: '设备组' }, { path: '/templates', label: '策略模板' },
    ] },
    { id: 'entries', title: '穿透管理', icon: '⇄', items: [
      { path: '/entries', label: '公网入口' }, { path: '/rules', label: '规则实况' }, { path: '/ports', label: '端口资源' },
    ] },
    { id: 'access', title: '访问控制', icon: '⛨', items: [
      { path: '/access', label: '来源策略' }, { path: '/blocks', label: '临时封禁' },
    ] },
    { id: 'sessions', title: '连接与流量', icon: '◉', items: [
      { path: '/sessions', label: '实时会话' }, { path: '/history', label: '历史连接' },
      { path: '/traffic', label: '流量分析' }, { path: '/limits', label: '容量与限速' },
    ] },
    { id: 'ops', title: '运维中心', icon: '⚙', items: [
      { path: '/events', label: '事件' }, { path: '/diagnostics', label: '故障诊断' },
      { path: '/alerts', label: '告警中心' }, { path: '/notifications', label: '通知策略' },
      { path: '/maintenance', label: '维护窗口' }, { path: '/operations', label: '操作任务' },
    ] },
    { id: 'system', title: '系统管理', icon: '▤', items: [
      { path: '/node', label: '节点设置' }, { path: '/certificates', label: '证书' },
      { path: '/changes', label: '变更历史' }, { path: '/backups', label: '备份恢复' },
      { path: '/accounts', label: '账户权限' }, { path: '/audit', label: '审计日志' },
    ] },
    { id: 'me', title: '个人中心', icon: '◌', items: [
      { path: '/me', label: '账户安全' }, { path: '/preferences', label: '显示偏好' },
    ] },
  ];
  const ROLE_NAMES = { system_admin: '系统管理员', device_admin: '设备管理员', operator: '运维员', viewer: '观察员', auditor: '审计员' };
  const CHANGE_TYPE_LABELS = {
    'device.create': '登记设备', 'device.update': '修改设备授权', 'device.enable': '启用设备', 'device.disable': '停用设备',
    'device.retire': '退役设备', 'device.renew': '续期设备', 'device.move': '移交设备', 'device.credentials.add': '添加备用凭据',
    'device.credentials.remove': '撤销凭据槽位', 'device.credentials.issue': '重新签发设备令牌', 'device.token.issue': '重新签发设备令牌', 'device.credentials.reissue': '重新签发设备令牌', 'device.token.reissue': '重新签发设备令牌', 'device.reissue': '更换硬件并重新签发', 'device.unbind': '解除设备绑定并重签', 'domain.pause': '暂停域名规则', 'domain.resume': '恢复域名规则', 'entry.create': '新建公网入口', 'entry.update': '修改公网入口',
    'entry.pause': '暂停入口接入', 'entry.resume': '恢复入口接入', 'entry.delete': '释放公网入口',
    'group.create': '新建设备组', 'group.update': '修改设备组', 'group.delete': '删除设备组',
    'template.create': '新建策略模板', 'template.update': '修改策略模板', 'template.delete': '删除策略模板', 'template.apply': '应用策略模板',
    'pool.create': '新建端口池', 'pool.update': '修改端口池', 'pool.delete': '删除端口池',
    'accessSet.create': '新建来源集合', 'accessSet.update': '修改来源集合', 'accessSet.delete': '删除来源集合',
    'block.create': '新增来源封禁', 'block.delete': '解除来源封禁', 'maintenance.create': '预约维护窗口',
    'maintenance.delete': '删除维护窗口', 'alertRule.update': '修改告警规则', 'node.update': '更新节点策略',
    'backup.restore': '恢复策略备份', 'account.create': '创建管理账户', 'account.update': '修改账户权限',
    'account.disable': '停用账户', 'account.enable': '启用账户', 'account.unlock': '解锁账户',
    'account.issue-activation': '重置账户激活码', 'account.delete': '删除账户',
  };
  const ACTION_LABELS = {
    'session.disconnect': '断开会话', 'queue.cancel': '取消排队', 'control.disconnect': '断开控制连接',
    'alert.ack': '确认告警', 'alert.assign': '指派告警', 'alert.silence': '静默告警',
    'admin_session.revoke': '注销管理会话', 'certificate.reload': '重载证书', 'backup.create': '立即备份', 'notification.test': '测试通知',
  };
  const AUTH_STATUS = { valid: ['有效', 'green'], expiring: ['即将到期', 'orange'], expired: ['已过期', 'red'], disabled: ['已停用', 'gray'] };
  const CONTROL_STATE = { online: ['在线', 'green'], heartbeat_paused: ['心跳暂停', 'orange'], offline: ['离线', 'gray'], pending_binding: ['待绑定', 'blue'], disabled: ['已停用', 'gray'], expired: ['授权过期', 'red'] };
  const BUSINESS_STATE = {
    normal: ['正常', 'green'], waiting_sync: ['等待同步', 'blue'], empty_snapshot: ['空快照', 'gray'],
    partial_failure: ['部分失败', 'orange'], all_failure: ['全部失败', 'red'], maintenance: ['维护中', 'purple'],
    unregistered_rules: ['未登记规则', 'orange'],
  };

  const state = {
    session: null, user: null, csrf: '', etag: '', policyVersion: 0, mode: 'manage',
    capabilities: null, nodeName: 'YeeBox 节点', nodeEnv: '', timezone: 'UTC',
    prefs: { timezone: 'UTC', theme: 'system', defaultPage: '/overview', notifications: ['inapp'], collapsedMenu: false },
    route: '/overview', query: {}, navDepth: 0,
    pageAutoRefresh: null, pageCleanup: null, pageManualRefresh: null, autoRefreshEnabled: false,
    hasSelection: false, formDirty: false, lastSampleAt: 0, refreshing: false,
    activeModal: null, activeDrawer: null, reauthUntil: 0, alertsCount: 0,
    loading: false,
  };

  // ---------------------------------------------------------------------------
  // DOM helpers
  // ---------------------------------------------------------------------------
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  function appendKids(el, kids) {
    for (const k of kids) {
      if (k === null || k === undefined || k === false) continue;
      if (Array.isArray(k)) appendKids(el, k);
      else if (k instanceof Node) el.appendChild(k);
      else el.appendChild(document.createTextNode(String(k)));
    }
  }
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k === 'dataset') Object.assign(el.dataset, v);
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
        else if (['checked', 'disabled', 'selected', 'required', 'multiple', 'readOnly', 'autofocus'].includes(k)) el[k] = !!v;
        else if (k === 'value') el.value = v;
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    appendKids(el, kids);
    return el;
  }
  function svgEl(tag, attrs) {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) el.setAttribute(k, String(v));
    return el;
  }
  function clearNode(el) { while (el && el.firstChild) el.removeChild(el.firstChild); return el; }
  function setKids(el, ...kids) { clearNode(el); appendKids(el, kids); return el; }

  function toast(msg, type, timeout) {
    let box = $('#toast-container');
    if (!box) { box = h('div', { id: 'toast-container', class: 'toast-container', 'aria-live': 'polite' }); document.body.appendChild(box); }
    const t = h('div', { class: 'toast toast-' + (type || 'info'), role: 'status' }, msg);
    box.appendChild(t);
    setTimeout(() => { if (t.parentNode) t.parentNode.removeChild(t); }, timeout || 4500);
  }

  function loadingView(text) { return h('div', { class: 'panel loading' }, text || '加载中…'); }
  function errorPanel(err, retry) {
    const e = err && err.data ? err.data : {};
    return h('div', { class: 'panel' },
      h('div', { class: 'notice notice-danger' }, h('strong', null, '加载失败：'), e.message || (err && err.message) || '请求失败', e.code ? '（' + e.code + '）' : '', e.suggestion ? ' ' + e.suggestion : ''),
      retry ? h('button', { class: 'btn', type: 'button', onClick: retry }, '重试') : null);
  }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------
  class ApiError extends Error {
    constructor(status, data) {
      super((data && data.message) || ('HTTP ' + status));
      this.status = status; this.data = data || {}; this.code = (data && data.code) || '';
    }
  }
  async function api(method, path, body, opts) {
    opts = opts || {};
    const headers = { 'Accept': 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET' && method !== 'HEAD' && state.csrf) headers['X-CSRF-Token'] = state.csrf;
    if (opts.ifMatch) headers['If-Match'] = opts.ifMatch;
    if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;
    if (opts.poll) headers['X-YB-Poll'] = '1';
    let res;
    try {
      res = await fetch('/boss/api/v1' + path, { method, headers, credentials: 'same-origin', body: body !== undefined ? JSON.stringify(body) : undefined });
    } catch (e) {
      throw new ApiError(0, { code: 'NETWORK_ERROR', message: '网络请求失败，请检查管理连接' });
    }
    const text = await res.text();
    let data = {};
    if (text) { try { data = JSON.parse(text); } catch (e) { data = { message: text.slice(0, 200) }; } }
    if (res.status === 401) {
      if (!opts.noAuthRedirect) handleUnauthorized(data);
      throw new ApiError(401, data);
    }
    if (!res.ok) throw new ApiError(res.status, data);
    return data;
  }
  async function apiDownload(path, opts) {
    const headers = {};
    if (state.csrf) headers['X-CSRF-Token'] = state.csrf;
    if (opts && opts.method && opts.method !== 'GET') headers['Content-Type'] = 'application/json';
    if (opts && opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;
    const res = await fetch('/boss/api/v1' + path, { method: (opts && opts.method) || 'GET', headers, credentials: 'same-origin', body: opts && opts.body ? JSON.stringify(opts.body) : undefined });
    if (res.status === 401) { handleUnauthorized({}); throw new ApiError(401, {}); }
    if (!res.ok) {
      let data = {};
      try { data = await res.json(); } catch (e) { /* ignore */ }
      throw new ApiError(res.status, data);
    }
    return res;
  }
  function genIdem() {
    if (window.crypto && crypto.randomUUID) return 'ui-' + crypto.randomUUID();
    return 'ui-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
  }
  function parseFilename(res, fallback) {
    const cd = res.headers.get('Content-Disposition') || '';
    const m = /filename="?([^";]+)"?/i.exec(cd);
    return (m && m[1]) || fallback || 'download';
  }
  async function saveResponseAsFile(res, fallbackName) {
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: parseFilename(res, fallbackName) });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  }

  // ---------------------------------------------------------------------------
  // Formatting
  // ---------------------------------------------------------------------------
  function tz() { return (state.prefs && state.prefs.timezone) || state.timezone || 'UTC'; }
  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    try {
      return new Intl.DateTimeFormat('zh-CN', { timeZone: tz(), month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(d);
    } catch (e) { return d.toISOString().replace('T', ' ').slice(0, 19); }
  }
  function fmtClock(d) {
    try { return new Intl.DateTimeFormat('zh-CN', { timeZone: tz(), hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(d); } catch (e) { return d.toTimeString().slice(0, 8); }
  }
  function timeEl(iso) {
    if (!iso) return document.createTextNode('—');
    const d = new Date(iso);
    if (isNaN(d.getTime())) return document.createTextNode(String(iso));
    return h('time', { datetime: iso, title: 'UTC: ' + d.toISOString() }, fmtTime(iso));
  }
  function fmtDuration(sec) {
    if (sec === undefined || sec === null || isNaN(sec)) return '—';
    sec = Math.max(0, Math.round(sec));
    if (sec < 60) return sec + ' 秒';
    if (sec < 3600) return Math.floor(sec / 60) + ' 分 ' + (sec % 60) + ' 秒';
    if (sec < 86400) return Math.floor(sec / 3600) + ' 小时 ' + Math.floor((sec % 3600) / 60) + ' 分';
    return Math.floor(sec / 86400) + ' 天 ' + Math.floor((sec % 86400) / 3600) + ' 小时';
  }
  function fmtMs(ms) { if (ms === undefined || ms === null) return '—'; return ms < 1000 ? Math.round(ms) + ' ms' : (ms / 1000).toFixed(2) + ' s'; }
  function fmtBytes(n) {
    n = Number(n || 0);
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KiB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(2) + ' MiB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GiB';
  }
  function fmtRateBps(bps) {
    bps = Number(bps || 0);
    const kbps = bps * 8 / 1000;
    if (kbps < 1000) return kbps.toFixed(1) + ' Kbps';
    return (kbps / 1000).toFixed(2) + ' Mbps';
  }
  function toLocalInput(iso) {
    if (!iso) return '';
    const d = new Date(iso); if (isNaN(d.getTime())) return '';
    const p = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function fromLocalInput(v) {
    if (!v) return '';
    const d = new Date(v);
    if (isNaN(d.getTime())) return '';
    return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  function timeAgo(iso) {
    if (!iso) return '—';
    const t = new Date(iso).getTime(); if (isNaN(t)) return String(iso);
    const s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 60) return s + ' 秒前';
    if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
    if (s < 86400) return Math.floor(s / 3600) + ' 小时前';
    return Math.floor(s / 86400) + ' 天前';
  }
  function badge(text, color) { return h('span', { class: 'badge badge-' + (color || 'gray') }, text); }
  function codeBadge(code) {
    if (!code) return badge('无记录', 'gray');
    if (code === 'OK') return badge('OK', 'green');
    if (/DENIED|BLOCKED|FAILED|IN_USE|TIMEOUT|FULL|EXPIRED|EXCEEDED|ERROR/.test(code)) return badge(code, 'red');
    if (/PAUSED|MAINTENANCE|WAITING/.test(code)) return badge(code, 'orange');
    return badge(code, 'gray');
  }
  function statusBadge(map, key) {
    const v = map[key];
    if (!v) return badge(key || '未知', 'gray');
    return badge(v[0], v[1]);
  }
  function chips(list) {
    if (!list || !list.length) return h('span', { class: 'muted' }, '—');
    return h('div', { class: 'chips' }, list.map((x) => h('span', { class: 'chip' }, String(x))));
  }
  function kvGrid(pairs) {
    return h('div', { class: 'kv-grid' }, pairs.map(([k, v]) => h('div', null, h('div', { class: 'kv-label' }, k), h('div', { class: 'kv-value' }, v === undefined || v === null || v === '' ? '—' : v))));
  }
  function notice(text, kind) { return h('div', { class: 'notice' + (kind ? ' notice-' + kind : '') }, text); }
  function copyButton(text, label) {
    const btn = h('button', { class: 'btn btn-sm', type: 'button' }, label || '复制');
    btn.addEventListener('click', async () => {
      try {
        if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(text);
        else {
          const ta = h('textarea', { class: 'textarea' }); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
        }
        toast('已复制到剪贴板', 'success', 2000);
      } catch (e) { toast('复制失败，请手动选择文本', 'error'); }
    });
    return btn;
  }
  function jsonPretty(v) { return JSON.stringify(v, null, 2); }

  // ---------------------------------------------------------------------------
  // Components
  // ---------------------------------------------------------------------------
  function dataTable(columns, rows, opts) {
    opts = opts || {};
    if (!rows || rows.length === 0) {
      return h('div', { class: 'table-wrap' }, h('div', { class: 'table-empty' }, opts.empty || '暂无数据'));
    }
    const thead = h('thead', null, h('tr', null, columns.map((c) => h('th', { class: c.secondary ? 'col-secondary' : '', scope: 'col' }, c.label))));
    const tbody = h('tbody', null, rows.map((row, i) => {
      const tr = h('tr', { class: opts.rowClass ? (opts.rowClass(row, i) || '') : '' },
        columns.map((c) => h('td', { class: [c.className || '', c.secondary ? 'col-secondary' : ''].join(' ').trim() }, c.render ? c.render(row, i) : String(row[c.key] === undefined || row[c.key] === null ? '—' : row[c.key]))));
      return tr;
    }));
    return h('div', { class: 'table-wrap' }, h('table', null, thead, tbody));
  }
  function pagerBar(total, nextCursor, hasPrev, onNext, onPrev) {
    if (!total && !nextCursor && !hasPrev) return null;
    return h('div', { class: 'pager' },
      h('span', null, '共 ' + (total === undefined || total === null ? '—' : total) + ' 条'),
      h('div', { class: 'pager-buttons' },
        h('button', { class: 'btn btn-sm', type: 'button', disabled: !hasPrev, onClick: () => onPrev && onPrev() }, '上一页'),
        h('button', { class: 'btn btn-sm', type: 'button', disabled: !nextCursor, onClick: () => onNext && onNext(nextCursor) }, '下一页')));
  }
  function pageHeader(opts) {
    const head = h('div', { class: 'page-head' },
      h('div', { class: 'page-title-wrap' },
        opts.breadcrumb ? h('div', { class: 'breadcrumb' }, opts.breadcrumb) : null,
        h('h1', { class: 'page-title' }, opts.title),
        h('div', { class: 'sample-meta' },
          opts.autoRefresh ? h('span', null, '自动刷新 5 秒') : null,
          h('span', { class: 'js-sampled' }, ''),
          h('span', { class: 'js-stale stale-pill', role: 'status' }, ''),
          opts.meta ? h('span', null, opts.meta) : null)),
      h('div', { class: 'page-actions' },
        opts.actions ? opts.actions : null,
        opts.onRefresh ? h('button', { class: 'btn', type: 'button', title: '手动刷新当前页面', onClick: () => manualRefresh() }, '刷新') : null));
    return head;
  }
  function section(title, body, actions) {
    return h('section', { class: 'section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, title), actions ? h('div', { class: 'toolbar-right' }, actions) : null), body);
  }
  function filterField(label, control) { return h('label', { class: 'filter-field' }, h('span', null, label), control); }
  function textInput(attrs) { return h('input', Object.assign({ class: 'input', type: 'text', autocomplete: 'off' }, attrs || {})); }
  function textArea(attrs) { return h('textarea', Object.assign({ class: 'textarea' }, attrs || {})); }
  function selectInput(options, attrs) {
    const sel = h('select', Object.assign({ class: 'select' }, attrs || {}), options.map((o) => h('option', { value: o.value === undefined ? o : o.value, selected: o.selected }, o.label === undefined ? o : o.label)));
    return sel;
  }
  function formRow(label, control, hint, required) {
    return h('div', { class: 'form-row' },
      h('label', { class: 'form-label' }, label, required ? h('span', { class: 'muted' }, ' *') : null),
      control,
      hint ? h('div', { class: 'form-hint' }, hint) : null);
  }
  function checkboxRow(label, checked, attrs) {
    return h('label', { class: 'checkbox' }, h('input', Object.assign({ type: 'checkbox', checked: !!checked }, attrs || {})), h('span', null, label));
  }
  function parseLines(v) { return String(v || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean); }
  function parseCsvList(v) { return String(v || '').split(/[,\s]+/).map((s) => s.trim()).filter(Boolean); }
  function parseRanges(v) {
    const out = [];
    for (const line of parseLines(v)) {
      const m = /^(\d+)\s*[-~:]\s*(\d+)$/.exec(line);
      if (!m) throw new Error('端口段格式应为 lo-hi，每行一段：' + line);
      out.push([Number(m[1]), Number(m[2])]);
    }
    if (out.length === 0) throw new Error('至少填写一段设备端口范围（如 20000-20009）');
    return out;
  }
  function rangesToText(ranges) { return (ranges || []).map((r) => Array.isArray(r) ? r[0] + '-' + r[1] : String(r)).join('\n'); }
  function listToText(list) { return (list || []).join('\n'); }

  // Focus trap/common for modal & drawer
  function trapFocus(container, e) {
    if (e.key !== 'Tab') return;
    const focusables = $$('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])', container).filter((el) => !el.disabled && !el.hidden && el.offsetParent !== null);
    if (!focusables.length) { e.preventDefault(); container.focus(); return; }
    const first = focusables[0], last = focusables[focusables.length - 1];
    if (e.shiftKey) { if (document.activeElement === first || !container.contains(document.activeElement)) { e.preventDefault(); last.focus(); } }
    else { if (document.activeElement === last) { e.preventDefault(); first.focus(); } }
  }

  function createModal(opts) {
    opts = opts || {};
    if (state.activeModal) state.activeModal.close();
    const prevFocus = document.activeElement;
    const titleEl = h('h2', { class: 'modal-title', id: 'modal-title' }, opts.title || '');
    const body = h('div', { class: 'modal-body' });
    const footer = h('div', { class: 'modal-foot' });
    const closeBtn = h('button', { class: 'btn btn-ghost btn-icon', type: 'button', 'aria-label': '关闭弹窗', title: '关闭（Esc）', onClick: () => modal.requestClose() }, '✕');
    const modalEl = h('div', { class: 'modal' + (opts.size === 'lg' ? ' modal-lg' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'modal-title', tabindex: '-1' },
      h('div', { class: 'modal-head' }, titleEl, closeBtn), body, footer);
    const backdrop = h('div', { class: 'modal-backdrop', onMousedown: (e) => { if (e.target === backdrop) modal.requestClose(); } }, modalEl);
    let closed = false;
    const modal = {
      backdrop, body, footer, titleEl, busy: false, onClose: opts.onClose || null,
      close: () => {
        if (closed) return; closed = true;
        document.removeEventListener('keydown', onKey, true);
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        if (state.activeModal === modal) state.activeModal = null;
        if (prevFocus && prevFocus.focus) { try { prevFocus.focus(); } catch (e) { /* ignore */ } }
      },
      requestClose: () => {
        if (modal.busy) return;
        if (modal.onClose) { if (modal.onClose() === false) return; }
        modal.close();
      },
      setTitle: (t) => { titleEl.textContent = t; },
      setBody: (...kids) => { setKids(body, ...kids); body.scrollTop = 0; },
      setButtons: (buttons) => {
        clearNode(footer);
        if (!buttons || !buttons.length) { footer.classList.add('hide'); return; }
        footer.classList.remove('hide');
        for (const b of buttons) {
          const btn = h('button', { class: 'btn ' + (b.className || 'btn-primary'), type: 'button', disabled: !!b.disabled, autofocus: !!b.autofocus }, b.label);
          btn.addEventListener('click', () => { if (!modal.busy) b.onClick(btn); });
          if (b.id) btn.id = b.id;
          footer.appendChild(btn);
        }
      },
      focusFirst: () => { const target = modalEl.querySelector('[autofocus]') || modalEl.querySelector('button.btn-primary') || modalEl.querySelector('button, input, select, textarea'); if (target) target.focus(); else modalEl.focus(); },
    };
    function onKey(e) {
      if (e.key === 'Escape') { e.preventDefault(); modal.requestClose(); return; }
      if (e.key === 'Tab') trapFocus(modalEl, e);
    }
    document.addEventListener('keydown', onKey, true);
    document.body.appendChild(backdrop);
    state.activeModal = modal;
    modal.body = body; modal.footer = footer; modal.el = modalEl;
    setTimeout(() => modal.focusFirst(), 0);
    return modal;
  }
  function modalErrorBox() {
    const el = h('div', { class: 'notice notice-danger hide', role: 'alert' });
    return {
      node: el,
      show: (msg) => { el.textContent = msg; el.classList.remove('hide'); },
      clear: () => { el.textContent = ''; el.classList.add('hide'); },
    };
  }

  function openDrawer(opts) {
    opts = opts || {};
    if (state.activeDrawer) state.activeDrawer.close(true);
    const prevFocus = document.activeElement;
    const titleEl = h('h2', { class: 'drawer-title', id: 'drawer-title' }, opts.title || '');
    const body = h('div', { class: 'drawer-body' });
    appendKids(body, [opts.body]);
    const footer = h('div', { class: 'drawer-foot' });
    const errorBox = modalErrorBox();
    errorBox.node.classList.add('drawer-error');
    const form = h('form', { class: 'drawer-form', novalidate: true },
      h('div', { class: 'drawer-head' }, titleEl, h('button', { class: 'btn btn-ghost btn-icon', type: 'button', 'aria-label': '关闭抽屉', onClick: () => ctrl.requestClose() }, '✕')),
      body,
      errorBox.node,
      footer);
    const drawerEl = h('div', { class: 'drawer' + (opts.full ? ' full' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'drawer-title', tabindex: '-1' }, form);
    const backdrop = h('div', { class: 'drawer-backdrop', onMousedown: () => ctrl.requestClose() });
    let closed = false;
    const submitBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, opts.submitLabel || '预览变更');
    footer.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => ctrl.requestClose() }, opts.cancelLabel || '取消'));
    if (opts.onSubmit) footer.appendChild(submitBtn);
    const ctrl = {
      backdrop, drawer: drawerEl, form, body, footer, titleEl, errorBox,
      dirty: false, busy: false, hidden: false,
      setError: (msg) => { if (msg) errorBox.show(msg); else errorBox.clear(); },
      show: () => { if (closed) return; ctrl.hidden = false; backdrop.classList.remove('hide'); drawerEl.classList.remove('hide'); state.activeDrawer = ctrl; state.formDirty = ctrl.dirty; setTimeout(() => focusFirst(), 0); },
      hide: () => { if (closed) return; ctrl.hidden = true; backdrop.classList.add('hide'); drawerEl.classList.add('hide'); },
      close: (force) => {
        if (closed) return;
        closed = true;
        document.removeEventListener('keydown', onKey, true);
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        if (drawerEl.parentNode) drawerEl.parentNode.removeChild(drawerEl);
        if (state.activeDrawer === ctrl) state.activeDrawer = null;
        if (!state.activeDrawer) state.formDirty = false;
        if (prevFocus && prevFocus.focus) { try { prevFocus.focus(); } catch (e) { /* ignore */ } }
        if (opts.onClosed) opts.onClosed();
      },
      requestClose: () => {
        if (ctrl.busy) return;
        if (ctrl.dirty && !window.confirm('有未保存的内容，确定离开吗？')) return;
        ctrl.close();
      },
    };
    function focusFirst() {
      if (ctrl.hidden || closed) return;
      const target = drawerEl.querySelector('input:not([type=hidden]):not([disabled]), select, textarea') || drawerEl.querySelector('button');
      if (target) target.focus();
    }
    function onKey(e) {
      if (ctrl.hidden) return;
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); ctrl.requestClose(); return; }
      if (e.key === 'Tab') trapFocus(drawerEl, e);
    }
    function markDirty(e) { if (e.target && /INPUT|SELECT|TEXTAREA/.test(e.target.tagName)) { ctrl.dirty = true; state.formDirty = true; } }
    form.addEventListener('input', markDirty);
    form.addEventListener('change', markDirty);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (ctrl.busy || !opts.onSubmit) return;
      ctrl.setError('');
      ctrl.busy = true; submitBtn.disabled = true;
      try {
        await opts.onSubmit(ctrl);
      } catch (err) {
        ctrl.setError(displayError(err));
      } finally {
        ctrl.busy = false; submitBtn.disabled = false;
      }
    });
    document.addEventListener('keydown', onKey, true);
    document.body.appendChild(backdrop);
    document.body.appendChild(drawerEl);
    state.activeDrawer = ctrl;
    state.formDirty = false;
    setTimeout(focusFirst, 0);
    return ctrl;
  }
  function displayError(err) {
    if (!err) return '未知错误';
    const e = err.data || {};
    let msg = e.message || err.message || String(err);
    if (e.code) msg += '（' + e.code + '）';
    if (e.field) msg += ' · 字段：' + e.field;
    if (e.suggestion) msg += ' · ' + e.suggestion;
    return msg;
  }

  // ---------------------------------------------------------------------------
  // Auth
  // ---------------------------------------------------------------------------
  function setSessionMeta(data) {
    state.session = data;
    state.user = data.user || state.user;
    if (data.csrfToken) state.csrf = data.csrfToken;
    if (data.user && data.user.csrfToken) state.csrf = data.user.csrfToken;
    if (data.etag) state.etag = data.etag;
    if (data.policyVersion) state.policyVersion = data.policyVersion;
    if (data.mode) state.mode = data.mode;
    if (data.node) { state.nodeName = data.node.displayName || state.nodeName; state.nodeEnv = data.node.environment || ''; state.timezone = data.node.timezone || state.timezone; }
    if (data.user && data.user.preferences) {
      state.prefs = Object.assign(state.prefs, data.user.preferences);
      if (state.prefs.timezone) state.timezone = state.prefs.timezone;
      applyTheme(state.prefs.theme);
    }
    if (data.reauthUntil) {
      const t = new Date(data.reauthUntil).getTime();
      if (!isNaN(t)) state.reauthUntil = t;
    }
    if (data.reauthValid === false) state.reauthUntil = 0;
  }
  async function refreshSessionMeta() {
    try {
      const data = await api('GET', '/auth/session', undefined, { noAuthRedirect: true });
      setSessionMeta(data);
      return true;
    } catch (e) { return false; }
  }
  function reauthIsValid() { return state.reauthUntil && Date.now() < state.reauthUntil; }
  async function ensureReauth(password) {
    if (reauthIsValid() && !password) return true;
    if (!password) throw new ApiError(403, { code: 'REAUTH_REQUIRED', message: '此操作需要重新验证当前密码' });
    const data = await api('POST', '/auth/reauth', { password });
    if (data.reauthUntil) state.reauthUntil = new Date(data.reauthUntil).getTime();
    return true;
  }
  function handleUnauthorized(data) {
    if (!state.session && !state.user) return;
    const wasSession = !!state.user;
    state.session = null; state.user = null; state.csrf = ''; state.pageAutoRefresh = null; state.pageCleanup = null; state.lastSampleAt = 0;
    if (state.activeModal) state.activeModal.close();
    if (state.activeDrawer) state.activeDrawer.close(true);
    setKids($('#app'), '');
    showLogin(wasSession ? '会话已失效，请重新登录。' : '');
  }
  function handleLogoutUI(msg) {
    state.session = null; state.user = null; state.csrf = ''; state.pageAutoRefresh = null;
    if (state.activeModal) state.activeModal.close();
    if (state.activeDrawer) state.activeDrawer.close(true);
    setKids($('#app'), '');
    showLogin(msg || '');
  }
  async function doLogout() {
    try { await api('POST', '/auth/logout', {}); } catch (e) { /* ignore */ }
    handleLogoutUI('您已退出登录。');
  }

  function showLogin(message) {
    stopTimers();
    document.body.classList.remove('app-mode');
    const app = $('#app'); clearNode(app);
    const errBox = h('div', { class: 'notice notice-danger hide', role: 'alert' });
    const infoBox = message ? h('div', { class: 'notice' }, message) : null;
    const loginForm = h('form', { novalidate: true },
      formRow('用户名', textInput({ name: 'username', required: true, autocomplete: 'username', autofocus: true })),
      formRow('个人密码', h('input', { class: 'input', type: 'password', name: 'password', required: true, autocomplete: 'current-password' })),
      errBox,
      h('button', { class: 'btn btn-primary', type: 'submit' }, '登录'));
    const activateForm = h('form', { class: 'hide', novalidate: true },
      formRow('用户名', textInput({ name: 'username', required: true, autocomplete: 'username' }), '由管理员在账户权限页创建后提供。'),
      formRow('激活码', textInput({ name: 'code', required: true, autocomplete: 'off' }), '15 分钟内仅可使用一次。'),
      formRow('设置个人密码', h('input', { class: 'input', type: 'password', name: 'password', required: true, autocomplete: 'new-password' }), '12～128 个字符，不截断。'),
      formRow('确认密码', h('input', { class: 'input', type: 'password', name: 'confirm', required: true, autocomplete: 'new-password' })),
      errBox,
      h('button', { class: 'btn btn-primary', type: 'submit' }, '激活账户'));
    const title = h('h1', { class: 'login-title' }, '登录管理端');
    const sub = h('p', { class: 'login-sub' }, '使用管理员账户和密码登录。');
    const switchBtn = h('button', { class: 'btn btn-link', type: 'button' }, '使用激活码激活账户');
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      errBox.classList.add('hide');
      const fd = new FormData(loginForm);
      const username = String(fd.get('username') || '').trim();
      const password = String(fd.get('password') || '');
      if (!username || !password) { errBox.textContent = '请输入用户名和密码。'; errBox.classList.remove('hide'); return; }
      const btn = loginForm.querySelector('button[type=submit]'); btn.disabled = true; btn.textContent = '登录中…';
      try {
        const data = await api('POST', '/auth/login', { username, password }, { noAuthRedirect: true });
        setSessionMeta(data);
        state.reauthUntil = 0;
        await afterLogin();
      } catch (err) {
        errBox.textContent = displayError(err); errBox.classList.remove('hide');
        btn.disabled = false; btn.textContent = '登录';
      }
    });
    activateForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      errBox.classList.add('hide');
      const fd = new FormData(activateForm);
      const username = String(fd.get('username') || '').trim();
      const code = String(fd.get('code') || '').trim();
      const password = String(fd.get('password') || '');
      const confirm = String(fd.get('confirm') || '');
      if (password !== confirm) { errBox.textContent = '两次输入的密码不一致。'; errBox.classList.remove('hide'); return; }
      const btn = activateForm.querySelector('button[type=submit]'); btn.disabled = true;
      try {
        await api('POST', '/auth/activate', { username, code, password }, { noAuthRedirect: true });
        toast('账户已激活，请使用用户名和新密码登录。', 'success', 5000);
        activateForm.classList.add('hide');
        loginForm.classList.remove('hide'); title.textContent = '登录管理端'; sub.textContent = '使用管理员账户和密码登录。';
        switchBtn.textContent = '使用激活码激活账户';
        loginForm.querySelector('[name=username]').value = username;
        loginForm.querySelector('[name=password]').focus();
      } catch (err2) {
        errBox.textContent = displayError(err2); errBox.classList.remove('hide');
      }
      btn.disabled = false;
    });
    switchBtn.addEventListener('click', () => {
      errBox.classList.add('hide');
      const showingLogin = !loginForm.classList.contains('hide');
      if (showingLogin) {
        loginForm.classList.add('hide'); activateForm.classList.remove('hide');
        title.textContent = '激活管理账户'; sub.textContent = '激活码 15 分钟内有效且仅可使用一次，激活后使用用户名和新密码登录。';
        switchBtn.textContent = '返回登录';
        activateForm.querySelector('input').focus();
      } else {
        activateForm.classList.add('hide'); loginForm.classList.remove('hide');
        title.textContent = '登录管理端'; sub.textContent = '使用管理员账户和密码登录。';
        switchBtn.textContent = '使用激活码激活账户';
        loginForm.querySelector('input').focus();
      }
    });
    app.appendChild(h('div', { class: 'login-page' },
      h('div', { class: 'login-card' },
        infoBox,
        h('div', { class: 'login-brand' }, h('span', { class: 'brand-mark', 'aria-hidden': 'true' }, 'YB'), h('div', null, h('div', { class: 'login-title' }, 'YeeBox 节点管理'), h('div', { class: 'small muted' }, 'Go 穿透服务端管理端'))),
        title, sub, loginForm, activateForm,
        h('div', { class: 'login-foot' }, switchBtn, h('span', null, '账户密码登录')))));
  }

  // ---------------------------------------------------------------------------
  // Theme, timers, stale handling
  // ---------------------------------------------------------------------------
  let themeTimer = null;
  function resolveTheme(theme) {
    if (theme === 'dark' || theme === 'light') return theme;
    return (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  }
  function applyTheme(theme) {
    document.documentElement.dataset.theme = resolveTheme(theme || state.prefs.theme || 'system');
  }
  if (window.matchMedia) {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    if (mq.addEventListener) mq.addEventListener('change', () => { if ((state.prefs.theme || 'system') === 'system') applyTheme('system'); });
  }
  function updateStaleUI() {
    const stale = state.autoRefreshEnabled && state.lastSampleAt && (Date.now() - state.lastSampleAt > 15000);
    $$('.js-stale').forEach((el) => { el.textContent = stale ? '数据已过期，请重新查询后再执行批量处置' : ''; });
    if (stale) $$('.js-fresh-only').forEach((el) => { if (el.dataset.everEnabled !== 'false') el.disabled = true; });
    else $$('.js-fresh-only[data-stale-disabled="1"]').forEach((el) => { el.disabled = false; delete el.dataset.staleDisabled; });
    if (stale) $$('.js-fresh-only').forEach((el) => { if (el.disabled) el.dataset.staleDisabled = '1'; });
  }
  function setSampled(iso) {
    state.lastSampleAt = Date.now();
    const d = iso ? new Date(iso) : new Date();
    const label = '采样于 ' + fmtClock(isNaN(d.getTime()) ? new Date() : d);
    $$('.js-sampled').forEach((el) => { el.textContent = label; });
    updateStaleUI();
  }
  function clearSampled() {
    state.lastSampleAt = 0; state.autoRefreshEnabled = false;
    $$('.js-sampled').forEach((el) => { el.textContent = ''; });
    $$('.js-stale').forEach((el) => { el.textContent = ''; });
  }
  function canAutoRefresh() {
    if (document.hidden) return false;
    if (state.formDirty) return false;
    if (state.hasSelection) return false;
    if (state.activeModal || state.activeDrawer) return false;
    const openBackdrop = document.querySelector('.modal-backdrop, .drawer');
    if (openBackdrop) return false;
    return true;
  }
  async function runAutoRefresh() {
    if (!state.session || !state.pageAutoRefresh || !state.autoRefreshEnabled) return;
    if (!canAutoRefresh() || state.refreshing) return;
    state.refreshing = true;
    try {
      await state.pageAutoRefresh({ poll: true });
      setSampled();
    } catch (e) {
      if (e && e.status === 401) return;
      // Do not spam toasts on background failures; surface stale state.
      if (e && e.status === 412) refreshSessionMeta();
    } finally { state.refreshing = false; }
  }
  async function manualRefresh() {
    if (state.activeModal || state.activeDrawer) return;
    if (state.formDirty) { toast('有未保存的表单内容，已取消刷新', 'warning'); return; }
    try {
      if (state.pageManualRefresh) await state.pageManualRefresh();
      else if (state.pageAutoRefresh) await state.pageAutoRefresh({ poll: false });
      setSampled();
    } catch (e) { if (e.status !== 401) toast(displayError(e), 'error'); }
  }
  function stopTimers() { if (themeTimer) { clearInterval(themeTimer); themeTimer = null; } }
  function startTimers() {
    stopTimers();
    themeTimer = setInterval(() => {
      if (!state.session) return;
      updateStaleUI();
      runAutoRefresh();
    }, 5000);
    setInterval(() => { if (state.session) updateStaleUI(); }, 1000);
  }

  // ---------------------------------------------------------------------------
  // Shell / navigation
  // ---------------------------------------------------------------------------
  function isVisibleNav(item) {
    if (item.path === '/accounts' && state.capabilities && !state.capabilities.permissions.manageAccounts) return false;
    if ((item.path === '/changes' || item.path === '/audit') && state.capabilities && !state.capabilities.permissions.viewAudit) return false;
    return true;
  }
  function findGroupForPath(path) {
    for (const g of MENU) for (const it of g.items) {
      if (path === it.path || (it.path === '/devices' && path.startsWith('/devices/')) || (it.path === '/entries' && path.startsWith('/entries/'))) return g.id;
    }
    return null;
  }
  function parseHash() {
    let hash = location.hash.replace(/^#/, '') || '/overview';
    const idx = hash.indexOf('?');
    let qs = '';
    if (idx >= 0) { qs = hash.slice(idx + 1); hash = hash.slice(0, idx); }
    if (!hash.startsWith('/')) hash = '/' + hash;
    const query = {};
    try { new URLSearchParams(qs).forEach((v, k) => { query[k] = v; }); } catch (e) { /* ignore */ }
    return { path: hash, query };
  }
  function buildHash(path, query) {
    let out = '#' + path;
    if (query) {
      const sp = new URLSearchParams();
      Object.keys(query).sort().forEach((k) => { const v = query[k]; if (v !== undefined && v !== null && v !== '') sp.set(k, String(v)); });
      const s = sp.toString(); if (s) out += '?' + s;
    }
    return out;
  }
  function maybeLeaveDirty() {
    if (state.formDirty || state.activeDrawer) {
      if (state.activeDrawer) return false; // drawer open; close it first
      if (!window.confirm('有未保存的内容，确定离开当前页面吗？')) return false;
    }
    return true;
  }
  function navigate(path, query) {
    if (state.activeDrawer) { toast('请先保存或关闭当前编辑面板', 'warning'); return; }
    if (!maybeLeaveDirty()) return;
    const hash = buildHash(path, query);
    if (location.hash === hash) { mountRoute(); return; }
    state.navDepth++;
    location.hash = hash;
  }
  function parsePathParams(path) { return path; }

  async function buildShell() {
    document.body.classList.add('app-mode');
    const app = $('#app'); clearNode(app);
    const sidebar = h('aside', { class: 'sidebar', id: 'sidebar', 'aria-label': '主导航' });
    const nav = h('nav', { class: 'nav', id: 'nav' });
    sidebar.appendChild(h('div', { class: 'brand' }, h('span', { class: 'brand-mark', 'aria-hidden': 'true' }, 'YB'), h('span', { class: 'brand-text' }, 'YeeBox 节点管理')));
    sidebar.appendChild(nav);
    // topbar
    const menuBtn = h('button', { class: 'btn btn-ghost btn-icon', type: 'button', 'aria-label': '展开或折叠菜单', title: '菜单', onClick: () => toggleMenu() }, '☰');
    const nodeName = h('span', { class: 'node-name', title: '节点名称' }, state.nodeName || 'YeeBox 节点');
    const envBadge = h('span', { class: 'mode-badge env-text' }, state.nodeEnv || '节点');
    const modeBadge = h('span', { class: 'mode-badge' + (state.mode === 'readOnly' ? ' readonly' : '') }, state.mode === 'readOnly' ? '只读模式' : '可管理');
    const searchInput = h('input', { class: 'search-input', type: 'search', placeholder: '搜索设备 / 入口 / 规则 / 端口', 'aria-label': '全局搜索' });
    const searchResults = h('div', { class: 'search-results hide', role: 'listbox' });
    const searchBox = h('div', { class: 'search-box' }, searchInput, searchResults);
    const alertBtn = h('button', { class: 'btn btn-ghost btn-icon btn-icon-wrap', type: 'button', 'aria-label': '告警中心', title: '告警中心', onClick: () => navigate('/alerts') }, h('span', { 'aria-hidden': 'true' }, '🔔'), h('span', { class: 'alert-badge hide', id: 'alert-count' }, '0'));
    const accountBtn = h('button', { class: 'btn btn-ghost', type: 'button', 'aria-haspopup': 'menu', 'aria-label': '账户菜单', onClick: (e) => { e.stopPropagation(); toggleAccountMenu(); } }, (state.user && (state.user.displayName || state.user.username)) || '账户', h('span', { 'aria-hidden': 'true' }, '▾'));
    const mobileSearchBtn = h('button', { class: 'btn btn-ghost btn-icon mobile-only', type: 'button', 'aria-label': '搜索', title: '全局搜索', onClick: () => openMobileSearch() }, '⌕');
    const topSampled = h('span', { class: 'topbar-sampled js-sampled' });
    const topbar = h('header', { class: 'topbar' },
      h('div', { class: 'topbar-left' }, menuBtn, h('div', { class: 'node-context' }, nodeName, envBadge, modeBadge), topSampled),
      h('div', { class: 'topbar-right' }, searchBox, mobileSearchBtn, alertBtn, accountBtn));
    const page = h('div', { id: 'page' });
    const content = h('main', { class: 'content', id: 'content', tabindex: '-1' }, page);
    const mainCol = h('div', { class: 'main-col' }, topbar, content);
    const overlay = h('div', { class: 'sidebar-overlay hide', id: 'sidebar-overlay', onClick: () => closeDrawerNav() });
    const layout = h('div', { class: 'layout', id: 'layout' }, sidebar, overlay, mainCol);
    app.appendChild(layout);

    buildNav();
    // Determine initial collapse state.
    if (window.innerWidth < 768) state.collapsed = true;
    else if (window.innerWidth < 1200) state.collapsed = true;
    else state.collapsed = !!state.prefs.collapsedMenu;
    applyCollapsed();

    // Topbar interactions
    let searchTimer = null;
    searchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      const q = searchInput.value.trim();
      if (!q) { searchResults.classList.add('hide'); return; }
      searchTimer = setTimeout(() => doGlobalSearch(q, searchResults), 200);
    });
    searchInput.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { searchResults.classList.add('hide'); searchInput.blur(); }
      if (e.key === 'Enter') {
        const first = searchResults.querySelector('.search-result');
        if (first) first.click();
      }
    });
    document.addEventListener('click', (e) => {
      if (!searchBox.contains(e.target)) searchResults.classList.add('hide');
      const menu = $('#account-menu'); if (menu && !menu.contains(e.target) && e.target !== accountBtn && !accountBtn.contains(e.target)) menu.remove();
      const fly = $('#flyout'); if (fly && !fly.contains(e.target)) closeFlyout();
    });
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); if (window.innerWidth < 768) openMobileSearch(); else { searchInput.focus(); searchInput.select(); } }
    });
    // Scroll memory
    let scrollTimer = null;
    content.addEventListener('scroll', () => {
      if (!state.route) return;
      const key = 'scroll:' + state.route + '?' + new URLSearchParams(state.query).toString();
      clearTimeout(scrollTimer);
      scrollTimer = setTimeout(() => { try { sessionStorage.setItem(key, String(content.scrollTop)); } catch (e) { /* ignore */ } }, 100);
    });
    await loadAlertBadge();
  }
  function applyCollapsed() {
    const layout = $('#layout'); if (!layout) return;
    if (window.innerWidth >= 768) layout.classList.toggle('collapsed', !!state.collapsed);
    else layout.classList.remove('collapsed');
    closeFlyout();
  }
  function closeDrawerNav() {
    const layout = $('#layout'); if (!layout) return;
    layout.classList.remove('drawer-open'); layout.classList.remove('overlay-open');
    const ov = $('#sidebar-overlay'); if (ov) ov.classList.add('hide');
  }
  function toggleMenu() {
    const layout = $('#layout'); if (!layout) return;
    if (window.innerWidth < 768) {
      const open = layout.classList.toggle('drawer-open');
      const ov = $('#sidebar-overlay'); if (ov) ov.classList.toggle('hide', !open);
      return;
    }
    if (window.innerWidth < 1200) {
      if (state.collapsed) {
        layout.classList.remove('collapsed');
        layout.classList.add('overlay-open');
        state.collapsed = false;
        const ov = $('#sidebar-overlay'); if (ov) { ov.classList.remove('hide'); ov.onclick = () => { layout.classList.remove('overlay-open'); layout.classList.add('collapsed'); state.collapsed = true; ov.classList.add('hide'); ov.onclick = closeDrawerNav; }; }
      } else {
        closeDrawerNav();
        layout.classList.add('collapsed'); state.collapsed = true;
      }
      return;
    }
    state.collapsed = !state.collapsed;
    layout.classList.toggle('collapsed', state.collapsed);
    // Persist collapsed preference (best effort; personal preference endpoint).
    if (state.session) {
      api('PUT', '/me/preferences', { collapsedMenu: state.collapsed }, { poll: true }).then((d) => { if (d.preferences) { state.prefs = Object.assign(state.prefs, d.preferences); } }).catch(() => {});
    }
  }
  function buildNav() {
    const nav = $('#nav'); if (!nav) return;
    clearNode(nav);
    const activeGroup = findGroupForPath(state.route);
    const openGroups = state.openGroups || (state.openGroups = {});
    if (activeGroup) openGroups[activeGroup] = true;
    for (const g of MENU) {
      const visibleItems = g.items.filter(isVisibleNav);
      if (!visibleItems.length) continue;
      const isSingle = g.id === 'overview';
      if (isSingle) {
        const it = visibleItems[0];
        nav.appendChild(h('a', { class: 'nav-link' + (state.route === it.path ? ' active' : ''), href: '#' + it.path, title: it.label, onClick: (e) => { e.preventDefault(); navigate(it.path); closeDrawerNav(); } },
          h('span', { class: 'nav-ico', 'aria-hidden': 'true' }, g.icon), h('span', { class: 'nav-label' }, g.title)));
        continue;
      }
      const groupOpen = !!openGroups[g.id];
      const sub = h('div', { class: 'nav-sub' });
      for (const it of visibleItems) {
        const active = state.route === it.path || (it.path === '/devices' && state.route.startsWith('/devices/')) || (it.path === '/entries' && state.route.startsWith('/entries/'));
        sub.appendChild(h('a', { class: 'nav-link' + (active ? ' active' : ''), href: '#' + it.path, 'aria-current': active ? 'page' : null, onClick: (e) => { e.preventDefault(); navigate(it.path); closeDrawerNav(); } }, h('span', { class: 'nav-label' }, it.label)));
      }
      const item = h('div', { class: 'nav-item' + (groupOpen ? ' open' : ''), dataset: { group: g.id } },
        h('button', { class: 'nav-group-btn', type: 'button', 'aria-expanded': groupOpen ? 'true' : 'false', title: g.title, onClick: (e) => {
          if ($('#layout').classList.contains('collapsed') && window.innerWidth >= 768 && window.innerWidth < 1200) {
            const layout = $('#layout'); layout.classList.remove('collapsed'); layout.classList.add('overlay-open'); state.collapsed = false;
            const ov = $('#sidebar-overlay'); if (ov) { ov.classList.remove('hide'); ov.onclick = () => { layout.classList.remove('overlay-open'); layout.classList.add('collapsed'); state.collapsed = true; ov.classList.add('hide'); ov.onclick = closeDrawerNav; }; }
            return;
          }
          if ($('#layout').classList.contains('collapsed') && window.innerWidth >= 1200) { openFlyout(g, e.currentTarget); return; }
          openGroups[g.id] = !openGroups[g.id];
          item.classList.toggle('open', openGroups[g.id]);
          e.currentTarget.setAttribute('aria-expanded', openGroups[g.id] ? 'true' : 'false');
        } },
        h('span', { class: 'nav-ico', 'aria-hidden': 'true' }, g.icon), h('span', { class: 'nav-label' }, g.title), h('span', { class: 'nav-caret', 'aria-hidden': 'true' }, '▶')),
        sub);
      nav.appendChild(item);
    }
  }
  function updateNavActive() {
    // Rebuild nav preserving open state is simple and keeps collapsed/active sync.
    buildNav();
  }
  let activeFlyout = null;
  function closeFlyout() { if (activeFlyout) { activeFlyout.remove(); activeFlyout = null; } }
  function openFlyout(group, anchor) {
    closeFlyout();
    const items = group.items.filter(isVisibleNav);
    const fly = h('div', { class: 'flyout', id: 'flyout', role: 'menu' },
      h('div', { class: 'flyout-title' }, group.title),
      items.map((it) => {
        const active = state.route === it.path || (it.path === '/devices' && state.route.startsWith('/devices/'));
        const b = h('button', { type: 'button', class: active ? 'active' : '', role: 'menuitem', onClick: () => { closeFlyout(); navigate(it.path); } }, it.label);
        return b;
      }));
    document.body.appendChild(fly);
    activeFlyout = fly;
    const first = fly.querySelector('button'); if (first) first.focus();
  }
  function toggleAccountMenu() {
    const existing = $('#account-menu'); if (existing) { existing.remove(); return; }
    if (!state.user) return;
    const menu = h('div', { class: 'account-menu', id: 'account-menu', role: 'menu' },
      h('div', { class: 'menu-head' }, h('div', { class: 'kv-value' }, state.user.displayName || state.user.username), h('div', { class: 'small muted' }, state.user.username + ' · ' + (ROLE_NAMES[state.user.role] || state.user.role))),
      h('a', { href: '#/me', onClick: (e) => { e.preventDefault(); menu.remove(); navigate('/me'); } }, '账户安全'),
      h('a', { href: '#/preferences', onClick: (e) => { e.preventDefault(); menu.remove(); navigate('/preferences'); } }, '显示偏好'),
      h('button', { type: 'button', onClick: () => { menu.remove(); doLogout(); } }, '退出登录'));
    document.body.appendChild(menu);
  }
  async function loadAlertBadge() {
    try {
      const data = await api('GET', '/alerts?status=firing', undefined, { poll: true });
      const n = (data.items || []).length;
      const badgeEl = $('#alert-count');
      if (badgeEl) { badgeEl.textContent = n > 99 ? '99+' : String(n); badgeEl.classList.toggle('hide', n === 0); }
    } catch (e) { /* ignore */ }
  }
  async function doGlobalSearch(q, resultsEl) {
    resultsEl.classList.remove('hide');
    setKids(resultsEl, h('div', { class: 'search-empty' }, '搜索中…'));
    try {
      const data = await api('GET', '/search?q=' + encodeURIComponent(q), undefined, { poll: true });
      if (!data.results || !data.results.length) { setKids(resultsEl, h('div', { class: 'search-empty' }, '没有匹配结果')); return; }
      const typeLabel = { device: '设备', entry: '入口', rule: '规则', port: '端口', operation: '操作' };
      setKids(resultsEl, data.results.map((r) => {
        const btn = h('button', { class: 'search-result', type: 'button', role: 'option' },
          h('div', { class: 'search-result-type' }, (typeLabel[r.type] || r.type) + ' · ' + r.id),
          h('div', null, r.label), h('div', { class: 'small muted' }, r.subtitle || ''));
        btn.addEventListener('click', () => {
          resultsEl.classList.add('hide');
          const route = r.route || '/overview';
          const idx = route.indexOf('?');
          if (idx > 0) navigate(route.slice(0, idx), parseQueryString(route.slice(idx + 1)));
          else navigate(route);
        });
        return btn;
      }));
    } catch (e) { setKids(resultsEl, h('div', { class: 'search-empty' }, displayError(e))); }
  }
  function parseQueryString(qs) { const q = {}; try { new URLSearchParams(qs).forEach((v, k) => { q[k] = v; }); } catch (e) { /* ignore */ } return q; }
  function openMobileSearch() {
    const modal = createModal({ title: '全局搜索' });
    const input = textInput({ placeholder: '设备 ID / 别名 / 入口 / 规则 ID / 端口 / 操作编号', autofocus: true });
    const results = h('div', { class: 'search-results mobile-search-results hide' });
    modal.setBody(input, results);
    modal.setButtons([{ label: '关闭', className: 'btn', onClick: () => modal.close() }]);
    let timer = null;
    input.addEventListener('input', () => { clearTimeout(timer); const q = input.value.trim(); if (!q) { results.classList.add('hide'); return; } timer = setTimeout(() => { results.classList.remove('hide'); doGlobalSearch(q, results); }, 200); });
    setTimeout(() => input.focus(), 0);
  }

  // ---------------------------------------------------------------------------
  // Change & action flows
  // ---------------------------------------------------------------------------
  function impactSummary(imp) {
    imp = imp || {};
    const rows = [];
    if (imp.controlsToClose) rows.push(['关闭控制连接', imp.controlsToClose + ' 个']);
    if (imp.sessionsToClose) rows.push(['关闭活动/待配对连接', imp.sessionsToClose + ' 条']);
    if (imp.queuedToCancel) rows.push(['清理排队连接', imp.queuedToCancel + ' 条']);
    if (imp.affectedSessions) rows.push(['影响连接总数', imp.affectedSessions + ' 条']);
    if (imp.portsToReserve && imp.portsToReserve.length) rows.push(['预占端口', imp.portsToReserve.join(', ')]);
    if (imp.portsToRelease && imp.portsToRelease.length) rows.push(['释放端口', imp.portsToRelease.join(', ')]);
    if (imp.devicesAffected && imp.devicesAffected.length) rows.push(['受影响设备', imp.devicesAffected.join(', ')]);
    if (imp.entriesAffected && imp.entriesAffected.length) rows.push(['受影响入口', imp.entriesAffected.join(', ')]);
    if (imp.verification) rows.push(['预计生效验证', imp.verification === 'WAITING_FOR_RULE_SYNC' ? '等待设备同步规则' : '立即生效']);
    if (imp.warnings && imp.warnings.length) rows.push(['额外风险/提示', h('ul', { class: 'warning-list' }, imp.warnings.map((w) => h('li', null, w)))]);
    if (imp.authorizationMissing && imp.authorizationMissing.length) rows.push(['缺少授权', imp.authorizationMissing.join(', ')]);
    return rows.length ? kvGrid(rows) : h('div', { class: 'muted' }, '无立即可见影响');
  }
  function diffTable(diff) {
    if (!diff || !diff.length) return h('div', { class: 'muted' }, '无字段差异');
    return dataTable([
      { label: '字段', render: (d) => h('span', { class: 'mono small' }, d.field) },
      { label: '变更前', render: (d) => h('span', { class: 'diff-before' }, d.before || '（空）') },
      { label: '变更后', render: (d) => h('span', { class: 'diff-after' }, d.after || '（空）') },
    ], diff);
  }
  function isDangerType(type) { return /\.(delete|disable|retire|restore)$/.test(type || ''); }

  async function openChangeFlow(payload, opts) {
    opts = opts || {};
    const drawer = opts.drawer || null;
    let pv;
    try {
      await refreshSessionMeta();
      pv = await api('POST', '/changes/preview', payload, { ifMatch: state.etag });
    } catch (e) {
      if (e.status === 412) { if (drawer) drawer.setError('策略版本已变化，请重新加载后重试。'); refreshSessionMeta(); }
      throw e;
    }
    if (drawer) drawer.hide();
    const modal = createModal({ title: '预览变更 · ' + (CHANGE_TYPE_LABELS[payload.type] || payload.type), size: 'lg', onClose: () => { if (opts.reopenOnCancel && drawer) drawer.show(); } });
    const errBox = modalErrorBox();
    const reauthNeeded = !!pv.requiresReauth;
    const reauthInput = reauthNeeded ? h('input', { class: 'input', type: 'password', autocomplete: 'current-password', placeholder: '当前账户密码' }) : null;
    const confirmNeeded = pv.confirmHint ? h('input', { class: 'input', type: 'text', autocomplete: 'off', placeholder: pv.confirmType === 'count' ? '输入对象数量' : '输入对象名称' }) : null;
    const hintText = pv.confirmType === 'count'
      ? '批量/受控操作：请输入受影响对象数量以确认：' + pv.confirmHint
      : '风险操作：请输入对象名称以确认：' + pv.confirmHint;
    const bodyKids = [
      h('div', { class: 'notice' }, h('strong', null, '变更原因：'), payload.reason),
      pv.tokenIssueNote ? notice(pv.tokenIssueNote, 'warning') : null,
      pv.requiresApproval ? notice('此变更需要双人审批：提交后需由另一名有权限的管理员批准。', 'warning') : null,
      section('影响范围', impactSummary(pv.impact)),
      section('差异预览', diffTable(pv.diff)),
    ];
    if (pv.digest) bodyKids.push(h('div', { class: 'small muted mono' }, '差异摘要：' + pv.digest));
    if (confirmNeeded) bodyKids.push(formRow('确认操作', confirmNeeded, hintText, true));
    if (reauthInput) bodyKids.push(formRow('重新验证身份', reauthInput, '敏感操作需要重新输入当前密码，验证结果 5 分钟内有效。', true));
    bodyKids.push(errBox.node);
    modal.setBody(bodyKids);

    let busy = false;
    async function applyNow(btn) {
      errBox.clear();
      const confirm = confirmNeeded ? confirmNeeded.value : '';
      if (confirmNeeded && confirm !== pv.confirmHint) { errBox.show(hintText + '（当前输入不匹配）'); if (confirmNeeded.focus) confirmNeeded.focus(); return; }
      const password = reauthInput ? reauthInput.value : '';
      if (reauthInput && !password) { errBox.show('请输入当前密码以重新验证身份。'); reauthInput.focus(); return; }
      busy = true; modal.busy = true; btn.disabled = true; const oldText = btn.textContent; btn.textContent = '处理中…';
      try {
        if (reauthNeeded) await ensureReauth(password);
        const data = await api('POST', '/changes/apply', { previewId: pv.previewId, confirm: confirm || undefined }, { ifMatch: state.etag, idempotencyKey: genIdem() });
        if (data.etag) state.etag = data.etag;
        if (data.version) state.policyVersion = data.version;
        modal.busy = false; modal.close();
        if (drawer) drawer.close(true);
        if (data.status === 'pending_approval') {
          toast('已提交审批，等待其他管理员批准。', 'success', 5000);
          if (opts.onApplied) opts.onApplied(data);
        } else {
          showChangeResult(data, opts.onApplied);
        }
      } catch (e) {
        if (e.code === 'REAUTH_REQUIRED') errBox.show('需要重新验证身份，请填写密码后重试。');
        else if (e.code === 'PREVIEW_EXPIRED' || e.code === 'PREVIEW_STALE' || e.code === 'VERSION_CONFLICT') errBox.show(displayError(e) + ' 请关闭后重新预览。');
        else errBox.show(displayError(e));
        if (confirmNeeded && e.code === 'CONFIRMATION_REQUIRED') confirmNeeded.focus();
        await refreshSessionMeta();
      } finally { busy = false; modal.busy = false; btn.disabled = false; btn.textContent = oldText; }
    }
    const cancelBtn = h('button', { class: 'btn', type: 'button', onClick: () => modal.requestClose() }, opts.reopenOnCancel ? '返回编辑' : '取消');
    const confirmBtn = h('button', { class: 'btn ' + (isDangerType(payload.type) ? 'btn-danger' : 'btn-primary'), type: 'button' }, pv.requiresApproval ? '提交审批' : '确认应用');
    confirmBtn.addEventListener('click', () => applyNow(confirmBtn));
    modal.setButtons([]);
    clearNode(modal.footer); modal.footer.classList.remove('hide');
    modal.footer.appendChild(cancelBtn); modal.footer.appendChild(confirmBtn);
    setTimeout(() => { if (confirmNeeded) confirmNeeded.focus(); else if (reauthInput) reauthInput.focus(); else cancelBtn.focus(); }, 0);
    return pv;
  }
  function showChangeResult(data, onDone) {
    const modal = createModal({ title: '变更已应用' });
    const statusMap = { succeeded: ['成功', 'green'], partial_success: ['部分成功', 'orange'], failed: ['失败', 'red'], result_unverified: ['结果待核对', 'orange'] };
    const st = statusMap[data.status] || [data.status, 'gray'];
    const kids = [
      h('div', { class: 'inline-fields' }, badge(st[0], st[1]), h('span', { class: 'muted' }, '策略版本 ' + data.version), data.verification ? badge(data.verification === 'WAITING_FOR_RULE_SYNC' ? '等待设备同步' : '立即生效', 'blue') : null),
      data.warnings && data.warnings.length ? notice(h('ul', { class: 'warning-list' }, data.warnings.map((w) => h('li', null, w))), 'warning') : null,
    ];
    if (data.secrets && data.secrets.activationCode) {
      kids.push(h('div', { class: 'notice notice-warning' },
        h('div', null, h('strong', null, '一次性激活码（仅显示一次）：')),
        h('div', { class: 'copy-row' }, h('div', { class: 'code-block' }, data.secrets.activationCode), copyButton(data.secrets.activationCode, '复制激活码')),
        data.secrets.activationExpiresAt ? h('div', { class: 'small muted' }, '过期时间：' + fmtTime(data.secrets.activationExpiresAt) + '（15 分钟内仅可使用一次）') : null,
        data.secrets.username ? h('div', { class: 'small muted' }, '账户：' + data.secrets.username + ' · 请使用激活码和用户名激活账户') : null));
    }
    if (data.secrets && data.secrets.deviceToken) {
      kids.push(h('div', { class: 'notice notice-warning' },
        h('div', null, h('strong', null, '设备令牌（仅显示一次，请立即复制并填入 ESP32 的「设备接入」）：')),
        h('div', { class: 'copy-row' }, h('div', { class: 'code-block' }, data.secrets.deviceToken), copyButton(data.secrets.deviceToken, '复制令牌')),
        h('div', { class: 'small muted' }, '管理编号：' + (data.secrets.deviceId || '—') + (data.secrets.displayName ? ' · ' + data.secrets.displayName : ''))));
    }
    if (data.secrets && data.secrets.backup) {
      kids.push(notice('已创建备份：' + data.secrets.backup.id, 'success'));
    }
    kids.push(h('div', { class: 'small muted' }, '操作编号：' + data.operationId + (data.changeId ? ' · 变更编号：' + data.changeId : '')));
    modal.setBody(kids);
    modal.setButtons([{ label: '完成', className: 'btn btn-primary', onClick: () => { modal.close(); if (onDone) onDone(data); } }]);
  }

  async function openActionFlow(opts) {
    // opts: {action, targets, params, reason?, title, description, onDone}
    let reason = opts.reason || '';
    const modal = createModal({ title: opts.title || ACTION_LABELS[opts.action] || '运行处置', size: 'lg' });
    const errBox = modalErrorBox();
    let preview = null;
    let reauthInput = null, confirmInput = null;
    const backToReason = () => {
      const ta = textArea({ placeholder: '请填写操作原因（必填）' }); ta.value = reason;
      modal.setTitle(opts.title || ACTION_LABELS[opts.action] || '运行处置');
      modal.setBody(opts.description ? notice(opts.description) : null, formRow('操作原因', ta, '操作原因将写入审计记录。', true), errBox.node);
      modal.setButtons([]);
      clearNode(modal.footer); modal.footer.classList.remove('hide');
      const cancel = h('button', { class: 'btn', type: 'button', onClick: () => modal.requestClose() }, '取消');
      const next = h('button', { class: 'btn btn-primary', type: 'button' }, '预览影响');
      next.addEventListener('click', async () => {
        errBox.clear();
        reason = ta.value.trim();
        if (!reason) { errBox.show('请填写操作原因。'); ta.focus(); return; }
        next.disabled = true; next.textContent = '加载中…';
        try { await loadPreview(); } catch (e) { errBox.show(displayError(e)); next.disabled = false; next.textContent = '预览影响'; }
      });
      modal.footer.appendChild(cancel); modal.footer.appendChild(next);
      setTimeout(() => ta.focus(), 0);
    };
    const loadPreview = async () => {
      const body = { action: opts.action, reason, targets: opts.targets || [] };
      if (opts.params) Object.assign(body, opts.params);
      preview = await api('POST', '/actions/preview', body);
      renderPreview();
    };
    const renderPreview = () => {
      modal.setTitle('确认执行 · ' + (ACTION_LABELS[opts.action] || opts.action));
      const imp = preview.impact || {};
      const items = imp.items || [];
      const keys = items.length ? Object.keys(items[0]) : [];
      const itemCols = keys.map((k) => ({ label: labelForImpactKey(k), render: (r) => String(r[k] === undefined || r[k] === null ? '—' : r[k]) }));
      reauthInput = preview.requiresReauth ? h('input', { class: 'input', type: 'password', autocomplete: 'current-password', placeholder: '当前账户密码' }) : null;
      confirmInput = preview.confirmHint ? h('input', { class: 'input', type: 'text', autocomplete: 'off', placeholder: preview.confirmType === 'count' ? '输入对象数量' : '输入对象名称' }) : null;
      const confirmHintText = preview.confirmType === 'count' ? '请输入受影响对象数量以确认：' + preview.confirmHint : '请输入对象名称以确认：' + preview.confirmHint;
      const kids = [
        h('div', { class: 'notice' }, h('strong', null, '操作原因：'), reason),
        preview.requiresReauth ? notice('此操作需要重新验证身份。', 'warning') : null,
        section('影响对象', items.length ? dataTable(itemCols, items, { empty: '无受影响对象' }) : h('div', { class: 'muted' }, '无受影响对象')),
        confirmInput ? formRow('确认操作', confirmInput, confirmHintText, true) : null,
        reauthInput ? formRow('重新验证身份', reauthInput, '敏感操作需要重新输入当前密码，验证结果 5 分钟内有效。', true) : null,
        errBox.node,
      ];
      modal.setBody(kids);
      clearNode(modal.footer); modal.footer.classList.remove('hide');
      const back = h('button', { class: 'btn', type: 'button', onClick: () => { errBox.clear(); backToReason(); } }, '返回修改');
      const exec = h('button', { class: 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary'), type: 'button' }, '执行');
      exec.addEventListener('click', async () => {
        errBox.clear();
        const confirm = confirmInput ? confirmInput.value : '';
        if (confirmInput && confirm !== preview.confirmHint) { errBox.show(confirmHintText + '（当前输入不匹配）'); confirmInput.focus(); return; }
        const password = reauthInput ? reauthInput.value : '';
        if (reauthInput && !password) { errBox.show('请输入当前密码以重新验证身份。'); reauthInput.focus(); return; }
        exec.disabled = true; modal.busy = true; const old = exec.textContent; exec.textContent = '执行中…';
        try {
          if (preview.requiresReauth) await ensureReauth(password);
          const data = await api('POST', '/actions/execute', { previewId: preview.previewId, confirm: confirm || undefined }, { idempotencyKey: genIdem() });
          modal.busy = false; modal.close();
          showActionResult(data, opts.onDone);
        } catch (e) {
          if (e.code === 'REAUTH_REQUIRED') errBox.show('需要重新验证身份，请填写密码后重试。');
          else errBox.show(displayError(e));
          exec.disabled = false; modal.busy = false; exec.textContent = old;
          await refreshSessionMeta();
        }
      });
      modal.footer.appendChild(back); modal.footer.appendChild(exec);
      setTimeout(() => { if (confirmInput) confirmInput.focus(); else if (reauthInput) reauthInput.focus(); else back.focus(); }, 0);
    };
    if (opts.reason) {
      modal.busy = true;
      try { await loadPreview(); } catch (e) { modal.busy = false; errBox.show(displayError(e)); modal.setBody(errBox.node); modal.setButtons([{ label: '关闭', className: 'btn', onClick: () => modal.close() }]); return; }
      modal.busy = false;
    } else {
      backToReason();
    }
  }
  function labelForImpactKey(k) {
    const map = { ref: '连接编号', state: '状态', deviceId: '设备', ruleId: '规则', port: '端口', willClose: '将关闭', online: '在线', willDisconnect: '将断开', alertId: '告警编号', name: '名称', severity: '级别', status: '状态', sessionId: '会话编号', username: '账户', willRevoke: '将注销', target: '目标', code: '结果码', message: '说明' };
    return map[k] || k;
  }
  function showActionResult(data, onDone) {
    const modal = createModal({ title: '操作结果' });
    const stMap = { succeeded: ['成功', 'green'], partial_success: ['部分成功', 'orange'], failed: ['失败', 'red'] };
    const st = stMap[data.status] || [data.status, 'gray'];
    const items = data.items || [];
    const cols = [
      { label: '对象', render: (r) => r.target || '—' },
      { label: '结果', render: (r) => badge(statusText(r.status), statusColor(r.status)) },
      { label: '代码/说明', render: (r) => (r.code || '') + (r.message ? (r.code ? ' · ' : '') + r.message : '') || '—' },
    ];
    const kids = [
      h('div', { class: 'inline-fields' }, badge(st[0], st[1]), data.error ? h('span', { class: 'muted' }, data.error) : null),
      data.status === 'partial_success' ? notice('本次操作部分成功：请逐项查看结果，未成功的对象不会自动重试。', 'warning') : null,
      section('逐项结果', dataTable(cols, items, { empty: '没有逐项结果' })),
      h('div', { class: 'small muted' }, '操作编号：' + data.operationId + ' · 幂等键查询：/boss/api/v1/operations?key=…'),
    ];
    if (data.secrets && data.secrets.backup) kids.push(notice('已创建备份：' + data.secrets.backup.id, 'success'));
    modal.setBody(kids);
    modal.setButtons([{ label: '完成', className: 'btn btn-primary', onClick: () => { modal.close(); if (onDone) onDone(data); } }]);
  }
  function statusText(s) {
    return ({ succeeded: '已完成', success: '成功', closed: '已关闭', canceled: '已取消', already_ended: '已结束', failed: '失败', not_found: '不存在', pending_approval: '等待审批', acknowledged: '已确认', assigned: '已指派', silenced: '已静默', revoked: '已注销', created: '已创建', reloaded: '已重载' }[s]) || s;
  }
  function statusColor(s) {
    if (['succeeded', 'success', 'closed', 'canceled', 'acknowledged', 'assigned', 'silenced', 'revoked', 'created', 'reloaded'].includes(s)) return 'green';
    if (['partial_success', 'already_ended', 'pending_approval', 'queued', 'pending', 'running', 'result_unverified'].includes(s)) return 'orange';
    if (['failed', 'not_found', 'failing'].includes(s)) return 'red';
    return 'gray';
  }
  async function quickAction(action, targets, opts) {
    opts = opts || {};
    return openActionFlow(Object.assign({ action, targets, title: opts.title, description: opts.description, danger: opts.danger, params: opts.params, reason: opts.reason, onDone: opts.onDone }, opts));
  }
  function askReasonModal(title, description, defaultReason, onConfirm, opts) {
    opts = opts || {};
    const modal = createModal({ title });
    const err = modalErrorBox();
    const ta = textArea({ placeholder: '操作原因（必填）' }); ta.value = defaultReason || '';
    modal.setBody(description ? notice(description) : null, formRow('操作原因', ta, '将写入审计记录。', true), err.node);
    const cancel = h('button', { class: 'btn', type: 'button', onClick: () => modal.close() }, '取消');
    const ok = h('button', { class: 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary'), type: 'button' }, opts.confirmLabel || '下一步');
    ok.addEventListener('click', async () => {
      err.clear(); const reason = ta.value.trim();
      if (!reason) { err.show('请填写操作原因。'); ta.focus(); return; }
      ok.disabled = true;
      try {
        modal.close();
        await onConfirm(reason);
      } catch (e) { modal.close(); toast(displayError(e), 'error'); }
    });
    modal.footer.appendChild(cancel); modal.footer.appendChild(ok);
    setTimeout(() => ta.focus(), 0);
  }

  // ---------------------------------------------------------------------------
  // Shared page helpers / charts
  // ---------------------------------------------------------------------------
  function parseRouteQueryString(route) {
    const idx = route.indexOf('?');
    const path = idx >= 0 ? route.slice(0, idx) : route;
    const q = idx >= 0 ? parseQueryString(route.slice(idx + 1)) : {};
    return { path, query: q };
  }
  function sparkSvg(series, seriesDefs) {
    const W = 600, H = 130, pad = 8;
    const svg = svgEl('svg', { class: 'spark', viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': '趋势图' });
    svg.appendChild(svgEl('line', { class: 'spark-grid', x1: 0, y1: pad, x2: W, y2: pad }));
    svg.appendChild(svgEl('line', { class: 'spark-grid', x1: 0, y1: H - pad, x2: W, y2: H - pad }));
    const n = series.length;
    if (!n) return svg;
    let max = 0;
    for (const def of seriesDefs) for (const v of def.values) if (v > max) max = v;
    if (max <= 0) max = 1;
    for (const def of seriesDefs) {
      const pts = def.values.map((v, i) => {
        const x = n <= 1 ? pad : pad + (W - pad * 2) * (i / (n - 1));
        const y = H - pad - (H - pad * 2) * (v / max);
        return x.toFixed(1) + ',' + y.toFixed(1);
      }).join(' ');
      svg.appendChild(svgEl('polyline', { class: def.cls, points: pts }));
    }
    return svg;
  }
  function renderSparkPanel(tr) {
    const series = tr.series || [];
    const ups = series.map((b) => Number(b.maxRateUpBps || 0));
    const downs = series.map((b) => Number(b.maxRateDownBps || 0));
    const sum = tr.summary || {};
    return h('div', null,
      h('div', { class: 'stat-grid' },
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '设备 → 客户端峰值'), h('div', { class: 'stat-value' }, fmtRateBps(sum.maxRateUpBps))),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '客户端 → 设备峰值'), h('div', { class: 'stat-value' }, fmtRateBps(sum.maxRateDownBps))),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '区间流量 设备→客户端'), h('div', { class: 'stat-value' }, fmtBytes(sum.bytesUp))),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '区间流量 客户端→设备'), h('div', { class: 'stat-value' }, fmtBytes(sum.bytesDown)))),
      series.length ? h('div', { class: 'chart-wrap' }, sparkSvg(series, [{ cls: 'spark-up', values: ups }, { cls: 'spark-down', values: downs }]))
        : h('div', { class: 'empty-state' }, '暂无采样数据'),
      h('div', { class: 'legend' },
        h('span', null, h('span', { class: 'legend-dot dot-up' }), '设备 → 客户端 (bytesUp)'),
        h('span', null, h('span', { class: 'legend-dot dot-down' }), '客户端 → 设备 (bytesDown)'),
        h('span', null, '峰值并发 ' + (sum.peakActive || 0) + ' · 排队峰值 ' + (sum.peakQueued || 0))));
  }

  async function pageOverview(query) {
    const headActions = [
      h('button', { class: 'btn', type: 'button', onClick: () => navigate('/traffic') }, '流量分析'),
    ];
    const body = h('div');
    const page = h('div', null, pageHeader({ title: '总览', breadcrumb: '工作台', autoRefresh: true, actions: headActions, onRefresh: true }), body);
    async function load(poll) {
      const data = await api('GET', '/overview', undefined, { poll: !!poll });
      render(data);
      return data;
    }
    function render(data) {
      clearNode(body);
      const global = data.global;
      if (data.restricted) body.appendChild(notice('当前账户仅可查看权限范围内（所属设备组）的数据；全局容量、其他组名称与数量已隐藏。'));
      // Todos
      const todos = data.todos || [];
      const todoPanel = h('div', { class: 'panel section' },
        h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '待处理'), todos.length ? h('span', { class: 'badge badge-orange' }, todos.length + ' 类事项') : badge('无需处理', 'green')),
        todos.length ? h('div', { class: 'stat-grid' }, todos.map((td) => {
          const b = h('button', { class: 'stat stat-link', type: 'button', onClick: () => { const r = parseRouteQueryString(td.route || '/overview'); navigate(r.path, r.query); } },
            h('div', { class: 'stat-label' }, td.label), h('div', { class: 'stat-value' }, td.count), h('div', { class: 'stat-sub' }, '点击查看 →'));
          return b;
        })) : h('div', { class: 'muted' }, '当前没有受影响的入口、离线设备或到期证书。'));
      body.appendChild(todoPanel);
      // Metric tiles
      const dev = data.devices || {};
      const ent = data.entries || {};
      const ses = data.sessions || {};
      body.appendChild(h('div', { class: 'stat-grid section' },
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '设备' ), h('div', { class: 'stat-value' }, '在线 ' + dev.online + ' / ' + dev.total), h('div', { class: 'stat-sub' }, '心跳暂停 ' + dev.paused + ' · 离线 ' + dev.offline + ' · 停用/过期 ' + dev.disabled)),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '公网入口'), h('div', { class: 'stat-value' }, '已监听 ' + ent.listening + ' / ' + ent.total), h('div', { class: 'stat-sub' }, '失败 ' + ent.failed + ' · 暂停 ' + ent.paused)),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '会话'), h('div', { class: 'stat-value' }, '活动 ' + ses.active + ' + 待配对 ' + ses.pending), h('div', { class: 'stat-sub' }, '排队 ' + ses.queued + (ses.maxSessions !== null && ses.maxSessions !== undefined ? ' · 上限 ' + ses.maxSessions : ' · 全局上限已隐藏'))),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '实时流量'), h('div', { class: 'stat-value' }, data.traffic && data.traffic.latest ? fmtRateBps(data.traffic.latest.rateUpBps) : '—'), h('div', { class: 'stat-sub' }, data.traffic && data.traffic.latest ? '设备→客户端（up）；客户端→设备 ' + fmtRateBps(data.traffic.latest.rateDownBps) : '尚未采样' + (data.traffic && !data.traffic.ratesVisible ? '（全局速率仅系统管理员可见）' : '')))));
      // Affected entries
      const affected = data.affectedEntries || [];
      const affTable = dataTable([
        { label: '入口', render: (e) => h('a', { href: '#/entries?entry=' + encodeURIComponent(e.entryId), onClick: (ev) => { ev.preventDefault(); navigate('/entries', { entry: e.entryId }); } }, e.name) },
        { label: '设备', render: (e) => e.deviceId },
        { label: '端口', render: (e) => String(e.remotePort) },
        { label: '当前原因', render: (e) => codeBadge(e.reason) },
        { label: '状态', render: (e) => statusBadge({ planned: ['计划', 'blue'], waiting_sync: ['等待同步', 'blue'], syncing: ['同步中', 'blue'], failed: ['失败', 'red'], paused: ['暂停', 'orange'], listening: ['监听中', 'green'] }, e.status) },
        { label: '更新时间', render: (e) => timeEl(e.updatedAt) },
        { label: '操作', render: (e) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/ports', { port: e.remotePort }) }, '查占用'),
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'entry', target: e.entryId }) }, '诊断')) },
      ], affected, { empty: '没有受影响的入口' });
      body.appendChild(section('受影响入口', affTable, h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/entries', { status: 'failed' }) }, '查看全部入口')));
      // Trend + node health
      const trendPanel = h('div', { class: 'grid grid-2 section' },
        h('div', { class: 'panel' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '近 1 小时趋势'), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/traffic') }, '按设备查看用量')), global && data.trend ? renderSparkPanel(data.trend) : h('div', { class: 'muted' }, '全局流量趋势仅系统管理员可见。')),
        h('div', { class: 'panel' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '节点健康')),
          kvGrid([
            ['节点', (data.node.displayName || '—') + (data.node.environment ? ' · ' + data.node.environment : '')],
            ['策略版本', 'v' + data.node.policyVersion + ' · ' + (data.node.restricted ? '范围受限' : (data.node.mode === 'readOnly' ? '只读模式' : '可管理模式'))],
            ['接入证书', global && data.node.accessCertificate && data.node.accessCertificate.available ? (data.node.accessCertificate.expired ? badge('已过期', 'red') : badge('有效', 'green')) : '—'],
            ['管理证书', global && data.node.adminCertificate && data.node.adminCertificate.available ? (data.node.adminCertificate.expired ? badge('已过期', 'red') : badge('有效', 'green')) : '—'],
            ['到期提醒', (data.certificatesExpiring || []).length ? (data.certificatesExpiring.length + ' 张证书将在 7 天内到期') : '无'],
          ])));
      body.appendChild(trendPanel);
      // Recent changes
      const changes = data.recentChanges || [];
      body.appendChild(section('最近变更', dataTable([
        { label: '时间', render: (c) => timeEl(c.createdAt) },
        { label: '类型', render: (c) => CHANGE_TYPE_LABELS[c.type] || c.type },
        { label: '原因', render: (c) => c.reason },
        { label: '操作人', render: (c) => c.actor },
        { label: '状态', render: (c) => badge(statusText(c.status), statusColor(c.status)) },
        { label: '核实', render: (c) => c.verification === 'WAITING_FOR_RULE_SYNC' ? badge('等待设备同步', 'orange') : badge('立即生效', 'green') },
      ], changes, { empty: '暂无变更记录' }), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/changes') }, '变更历史')));
    }
    const data0 = await load(false);
    return { node: page, refresh: async (o) => { await load(o && o.poll); }, sampled: data0.sampledAt };
  }

  // ---------------------------------------------------------------------------
  // Devices
  // ---------------------------------------------------------------------------
  async function pageDevices(query) {
    const params = new URLSearchParams();
    if (query.q) params.set('q', query.q);
    if (query.group) params.set('group', query.group);
    if (query.status) params.set('status', query.status);
    if (query.authStatus) params.set('authStatus', query.authStatus);
    if (query.cursor) params.set('cursor', query.cursor);
    params.set('limit', '50');
    const data = await api('GET', '/devices?' + params.toString());
    const groupsData = await api('GET', '/groups').catch(() => ({ items: [] }));
    const selected = new Set();
    let currentData = data;
    const groups = groupsData.items || [];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageDevices);
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);

    const qInput = textInput({ value: query.q || '', placeholder: '管理编号、上报设备 ID、名称或标签', 'aria-label': '搜索设备' });
    const groupSel = selectInput([{ value: '', label: '全部组' }].concat(groups.map((g) => ({ value: g.id, label: g.name, selected: query.group === g.id }))));
    const statusSel = selectInput([
      { value: '', label: '全部状态' }, { value: 'pending_binding', label: '待绑定' }, { value: 'online', label: '在线' }, { value: 'heartbeat_paused', label: '心跳暂停' },
      { value: 'offline', label: '离线' }, { value: 'disabled', label: '停用/过期' },
    ].map((o) => Object.assign(o, { selected: query.status === o.value })));
    const authSel = selectInput([
      { value: '', label: '全部授权状态' }, { value: 'valid', label: '有效' }, { value: 'expiring', label: '即将到期' },
      { value: 'expired', label: '已过期' }, { value: 'disabled', label: '已停用' },
    ].map((o) => Object.assign(o, { selected: query.authStatus === o.value })));
    const filterForm = h('form', { class: 'filters', novalidate: true },
      filterField('搜索', qInput), filterField('所属组', groupSel), filterField('控制状态', statusSel), filterField('授权状态', authSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'),
      h('button', { class: 'btn', type: 'button', onClick: () => navigate('/devices') }, '重置'));
    filterForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const q = { q: qInput.value.trim(), group: groupSel.value, status: statusSel.value, authStatus: authSel.value };
      navigate('/devices', q);
    });
    const selCount = h('span', { class: 'muted small' }, '未选择设备');
    const batchDisableBtn = h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', disabled: true }, '批量停用');
    const batchEnableBtn = h('button', { class: 'btn btn-sm', type: 'button', disabled: true }, '批量启用');
    const batchClearBtn = h('button', { class: 'btn btn-sm btn-ghost', type: 'button', disabled: true }, '清除选择');
    batchDisableBtn.classList.add('js-fresh-only'); batchEnableBtn.classList.add('js-fresh-only');
    const rowsWrap = h('div');
    const pagerWrap = h('div');
    const page = h('div', null,
      pageHeader({
        title: '设备列表', breadcrumb: '设备管理 / 设备列表', autoRefresh: true, onRefresh: true,
        actions: canManage ? [h('button', { class: 'btn btn-primary', type: 'button', onClick: () => navigate('/devices/new') }, '＋ 登记设备')] : [],
      }),
      h('div', { class: 'panel section' }, filterForm),
      h('div', { class: 'toolbar' },
        h('div', { class: 'toolbar-left' }, selCount, batchEnableBtn, batchDisableBtn, batchClearBtn),
        h('div', { class: 'toolbar-right' }, h('span', { class: 'small muted' }, '选择默认仅限当前页'))),
      rowsWrap, pagerWrap);

    function updateSelectionUI() {
      state.hasSelection = selected.size > 0;
      selCount.textContent = selected.size ? '已选 ' + selected.size + ' 台' : '未选择设备';
      batchDisableBtn.disabled = selected.size === 0;
      batchEnableBtn.disabled = selected.size === 0;
      batchClearBtn.disabled = selected.size === 0;
    }
    batchClearBtn.addEventListener('click', () => { selected.clear(); render(false); });
    batchEnableBtn.addEventListener('click', () => runBatchDeviceFlow('device.enable', Array.from(selected)));
    batchDisableBtn.addEventListener('click', () => runBatchDeviceFlow('device.disable', Array.from(selected)));

    function actionButtons(row) {
      const btns = [h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/devices/' + encodeURIComponent(row.id)) }, '详情')];
      if (canManage) {
        btns.push(h('button', { class: 'btn btn-sm ' + (row.enabled ? 'btn-danger-outline' : ''), type: 'button', onClick: () => {
          const type = row.enabled ? 'device.disable' : 'device.enable';
          askReasonModal(type === 'device.disable' ? '停用设备 · ' + row.id : '启用设备 · ' + row.id,
            type === 'device.disable' ? '停用后将持续拒绝该设备认证并撤销其全部监听与会话，恢复需重新启用并等待设备认证。' : '启用授权后将等待设备重新连接并认证。',
            '', async (reason) => {
              await openChangeFlow({ type, deviceId: row.id, reason }, { onApplied: () => reloadPage(false) });
            }, { danger: type === 'device.disable', confirmLabel: '预览变更' });
        } }, row.enabled ? '停用' : '启用'));
      }
      return h('div', { class: 'cell-actions' }, btns);
    }
    function render(data) {
      currentData = data;
      const rows = data.items || [];
      // Remove stale selections not in current rows? Keep only visible to be safe.
      const visibleIds = new Set(rows.map((r) => r.id));
      for (const id of Array.from(selected)) if (!visibleIds.has(id)) selected.delete(id);
      if (selected.size === 0) updateSelectionUI(); else updateSelectionUI();
      const cols = [
        { label: '选择', render: (r) => {
          const cb = h('input', { type: 'checkbox', checked: selected.has(r.id), 'aria-label': '选择设备 ' + r.id });
          cb.addEventListener('change', () => { if (cb.checked) selected.add(r.id); else selected.delete(r.id); updateSelectionUI(); const tr = cb.closest('tr'); if (tr) tr.classList.toggle('selected', cb.checked); });
          return cb;
        } },
        { label: '设备名称', render: (r) => h('div', null, h('a', { href: '#/devices/' + encodeURIComponent(r.id), onClick: (e) => { e.preventDefault(); navigate('/devices/' + encodeURIComponent(r.id)); } }, r.displayName), h('div', { class: 'small muted mono' }, r.deviceId || '待绑定' ) ) },
        { label: '状态', render: (r) => h('div', { class: 'inline-fields' }, statusBadge(CONTROL_STATE, r.controlState), statusBadge(AUTH_STATUS, r.authStatus), r.businessState && r.businessState !== 'waiting_sync' ? statusBadge(BUSINESS_STATE, r.businessState) : null) },
        { label: '最近上报 / 规则', render: (r) => h('div', null, h('div', { class: 'small' }, r.lastReportedAt ? timeEl(r.lastReportedAt) : '—'), h('div', { class: 'small muted' }, '规则 ' + (r.ruleCount || 0))) },
        { label: '活动会话', render: (r) => String(r.activeSessions || 0) + (r.queued ? ' (+' + r.queued + ' 排队)' : '') },
        { label: '固件', secondary: true, render: (r) => r.firmware || '—' },
        { label: '所属组', secondary: true, render: (r) => r.groupName || '未分组' },
        { label: '操作', render: actionButtons },
      ];
      setKids(rowsWrap, dataTable(cols, rows, { empty: query.q || query.group || query.status || query.authStatus ? '没有匹配当前筛选条件的设备' : '尚未登记设备' }));
      setKids(pagerWrap, pagerBar(data.total, data.nextCursor, !!query.cursor, (next) => navigate('/devices', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    async function load(poll) {
      const d = await api('GET', '/devices?' + params.toString(), undefined, { poll: !!poll });
      render(d);
      return d;
    }
    async function reloadPage(poll) { await load(poll); }
    render(data);
    return {
      node: page, sampled: new Date().toISOString(),
      refresh: async (o) => { await load(o && o.poll); },
      cleanup: () => { state.hasSelection = false; },
    };
  }
  async function runBatchDeviceFlow(type, ids) {
    if (!ids.length) return;
    const title = (type === 'device.disable' ? '批量停用设备' : '批量启用设备') + '（' + ids.length + ' 台）';
    const modal = createModal({ title });
    const err = modalErrorBox();
    const reasonInput = textArea({ placeholder: '批量操作原因（必填）' });
    const pwdInput = type === 'device.disable' ? h('input', { class: 'input', type: 'password', autocomplete: 'current-password', placeholder: '当前账户密码' }) : null;
    modal.setBody(
      notice('将依次对以下设备执行变更（每台设备重新校验预览与授权）：' + ids.join('、') + '。部分失败将逐项报告，不会渲染为全部成功。', 'warning'),
      formRow('操作原因', reasonInput, '写入每台设备的审计记录。', true),
      pwdInput ? formRow('重新验证身份', pwdInput, '停用为敏感操作，需要重新验证当前密码。', true) : null,
      err.node);
    const cancel = h('button', { class: 'btn', type: 'button', onClick: () => modal.close() }, '取消');
    const ok = h('button', { class: 'btn ' + (type === 'device.disable' ? 'btn-danger' : 'btn-primary'), type: 'button' }, '开始执行');
    ok.addEventListener('click', async () => {
      err.clear();
      const reason = reasonInput.value.trim();
      if (!reason) { err.show('请填写操作原因。'); reasonInput.focus(); return; }
      if (pwdInput && !pwdInput.value) { err.show('请输入当前密码。'); pwdInput.focus(); return; }
      modal.busy = true; ok.disabled = true; ok.textContent = '执行中…';
      try {
        if (pwdInput) await ensureReauth(pwdInput.value);
        const results = [];
        for (const id of ids) {
          try {
            const meta = await api('GET', '/policy/version', undefined, { poll: true });
            state.etag = meta.etag;
            const pv = await api('POST', '/changes/preview', { type, reason, deviceId: id }, { ifMatch: state.etag });
            const res = await api('POST', '/changes/apply', { previewId: pv.previewId, confirm: id }, { ifMatch: state.etag, idempotencyKey: genIdem() });
            if (res.etag) state.etag = res.etag;
            results.push(res);
          } catch (e) {
            results.push({ status: 'failed', error: displayError(e), deviceId: id });
          }
        }
        const failed = results.filter((r) => r.status !== 'succeeded' && r.status !== 'pending_approval');
        const succeeded = results.length - failed.length;
        modal.busy = false; modal.close();
        const summary = h('div', null,
          h('div', { class: 'inline-fields' }, badge(succeeded === results.length ? '全部成功' : (succeeded > 0 ? '部分成功' : '失败'), succeeded === results.length ? 'green' : (succeeded > 0 ? 'orange' : 'red')), h('span', { class: 'muted' }, '成功 ' + succeeded + ' / ' + results.length)),
          h('ul', { class: 'warning-list' }, results.map((r, i) => h('li', null, ids[i] + '：' + (r.status === 'succeeded' ? '成功（策略版本 ' + r.version + '）' : (r.status === 'pending_approval' ? '已提交审批' : '失败 — ' + (r.error || '未知错误')))))));
        const resModal = createModal({ title: '批量操作结果' });
        resModal.setBody(summary);
        resModal.setButtons([{ label: '完成', className: 'btn btn-primary', onClick: () => { resModal.close(); mountRoute(); } }]);
      } catch (e) {
        err.show(displayError(e)); modal.busy = false; ok.disabled = false; ok.textContent = '开始执行';
      }
    });
    modal.footer.appendChild(cancel); modal.footer.appendChild(ok);
    setTimeout(() => reasonInput.focus(), 0);
  }

  async function pageDeviceCreate() {
    if (!(state.capabilities && state.capabilities.permissions.manageDevices)) {
      return { node: h('div', { class: 'panel' }, notice('当前角色不能登记设备。', 'warning')), realtime: false };
    }
    const groupsData = await api('GET', '/groups').catch(() => ({ items: [] }));
    const groups = groupsData.items || [];
    const nameInput = textInput({ placeholder: '例如 办公室 NAS（可留空自动生成）' });
    const groupSel = selectInput([{ value: '', label: '未分组（系统管理员）' }].concat(groups.map((g) => ({ value: g.id, label: g.name }))));
    const tagsInput = textInput({ placeholder: '用逗号分隔，如 office, nas' });
    const errBox = modalErrorBox();
    const form = h('form', { novalidate: true },
      section('添加设备', h('div', null,
        h('div', { class: 'form-grid' },
          formRow('设备名称', nameInput, '可留空自动生成，仅用于管理端辨认', false),
          formRow('所属组', groupSel, '分组沿用当前管理员的权限范围', false),
          formRow('标签', tagsInput, '用逗号分隔', false)),
        notice('提交后将一次性生成并显示设备令牌。复制令牌并粘贴到已联网 ESP32 的「内网穿透 → 设备接入」即可完成绑定；令牌只显示本次响应，之后无法再次查看。'))),
      section('确认', h('div', null, notice('新设备默认使用域名模式并自动启用。首次绑定前不会开放任何业务；规则与子域名均在 ESP32 上配置。'), errBox.node)),
      h('div', { class: 'toolbar' },
        h('button', { class: 'btn', type: 'button', onClick: () => navigate('/devices') }, '取消'),
        h('button', { class: 'btn btn-primary', type: 'submit' }, '添加设备并生成令牌')));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errBox.clear();
      try {
        const device = {
          displayName: nameInput.value.trim(), groupId: groupSel.value,
          tags: parseCsvList(tagsInput.value), purpose: '',
        };
        if (!device.displayName) delete device.displayName;
        await openChangeFlow({ type: 'device.create', reason: '添加设备并签发接入令牌', device }, { onApplied: () => { navigate('/devices'); } });
      } catch (err) { errBox.show(err.message || String(err)); }
    });
    const page = h('div', null,
      pageHeader({ title: '添加设备', breadcrumb: '设备管理 / 设备列表 / 添加设备', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/devices') }, '返回设备列表')] }),
      form);
    return { node: page, realtime: false };
  }
  function expiresFromInput(v) {
    if (!v) return '';
    const iso = fromLocalInput(v);
    if (!iso) throw new Error('有效期时间格式无效');
    return iso;
  }

  async function pageDeviceDetail(id, query) {
    if (!canReadUI()) {
      return { node: h('div', { class: 'panel' }, notice('当前角色无权查看设备。', 'warning')), realtime: false };
    }
    let data;
    try { data = await api('GET', '/devices/' + encodeURIComponent(id)); }
    catch (e) {
      if (e.status === 404) return { node: h('div', { class: 'panel' }, notice('设备不存在或不在您的权限范围内。', 'warning'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/devices') }, '返回设备列表')), realtime: false };
      throw e;
    }
    let activeTab = query.tab || 'overview';
    const tabs = [
      ['overview', '概况'], ['auth', '授权与凭据'], ['entries', '入口与规则'], ['sessions', '会话'], ['traffic', '流量'], ['events', '事件'], ['changes', '变更'],
    ];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageDevices);
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);
    const contentWrap = h('div');
    const tabBar = h('div', { class: 'tabs', role: 'tablist' });
    const actionsWrap = h('div', { class: 'page-actions' });
    let latest = data;

    function renderTabs() {
      clearNode(tabBar);
      for (const [key, label] of tabs) {
        const b = h('button', { class: 'tab' + (activeTab === key ? ' active' : ''), type: 'button', role: 'tab', 'aria-selected': activeTab === key ? 'true' : 'false' }, label);
        b.addEventListener('click', () => { activeTab = key; renderTabs(); renderTab(); });
        tabBar.appendChild(b);
      }
    }
    function renderActions() {
      clearNode(actionsWrap);
      actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => navigate('/devices') }, '返回设备列表'));
      if (canManage) {
        actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => openDeviceEditDrawer(latest, () => load(false)) }, '编辑'));
        actionsWrap.appendChild(h('button', { class: 'btn ' + (latest.enabled ? 'btn-danger-outline' : 'btn-primary'), type: 'button', onClick: () => {
          const type = latest.enabled ? 'device.disable' : 'device.enable';
          askReasonModal(type === 'device.disable' ? '停用设备 · ' + latest.id : '启用设备 · ' + latest.id,
            type === 'device.disable' ? '停用后持续拒绝认证并撤销该设备全部监听与会话。' : '启用后等待设备重新认证。', '',
            async (reason) => { await openChangeFlow({ type, deviceId: latest.id, reason }, { onApplied: () => load(false) }); },
            { danger: type === 'device.disable', confirmLabel: '预览变更' });
        } }, latest.enabled ? '停用' : '启用'));
        actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => openDeviceRenewDrawer(latest, () => load(false)) }, '续期'));
        actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => askReasonModal('重新签发令牌 · ' + (latest.deviceId || latest.id), '将撤销旧令牌并签发新的设备令牌，当前控制连接会断开等待设备使用新令牌重新认证。新令牌只显示一次。', '', async (reason) => { await openChangeFlow({ type: 'device.credentials.issue', deviceId: latest.id, reason }, { onApplied: () => load(false) }); }) }, '重新签发令牌'));
        actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => askReasonModal('更换硬件 · ' + latest.id, '将解除旧设备 ID 绑定、撤销旧令牌并签发新令牌；旧会话随之失效。请仅在更换 ESP32 硬件时使用。', '', async (reason) => { await openChangeFlow({ type: 'device.reissue', deviceId: latest.id, reason }, { onApplied: () => load(false) }); }) }, '更换硬件'));
        if (latest.mode !== 'domain') {
          actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => askReasonModal('切换为域名模式 · ' + latest.id, '将撤销该设备全部旧入口、旧令牌和旧控制连接，转换为域名模式并签发新令牌；新令牌只显示一次。', '', async (reason) => {
            const device = {
              id: latest.id, displayName: latest.displayName, groupId: latest.groupId || '', tags: latest.tags || [],
              purpose: latest.purpose || '', expiresAt: latest.expiresAt || '', enabled: true, registeredOnly: false,
              portRanges: latest.portRanges || [], sourceCidrs: latest.sourceCidrs || [], maxRules: latest.maxRules,
              maxSessions: latest.maxSessions, maxPending: latest.maxPending, maxQueued: latest.maxQueued,
              bandwidthKbps: latest.bandwidthKbps || 0, mode: 'domain',
            };
            await openChangeFlow({ type: 'device.update', deviceId: latest.id, reason, device }, { onApplied: () => load(false) });
          }, { danger: true, confirmLabel: '预览变更' }) }, '切换为域名模式'));
        }
      }
      if (canOperate) {
        actionsWrap.appendChild(h('button', { class: 'btn', type: 'button', onClick: () => openActionFlow({ action: 'control.disconnect', targets: [latest.id], title: '断开控制连接 · ' + latest.id, description: '只结束当前控制代，保留授权；设备可能自动重连。不会改写设备规则代次。', danger: true, onDone: () => load(false) }) }, '断开控制连接'));
      }
      if (canManage) {
        actionsWrap.appendChild(h('button', { class: 'btn btn-danger-outline', type: 'button', onClick: () => {
          askReasonModal('退役设备 · ' + latest.id, '退役将先停用、撤销凭据、解除入口与资源占用、删除授权并保留审计。至少保留一条设备记录。', '',
            async (reason) => { await openChangeFlow({ type: 'device.retire', deviceId: latest.id, reason }, { onApplied: () => navigate('/devices') }); },
            { danger: true, confirmLabel: '预览退役' });
        } }, '退役'));
      }
    }
    function renderTab() {
      clearNode(contentWrap);
      const d = latest;
      if (activeTab === 'overview') {
        contentWrap.appendChild(h('div', { class: 'grid grid-2' },
          h('div', { class: 'panel' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '状态维度')), kvGrid([
            ['授权状态', statusBadge(AUTH_STATUS, d.authStatus)],
            ['控制连接', statusBadge(CONTROL_STATE, d.controlState)],
            ['业务状态', statusBadge(BUSINESS_STATE, d.businessState)],
            ['固件版本', d.firmware || '—（离线或未认证）'],
            ['自报容量', d.capacity ? ('规则 ' + d.capacity.maxRules + ' / 会话 ' + d.capacity.maxSessions + ' / 待配对 ' + d.capacity.maxPending) : '—'],
            ['协商上限', d.negotiatedLimits ? ('规则 ' + d.negotiatedLimits.maxRules + ' / 会话 ' + d.negotiatedLimits.maxSessions + ' / 待配对 ' + d.negotiatedLimits.maxPending + ' / 排队 ' + d.negotiatedLimits.maxQueued) : '—'],
            ['在线状态', statusBadge(CONTROL_STATE, d.controlState)], ['最近上报', d.lastReportedAt ? timeEl(d.lastReportedAt) : '—'], ['规则数', String(d.ruleCount || 0)],
            ['最后关闭原因', d.lastClosedReason ? codeBadge(d.lastClosedReason) : '—'],
          ])),
          h('div', { class: 'panel' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '身份与归属')), kvGrid([
            ['设备 ID（上报）', d.deviceId ? h('span', { class: 'mono' }, d.deviceId) : badge('待绑定', 'blue')],
            ['管理编号', h('span', { class: 'mono' }, d.id)],
            ['显示名称', d.displayName],
            ['所属组', d.groupName || '未分组'],
            ['用途', d.purpose || '—'],
            ['标签', chips(d.tags)],
            ['模式', d.mode === 'domain' ? badge('域名接入', 'blue') : badge('兼容旧模式', 'orange')],
            ['绑定时间', d.boundAt ? timeEl(d.boundAt) : '—'],
            ['有效期', d.expiresAt ? timeEl(d.expiresAt) : '长期有效'],
            ['创建 / 更新', h('span', null, timeEl(d.createdAt), ' / ', timeEl(d.updatedAt))],
          ]))));
        if (d.failedCount > 0 || d.unregisteredRuleCount > 0) {
          contentWrap.appendChild(notice('当前存在 ' + d.failedCount + ' 条失败规则' + (d.unregisteredRuleCount ? '，以及 ' + d.unregisteredRuleCount + ' 条未登记规则' : '') + '。请查看“入口与规则”或运行故障诊断。', 'warning'));
        }
      } else if (activeTab === 'auth') {
        const authRows = d.mode === 'domain' ? [
          ['接入模式', badge('域名模式（固定 link.pubapp.dev:7443）', 'blue')],
          ['设备 ID（上报）', d.deviceId ? h('span', { class: 'mono' }, d.deviceId) : badge('待绑定', 'blue')],
          ['最大规则数', d.maxRules], ['最大会话数', d.maxSessions], ['最大待配对数', d.maxPending],
          ['最大排队数', d.maxQueued], ['带宽上限', d.bandwidthKbps === 0 ? '不限' : d.bandwidthKbps + ' Kbps'],
          ['说明', '域名模式下规则不限制访问来源，也不占用公网端口'],
        ] : [
          ['授权端口段', formatRangesText(d.portRanges)],
          ['允许来源 CIDR', h('div', { class: 'chips' }, (d.sourceCidrs || []).map((s) => h('span', { class: 'chip mono' }, s)))],
          ['最大规则数', d.maxRules], ['最大会话数', d.maxSessions], ['最大待配对数', d.maxPending],
          ['最大排队数', d.maxQueued], ['带宽上限', d.bandwidthKbps === 0 ? '不限' : d.bandwidthKbps + ' Kbps'],
          ['仅已登记入口', d.registeredOnly ? '是' : '否（允许设备策略内的未登记规则）'],
        ];
        contentWrap.appendChild(h('div', { class: 'panel section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '授权范围'),
          d.mode === 'domain' ? null : h('div', { class: 'inline-fields' }, h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/access') }, '查看来源策略'), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/limits') }, '容量与限速'))),
          kvGrid(authRows)));
        const slotCols = [
          { label: '槽位', render: (s) => h('span', { class: 'mono' }, s.id) },
          { label: '备注', render: (s) => s.label || '—' },
          { label: '登记时间', render: (s) => timeEl(s.addedAt) },
          { label: '当前使用', render: (s) => s.usageKnown ? (s.inUse ? badge('当前连接使用中', 'green') : badge('未使用', 'gray')) : badge('离线：使用情况未知', 'gray') },
          { label: '操作', render: (s) => canManage ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => {
            askReasonModal('撤销凭据槽位 · ' + s.id, '撤销后该摘要进入受保护撤销记录，无法通过导入或恢复重新启用。若为当前连接使用的槽位，设备控制连接将被撤销；仅增删未使用槽位不会断线。', '',
              async (reason) => { await openChangeFlow({ type: 'device.credentials.remove', deviceId: d.id, slotId: s.id, reason }, { onApplied: () => load(false) }); },
              { danger: true, confirmLabel: '预览撤销' });
          } }, '移除槽位') : '—' },
        ];
        contentWrap.appendChild(h('div', { class: 'panel section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '凭据槽位（1～2 个）'),
          canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal('重新签发令牌 · ' + (latest.deviceId || latest.id), '将撤销旧令牌并签发新的设备令牌，当前控制连接会断开等待设备使用新令牌重新认证。新令牌只显示一次。', '', async (reason) => { await openChangeFlow({ type: 'device.credentials.issue', deviceId: latest.id, reason }, { onApplied: () => load(false) }); }) }, '重新签发令牌') : null),
          dataTable(slotCols, d.credentialSlots || [], { empty: '尚未登记任何凭据（待登记草稿无法认证）' }),
          h('div', { class: 'small muted section' }, '轮换流程：加入备用摘要 → 设备本地改填新原值并重连 → 确认当前连接使用新槽位 → 删除旧槽位。')));
      } else if (activeTab === 'entries') {
        if (d.mode === 'domain') {
          const ruleCols = [
            { label: '规则 ID', render: (r) => h('span', { class: 'mono' }, r.ruleId) },
            { label: '类型', render: (r) => badge((r.serviceType || 'tcp').toUpperCase(), 'blue') },
            { label: '子域名前缀', render: (r) => h('span', { class: 'mono' }, r.subdomain || '自动分配') },
            { label: 'HTTPS 地址', render: (r) => {
              const addr = r.httpsAddress || (r.publicHost ? 'https://' + r.publicHost : '');
              return addr ? h('div', { class: 'inline-fields' }, h('span', { class: 'mono small' }, addr), copyButton(addr, '复制')) : h('span', { class: 'muted' }, '待同步');
            } },
            { label: '节点结果', render: (r) => codeBadge(r.code) },
            { label: '状态', render: (r) => r.paused ? badge('已暂停', 'orange') : (r.code === 'OK' ? badge('已发布', 'green') : badge('未发布', 'orange')) },
            { label: '并发/空闲/带宽', render: (r) => r.maxSessions + ' / ' + r.idleTimeoutSec + 's / ' + (r.bandwidthKbps || 0) + 'Kbps' },
            { label: '操作', render: (r) => canManage || canOperate ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal((r.paused ? '恢复域名规则 · ' : '暂停域名规则 · ') + r.ruleId, r.paused ? '恢复后重新允许新接入。' : '暂停后新连接将被拒绝，活动连接默认继续。', '', async (reason) => { await openChangeFlow({ type: r.paused ? 'domain.resume' : 'domain.pause', deviceId: d.id, ruleId: r.ruleId, reason }, { onApplied: () => load(false) }); }) }, r.paused ? '恢复' : '暂停') : '—' },
          ];
          contentWrap.appendChild(h('div', { class: 'panel section' }, h('h2', { class: 'section-title section' }, '设备上报域名规则'),
            dataTable(ruleCols, d.rules || [], { empty: '设备尚未上报规则快照（可能离线或尚未同步）' })));
        } else {
          const entryCols = [
            { label: '入口', render: (e) => e.name }, { label: '规则 ID', render: (e) => h('span', { class: 'mono' }, e.ruleId) },
            { label: '端口', render: (e) => String(e.remotePort) }, { label: '来源', render: (e) => (e.allowedSources || []).join(', ') || '继承' },
            { label: '状态', render: (e) => e.paused ? badge('暂停接入', 'orange') : badge('计划/有效', 'blue') },
          ];
          contentWrap.appendChild(h('div', { class: 'panel section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '公网入口'), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/entries', { deviceId: d.id }) }, '管理入口')),
            dataTable(entryCols, d.entries || [], { empty: '该设备尚未预约入口' })));
          const ruleCols = [
            { label: '规则 ID', render: (r) => h('span', { class: 'mono' }, r.ruleId) }, { label: 'rev / gen', render: (r) => r.rev + ' / ' + r.gen },
            { label: '端口', render: (r) => String(r.remotePort) }, { label: '来源', render: (r) => (r.allowedSources || []).join(', ') || '—' },
            { label: '并发/空闲/带宽', render: (r) => r.maxSessions + ' / ' + r.idleTimeoutSec + 's / ' + (r.bandwidthKbps || 0) + 'Kbps' },
            { label: '节点结果', render: (r) => codeBadge(r.code) }, { label: '绑定端口', render: (r) => r.boundPort || '—' },
            { label: '监听', render: (r) => r.listenerStarted ? badge('已启动', 'green') : badge('未启动', 'red') },
          ];
          contentWrap.appendChild(h('div', { class: 'panel section' }, h('h2', { class: 'section-title section' }, '设备上报规则实况'),
            dataTable(ruleCols, d.rules || [], { empty: '设备尚未上报规则快照（可能离线或尚未同步）' })));
        }
      } else if (activeTab === 'sessions') {
        const cols = [
          { label: '编号', render: (s) => h('span', { class: 'mono small' }, s.ref) },
          { label: '状态', render: (s) => badge(s.state, s.state === 'active' ? 'green' : 'blue') },
          { label: '规则 / 端口', render: (s) => h('span', { class: 'mono' }, s.ruleId) + ' :' + s.remotePort },
          { label: '来源', render: (s) => s.peerIp + ':' + s.peerPort }, { label: '接入时间', render: (s) => timeEl(s.acceptedAt) },
          { label: '字节 up/down', render: (s) => fmtBytes(s.bytesUp) + ' / ' + fmtBytes(s.bytesDown) },
        ];
        contentWrap.appendChild(section('实时会话', dataTable(cols, d.sessions || [], { empty: '该设备当前没有连接' }), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/sessions', { deviceId: d.id }) }, '打开实时会话')));
      } else if (activeTab === 'traffic') {
        contentWrap.appendChild(h('div', { class: 'panel' }, kvGrid([
          ['当前活动会话', d.activeSessions || 0], ['当前排队', d.queued || 0],
          ['方向口径', 'bytesDown = 客户端 → 设备；bytesUp = 设备 → 客户端'],
        ]), h('div', { class: 'section' }, h('button', { class: 'btn', type: 'button', onClick: () => navigate('/traffic', { deviceId: d.id }) }, '查看该设备流量排行'))));
      } else if (activeTab === 'events') {
        const cols = [
          { label: '时间', render: (e) => timeEl(e.at) }, { label: '类型', render: (e) => e.kind },
          { label: '代码', render: (e) => codeBadge(e.code) }, { label: '固件', render: (e) => e.firmware || '—' },
          { label: '来源 IP', render: (e) => e.peerIp || '—' },
        ];
        contentWrap.appendChild(section('连接与认证历史', dataTable(cols, d.history || [], { empty: '暂无历史事件' }), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/events', { deviceId: d.id }) }, '查看全部事件')));
      } else if (activeTab === 'changes') {
        const cols = [
          { label: '时间', render: (c) => timeEl(c.createdAt) }, { label: '类型', render: (c) => CHANGE_TYPE_LABELS[c.type] || c.type },
          { label: '原因', render: (c) => c.reason }, { label: '操作人', render: (c) => c.actor },
          { label: '状态', render: (c) => badge(statusText(c.status), statusColor(c.status)) },
          { label: '核实', render: (c) => c.verified || '—' },
        ];
        contentWrap.appendChild(section('最近变更', dataTable(cols, d.changes || [], { empty: '暂无变更记录' }), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/changes') }, '变更历史')));
      }
    }
    function renderAll() {
      renderHead();
      renderActions();
      renderTabs();
      renderTab();
    }
    async function load(poll) {
      latest = await api('GET', '/devices/' + encodeURIComponent(id), undefined, { poll: !!poll });
      renderAll();
      return latest;
    }
    const titleArea = h('div');
    function renderHead() {
      clearNode(titleArea);
      titleArea.appendChild(pageHeader({
        title: latest.displayName || latest.id, breadcrumb: '设备管理 / 设备列表 / ' + latest.id,
        autoRefresh: true,
        actions: [h('div', { class: 'page-actions', id: 'device-actions' }), h('span', { class: 'inline-fields' },
          statusBadge(CONTROL_STATE, latest.controlState), statusBadge(AUTH_STATUS, latest.authStatus), statusBadge(BUSINESS_STATE, latest.businessState))],
      }));
      const wrap = titleArea.querySelector('#device-actions');
      if (wrap) { wrap.replaceWith(actionsWrap); }
    }
    const page = h('div', null, titleArea, tabBar, contentWrap);
    renderAll();
    return {
      node: page, sampled: new Date().toISOString(),
      refresh: async (o) => { await load(o && o.poll); },
    };
  }
  function canReadUI() { return !state.capabilities || state.capabilities.permissions.read !== false; }
  function formatRangesText(ranges) { return (ranges || []).map((r) => r[0] + '-' + r[1]).join(', ') || '—'; }

  async function openDeviceRenewDrawer(d, onDone) {
    const expInput = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(d.expiresAt) });
    const reasonInput = textArea({ placeholder: '续期原因（必填）', rows: 2 });
    const ctrl = openDrawer({
      title: '设备续期 · ' + d.id,
      body: [formRow('新的有效期至', expInput, '留空将请求长期有效（提交空值会清除到期时间，请确认业务要求）', false), formRow('变更原因', reasonInput, '', true)],
      submitLabel: '预览变更',
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写续期原因');
        const payload = { type: 'device.renew', deviceId: d.id, reason, expiresAt: expiresFromInput(expInput.value) };
        c.dirty = false; state.formDirty = false;
        await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
    return ctrl;
  }
  async function openCredentialAddDrawer(d, onDone) {
    const hashInput = textInput({ placeholder: '新的 64 位小写十六进制摘要', maxlength: 64, class: 'input mono' });
    const labelInput = textInput({ placeholder: '如 backup' });
    const reasonInput = textArea({ placeholder: '登记备用摘要原因（必填）', rows: 2 });
    openDrawer({
      title: '添加备用凭据 · ' + d.id,
      body: [
        notice('在运维终端运行 `yeebox-server token new` 生成新令牌，原值交给设备本地改填并重连；网页只接收 SHA-256 摘要。仅添加未使用的备用摘要不会断开当前连接。'),
        formRow('令牌摘要', hashInput, '64 位小写十六进制', true), formRow('槽位备注', labelInput, '', false),
        formRow('变更原因', reasonInput, '', true)],
      submitLabel: '预览变更',
      onSubmit: async (c) => {
        const hash = hashInput.value.trim();
        if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error('令牌摘要必须是 64 位小写十六进制');
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        c.dirty = false; state.formDirty = false;
        await openChangeFlow({ type: 'device.credentials.add', deviceId: d.id, tokenHash: hash, label: labelInput.value.trim(), reason }, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }
  function openDeviceEditDrawer(d, onDone) {
    const displayName = textInput({ value: d.displayName });
    const tags = textInput({ value: (d.tags || []).join(', ') });
    const purpose = textInput({ value: d.purpose || '' });
    const expires = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(d.expiresAt) });
    const isDomain = d.mode === 'domain';
    const regOnly = h('input', { type: 'checkbox', checked: !!d.registeredOnly });
    const ports = textArea({ rows: 3 }); ports.value = rangesToText(d.portRanges);
    const sources = textArea({ rows: 3 }); sources.value = listToText(d.sourceCidrs);
    const maxRules = h('input', { class: 'input', type: 'number', min: 1, max: 16, value: String(d.maxRules) });
    const maxSessions = h('input', { class: 'input', type: 'number', min: 1, max: 4, value: String(d.maxSessions) });
    const maxPending = h('input', { class: 'input', type: 'number', min: 1, max: 4, value: String(d.maxPending) });
    const maxQueued = h('input', { class: 'input', type: 'number', min: 0, max: 4, value: String(d.maxQueued) });
    const bw = h('input', { class: 'input', type: 'number', min: 0, max: 100000, value: String(d.bandwidthKbps || 0) });
    const reasonInput = textArea({ placeholder: '修改原因（必填）', rows: 2 });
    openDrawer({
      title: '编辑设备 · ' + d.id, full: true, submitLabel: '预览变更',
      body: [
        notice(isDomain ? '域名模式设备的规则与子域名在 ESP32 本地配置。修改配额或资料可能导致设备重新协商。' : '修改端口段、来源 CIDR、并发、排队或带宽会触发该设备控制连接撤销，等待设备重新认证和同步。'),
        h('div', { class: 'form-grid' },
          formRow('显示名称', displayName, '', true),
          formRow('标签', tags, '逗号分隔', false), formRow('用途', purpose, '', false),
          formRow('有效期至', expires, '', false)),
        isDomain ? null : formRow('规则模式', checkboxRow('仅允许已登记入口', d.registeredOnly, { onchange: (e) => { regOnly.checked = e.target.checked; } }), '', false),
        isDomain ? null : h('div', { class: 'form-grid' },
          formRow('设备端口段', ports, '每行 lo-hi，1～8 段', true), formRow('来源 CIDR', sources, '每行一个，1～8 段', true)),
        h('div', { class: 'form-grid' },
          formRow('最大规则数', maxRules, '', true), formRow('最大会话数', maxSessions, '', true),
          formRow('最大待配对数', maxPending, '', true), formRow('最大排队数', maxQueued, '', true),
          formRow('带宽上限 (Kbps)', bw, '0 表示不限', false)),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        const device = {
          id: d.id, displayName: displayName.value.trim() || d.displayName || d.id, groupId: d.groupId || '',
          tags: parseCsvList(tags.value), purpose: purpose.value.trim(), expiresAt: expiresFromInput(expires.value),
          registeredOnly: isDomain ? false : regOnly.checked, tokenSlots: [],
          maxRules: Number(maxRules.value), maxSessions: Number(maxSessions.value),
          maxPending: Number(maxPending.value), maxQueued: Number(maxQueued.value), bandwidthKbps: Number(bw.value) || 0,
        };
        if (!isDomain) {
          device.portRanges = parseRanges(ports.value);
          device.sourceCidrs = parseLines(sources.value);
          if (!device.sourceCidrs.length) throw new Error('至少填写一个来源 CIDR');
        }
        c.dirty = false; state.formDirty = false;
        await openChangeFlow({ type: 'device.update', deviceId: d.id, reason, device }, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Groups / templates
  // ---------------------------------------------------------------------------
  async function pageGroups() {
    const data = await api('GET', '/groups');
    const poolsData = await api('GET', '/port-pools').catch(() => ({ items: [] }));
    const pools = poolsData.items || [];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageGroupsPools);
    const rowsWrap = h('div');
    const groups = data.items || [];
    function render() {
      const cols = [
        { label: '名称', render: (g) => h('div', null, h('strong', null, g.name), h('div', { class: 'small muted mono' }, g.id)) },
        { label: '描述', render: (g) => g.description || '—' },
        { label: '可用端口池', render: (g) => chips(g.portPoolNames || g.portPoolIds || []) },
        { label: '允许来源范围', render: (g) => (g.allowedSourceCidrs && g.allowedSourceCidrs.length) ? chips(g.allowedSourceCidrs) : h('span', { class: 'muted' }, '不额外限制') },
        { label: '额度', render: (g) => '设备 ' + g.deviceCount + '/' + (g.maxDevices || '∞') + ' · 规则 ' + g.rulesTotal + '/' + (g.maxRulesTotal || '∞') + ' · 会话 ' + g.sessionsTotal + '/' + (g.maxSessionsTotal || '∞') },
        { label: '负责人', secondary: true, render: (g) => g.owner || '—' },
        { label: '操作', render: (g) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/devices', { group: g.id }) }, '查看设备'),
          canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openGroupForm(g, groups, pools, () => load(false)) }, '编辑') : null,
          canManage ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('删除设备组 · ' + g.name, '删除前必须已移出全部设备、模板与端口池引用。历史敏感数据保留在原组范围。', '', async (reason) => { await openChangeFlow({ type: 'group.delete', groupId: g.id, reason }, { onApplied: () => load(false) }); }, { danger: true, confirmLabel: '预览删除' }) }, '删除') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, groups, { empty: canManage ? '尚未建立设备组，点击“新建设备组”开始。' : '暂无可见设备组' }));
    }
    function renderAll(newData) { groups.splice(0, groups.length, ...(newData.items || [])); render(); }
    async function load(poll) { const d = await api('GET', '/groups', undefined, { poll: !!poll }); renderAll(d); return d; }
    render();
    const page = h('div', null,
      pageHeader({ title: '设备组', breadcrumb: '设备管理 / 设备组', actions: canManage ? [h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openGroupForm(null, groups, pools, () => load(false)) }, '＋ 新建设备组')] : [] }),
      notice('设备组决定设备管理员的权限范围与资源额度。系统管理员可在组内分配端口池、来源范围和额度上限；降低额度时不合规对象需同时处理。'),
      rowsWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }
  function openGroupForm(existing, groups, pools, onDone) {
    const idInput = textInput({ value: existing ? existing.id : '', placeholder: '如 lab-team（留空自动生成）', disabled: !!existing });
    const nameInput = textInput({ value: existing ? existing.name : '' });
    const descInput = textInput({ value: existing ? existing.description : '' });
    const ownerInput = textInput({ value: existing ? existing.owner : '' });
    const maxDevices = h('input', { class: 'input', type: 'number', min: 0, value: existing ? existing.maxDevices : 0 });
    const maxRulesTotal = h('input', { class: 'input', type: 'number', min: 0, value: existing ? existing.maxRulesTotal : 0 });
    const maxSessionsTotal = h('input', { class: 'input', type: 'number', min: 0, value: existing ? existing.maxSessionsTotal : 0 });
    const sourceInput = textArea({ rows: 2, placeholder: '可留空表示不额外限制；每行一个 IPv4 CIDR' });
    if (existing) sourceInput.value = listToText(existing.allowedSourceCidrs);
    const poolChecks = pools.map((p) => {
      const cb = h('input', { type: 'checkbox', checked: existing && (existing.portPoolIds || []).includes(p.id) });
      return { p, cb, label: checkboxRow(p.name + ' [' + rangesToText(p.ranges) + ']', false, { checked: cb.checked, onchange: (e) => { cb.checked = e.target.checked; } }) };
    });
    const reasonInput = textArea({ rows: 2, placeholder: '变更原因（必填）' });
    openDrawer({
      title: existing ? '编辑设备组 · ' + existing.name : '新建设备组', full: true, submitLabel: '预览变更',
      body: [
        h('div', { class: 'form-grid' },
          formRow('组 ID', idInput, '保存后不可修改，匹配 ^[a-z0-9][a-z0-9_-]{0,31}$', !existing),
          formRow('名称', nameInput, '', true), formRow('负责人', ownerInput, '', false), formRow('描述', descInput, '', false)),
        formRow('可用端口池', poolChecks.length ? h('div', { class: 'menu-list' }, poolChecks.map((x) => x.label)) : h('span', { class: 'muted' }, '暂无端口池'), '设备管理员在组内只能使用所选端口池', false),
        formRow('允许来源范围', sourceInput, '若填写，组内设备授权来源必须被其覆盖', false),
        h('div', { class: 'form-grid-3' },
          formRow('最大设备数', maxDevices, '0 表示不限', false), formRow('规则总额度', maxRulesTotal, '0 表示不限', false), formRow('会话总额度', maxSessionsTotal, '0 表示不限', false)),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        if (!nameInput.value.trim()) throw new Error('请填写组名称');
        const group = {
          id: existing ? existing.id : idInput.value.trim(), name: nameInput.value.trim(), description: descInput.value.trim(),
          owner: ownerInput.value.trim(), portPoolIds: poolChecks.filter((x) => x.cb.checked).map((x) => x.p.id),
          allowedSourceCidrs: parseLines(sourceInput.value), maxDevices: Number(maxDevices.value) || 0,
          maxRulesTotal: Number(maxRulesTotal.value) || 0, maxSessionsTotal: Number(maxSessionsTotal.value) || 0,
        };
        const payload = existing ? { type: 'group.update', groupId: existing.id, reason, group } : { type: 'group.create', reason, group };
        c.dirty = false; state.formDirty = false;
        await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  async function pageTemplates() {
    const [data, groupsData, poolsData] = await Promise.all([api('GET', '/templates'), api('GET', '/groups').catch(() => ({ items: [] })), api('GET', '/port-pools').catch(() => ({ items: [] }))]);
    const groups = groupsData.items || [], pools = poolsData.items || [];
    const items = data.items || [];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageTemplates);
    const rowsWrap = h('div');
    function render() {
      const cols = [
        { label: '模板', render: (t) => h('div', null, h('strong', null, t.name), h('div', { class: 'small muted mono' }, t.id + ' · v' + t.version)) },
        { label: '组 / 端口池', render: (t) => (t.groupId || '—') + ' / ' + (t.portPoolId || '—') },
        { label: '来源', render: (t) => (t.sourceCidrs && t.sourceCidrs.length) ? chips(t.sourceCidrs) : '—' },
        { label: '额度（规则/会话/待配对/排队/带宽）', render: (t) => t.maxRules + ' / ' + t.maxSessions + ' / ' + t.maxPending + ' / ' + t.maxQueued + ' / ' + t.bandwidthKbps + 'Kbps' },
        { label: '有效期', render: (t) => t.validityDays ? t.validityDays + ' 天' : '跟随设备' },
        { label: '描述', secondary: true, render: (t) => t.description || '—' },
        { label: '操作', render: (t) => h('div', { class: 'cell-actions' },
          canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openTemplateApply(t, () => load(false)) }, '应用到设备') : null,
          canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openTemplateForm(t, groups, pools, () => load(false)) }, '编辑') : null,
          canManage ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('删除策略模板 · ' + t.name, '模板修改不会自动回写已应用设备；删除仅移除模板定义。', '', async (reason) => { await openChangeFlow({ type: 'template.delete', templateId: t.id, reason }, { onApplied: () => load(false) }); }, { danger: true, confirmLabel: '预览删除' }) }, '删除') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, items, { empty: canManage ? '尚未创建策略模板' : '暂无可见策略模板' }));
    }
    async function load(poll) { const d = await api('GET', '/templates', undefined, { poll: !!poll }); items.splice(0, items.length, ...(d.items || [])); render(); return d; }
    render();
    const page = h('div', null,
      pageHeader({ title: '策略模板', breadcrumb: '设备管理 / 策略模板', actions: canManage ? [h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openTemplateForm(null, groups, pools, () => load(false)) }, '＋ 新建模板')] : [] }),
      notice('模板保存端口池引用、来源授权、额度和有效期规则，不含设备身份与凭据。应用时复制具体值和模板版本；模板修改后需由管理员预览差异并选择是否重新应用。'),
      rowsWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }
  function openTemplateForm(existing, groups, pools, onDone) {
    const idInput = textInput({ value: existing ? existing.id : '', placeholder: '留空自动生成', disabled: !!existing });
    const nameInput = textInput({ value: existing ? existing.name : '' });
    const descInput = textInput({ value: existing ? existing.description : '' });
    const groupSel = selectInput([{ value: '', label: '全局（仅系统管理员）' }].concat(groups.map((g) => ({ value: g.id, label: g.name, selected: existing && existing.groupId === g.id }))));
    const poolSel = selectInput([{ value: '', label: '不绑定端口池' }].concat(pools.map((p) => ({ value: p.id, label: p.name, selected: existing && existing.portPoolId === p.id }))));
    const sources = textArea({ rows: 2, placeholder: '每行一个 IPv4 CIDR；可留空' }); if (existing) sources.value = listToText(existing.sourceCidrs);
    const ruleInput = h('input', { class: 'input', type: 'number', min: 1, max: 16, value: existing ? existing.maxRules : 4 });
    const sessInput = h('input', { class: 'input', type: 'number', min: 1, max: 4, value: existing ? existing.maxSessions : 2 });
    const pendInput = h('input', { class: 'input', type: 'number', min: 1, max: 4, value: existing ? existing.maxPending : 2 });
    const qInput = h('input', { class: 'input', type: 'number', min: 0, max: 4, value: existing ? existing.maxQueued : 2 });
    const bwInput = h('input', { class: 'input', type: 'number', min: 0, max: 100000, value: existing ? existing.bandwidthKbps : 0 });
    const validityInput = h('input', { class: 'input', type: 'number', min: 0, max: 3650, value: existing ? existing.validityDays : 0 });
    const reasonInput = textArea({ rows: 2, placeholder: '变更原因（必填）' });
    openDrawer({
      title: existing ? '编辑策略模板 · ' + existing.name : '新建策略模板', full: true, submitLabel: '预览变更',
      body: [
        h('div', { class: 'form-grid' },
          formRow('模板 ID', idInput, '', !existing), formRow('名称', nameInput, '', true),
          formRow('所属组', groupSel, '', false), formRow('端口池引用', poolSel, '', false)),
        formRow('描述', descInput, '', false),
        formRow('来源授权 CIDR', sources, '每行一个，可留空表示应用时保留设备现有来源', false),
        h('div', { class: 'form-grid-3' },
          formRow('最大规则数', ruleInput, '', true), formRow('最大会话数', sessInput, '', true),
          formRow('最大待配对数', pendInput, '', true), formRow('最大排队数', qInput, '', false),
          formRow('带宽 Kbps', bwInput, '0 不限', false), formRow('有效期天数', validityInput, '0 表示不修改设备到期时间', false)),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        if (!nameInput.value.trim()) throw new Error('请填写模板名称');
        const template = {
          id: existing ? existing.id : idInput.value.trim(), name: nameInput.value.trim(), description: descInput.value.trim(),
          groupId: groupSel.value, portPoolId: poolSel.value, sourceCidrs: parseLines(sources.value),
          maxRules: Number(ruleInput.value), maxSessions: Number(sessInput.value), maxPending: Number(pendInput.value),
          maxQueued: Number(qInput.value), bandwidthKbps: Number(bwInput.value) || 0, validityDays: Number(validityInput.value) || 0,
        };
        const payload = existing ? { type: 'template.update', templateId: existing.id, reason, template } : { type: 'template.create', reason, template };
        c.dirty = false; state.formDirty = false;
        await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }
  async function openTemplateApply(tpl, onDone) {
    let devices = [];
    try { devices = (await api('GET', '/devices?limit=100')).items || []; } catch (e) { toast(displayError(e), 'error'); return; }
    const candidates = devices.filter((d) => !tpl.groupId || d.groupId === tpl.groupId);
    const checks = candidates.map((d) => {
      const st = h('input', { type: 'checkbox' });
      return { d, st, row: h('label', { class: 'checkbox' }, st, h('span', null, d.displayName + ' (' + d.id + ') · 组 ' + (d.groupName || '—') + ' · 当前 ' + d.maxRules + ' 规则/' + d.maxSessions + ' 会话')) };
    });
    const reasonInput = textArea({ rows: 2, placeholder: '应用原因（必填）' });
    openDrawer({
      title: '应用策略模板 · ' + tpl.name, full: true, submitLabel: '预览变更',
      body: [
        notice('应用将复制模板当前具体值（v' + tpl.version + '）到所选设备，可能导致设备重连。可覆写设备端口段与来源，受组额度校验。'),
        formRow('选择目标设备', checks.length ? h('div', { class: 'menu-list' }, checks.map((x) => x.row)) : h('span', { class: 'muted' }, '当前范围内没有可应用的设备'), '批量应用超过 1 台时需在预览中额外输入设备数量确认', true),
        formRow('应用原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const ids = checks.filter((x) => x.st.checked).map((x) => x.d.id);
        if (!ids.length) throw new Error('请至少选择一台设备');
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写应用原因');
        c.dirty = false; state.formDirty = false;
        await openChangeFlow({ type: 'template.apply', templateId: tpl.id, deviceIds: ids, reason }, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Entries / rules / ports
  // ---------------------------------------------------------------------------
  const ENTRY_STATUS = { planned: ['计划', 'blue'], paused: ['暂停接入', 'orange'], listening: ['已监听', 'green'], failed: ['失败', 'red'], syncing: ['同步中', 'blue'], waiting_sync: ['等待设备同步', 'blue'] };
  async function pageEntries(query) {
    const params = new URLSearchParams();
    ['status', 'deviceId', 'q', 'cursor'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    params.set('limit', '50');
    const [data, devData] = await Promise.all([api('GET', '/entries?' + params.toString()), api('GET', '/devices?limit=100').catch(() => ({ items: [] }))]);
    const devices = (devData.items || []).filter((d) => d.mode !== 'domain');
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageDevices);
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);
    let current = data;
    const rowsWrap = h('div'), pagerWrap = h('div');
    const qInput = textInput({ value: query.q || '', placeholder: '入口名称 / 设备 / 规则 / 端口' });
    const statusSel = selectInput([{ value: '', label: '全部状态' }, { value: 'listening', label: '已监听' }, { value: 'failed', label: '失败' }, { value: 'waiting_sync', label: '等待设备同步' }, { value: 'paused', label: '暂停接入' }, { value: 'planned', label: '计划' }].map((o) => Object.assign(o, { selected: query.status === o.value })));
    const deviceSel = selectInput([{ value: '', label: '全部设备' }].concat(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + d.id + ')', selected: query.deviceId === d.id }))));
    const filterForm = h('form', { class: 'filters', novalidate: true }, filterField('搜索', qInput), filterField('状态', statusSel), filterField('设备', deviceSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/entries') }, '重置'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/entries', { q: qInput.value.trim(), status: statusSel.value, deviceId: deviceSel.value }); });

    function render(d) {
      current = d;
      const cols = [
        { label: '入口', render: (e) => h('div', null, h('a', { href: '#/entries/' + encodeURIComponent(e.id), onClick: (ev) => { ev.preventDefault(); navigate('/entries/' + encodeURIComponent(e.id)); } }, e.name), h('div', { class: 'small muted' }, (e.owner || '无负责人') + ' · 暂停：' + (e.paused ? '是' : '否'))) },
        { label: '计划', render: (e) => h('div', null, h('div', null, e.deviceId + ' / ', h('span', { class: 'mono' }, e.ruleId)), h('div', { class: 'small muted' }, '端口 :' + e.remotePort + ' · 来源 ' + ((e.allowedSources && e.allowedSources.length) ? e.allowedSources.join(', ') : '继承设备/规则'))) },
        { label: '设备上报', render: (e) => {
          const o = e.observed || {};
          if (!o.synced) return badge('尚未同步 / 无记录', 'gray');
          return h('div', null, h('div', { class: 'mono small' }, 'remotePort=' + o.remotePort + ' rev=' + o.rev + ' gen=' + o.gen), h('div', { class: 'small muted' }, '监听：' + (o.listenerStarted ? '已启动' : '未启动') + (o.updatedAt ? ' · ' + fmtTime(o.updatedAt) : '')));
        } },
        { label: '节点结果', render: (e) => { const o = e.observed || {}; if (!o.synced) return h('span', { class: 'muted' }, '—'); return h('div', null, codeBadge(o.code), h('div', { class: 'small muted' }, 'boundPort=' + (o.boundPort === null || o.boundPort === undefined ? 'null' : o.boundPort))); } },
        { label: '实际访问', render: (e) => { const a = e.actual || {}; if (!a.verified) return badge('未验证', 'gray'); return h('div', { class: 'small' }, h('div', null, '最近配对 ', timeEl(a.lastPairedAt)), a.lastInboundAt ? h('div', { class: 'muted' }, '最近入站 ', timeEl(a.lastInboundAt)) : null, a.lastRejectReason ? h('div', { class: 'muted' }, '最近拒绝 ', codeBadge(a.lastRejectReason)) : null); } },
        { label: '状态', render: (e) => statusBadge(ENTRY_STATUS, e.status) },
        { label: '操作', render: (e) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'entry', target: e.id }) }, '诊断'),
          canOperate ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal((e.paused ? '恢复入口接入 · ' : '暂停入口接入 · ') + e.name, e.paused ? '恢复后重新满足其他来源限制、封禁与维护窗口才会放行。' : '暂停后已绑定监听仍保留并显示“在监听，拒绝新接入”，排队与待配对连接将不再放行，既有活动连接默认继续。', '', async (reason) => { await openChangeFlow({ type: e.paused ? 'entry.resume' : 'entry.pause', entryId: e.id, reason }, { onApplied: () => load(false) }); }) }, e.paused ? '恢复' : '暂停') : null,
          canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openEntryForm(e, devices, () => load(false)) }, '编辑') : null,
          canManage ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('释放入口 · ' + e.name, '释放将撤销旧入口准入权限并清理会话/监听。仅删除网页记录不能自动回写固件；若旧设备仍持有范围授权，请先收窄设备授权或切换为仅已登记入口。', '', async (reason) => { await openChangeFlow({ type: 'entry.delete', entryId: e.id, reason }, { onApplied: () => load(false) }); }, { danger: true, confirmLabel: '预览释放' }) }, '释放') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: query.q || query.status || query.deviceId ? '没有匹配当前筛选条件的入口' : '尚未预约任何公网入口' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/entries', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    async function load(poll) { const d = await api('GET', '/entries?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '公网入口', breadcrumb: '穿透管理 / 公网入口', actions: canManage ? [h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openEntryForm(null, devices, () => load(false)) }, '＋ 新建入口')] : [] }),
      notice('公网入口是管理员的主要操作对象：先在节点侧预约端口与身份，再到 ESP32 本地填写内网目标并启用规则；设备上报后自动比对，需要设备修改的差异逐字段标注。'),
      h('div', { class: 'panel section' }, filterForm), rowsWrap, pagerWrap);
    return { node: page, sampled: new Date().toISOString(), refresh: async (o) => { await load(o && o.poll); } };
  }
  function openEntryForm(existing, devices, onDone) {
    const e = existing || {};
    const nameInput = textInput({ value: e.name || '' });
    const ownerInput = textInput({ value: e.owner || '' });
    const deviceSel = selectInput([{ value: '', label: '选择设备' }].concat(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + d.id + ') · ' + formatRangesText(d.portRanges), selected: e.deviceId === d.id }))));
    const ruleInput = textInput({ value: e.ruleId || '', placeholder: '如 lab-web' });
    const portInput = h('input', { class: 'input', type: 'number', min: 1024, max: 65535, value: e.remotePort || '' });
    const sourcesInput = textArea({ rows: 2, placeholder: '可留空继承设备/规则；每行一个 IPv4 CIDR 且必须被设备授权覆盖' }); if (e.allowedSources) sourcesInput.value = listToText(e.allowedSources);
    const sessionCap = h('input', { class: 'input', type: 'number', min: 0, max: 4, value: e.sessionCap || 0 });
    const bwCap = h('input', { class: 'input', type: 'number', min: 0, max: 100000, value: e.bandwidthCapKbps || 0 });
    const expSess = h('input', { class: 'input', type: 'number', min: 0, max: 4, value: e.expectedMaxSessions || 0 });
    const expIdle = h('input', { class: 'input', type: 'number', min: 0, max: 86400, value: e.expectedIdleTimeoutSec || 0 });
    const expBw = h('input', { class: 'input', type: 'number', min: 0, max: 100000, value: e.expectedBandwidthKbps || 0 });
    const expiresInput = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(e.expiresAt) });
    const pausedInput = h('input', { type: 'checkbox', checked: !!e.paused });
    const notesInput = textArea({ rows: 2 }); notesInput.value = e.notes || '';
    const reasonInput = textArea({ rows: 2, placeholder: '变更原因（必填）' });
    openDrawer({
      title: existing ? '编辑公网入口 · ' + e.name : '新建公网入口', full: true, submitLabel: '预览变更',
      body: [
        notice('入口只绑定节点侧准入授权；实际监听仍由设备提交规则触发。若端口未在设备授权端口段或来源未覆盖，预览会提示需要先调整设备授权。'),
        h('div', { class: 'form-grid' },
          formRow('业务名称', nameInput, '', true), formRow('负责人', ownerInput, '', false),
          formRow('设备', deviceSel, '选择设备后可在“端口资源”确认授权与占用', true), formRow('规则 ID', ruleInput, '设备内唯一，^[a-z0-9][a-z0-9_-]{0,31}$', true)),
        h('div', { class: 'form-grid' },
          formRow('公网 TCP 端口', portInput, '同一时刻只允许一个入口独占；必须在设备授权端口段内', true),
          formRow('到期时间', expiresInput, '留空长期有效', false)),
        formRow('节点侧来源白名单', sourcesInput, '只能进一步收窄，不覆盖封禁；留空继承规则/设备限制', false),
        h('div', { class: 'form-grid-3' },
          formRow('节点并发上限', sessionCap, '0 不额外限制，1～4 只限制新接入', false),
          formRow('节点带宽上限 (Kbps)', bwCap, '0 不额外限制，64～100000，双向共享，立即生效', false),
          formRow('预期并发', expSess, '仅提示差异，0 表示未指定', false), formRow('预期空闲超时 (秒)', expIdle, '30～86400，0 表示未指定', false), formRow('预期带宽 (Kbps)', expBw, '0 或 64～100000，0 表示未指定', false)),
        formRow('维护状态', checkboxRow('暂停新接入', e.paused, { onchange: (ev) => { pausedInput.checked = ev.target.checked; } }), '', false),
        formRow('备注', notesInput, '', false),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        if (!nameInput.value.trim()) throw new Error('请填写业务名称');
        if (!deviceSel.value) throw new Error('请选择设备');
        if (!ruleInput.value.trim()) throw new Error('请填写规则 ID');
        const port = Number(portInput.value); if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('端口必须在 1024～65535');
        const entry = {
          id: existing ? existing.id : '', name: nameInput.value.trim(), owner: ownerInput.value.trim(),
          deviceId: deviceSel.value, ruleId: ruleInput.value.trim(), remotePort: port,
          sessionCap: Number(sessionCap.value), bandwidthCapKbps: Number(bwCap.value),
          allowedSources: parseLines(sourcesInput.value), expectedMaxSessions: Number(expSess.value) || 0,
          expectedIdleTimeoutSec: Number(expIdle.value) || 0, expectedBandwidthKbps: Number(expBw.value) || 0,
          expiresAt: expiresFromInput(expiresInput.value), paused: pausedInput.checked, notes: notesInput.value.trim(),
        };
        const payload = existing ? { type: 'entry.update', entryId: existing.id, reason, entry } : { type: 'entry.create', reason, entry };
        c.dirty = false; state.formDirty = false;
        await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }
  async function pageEntryDetail(id) {
    let v;
    try { v = await api('GET', '/entries/' + encodeURIComponent(id)); }
    catch (e) { if (e.status === 404) return { node: h('div', { class: 'panel' }, notice('入口不存在或不在您的权限范围内。', 'warning'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/entries') }, '返回入口列表')), realtime: false }; throw e; }
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageDevices);
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);
    const obs = v.observed || {};
    const act = v.actual || {};
    const pauseBtn = canOperate ? h('button', { class: 'btn btn-primary', type: 'button', onClick: () => {
      askReasonModal((v.paused ? '恢复入口接入 · ' : '暂停入口接入 · ') + v.name,
        v.paused ? '恢复接入需重新满足其他限制。' : '暂停后保留监听但拒绝新接入，活动连接默认继续，排队/待配对连接不再放行。', '',
        async (reason) => { await openChangeFlow({ type: v.paused ? 'entry.resume' : 'entry.pause', entryId: v.id, reason }, { onApplied: () => mountRoute() }); });
    } }, v.paused ? '恢复接入' : '暂停接入') : null;
    const page = h('div', null,
      pageHeader({ title: v.name, breadcrumb: '穿透管理 / 公网入口 / ' + v.id, actions: [
        h('button', { class: 'btn', type: 'button', onClick: () => navigate('/entries') }, '返回入口列表'),
        pauseBtn,
        h('button', { class: 'btn', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'entry', target: v.id }) }, '故障诊断'),
      ] }),
      (v.warnings && v.warnings.length) ? notice(h('ul', { class: 'warning-list' }, v.warnings.map((w) => h('li', null, w))), 'warning') : null,
      h('div', { class: 'grid grid-2 section' },
        h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '计划'), kvGrid([
          ['业务名称', v.name], ['负责人', v.owner || '—'], ['设备', v.deviceId + (v.deviceName ? ' · ' + v.deviceName : '')],
          ['规则 ID', h('span', { class: 'mono' }, v.ruleId)], ['公网端口', String(v.remotePort)],
          ['预期来源', (v.allowedSources && v.allowedSources.length) ? chips(v.allowedSources) : '继承设备/规则'],
          ['暂停状态', v.paused ? badge('暂停新接入', 'orange') : badge('允许新接入', 'green')],
          ['到期时间', v.expiresAt ? timeEl(v.expiresAt) : '长期有效'], ['节点并发上限', v.sessionCap || '不额外限制'], ['节点带宽上限', v.bandwidthCapKbps ? v.bandwidthCapKbps + ' Kbps' : '不额外限制'],
          ['预期并发/空闲/带宽', v.expectedMaxSessions + ' / ' + v.expectedIdleTimeoutSec + 's / ' + v.expectedBandwidthKbps + 'Kbps'],
          ['备注', v.notes || '—'], ['当前状态', statusBadge(ENTRY_STATUS, v.status)],
        ])),
        h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '设备上报与节点结果'), kvGrid([
          ['是否已同步', obs.synced ? badge('已同步', 'green') : badge('尚未同步', 'gray')],
          ['上报内容', obs.synced ? ('remotePort=' + obs.remotePort + ' · rev=' + obs.rev + ' · gen=' + obs.gen) : '无记录'],
          ['节点结果', obs.synced ? codeBadge(obs.code) : '—'], ['绑定端口', obs.synced ? String(obs.boundPort === null || obs.boundPort === undefined ? 'null' : obs.boundPort) : '—'],
          ['监听实例', obs.synced ? (obs.listenerStarted ? badge('已启动', 'green') : badge('未启动', 'red')) : '—'],
          ['上报来源', obs.synced ? chips(obs.allowedSources) : '—'], ['更新时间', obs.synced ? timeEl(obs.updatedAt) : '—'],
          ['最近配对', act.lastPairedAt ? timeEl(act.lastPairedAt) : '未验证'], ['最近入站', act.lastInboundAt ? timeEl(act.lastInboundAt) : '无记录'],
          ['最近拒绝原因', act.lastRejectReason ? codeBadge(act.lastRejectReason) : '—'], ['实际访问验证', act.verified ? badge('已有配对成功', 'green') : badge('未验证', 'gray')],
        ]))),
      h('div', { class: 'panel' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '在途会话'), h('span', { class: 'muted small' }, '活动 ' + v.activeSessions + ' · 排队 ' + v.queued)),
        h('div', { class: 'small muted' }, '需要逐字段差异和修改建议时，访问 ESP32 本地后台核对内网目标、端口与规则启用状态；节点不提供远程改写内网目标的指令。')));
    return { node: page, realtime: false };
  }

  async function pageRules(query) {
    const params = new URLSearchParams();
    if (query.deviceId) params.set('deviceId', query.deviceId);
    if (query.code) params.set('code', query.code);
    if (query.cursor) params.set('cursor', query.cursor);
    params.set('limit', '100');
    const [data, devData] = await Promise.all([api('GET', '/rules?' + params.toString()), api('GET', '/devices?limit=100').catch(() => ({ items: [] }))]);
    const devices = devData.items || [];
    const rowsWrap = h('div'), pagerWrap = h('div');
    const devSel = selectInput([{ value: '', label: '全部设备' }].concat(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + (d.deviceId || d.id) + ')', selected: query.deviceId === d.id }))));
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);
    const codeSel = selectInput([{ value: '', label: '全部结果' }, { value: 'OK', label: 'OK' }, { value: 'DOMAIN_INVALID', label: 'DOMAIN_INVALID' }, { value: 'DOMAIN_IN_USE', label: 'DOMAIN_IN_USE' }, { value: 'DOMAIN_ALLOC_FAILED', label: 'DOMAIN_ALLOC_FAILED' }, { value: 'PORT_IN_USE', label: 'PORT_IN_USE' }, { value: 'PORT_DENIED', label: 'PORT_DENIED' }, { value: 'ACL_DENIED', label: 'ACL_DENIED' }, { value: 'LISTENER_FAILED', label: 'LISTENER_FAILED' }, { value: 'QUOTA_EXCEEDED', label: 'QUOTA_EXCEEDED' }].map((o) => Object.assign(o, { selected: query.code === o.value })));
    const filterForm = h('form', { class: 'filters', novalidate: true }, filterField('设备', devSel), filterField('结果码', codeSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/rules') }, '重置'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/rules', { deviceId: devSel.value, code: codeSel.value }); });
    const authLabel = { registered: ['已登记', 'green'], legacy_unregistered: ['旧规则未登记', 'orange'], unregistered_denied: ['未登记被拒绝', 'red'], port_mismatch: ['端口与预约不一致', 'red'] };
    function render(d) {
      const cols = [
        { label: '设备 / 规则', render: (r) => h('div', null, h('strong', null, r.deviceId), h('div', { class: 'mono small' }, r.ruleId)) },
        { label: '类型 / 地址', render: (r) => r.domain ? h('div', null, badge((r.serviceType || 'tcp').toUpperCase(), 'blue'), h('div', { class: 'mono small' }, r.httpsAddress || '待发布'), r.httpsAddress ? copyButton(r.httpsAddress, '复制') : null) : h('div', null, badge('TCP', 'gray'), h('div', { class: 'mono small' }, ':' + r.remotePort + (r.boundPort ? ' → ' + r.boundPort : ''))) },
        { label: 'rev / gen', render: (r) => r.rev + ' / ' + r.gen },
        { label: '并发 / 空闲 / 带宽', render: (r) => r.maxSessions + ' / ' + r.idleTimeoutSec + 's / ' + (r.bandwidthKbps || 0) + 'Kbps' },
        { label: '状态', render: (r) => h('div', { class: 'inline-fields' }, codeBadge(r.code), r.domain ? (r.code === 'OK' ? badge('已发布', 'green') : badge('未发布', 'orange')) : (r.listenerStarted ? badge('已启动', 'green') : badge('未启动', 'red')), r.paused ? badge('已暂停', 'orange') : null) },
        { label: '活动会话', render: (r) => r.activeSessions + (r.queued ? ' (+' + r.queued + ' 排队)' : '') },
        { label: '操作', render: (r) => h('div', { class: 'cell-actions' },
          r.domain && (canOperate || (state.capabilities && state.capabilities.permissions.manageDevices)) ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal((r.paused ? '恢复域名规则 · ' : '暂停域名规则 · ') + r.ruleId, r.paused ? '恢复后重新允许新接入。' : '暂停后新连接将被拒绝，活动连接默认继续。', '', async (reason) => { await openChangeFlow({ type: r.paused ? 'domain.resume' : 'domain.pause', deviceId: r.deviceId, ruleId: r.ruleId, reason }, { onApplied: () => load(false) }); }) }, r.paused ? '恢复' : '暂停') : null,
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'rule', target: r.deviceId + '/' + r.ruleId }) }, '诊断'),
          (!r.domain && r.entryId) ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/entries/' + encodeURIComponent(r.entryId)) }, '查看入口') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '暂无规则上报（设备离线或尚未同步）' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/rules', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    async function load(poll) { const d = await api('GET', '/rules?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '规则实况', breadcrumb: '穿透管理 / 规则实况', autoRefresh: true, onRefresh: true }),
      notice('规则实况来自设备当前控制代最后接受的 RULE_SYNC 快照；失败规则不会从页面消失。禁止悄悄改写设备上报的 rev/gen，重新评估需设备重试生成新 gen。'),
      h('div', { class: 'panel section' }, filterForm), rowsWrap, pagerWrap);
    return { node: page, sampled: new Date().toISOString(), refresh: async (o) => { await load(o && o.poll); } };
  }

  const PORT_STATUS = { free: ['空闲', 'gray'], reserved: ['保留', 'purple'], listening: ['已监听', 'green'], allocated_unlistening: ['已分配未监听', 'blue'], bind_failed: ['绑定失败', 'red'], reclaiming: ['回收中', 'orange'] };
  async function pagePorts(query) {
    const params = new URLSearchParams();
    ['port', 'range', 'pool', 'status', 'deviceId', 'cursor'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    params.set('limit', '100');
    const [data, poolsData, devData] = await Promise.all([api('GET', '/ports?' + params.toString()), api('GET', '/port-pools').catch(() => ({ items: [] })), api('GET', '/devices?limit=100').catch(() => ({ items: [] }))]);
    const pools = poolsData.items || [], devices = (devData.items || []).filter((d) => d.mode !== 'domain');
    const rowsWrap = h('div'), pagerWrap = h('div');
    const portInput = textInput({ value: query.port || '', placeholder: '如 18080', inputmode: 'numeric' });
    const rangeInput = textInput({ value: query.range || '', placeholder: '如 18080-18099' });
    const poolSel = selectInput([{ value: '', label: '全部端口池' }].concat(pools.map((p) => ({ value: p.id, label: p.name, selected: query.pool === p.id }))));
    const statusSel = selectInput([{ value: '', label: '全部状态' }, { value: 'free', label: '空闲' }, { value: 'reserved', label: '保留' }, { value: 'listening', label: '已监听' }, { value: 'allocated_unlistening', label: '已分配未监听' }, { value: 'bind_failed', label: '绑定失败' }, { value: 'reclaiming', label: '回收中' }].map((o) => Object.assign(o, { selected: query.status === o.value })));
    const deviceSel = selectInput([{ value: '', label: '全部设备' }].concat(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + d.id + ')', selected: query.deviceId === d.id }))));
    const filterForm = h('form', { class: 'filters', novalidate: true },
      filterField('具体端口', portInput), filterField('范围（最多 2000 个）', rangeInput), filterField('端口池', poolSel), filterField('状态', statusSel), filterField('设备', deviceSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/ports') }, '重置'));
    filterForm.addEventListener('submit', (e) => {
      e.preventDefault();
      navigate('/ports', { port: portInput.value.trim(), range: rangeInput.value.trim(), pool: poolSel.value, status: statusSel.value, deviceId: deviceSel.value });
    });
    function render(d) {
      const cols = [
        { label: '端口', render: (r) => h('strong', { class: 'mono' }, String(r.port)) },
        { label: '状态', render: (r) => statusBadge(PORT_STATUS, r.status) },
        { label: '授权设备', render: (r) => (r.authorizedDevices && r.authorizedDevices.length) ? chips(r.authorizedDevices) : h('span', { class: 'muted' }, '无') },
        { label: '端口池', render: (r) => (r.poolIds && r.poolIds.length) ? chips(r.poolIds) : '—' },
        { label: '独占预约', render: (r) => r.entry ? h('div', null, h('a', { href: '#/entries/' + encodeURIComponent(r.entry.id), onClick: (e) => { e.preventDefault(); navigate('/entries/' + encodeURIComponent(r.entry.id)); } }, r.entry.name), h('div', { class: 'small muted' }, r.entry.deviceId + ' / ' + r.entry.ruleId + ' · ' + (r.entry.owner || '无负责人')), h('div', { class: 'small muted' }, '变更人/时间：' + (r.entry.owner || '—') + ' · ' + (r.entry.changedAt || '—'))) : (r.reservedBy && r.reservedBy.length ? badge('保留：' + r.reservedBy.join(','), 'purple') : h('span', { class: 'muted' }, '—')) },
        { label: '节点结果', render: (r) => r.rule ? h('div', null, codeBadge(r.rule.code), h('div', { class: 'small muted' }, 'gen=' + r.rule.gen + ' bound=' + (r.rule.boundPort == null ? 'null' : r.rule.boundPort))) : '—' },
        { label: '监听', render: (r) => r.listener ? h('div', null, r.listener.started ? badge('接受连接', 'green') : badge('绑定中', 'orange'), h('div', { class: 'small muted' }, r.listener.bindAddr + ' · ' + fmtTime(r.listener.startedAt))) : (r.failureCode ? codeBadge(r.failureCode) : h('span', { class: 'muted' }, '无')) },
        { label: '防火墙核对', render: (r) => badge(r.firewall === 'unrecorded' ? '外部放行未记录' : r.firewall, 'gray') },
        { label: '操作', render: (r) => h('div', { class: 'cell-actions' },
          r.entry ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/entries/' + encodeURIComponent(r.entry.id)) }, '入口详情') : null,
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'port', target: String(r.port) }) }, '诊断')) },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '没有符合条件的端口。可输入具体端口或范围查询，或核对端口池定义。' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/ports', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    async function load(poll) { const d = await api('GET', '/ports?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const rowsWithEntries = (data.items || []).filter((r) => r.entry);
    const firewallList = rowsWithEntries.length ? h('ul', { class: 'step-list' }, rowsWithEntries.map((r) => h('li', null, r.entry.name + '：TCP ' + r.port + '（' + r.entry.deviceId + '/' + r.entry.ruleId + '）· 授权来源：' + ((r.authorizedDevices || []).join(', ') || '—')))) : h('div', { class: 'muted' }, '当前页没有已预约入口。');
    const page = h('div', null,
      pageHeader({ title: '端口资源', breadcrumb: '穿透管理 / 端口资源', autoRefresh: true, onRefresh: true }),
      notice('空闲仅代表本系统未占用，真实绑定可能因主机其他进程占用而失败；禁止把整段授权池视为已对公网开放。接入端口、管理端口和主机保留端口不可分配。'),
      h('div', { class: 'panel section' }, filterForm),
      rowsWrap, pagerWrap,
      h('div', { class: 'panel section' },
        h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '端口池范围'), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/port-pools') }, '查看端口池')),
        dataTable([{ label: '名称', render: (p) => p.name + ' (' + p.id + ')' }, { label: '范围', render: (p) => rangesToText(p.ranges) }, { label: '用途', render: (p) => p.purpose || '—' }, { label: '组', render: (p) => p.groupId || '共享' }], (data.pools || []).length ? data.pools : pools, { empty: '尚未定义端口池' })),
      h('div', { class: 'panel' },
        h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '防火墙核对表（按实际入口）'), badge('外部放行状态：未记录', 'gray')),
        h('div', { class: 'small muted section' }, '请在主机防火墙仅放行以下实际入口与来源，不要整段放行授权池。管理员标记的外部放行状态尚未在本控制台记录，请以主机实际配置为准。'),
        firewallList));
    return { node: page, sampled: new Date().toISOString(), refresh: async (o) => { await load(o && o.poll); } };
  }
  async function pagePortPools() {
    const data = await api('GET', '/port-pools');
    const items = data.items || [];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageGroupsPools);
    const rowsWrap = h('div');
    function render() {
      setKids(rowsWrap, dataTable([
        { label: '名称', render: (p) => h('div', null, h('strong', null, p.name), h('div', { class: 'small muted mono' }, p.id)) },
        { label: '范围', render: (p) => rangesToText(p.ranges) },
        { label: '用途', render: (p) => p.purpose || '—' }, { label: '所属组', render: (p) => p.groupId || '共享' },
        { label: '占用统计', render: (p) => '入口 ' + p.entryCount + ' · 监听 ' + p.listenerCount + ' · 失败 ' + p.failedCount },
        { label: '操作', render: (p) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/ports', { pool: p.id }) }, '查看端口'),
          canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openPoolForm(p, () => mountRoute()) }, '编辑') : null,
          canManage ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('删除端口池 · ' + p.name, '被组或模板引用的端口池不可删除。', '', async (reason) => { await openChangeFlow({ type: 'pool.delete', poolId: p.id, reason }, { onApplied: () => mountRoute() }); }, { danger: true }) }, '删除') : null) },
      ], items, { empty: '尚未定义命名端口池' }));
    }
    render();
    const page = h('div', null,
      pageHeader({ title: '端口池', breadcrumb: '穿透管理 / 端口资源 / 端口池', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/ports') }, '返回端口资源'), canManage ? h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openPoolForm(null, () => mountRoute()) }, '＋ 新建端口池') : null] }),
      notice('将节点可分配范围划为命名端口池，可限定设备组和用途。端口池范围不得与接入监听、管理端口和主机保留端口相交。'),
      rowsWrap);
    return { node: page, realtime: false };
  }
  function openPoolForm(existing, onDone) {
    const idInput = textInput({ value: existing ? existing.id : '', placeholder: '留空自动生成', disabled: !!existing });
    const nameInput = textInput({ value: existing ? existing.name : '' });
    const purposeInput = textInput({ value: existing ? existing.purpose : '' });
    const groupInput = textInput({ value: existing ? existing.groupId : '', placeholder: '留空表示共享池，或填写组 ID' });
    const rangesInput = textArea({ rows: 3, placeholder: '每行一段 lo-hi' }); if (existing) rangesInput.value = rangesToText(existing.ranges);
    const reasonInput = textArea({ rows: 2, placeholder: '变更原因（必填）' });
    openDrawer({
      title: existing ? '编辑端口池 · ' + existing.name : '新建端口池', submitLabel: '预览变更',
      body: [
        h('div', { class: 'form-grid' }, formRow('端口池 ID', idInput, '', !existing), formRow('名称', nameInput, '', true),
          formRow('用途', purposeInput, '', false), formRow('所属组 ID', groupInput, '可留空', false)),
        formRow('端口范围', rangesInput, '闭区间 1024～65535，最多 8 段，不重叠', true),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        if (!nameInput.value.trim()) throw new Error('请填写名称');
        const pool = { id: existing ? existing.id : idInput.value.trim(), name: nameInput.value.trim(), purpose: purposeInput.value.trim(), groupId: groupInput.value.trim(), ranges: parseRanges(rangesInput.value) };
        const payload = existing ? { type: 'pool.update', poolId: existing.id, reason, pool } : { type: 'pool.create', reason, pool };
        c.dirty = false; state.formDirty = false;
        await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Access / blocks
  // ---------------------------------------------------------------------------
  async function pageAccess() {
    const data = await api('GET', '/access-policies');
    const policies = data.devices || [];
    const allEntries = [];
    for (const d of policies) for (const e of (d.entries || [])) allEntries.push({ id: e.id, name: e.name, deviceId: d.deviceId, deviceName: d.displayName, ruleId: e.ruleId, port: e.remotePort });
    const canSets = !!(state.capabilities && state.capabilities.permissions.accessSets);
    const sets = data.accessSets || [];

    // Simulation
    const modeSel = selectInput([{ value: 'entry', label: '按已有入口模拟' }, { value: 'rule', label: '按设备与规则模拟' }]);
    const entrySel = selectInput([{ value: '', label: '选择入口' }].concat(allEntries.map((e) => ({ value: e.id, label: e.name + ' · ' + e.deviceId + ' / ' + e.ruleId + ' :' + e.port }))));
    const devSel = selectInput([{ value: '', label: '选择设备' }].concat(policies.map((d) => ({ value: d.deviceId, label: d.displayName + ' (' + d.deviceId + ')' }))));
    const ruleInput = textInput({ placeholder: '规则 ID，如 lab-web' });
    const portInput = h('input', { class: 'input', type: 'number', min: 1024, max: 65535, placeholder: '公网端口' });
    const ipInput = textInput({ placeholder: '测试 IPv4，如 203.0.113.8' });
    const ruleFields = h('div', { class: 'form-grid hide' }, formRow('设备', devSel), formRow('规则 ID', ruleInput), formRow('公网端口', portInput));
    const entryField = formRow('入口', entrySel);
    modeSel.addEventListener('change', () => {
      if (modeSel.value === 'entry') { entryField.classList.remove('hide'); ruleFields.classList.add('hide'); }
      else { entryField.classList.add('hide'); ruleFields.classList.remove('hide'); }
    });
    const simResult = h('div');
    const simForm = h('form', { class: 'panel section', novalidate: true },
      h('h2', { class: 'section-title section' }, '准入模拟器'),
      h('div', { class: 'small muted section' }, '输入已有入口或设备规则与测试 IPv4，返回命中依据、拒绝层级和当前容量，不发起任何网络连接。'),
      modeSel, entryField, ruleFields,
      h('div', { class: 'inline-fields section' }, formRow('测试来源 IPv4', ipInput, '', true)),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '模拟准入'));
    simForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearNode(simResult);
      const ip = ipInput.value.trim();
      if (!ip) { simResult.appendChild(notice('请输入测试 IPv4。', 'warning')); return; }
      const body = { sourceIp: ip };
      if (modeSel.value === 'entry') {
        if (!entrySel.value) { simResult.appendChild(notice('请选择入口。', 'warning')); return; }
        body.entryId = entrySel.value;
      } else {
        if (!devSel.value) { simResult.appendChild(notice('请选择设备。', 'warning')); return; }
        body.deviceId = devSel.value; body.ruleId = ruleInput.value.trim(); body.remotePort = Number(portInput.value) || 0;
      }
      try {
        const res = await api('POST', '/access/simulate', body);
        const layers = res.layers || [];
        const stMap = { pass: ['通过', 'green'], fail: ['拒绝', 'red'], info: ['信息', 'blue'], unverified: ['未验证', 'gray'] };
        simResult.replaceChildren(
          h('div', { class: 'panel section' },
            h('div', { class: 'inline-fields section' },
              res.allowed ? badge('模拟结果：允许接入', 'green') : badge('模拟结果：拒绝（' + (res.code || 'DENIED') + '）', 'red'),
              res.deniedLayer ? h('span', { class: 'muted' }, '拒绝层级：' + res.deniedLayer) : null),
            dataTable([
              { label: '检查层级', render: (l) => l.layer },
              { label: '结果', render: (l) => { const m = stMap[l.status] || [l.status, 'gray']; return badge(m[0], m[1]); } },
              { label: '依据', render: (l) => l.detail },
            ], layers, { empty: '无检查结果' })),
          h('div', { class: 'panel section' }, h('h3', { class: 'section-title section' }, '当前容量'), kvGrid([
            ['节点活动/待配对', (res.capacity.active || 0) + ' / ' + (res.capacity.pending || 0)],
            ['节点会话/待配对/排队上限', (res.capacity.nodeMaxSessions || 0) + ' / ' + (res.capacity.nodeMaxPending || 0) + ' / ' + (res.capacity.nodeMaxQueued || 0)],
            ['队列超时', (res.capacity.queueTimeoutMs || 0) + ' ms'],
          ])));
      } catch (err) { simResult.replaceChildren(notice(displayError(err), 'danger')); }
    });

    // Device sections
    const devicePanels = policies.map((d) => h('div', { class: 'panel section' },
      h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, d.displayName + ' (' + d.deviceId + ')'), h('div', { class: 'inline-fields' }, d.registeredOnly ? badge('仅已登记入口', 'blue') : badge('兼容旧规则', 'orange'), h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/devices/' + encodeURIComponent(d.deviceId), { tab: 'auth' }) }, '编辑设备授权'))),
      kvGrid([['设备授权来源上限', (d.sourceCidrs || []).length ? chips(d.sourceCidrs) : '—']]),
      h('div', { class: 'section' }, h('div', { class: 'kv-label section' }, '入口附加来源限制（只能进一步收窄）'),
        dataTable([
          { label: '入口', render: (e) => e.name + ' (' + e.id + ')' }, { label: '规则 / 端口', render: (e) => e.ruleId + ' :' + e.remotePort },
          { label: '白名单', render: (e) => (e.allowedSources && e.allowedSources.length) ? chips(e.allowedSources) : h('span', { class: 'muted' }, '继承规则/设备') },
          { label: '状态', render: (e) => e.paused ? badge('暂停', 'orange') : badge('有效', 'green') },
        ], d.entries || [], { empty: '该设备尚未登记入口' }))));
    const setCols = [
      { label: '名称', render: (a) => h('div', null, h('strong', null, a.name), h('div', { class: 'small muted mono' }, a.id)) },
      { label: '说明', render: (a) => a.description || '—' }, { label: 'CIDR 集合', render: (a) => chips(a.cidrs || []) },
      { label: '更新时间', render: (a) => timeEl(a.updatedAt) },
      { label: '操作', render: (a) => canSets ? h('div', { class: 'cell-actions' },
        h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openAccessSetForm(a, () => mountRoute()) }, '编辑'),
        h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('删除来源集合 · ' + a.name, '删除集合不会自动改写已引用位置的值。', '', async (reason) => { await openChangeFlow({ type: 'accessSet.delete', accessSetId: a.id, reason }, { onApplied: () => mountRoute() }); }, { danger: true }) }, '删除')) : '—' },
    ];
    const page = h('div', null,
      pageHeader({ title: '来源策略', breadcrumb: '访问控制 / 来源策略', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/blocks') }, '临时封禁')] }),
      notice('设备授权 sourceCidrs 决定规则可申请的上限；规则 allowedSources 必须逐段被覆盖；节点入口白名单只能进一步收窄。封禁优先于白名单，白名单不得覆盖封禁。'),
      h('div', { class: 'panel section' }, h('h2', { class: 'section-title section' }, '准入检查顺序'), h('ol', { class: 'step-list' }, (data.evaluationOrder || []).map((s) => h('li', null, s)))),
      simForm, simResult,
      h('div', { class: 'section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '设备与入口来源授权'), canSets ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openAccessSetForm(null, () => mountRoute()) }, '新建来源集合') : null), devicePanels),
      section('命名来源集合', dataTable(setCols, sets, { empty: '尚未创建命名来源集合' })));
    return { node: page, realtime: false };
  }
  function openAccessSetForm(existing, onDone) {
    const idInput = textInput({ value: existing ? existing.id : '', placeholder: '留空自动生成', disabled: !!existing });
    const nameInput = textInput({ value: existing ? existing.name : '' });
    const descInput = textInput({ value: existing ? existing.description : '' });
    const cidrs = textArea({ rows: 3, placeholder: '每行一个 IPv4 CIDR' }); if (existing) cidrs.value = listToText(existing.cidrs);
    const reasonInput = textArea({ rows: 2, placeholder: '变更原因（必填）' });
    openDrawer({
      title: existing ? '编辑来源集合 · ' + existing.name : '新建来源集合', submitLabel: '预览变更',
      body: [formRow('集合 ID', idInput, '', !existing), formRow('名称', nameInput, '', true), formRow('说明', descInput, '', false),
        formRow('CIDR 集合', cidrs, '1～8 个规范 IPv4 CIDR，拒绝 /0', true), formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        if (!nameInput.value.trim()) throw new Error('请填写名称');
        const accessSet = { id: existing ? existing.id : idInput.value.trim(), name: nameInput.value.trim(), description: descInput.value.trim(), cidrs: parseLines(cidrs.value) };
        const payload = existing ? { type: 'accessSet.update', accessSetId: existing.id, reason, accessSet } : { type: 'accessSet.create', reason, accessSet };
        c.dirty = false; state.formDirty = false;
        await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  async function pageBlocks() {
    const [data, devData, entryData] = await Promise.all([api('GET', '/blocks'), api('GET', '/devices?limit=100').catch(() => ({ items: [] })), api('GET', '/entries?limit=100').catch(() => ({ items: [] }))]);
    const devices = devData.items || [], entries = entryData.items || [];
    const items = data.items || [];
    const canModerate = !!(state.capabilities && state.capabilities.permissions.moderateBlocks);
    const canSys = !!(state.capabilities && state.capabilities.permissions.blockPermanent);
    const isOperator = state.user && state.user.role === 'operator';
    const rowsWrap = h('div');
    function render() {
      const cols = [
        { label: '范围', render: (b) => h('div', null, badge(b.scope === 'node' ? '节点' : (b.scope === 'device' ? '设备' : '入口'), 'purple'), h('div', { class: 'small mono' }, b.target || '全局')) },
        { label: 'CIDR', render: (b) => h('span', { class: 'mono' }, b.cidr) },
        { label: '状态', render: (b) => b.active ? badge('生效中', 'red') : badge('已过期/失效', 'gray') },
        { label: '期限', render: (b) => b.permanent ? badge('永久（需系统管理员）', 'red') : (b.expiresAt ? timeEl(b.expiresAt) : '—') },
        { label: '原因', render: (b) => b.reason || '—' },
        { label: '创建人 / 时间', secondary: true, render: (b) => (b.createdBy || '—') + ' · ' + fmtTime(b.createdAt) },
        { label: '立即断开存量', render: (b) => b.closeExisting ? badge('是', 'orange') : badge('否', 'gray') },
        { label: '操作', render: (b) => canModerate && (!b.permanent && b.scope !== 'node' || canSys) ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('解除封禁 · ' + b.cidr, '解除临时封禁后，连接仍需满足其他来源限制、维护与配额条件。', '', async (reason) => { await openChangeFlow({ type: 'block.delete', blockId: b.id, reason }, { onApplied: () => load(false) }); }, { danger: true }) }, '解除') : '—' },
      ];
      setKids(rowsWrap, dataTable(cols, items, { empty: '当前没有封禁记录' }));
    }
    function openBlockForm() {
      const scopeSel = selectInput([{ value: 'device', label: '设备范围' }, { value: 'entry', label: '入口范围' }, ...(canSys ? [{ value: 'node', label: '节点全局' }] : [])]);
      const targetWrap = h('div');
      function rebuildTarget() {
        clearNode(targetWrap);
        if (scopeSel.value === 'node') return;
        if (scopeSel.value === 'device') {
          targetWrap.appendChild(formRow('目标设备', selectInput([{ value: '', label: '选择设备' }].concat(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + d.id + ')' })))), '', true));
        } else {
          targetWrap.appendChild(formRow('目标入口', selectInput([{ value: '', label: '选择入口' }].concat(entries.map((e) => ({ value: e.id, label: e.name + ' · ' + e.deviceId + '/' + e.ruleId })))), '', true));
        }
      }
      scopeSel.addEventListener('change', rebuildTarget); rebuildTarget();
      const cidrInput = textInput({ placeholder: '单个 IPv4 或 CIDR，如 203.0.113.8/32' });
      const permanentInput = h('input', { type: 'checkbox' });
      const expiresWrap = h('div');
      const expiresInput = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(new Date(Date.now() + 3600000).toISOString()) });
      expiresWrap.appendChild(formRow('到期时间', expiresInput, isOperator ? '运维员仅可封禁单个 /32 且最长 1 小时' : '临时封禁到期自动解除，重启后按绝对时间恢复', true));
      permanentInput.addEventListener('change', () => { expiresWrap.classList.toggle('hide', permanentInput.checked); });
      const reasonInput = textArea({ rows: 2, placeholder: '封禁原因（必填）' });
      const closeInput = h('input', { type: 'checkbox' });
      openDrawer({
        title: '新建来源封禁', submitLabel: '预览变更',
        body: [
          notice('默认单 IP 与有限时长。扩大网段、永久封禁或节点范围需要相应权限；可选立即关闭匹配的存量连接。封禁不影响设备接入或管理登录。'),
          formRow('封禁范围', scopeSel, '', true), targetWrap,
          formRow('来源 CIDR', cidrInput, '规范 IPv4 CIDR，如 203.0.113.8/32', true),
          canSys ? formRow('期限类型', checkboxRow('永久封禁（仅系统管理员）', false, { onchange: (ev) => { permanentInput.checked = ev.target.checked; expiresWrap.classList.toggle('hide', ev.target.checked); } }), '', false) : h('div', { class: 'small muted section' }, '当前角色只能创建临时封禁。'),
          expiresWrap,
          formRow('原因', reasonInput, '将写入封禁记录与审计', true),
          formRow('存量连接', checkboxRow('立即关闭匹配的存量连接', false, { onchange: (ev) => { closeInput.checked = ev.target.checked; } }), '关闭后客户端需重新连接', false)],
        onSubmit: async (c) => {
          const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写封禁原因');
          const cidr = cidrInput.value.trim();
          if (!/^[0-9.]+\/([0-9]|[12][0-9]|3[0-2])$/.test(cidr)) throw new Error('请输入规范 IPv4 CIDR（如 203.0.113.8/32）');
          const scope = scopeSel.value;
          let target = '';
          if (scope !== 'node') {
            const sel = targetWrap.querySelector('select');
            target = sel ? sel.value : '';
            if (!target) throw new Error('请选择目标');
          }
          const permanent = canSys && permanentInput.checked;
          if (!permanent) {
            const exp = expiresFromInput(expiresInput.value);
            if (!exp) throw new Error('请选择到期时间');
          }
          if (isOperator) {
            if (!/\/32$/.test(cidr)) throw new Error('运维员只能封禁单个 IPv4（/32）');
            if (permanent) throw new Error('运维员不能永久封禁');
            if (new Date(expiresFromInput(expiresInput.value)).getTime() > Date.now() + 3600000 + 5000) throw new Error('运维员封禁最长 1 小时');
          }
          const block = { scope, target, cidr, permanent, expiresAt: permanent ? '' : expiresFromInput(expiresInput.value), reason, closeExisting: closeInput.checked };
          c.dirty = false; state.formDirty = false;
          await openChangeFlow({ type: 'block.create', reason, block }, { drawer: c, reopenOnCancel: true, onApplied: () => load(false) });
        },
      });
    }
    async function load(poll) { const d = await api('GET', '/blocks', undefined, { poll: !!poll }); items.splice(0, items.length, ...(d.items || [])); render(); return d; }
    render();
    const page = h('div', null,
      pageHeader({ title: '临时封禁', breadcrumb: '访问控制 / 临时封禁', actions: canModerate ? [h('button', { class: 'btn btn-primary', type: 'button', onClick: openBlockForm }, '＋ 新建封禁')] : [] }),
      notice('临时封禁按绝对时间到期自动解除，并仍执行其余限制；重启后自动恢复。永久封禁与节点范围仅系统管理员可操作。'),
      rowsWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }

  // ---------------------------------------------------------------------------
  // Sessions / history / traffic / limits
  // ---------------------------------------------------------------------------
  function sessionStateBadge(s) {
    return badge(s === 'active' ? '活动' : (s === 'queued' ? '排队' : (s === 'binding' ? '绑定中' : (s === 'pending' ? '待配对' : (s === 'closed' ? '已关闭' : s)))), s === 'active' ? 'green' : (s === 'queued' ? 'orange' : 'blue'));
  }
  function timelineList(tl) {
    return h('ol', { class: 'timeline' }, (tl || []).map((t) => h('li', { class: t.observed ? '' : 'unobserved' },
      h('div', { class: 'tl-label' }, t.label || t.step, t.observed ? null : ' · 无记录'),
      h('div', { class: 'small muted' }, (t.at ? timeEl(t.at) : '') + (t.detail ? ' · ' + t.detail : '')))));
  }
  async function openSessionDetail(ref, canOperate, onChanged) {
    let d;
    try { d = await api('GET', '/sessions/' + encodeURIComponent(ref)); } catch (e) { toast(displayError(e), 'error'); return; }
    const modal = createModal({ title: '连接详情 · ' + ref, size: 'lg' });
    let revealBtn = null;
    const canReveal = state.user && (state.user.role === 'system_admin' || state.user.role === 'device_admin');
    function render() {
      const kids = [
        h('div', { class: 'inline-fields section' }, sessionStateBadge(d.state), d.live ? badge('实时', 'blue') : badge('历史', 'gray'), d.code ? codeBadge(d.code) : null),
        kvGrid([
          ['设备 / 规则', d.deviceId + ' / ' + d.ruleId], ['远程端口', String(d.remotePort)],
          ['来源', d.peerIp + ':' + d.peerPort], ['接入时间', timeEl(d.acceptedAt)],
          ['BIND / READY', (d.bindAt ? fmtTime(d.bindAt) : '无记录') + ' / ' + (d.readyAt ? fmtTime(d.readyAt) : '无记录')],
          ['字节 设备→客户端 (up)', fmtBytes(d.bytesUp)], ['字节 客户端→设备 (down)', fmtBytes(d.bytesDown)],
          ['排队/配对耗时', (d.queueMs !== undefined ? d.queueMs + ' ms' : '—') + ' / ' + (d.pairMs !== undefined ? d.pairMs + ' ms' : '—')],
          ['关闭原因', d.code || (d.live ? '仍活动' : '—')],
        ]),
        h('div', { class: 'section' }, h('h3', { class: 'section-title section' }, '连接时间线'), timelineList(d.timeline)),
      ];
      if (d.queuePosition) kids.unshift(notice('当前排队位置：' + d.queuePosition + '，截止 ' + fmtTime(d.queueDeadline)));
      modal.setBody(kids);
      const btns = [];
      if (canReveal) btns.push({ label: '查看完整来源 IP', className: 'btn', onClick: async () => {
        const purpose = window.prompt('请输入查看完整来源 IP 的用途（将写入审计）：', '故障排查');
        if (!purpose) return;
        try { d = await api('GET', '/sessions/' + encodeURIComponent(ref) + '?reveal=full&purpose=' + encodeURIComponent(purpose)); render(); toast('完整来源 IP 已显示并记录审计', 'success'); }
        catch (e) { toast(displayError(e), 'error'); }
      } });
      if (d.live && canOperate) {
        const act = d.state === 'queued' ? 'queue.cancel' : 'session.disconnect';
        btns.push({ label: d.state === 'queued' ? '取消排队' : '断开连接', className: 'btn btn-danger', onClick: () => {
          modal.close();
          openActionFlow({ action: act, targets: [ref], reason: act === 'queue.cancel' ? '管理员取消排队连接' : '管理员断开连接', danger: true, onDone: () => { if (onChanged) onChanged(); } });
        } });
      }
      btns.push({ label: '关闭', className: 'btn', onClick: () => modal.close() });
      modal.setButtons(btns);
    }
    render();
  }
  async function pageSessions(query) {
    const params = new URLSearchParams();
    ['state', 'deviceId', 'ruleId'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    params.set('limit', '100');
    const data = await api('GET', '/sessions?' + params.toString());
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);
    const selected = new Set();
    const rowsWrap = h('div'); const countsWrap = h('div'); const toolbarWrap = h('div');
    const countEl = h('span', { class: 'muted small' }, '未选择连接');
    const batchDisconnect = h('button', { class: 'btn btn-sm btn-danger-outline js-fresh-only', type: 'button' }, '批量断开所选会话');
    const batchCancel = h('button', { class: 'btn btn-sm js-fresh-only', type: 'button' }, '批量取消所选排队');
    const clearBtn = h('button', { class: 'btn btn-sm btn-ghost', type: 'button', disabled: true }, '清除选择');
    const stateSel = selectInput([{ value: '', label: '全部状态' }, { value: 'active', label: '活动会话' }, { value: 'pending', label: '待配对/绑定' }, { value: 'queued', label: '排队' }].map((o) => Object.assign(o, { selected: query.state === o.value })));
    const deviceSel = selectInput([{ value: '', label: '全部设备' }].concat((data.items || []).map((x) => x.deviceId).filter((v, i, a) => a.indexOf(v) === i).map((id) => ({ value: id, label: id, selected: query.deviceId === id }))));
    const filterForm = h('form', { class: 'filters', novalidate: true }, filterField('状态', stateSel), filterField('设备 ID', deviceSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '筛选'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/sessions') }, '重置'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/sessions', { state: stateSel.value, deviceId: deviceSel.value }); });
    function updateSelUI() {
      state.hasSelection = selected.size > 0;
      countEl.textContent = selected.size ? '已选 ' + selected.size + ' 条连接' : '未选择连接';
      batchDisconnect.disabled = selected.size === 0;
      batchCancel.disabled = selected.size === 0;
      clearBtn.disabled = selected.size === 0;
    }
    batchDisconnect.addEventListener('click', () => {
      if (!selected.size) return;
      openActionFlow({ action: 'session.disconnect', targets: Array.from(selected), title: '批量断开会话（' + selected.size + '）', description: '仅关闭选中对象，已结束或代次变化的连接会逐条报告；客户端需重新连接，不能恢复原 TCP 字节流。', danger: true, onDone: () => { selected.clear(); load(false); } });
    });
    batchCancel.addEventListener('click', () => {
      if (!selected.size) return;
      openActionFlow({ action: 'queue.cancel', targets: Array.from(selected), title: '批量取消排队（' + selected.size + '）', description: '仅取消选中的排队对象；状态已变化的对象会逐条报告。', onDone: () => { selected.clear(); load(false); } });
    });
    clearBtn.addEventListener('click', () => { selected.clear(); render(current); });
    let current = data;
    function render(d) {
      current = d;
      const counts = d.counts || {};
      setKids(countsWrap, h('div', { class: 'stat-grid section' },
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '活动会话'), h('div', { class: 'stat-value' }, counts.active || 0)),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '待配对 / 绑定中'), h('div', { class: 'stat-value' }, counts.pending || 0)),
        h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, '排队'), h('div', { class: 'stat-value' }, counts.queued || 0))));
      setKids(toolbarWrap, h('div', { class: 'toolbar' }, h('div', { class: 'toolbar-left' }, countEl, batchDisconnect, batchCancel, clearBtn)));
      const rows = d.items || [];
      const visible = new Set(rows.map((r) => r.ref));
      for (const r of Array.from(selected)) if (!visible.has(r)) selected.delete(r);
      updateSelUI();
      const cols = [
        { label: '选择', render: (r) => { const cb = h('input', { type: 'checkbox', checked: selected.has(r.ref), 'aria-label': '选择连接 ' + r.ref }); cb.addEventListener('change', () => { if (cb.checked) selected.add(r.ref); else selected.delete(r.ref); updateSelUI(); const tr = cb.closest('tr'); if (tr) tr.classList.toggle('selected', cb.checked); }); return cb; } },
        { label: '编号', render: (r) => h('span', { class: 'mono small' }, r.ref) },
        { label: '状态', render: (r) => sessionStateBadge(r.state) },
        { label: '设备 / 规则 / 端口', render: (r) => h('div', null, h('strong', null, r.deviceId), h('div', { class: 'small muted' }, h('span', { class: 'mono' }, r.ruleId) + ' :' + r.remotePort)) },
        { label: '来源', render: (r) => r.peerIp + ':' + r.peerPort },
        { label: '开始 / 持续', render: (r) => h('div', null, timeEl(r.acceptedAt), h('div', { class: 'small muted' }, '已 ' + fmtDuration(r.ageSec))) },
        { label: '字节 up / down', render: (r) => fmtBytes(r.bytesUp) + ' / ' + fmtBytes(r.bytesDown) },
        { label: '排队/待配对', secondary: true, render: (r) => r.state === 'queued' ? ('位置 ' + (r.queuePosition || '—') + ' · 截止 ' + fmtTime(r.queueDeadline)) : (r.readyAt ? 'READY ' + fmtTime(r.readyAt) : (r.bindAt ? 'BIND ' + fmtTime(r.bindAt) : '等待 OPEN/BIND')) },
        { label: '操作', render: (r) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openSessionDetail(r.ref, canOperate, () => load(false)) }, '详情'),
          canOperate ? h('button', { class: 'btn btn-sm ' + (r.state === 'queued' ? '' : 'btn-danger-outline'), type: 'button', onClick: () => openActionFlow({ action: r.state === 'queued' ? 'queue.cancel' : 'session.disconnect', targets: [r.ref], reason: r.state === 'queued' ? '管理员取消排队连接' : '管理员断开连接', danger: r.state !== 'queued', onDone: () => load(false) }) }, r.state === 'queued' ? '取消排队' : '断开') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, rows, { empty: query.state || query.deviceId ? '没有匹配当前筛选条件的连接' : '当前没有排队或活动连接' }));
    }
    async function load(poll) { const d = await api('GET', '/sessions?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '实时会话', breadcrumb: '连接与流量 / 实时会话', autoRefresh: true, onRefresh: true }),
      notice('排队项使用独立管理编号，不假设已有协议 sessionId。关闭连接时按连接编号、设备、控制代、规则代和监听实例核对，仅释放一次配额。'),
      filterForm, countsWrap, toolbarWrap, rowsWrap);
    return { node: page, sampled: new Date().toISOString(), refresh: async (o) => { await load(o && o.poll); }, cleanup: () => { state.hasSelection = false; } };
  }

  async function pageHistory(query) {
    const params = new URLSearchParams();
    ['deviceId', 'ruleId', 'code', 'q', 'from', 'to', 'cursor'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    params.set('limit', '50');
    const data = await api('GET', '/connections?' + params.toString());
    const canOperate = !!(state.capabilities && state.capabilities.permissions.operate);
    const deviceInput = textInput({ value: query.deviceId || '', placeholder: '设备 ID' });
    const ruleInput = textInput({ value: query.ruleId || '', placeholder: '规则 ID' });
    const codeInput = textInput({ value: query.code || '', placeholder: '如 OK / PAIR_TIMEOUT' });
    const qInput = textInput({ value: query.q || '', placeholder: '关键字' });
    const fromInput = textInput({ value: query.from || '', placeholder: 'RFC3339 起，如 2026-12-29T00:00:00Z' });
    const toInput = textInput({ value: query.to || '', placeholder: 'RFC3339 止' });
    const filterForm = h('form', { class: 'filters', novalidate: true },
      filterField('设备', deviceInput), filterField('规则', ruleInput), filterField('关闭代码', codeInput), filterField('搜索', qInput), filterField('开始', fromInput), filterField('结束', toInput),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/history') }, '重置'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/history', { deviceId: deviceInput.value.trim(), ruleId: ruleInput.value.trim(), code: codeInput.value.trim(), q: qInput.value.trim(), from: fromInput.value.trim(), to: toInput.value.trim() }); });
    const rowsWrap = h('div'), pagerWrap = h('div');
    function render(d) {
      const cols = [
        { label: '编号', render: (r) => h('span', { class: 'mono small' }, r.ref) },
        { label: '设备 / 规则 / 端口', render: (r) => h('div', null, h('strong', null, r.deviceId), h('div', { class: 'small muted' }, h('span', { class: 'mono' }, r.ruleId) + ' :' + r.remotePort)) },
        { label: '来源', render: (r) => r.peerIp + ':' + r.peerPort },
        { label: '接入 / 关闭', render: (r) => h('div', null, timeEl(r.acceptedAt), h('div', { class: 'small muted' }, timeEl(r.closedAt))) },
        { label: '关闭前状态', render: (r) => badge(r.stateAtClose === 'queued' ? '排队' : (r.stateAtClose === 'active' ? '活动' : r.stateAtClose), r.stateAtClose === 'active' ? 'green' : 'blue') },
        { label: '关闭原因', render: (r) => codeBadge(r.code) },
        { label: '排队/配对', render: (r) => (r.queueMs || 0) + ' / ' + (r.pairMs || 0) + ' ms' },
        { label: '字节 up / down', render: (r) => fmtBytes(r.bytesUp) + ' / ' + fmtBytes(r.bytesDown) },
        { label: '操作', render: (r) => h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openSessionDetail(r.ref, false, null) }, '时间线') },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '暂无历史连接' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/history', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '历史连接', breadcrumb: '连接与流量 / 历史连接', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/sessions') }, '实时会话')] }),
      notice('历史记录保留最近 2000 条（默认保留 30 天），来源 IP 默认脱敏。未观测到的协议步骤在时间线中显示“无记录”。'),
      h('div', { class: 'panel section' }, filterForm), rowsWrap, pagerWrap);
    return { node: page, realtime: false };
  }

  async function pageTraffic(query) {
    const range = query.range || '1h';
    const params = new URLSearchParams();
    params.set('range', range);
    ['from', 'to', 'deviceId', 'groupId', 'entryId'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    const [data, devData, grpData, entryData] = await Promise.all([api('GET', '/traffic?' + params.toString()), api('GET', '/devices?limit=100').catch(() => ({ items: [] })), api('GET', '/groups').catch(() => ({ items: [] })), api('GET', '/entries?limit=100').catch(() => ({ items: [] }))]);
    const devices = devData.items || [], groups = grpData.items || [], entriesForFilter = entryData.items || [];
    let current = data;
    const rangeSel = selectInput([{ value: '1h', label: '最近 1 小时' }, { value: '24h', label: '最近 24 小时' }, { value: '7d', label: '最近 7 天' }, { value: '30d', label: '最近 30 天' }, { value: 'custom', label: '自定义区间' }].map((o) => Object.assign(o, { selected: range === o.value })));
    const fromInput = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(query.from) });
    const toInput = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(query.to) });
    const customWrap = h('div', { class: 'inline-fields' + (range === 'custom' ? '' : ' hide') }, filterField('开始', fromInput), filterField('结束', toInput));
    rangeSel.addEventListener('change', () => customWrap.classList.toggle('hide', rangeSel.value !== 'custom'));
    const devSel = selectInput([{ value: '', label: '全部设备' }].concat(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + d.id + ')', selected: query.deviceId === d.id }))));
    const grpSel = selectInput([{ value: '', label: '全部组' }].concat(groups.map((g) => ({ value: g.id, label: g.name, selected: query.groupId === g.id }))));
    const entrySel = selectInput([{ value: '', label: '全部入口' }].concat(entriesForFilter.map((e) => ({ value: e.id, label: e.name + ' · ' + e.deviceId + '/' + e.ruleId, selected: query.entryId === e.id }))));
    const filterForm = h('form', { class: 'filters', novalidate: true },
      filterField('时间范围', rangeSel), customWrap, filterField('设备', devSel), filterField('设备组', grpSel), filterField('入口', entrySel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'),
      h('button', { class: 'btn', type: 'button', onClick: () => exportTraffic('csv') }, '导出 CSV'),
      h('button', { class: 'btn', type: 'button', onClick: () => exportTraffic('json') }, '导出 JSON'));
    filterForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const q = { range: rangeSel.value, deviceId: devSel.value, groupId: grpSel.value, entryId: entrySel.value };
      if (rangeSel.value === 'custom') { q.from = fromLocalInput(fromInput.value); q.to = fromLocalInput(toInput.value); }
      navigate('/traffic', q);
    });
    async function exportTraffic(fmt) {
      try {
        const now = new Date(); let from = '', to = now.toISOString();
        const map = { '1h': 3600000, '24h': 86400000, '7d': 7 * 86400000, '30d': 30 * 86400000 };
        if (range === 'custom') { from = query.from || ''; to = query.to || ''; }
        else from = new Date(now.getTime() - (map[range] || 3600000)).toISOString();
        const res = await api('POST', '/exports', { kind: 'traffic', format: fmt, from, to });
        const ex = res.export;
        const fileRes = await apiDownload('/exports/' + ex.id + '/download');
        await saveResponseAsFile(fileRes, ex.filename);
        toast('导出已生成并下载（15 分钟内仅本人可再次下载）', 'success');
      } catch (e) { toast(displayError(e), 'error'); }
    }
    const summaryWrap = h('div'); const rankWrap = h('div');
    function render(d) {
      current = d;
      const s = d.summary || {};
      const summaryRows = d.restricted ? [
        ['统计口径', '范围内最近历史连接与实时会话'],
        ['设备 → 客户端 (bytesUp)', fmtBytes(s.bytesUp)], ['客户端 → 设备 (bytesDown)', fmtBytes(s.bytesDown)],
        ['说明', '全局节点趋势与其他组数据对受限账户隐藏'],
      ] : [
        ['设备 → 客户端 (bytesUp)', fmtBytes(s.bytesUp)], ['客户端 → 设备 (bytesDown)', fmtBytes(s.bytesDown)],
        ['双向速率峰值', 'up ' + fmtRateBps(s.maxRateUpBps) + ' / down ' + fmtRateBps(s.maxRateDownBps)],
        ['峰值并发 / 排队峰值', (s.peakActive || 0) + ' / ' + (s.peakQueued || 0)],
        ['配对尝试 / 失败 / 主动取消', (s.pairAttempts || 0) + ' / ' + (s.pairFailures || 0) + ' / ' + (s.pairCanceled || 0)],
        ['配对成功率', s.pairAttempts ? (Number(s.pairSuccessPct || 0).toFixed(1) + '%') : '无样本'],
        ['配对耗时 P50 / P95', s.pairAttempts ? (fmtMs(s.pairP50Ms) + ' / ' + fmtMs(s.pairP95Ms)) : '无样本'],
        ['ACL / 封禁拒绝', String(s.aclRejects || 0)],
        ['数据缺口', s.dataGap ? badge('存在数据缺口（重启或计数回退）', 'orange') : badge('无', 'green')],
      ];
      setKids(summaryWrap,
        h('div', { class: 'panel section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '区间汇总'), h('span', { class: 'small muted' }, fmtTime(d.from) + ' ～ ' + fmtTime(d.to))), kvGrid(summaryRows)),
        !d.restricted ? h('div', { class: 'panel section' }, h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '双向速率趋势')), (d.series && d.series.length) ? h('div', { class: 'chart-wrap' }, sparkSvg(d.series, [{ cls: 'spark-up', values: d.series.map((b) => Number(b.maxRateUpBps || 0)) }, { cls: 'spark-down', values: d.series.map((b) => Number(b.maxRateDownBps || 0)) }])) : h('div', { class: 'empty-state' }, '该区间暂无采样数据'),
          h('div', { class: 'legend' }, h('span', null, h('span', { class: 'legend-dot dot-up' }), '设备 → 客户端 (bytesUp)'), h('span', null, h('span', { class: 'legend-dot dot-down' }), '客户端 → 设备 (bytesDown)'))) : null);
      const ranks = d.rankings || {};
      function rankTable(list, label) {
        return h('div', { class: 'panel section' },
          h('h3', { class: 'section-title section' }, label),
          dataTable([
            { label: label.replace('排行', ''), render: (r) => h('span', { class: 'mono' }, r.id, r.name ? ' · ' + r.name : '') },
            { label: '设备 → 客户端', render: (r) => fmtBytes(r.bytesUp) }, { label: '客户端 → 设备', render: (r) => fmtBytes(r.bytesDown) },
            { label: '活动会话', render: (r) => r.activeSessions || 0 },
          ], list || [], { empty: '暂无数据' }));
      }
      setKids(rankWrap, h('div', { class: 'grid grid-3 section' }, rankTable(ranks.byDevice, '按设备排行'), rankTable(ranks.byGroup, '按组排行'), rankTable(ranks.byEntry, '按入口排行')));
    }
    async function load(poll) { const d = await api('GET', '/traffic?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '流量分析', breadcrumb: '连接与流量 / 流量分析', autoRefresh: true, onRefresh: true }),
      notice('容量显示 MiB / GiB，速率使用 Kbps / Mbps；bytesDown 为客户端到设备，bytesUp 为设备到客户端，仅计业务载荷。流量为运维统计，不作为计费凭证。'),
      h('div', { class: 'panel section' }, filterForm), summaryWrap, rankWrap);
    return { node: page, sampled: new Date().toISOString(), refresh: async (o) => { await load(o && o.poll); } };
  }
  async function pageLimits() {
    const sysadmin = !!(state.capabilities && state.capabilities.permissions.manageNode);
    const [data, nodeData] = await Promise.all([api('GET', '/limits'), sysadmin ? api('GET', '/node').catch(() => null) : Promise.resolve(null)]);
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageDevices);
    const rowsWrap = h('div');
    function render() {
      const cols = [
        { label: '设备', render: (r) => h('div', null, h('strong', null, r.displayName), h('div', { class: 'small muted mono' }, r.deviceId)) },
        { label: '配置上限', render: (r) => kvGrid([['规则', r.configured.maxRules], ['会话', r.configured.maxSessions], ['待配对', r.configured.maxPending], ['排队', r.configured.maxQueued], ['带宽', r.configured.bandwidthKbps || '不限']]) },
        { label: '设备自报容量', render: (r) => r.selfReported ? ('规则 ' + r.selfReported.maxRules + ' / 会话 ' + r.selfReported.maxSessions + ' / 待配对 ' + r.selfReported.maxPending) : h('span', { class: 'muted' }, '离线未知') },
        { label: '协商上限（授权 / 协商）', render: (r) => r.negotiated ? ('规则 ' + r.configured.maxRules + ' / ' + r.negotiated.maxRules + ' · 会话 ' + r.configured.maxSessions + ' / ' + r.negotiated.maxSessions + ' · 待配对 ' + r.configured.maxPending + ' / ' + r.negotiated.maxPending + ' · 排队 ' + r.negotiated.maxQueued) : h('span', { class: 'muted' }, '设备离线') },
        { label: '当前占用', render: (r) => '活动 ' + r.activeSessions + ' · 排队 ' + r.queued },
        { label: '状态 / 说明', render: (r) => h('div', null, statusBadge(CONTROL_STATE, r.controlState), r.note ? h('div', { class: 'small muted' }, r.note) : null) },
        { label: '操作', render: (r) => canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: async () => {
          try { const d = await api('GET', '/devices/' + encodeURIComponent(r.deviceId)); openDeviceEditDrawer(d, () => load(false)); } catch (e) { toast(displayError(e), 'error'); }
        } }, '调整参数') : '—' },
      ];
      setKids(rowsWrap, dataTable(cols, data.devices || [], { empty: '范围内没有设备' }));
    }
    async function load(poll) { const d = await api('GET', '/limits', undefined, { poll: !!poll }); data.devices = d.devices; render(); return d; }
    let nodePanel = null;
    if (sysadmin && data.node) {
      const nodeSettings = nodeData && nodeData.limits ? nodeData.limits : null;
      nodePanel = h('div', { class: 'panel section' },
        h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '节点全局限额'), nodeSettings ? h('button', { class: 'btn btn-sm btn-primary', type: 'button', onClick: () => openNodeEditDrawer(nodeSettings, () => mountRoute()) }, '调整节点限额') : null),
        kvGrid([
          ['会话上限 maxSessions', data.node.maxSessions], ['待配对上上限 maxPending', data.node.maxPending],
          ['排队上限 maxQueued', data.node.maxQueued], ['队列超时 queueTimeoutMs', data.node.queueTimeoutMs + ' ms'],
          ['节点业务保留端口', (data.node.reservedPorts || []).join(', ') || '无'],
          ['主机硬上限', data.node.hostCaps ? ('会话 ' + data.node.hostCaps.maxSessions + ' / 待配对 ' + data.node.hostCaps.maxPending + ' / 排队 ' + data.node.hostCaps.maxQueued + ' / 队列超时 ' + data.node.hostCaps.queueTimeoutMs + 'ms') : '—'],
          ['当前使用', data.usage ? ('活动 ' + data.usage.active + ' · 待配对 ' + data.usage.pending + ' · 排队 ' + data.usage.queued) : '—'],
        ]),
        h('div', { class: 'small muted section' }, '降低节点上限默认只限制新接入，不强杀既有活动连接；设备重新认证后按新协商值生效。'));
    } else {
      nodePanel = notice('节点全局容量仅系统管理员可见；以下仅显示您权限范围内设备的配置与协商上限。', 'warning');
    }
    render();
    const page = h('div', null,
      pageHeader({ title: '容量与限速', breadcrumb: '连接与流量 / 容量与限速', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/limits') }, '刷新')] }),
      notice('带宽由设备层与规则层共同扣减，两个方向共享额度；0 表示该层不限。pending 已包含 binding，并发占用为 pending + active，队列独立计算。'),
      nodePanel,
      section('设备协商与占用', rowsWrap),
      h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '参数范围'), kvGrid(Object.entries(data.validation || {}))));
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }
  async function openNodeEditDrawer(node, onDone) {
    const n = Object.assign({}, node);
    const displayName = textInput({ value: n.displayName || '' });
    const environment = textInput({ value: n.environment || '' });
    const owner = textInput({ value: n.owner || '' });
    const domain = textInput({ value: n.domain || '' });
    const timezone = selectInput(['UTC', 'Asia/Shanghai', 'Asia/Tokyo', 'Europe/London', 'America/New_York'].map((z) => ({ value: z, label: z, selected: (n.timezone || 'UTC') === z })));
    const maxSessions = h('input', { class: 'input', type: 'number', min: 1, max: 1024, value: n.maxSessions });
    const maxPending = h('input', { class: 'input', type: 'number', min: 1, max: 1024, value: n.maxPending });
    const maxQueued = h('input', { class: 'input', type: 'number', min: 0, max: 1024, value: n.maxQueued });
    const queueTimeoutMs = h('input', { class: 'input', type: 'number', min: 0, max: 2000, value: n.queueTimeoutMs });
    const reservedPorts = textArea({ rows: 2, placeholder: '逗号或换行分隔，如 8080, 8443' }); reservedPorts.value = (n.reservedPorts || []).join(', ');
    const r = Object.assign({}, n.retention || {});
    const retEvents = h('input', { class: 'input', type: 'number', min: 1, value: r.eventsDays || 30 });
    const retConn = h('input', { class: 'input', type: 'number', min: 1, value: r.connectionsDays || 30 });
    const retAudit = h('input', { class: 'input', type: 'number', min: 1, value: r.auditDays || 180 });
    const retVersions = h('input', { class: 'input', type: 'number', min: 1, value: r.policyVersions || 30 });
    const retBackups = h('input', { class: 'input', type: 'number', min: 1, value: r.dailyBackups || 14 });
    const twoPerson = h('input', { type: 'checkbox', checked: !!n.twoPersonApproval });
    const usageDaily = h('input', { class: 'input', type: 'number', min: 0, value: n.usageAlertDailyGiB || 0 });
    const usageMonthly = h('input', { class: 'input', type: 'number', min: 0, value: n.usageAlertMonthlyGiB || 0 });
    const reasonInput = textArea({ rows: 2, placeholder: '节点策略变更原因（必填）' });
    openDrawer({
      title: '更新节点策略', full: true, submitLabel: '预览变更',
      body: [
        notice('节点策略受主机硬上限约束；节点自定义保留端口不得覆盖主机强制保留项。修改将作为统一变更预览并要求确认与重新验证身份。'),
        h('div', { class: 'form-grid' },
          formRow('节点名称', displayName, '', true), formRow('环境标识', environment, '', false),
          formRow('负责人', owner, '', false), formRow('展示域名', domain, '只影响展示，不影响业务域名后缀 link.pubapp.dev 或 DNS', false),
          formRow('默认时区', timezone, '', false), formRow('模式/审批', checkboxRow('启用双人审批（生效后所有变更需他人批准）', n.twoPersonApproval, { onchange: (e) => { twoPerson.checked = e.target.checked; } }), '', false)),
        h('div', { class: 'form-grid-3' },
          formRow('maxSessions', maxSessions, '1～1024，不超过主机硬上限', true), formRow('maxPending', maxPending, '1～maxSessions', true),
          formRow('maxQueued', maxQueued, '0～maxSessions', true), formRow('queueTimeoutMs', queueTimeoutMs, '0～2000', true)),
        formRow('节点业务保留端口', reservedPorts, '逗号/换行分隔；不得与接入/管理端口或设备端口段冲突', false),
        h('div', { class: 'form-grid-3' },
          formRow('事件保留（天）', retEvents), formRow('历史连接保留（天）', retConn), formRow('审计保留底线（天）', retAudit, '主机底线独立约束'),
          formRow('策略版本保留数', retVersions), formRow('日备份保留数', retBackups)),
        h('div', { class: 'form-grid' },
          formRow('日用量预警 (GiB，0 关闭)', usageDaily), formRow('月用量预警 (GiB，0 关闭)', usageMonthly)),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        const next = Object.assign({}, n, {
          displayName: displayName.value.trim(), environment: environment.value.trim(), owner: owner.value.trim(),
          domain: domain.value.trim(), timezone: timezone.value, maxSessions: Number(maxSessions.value),
          maxPending: Number(maxPending.value), maxQueued: Number(maxQueued.value), queueTimeoutMs: Number(queueTimeoutMs.value),
          reservedPorts: parseCsvList(reservedPorts.value).map((x) => Number(x)).filter((x) => Number.isInteger(x)),
          retention: Object.assign({}, r, { eventsDays: Number(retEvents.value), connectionsDays: Number(retConn.value), auditDays: Number(retAudit.value), policyVersions: Number(retVersions.value), dailyBackups: Number(retBackups.value) }),
          twoPersonApproval: twoPerson.checked, usageAlertDailyGiB: Number(usageDaily.value) || 0, usageAlertMonthlyGiB: Number(usageMonthly.value) || 0,
        });
        c.dirty = false; state.formDirty = false;
        await openChangeFlow({ type: 'node.update', reason, node: next }, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Events / diagnostics
  // ---------------------------------------------------------------------------
  async function pageEvents(query) {
    const params = new URLSearchParams();
    ['deviceId', 'ruleId', 'code', 'kind', 'from', 'to', 'cursor'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    params.set('limit', '100');
    const data = await api('GET', '/events?' + params.toString());
    const devInput = textInput({ value: query.deviceId || '', placeholder: '设备 ID' });
    const ruleInput = textInput({ value: query.ruleId || '', placeholder: '规则 ID' });
    const codeInput = textInput({ value: query.code || '', placeholder: '错误码，如 PORT_IN_USE' });
    const kindSel = selectInput([{ value: '', label: '全部类型' }, { value: 'auth_ok', label: '认证成功' }, { value: 'auth_failed', label: '认证失败' }, { value: 'auth_busy', label: '重复身份' }, { value: 'control_closed', label: '控制关闭' }, { value: 'rule_failed', label: '规则失败' }, { value: 'connection_closed', label: '连接关闭' }].map((o) => Object.assign(o, { selected: query.kind === o.value })));
    const fromInput = textInput({ value: query.from || '', placeholder: 'RFC3339 起' });
    const toInput = textInput({ value: query.to || '', placeholder: 'RFC3339 止' });
    const form = h('form', { class: 'filters', novalidate: true },
      filterField('设备', devInput), filterField('规则', ruleInput), filterField('代码', codeInput), filterField('类型', kindSel), filterField('开始', fromInput), filterField('结束', toInput),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/events') }, '重置'));
    form.addEventListener('submit', (e) => { e.preventDefault(); navigate('/events', { deviceId: devInput.value.trim(), ruleId: ruleInput.value.trim(), code: codeInput.value.trim(), kind: kindSel.value, from: fromInput.value.trim(), to: toInput.value.trim() }); });
    const rowsWrap = h('div'), pagerWrap = h('div');
    function render(d) {
      const cols = [
        { label: '时间', render: (e) => timeEl(e.at) }, { label: '类型', render: (e) => h('span', { class: 'mono small' }, e.kind) },
        { label: '设备 / 规则 / 端口', render: (e) => h('div', null, h('strong', null, e.deviceId || '—'), e.ruleId ? h('div', { class: 'small muted mono' }, e.ruleId + (e.port ? ' :' + e.port : '')) : (e.port ? ' :' + e.port : null)) },
        { label: '代码', render: (e) => e.code ? codeBadge(e.code) : '—' },
        { label: '说明', render: (e) => e.message || '—' },
        { label: '耗时/字节', secondary: true, render: (e) => e.durationMs !== undefined ? (e.durationMs + ' ms · up ' + fmtBytes(e.bytesUp) + ' / down ' + fmtBytes(e.bytesDown)) : '—' },
        { label: '来源 IP', secondary: true, render: (e) => e.peerIp || '—' },
        { label: '操作', render: (e) => h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: e.ruleId ? 'rule' : (e.deviceId ? 'device' : 'auto'), target: e.ruleId ? (e.deviceId + '/' + e.ruleId) : (e.deviceId || e.ref || '') }) }, '诊断') },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '暂无事件记录' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/events', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '事件', breadcrumb: '运维中心 / 事件', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/diagnostics') }, '故障诊断')] }),
      notice('事件由设备认证/控制会话、连接关闭与规则结果汇总，来源 IP 默认脱敏；可按设备、端口、错误码与时间关联证据。'),
      h('div', { class: 'panel section' }, form), rowsWrap, pagerWrap);
    return { node: page, realtime: false };
  }

  async function pageDiagnostics(query) {
    const typeSel = selectInput([{ value: 'auto', label: '自动识别' }, { value: 'device', label: '设备' }, { value: 'rule', label: '规则 (device/rule)' }, { value: 'entry', label: '入口 ID' }, { value: 'port', label: '端口' }, { value: 'connection', label: '连接编号' }, { value: 'operation', label: '操作/变更编号' }].map((o) => Object.assign(o, { selected: (query.targetType || 'auto') === o.value })));
    const targetInput = textInput({ value: query.target || '', placeholder: '对象编号，如 box-01 / box-01/lab-web / s_... / 18080' });
    const resultWrap = h('div');
    const form = h('form', { class: 'panel section', novalidate: true },
      h('h2', { class: 'section-title section' }, '按对象定位诊断'),
      h('div', { class: 'filters' }, filterField('对象类型', typeSel), filterField('对象编号', targetInput),
        h('button', { class: 'btn btn-primary', type: 'submit' }, '运行只读检查')),
      h('div', { class: 'small muted' }, '自动检查限于节点已掌握的状态和固定本机资源，不开放任意主机探测或 URL 请求。每项显示“通过 / 失败 / 未验证”、检查时间、证据及下一步。'));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const target = targetInput.value.trim();
      if (!target) { toast('请输入对象编号', 'warning'); return; }
      navigate('/diagnostics', { targetType: typeSel.value, target });
    });
    let lastRes = null, lastTarget = '', lastType = '';
    function renderResult(res) {
      lastRes = res;
      clearNode(resultWrap);
      const sum = res.summary || {};
      const cols = [
        { label: '检查项', render: (c) => h('span', { class: 'mono small' }, c.name) },
        { label: '结果', render: (c) => badge(c.status === 'pass' ? '通过' : (c.status === 'fail' ? '失败' : '未验证'), c.status === 'pass' ? 'green' : (c.status === 'fail' ? 'red' : 'gray')) },
        { label: '证据', render: (c) => c.evidence || '—' },
        { label: '下一步', render: (c) => c.next || '—' },
        { label: '检查时间', render: (c) => timeEl(c.at) },
      ];
      resultWrap.appendChild(h('div', { class: 'panel section' },
        h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '诊断结果'), h('div', { class: 'inline-fields' },
          badge('通过 ' + (sum.pass || 0), 'green'), badge('失败 ' + (sum.fail || 0), 'red'), badge('未验证 ' + (sum.unverified || 0), 'gray'),
          h('button', { class: 'btn btn-sm', type: 'button', onClick: downloadPackage }, '下载脱敏诊断包'))),
        kvGrid([['对象', (res.target.type || 'auto') + ' · ' + (res.target.value || lastTarget)], ['设备', res.target.deviceId || '—'], ['入口', res.target.entryId || '—'], ['端口', res.target.port || '—'], ['总体', sum.overall === 'pass' ? '通过' : (sum.overall === 'fail' ? '失败' : '未验证')]]),
        dataTable(cols, res.checks || [], { empty: '没有检查项' })));
    }
    async function downloadPackage() {
      if (!lastRes) return;
      try {
        const res = await apiDownload('/diagnostics/package', { method: 'POST', body: { targetType: lastType, target: lastTarget } });
        await saveResponseAsFile(res, 'yeebox-diagnostics.json');
        toast('脱敏诊断包已下载并记录审计', 'success');
      } catch (e) { toast(displayError(e), 'error'); }
    }
    async function run() {
      lastType = query.targetType || 'auto'; lastTarget = query.target || '';
      if (!lastTarget) { setKids(resultWrap, h('div', { class: 'empty-state' }, '输入对象编号后运行检查，或从设备/入口/事件页面点击“诊断”跳转。')); return; }
      setKids(resultWrap, loadingView('正在运行只读检查…'));
      try {
        const res = await api('POST', '/diagnostics/check', { targetType: lastType, target: lastTarget });
        renderResult(res);
      } catch (e) { setKids(resultWrap, errorPanel(e, run)); }
    }
    await run();
    const page = h('div', null,
      pageHeader({ title: '故障诊断', breadcrumb: '运维中心 / 故障诊断' }),
      notice('诊断包仅含版本、脱敏状态、资源水位、时间范围、错误统计、相关操作编号和缺失项说明；不打包原始配置、证书私钥、业务内容、完整日志或主机环境变量。'),
      form, resultWrap);
    return { node: page, realtime: false };
  }

  // ---------------------------------------------------------------------------
  // Alerts / notifications
  // ---------------------------------------------------------------------------
  const ALERT_STATUS = { firing: ['触发中', 'red'], acknowledged: ['已确认', 'orange'], silenced: ['已静默', 'purple'], resolved: ['已恢复', 'green'] };
  const ALERT_SEVERITY = { critical: ['严重', 'red'], warning: ['警告', 'orange'], info: ['信息', 'blue'] };
  async function pageAlerts(query) {
    const params = new URLSearchParams();
    if (query.status) params.set('status', query.status);
    if (query.severity) params.set('severity', query.severity);
    const data = await api('GET', '/alerts?' + params.toString());
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageAlerts);
    const statusSel = selectInput([{ value: '', label: '全部状态' }, { value: 'firing', label: '触发中' }, { value: 'acknowledged', label: '已确认' }, { value: 'silenced', label: '已静默' }, { value: 'resolved', label: '已恢复' }].map((o) => Object.assign(o, { selected: query.status === o.value })));
    const sevSel = selectInput([{ value: '', label: '全部级别' }, { value: 'critical', label: '严重' }, { value: 'warning', label: '警告' }, { value: 'info', label: '信息' }].map((o) => Object.assign(o, { selected: query.severity === o.value })));
    const filterForm = h('form', { class: 'filters', novalidate: true }, filterField('状态', statusSel), filterField('级别', sevSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '筛选'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/alerts') }, '重置'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/alerts', { status: statusSel.value, severity: sevSel.value }); });
    const rowsWrap = h('div');
    function render(d) {
      const cols = [
        { label: '级别', render: (a) => statusBadge(ALERT_SEVERITY, a.severity) },
        { label: '告警', render: (a) => h('div', null, h('strong', null, a.name), h('div', { class: 'small muted mono' }, a.metric + ' · ' + a.ruleId)) },
        { label: '对象', render: (a) => h('span', { class: 'mono small' }, a.target || '—') },
        { label: '状态', render: (a) => statusBadge(ALERT_STATUS, a.status) },
        { label: '说明', render: (a) => a.message || '—' },
        { label: '触发 / 恢复', render: (a) => h('div', null, timeEl(a.startedAt), a.resolvedAt ? h('div', { class: 'small muted' }, '恢复 ' + fmtTime(a.resolvedAt)) : null) },
        { label: '处理人 / 静默', secondary: true, render: (a) => h('div', { class: 'small' }, a.ackBy ? ('确认：' + a.ackBy) : '', a.assignee ? h('div', null, '指派：' + a.assignee) : null, a.silencedUntil ? h('div', { class: 'muted' }, '静默至 ' + fmtTime(a.silencedUntil) + (a.silenceReason ? ' · ' + a.silenceReason : '')) : null) },
        { label: '操作', render: (a) => h('div', { class: 'cell-actions' },
          a.target && a.target.startsWith('device:') ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'device', target: a.target.slice(7) }) }, '诊断') : null,
          a.target && a.target.startsWith('entry:') ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/diagnostics', { targetType: 'entry', target: a.target.slice(6) }) }, '诊断') : null,
          canManage && a.status !== 'resolved' ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal('确认告警 · ' + a.name, '确认不等于恢复；告警恢复条件仍由规则判定，确认将记录操作人。', '确认告警 ' + a.name, async (reason) => { await openActionFlow({ action: 'alert.ack', targets: [a.id], reason, onDone: () => { load(false); loadAlertBadge(); } }); }) }, '确认') : null,
          canManage && a.status !== 'resolved' ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openAlertAssign(a, () => { load(false); }) }, '指派') : null,
          canManage && a.status !== 'resolved' ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openAlertSilence(a, () => { load(false); }) }, '静默') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '当前没有匹配条件的告警' }));
    }
    function openAlertAssign(a, onDone) {
      const assignee = textInput({ placeholder: '指派给（账户用户名或负责人）' });
      const reason = textArea({ rows: 2, placeholder: '指派原因（必填）' });
      openDrawer({ title: '指派告警 · ' + a.name, submitLabel: '预览并执行',
        body: [formRow('负责人', assignee, '', true), formRow('原因', reason, '', true)],
        onSubmit: async (c) => {
          if (!assignee.value.trim()) throw new Error('请填写负责人');
          if (!reason.value.trim()) throw new Error('请填写原因');
          c.dirty = false; state.formDirty = false; c.close(true);
          await openActionFlow({ action: 'alert.assign', targets: [a.id], params: { assignee: assignee.value.trim() }, reason: reason.value.trim(), onDone });
        } });
    }
    function openAlertSilence(a, onDone) {
      const until = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(new Date(Date.now() + 3600000).toISOString()) });
      const reason = textArea({ rows: 2, placeholder: '静默原因（必填，将写入告警记录）' });
      openDrawer({ title: '静默告警 · ' + a.name, submitLabel: '预览并执行',
        body: [notice('静默必须填写原因和截止时间；静默期间不发送通知，但告警状态与恢复记录仍保留。'),
          formRow('静默截止', until, '', true), formRow('静默原因', reason, '', true)],
        onSubmit: async (c) => {
          const iso = fromLocalInput(until.value);
          if (!iso) throw new Error('请选择静默截止时间');
          if (new Date(iso).getTime() <= Date.now()) throw new Error('静默截止时间必须晚于当前时间');
          if (!reason.value.trim()) throw new Error('请填写静默原因');
          c.dirty = false; state.formDirty = false; c.close(true);
          await openActionFlow({ action: 'alert.silence', targets: [a.id], params: { until: iso }, reason: reason.value.trim(), onDone });
        } });
    }
    async function load(poll) { const d = await api('GET', '/alerts?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '告警中心', breadcrumb: '运维中心 / 告警中心', autoRefresh: true, onRefresh: true, actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/notifications') }, '通知策略')] }),
      notice('工作流：触发 → 通知 → 确认或指派 → 恢复 → 关闭。确认不等于恢复；静默必须填写原因和截止时间；站内通知始终可查。'),
      h('div', { class: 'panel section' }, filterForm), rowsWrap);
    return { node: page, sampled: new Date().toISOString(), refresh: async (o) => { await load(o && o.poll); } };
  }

  async function pageNotifications() {
    const [rulesData, channelsData, deliveriesData] = await Promise.all([api('GET', '/alert-rules'), api('GET', '/channels'), api('GET', '/deliveries')]);
    const rules = rulesData.items || [], channels = channelsData.items || [], deliveries = deliveriesData.items || [];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageAlerts);
    const rulesWrap = h('div'), delivWrap = h('div');
    function renderRules() {
      const cols = [
        { label: '告警规则', render: (r) => h('div', null, h('strong', null, r.name), h('div', { class: 'small muted mono' }, r.id + ' · ' + r.metric)) },
        { label: '启用', render: (r) => r.enabled ? badge('启用', 'green') : badge('停用', 'gray') },
        { label: '级别', render: (r) => statusBadge(ALERT_SEVERITY, r.severity) },
        { label: '触发条件', render: (r) => '阈值 ' + r.threshold + ' · 持续 ' + r.durationSec + ' 秒' },
        { label: '恢复与降噪', render: (r) => '恢复 ' + r.recoverySec + ' 秒' },
        { label: '渠道', render: (r) => chips(r.channels || []) },
        { label: '负责人', secondary: true, render: (r) => r.owner || '—' },
        { label: '操作', render: (r) => canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openAlertRuleDrawer(r, channels, () => mountRoute()) }, '编辑') : '—' },
      ];
      setKids(rulesWrap, dataTable(cols, rules, { empty: '暂无告警规则' }));
    }
    function renderDeliveries() {
      setKids(delivWrap, dataTable([
        { label: '时间', render: (d) => timeEl(d.createdAt) }, { label: '事件', render: (d) => d.event },
        { label: '渠道', render: (d) => h('span', { class: 'mono small' }, d.channel) },
        { label: '告警', render: (d) => h('span', { class: 'mono small' }, d.alertId || '—') },
        { label: '状态', render: (d) => badge(d.status === 'delivered' ? '已投递' : (d.status === 'failed' ? '失败' : '投递中'), d.status === 'delivered' ? 'green' : (d.status === 'failed' ? 'red' : 'blue')) },
        { label: '尝试次数', render: (d) => d.attempts || 0 },
        { label: '状态码/错误', render: (d) => (d.statusCode || '') + (d.error ? ' ' + d.error : '') || '—' },
      ], deliveries, { empty: '暂无通知投递记录' }));
    }
    renderRules(); renderDeliveries();
    const page = h('div', null,
      pageHeader({ title: '通知策略', breadcrumb: '运维中心 / 通知策略', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/alerts') }, '告警中心')] }),
      notice('目标地址、签名密钥由受保护的主机配置提供，禁止浏览器任意指定外部地址，禁止跟随跳转。站内通知始终可查；异步投递超时、有限重试与转发隔离。'),
      section('通知渠道', h('div', { class: 'panel' },
        dataTable([
          { label: '渠道', render: (c) => h('div', null, h('strong', null, c.name), h('div', { class: 'small muted mono' }, c.id)) },
          { label: '类型', render: (c) => c.kind === 'inapp' ? badge('站内通知', 'blue') : badge('主机预置 HTTPS Webhook', 'purple') },
          { label: '操作', render: (c) => c.id === 'inapp' ? h('span', { class: 'muted' }, '始终可用') : (canManage ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal('测试通知渠道 · ' + c.name, '将向主机预置的 HTTPS Webhook 发送一条测试消息，异步投递不阻塞转发。', '测试通知渠道 ' + c.name, async (reason) => { await openActionFlow({ action: 'notification.test', targets: [c.id], reason, onDone: () => mountRoute() }); }) }, '发送测试') : '—') },
        ], channels, { empty: '未配置通知渠道' }))),
      section('告警规则（可编辑默认值）', rulesWrap),
      section('投递记录', delivWrap),
      h('div', { class: 'panel' }, h('div', { class: 'small muted' }, '节点彻底宕机时本机无法发出可靠通知；请部署独立监控系统经管理网络读取 /boss/api/v1/health（区分存活、能否接受新连接、策略加载和采样新鲜度），并从节点外演练一次失联告警。')));
    return { node: page, realtime: false };
  }
  function openAlertRuleDrawer(r, channels, onDone) {
    const name = textInput({ value: r.name });
    const enabled = h('input', { type: 'checkbox', checked: !!r.enabled });
    const sev = selectInput([{ value: 'critical', label: '严重' }, { value: 'warning', label: '警告' }, { value: 'info', label: '信息' }].map((o) => Object.assign(o, { selected: r.severity === o.value })));
    const threshold = h('input', { class: 'input', type: 'number', step: 'any', value: r.threshold });
    const duration = h('input', { class: 'input', type: 'number', min: 0, value: r.durationSec });
    const recovery = h('input', { class: 'input', type: 'number', min: 0, value: r.recoverySec });
    const owner = textInput({ value: r.owner || '' });
    const chChecks = channels.map((c) => {
      const cb = h('input', { type: 'checkbox', checked: (r.channels || []).includes(c.id) });
      return { id: c.id, cb, row: checkboxRow(c.name + ' (' + c.id + ')', (r.channels || []).includes(c.id), { onchange: (e) => { cb.checked = e.target.checked; } }) };
    });
    const reasonInput = textArea({ rows: 2, placeholder: '修改原因（必填）' });
    openDrawer({
      title: '编辑告警规则 · ' + r.name, submitLabel: '预览变更',
      body: [h('div', { class: 'form-grid' }, formRow('名称', name, '', true), formRow('级别', sev, '', true),
        formRow('阈值', threshold, '百分比或次数，按指标解释', false), formRow('持续秒数', duration, '0 表示立即', false),
        formRow('恢复秒数', recovery, '0 表示立即恢复', false), formRow('负责人', owner, '', false)),
        formRow('启用', checkboxRow('启用此告警规则', r.enabled, { onchange: (e) => { enabled.checked = e.target.checked; } }), '', false),
        formRow('通知渠道', h('div', { class: 'menu-list' }, chChecks.map((x) => x.row)), '', false),
        formRow('变更原因', reasonInput, '', true)],
      onSubmit: async (c) => {
        const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
        const alertRule = Object.assign({}, r, { name: name.value.trim(), enabled: enabled.checked, severity: sev.value, threshold: Number(threshold.value) || 0, durationSec: Number(duration.value) || 0, recoverySec: Number(recovery.value) || 0, owner: owner.value.trim(), channels: chChecks.filter((x) => x.cb.checked).map((x) => x.id) });
        c.dirty = false; state.formDirty = false;
        await openChangeFlow({ type: 'alertRule.update', alertRuleId: r.id, reason, alertRule }, { drawer: c, reopenOnCancel: true, onApplied: onDone });
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Maintenance / operations
  // ---------------------------------------------------------------------------
  const MAINT_STATUS = { held: ['超时暂停，删除窗口可恢复', 'red'], upcoming: ['即将开始', 'blue'], active: ['生效中', 'orange'], ended: ['已结束', 'gray'] };
  async function pageMaintenance() {
    const [data, groupsData, devData, entryData] = await Promise.all([api('GET', '/maintenance'), api('GET', '/groups').catch(() => ({ items: [] })), api('GET', '/devices?limit=100').catch(() => ({ items: [] })), api('GET', '/entries?limit=100').catch(() => ({ items: [] }))]);
    const items = data.items || [];
    const groups = groupsData.items || [], devices = devData.items || [], entries = entryData.items || [];
    const canManage = !!(state.capabilities && state.capabilities.permissions.manageMaintenance);
    const isSys = state.user && state.user.role === 'system_admin';
    const rowsWrap = h('div');
    function render() {
      const cols = [
        { label: '范围', render: (m) => h('div', null, badge(m.scope === 'node' ? '节点' : (m.scope === 'group' ? '设备组' : (m.scope === 'device' ? '设备' : '入口')), 'purple'), h('div', { class: 'small mono' }, m.target || '全局')) },
        { label: '窗口', render: (m) => h('div', null, timeEl(m.startsAt), h('div', { class: 'small muted' }, '至 ', timeEl(m.endsAt), m.timezone ? ' · ' + m.timezone : '')) },
        { label: '状态', render: (m) => statusBadge(MAINT_STATUS, m.status) },
        { label: '原因 / 负责人', render: (m) => h('div', null, m.reason || '—', h('div', { class: 'small muted' }, (m.owner || '—') + ' · 创建人 ' + (m.createdBy || '—'))) },
        { label: '策略', render: (m) => h('div', { class: 'small' }, '排空：' + (m.drain ? '是' : '否') + ' · 超时：' + (m.timeoutPolicy === 'force_close' ? '强制结束' : '继续暂停并告警') + ' · 静默告警：' + (m.silenceAlerts ? '是' : '否')) },
        { label: '操作', render: (m) => canManage && m.status !== 'ended' ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('删除维护窗口 · ' + m.reason, '删除窗口将解除该范围内的停止新接入限制；人工停用与到期授权限制仍优先。', '', async (reason) => { await openChangeFlow({ type: 'maintenance.delete', maintenanceId: m.id, reason }, { onApplied: () => load(false) }); }, { danger: true }) }, '删除') : '—' },
      ];
      setKids(rowsWrap, dataTable(cols, items, { empty: '尚未预约维护窗口' }));
    }
    function openMaintenanceForm() {
      const scopeOpts = [{ value: 'group', label: '设备组' }, { value: 'device', label: '设备' }, { value: 'entry', label: '入口' }];
      if (isSys) scopeOpts.unshift({ value: 'node', label: '节点（全局）' });
      const scopeSel = selectInput(scopeOpts);
      const targetWrap = h('div');
      function rebuildTarget() {
        clearNode(targetWrap);
        if (scopeSel.value === 'group') targetWrap.appendChild(formRow('目标组', selectInput(groups.map((g) => ({ value: g.id, label: g.name }))), '', true));
        else if (scopeSel.value === 'device') targetWrap.appendChild(formRow('目标设备', selectInput(devices.map((d) => ({ value: d.id, label: d.displayName + ' (' + d.id + ')' }))), '', true));
        else if (scopeSel.value === 'entry') targetWrap.appendChild(formRow('目标入口', selectInput(entries.map((e) => ({ value: e.id, label: e.name + ' · ' + e.deviceId + '/' + e.ruleId }))), '', true));
      }
      scopeSel.addEventListener('change', rebuildTarget); rebuildTarget();
      const starts = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(new Date().toISOString()) });
      const ends = h('input', { class: 'input', type: 'datetime-local', value: toLocalInput(new Date(Date.now() + 3600000).toISOString()) });
      const tzInput = selectInput(['UTC', 'Asia/Shanghai', 'Asia/Tokyo', 'Europe/London', 'America/New_York'].map((z) => ({ value: z, label: z, selected: (state.prefs.timezone || 'UTC') === z })));
      const reasonInput = textInput({ placeholder: '维护原因（必填）' });
      const ownerInput = textInput({ value: (state.user && state.user.username) || '' });
      const drainInput = h('input', { type: 'checkbox', checked: true });
      const timeoutSel = selectInput([{ value: 'continue_paused', label: '到时继续暂停并告警（默认）' }, { value: 'force_close', label: '排空超时后强制结束匹配连接' }]);
      const silenceInput = h('input', { type: 'checkbox' });
      const changeReason = textArea({ rows: 2, placeholder: '变更原因（必填）' });
      openDrawer({
        title: '预约维护窗口', full: true, submitLabel: '预览变更',
        body: [
          notice('维护窗口期间拒绝新业务接入并清理排队；既有活动连接默认等待自然结束（排空），多个窗口重叠时所有阻断条件均解除才恢复。人工停用、凭据撤销与已到期授权始终优先。'),
          h('div', { class: 'form-grid' }, formRow('范围', scopeSel, '', true), targetWrap),
          h('div', { class: 'form-grid' }, formRow('开始时间', starts, '按浏览器本地时间填写，转为 UTC 存储', true), formRow('结束时间', ends, '', true)),
          h('div', { class: 'form-grid' }, formRow('时区', tzInput, '', true), formRow('负责人', ownerInput, '', true)),
          formRow('原因', reasonInput, '', true),
          h('div', { class: 'form-grid' }, formRow('排空', checkboxRow('停止新接入并等待连接结束', true, { onchange: (e) => { drainInput.checked = e.target.checked; } }), '', false), formRow('超时策略', timeoutSel, '仅开启排空时执行超时策略', false)),
          formRow('静默告警', checkboxRow('维护期间静默相关告警', false, { onchange: (e) => { silenceInput.checked = e.target.checked; } }), '', false),
          formRow('变更原因', changeReason, '', true)],
        onSubmit: async (c) => {
          const reason = changeReason.value.trim(); if (!reason) throw new Error('请填写变更原因');
          if (!reasonInput.value.trim()) throw new Error('请填写维护原因');
          const st = fromLocalInput(starts.value), en = fromLocalInput(ends.value);
          if (!st || !en) throw new Error('请选择开始和结束时间');
          if (new Date(en).getTime() <= new Date(st).getTime()) throw new Error('结束时间必须晚于开始时间');
          let target = '';
          if (scopeSel.value !== 'node') { const sel = targetWrap.querySelector('select'); target = sel ? sel.value : ''; if (!target) throw new Error('请选择目标'); }
          if (!drainInput.checked && timeoutSel.value === 'force_close') throw new Error('强制结束连接需要开启排空');
          const maintenance = { scope: scopeSel.value, target, startsAt: st, endsAt: en, timezone: tzInput.value, reason: reasonInput.value.trim(), owner: ownerInput.value.trim(), drain: drainInput.checked, timeoutPolicy: timeoutSel.value, silenceAlerts: silenceInput.checked };
          c.dirty = false; state.formDirty = false;
          await openChangeFlow({ type: 'maintenance.create', reason, maintenance }, { drawer: c, reopenOnCancel: true, onApplied: () => load(false) });
        },
      });
    }
    async function load(poll) { const d = await api('GET', '/maintenance', undefined, { poll: !!poll }); items.splice(0, items.length, ...(d.items || [])); render(); return d; }
    render();
    const page = h('div', null,
      pageHeader({ title: '维护窗口', breadcrumb: '运维中心 / 维护窗口', actions: canManage ? [h('button', { class: 'btn btn-primary', type: 'button', onClick: openMaintenanceForm }, '＋ 预约维护')] : [] }),
      notice('维护窗口支持节点、组、设备、入口四种范围，记录时区、起止、负责人、原因、超时策略和静默范围。重启后先恢复限制再开放接入，错过的强制断开操作不自动补执行。'),
      rowsWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }

  const OP_STATUS = { succeeded: ['成功', 'green'], partial_success: ['部分成功', 'orange'], failed: ['失败', 'red'], running: ['执行中', 'blue'], pending_approval: ['等待审批', 'orange'], result_unverified: ['结果待核对', 'orange'], canceled: ['已取消', 'gray'], queued: ['已排队', 'blue'] };
  async function pageOperations(query) {
    const params = new URLSearchParams();
    if (query.status) params.set('status', query.status);
    if (query.cursor) params.set('cursor', query.cursor);
    const data = await api('GET', '/operations?' + params.toString());
    const statusSel = selectInput([{ value: '', label: '全部状态' }, { value: 'succeeded', label: '成功' }, { value: 'partial_success', label: '部分成功' }, { value: 'failed', label: '失败' }, { value: 'pending_approval', label: '等待审批' }, { value: 'result_unverified', label: '结果待核对' }].map((o) => Object.assign(o, { selected: query.status === o.value })));
    const keyInput = textInput({ placeholder: '输入 Idempotency-Key 查询结果' });
    const filterForm = h('form', { class: 'filters', novalidate: true }, filterField('状态', statusSel),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '筛选'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/operations') }, '重置'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/operations', { status: statusSel.value }); });
    const keyForm = h('form', { class: 'filters', novalidate: true }, filterField('按幂等键查询', keyInput), h('button', { class: 'btn', type: 'submit' }, '查询幂等键'));
    keyForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const key = keyInput.value.trim(); if (!key) return;
      try {
        const res = await api('GET', '/operations?key=' + encodeURIComponent(key));
        const modal = createModal({ title: '幂等键查询结果', size: 'lg' });
        modal.setBody(kvGrid([['幂等键', key], ['关联操作', res.operation ? res.operation.id : ((res.result && (res.result.operationId || res.result.changeId)) || '—')], ['状态', res.operation ? res.operation.status : ((res.result && res.result.status) || '—')]]),
          h('div', { class: 'section' }, h('h3', { class: 'section-title section' }, '保存结果'), h('pre', { class: 'code-block' }, jsonPretty(res.result || res.operation || res))));
        modal.setButtons([{ label: '关闭', className: 'btn btn-primary', onClick: () => modal.close() }]);
      } catch (err) { toast(displayError(err), 'error'); }
    });
    const rowsWrap = h('div'), pagerWrap = h('div');
    function render(d) {
      const cols = [
        { label: '操作编号', render: (o) => h('span', { class: 'mono small' }, o.id) },
        { label: '类型', render: (o) => h('div', null, badge(o.kind === 'change' ? '变更' : '动作', 'blue'), h('div', { class: 'small muted' }, o.action || CHANGE_TYPE_LABELS[o.type] || o.type)) },
        { label: '发起人', render: (o) => o.requestedBy || '—' },
        { label: '状态', render: (o) => { const m = OP_STATUS[o.status] || [o.status, 'gray']; return badge(m[0], m[1]); } },
        { label: '原因', secondary: true, render: (o) => o.reason || '—' },
        { label: '核实', render: (o) => o.verification === 'WAITING_FOR_RULE_SYNC' ? badge('等待设备同步', 'orange') : (o.verification === 'IMMEDIATE' ? badge('立即生效', 'green') : '—') },
        { label: '开始 / 结束', render: (o) => h('div', null, timeEl(o.createdAt), o.finishedAt ? h('div', { class: 'small muted' }, timeEl(o.finishedAt)) : null) },
        { label: '操作', render: (o) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openOperationDetail(o.id, () => load(false)) }, '详情'),
          o.canCancel ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('取消操作 · ' + o.id, '仅尚未开始的部分可以取消。', '取消尚未开始的操作', async (reason) => { await api('POST', '/operations/' + encodeURIComponent(o.id) + '/cancel', {}); toast('操作已取消', 'success'); load(false); }) }, '取消') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '暂无操作任务' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/operations', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    async function openOperationDetail(id, onDone) {
      try {
        const op = await api('GET', '/operations/' + encodeURIComponent(id));
        const modal = createModal({ title: '操作详情 · ' + op.id, size: 'lg' });
        const m = OP_STATUS[op.status] || [op.status, 'gray'];
        modal.setBody(
          kvGrid([['类型', (op.kind === 'change' ? '变更 ' : '动作 ') + (op.action || op.type)], ['状态', badge(m[0], m[1])], ['发起人', op.requestedBy], ['原因', op.reason || '—'], ['错误', op.error || '—'], ['核实', op.verification || '—'], ['关联对象', op.relatedId || '—']]),
          dataTable([{ label: '对象', render: (r) => r.target || '—' }, { label: '状态', render: (r) => badge(statusText(r.status), statusColor(r.status)) }, { label: '代码', render: (r) => r.code || '—' }, { label: '说明', render: (r) => r.message || '—' }], op.items || [], { empty: '无逐项结果' }));
        modal.setButtons([{ label: '关闭', className: 'btn btn-primary', onClick: () => modal.close() }]);
      } catch (e) { toast(displayError(e), 'error'); }
    }
    async function load(poll) { const d = await api('GET', '/operations?' + params.toString(), undefined, { poll: !!poll }); render(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '操作任务', breadcrumb: '运维中心 / 操作任务', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/changes') }, '变更历史')] }),
      notice('操作任务保存发起人、范围、对象清单、开始结束时间、状态、失败原因和可重试项；禁止把部分成功渲染为全量成功。响应丢失时可按幂等键查询结果，不会重复断开或轮换。'),
      h('div', { class: 'panel section' }, filterForm, keyForm), rowsWrap, pagerWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }

  // ---------------------------------------------------------------------------
  // Node / certificates
  // ---------------------------------------------------------------------------
  async function pageNode() {
    const data = await api('GET', '/node');
    if (data.restricted) {
      const restrictedPanel = h('div', { class: 'panel' }, kvGrid([
        ['节点名称', data.displayName || '—'], ['环境标识', data.environment || '—'], ['负责人', data.owner || '—'],
        ['展示域名', data.domain || '—'], ['默认时区', data.timezone || 'UTC'], ['版本', data.version || '—'],
        ['协议', data.protocol || 'YB/1'], ['策略版本', 'v' + data.policyVersion], ['管理模式', data.mode === 'readOnly' ? '只读降级模式' : '可管理模式'],
      ]));
      const page = h('div', null,
        pageHeader({ title: '节点设置', breadcrumb: '系统管理 / 节点设置', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/node') }, '刷新')] }),
        notice('全局容量、节点策略与资源健康仅系统管理员可见；以下仅为节点展示信息。', 'warning'),
        restrictedPanel);
      return { node: page, realtime: false };
    }
    const res = data.resources || {};
    const disk = res.disk || {};
    const limits = data.limits || {};
    const retention = limits.retention || {};
    const hostCaps = (data.host && data.host.hardCaps) || null;
    const infoPairs = [
      ['节点名称', data.displayName || '—'], ['环境标识', data.environment || '—'], ['负责人', data.owner || '—'],
      ['展示域名', data.domain || '—'], ['默认时区', data.timezone || 'UTC'], ['构建版本', data.version || '—'],
      ['协议版本', data.protocol || 'YB/1'], ['策略版本', 'v' + data.policyVersion + ' · ' + (data.etag || '')],
      ['管理模式', data.mode === 'readOnly' ? badge('只读降级', 'orange') : badge('可管理', 'green')],
      ['启动时间 / 运行时长', h('span', null, timeEl(data.startedAt), ' · ', fmtDuration(data.uptimeSec))],
      ['接入监听', (data.host && data.host.listen) || '—'], ['业务绑定地址', (data.host && data.host.publicBind) || '—'],
      ['管理监听 / Origin', ((data.admin && data.admin.listen) || '—') + ' / ' + ((data.admin && data.admin.origin) || '—')],
      ['管理数据库', 'SQLite · ' + (data.storage?.version || '—') + ' · ' + (data.storage?.journal || '—')],
      ['数据库文件', (data.host && data.host.policyFile) || '（旧内嵌配置只读）'],
    ];
    const infoPanel = h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '节点信息'), kvGrid(infoPairs));
    const healthPairs = [
      ['FD 预算', (res.fdBudget || 0) + '（已用估计 ' + (res.fdUsed || 0) + '）'],
      ['业务监听', (res.listeners || 0) + ' / ' + (res.listenerCapacity || 0)],
      ['握手槽占用', String(res.handshakeSlotsInUse || 0)],
      ['Goroutine / 堆内存', String(res.goroutines || 0) + ' / ' + Number(res.heapAllocMiB || 0).toFixed(1) + ' MiB'],
      ['磁盘占用', disk.available ? Number(disk.usedPct || 0).toFixed(1) + '%' : badge('不可用（指标不可读，不按 0 处理）', 'gray')],
      ['当前策略版本', 'v' + (res.policyVersion || data.policyVersion)],
    ];
    const healthPanel = h('div', { class: 'panel' },
      h('h2', { class: 'section-title section' }, '资源健康'),
      kvGrid(healthPairs),
      h('div', { class: 'small muted section' }, '管理连接、备份与通知连接另计入峰值预算；指标不可读时显示不可用，避免将缺失指标计为零。'));
    const gridTop = h('div', { class: 'grid grid-2 section' }, infoPanel, healthPanel);

    const limitPairs = [
      ['maxSessions / maxPending / maxQueued', limits.maxSessions + ' / ' + limits.maxPending + ' / ' + limits.maxQueued],
      ['queueTimeoutMs', String(limits.queueTimeoutMs)],
      ['节点业务保留端口', (limits.reservedPorts || []).join(', ') || '无'],
      ['主机硬上限', hostCaps ? ('会话 ' + hostCaps.maxSessions + ' / 待配对 ' + hostCaps.maxPending + ' / 排队 ' + hostCaps.maxQueued + ' / 队列超时 ' + hostCaps.queueTimeoutMs + 'ms') : '—'],
      ['双人审批', limits.twoPersonApproval ? badge('已启用', 'orange') : badge('未启用', 'gray')],
      ['用量预警阈值', '日 ' + (limits.usageAlertDailyGiB || 0) + ' GiB / 月 ' + (limits.usageAlertMonthlyGiB || 0) + ' GiB'],
    ];
    const limitsPanel = h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '全局策略与主机上限'), kvGrid(limitPairs));
    const retentionPairs = [
      ['运行事件', (retention.eventsDays || 0) + ' 天'], ['历史连接', (retention.connectionsDays || 0) + ' 天'],
      ['分钟流量汇总', (retention.trafficMinuteDays || 0) + ' 天'], ['小时流量汇总', (retention.trafficHourDays || 0) + ' 天'],
      ['日流量汇总', (retention.trafficDayDays || 0) + ' 天'], ['审计保留', (retention.auditDays || 0) + ' 天（主机底线独立约束）'],
      ['策略版本保留', (retention.policyVersions || 0) + ' 个'], ['日备份保留', (retention.dailyBackups || 0) + ' 份'],
    ];
    const retentionPanel = h('div', { class: 'panel' },
      h('h2', { class: 'section-title section' }, '保留与存储'),
      kvGrid(retentionPairs),
      h('div', { class: 'section' }, h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/backups') }, '备份与恢复')));
    const gridMid = h('div', { class: 'grid grid-2 section' }, limitsPanel, retentionPanel);

    const certPairs = [
      ['接入证书', data.certificates && data.certificates.access && data.certificates.access.available ? (data.certificates.access.expired ? badge('已过期', 'red') : badge('有效至 ' + fmtTime(data.certificates.access.notAfter), 'green')) : '不可用'],
      ['管理证书', data.certificates && data.certificates.admin && data.certificates.admin.available ? (data.certificates.admin.expired ? badge('已过期', 'red') : badge('有效至 ' + fmtTime(data.certificates.admin.notAfter), 'green')) : '不可用'],
    ];
    const certPanel = h('div', { class: 'panel' },
      h('h2', { class: 'section-title section' }, '证书摘要'),
      kvGrid(certPairs),
      h('div', { class: 'section' }, h('button', { class: 'btn btn-sm', type: 'button', onClick: () => navigate('/certificates') }, '查看证书与重载')));
    const page = h('div', null,
      pageHeader({ title: '节点设置', breadcrumb: '系统管理 / 节点设置', actions: [
        h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openNodeEditDrawer(limits, () => mountRoute()) }, '调整节点策略'),
        h('button', { class: 'btn', type: 'button', onClick: () => navigate('/certificates') }, '证书管理'),
      ] }),
      gridTop, gridMid, certPanel);
    return { node: page, realtime: false };
  }

  async function pageCertificates() {
    const data = await api('GET', '/certificates');
    const items = data.items || [];
    const isSys = !!(state.capabilities && state.capabilities.permissions.manageNode);
    const rowsWrap = h('div');
    function render() {
      const cols = [
        { label: '用途', render: (c) => h('div', null, h('strong', null, { access: '接入证书', admin: '管理证书' }[c.purpose] || c.purpose), h('div', { class: 'small muted mono' }, c.purpose)) },
        { label: '状态', render: (c) => badge(c.status === 'valid' ? '有效' : (c.status === 'expiring' ? '即将到期' : (c.status === 'expired' ? '已过期' : '不可用')), c.status === 'valid' ? 'green' : (c.status === 'expiring' ? 'orange' : (c.status === 'expired' ? 'red' : 'gray'))) },
        { label: '主题 / 签发者', render: (c) => h('div', { class: 'small' }, h('div', null, c.subject || '—'), h('div', { class: 'muted' }, '签发：' + (c.issuer || '—'))) },
        { label: 'SAN', render: (c) => h('div', { class: 'chips' }, [...(c.dnsNames || []), ...(c.ips || [])].map((s) => h('span', { class: 'chip mono' }, s)).concat((c.dnsNames || []).length || (c.ips || []).length ? [] : [h('span', { class: 'muted' }, '—')])) },
        { label: '有效期', render: (c) => h('div', null, h('div', null, timeEl(c.notBefore), ' ～'), h('div', null, timeEl(c.notAfter)), c.daysRemaining !== undefined ? h('div', { class: 'small muted' }, '剩余 ' + c.daysRemaining + ' 天') : null) },
        { label: '指纹 / 已加载版本', render: (c) => h('div', null, h('div', { class: 'fingerprint', title: c.fingerprint || '' }, c.fingerprint ? (c.fingerprint.slice(0, 24) + '…') : '—'), c.loadedVersion && c.loadedVersion !== c.fingerprint ? h('div', { class: 'small muted' }, '已加载：' + c.loadedVersion.slice(0, 16) + '…') : null) },
        { label: '候选差异', render: (c) => !c.candidate ? '—' : (c.candidate.error ? badge('候选不可读：' + c.candidate.error, 'orange') : (c.candidate.differs ? h('div', null, badge('磁盘证书已变化，待重载', 'orange'), h('div', { class: 'small muted' }, '到期 ' + fmtTime(c.candidate.notAfter))) : badge('与当前加载一致', 'green'))) },
      ];
      setKids(rowsWrap, dataTable(cols, items, { empty: '未找到证书' }));
    }
    render();
    const page = h('div', null,
      pageHeader({ title: '证书', breadcrumb: '系统管理 / 证书', actions: isSys ? [
        h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openActionFlow({ action: 'certificate.reload', params: { which: 'admin' }, title: '校验并重载管理证书', description: '仅从预设路径重读管理证书；校验失败保留原版本并告警。成功只影响新 TLS 握手，既有连接不强制中止。需重新验证身份。', onDone: () => mountRoute() }) }, '重载管理证书'),
        h('button', { class: 'btn', type: 'button', onClick: () => openActionFlow({ action: 'certificate.reload', params: { which: 'access' }, title: '校验并重载接入证书', description: '仅从预设路径重读接入证书并应用到新握手；失败保留旧配置并告警。需重新验证身份。', onDone: () => mountRoute() }) }, '重载接入证书'),
      ] : [] }),
      notice('接入证书与管理证书分开核验密钥匹配、用途、域名、有效期和证书链。主机负责更新文件；禁止通过浏览器查看或下载私钥，仅从预设路径重读并校验。证书即将到期时页面与总览待办会提示。', isSys ? '' : 'warning'),
      rowsWrap,
      h('div', { class: 'panel section' }, h('h2', { class: 'section-title section' }, '重载与恢复说明'), h('ul', { class: 'step-list' },
        h('li', null, '重载前请先在主机更新证书与私钥文件；私钥权限由操作系统保护，不通过网页传输。'),
        h('li', null, '校验失败时保留当前有效证书并生成安全告警，不开放不受保护的入口。'),
        h('li', null, '管理证书已经失效时走本机恢复流程，不引导忽略浏览器校验。'),
        h('li', null, '业务网站证书由内网服务维护，节点不持有网站私钥。'))));
    return { node: page, realtime: false };
  }

  // ---------------------------------------------------------------------------
  // Changes / backups
  // ---------------------------------------------------------------------------
  const CHANGE_STATUS = { pending_approval: ['等待审批', 'orange'], succeeded: ['成功', 'green'], partial_success: ['部分成功', 'orange'], failed: ['失败', 'red'], result_unverified: ['结果待核对', 'orange'], rejected: ['已驳回', 'gray'], withdrawn: ['已撤回', 'gray'] };
  async function pageChanges(query) {
    const qs = new URLSearchParams();
    if (query.status) qs.set('status', query.status);
    const data = await api('GET', '/changes' + (qs.toString() ? '?' + qs.toString() : ''));
    const items = data.items || [];
    const perms = (state.capabilities && state.capabilities.permissions) || {};
    const statusSel = selectInput([{ value: '', label: '全部状态' }, { value: 'pending_approval', label: '等待审批' }, { value: 'succeeded', label: '成功' }, { value: 'partial_success', label: '部分成功' }, { value: 'failed', label: '失败' }, { value: 'result_unverified', label: '结果待核对' }, { value: 'rejected', label: '已驳回' }, { value: 'withdrawn', label: '已撤回' }].map((o) => Object.assign(o, { selected: query.status === o.value })));
    const filterForm = h('form', { class: 'filters', novalidate: true }, filterField('状态', statusSel), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/changes', { status: statusSel.value }) }, '筛选'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/changes', { status: statusSel.value }); });
    async function showDiff(id) {
      try {
        const d = await api('GET', '/changes/' + encodeURIComponent(id) + '/diff');
        const modal = createModal({ title: '变更差异 · ' + id, size: 'lg' });
        modal.setBody(
          h('div', { class: 'inline-fields section' }, badge(statusText(d.status), statusColor(d.status)), h('span', { class: 'muted' }, CHANGE_TYPE_LABELS[d.type] || d.type), h('span', { class: 'muted' }, '版本 ' + d.baseVersion + (d.afterVersion ? ' → ' + d.afterVersion : ''))),
          kvGrid([['原因', d.reason || '—'], ['申请人', d.requester || d.actor || '—'], ['创建时间', timeEl(d.createdAt)], ['核实状态', d.verification || '—']]),
          section('影响范围', impactSummary(d.impact || {})),
          section('差异明细', diffTable(d.diff || [])));
        modal.setButtons([{ label: '关闭', className: 'btn btn-primary', onClick: () => modal.close() }]);
      } catch (e) { toast(displayError(e), 'error'); }
    }
    async function approve(item) {
      const modal = createModal({ title: '批准变更 · ' + item.id });
      const err = modalErrorBox();
      const needsReauth = !!(item.impact && item.impact.requiresReauth);
      const reasonInput = textInput({ placeholder: '审批意见（可选）' });
      const pwdInput = needsReauth ? h('input', { class: 'input', type: 'password', autocomplete: 'current-password', placeholder: '当前账户密码' }) : null;
      modal.setBody(
        notice('批准将绑定当前策略版本 v' + item.baseVersion + ' 与确切差异；若内容、设备代次或凭据使用变化，批准将失效并要求重新预览。', 'warning'),
        kvGrid([['类型', CHANGE_TYPE_LABELS[item.type] || item.type], ['申请人', item.requester], ['原因', item.reason], ['影响', impactSummary(item.impact || {})]]),
        formRow('审批意见', reasonInput, '', false),
        pwdInput ? formRow('重新验证身份', pwdInput, '批准敏感操作需要重新验证当前密码。', true) : null,
        err.node);
      const cancel = h('button', { class: 'btn', type: 'button', onClick: () => modal.close() }, '取消');
      const ok = h('button', { class: 'btn btn-primary', type: 'button' }, '批准并应用');
      ok.addEventListener('click', async () => {
        err.clear();
        if (pwdInput && !pwdInput.value) { err.show('请输入当前密码。'); pwdInput.focus(); return; }
        ok.disabled = true; modal.busy = true; ok.textContent = '执行中…';
        try {
          if (needsReauth) await ensureReauth(pwdInput.value);
          const res = await api('POST', '/changes/' + encodeURIComponent(item.id) + '/approve', { reason: reasonInput.value.trim() || undefined });
          modal.busy = false; modal.close();
          showChangeResult(res, () => load(false));
        } catch (e) {
          err.show(displayError(e)); ok.disabled = false; modal.busy = false; ok.textContent = '批准并应用';
          await refreshSessionMeta();
        }
      });
      modal.footer.appendChild(cancel); modal.footer.appendChild(ok);
      setTimeout(() => { if (pwdInput) pwdInput.focus(); }, 0);
    }
    async function reject(item) {
      askReasonModal('驳回变更 · ' + item.id, '驳回后申请失效，需重新预览并提交。', '信息不完整，请补充后重新提交', async (reason) => {
        await api('POST', '/changes/' + encodeURIComponent(item.id) + '/reject', { reason });
        toast('变更已驳回', 'success'); load(false);
      }, { danger: true, confirmLabel: '确认驳回' });
    }
    async function withdraw(item) {
      askReasonModal('撤回变更 · ' + item.id, '仅申请人可撤回待审批的变更。', '主动撤回', async (reason) => {
        await api('POST', '/changes/' + encodeURIComponent(item.id) + '/withdraw', { reason });
        toast('变更已撤回', 'success'); load(false);
      }, { confirmLabel: '确认撤回' });
    }
    function render(d) {
      const cols = [
        { label: '编号 / 时间', render: (c) => h('div', null, h('span', { class: 'mono small' }, c.id), h('div', { class: 'small muted' }, timeEl(c.createdAt))) },
        { label: '类型 / 原因', render: (c) => h('div', null, h('strong', null, CHANGE_TYPE_LABELS[c.type] || c.type), h('div', { class: 'small muted' }, c.reason || '—')) },
        { label: '申请人', render: (c) => h('div', null, c.requester || c.actor || '—', c.approver ? h('div', { class: 'small muted' }, '批准：' + c.approver) : null) },
        { label: '状态', render: (c) => { const m = CHANGE_STATUS[c.status] || [c.status, 'gray']; return badge(m[0], m[1]); } },
        { label: '版本', render: (c) => 'v' + c.baseVersion + (c.afterVersion && c.afterVersion !== c.baseVersion ? ' → v' + c.afterVersion : '') },
        { label: '核实', render: (c) => c.verification === 'WAITING_FOR_RULE_SYNC' ? badge('等待设备同步', 'orange') : (c.verification === 'IMMEDIATE' ? badge('立即生效', 'green') : (c.verification || '—')) },
        { label: '风险/影响', secondary: true, render: (c) => { const imp = c.impact || {}; return '控制断开 ' + (imp.controlsToClose || 0) + ' · 会话关闭 ' + (imp.sessionsToClose || 0) + ' · 预占端口 ' + ((imp.portsToReserve || []).join(',') || '无'); } },
        { label: '操作', render: (c) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => showDiff(c.id) }, '查看差异'),
          c.status === 'pending_approval' && perms.approve && c.requester !== (state.user && state.user.username) ? h('button', { class: 'btn btn-sm btn-primary', type: 'button', onClick: () => approve(c) }, '批准') : null,
          c.status === 'pending_approval' && perms.approve && c.requester !== (state.user && state.user.username) ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => reject(c) }, '驳回') : null,
          c.status === 'pending_approval' && c.requester === (state.user && state.user.username) ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => withdraw(c) }, '撤回') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, items, { empty: query.status ? '没有匹配状态的变更记录' : '暂无变更记录' }));
    }
    const rowsWrap = h('div');
    function renderAll(d) { items.splice(0, items.length, ...(d.items || [])); render(d); }
    async function load(poll) { const d = await api('GET', '/changes' + (qs.toString() ? '?' + qs.toString() : ''), undefined, { poll: !!poll }); renderAll(d); return d; }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '变更历史', breadcrumb: '系统管理 / 变更历史', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/operations') }, '操作任务')] }),
      notice('待审批队列展示差异、风险和申请人；批准绑定确切差异与版本，内容变化自动失效。已审批不代表永久有权执行，应用前仍重新核对权限与影响。'),
      h('div', { class: 'panel section' }, filterForm),
      data.pendingCount ? notice('当前有 ' + data.pendingCount + ' 项等待审批的变更。', 'warning') : null,
      rowsWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }

  async function pageBackups() {
    let data;
    try { data = await api('GET', '/backups'); }
    catch (e) {
      if (e.status === 403) return { node: h('div', null, pageHeader({ title: '备份恢复', breadcrumb: '系统管理 / 备份恢复' }), notice('仅系统管理员可查看与操作策略备份恢复。', 'warning')), realtime: false };
      throw e;
    }
    const versions = data.versions || [], backups = data.backups || [];
    const rowsWrap = h('div');
    function render() {
      const versionCols = [
        { label: '版本', render: (v) => h('strong', null, 'v' + v.version) + (v.current ? ' ' + badge('当前', 'green') : '') },
        { label: '更新时间', render: (v) => timeEl(v.updatedAt) }, { label: '大小', render: (v) => fmtBytes(v.size) },
        { label: '操作', render: (v) => v.current ? '—' : h('button', { class: 'btn btn-sm', type: 'button', onClick: () => restoreVersion(v) }, '恢复此版本') },
      ];
      const backupCols = [
        { label: '备份编号', render: (b) => h('span', { class: 'mono small' }, b.id) },
        { label: '版本', render: (b) => 'v' + b.version }, { label: '创建时间', render: (b) => timeEl(b.createdAt) },
        { label: '大小', render: (b) => fmtBytes(b.size) }, { label: '标签', render: (b) => b.label || '—' },
        { label: '操作', render: (b) => h('button', { class: 'btn btn-sm', type: 'button', onClick: () => restoreBackup(b) }, '恢复此备份') },
      ];
      setKids(rowsWrap,
        h('div', { class: 'panel section' },
          h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '策略版本'), h('span', { class: 'muted small' }, '当前版本 v' + data.currentVersion + ' · 最多保留最近 ' + (data.retention && data.retention.policyVersions) + ' 个版本')),
          dataTable(versionCols, versions, { empty: '暂无历史版本记录（仅内存只读模式）' })),
        h('div', { class: 'panel section' },
          h('div', { class: 'section-head' }, h('h2', { class: 'section-title' }, '本地备份'), h('div', { class: 'inline-fields' },
            h('span', { class: 'muted small' }, '保留最近 ' + (data.retention && data.retention.dailyBackups) + ' 份'),
            h('button', { class: 'btn btn-sm btn-primary', type: 'button', onClick: () => openActionFlow({ action: 'backup.create', params: { label: 'manual' }, title: '立即备份当前策略', description: '在服务端写入 0600 权限的本地策略备份；不含私钥与审计。', onDone: () => mountRoute() }) }, '立即备份'))),
          dataTable(backupCols, backups, { empty: '尚无本地备份' })),
        h('div', { class: 'panel' }, kvGrid([
          ['最近备份', data.lastBackup ? (data.lastBackup.id + ' · ' + fmtTime(data.lastBackup.createdAt)) : '无'],
          ['最近恢复', data.lastRestore ? (fmtTime(data.lastRestore.at) + ' · ' + data.lastRestore.actor + ' · ' + data.lastRestore.result) : '无记录'],
          ['恢复演练', data.drill && data.drill.note ? data.drill.note : '—'],
        ])));
    }
    function restoreVersion(v) {
      askReasonModal('恢复策略版本 v' + v.version, '恢复将生成新版本，排除不再合法的对象（已撤销凭据、退役设备、过期封禁/维护窗口），不会删除审计、不会重新授权退役设备或重复执行旧任务。恢复前会保存当前版本副本。', '',
        async (reason) => { await openChangeFlow({ type: 'backup.restore', reason, version: v.version }, { onApplied: () => load(false) }); }, { danger: true, confirmLabel: '预览恢复' });
    }
    function restoreBackup(b) {
      askReasonModal('恢复本地备份 ' + b.id, '恢复将生成新版本并过滤撤销/过期对象；保留审计与撤销记录。', '',
        async (reason) => { await openChangeFlow({ type: 'backup.restore', reason, backupId: b.id }, { onApplied: () => load(false) }); }, { danger: true, confirmLabel: '预览恢复' });
    }
    function renderAll(d) { data = d; versions.splice(0, versions.length, ...(d.versions || [])); backups.splice(0, backups.length, ...(d.backups || [])); render(); }
    async function load(poll) { const d = await api('GET', '/backups', undefined, { poll: !!poll }); renderAll(d); return d; }
    render();
    const page = h('div', null,
      pageHeader({ title: '备份恢复', breadcrumb: '系统管理 / 备份恢复' }),
      notice('网页导出为脱敏清单（结构、策略和引用关系，不含凭据材料）；本机策略备份仅可按编号在服务端恢复，不直接下载。管理身份、私钥、撤销记录与审计独立保护。整机故障恢复需使用受保护的异机副本并先在维护窗口验证。'),
      rowsWrap);
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }

  // ---------------------------------------------------------------------------
  // Accounts / audit
  // ---------------------------------------------------------------------------
  async function pageAccounts() {
    let data;
    try { data = await api('GET', '/accounts'); }
    catch (e) {
      if (e.status === 403) return { node: h('div', null, pageHeader({ title: '账户权限', breadcrumb: '系统管理 / 账户权限' }), notice('账户与权限管理仅系统管理员可操作。', 'warning')), realtime: false };
      throw e;
    }
    const groupsData = await api('GET', '/groups').catch(() => ({ items: [] }));
    const rolesData = await api('GET', '/roles').catch(() => ({ roles: [], matrix: [] }));
    const items = data.items || [];
    const groups = groupsData.items || [];
    const currentID = data.currentAccountId;
    const rowsWrap = h('div');
    function render() {
      const cols = [
        { label: '账户', render: (a) => h('div', null, h('strong', null, a.displayName || a.username), h('div', { class: 'small muted mono' }, a.username + (a.id === currentID ? ' · 当前账户' : ''))) },
        { label: '角色', render: (a) => badge(ROLE_NAMES[a.role] || a.role, a.role === 'system_admin' ? 'red' : (a.role === 'auditor' ? 'purple' : 'blue')) },
        { label: '设备组范围', render: (a) => a.role === 'system_admin' ? badge('全局', 'orange') : ((a.groups && a.groups.length) ? chips(a.groups) : badge('无（范围为空）', 'gray')) },
        { label: '状态', render: (a) => a.disabled ? badge('已禁用', 'gray') : (a.pendingActivation ? badge('待激活' + (a.activationExpiresAt ? '（至 ' + fmtTime(a.activationExpiresAt) + '）' : ''), 'orange') : (a.lockedUntil && new Date(a.lockedUntil) > new Date() ? badge('锁定至 ' + fmtTime(a.lockedUntil), 'red') : badge('有效', 'green'))) },
        { label: '最近登录', secondary: true, render: (a) => a.lastLoginAt ? timeEl(a.lastLoginAt) : '—' },
        { label: '操作', render: (a) => h('div', { class: 'cell-actions' },
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => openAccountForm(a, groups, () => load(false)) }, '编辑'),
          a.disabled ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal('启用账户 · ' + a.username, '启用后恢复登录（待激活账户仍需先用激活码激活）。', '', async (reason) => { await openChangeFlow({ type: 'account.enable', accountId: a.id, reason }, { onApplied: () => load(false) }); }) }, '启用') : h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('禁用账户 · ' + a.username, '禁用将立即废止该账户全部会话、待确认操作及下载授权。', '', async (reason) => { await openChangeFlow({ type: 'account.disable', accountId: a.id, reason }, { onApplied: () => load(false) }); }, { danger: true }) }, '禁用'),
          a.lockedUntil ? h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal('解锁账户 · ' + a.username, '清除失败次数与锁定时间，不修改密码。', '', async (reason) => { await openChangeFlow({ type: 'account.unlock', accountId: a.id, reason }, { onApplied: () => load(false) }); }) }, '解锁') : null,
          h('button', { class: 'btn btn-sm', type: 'button', onClick: () => askReasonModal('重置激活码 · ' + a.username, '将废止该账户当前密码与全部会话，并生成新的 15 分钟单次激活码；不可移除最后一名可用系统管理员。', '', async (reason) => { await openChangeFlow({ type: 'account.issue-activation', accountId: a.id, reason }, { onApplied: () => load(false) }); }, { danger: true }) }, '重置激活'),
          a.id !== currentID ? h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => askReasonModal('删除账户 · ' + a.username, '删除会立即废止其全部会话并保留审计；禁止移除最后一名可用系统管理员。', '', async (reason) => { await openChangeFlow({ type: 'account.delete', accountId: a.id, reason }, { onApplied: () => load(false) }); }, { danger: true }) }, '删除') : null) },
      ];
      setKids(rowsWrap, dataTable(cols, items, { empty: '尚未创建管理账户' }));
    }
    function openAccountForm(existing, groups, onDone) {
      const usernameInput = textInput({ value: existing ? existing.username : '', disabled: !!existing, placeholder: '小写字母/数字/_.-，2～32 字符' });
      const displayName = textInput({ value: existing ? existing.displayName : '' });
      const roleSel = selectInput((rolesData.roles || []).map((r) => ({ value: r.id, label: r.name + '（' + r.id + '）', selected: existing && existing.role === r.id })));
      const groupChecks = groups.map((g) => {
        const cb = h('input', { type: 'checkbox', checked: existing && (existing.groups || []).includes(g.id) });
        return { id: g.id, cb, row: checkboxRow(g.name + ' (' + g.id + ')', false, { checked: cb.checked, onchange: (e) => { cb.checked = e.target.checked; } }) };
      });
      const reasonInput = textArea({ rows: 2, placeholder: '账户变更原因（必填）' });
      openDrawer({
        title: existing ? '编辑账户 · ' + existing.username : '新建管理账户', full: true, submitLabel: '预览变更',
        body: [
          notice('每个账户独立，角色决定动作，设备组决定可操作对象。审计员只读且不可叠加写角色。新建账户生成 15 分钟单次激活码，由用户激活并设置个人密码；禁止移除最后一名可用系统管理员。'),
          h('div', { class: 'form-grid' }, formRow('用户名', usernameInput, existing ? '用户名不可修改' : '', !existing), formRow('显示名称', displayName, '', false),
            formRow('角色', roleSel, '', true)),
          formRow('设备组范围', groupChecks.length ? h('div', { class: 'menu-list' }, groupChecks.map((x) => x.row)) : h('span', { class: 'muted' }, '暂无设备组（系统管理员不需要组范围）'), '设备管理员/运维员/观察员/审计员仅能访问所属设备组对象；系统管理员全局', false),
          formRow('变更原因', reasonInput, '', true)],
        onSubmit: async (c) => {
          const reason = reasonInput.value.trim(); if (!reason) throw new Error('请填写变更原因');
          if (!existing && !usernameInput.value.trim()) throw new Error('请填写用户名');
          const account = { displayName: displayName.value.trim(), role: roleSel.value, groups: groupChecks.filter((x) => x.cb.checked).map((x) => x.id) };
          let payload;
          if (existing) payload = { type: 'account.update', accountId: existing.id, reason, account };
          else { account.username = usernameInput.value.trim(); payload = { type: 'account.create', reason, account }; }
          c.dirty = false; state.formDirty = false;
          await openChangeFlow(payload, { drawer: c, reopenOnCancel: true, onApplied: onDone });
        },
      });
    }
    function renderAll(d) { items.splice(0, items.length, ...(d.items || [])); render(); }
    async function load(poll) { const d = await api('GET', '/accounts', undefined, { poll: !!poll }); renderAll(d); return d; }
    render();
    const page = h('div', null,
      pageHeader({ title: '账户权限', breadcrumb: '系统管理 / 账户权限', actions: [h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openAccountForm(null, groups, () => load(false)) }, '＋ 新建账户')] }),
      notice('每人独立账号；权限或设备组范围变更、禁用、重置密码后立即废止相关会话、待确认操作及下载授权。激活码 15 分钟内仅可使用一次。'),
      rowsWrap,
      h('div', { class: 'panel section' }, h('h2', { class: 'section-title section' }, '角色权限矩阵'),
        dataTable([{ label: '能力', render: (r) => r.capability }, { label: '系统管理员', render: (r) => r.system_admin }, { label: '设备管理员', render: (r) => r.device_admin }, { label: '运维员', render: (r) => r.operator }, { label: '观察员', render: (r) => r.viewer }, { label: '审计员', render: (r) => r.auditor }], rolesData.matrix || [], { empty: '暂无矩阵' })));
    return { node: page, refresh: async (o) => { await load(o && o.poll); } };
  }

  async function pageAudit(query) {
    if (state.capabilities && !state.capabilities.permissions.viewAudit) {
      return { node: h('div', null, pageHeader({ title: '审计日志', breadcrumb: '系统管理 / 审计日志' }), notice('当前角色不可查看审计日志。', 'warning')), realtime: false };
    }
    const params = new URLSearchParams();
    ['actor', 'action', 'scope', 'target', 'result', 'text', 'from', 'to', 'cursor'].forEach((k) => { if (query[k]) params.set(k, query[k]); });
    params.set('limit', '50');
    const data = await api('GET', '/audit?' + params.toString());
    const actorInput = textInput({ value: query.actor || '', placeholder: '操作者' });
    const actionInput = textInput({ value: query.action || '', placeholder: '动作，如 change.apply' });
    const resultSel = selectInput([{ value: '', label: '全部结果' }, { value: 'success', label: '成功' }, { value: 'failure', label: '失败' }, { value: 'intent', label: '意图' }, { value: 'pending_approval', label: '待审批' }].map((o) => Object.assign(o, { selected: query.result === o.value })));
    const scopeInput = textInput({ value: query.scope || '', placeholder: '范围' });
    const targetInput = textInput({ value: query.target || '', placeholder: '目标' });
    const textInputQ = textInput({ value: query.text || '', placeholder: '关键字' });
    const fromInput = textInput({ value: query.from || '', placeholder: 'RFC3339 起' });
    const toInput = textInput({ value: query.to || '', placeholder: 'RFC3339 止' });
    const filterForm = h('form', { class: 'filters', novalidate: true },
      filterField('操作者', actorInput), filterField('动作', actionInput), filterField('结果', resultSel), filterField('范围', scopeInput), filterField('目标', targetInput), filterField('关键字', textInputQ), filterField('开始', fromInput), filterField('结束', toInput),
      h('button', { class: 'btn btn-primary', type: 'submit' }, '查询'), h('button', { class: 'btn', type: 'button', onClick: () => navigate('/audit') }, '重置'),
      h('button', { class: 'btn', type: 'button', onClick: () => exportAudit('csv') }, '导出 CSV'), h('button', { class: 'btn', type: 'button', onClick: () => exportAudit('json') }, '导出 JSON'));
    filterForm.addEventListener('submit', (e) => { e.preventDefault(); navigate('/audit', { actor: actorInput.value.trim(), action: actionInput.value.trim(), result: resultSel.value, scope: scopeInput.value.trim(), target: targetInput.value.trim(), text: textInputQ.value.trim(), from: fromInput.value.trim(), to: toInput.value.trim() }); });
    async function exportAudit(fmt) {
      try {
        const body = { kind: 'audit', format: fmt };
        if (data.items && data.items.length) { /* range filters from query */ }
        if (query.from) body.from = query.from; if (query.to) body.to = query.to;
        const res = await api('POST', '/exports', body);
        const ex = res.export;
        const fileRes = await apiDownload('/exports/' + ex.id + '/download');
        await saveResponseAsFile(fileRes, ex.filename);
        toast('审计导出已下载（15 分钟内仅本人可再次下载）', 'success');
      } catch (e) { toast(displayError(e), 'error'); }
    }
    const rowsWrap = h('div'), pagerWrap = h('div');
    function render(d) {
      const cols = [
        { label: '序号 / 时间', render: (e) => h('div', null, h('span', { class: 'mono small' }, '#' + e.seq), h('div', { class: 'small muted' }, timeEl(e.at))) },
        { label: '操作者', render: (e) => h('div', null, e.actor, e.role ? h('div', { class: 'small muted' }, ROLE_NAMES[e.role] || e.role) : null) },
        { label: '动作', render: (e) => h('span', { class: 'mono small' }, e.action) },
        { label: '目标', render: (e) => h('div', null, e.target || '—', e.reason ? h('div', { class: 'small muted' }, e.reason) : null) },
        { label: '结果', render: (e) => badge(e.result === 'success' ? '成功' : (e.result === 'failure' ? '失败' : e.result), e.result === 'success' ? 'green' : (e.result === 'failure' ? 'red' : 'orange')) },
        { label: '操作/请求', secondary: true, render: (e) => h('div', { class: 'small mono' }, e.operationId || '—', e.requestId ? h('div', { class: 'muted' }, e.requestId) : null) },
        { label: '版本', secondary: true, render: (e) => e.beforeVersion || e.afterVersion ? ('v' + (e.beforeVersion || 0) + ' → v' + (e.afterVersion || 0)) : '—' },
        { label: '操作', render: (e) => h('button', { class: 'btn btn-sm', type: 'button', onClick: () => showAuditEntry(e) }, '详情') },
      ];
      setKids(rowsWrap, dataTable(cols, d.items || [], { empty: '暂无审计记录' }));
      setKids(pagerWrap, pagerBar(d.total, d.nextCursor, !!query.cursor, (next) => navigate('/audit', Object.assign({}, query, { cursor: next })), () => history.back()));
    }
    function showAuditEntry(e) {
      const modal = createModal({ title: '审计详情 #' + e.seq, size: 'lg' });
      const diffHtml = e.diff && e.diff.length ? diffTable(e.diff) : h('div', { class: 'muted' }, '无字段差异');
      modal.setBody(kvGrid([
        ['时间 (UTC)', e.at], ['操作者 / 角色', (e.actor || '—') + ' / ' + (ROLE_NAMES[e.role] || e.role || 'system')],
        ['动作', e.action], ['范围', e.scope || '—'], ['目标', e.target || '—'], ['结果', e.result],
        ['原因', e.reason || '—'], ['操作编号', e.operationId || '—'], ['请求号', e.requestId || '—'],
        ['版本', (e.beforeVersion || 0) + ' → ' + (e.afterVersion || 0)], ['目标数', e.targetCount || 0],
        ['错误', e.error || '—'], ['关联对象', (e.objectIds || []).join(', ') || '—'],
      ]), h('div', { class: 'section' }, h('h3', { class: 'section-title section' }, '脱敏差异'), diffHtml));
      modal.setButtons([{ label: '关闭', className: 'btn btn-primary', onClick: () => modal.close() }]);
    }
    render(data);
    const page = h('div', null,
      pageHeader({ title: '审计日志', breadcrumb: '系统管理 / 审计日志', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/changes') }, '变更历史')] }),
      data.degraded ? notice('审计写入当前处于降级状态：' + (data.lastError || '无法持久化') + '。新的管理配置写入已被拒绝，既有转发与安全到期限制继续执行。', 'danger') : null,
      notice('审计记录回答“谁对什么做了什么”，追加写入并同步到 journal，由主机独立留存；不记录密码、令牌及摘要、私钥、Cookie、CSRF、完整请求体和业务内容。Web 不能编辑或删除。'),
      h('div', { class: 'panel section' }, filterForm), rowsWrap, pagerWrap);
    return { node: page, realtime: false };
  }

  // ---------------------------------------------------------------------------
  // Personal center
  // ---------------------------------------------------------------------------
  async function pageMe() {
    const [sessData, list] = await Promise.all([api('GET', '/auth/session'), api('GET', '/me/sessions')]);
    const u = sessData.user || {};
    const sessions = list.items || [];
    const curPass = h('input', { class: 'input', type: 'password', autocomplete: 'current-password' });
    const newPass = h('input', { class: 'input', type: 'password', autocomplete: 'new-password' });
    const confirmPass = h('input', { class: 'input', type: 'password', autocomplete: 'new-password' });
    const passErr = modalErrorBox();
    const passForm = h('form', { class: 'panel section', novalidate: true },
      h('h2', { class: 'section-title section' }, '修改密码'),
      formRow('当前密码', curPass, '', true), formRow('新密码', newPass, '12～128 个字符，禁止静默截断', true), formRow('确认新密码', confirmPass, '', true),
      passErr.node,
      h('button', { class: 'btn btn-primary', type: 'submit' }, '修改密码'));
    passForm.addEventListener('submit', async (e) => {
      e.preventDefault(); passErr.clear();
      if (newPass.value !== confirmPass.value) { passErr.show('两次输入的新密码不一致'); return; }
      if (newPass.value.length < 12) { passErr.show('新密码至少 12 个字符'); return; }
      try {
        const res = await api('PUT', '/me/password', { currentPassword: curPass.value, newPassword: newPass.value });
        toast('密码已修改，已注销其他会话 ' + (res.revokedSessions || 0) + ' 个', 'success');
        curPass.value = ''; newPass.value = ''; confirmPass.value = '';
        mountRoute();
      } catch (err) { passErr.show(displayError(err)); }
    });
    const sessWrap = h('div');
    function renderSessions() {
      setKids(sessWrap, dataTable([
        { label: '会话', render: (s) => h('span', { class: 'mono small' }, s.id) + (s.current ? ' ' + badge('当前', 'green') : '') },
        { label: '创建 / 最近活动', render: (s) => h('div', null, timeEl(s.createdAt), h('div', { class: 'small muted' }, timeEl(s.lastSeen))) },
        { label: '绝对过期', render: (s) => timeEl(s.expiresAt) },
        { label: '来源 IP', render: (s) => s.clientIp || '—' },
        { label: '操作', render: (s) => s.current ? h('span', { class: 'muted small' }, '使用退出登录') : h('button', { class: 'btn btn-sm btn-danger-outline', type: 'button', onClick: () => revokeSession(s.id) }, '注销') },
      ], sessions, { empty: '没有会话记录' }));
    }
    async function revokeSession(id) {
      if (!window.confirm('确定注销该管理会话？该浏览器将立即失效。')) return;
      try { await api('DELETE', '/me/sessions/' + encodeURIComponent(id)); toast('会话已注销', 'success'); const l = await api('GET', '/me/sessions'); sessions.splice(0, sessions.length, ...(l.items || [])); renderSessions(); }
      catch (e) { toast(displayError(e), 'error'); }
    }
    renderSessions();
    const page = h('div', null,
      pageHeader({ title: '账户安全', breadcrumb: '个人中心 / 账户安全', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/preferences') }, '显示偏好'), h('button', { class: 'btn btn-danger-outline', type: 'button', onClick: () => doLogout() }, '退出登录')] }),
      h('div', { class: 'grid grid-2 section' },
        h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '个人资料'), kvGrid([
          ['用户名', u.username], ['显示名称', u.displayName || '—'], ['角色', ROLE_NAMES[u.role] || u.role],
          ['设备组范围', (u.groups || []).length ? chips(u.groups) : (u.role === 'system_admin' ? '全局' : '无')],
          ['最近登录', u.lastLoginAt ? timeEl(u.lastLoginAt) : '—'], ['本次重验有效', reauthIsValid() ? '至 ' + fmtTime(new Date(state.reauthUntil).toISOString()) : '未在 5 分钟有效期内'],
        ])),
        h('div', { class: 'panel' }, h('h2', { class: 'section-title section' }, '登录与会话说明'), h('ul', { class: 'step-list' },
          h('li', null, '登录校验管理员用户名与个人密码，无需客户端证书。'),
          h('li', null, '会话 Cookie 为 __Host-yeebox_admin（Secure / HttpOnly / SameSite=Strict / Path=/，不设置 Domain）。'),
          h('li', null, '空闲 30 分钟或累计 12 小时失效，后台轮询不续期；写操作校验 Origin 与 CSRF 令牌。'),
          h('li', null, '敏感操作需要 5 分钟内重新输入密码验证身份。'))))
      ,
      passForm,
      section('我的登录会话', sessWrap));
    return { node: page, realtime: false };
  }

  async function pagePreferences() {
    const sess = await api('GET', '/auth/session');
    const prefs = Object.assign({ timezone: 'UTC', theme: 'system', defaultPage: '/overview', notifications: ['inapp'], collapsedMenu: false }, (sess.user && sess.user.preferences) || state.prefs);
    state.prefs = Object.assign({}, state.prefs, prefs);
    let channels = [{ id: 'inapp', name: '站内通知' }];
    try { const c = await api('GET', '/channels'); channels = c.items || channels; } catch (e) { /* ignore */ }
    const tzSel = selectInput(['UTC', 'Asia/Shanghai', 'Asia/Tokyo', 'Europe/London', 'America/New_York'].map((z) => ({ value: z, label: z, selected: prefs.timezone === z })));
    const themeSel = selectInput([{ value: 'system', label: '跟随系统' }, { value: 'light', label: '浅色' }, { value: 'dark', label: '深色' }].map((o) => Object.assign(o, { selected: prefs.theme === o.value })));
    const defaultSel = selectInput([{ value: '/overview', label: '工作台 / 总览' }, { value: '/devices', label: '设备列表' }, { value: '/entries', label: '公网入口' }, { value: '/sessions', label: '实时会话' }, { value: '/alerts', label: '告警中心' }, { value: '/changes', label: '变更历史' }, { value: '/audit', label: '审计日志' }, { value: '/node', label: '节点设置' }].map((o) => Object.assign(o, { selected: prefs.defaultPage === o.value })));
    const collapsedInput = h('input', { type: 'checkbox', checked: !!prefs.collapsedMenu });
    const notifChecks = channels.map((c) => {
      const cb = h('input', { type: 'checkbox', checked: (prefs.notifications || []).includes(c.id) });
      return { id: c.id, cb, row: checkboxRow(c.name + ' (' + c.id + ')', false, { checked: cb.checked, onchange: (e) => { cb.checked = e.target.checked; } }) };
    });
    const err = modalErrorBox();
    const form = h('form', { class: 'panel', novalidate: true },
      h('div', { class: 'form-grid' }, formRow('时区', tzSel, '所有页面时间按此时区显示，悬停或详情可查看原始 UTC。', false),
        formRow('主题', themeSel, '明暗主题共用布局和间距。', false), formRow('默认首页', defaultSel, '登录或打开根地址时跳转的页面。', false)),
      formRow('菜单默认折叠', checkboxRow('左侧菜单默认折叠为图标栏', prefs.collapsedMenu, { onchange: (e) => { collapsedInput.checked = e.target.checked; } }), '桌面 ≥1200px 生效；窄屏自动适配', false),
      formRow('个人通知渠道', h('div', { class: 'menu-list' }, notifChecks.map((x) => x.row)), '仅可选择主机已配置的渠道', false),
      err.node,
      h('button', { class: 'btn btn-primary', type: 'submit' }, '保存偏好'));
    form.addEventListener('submit', async (e) => {
      e.preventDefault(); err.clear();
      const next = { timezone: tzSel.value, theme: themeSel.value, defaultPage: defaultSel.value, collapsedMenu: collapsedInput.checked, notifications: notifChecks.filter((x) => x.cb.checked).map((x) => x.id) };
      try {
        const res = await api('PUT', '/me/preferences', next);
        state.prefs = Object.assign(state.prefs, res.preferences || next);
        state.timezone = state.prefs.timezone;
        applyTheme(state.prefs.theme);
        if (state.user) state.user.preferences = state.prefs;
        toast('显示偏好已保存', 'success');
        mountRoute();
      } catch (err2) { err.show(displayError(err2)); }
    });
    const page = h('div', null,
      pageHeader({ title: '显示偏好', breadcrumb: '个人中心 / 显示偏好', actions: [h('button', { class: 'btn', type: 'button', onClick: () => navigate('/me') }, '账户安全')] }),
      notice('个人偏好通过独立接口保存，不写入配置变更记录；列表的筛选、排序和分页保存于 URL，返回列表时保留上下文和滚动位置。'),
      form);
    return { node: page, realtime: false };
  }

  // ---------------------------------------------------------------------------
  // Router / bootstrap
  // ---------------------------------------------------------------------------
  async function renderRoutePage(path, query) {
    if (path === '/overview') return pageOverview(query);
    if (path === '/devices') return pageDevices(query);
    if (path === '/devices/new') return pageDeviceCreate();
    if (path.startsWith('/devices/')) return pageDeviceDetail(decodeURIComponent(path.slice('/devices/'.length)), query);
    if (path === '/groups') return pageGroups();
    if (path === '/templates') return pageTemplates();
    if (path === '/entries') return pageEntries(query);
    if (path.startsWith('/entries/')) return pageEntryDetail(path.slice('/entries/'.length));
    if (path === '/rules') return pageRules(query);
    if (path === '/ports') return pagePorts(query);
    if (path === '/port-pools') return pagePortPools();
    if (path === '/access') return pageAccess(query);
    if (path === '/blocks') return pageBlocks();
    if (path === '/sessions') return pageSessions(query);
    if (path === '/history') return pageHistory(query);
    if (path === '/traffic') return pageTraffic(query);
    if (path === '/limits') return pageLimits();
    if (path === '/events') return pageEvents(query);
    if (path === '/diagnostics') return pageDiagnostics(query);
    if (path === '/alerts') return pageAlerts(query);
    if (path === '/notifications') return pageNotifications();
    if (path === '/maintenance') return pageMaintenance();
    if (path === '/operations') return pageOperations(query);
    if (path === '/node') return pageNode();
    if (path === '/certificates') return pageCertificates();
    if (path === '/changes') return pageChanges(query);
    if (path === '/backups') return pageBackups();
    if (path === '/accounts') return pageAccounts();
    if (path === '/audit') return pageAudit(query);
    if (path === '/me') return pageMe();
    if (path === '/preferences') return pagePreferences();
    return { node: h('div', { class: 'panel' }, h('h1', { class: 'page-title' }, '页面不存在'), h('p', { class: 'muted' }, '未找到路径 ' + path), h('button', { class: 'btn btn-primary', type: 'button', onClick: () => navigate('/overview') }, '返回总览')) };
  }
  async function mountRoute() {
    if (!state.session) return;
    if (state.pageCleanup) { try { state.pageCleanup(); } catch (e) { /* ignore */ } state.pageCleanup = null; }
    state.pageAutoRefresh = null; state.pageManualRefresh = null; state.autoRefreshEnabled = false;
    state.hasSelection = false;
    const { path, query } = parseHash();
    state.route = path; state.query = query;
    updateNavActive();
    const pageEl = $('#page'); if (!pageEl) return;
    pageEl.replaceChildren(loadingView());
    // Close topbar transient menus
    $$('.account-menu, .search-results, .flyout').forEach((el) => el.remove());
    try {
      const page = await renderRoutePage(path, query);
      pageEl.replaceChildren(page.node);
      state.pageAutoRefresh = page.refresh || null;
      state.pageManualRefresh = page.manualRefresh || (page.refresh ? () => page.refresh({ poll: false }) : null);
      state.pageCleanup = page.cleanup || null;
      state.autoRefreshEnabled = !!page.refresh;
      if (page.sampled) setSampled(page.sampled); else if (page.realtime === false) clearSampled(); else setSampled();
      updateStaleUI();
      const content = $('#content');
      if (content) {
        const key = 'scroll:' + path + '?' + new URLSearchParams(query).toString();
        let top = 0; try { top = Number(sessionStorage.getItem(key) || 0); } catch (e) { top = 0; }
        content.scrollTop = page.top ? 0 : top;
      }
    } catch (e) {
      if (e && e.status === 401) return;
      pageEl.replaceChildren(errorPanel(e, () => mountRoute()));
    }
  }
  async function afterLogin() {
    await refreshSessionMeta();
    try { state.capabilities = await api('GET', '/capabilities'); } catch (e) { state.capabilities = null; }
    const prefs = (state.user && state.user.preferences) || state.prefs;
    state.prefs = Object.assign({ timezone: 'UTC', theme: 'system', defaultPage: '/overview', notifications: ['inapp'] }, prefs || {});
    applyTheme(state.prefs.theme);
    await buildShell();
    startTimers();
    // Load alert badge periodically.
    setInterval(() => { if (state.session) loadAlertBadge(); }, 30000);
    let target = parseHash();
    if (!location.hash || location.hash === '#' || location.hash === '#/') {
      const def = state.prefs.defaultPage || '/overview';
      history.replaceState(null, '', '#' + def);
      target = parseHash();
    }
    await mountRoute();
  }
  window.addEventListener('hashchange', async () => {
    if (!state.session) return;
    if (state.activeDrawer) { state.activeDrawer.close(true); }
    if (state.activeModal) { state.activeModal.close(); }
    await mountRoute();
  });
  window.addEventListener('beforeunload', (e) => {
    if (state.formDirty || state.activeDrawer) { e.preventDefault(); e.returnValue = ''; return ''; }
  });
  window.addEventListener('resize', () => {
    if (!state.session) return;
    if (window.innerWidth < 768) { closeDrawerNav(); }
  });
  async function boot() {
    const { path } = parseHash();
    state.route = path;
    try {
      const data = await api('GET', '/auth/session', undefined, { noAuthRedirect: true });
      setSessionMeta(data);
      await afterLogin();
    } catch (e) {
      if (e.status === 401) showLogin('');
      else {
        const app = $('#app'); clearNode(app);
        app.appendChild(h('div', { class: 'login-page' }, h('div', { class: 'login-card' }, h('h1', { class: 'login-title' }, '无法连接管理端'), errorPanel(e, () => { boot(); }))));
      }
    }
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();

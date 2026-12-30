// Minimal Chrome DevTools Protocol smoke runner for the embedded admin SPA.
// Usage: node ui_smoke.mjs BASE_URL COOKIE_VALUE CHROME_PATH ROUTES_JSON
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const [, , baseURL, cookieValue, chromePath, routesArg] = process.argv;
const routes = JSON.parse(routesArg || '[]');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'yeebox-ui-'));
const port = 9400 + Math.floor(Math.random() * 400);
const chrome = spawn(chromePath, [
  '--headless=new', '--disable-gpu', '--no-sandbox', '--disable-extensions', '--ignore-certificate-errors',
  `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
  '--host-resolver-rules=MAP admin.yeebox.test 127.0.0.1', '--window-size=1440,900', 'about:blank',
], { stdio: 'ignore' });

async function waitVersion() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (r.ok) return await r.json();
    } catch (e) { /* retry */ }
    await sleep(100);
  }
  throw new Error('chrome devtools did not start');
}

let ws;
let seq = 0;
const pending = new Map();
const errors = [];
function send(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params: params || {} }));
    setTimeout(() => { if (pending.has(id)) { pending.delete(id); reject(new Error('CDP timeout ' + method)); } }, 15000);
  });
}

try {
  await waitVersion();
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const target = targets.find((t) => t.type === 'page');
  if (!target) throw new Error('no page target');
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  ws.onmessage = (ev) => {
    let m;
    try { m = JSON.parse(ev.data); } catch (e) { return; }
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id); pending.delete(m.id);
      if (m.error) p.reject(new Error(m.error.message)); else p.resolve(m.result);
      return;
    }
    if (m.method === 'Runtime.exceptionThrown') {
      const d = m.params.exceptionDetails || {};
      errors.push('EXCEPTION ' + (d.text || '') + ' ' + ((d.exception && d.exception.description) || '').split('\n')[0]);
    } else if (m.method === 'Log.entryAdded') {
      const e = m.params.entry || {};
      if (e.level === 'error') errors.push('LOG ' + (e.text || ''));
    } else if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') {
      errors.push('CONSOLE ' + (m.params.args || []).map((a) => a.value || a.description || '').join(' '));
    }
  };
  await send('Network.enable');
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Network.setCookie', {
    name: '__Host-yeebox_admin', value: cookieValue, url: baseURL, path: '/',
    secure: true, httpOnly: true, sameSite: 'Strict',
  });
  let failed = false;
  for (const route of routes) {
    const before = errors.length;
    await send('Page.navigate', { url: baseURL + '/boss/#' + route });
    let loaded = false, title = '', text = '', modalOrDrawer = false;
    for (let i = 0; i < 80; i++) {
      await sleep(120);
      const r = await send('Runtime.evaluate', {
        expression: `(() => {
          const layout = document.querySelector('.layout');
          const modal = document.querySelector('.modal-backdrop');
          const drawer = document.querySelector('.drawer:not(.hide)');
          const page = document.querySelector('#page');
          const loading = !!document.querySelector('#page .loading');
          const titleEl = document.querySelector('.page-title');
          return { hasLayout: !!layout, modal: !!modal, drawer: !!drawer, loading, title: titleEl ? titleEl.textContent : '', text: page ? page.innerText : '' };
        })()`, returnByValue: true,
      });
      const v = r.result && r.result.value;
      if (!v) continue;
      if (v.hasLayout && !v.loading) { loaded = true; title = v.title; text = v.text; modalOrDrawer = v.modal || v.drawer; break; }
    }
    const newErrs = errors.slice(before);
    const bad = !loaded || newErrs.length > 0 || /加载失败|页面不存在|请求失败/.test(text);
    if (bad) failed = true;
    console.log(JSON.stringify({ route, ok: !bad, loaded, title, errors: newErrs, textPreview: bad ? text.slice(0, 300) : '' }));
  }
  if (process.env.YEEBOX_UI_INTERACT === '1') {
    const evalValue = async (expression) => {
      const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (r.exceptionDetails) throw new Error('eval failed: ' + (r.exceptionDetails.text || '') + ' ' + ((r.exceptionDetails.exception && r.exceptionDetails.exception.description) || ''));
      return r.result ? r.result.value : undefined;
    };
    const waitFor = async (fn, label, tries) => {
      for (let i = 0; i < (tries || 100); i++) {
        const v = await fn();
        if (v) return v;
        await sleep(120);
      }
      throw new Error('wait timeout: ' + label);
    };
    try {
      await send('Page.navigate', { url: baseURL + '/boss/#/entries' });
      await waitFor(() => evalValue(`(() => { const t = document.querySelector('.page-title'); return !!t && t.textContent.includes('公网入口') && !document.querySelector('#page .loading'); })()`), 'entries page');
      const clicked = await evalValue(`(() => { const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('新建入口')); if (!b) return false; b.click(); return true; })()`);
      if (!clicked) throw new Error('new entry button not found');
      await waitFor(() => evalValue(`!!document.querySelector('.drawer .form-label')`), 'entry drawer');
      const setField = async (label, value) => {
        const res = await evalValue(`(() => {
          const rows = [...document.querySelectorAll('.drawer .form-row')];
          const row = rows.find(r => (r.querySelector('.form-label')?.textContent || '').includes(${JSON.stringify(label)}));
          if (!row) return 'missing label';
          const el = row.querySelector('input,select,textarea');
          if (!el) return 'missing control';
          el.value = ${JSON.stringify(value)};
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
          return 'ok';
        })()`);
        if (res !== 'ok') throw new Error('field ' + label + ': ' + res);
      };
      await setField('业务名称', '实验室网站');
      await setField('设备', 'box-01');
      await setField('规则 ID', 'lab-web');
      await setField('公网 TCP 端口', '20000');
      await setField('变更原因', 'UI 冒烟测试登记入口');
      await evalValue(`document.querySelector('.drawer button[type=submit]').click()`);
      const previewTitle = await waitFor(async () => {
        const drawerErr = await evalValue(`(document.querySelector('.drawer-error:not(.hide)') || {}).textContent || ''`);
        if (drawerErr) throw new Error('drawer error: ' + drawerErr);
        return await evalValue(`(() => { const t = document.querySelector('.modal-title'); return t ? t.textContent : ''; })()`);
      }, 'preview modal');
      if (!previewTitle.includes('预览变更')) throw new Error('unexpected preview title: ' + previewTitle);
      const confirmClicked = await evalValue(`(() => { const b = [...document.querySelectorAll('.modal-foot button')].find(x => x.textContent.includes('确认应用')); if (!b) return false; b.click(); return true; })()`);
      if (!confirmClicked) throw new Error('apply button not found');
      const result = await waitFor(async () => {
        return await evalValue(`(() => {
          const title = (document.querySelector('.modal-title') || {}).textContent || '';
          const err = (document.querySelector('.modal .notice-danger:not(.hide)') || {}).textContent || '';
          if (err) return { error: err };
          if (title.includes('变更已应用')) return { title, body: (document.querySelector('.modal-body') || {}).innerText || '' };
          return null;
        })()`);
      }, 'apply result');
      if (result.error) throw new Error('apply error: ' + result.error);
      console.log('INTERACTION OK: ' + result.title + ' | ' + result.body.replace(/\s+/g, ' ').slice(0, 160));
      await evalValue(`(() => { const b = [...document.querySelectorAll('.modal-foot button')].find(x => x.textContent.includes('完成')); if (b) b.click(); return true; })()`);
      await waitFor(async () => {
        const text = await evalValue(`document.querySelector('#page') ? document.querySelector('#page').innerText : ''`);
        return text.includes('实验室网站');
      }, 'entry row rendered');
      console.log('INTERACTION OK: entry visible in list');
    } catch (e) {
      failed = true;
      errors.push('INTERACTION ' + (e && e.message || e));
      console.log('INTERACTION FAILED: ' + (e && e.message || e));
    }
  }
  console.log('TOTAL_ERRORS ' + errors.length);
  process.exitCode = failed ? 1 : 0;
} catch (e) {
  console.error('SMOKE_FAILED ' + (e && e.stack || e));
  process.exitCode = 2;
} finally {
  try { if (ws) ws.close(); } catch (e) { /* ignore */ }
  try { chrome.kill(); } catch (e) { /* ignore */ }
  try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) { /* ignore */ }
}

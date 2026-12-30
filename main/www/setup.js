import { h, clear, toggleTheme, toast } from './ui.js';

const $id = (x) => document.getElementById(x);
const msg = $id('msg');
const expiresEl = $id('expires');
const scanBtn = $id('scanBtn');
const scanMeta = $id('scanMeta');
const scanList = $id('scanList');
const form = $id('connectForm');
const ssidInput = $id('ssid');
const secSelect = $id('security');
const passInput = $id('password');
const pwBlock = $id('pwBlock');
const hiddenChk = $id('hidden');
const hiddenBlock = $id('hiddenBlock');
const manualToggle = $id('manualToggle');
const showPw = $id('showPw');
const connectBtn = $id('connectBtn');
const resultCard = $id('resultCard');
const resultTitle = $id('resultTitle');
const resultBody = $id('resultBody');

let token = '';
let tokenExpires = 0;
let scanning = false;
let connecting = false;
let pollTimer = null;

function showMsg(text, type = 'warn') {
  msg.textContent = text;
  msg.className = `banner ${type}`;
  msg.classList.remove('hidden');
}
function clearMsg() { msg.classList.add('hidden'); msg.textContent = ''; }

$id('themeBtn').addEventListener('click', toggleTheme);
manualToggle.addEventListener('change', () => {
  hiddenBlock.classList.toggle('hidden', !manualToggle.checked);
  if (manualToggle.checked) hiddenChk.checked = true;
});
secSelect.addEventListener('change', () => {
  pwBlock.classList.toggle('hidden', secSelect.value === 'open');
});
showPw.addEventListener('click', () => {
  const isPw = passInput.type === 'password';
  passInput.type = isPw ? 'text' : 'password';
  showPw.textContent = isPw ? '隐藏' : '显示';
});
window.addEventListener('beforeunload', () => { passInput.value = ''; });
window.addEventListener('pagehide', () => { passInput.value = ''; });

async function loadStatus() {
  try {
    const res = await fetch('/api/v1/provision/status', { credentials: 'same-origin' });
    if (res.ok) {
      const j = await res.json();
      const d = j.data || {};
      token = d.provisionToken || '';
      tokenExpires = d.expiresInSec || 0;
      expiresEl.textContent = `${Math.max(0, tokenExpires)}s`;
      if (d.phase === 'closing') showMsg('配网成功，热点将在倒计时结束后关闭。', 'ok');
      return;
    }
    if (res.status === 403) showMsg('配网窗口不可用或已关闭，请长按 BOOT 5 秒重新开启热点。', 'bad');
    token = '';
  } catch (e) {
    showMsg('无法连接设备，请确认仍连接在设备热点上。', 'bad');
  }
}

setInterval(() => {
  if (tokenExpires > 0) { tokenExpires--; expiresEl.textContent = `${tokenExpires}s`; }
}, 1000);

function authHeaders(extra = {}) {
  return Object.assign({ 'X-Provision-Token': token, 'Content-Type': 'application/json', Accept: 'application/json' }, extra);
}

async function apiPost(path, body) {
  const res = await fetch('/api/v1' + path, {
    method: 'POST', headers: authHeaders(), credentials: 'same-origin',
    body: JSON.stringify(body === undefined ? {} : body),
  });
  let j = null; try { j = await res.json(); } catch (e) {}
  return { ok: res.ok, status: res.status, data: j ? j.data : null, error: j ? j.error : null, headers: res.headers };
}

function signalWidth(rssi) {
  // map -90..-40 dBm to 10..95%
  const w = Math.max(8, Math.min(96, ((rssi + 95) * 100) / 55));
  return `${w}%`;
}

function secLabel(sec) {
  return sec === 'open' ? '开放' : sec === 'wpa3' ? 'WPA3' : sec === 'wpa2' ? 'WPA2' : '未知加密';
}

scanBtn.addEventListener('click', async () => {
  if (scanning) return;
  clearMsg();
  scanning = true;
  scanBtn.disabled = true;
  scanBtn.textContent = '扫描中…';
  scanMeta.textContent = '正在扫描附近 2.4 GHz 网络…';
  const r = await apiPost('/provision/scan', {});
  if (!r.ok) {
    scanning = false; scanBtn.disabled = false; scanBtn.textContent = '重新扫描';
    scanMeta.textContent = r.error ? r.error.message : '扫描失败';
    return;
  }
  const op = r.data.operationId;
  const t0 = Date.now();
  while (Date.now() - t0 < 15000) {
    await new Promise(res => setTimeout(res, 1000));
    const rr = await fetch('/api/v1/provision/operations/' + encodeURIComponent(op), { headers: authHeaders(), credentials: 'same-origin' });
    let j = null; try { j = await rr.json(); } catch (e) {}
    if (!rr.ok) { scanMeta.textContent = (j && j.error && j.error.message) || '查询扫描失败'; break; }
    const d = j.data || {};
    if (d.state === 'succeeded') {
      renderScan(d.items || []);
      scanMeta.textContent = d.items && d.items.length ? `发现 ${d.items.length} 个网络` : '未发现网络，可手动输入隐藏 SSID';
      break;
    }
    if (d.state === 'failed' || d.state === 'canceled') {
      scanMeta.textContent = (d.code || 'SCAN_FAILED') === 'BUSY' ? '当前无法扫描（正在连接或资源不足）' : '扫描失败';
      break;
    }
  }
  scanning = false;
  scanBtn.disabled = false;
  scanBtn.textContent = '重新扫描';
});

function renderScan(items) {
  clear(scanList);
  for (const it of items) {
    const rssi = it.rssiDbm || -127;
    const name = it.ssid ? it.ssid : '（隐藏网络，请手动输入名称）';
    const item = h('div', { class: 'list-item net-item', onClick: () => {
      if (!it.ssid) { manualToggle.checked = true; manualToggle.dispatchEvent(new Event('change')); ssidInput.focus(); return; }
      if (it.security === 'unknown') { showMsg('该网络认证方式未知，无法直接连接，请手动输入。', 'warn'); return; }
      ssidInput.value = it.ssid;
      secSelect.value = it.security;
      secSelect.dispatchEvent(new Event('change'));
      hiddenChk.checked = !!it.hidden;
      for (const el of scanList.querySelectorAll('.list-item')) el.classList.remove('sel');
      item.classList.add('sel');
      if (it.security !== 'open') passInput.focus();
    } },
      h('div', { class: 'grow' },
        h('div', { class: 'name' }, name),
        h('div', { class: 'small muted' }, `${secLabel(it.security)} · ${rssi} dBm`)),
      h('div', { class: 'sig', style: `--w:${signalWidth(rssi)}` }));
    scanList.append(item);
  }
}

function phaseLabel(phase) {
  switch (phase) {
    case 'queued': return '准备中';
    case 'connecting': return '正在连接';
    case 'waiting_ip': return '正在获取 IP';
    case 'saving': return '正在保存';
    case 'done': return '已完成';
    case 'failed': return '失败';
    default: return phase || '';
  }
}
function failText(code) {
  const map = {
    AUTH_FAIL: '密码错误或认证失败，请检查后重试。',
    NO_AP: '未发现该网络，请确认信号与名称。',
    DHCP_TIMEOUT: '获取 IP 超时，请检查路由器 DHCP。',
    SUBNET_CONFLICT: '路由器网段与设备热点网段冲突，无法完成配网。',
    VERSION_CONFLICT: '配置已被其他操作修改，请重新提交。',
    CANCELED: '试连已取消。',
    CONFIG_FULL: '设备配置存储空间不足或写入失败。',
    CONFIG_INVALID: '设备配置校验失败。',
  };
  return map[code] || `连接失败（${code || 'ERROR'}）`;
}

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (connecting) return;
  clearMsg();
  const ssid = ssidInput.value;
  const security = secSelect.value;
  const password = passInput.value;
  if (!ssid) { showMsg('请填写 Wi-Fi 名称', 'bad'); return; }
  if (security !== 'open' && (password.length < 8 || password.length > 63)) {
    showMsg('密码需为 8～63 个字符', 'bad'); return;
  }
  connecting = true;
  connectBtn.disabled = true;
  resultCard.classList.remove('hidden');
  resultTitle.textContent = '试连结果';
  clear(resultBody);
  resultBody.append(h('div', { class: 'banner warn' }, '正在连接…'));
  const r = await apiPost('/provision/connect', { ssid, security, password, hidden: hiddenChk.checked });
  passInput.value = '';
  if (!r.ok) {
    connecting = false; connectBtn.disabled = false;
    const text = r.status === 429 ? '试连过于频繁，请按提示稍后再试。'
      : r.status === 409 ? '已有试连正在进行，请稍候。'
      : (r.error && r.error.message) || '提交失败';
    clear(resultBody); resultBody.append(h('div', { class: 'banner bad', text }));
    return;
  }
  const op = r.data.operationId;
  const t0 = Date.now();
  let lastPhase = '';
  while (Date.now() - t0 < 45000) {
    await new Promise(res => setTimeout(res, 1000));
    let rr;
    try {
      rr = await fetch('/api/v1/provision/operations/' + encodeURIComponent(op), { headers: authHeaders(), credentials: 'same-origin' });
    } catch (e) {
      clear(resultBody);
      resultBody.append(h('div', { class: 'banner warn' }, '热点信道可能变化，请重新连接设备热点后刷新页面。'));
      break;
    }
    let j = null; try { j = await rr.json(); } catch (e) {}
    if (!rr.ok) {
      clear(resultBody);
      resultBody.append(h('div', { class: 'banner bad', text: (j && j.error && j.error.message) || '查询失败' }));
      break;
    }
    const d = j.data || {};
    if (d.phase) lastPhase = d.phase;
    clear(resultBody);
    if (d.state === 'succeeded' && d.code === 'OK') {
      resultTitle.textContent = '配网成功';
      const murl = d.managementUrl || '';
      const ip = d.ip || '';
      const link = ip ? `https://${ip}/login` : murl;
      resultBody.append(
        h('div', { class: 'banner ok' }, '网络已保存，设备正在切换管理地址。'),
        h('div', { class: 'kv' },
          h('dt', null, '管理地址'), h('dd', null, h('a', { href: murl, target: '_blank', rel: 'noopener' }, murl)),
          h('dt', null, 'IP 地址'), h('dd', null, ip),
          h('dt', null, '热点关闭倒计时'), h('dd', null, `${d.apClosesInSec ?? 60} 秒`)),
        h('div', { class: 'actions' },
          h('button', { class: 'primary', type: 'button', onClick: async () => {
            const ok = await copy(textSafe(murl));
            showMsg(ok ? '管理地址已复制' : '复制失败，请手动选择复制', ok ? 'ok' : 'warn');
          } }, '复制地址'),
          h('a', { class: 'btn', href: '/login' }, '进入后台登录'),
          h('a', { class: 'btn', href: link, target: '_blank', rel: 'noopener' }, '打开新地址')));
      expiresEl.textContent = '已关闭写入';
      break;
    }
    if (d.state === 'failed' || d.state === 'canceled' || (d.code && d.code !== 'OK' && d.state === 'succeeded')) {
      resultTitle.textContent = '试连失败';
      resultBody.append(h('div', { class: 'banner bad', text: failText(d.code) }),
        h('div', { class: 'small muted' }, `已保留输入的 SSID：${ssid}，可修改后重试。`));
      break;
    }
    resultBody.append(h('div', { class: 'banner warn' }, `${phaseLabel(d.phase || lastPhase)}…`));
  }
  connecting = false;
  connectBtn.disabled = false;
  loadStatus();
});

function textSafe(s) { return String(s || ''); }
async function copy(text) {
  try { await navigator.clipboard.writeText(text); return true; }
  catch (e) {
    try { const ta = document.createElement('textarea'); ta.value = text; document.body.append(ta); ta.select(); const ok = document.execCommand('copy'); ta.remove(); return ok; } catch (e2) { return false; }
  }
}

loadStatus();
setInterval(loadStatus, 5000);

import { api, state, errText, pollJob, copyText } from './api.js';
import {
  h, clear, fmtTime, fmtDuration, fmtBytes, fmtUptime, kvList, kvGrid, badge, toast,
  openModal, closeAllModals, requestPasswordConfirm,
  pageHead, cardHead, statCard, meterBar, signalBar, emptyState
} from './ui.js';

const secOptions = [['wpa2', 'WPA2'], ['wpa3', 'WPA3'], ['open', '开放网络']];
const syncBadge = (s) => badge(s || 'disabled', s === 'active' ? 'ok' : s === 'rejected' ? 'bad' : (s === 'syncing' || s === 'pending') ? 'warn' : '');
const warnBanner = (text) => h('div', { class: 'banner warn' }, text);

function card(title, ...children) {
  return h('div', { class: 'card' }, title ? cardHead(title) : null, ...children);
}
function errorBox(r) { return h('div', { class: 'banner bad' }, errText(r)); }
function mono(v) { return h('span', { class: 'mono' }, v === null || v === undefined || v === '' ? '—' : String(v)); }

async function confirmOrToast(action, message) {
  try { return await requestPasswordConfirm(action, message); }
  catch (e) { if (e && e.message && e.message !== '已取消') toast(e.message, 'bad'); return null; }
}

function wifiStateTone(st) { return st === 'online' ? 'ok' : (st === 'backoff' || st === 'connecting') ? 'warn' : ''; }
function tunnelStateTone(st) { return st === 'online' ? 'ok' : (st === 'wait_review' || st === 'syncing' || st === 'connecting') ? 'warn' : ''; }
function rssiView(rssi) {
  if (rssi === null || rssi === undefined) return '—';
  return h('span', { class: 'row', style: 'gap:8px;display:inline-flex' }, signalBar(rssi), h('span', { class: 'mono' }, `${rssi} dBm`));
}

/* ------------------------------------------------------------------------- */
/* Overview                                                                  */
/* ------------------------------------------------------------------------- */

export async function overview(ctx) {
  const wrap = h('div');
  const body = h('div');
  ctx.root.append(wrap);

  const render = async () => {
    const [sr, st, tr] = await Promise.all([
      api('GET', '/system/status'), api('GET', '/tunnel/stats'), api('GET', '/tunnel/status'),
    ]);
    clear(body);
    if (!sr.ok) { body.append(errorBox(sr)); return; }
    const s = sr.data;
    const heap = s.heap || {};
    const prot = s.protection || {};
    const time = s.time || {};
    const wifi = s.wifi || {};
    const tun = tr.ok ? tr.data : null;
    const stats = st.ok ? st.data : null;
    const totals = (stats && stats.totals) || {};

    const issues = [];
    const addIssue = (cls, text, href, linkLabel) => {
      issues.push(h('div', { class: `banner ${cls}` },
        h('span', null, text),
        href ? h('a', { class: 'btn sm', href }, linkLabel) : null));
    };
    if (!s.hardwareOk) addIssue('bad', `硬件校验异常：${(s.hardwareIssues || []).join('；')}`);
    if (prot.active) addIssue('warn', `资源保护已启用：${prot.reason || '资源不足'}`);
    if (s.config && s.config.recovery) addIssue('bad', '配置处于恢复模式：穿透与计划任务已停用');
    if (s.config && s.config.accountRecoveryRequired) addIssue('bad', '账户记录异常：需要本地恢复');
    if (time.state === 'stale') addIssue('warn', '时间已超过 24 小时未同步，外连 TLS 与日历任务已暂停', '#/system/settings', '去校时');
    if (time.state === 'unsynced') addIssue('warn', '时间尚未同步（可继续使用配网、管理与局域网诊断）', '#/system/settings', '基本设置');
    if (wifi.staState !== 'online') addIssue('warn', `Wi-Fi 状态：${wifi.staState}${wifi.lastError ? '（' + wifi.lastError + '）' : ''}`, '#/wifi/connection', '前往处理');
    if (tun && tun.networkReviewRequired) addIssue('warn', '更换网络后需要复核穿透配置，复核前不转发外部请求', '#/tunnel/server', '立即复核');
    if (tun && tun.state !== 'online' && wifi.staState === 'online') addIssue('warn', `穿透未在线：${tun.state}${tun.lastCode ? ' / ' + tun.lastCode : ''}`, '#/tunnel/server', '查看服务器配置');
    if (issues.length) body.append(h('div', { class: 'alert-stack' }, issues));

    const sockFree = s.sockets ? s.sockets.free : null;
    const sockLimit = s.sockets ? s.sockets.limit : null;
    const sockUsedPct = (sockFree !== null && sockLimit) ? Math.round(((sockLimit - sockFree) * 100) / sockLimit) : 0;

    const kpis = h('div', { class: 'stat-grid' },
      statCard('Wi-Fi 连接', wifi.staState === 'online' ? (wifi.ip || '在线') : (wifi.staState || '—'), {
        tone: wifiStateTone(wifi.staState),
        badgeEl: badge(wifi.staState || '—', wifiStateTone(wifi.staState)),
        sub: wifi.rssiDbm !== null && wifi.rssiDbm !== undefined
          ? h('span', { class: 'row', style: 'gap:6px;display:inline-flex' }, signalBar(wifi.rssiDbm), `${wifi.rssiDbm} dBm`)
          : (wifi.lastError || '无信号数据'),
      }),
      statCard('内网穿透', tun ? tun.state : '—', {
        tone: tun ? tunnelStateTone(tun.state) : '',
        badgeEl: tun ? badge(tun.activeRules ? `${tun.activeRules} 规则` : '无有效规则', tun.activeRules ? 'info' : '') : null,
        sub: tun && tun.heartbeatRttMs !== null && tun.heartbeatRttMs !== undefined
          ? `心跳 RTT ${tun.heartbeatRttMs} ms · 会话 ${tun.activeSessions}/${tun.pendingSessions}`
          : (tun && tun.lastCode ? `最近错误：${tun.lastCode}` : '尚未建立控制连接'),
      }),
      statCard('实时速率', `↑ ${fmtBytes(totals.rateUpBps)}/s`, {
        tone: 'info',
        badgeEl: badge(`↓ ${fmtBytes(totals.rateDownBps)}/s`, 'info'),
        sub: `累计连接 ${totals.connections || 0} · 失败 ${totals.failures || 0}`,
      }),
      statCard('内部堆空闲', fmtBytes(heap.internalFree), {
        tone: prot.active ? 'warn' : 'ok',
        badgeEl: badge(prot.active ? '保护中' : '正常', prot.active ? 'warn' : 'ok'),
        sub: `最大块 ${fmtBytes(heap.internalLargest)} · 运行 ${fmtUptime(s.uptimeMs)}`,
      }));
    body.append(kpis);

    const grid = h('div', { class: 'grid-2' },
      h('div', { class: 'card' },
        cardHead('设备概览', badge(s.firmwareVersion || '—', 'info')),
        kvList([
          ['板型 / 布局', mono(`${s.boardId} / ${s.layoutId}`)],
          ['设备名', s.deviceName || 'YeeBox'],
          ['运行时长', fmtUptime(s.uptimeMs)],
          ['芯片温度', s.temperature === null || s.temperature === undefined ? '不可用/未知' : `${Number(s.temperature).toFixed(1)} °C`],
        ])),
      h('div', { class: 'card' },
        cardHead('网络与时间', badge(time.state === 'synced' ? '时钟已同步' : time.state === 'stale' ? '时钟过期' : '时钟未同步', time.state === 'synced' ? 'ok' : 'warn')),
        kvList([
          ['STA 状态', badge(wifi.staState || '—', wifiStateTone(wifi.staState))],
          ['STA 地址', mono(wifi.ip)],
          ['无线信号', rssiView(wifi.rssiDbm)],
          ['最近同步', time.state === 'synced' ? fmtTime(time.lastSyncAt) : '—'],
          ['UTC 偏移', time.utcOffsetMin === undefined ? '—' : `${time.utcOffsetMin} 分钟`],
        ])),
      h('div', { class: 'card' },
        cardHead('穿透摘要', tun ? badge(tun.state, tunnelStateTone(tun.state)) : null),
        kvList([
          ['最近错误', mono(tun && tun.lastCode ? tun.lastCode : '—')],
          ['心跳 RTT', tun && tun.heartbeatRttMs !== null && tun.heartbeatRttMs !== undefined ? mono(`${tun.heartbeatRttMs} ms`) : '—'],
          ['有效规则', tun ? `${tun.activeRules} 条` : '—'],
          ['活动 / 待配对会话', tun ? mono(`${tun.activeSessions} / ${tun.pendingSessions}`) : '—'],
        ])),
      h('div', { class: 'card' },
        cardHead('系统资源', badge(prot.active ? `保护：${prot.reason || ''}` : '资源正常', prot.active ? 'warn' : 'ok')),
        kvList([
          ['内部堆空闲 / 最大块', mono(`${fmtBytes(heap.internalFree)} / ${fmtBytes(heap.internalLargest)}`)],
          ['内部堆历史最低', mono(fmtBytes(heap.internalMinFree))],
          ['PSRAM 空闲 / 总计', heap.psramTotal ? mono(`${fmtBytes(heap.psramFree)} / ${fmtBytes(heap.psramTotal)}`) : '无'],
          ['空闲 Socket', h('div', null,
            mono(`${sockFree ?? '—'} / ${sockLimit ?? '—'}`),
            sockLimit ? meterBar(sockUsedPct, sockUsedPct > 80 ? 'bad' : sockUsedPct > 60 ? 'warn' : 'ok') : null)],
        ])));
    body.append(grid);

    if (stats) {
      const ns = stats.nodeSample;
      body.append(h('div', { class: 'card' },
        cardHead('流量与会话', h('a', { class: 'btn sm', href: '#/tunnel/sessions' }, '查看会话与流量')),
        kvGrid([
          ['累计连接 / 失败', mono(`${totals.connections || 0} / ${totals.failures || 0}`)],
          ['累计上行（ESP→节点）', mono(`↑ ${fmtBytes(totals.bytesUp)}`)],
          ['累计下行（节点→ESP）', mono(`↓ ${fmtBytes(totals.bytesDown)}`)],
          ['当前速率', mono(`↑ ${fmtBytes(totals.rateUpBps)}/s  ↓ ${fmtBytes(totals.rateDownBps)}/s`)],
          ['节点采样', ns
            ? `${ns.stale ? '已过期' : '正常'}（${ns.ageSec}s 前 · 排队 ${ns.queued} · 待配对 ${ns.pending} · 活动 ${ns.active}）`
            : '无节点数据'],
        ])));
    }
  };

  wrap.append(
    pageHead('运行概览', '实时汇总设备状态、无线连接、内网穿透与系统资源',
      h('button', { class: 'sm', onClick: render }, '立即刷新')),
    body);
  await render();
  ctx.every(3000, render);
}

/* ------------------------------------------------------------------------- */
/* Wi-Fi connection                                                          */
/* ------------------------------------------------------------------------- */

export async function wifiConnection(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  let selected = { ssid: '', security: 'wpa2', hidden: false };
  try { const s = JSON.parse(sessionStorage.getItem('yb_pick_wifi') || 'null'); if (s) { selected = s; sessionStorage.removeItem('yb_pick_wifi'); } } catch (e) {}

  const statusBox = h('div');
  const scanBox = h('div');
  const formWrap = h('div');

  const ssidInput = h('input', { type: 'text', maxlength: '32', value: selected.ssid, placeholder: 'Wi-Fi 名称' });
  const secSel = h('select', null, secOptions.map(([v, l]) => h('option', { value: v, selected: v === selected.security }, l)));
  const passInput = h('input', { type: 'password', maxlength: '63', autocomplete: 'new-password', placeholder: '密码（开放网络留空）' });
  const showPwBtn = h('button', { type: 'button' }, '显示');
  showPwBtn.addEventListener('click', () => { const pw = passInput.type === 'password'; passInput.type = pw ? 'text' : 'password'; showPwBtn.textContent = pw ? '隐藏' : '显示'; });
  const reuseChk = h('input', { type: 'checkbox' });
  const hiddenChk = h('input', { type: 'checkbox', checked: selected.hidden });
  const connectMsg = h('div');
  let savedSsid = '', savedSec = '';
  let statusRev = 0;

  function syncForm2() {
    const open = secSel.value === 'open';
    passInput.disabled = reuseChk.checked || open;
  }
  function syncForm() {
    const open = secSel.value === 'open';
    passInput.disabled = reuseChk.checked || open;
    if (open) passInput.value = '';
    reuseChk.disabled = !(savedSsid && ssidInput.value === savedSsid && secSel.value === savedSec);
    if (reuseChk.disabled) reuseChk.checked = false;
    syncForm2();
  }
  ssidInput.addEventListener('input', syncForm);
  secSel.addEventListener('change', syncForm);
  reuseChk.addEventListener('change', syncForm2);

  const renderStatus = async () => {
    const r = await api('GET', '/wifi');
    if (!r.ok) { clear(statusBox); statusBox.append(errorBox(r)); return; }
    statusRev = r.revision;
    const w = r.data;
    savedSsid = w.savedSsid || '';
    savedSec = w.savedSsid ? (w.savedSec || '') : '';
    syncForm();
    clear(statusBox);
    const items = [
      ['当前 / 目标 SSID', w.ssid || '—'],
      ['已保存 SSID', w.savedSsid || '—'],
      ['BSSID / 信道', w.bssid ? mono(`${w.bssid} / CH ${w.channel ?? '—'}`) : '—'],
      ['IP / 掩码', w.ip ? mono(`${w.ip} / ${w.netmask || '—'}`) : '—'],
      ['网关 / DNS', w.gateway ? mono(`${w.gateway} / ${w.dns || '—'}`) : '—'],
      ['信号强度', rssiView(w.rssiDbm)],
      ['断线原因', w.lastError ? `${w.lastError} (${w.lastReason ?? '—'})` : '—'],
      ['重试倒计时', w.retryInSec === null || w.retryInSec === undefined ? '—' : `${w.retryInSec} 秒`],
      ['热点状态', `${w.apState}${w.apIp ? ' · ' + w.apIp : ''}${w.apExpiresInSec ? ' · 剩余 ' + w.apExpiresInSec + 's' : ''}${w.apClosesInSec ? ' · 关闭倒计时 ' + w.apClosesInSec + 's' : ''}`],
      ['最后一次试连', w.lastConnectResult ? `${w.lastConnectResult.ok ? '成功' : '失败'} · ${w.lastConnectResult.code} · ${w.lastConnectResult.ssid || ''}` : '—'],
    ];
    statusBox.append(h('div', { class: 'card' },
      cardHead(h('span', { class: 'card-head-title' }, h('h2', null, '当前 Wi-Fi'), badge(w.staState, wifiStateTone(w.staState))), [
        h('button', { class: 'sm primary', onClick: async () => {
          const rr = await api('POST', '/wifi/reconnect', { body: {}, csrf: true });
          if (!rr.ok) toast(errText(rr), 'bad'); else toast('已触发立即重连', 'ok');
          renderStatus();
        } }, '立即重连'),
        h('button', { class: 'sm danger-outline', onClick: async () => {
          const rev = statusRev;
          const c = await confirmOrToast('wifi_forget', '忘记 Wi-Fi 会清除已保存网络并断开 STA，同时开启恢复热点。穿透配置会保留，但之后需要复核网络。');
          if (!c) return;
          const rr = await api('POST', '/wifi/forget', { body: {}, csrf: true, ifMatch: rev, confirm: c.token, handleUnauthorized: true });
          if (!rr.ok) toast(errText(rr), 'bad'); else toast('已忘记 Wi-Fi 并开启恢复热点', 'ok');
          renderStatus();
        } }, '忘记网络'),
      ]),
      kvList(items)));
  };

  let scanning = false;
  const scanBtn = h('button', { type: 'button', class: 'sm primary', onClick: async () => {
    if (scanning) return;
    scanning = true; scanBtn.disabled = true; scanBtn.textContent = '扫描中…';
    const r = await api('POST', '/wifi/scan', { body: { showHidden: false }, csrf: true });
    if (!r.ok) { toast(errText(r), 'bad'); scanning = false; scanBtn.disabled = false; scanBtn.textContent = '扫描网络'; return; }
    const job = await pollJob(r.data.jobId, { timeout: 12000 });
    scanning = false; scanBtn.disabled = false; scanBtn.textContent = '扫描网络';
    if (!job) { toast('扫描超时', 'bad'); return; }
    if (job.state === 'succeeded') {
      const local = await api('GET', '/wifi/scan');
      renderScanList(local.ok ? local.data : null);
    } else {
      toast(errText(job.error ? { error: job.error } : null) || '扫描失败', 'bad');
    }
  } }, '扫描网络');

  function authModeToSec(mode) {
    if (mode === 'open') return 'open';
    if (mode === 'wpa3_psk') return 'wpa3';
    if (mode === 'wpa2_psk' || mode === 'wpa_wpa2_psk' || mode === 'wpa_psk') return 'wpa2';
    return 'unknown';
  }
  function renderScanList(data) {
    clear(scanBox);
    if (!data || !data.items || !data.items.length) {
      scanBox.append(emptyState('暂无扫描结果，点击右上角「扫描网络」搜索附近 2.4 GHz Wi-Fi'));
      return;
    }
    const list = h('div', { class: 'list' });
    for (const it of data.items) {
      const sec = authModeToSec(it.authMode);
      const item = h('div', { class: 'list-item net-item' },
        h('div', { class: 'grow' },
          h('div', { class: 'row', style: 'gap:6px' },
            h('span', { class: 'name' }, it.ssid || '（隐藏网络）'),
            badge(sec === 'unknown' ? '未知加密' : sec.toUpperCase(), sec === 'unknown' ? 'warn' : ''),
            it.current ? badge('当前连接', 'ok') : null),
          h('div', { class: 'small muted', style: 'margin-top:3px' },
            h('span', { class: 'row', style: 'gap:8px;display:inline-flex' },
              signalBar(it.rssiDbm),
              h('span', { class: 'mono' }, `${it.rssiDbm} dBm`),
              `· 信道 ${it.channel}`))),
        h('button', { type: 'button', class: 'sm', disabled: sec === 'unknown', onClick: () => {
          if (!it.ssid) { toast('隐藏网络请在上方手动输入 SSID', 'warn'); return; }
          ssidInput.value = it.ssid; secSel.value = sec; hiddenChk.checked = !!it.hidden;
          syncForm(); clear(connectMsg);
          ssidInput.focus();
        } }, '填入表单'));
      list.append(item);
    }
    scanBox.append(list);
  }

  formWrap.append(h('div', { class: 'card' },
    cardHead('连接 / 换网试连', null, '换网会中断现有穿透连接；试连成功前不会覆盖已保存网络'),
    h('div', { class: 'form-grid' },
      h('div', null, h('label', null, 'Wi-Fi 名称'), ssidInput),
      h('div', null, h('label', null, '安全类型'), secSel),
      h('div', { class: 'full' }, h('label', null, '密码'), h('div', { class: 'pw-wrap' }, passInput, showPwBtn)),
      h('div', { class: 'full' },
        h('label', { class: 'check' }, reuseChk, '沿用已保存密码（仅相同 SSID 与安全类型）'),
        h('label', { class: 'check', style: 'margin-left:16px' }, hiddenChk, '隐藏网络'))),
    connectMsg,
    h('div', { class: 'actions' },
      h('button', { class: 'primary', onClick: async () => {
        clear(connectMsg);
        const ssid = ssidInput.value;
        const security = secSel.value;
        if (!ssid) { connectMsg.append(warnBanner('请填写 Wi-Fi 名称')); return; }
        const body = { ssid, security, hidden: hiddenChk.checked };
        if (reuseChk.checked) body.reusePassword = true;
        else if (security !== 'open') body.password = passInput.value;
        if (security !== 'open' && !reuseChk.checked && (passInput.value.length < 8 || passInput.value.length > 63)) {
          connectMsg.append(warnBanner('密码需为 8～63 个可打印 ASCII 字符')); return;
        }
        const rev = statusRev;
        const r = await api('POST', '/wifi/connect', { body, csrf: true, ifMatch: rev });
        passInput.value = '';
        if (!r.ok) { connectMsg.append(errorBox(r)); return; }
        const phaseEl = h('div', { class: 'banner warn' }, '正在提交试连…');
        connectMsg.append(phaseEl);
        const job = await pollJob(r.data.jobId, { timeout: 45000, onUpdate: (j) => { phaseEl.textContent = `试连阶段：${j.phase}（${j.state}）`; } });
        clear(connectMsg);
        if (!job) { connectMsg.append(errorBox({ error: { message: '试连结果等待超时' } })); return; }
        if (job.state === 'succeeded' && job.result) {
          if (job.result.ok) {
            connectMsg.append(h('div', { class: 'banner ok' }, `已连接并保存：${job.result.ip || ''}（新管理地址 ${job.result.managementUrl || ''}，热点将在 ${job.result.apClosesInSec ?? 60} 秒后关闭）`));
          } else {
            connectMsg.append(h('div', { class: 'banner bad' }, `试连失败：${job.result.code || 'ERROR'}（原网络已恢复，已保存配置未改变）`));
          }
        } else if (job.state === 'canceled') {
          connectMsg.append(warnBanner('试连已取消'));
        } else {
          connectMsg.append(errorBox(job.error ? { error: job.error } : null));
        }
        renderStatus();
      } }, '连接并保存'))));

  const scanCard = h('div', { class: 'card' },
    cardHead('选择附近网络', scanBtn, '扫描与 Wi-Fi 分析共用缓存（30 秒最小间隔）'),
    scanBox);

  wrap.append(
    pageHead('Wi-Fi 连接', '查看无线连接详情、执行换网试连或从附近热点快速填入'),
    h('div', { class: 'grid-split' }, statusBox, formWrap),
    scanCard);

  await renderStatus();
  ctx.every(3000, renderStatus);
  const cached = await api('GET', '/wifi/scan');
  renderScanList(cached.ok ? cached.data : null);
}

/* ------------------------------------------------------------------------- */
/* Wi-Fi hotspot                                                             */
/* ------------------------------------------------------------------------- */

export async function wifiHotspot(ctx) {
  const wrap = h('div');
  const body = h('div');
  ctx.root.append(wrap);

  const render = async () => {
    const r = await api('GET', '/wifi');
    clear(body);
    if (!r.ok) { body.append(errorBox(r)); return; }
    const w = r.data;
    const active = w.apState && w.apState !== 'off';
    const setupUrl = w.apIp ? `https://${w.apIp}/setup` : '';

    body.append(
      h('div', { class: 'stat-grid' },
        statCard('热点状态', w.apState || 'off', {
          tone: active ? 'info' : '',
          badgeEl: badge(active ? '运行中' : '已关闭', active ? 'info' : ''),
          sub: w.apSsid ? `SSID：${w.apSsid}` : '未广播热点',
        }),
        statCard('配网窗口', active ? (w.apExpiresInSec ? `${w.apExpiresInSec} 秒` : '已停止写入') : '未开启', {
          tone: active && w.apExpiresInSec ? 'ok' : '',
          sub: w.apClosesInSec !== null && w.apClosesInSec !== undefined ? `热点将在 ${w.apClosesInSec} 秒后自动关闭` : '开启后默认持续 15 分钟',
        }),
        statCard('STA 管理地址', w.ip || '未连接', {
          tone: w.staState === 'online' ? 'ok' : 'warn',
          badgeEl: badge(w.staState || '—', wifiStateTone(w.staState)),
          sub: w.staState === 'online' ? '可通过局域网管理，允许关闭热点' : '仅剩热点通道时禁止关闭热点',
        })),
      h('div', { class: 'card' },
        cardHead('配网热点控制', [
          h('button', { class: 'sm primary', onClick: async () => {
            const rr = await api('POST', '/wifi/ap', { body: { enabled: true }, csrf: true });
            if (!rr.ok) toast(errText(rr), 'bad'); else toast('配网热点窗口已开启（15 分钟）', 'ok');
            render();
          } }, '开启配网热点'),
          h('button', { class: 'sm danger-outline', disabled: !active, onClick: async () => {
            if (w.staState !== 'online') { toast('仅剩热点管理通道时不能关闭热点', 'bad'); return; }
            const rr = await api('POST', '/wifi/ap', { body: { enabled: false }, csrf: true });
            if (!rr.ok) toast(errText(rr), 'bad'); else toast('热点已关闭', 'ok');
            render();
          } }, '关闭热点'),
        ]),
        kvGrid([
          ['热点名称 (SSID)', mono(w.apSsid)],
          ['热点状态', badge(w.apState || 'off', active ? 'info' : '')],
          ['窗口剩余', active ? (w.apExpiresInSec ? `${w.apExpiresInSec} 秒` : '已停止写入') : '—'],
          ['关闭倒计时', w.apClosesInSec !== null && w.apClosesInSec !== undefined ? `${w.apClosesInSec} 秒后关闭` : '—'],
        ]),
        setupUrl ? h('div', { class: 'copy-box' },
          h('span', { class: 'small muted nowrap' }, '免登录配网地址'),
          h('code', null, setupUrl),
          h('button', { type: 'button', class: 'sm', onClick: async () => {
            const ok = await copyText(setupUrl);
            toast(ok ? '配网页地址已复制' : '复制失败', ok ? 'ok' : 'warn');
          } }, '复制')) : null,
        h('div', { class: 'banner', style: 'margin-top:12px;margin-bottom:0' }, '配网热点密码仅在设备串口启动提示中显示，不会在网页或日志中出现。请先连接设备热点，再打开上面的地址进行免登录配网。')));
  };

  wrap.append(pageHead('配网热点', '控制本地恢复热点并获取免登录配网入口'), body);
  await render();
  ctx.every(3000, render);
}

/* ------------------------------------------------------------------------- */
/* Tunnel server                                                             */
/* ------------------------------------------------------------------------- */

export async function tunnelServer(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  let loaded = null;
  let loadedRev = 0;
  let latestRev = 0;
  let status = null;

  const enChk = h('input', { type: 'checkbox' });
  const tokenIn = h('input', { type: 'password', maxlength: '43', autocomplete: 'off', placeholder: '粘贴 Go 管理端生成的设备令牌（43 个字符）' });
  const clearTokenChk = h('input', { type: 'checkbox' });
  const maxSessIn = h('input', { type: 'number', min: '1', max: String(ctx.status?.capabilities?.maxSessions || 4), value: '4' });
  const extraIn = h('textarea', { placeholder: '额外授权跨网段内网目标，每行一个私网 CIDR（最多 4 段；同网段默认允许）' });
  const msgBox = h('div');
  const statusBox = h('div');
  const testBox = h('div');

  tokenIn.addEventListener('input', () => {
    if (tokenIn.value.trim() && !(loaded && loaded.tokenSet) && !clearTokenChk.checked) enChk.checked = true;
  });

  function formData() {
    const newToken = tokenIn.value.trim();
    const firstBind = !!(newToken && !(loaded && loaded.tokenSet));
    const body = {
      enabled: clearTokenChk.checked ? false : (firstBind ? true : enChk.checked),
      maxSessions: parseInt(maxSessIn.value, 10) || 1,
      extraTargetCidrs: extraIn.value.split('\n').map(s => s.trim()).filter(Boolean),
    };
    if (newToken) body.deviceToken = newToken;
    else if (clearTokenChk.checked) body.deviceToken = null;
    return body;
  }

  function loadForm(data) {
    loaded = JSON.parse(JSON.stringify(data || {}));
    enChk.checked = !!data.enabled;
    maxSessIn.value = data.maxSessions || (ctx.status?.capabilities?.maxSessions || 4);
    extraIn.value = (data.extraTargetCidrs || []).join('\n');
    tokenIn.value = '';
    clearTokenChk.checked = false;
  }

  function connectionStateText() {
    if (!status) return '未知';
    if (status.lastCode === 'AUTH_FAILED') return '认证失败';
    if (status.state === 'online' || status.state === 'syncing') return '已连接';
    if (status.state === 'disabled') return '未启用';
    return status.state;
  }

  const renderStatus = async () => {
    const [sr, st] = await Promise.all([api('GET', '/tunnel/server'), api('GET', '/tunnel/status')]);
    if (!sr.ok) { clear(statusBox); statusBox.append(errorBox(sr)); return; }
    latestRev = sr.revision;
    if (!loaded) { loadForm(sr.data); loadedRev = sr.revision; }
    else { loaded = sr.data; }
    status = st.ok ? st.data : null;
    hostVal.textContent = `${sr.data.host}:${sr.data.port}`;
    tlsVal.textContent = sr.data.tlsServerName;
    deviceIdVal.textContent = sr.data.deviceId || '待生成';
    clear(statusBox);
    const saved = !!(sr.data && sr.data.tokenSet);
    const stateText = connectionStateText();
    const stateTone = stateText === '已连接' ? 'ok' : (stateText === '认证失败' ? 'bad' : (stateText === '已保存' ? '' : 'warn'));
    const lim = status && status.effectiveLimits;
    statusBox.append(h('div', { class: 'card' },
      cardHead(h('span', { class: 'card-head-title' }, h('h2', null, '隧道状态')), [
        badge(saved ? '已保存令牌' : '未保存令牌', saved ? 'ok' : 'warn'),
        badge(stateText, stateTone),
      ]),
      kvList([
        ['接入地址', mono(`${sr.data.host}:${sr.data.port}`)],
        ['TLS 证书校验名', mono(sr.data.tlsServerName)],
        ['设备 ID（只读）', sr.data.deviceId ? mono(sr.data.deviceId) : '待生成'],
        ['最近错误', status && status.lastCode ? mono(status.lastCode) : '—'],
        ['最近连接时间', status ? fmtTime(status.lastConnectedAt) : '—'],
        ['心跳 RTT', status && status.heartbeatRttMs !== null && status.heartbeatRttMs !== undefined ? mono(`${status.heartbeatRttMs} ms`) : '—'],
        ['有效规则', status ? `${status.activeRules} 条` : '—'],
        ['活动 / 待配对会话', status ? mono(`${status.activeSessions} / ${status.pendingSessions}`) : '—'],
        ['协商上限', lim ? `规则 ${lim.maxRules} · 会话 ${lim.maxSessions} · 并发 ${lim.maxPending} · 限速 ${lim.bandwidthKbps || '不限'} · 队列 ${lim.maxQueued}/${lim.queueTimeoutMs}ms` : '尚未认证'],
      ]),
      h('div', { class: 'actions' },
        h('button', { class: 'sm', onClick: async () => {
          const online = status && (status.state === 'online' || status.state === 'syncing');
          if (online) {
            const active = status.activeSessions || 0;
            const pending = status.pendingSessions || 0;
            const msg = (active + pending) > 0
              ? `当前穿透在线（活动会话 ${active}，待配对 ${pending}）。手动重连会中断全部会话并立即重新拨号，是否继续？`
              : '当前穿透控制连接将断开并立即重新拨号，是否继续？';
            if (!window.confirm(msg)) return;
          }
          const r = await api('POST', '/tunnel/reconnect', { body: {}, csrf: true });
          if (!r.ok) toast(errText(r), 'bad');
          else toast((r.data && r.data.message) || '已请求重连', r.data && r.data.triggered === false ? 'warn' : 'ok');
          renderStatus();
        } }, '重连'),
        status && status.networkReviewRequired ? h('button', { class: 'sm primary', onClick: async () => {
          const rev = latestRev;
          const c = await confirmOrToast('tunnel_confirm_network', '确认当前网络、目标无误并恢复穿透？未复核前设备不会转发任何外部请求。');
          if (!c) return;
          const r = await api('POST', '/tunnel/confirm-network', { body: {}, csrf: true, ifMatch: rev, confirm: c.token });
          if (!r.ok) toast(errText(r), 'bad'); else toast('已绑定当前网络并恢复穿透', 'ok');
          renderStatus();
        } }, '复核当前网络') : null),
      status && status.networkReviewRequired ? h('div', { class: 'banner warn', style: 'margin-top:0' }, '网络档案或网段已变化，穿透已暂停。请核对当前网络与目标后点击「复核当前网络」。') : null));
  };

  async function testServer() {
    clear(testBox);
    const body = formData();
    delete body.enabled;
    testBox.append(h('div', { class: 'card' },
      cardHead('连接测试'),
      h('div', { class: 'banner warn', style: 'margin:0' }, '正在测试 DNS / TCP / TLS / PROBE 鉴权…')));
    const r = await api('POST', '/tunnel/server/test', { body, csrf: true });
    clear(testBox);
    if (!r.ok) { testBox.append(h('div', { class: 'card' }, cardHead('连接测试'), errorBox(r))); return; }
    const d = r.data || {};
    const steps = d.steps || {};
    testBox.append(h('div', { class: 'card' },
      cardHead(d.ok ? '测试通过' : '测试失败', badge(d.ok ? '未保存，不建立常驻连接' : (d.code || 'UNKNOWN'), d.ok ? 'ok' : 'bad')),
      h('div', { class: 'banner ' + (d.ok ? 'ok' : 'bad'), style: 'margin-top:0' }, d.ok ? '服务器可达且鉴权通过。' : `探测失败：${d.code || 'UNKNOWN'}`),
      kvGrid([
        ['DNS', steps.dnsMs !== undefined ? mono(`${steps.dnsMs} ms`) : '—'],
        ['TCP', steps.tcpMs !== undefined ? mono(`${steps.tcpMs} ms`) : '—'],
        ['TLS', steps.tlsMs !== undefined ? mono(`${steps.tlsMs} ms`) : '—'],
        ['鉴权', steps.authMs !== undefined ? mono(`${steps.authMs} ms`) : '—'],
        ['总耗时', steps.totalMs !== undefined ? mono(`${steps.totalMs} ms`) : '—'],
      ]),
      d.limits ? h('div', { class: 'sub-panel' },
        h('div', { class: 'sub-panel-title' }, '节点返回配额'),
        kvList([
          ['规则 / 会话 / 并发', mono(`${d.limits.maxRules} / ${d.limits.maxSessions} / ${d.limits.maxPending}`)],
          ['限速 / 队列', `${d.limits.bandwidthKbps || '不限'} kbps · 排队 ${d.limits.maxQueued} · 超时 ${d.limits.queueTimeoutMs} ms`],
        ])) : null));
  }

  const hostVal = h('div', { class: 'mono' }, 'link.pubapp.dev:7443');
  const tlsVal = h('div', { class: 'mono' }, 'link.pubapp.dev');
  const deviceIdVal = h('div', { class: 'mono' }, '待生成');

  const formCard = h('div', { class: 'card' },
    cardHead('设备接入', null, '接入地址与 TLS 证书校验名固定，只需填写 Go 管理端生成的一次性设备令牌'),
    h('div', { class: 'switch-row' },
      h('label', { class: 'check' }, enChk, '启用内网穿透（总开关）'),
      h('span', { class: 'small muted' }, '关闭后将断开控制连接并停用转发')),
    h('div', { class: 'form-grid' },
      h('div', { class: 'form-section' }, '固定接入参数（只读）'),
      h('div', null, h('label', null, '接入地址'), hostVal),
      h('div', null, h('label', null, 'TLS 证书校验名 / SNI'), tlsVal),
      h('div', null, h('label', null, '设备 ID（自动生成）'), deviceIdVal),
      h('div', { class: 'full' }, h('label', null, '设备令牌（只写，已保存时留空沿用）'), tokenIn),
      h('div', { class: 'full' }, h('label', { class: 'check', style: 'margin-top:4px' }, clearTokenChk, '清除已保存令牌（同时停用穿透）')),
      h('details', { class: 'full', style: 'margin-top:10px' },
        h('summary', null, '高级选项（并发与跨网段目标）'),
        h('div', { class: 'form-grid', style: 'margin-top:10px' },
          h('div', null, h('label', null, '最大并发会话'), maxSessIn),
          h('div', { class: 'full' }, h('label', null, '额外授权跨网段目标网段'), extraIn)))),
    msgBox,
    h('div', { class: 'actions' },
      h('button', { class: 'primary', onClick: async () => {
        clear(msgBox);
        const body = formData();
        if (!body.deviceToken && !(loaded && loaded.tokenSet) && !clearTokenChk.checked) {
          msgBox.append(warnBanner('请先粘贴设备令牌'));
          return;
        }
        const rev = loadedRev;
        const r = await api('PUT', '/tunnel/server', { body, csrf: true, ifMatch: rev });
        if (!r.ok) { msgBox.append(errorBox(r)); return; }
        tokenIn.value = '';
        msgBox.append(h('div', { class: 'banner ok' }, r.data && r.data.enabled ? '已保存并开始连接。' : '服务器配置已保存。'));
        loadForm(r.data);
        loadedRev = r.revision;
        latestRev = r.revision;
        ctx.refreshChrome();
        renderStatus();
      } }, '保存并连接'),
      h('button', { onClick: testServer }, '测试连接'),
      h('button', { class: 'ghost', onClick: async () => { const r = await api('GET', '/tunnel/server'); if (r.ok) { loadForm(r.data); loadedRev = r.revision; clear(msgBox); clear(testBox); } } }, '取消修改')));

  const sideCol = h('div', { class: 'list', style: 'gap:14px' }, statusBox, testBox);
  wrap.append(
    pageHead('设备接入', '在 Go 管理端添加设备并复制一次性令牌，粘贴后保存即可绑定并上线'),
    h('div', { class: 'grid-split' }, formCard, sideCol));

  await renderStatus();
  ctx.every(3000, renderStatus);
}

/* ------------------------------------------------------------------------- */
/* Tunnel rules                                                              */
/* ------------------------------------------------------------------------- */

function ruleForm(rule, isNew, maxSessionsLimit) {
  const limit = Math.max(1, parseInt(maxSessionsLimit, 10) || 1);
  const r = rule || { serviceType: 'tcp', enabled: false, subdomain: '', maxSessions: null, connectTimeoutMs: 5000, idleTimeoutSec: 300, bandwidthKbps: 0 };
  const nameIn = h('input', { type: 'text', value: r.name || '', maxlength: '48', placeholder: '留空自动生成' });
  const typeSel = h('select', null, [['tcp', '通用 TCP 转接'], ['http', 'HTTP 回源'], ['https', 'HTTPS 回源']].map(([v, l]) => h('option', { value: v, selected: r.serviceType === v }, l)));
  const targetHostIn = h('input', { type: 'text', value: r.targetHost || '', placeholder: '192.168.1.20 或 nas.home.example', maxlength: '253' });
  const targetPortIn = h('input', { type: 'number', min: '1', max: '65535', value: String(r.targetPort || (r.serviceType === 'http' ? '80' : (r.serviceType === 'https' ? '443' : ''))) });
  const subIn = h('input', { type: 'text', value: r.subdomain || '', maxlength: '63', placeholder: '例如 nas（留空自动分配）', class: 'mono' });
  const previewBox = h('div', { class: 'small muted mono' });
  const tlsNameIn = h('input', { type: 'text', value: r.tlsName || '', maxlength: '253', placeholder: '留空默认使用内网目标主机名' });
  const maxSessIn = h('input', {
    type: 'number', min: '1', max: String(limit),
    value: isNew ? '' : (r.maxSessions != null ? String(r.maxSessions) : ''),
    placeholder: `留空自动（1～${limit}）`,
  });
  const connectIn = h('input', { type: 'number', min: '500', max: '8000', value: String(r.connectTimeoutMs || 5000) });
  const idleIn = h('input', { type: 'number', min: '30', max: '86400', value: String(r.idleTimeoutSec || (r.serviceType === 'http' || r.serviceType === 'https' ? 60 : 300)) });
  const bwIn = h('input', { type: 'number', min: '0', max: '100000', value: String(r.bandwidthKbps || 0) });
  const enChk = h('input', { type: 'checkbox', checked: !!r.enabled });
  const errBox = h('div');
  let lastType = r.serviceType || 'tcp';
  function normSub() { return subIn.value.trim().toLowerCase(); }
  function updatePreview() {
    const sub = normSub();
    previewBox.textContent = sub ? `https://${sub}.link.pubapp.dev` : 'https://<自动分配>.link.pubapp.dev';
  }
  subIn.addEventListener('input', updatePreview);
  updatePreview();
  function applyPreset(type) {
    if (lastType === type) return;
    const wasDefault = (targetPortIn.value === '' || (lastType === 'http' && targetPortIn.value === '80') || (lastType === 'https' && targetPortIn.value === '443'));
    if (type === 'http' && wasDefault) targetPortIn.value = '80';
    if (type === 'https' && wasDefault) targetPortIn.value = '443';
    if ((type === 'http' || type === 'https') && (!idleIn.value || idleIn.value === '300')) idleIn.value = '60';
    lastType = type;
  }
  typeSel.addEventListener('change', () => { applyPreset(typeSel.value); });
  const tlsRow = h('div', null, h('label', null, '证书校验名（HTTPS 回源）'), tlsNameIn);
  function syncTlsRow() { tlsRow.classList.toggle('hide', typeSel.value !== 'https'); }
  typeSel.addEventListener('change', syncTlsRow); syncTlsRow();
  const selfMgmtBtn = h('button', { type: 'button', class: 'sm', onClick: () => {
    typeSel.value = 'http';
    targetHostIn.value = '127.0.0.1';
    targetPortIn.value = '8080';
    if (!idleIn.value || idleIn.value === '300') idleIn.value = '60';
    lastType = 'http';
    syncTlsRow();
  } }, '填入本机管理后台（HTTP 8080）');
  const content = h('div', null,
    h('div', { class: 'form-grid' },
      h('div', { class: 'form-section' }, '基本信息'),
      h('div', null, h('label', null, '规则 ID'), h('div', { class: 'mono muted' }, isNew ? '保存后自动生成' : rule.id)),
      h('div', null, h('label', null, '名称'), nameIn),
      h('div', null, h('label', null, '服务类型'), typeSel),
      h('div', null, h('label', null, '启用状态'), h('label', { class: 'check' }, enChk, '保存并启用（同步成功后发布地址）')),
      h('div', { class: 'form-section' }, '内网目标与访问地址'),
      h('div', null, h('label', null, '内网目标主机'), targetHostIn),
      h('div', null, h('label', null, '内网目标端口'), targetPortIn),
      h('div', { class: 'full' },
        h('div', { class: 'row', style: 'gap:6px; align-items:center; flex-wrap:wrap' },
          selfMgmtBtn,
          h('span', { class: 'small muted' }, '内网服务支持明文 HTTP 时优先选择 HTTP 回源，避免二次 TLS；本机管理后台使用 127.0.0.1:8080'))),
      h('div', { class: 'full' },
        h('label', null, '子域名前缀'),
        h('div', { class: 'row', style: 'gap:6px; align-items:center' },
          h('span', { class: 'mono muted' }, 'https://'), subIn, h('span', { class: 'mono muted' }, '.link.pubapp.dev')),
        previewBox,
        h('div', { class: 'small muted' }, '1～63 位小写字母、数字或连字符，首尾必须为字母或数字；留空由 Go 自动分配并在首次发布后固定。')),
      tlsRow),
    h('details', { style: 'margin-top:10px' },
      h('summary', null, '高级选项（并发、超时与限速）'),
      h('div', { class: 'form-grid', style: 'margin-top:10px' },
        h('div', null, h('label', null, `单规则最大并发（当前上限 ${limit}）`), maxSessIn),
        h('div', null, h('label', null, '连接超时 (ms)'), connectIn),
        h('div', null, h('label', null, '空闲超时 (秒)'), idleIn),
        h('div', null, h('label', null, '限速 (kbps，0=不限)'), bwIn))),
    h('div', { class: 'small muted', style: 'margin-top:10px' }, 'HTTP 回源由节点读取内容；HTTPS 回源由节点通过隧道校验内网证书链与名称；三种类型对外都使用同一 HTTPS 地址与 443 端口。内网服务提供明文 HTTP 时优先选 HTTP 回源，避免不必要的二次 TLS。启用规则即取消来源 IP/CIDR 限制（旧版本迁移规则的“原来源限制将取消”），请确认内网目标自身有登录与权限控制。'),
    errBox);
  function collect() {
    const body = {
      name: nameIn.value.trim(),
      serviceType: typeSel.value,
      targetHost: targetHostIn.value.trim(),
      targetPort: parseInt(targetPortIn.value, 10) || 0,
      subdomain: normSub(),
      enabled: enChk.checked,
      connectTimeoutMs: parseInt(connectIn.value, 10) || 5000,
      idleTimeoutSec: parseInt(idleIn.value, 10) || 60,
      bandwidthKbps: parseInt(bwIn.value, 10) || 0,
    };
    const maxSessRaw = maxSessIn.value.trim();
    if (maxSessRaw !== '') {
      body.maxSessions = parseInt(maxSessRaw, 10);
    }
    if (!isNew) body.id = rule.id;
    if (typeSel.value === 'https' && tlsNameIn.value.trim()) body.tlsName = tlsNameIn.value.trim();
    return body;
  }
  return { content, collect, errBox, typeSel, targetHostIn, targetPortIn, connectIn, idIn: subIn, enChk, maxSessionsLimit: limit };
}

export async function tunnelRules(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const listBox = h('div', { class: 'entity-list' });
  const pageBox = h('div', { class: 'pager' });
  let cursor = null;
  let nextCursor = null;
  let listRev = 0;
  let maxSessionsLimit = 1;

  async function refreshMaxSessionsLimit() {
    const sr = await api('GET', '/tunnel/server');
    if (sr.ok && sr.data) {
      const cfgMax = parseInt(sr.data.maxSessions, 10);
      const boardMax = parseInt(sr.data.boardMaxSessions, 10);
      if (Number.isInteger(cfgMax) && cfgMax >= 1 && Number.isInteger(boardMax) && boardMax >= 1) {
        maxSessionsLimit = Math.min(cfgMax, boardMax);
      } else if (Number.isInteger(cfgMax) && cfgMax >= 1) {
        maxSessionsLimit = cfgMax;
      } else if (Number.isInteger(boardMax) && boardMax >= 1) {
        maxSessionsLimit = boardMax;
      }
    }
  }

  function accessUrl(rule) {
    if (rule.httpsAddress) return rule.httpsAddress;
    if (rule.publicHost) return `https://${rule.publicHost}`;
    return '';
  }
  function ruleCodeHint(code) {
    if (code === 'DOMAIN_IN_USE') return '该子域名已被占用，请换一个';
    if (code === 'DOMAIN_INVALID') return '子域名前缀格式无效';
    if (code === 'DOMAIN_ALLOC_FAILED') return '子域名分配失败，请重试';
    if (code === 'QUOTA_EXCEEDED') return '规则并发或数量超出配额';
    return '';
  }

  async function load() {
    const qs = new URLSearchParams();
    if (cursor) qs.set('cursor', cursor);
    qs.set('limit', '20');
    const r = await api('GET', '/tunnel/rules?' + qs.toString());
    clear(listBox); clear(pageBox);
    if (!r.ok) { listBox.append(errorBox(r)); return; }
    listRev = r.revision;
    const items = (r.data && r.data.items) || [];
    nextCursor = r.data ? r.data.nextCursor : null;
    if (!items.length) {
      listBox.append(emptyState('暂无映射规则，点击右上角「新增规则」创建第一条域名接入规则'));
    }
    for (const rule of items) {
      const url = accessUrl(rule);
      const published = rule.syncState === 'active' && !!url;
      const btns = [];
      if (published) {
        btns.push(h('button', { class: 'sm primary', onClick: async () => {
          const ok = await copyText(url);
          toast(ok ? `已复制：${url}` : '复制失败', ok ? 'ok' : 'warn');
        } }, '复制地址'));
      }
      btns.push(h('button', { class: 'sm', onClick: () => editRule(rule, false) }, '编辑'));
      btns.push(h('button', { class: 'sm', onClick: async () => {
        const r2 = await api('POST', `/tunnel/rules/${encodeURIComponent(rule.id)}/test`, { body: {}, csrf: true });
        if (!r2.ok) { toast(errText(r2), 'bad'); return; }
        toast(`${r2.data.ok ? '目标可连接，尚未验证网站或证书' : '目标不可连接'}（${r2.data.code}，${r2.data.durationMs} ms）`, r2.data.ok ? 'ok' : 'warn');
        load();
      } }, '测试目标'));
      if (rule.syncState === 'rejected' || rule.syncState === 'offline' || rule.syncState === 'paused') {
        btns.push(h('button', { class: 'sm', onClick: async () => {
          const r2 = await api('POST', `/tunnel/rules/${encodeURIComponent(rule.id)}/retry`, { body: {}, csrf: true });
          if (!r2.ok) toast(errText(r2), 'bad'); else toast('已申请重试该规则', 'ok');
          load();
        } }, '重试'));
      }
      btns.push(h('button', { class: 'sm ' + (rule.enabled ? '' : 'primary'), onClick: async () => {
        const rev = listRev;
        const r2 = await api('POST', `/tunnel/rules/${encodeURIComponent(rule.id)}/${rule.enabled ? 'disable' : 'enable'}`, { body: {}, csrf: true, ifMatch: rev });
        if (!r2.ok) { toast(errText(r2), 'bad'); return; }
        toast(rule.enabled ? '规则已停用，旧会话已关闭' : '规则已启用', 'ok');
        load();
      } }, rule.enabled ? '停用' : '启用'));
      btns.push(h('button', { class: 'sm danger-outline', onClick: async () => {
        const rev = listRev;
        const r2 = await api('DELETE', `/tunnel/rules/${encodeURIComponent(rule.id)}`, { csrf: true, ifMatch: rev });
        if (!r2.ok) { toast(errText(r2), 'bad'); return; }
        toast('规则已删除，本地会话已关闭', 'ok');
        load();
      } }, '删除'));

      const stateLabel = published ? badge('已发布', 'ok')
        : (!rule.enabled ? badge('已停用', '')
          : (rule.syncState === 'rejected' ? badge('已拒绝', 'bad') : badge('待同步', 'warn')));
      const cardEl = h('div', { class: 'entity-card' },
        h('div', { class: 'entity-head' },
          h('div', { class: 'entity-title' },
            h('span', null, rule.name || rule.id),
            h('span', { class: 'chip' }, rule.id),
            badge((rule.serviceType || 'tcp').toUpperCase(), 'info'),
            rule.enabled ? syncBadge(rule.syncState) : badge('已停用', ''),
            stateLabel),
          h('div', { class: 'row', style: 'gap:6px' }, btns)),
        h('div', { class: 'route-flow' },
          h('span', { class: 'small muted' }, '访问地址'),
          h('span', { class: 'mono' }, published ? url : (rule.subdomain ? `https://${rule.subdomain}.link.pubapp.dev（待同步）` : '待 Go 分配地址')),
          h('span', { class: 'route-arrow' }, '→'),
          h('span', { class: 'small muted' }, '内网目标'),
          h('span', { class: 'mono' }, `${rule.targetHost}:${rule.targetPort}`)),
        h('div', { class: 'entity-meta' },
          h('div', { class: 'meta-pair' },
            h('div', { class: 'meta-k' }, '子域名前缀'),
            h('div', { class: 'meta-v mono' }, rule.subdomain || '自动分配')),
          h('div', { class: 'meta-pair' },
            h('div', { class: 'meta-k' }, '并发 / 超时 / 限速'),
            h('div', { class: 'meta-v mono' }, `并发 ${rule.maxSessions} · 连接 ${rule.connectTimeoutMs}ms · 空闲 ${rule.idleTimeoutSec}s · ${rule.bandwidthKbps ? rule.bandwidthKbps + ' kbps' : '不限速'}`)),
          h('div', { class: 'meta-pair' },
            h('div', { class: 'meta-k' }, '目标探测'),
            h('div', { class: 'meta-v' }, `${rule.targetState}${rule.targetCheckedAt ? ' · ' + fmtTime(rule.targetCheckedAt) : ''}`)),
          rule.lastCode ? h('div', { class: 'meta-pair' },
            h('div', { class: 'meta-k' }, '最近结果'),
            h('div', { class: 'meta-v mono', style: 'color:var(--bad)' },
              rule.lastCode + (ruleCodeHint(rule.lastCode) ? ' · ' + ruleCodeHint(rule.lastCode) : ''))) : null));
      listBox.append(cardEl);
    }
    if (cursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = null; load(); } }, '回到第一页'));
    if (nextCursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = nextCursor; load(); } }, '下一页'));
  }

  async function editRule(rule, isNew) {
    await refreshMaxSessionsLimit();
    const f = ruleForm(rule, isNew, maxSessionsLimit);
    const modalRev = listRev;
    const saveBtn = h('button', { class: 'primary', onClick: async () => {
      clear(f.errBox);
      const body = f.collect();
      const sub = (body.subdomain || '').trim();
      if (sub && !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(sub)) {
        f.errBox.append(warnBanner('子域名前缀需为 1～63 位小写字母、数字或连字符，且首尾为字母或数字')); return;
      }
      if (!body.targetHost) { f.errBox.append(warnBanner('请填写内网目标主机')); return; }
      if (!Number.isInteger(body.targetPort) || body.targetPort < 1 || body.targetPort > 65535) {
        f.errBox.append(warnBanner('内网目标端口需为 1～65535')); return;
      }
      if (body.maxSessions !== undefined &&
          (!Number.isInteger(body.maxSessions) || body.maxSessions < 1 || body.maxSessions > f.maxSessionsLimit)) {
        f.errBox.append(warnBanner(`单规则最大并发需为 1～${f.maxSessionsLimit}（受当前设备配置与板卡上限限制）`)); return;
      }
      const rev = modalRev;
      const r = isNew
        ? await api('POST', '/tunnel/rules', { body, csrf: true, ifMatch: rev })
        : await api('PUT', `/tunnel/rules/${encodeURIComponent(rule.id)}`, { body, csrf: true, ifMatch: rev });
      if (!r.ok) {
        f.errBox.append(errorBox(r));
        if (r.status === 412) f.errBox.append(h('div', { class: 'small muted' }, '请关闭后刷新页面重新加载最新配置。'));
        return;
      }
      closeAllModals();
      toast(isNew ? '规则已创建，等待同步后发布地址' : '规则已保存，等待同步', 'ok');
      load();
    } }, isNew ? '创建规则' : '保存规则');
    const testBtn = h('button', { onClick: async () => {
      clear(f.errBox);
      if (!isNew) {
        const r = await api('POST', `/tunnel/rules/${encodeURIComponent(rule.id)}/test`, { body: {}, csrf: true });
        if (!r.ok) f.errBox.append(errorBox(r));
        else f.errBox.append(h('div', { class: 'banner ' + (r.data.ok ? 'ok' : 'warn') }, `${r.data.message}（${r.data.code}，${r.data.durationMs} ms）`));
      } else {
        f.errBox.append(warnBanner('新规则请先创建保存后再测试目标。'));
      }
    } }, '测试目标');
    openModal({ title: isNew ? '新增映射规则' : '编辑映射规则', wide: true, content: f.content,
      actions: [{ label: '取消' }, { label: '', ref: (btn) => { btn.replaceWith(testBtn); } }, { label: '', ref: (btn) => { btn.replaceWith(saveBtn); } }] });
  }

  wrap.append(
    pageHead('映射规则', '每条规则使用独立的 https://xxx.link.pubapp.dev 地址（443 端口）；同步成功后显示「已发布」',
      h('button', { class: 'primary', onClick: () => editRule(null, true) }, '新增规则')),
    listBox,
    pageBox);
  await load();
  ctx.every(5000, load);
}

/* ------------------------------------------------------------------------- */
/* Tunnel sessions & stats                                                   */
/* ------------------------------------------------------------------------- */

export async function tunnelSessions(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const filterIn = h('input', { type: 'text', placeholder: '输入规则 ID 筛选' });
  let cursor = null, nextCursor = null;
  const kpiBox = h('div');
  const detailBox = h('div');
  const rulesStatsBox = h('div');
  const listBox = h('div');
  const pageBox = h('div', { class: 'pager' });

  async function load() {
    const qs = new URLSearchParams({ limit: '20' });
    if (filterIn.value.trim()) qs.set('ruleId', filterIn.value.trim());
    if (cursor) qs.set('cursor', cursor);
    const [st, stt, sess] = await Promise.all([
      api('GET', '/tunnel/status'), api('GET', '/tunnel/stats'),
      api('GET', '/tunnel/sessions?' + qs.toString()),
    ]);
    clear(kpiBox); clear(detailBox); clear(rulesStatsBox); clear(listBox); clear(pageBox);

    const s = st.ok ? st.data : null;
    const statsData = stt.ok ? stt.data : null;
    const t = (statsData && statsData.totals) || {};
    const ns = (statsData && statsData.nodeSample) || null;
    const ruleStats = (statsData && statsData.rules) || [];

    kpiBox.append(h('div', { class: 'stat-grid' },
      statCard('隧道控制状态', s ? s.state : '—', {
        tone: s ? tunnelStateTone(s.state) : '',
        badgeEl: s && s.heartbeatRttMs !== null && s.heartbeatRttMs !== undefined ? badge(`${s.heartbeatRttMs} ms`, 'info') : null,
        sub: s && s.lastCode ? `最近错误：${s.lastCode}` : (s ? `最近连接：${fmtTime(s.lastConnectedAt)}` : '—'),
      }),
      statCard('本机会话', s ? `${s.activeSessions} / ${s.pendingSessions}` : '—', {
        tone: s && s.activeSessions > 0 ? 'ok' : '',
        sub: '活动会话 / 待配对会话',
      }),
      statCard('实时速率 (ESP 视角)', `↑ ${fmtBytes(t.rateUpBps)}/s`, {
        tone: 'info',
        badgeEl: badge(`↓ ${fmtBytes(t.rateDownBps)}/s`, 'info'),
        sub: '上行 ESP→Go · 下行 Go→ESP',
      }),
      statCard('累计传输', `↑ ${fmtBytes(t.bytesUp)}`, {
        sub: `↓ ${fmtBytes(t.bytesDown)} · 连接 ${t.connections || 0} / 失败 ${t.failures || 0}`,
      })));

    const lim = s ? s.effectiveLimits : null;
    detailBox.append(h('div', { class: 'grid-2', style: 'margin-bottom:14px' },
      h('div', { class: 'card' },
        cardHead('协商上限与连接信息'),
        kvList([
          ['最近连接', fmtTime(s && s.lastConnectedAt)],
          ['心跳 RTT', s && s.heartbeatRttMs !== null && s.heartbeatRttMs !== undefined ? mono(`${s.heartbeatRttMs} ms`) : '—'],
          ['最近错误', mono(s && s.lastCode)],
          ['协商上限', lim ? `规则 ${lim.maxRules} · 会话 ${lim.maxSessions} · 并发 ${lim.maxPending} · 队列 ${lim.maxQueued} (${lim.queueTimeoutMs}ms)` : '尚未认证'],
        ])),
      h('div', { class: 'card' },
        cardHead('节点采样', ns ? badge(ns.stale ? `已过期 ${ns.ageSec}s` : `${ns.ageSec}s 前`, ns.stale ? 'warn' : 'ok') : badge('无数据', '')),
        ns ? kvList([
          ['排队 / 待配对 / 活动', mono(`${ns.queued} / ${ns.pending} / ${ns.active}`)],
          ['队列超时 / 配对超时', mono(`${ns.queueTimeouts} / ${ns.pairTimeouts}`)],
          ['配额丢弃 / ACL 拒绝', mono(`${ns.quotaDrops} / ${ns.aclDrops}`)],
        ]) : h('div', { class: 'small muted' }, '尚未收到中转节点推送的统计采样。'))));

    if (ruleStats.length) {
      rulesStatsBox.append(h('div', { class: 'card', style: 'margin-bottom:14px' },
        cardHead('按规则流量统计', h('span', { class: 'small muted' }, '上行 ESP→Go，下行 Go→ESP')),
        h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['规则', '连接', '失败', '上行', '下行', '当前速率', '最近错误'].map(x => h('th', null, x)))),
          h('tbody', null, ruleStats.map(r => h('tr', null,
            h('td', { class: 'mono' }, r.id),
            h('td', { class: 'num' }, r.connections),
            h('td', { class: 'num' }, r.failures),
            h('td', { class: 'mono' }, fmtBytes(r.bytesUp)),
            h('td', { class: 'mono' }, fmtBytes(r.bytesDown)),
            h('td', { class: 'mono small' }, `↑${fmtBytes(r.rateUpBps)}/s  ↓${fmtBytes(r.rateDownBps)}/s`),
            h('td', { class: 'mono small' }, r.lastError || '—'))))))));
    }

    if (!sess.ok) { listBox.append(errorBox(sess)); return; }
    const items = (sess.data && sess.data.items) || [];
    nextCursor = sess.data ? sess.data.nextCursor : null;
    if (!items.length) {
      listBox.append(emptyState('当前没有匹配的活动会话'));
    } else {
      listBox.append(h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['会话', '规则', '来源', '状态 / 阶段', '上行', '下行', '时长', '操作'].map(x => h('th', null, x)))),
        h('tbody', null, items.map(item => h('tr', null,
          h('td', { class: 'mono small' }, item.id),
          h('td', { class: 'mono' }, item.ruleId),
          h('td', { class: 'mono small' }, `${item.peerIp}:${item.peerPort}`),
          h('td', null, h('span', { class: 'row', style: 'gap:6px;display:inline-flex' }, badge(item.state, item.state === 'active' ? 'ok' : 'warn'), h('span', { class: 'small muted' }, item.phase))),
          h('td', { class: 'mono' }, fmtBytes(item.bytesUp)),
          h('td', { class: 'mono' }, fmtBytes(item.bytesDown)),
          h('td', { class: 'mono small' }, fmtDuration(item.durationMs)),
          h('td', null, h('button', { class: 'sm danger-outline', onClick: async () => {
            const r = await api('DELETE', `/tunnel/sessions/${encodeURIComponent(item.id)}`, { csrf: true });
            if (!r.ok) toast(errText(r), 'bad'); else toast('已断开指定会话', 'ok');
            load();
          } }, '断开'))))))));
    }
    if (cursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = null; load(); } }, '回到第一页'));
    if (nextCursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = nextCursor; load(); } }, '下一页'));
  }

  filterIn.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { cursor = null; load(); } });

  const sessCard = h('div', { class: 'card' },
    cardHead('活动会话'),
    h('div', { class: 'filter-bar' },
      h('div', { class: 'filter-field' }, h('label', null, '按规则 ID 筛选'), filterIn),
      h('div', { class: 'filter-actions' },
        h('button', { class: 'primary', onClick: () => { cursor = null; load(); } }, '筛选'),
        h('button', { onClick: () => { filterIn.value = ''; cursor = null; load(); } }, '重置'))),
    listBox,
    pageBox);

  wrap.append(
    pageHead('会话与流量', '实时监控隧道连接、每条规则流量统计与当前活动会话（每秒自动刷新）',
      h('button', { class: 'sm', onClick: load }, '立即刷新')),
    kpiBox, detailBox, rulesStatsBox, sessCard);
  await load();
  ctx.every(1000, load);
}

/* ------------------------------------------------------------------------- */
/* Tools: Wi-Fi analysis                                                     */
/* ------------------------------------------------------------------------- */

export async function toolsWifi(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const metaBox = h('div');
  const chBox = h('div');
  const listBox = h('div');
  let scanning = false;

  const scanBtn = h('button', { class: 'primary', onClick: async () => {
    if (scanning) return;
    scanning = true; scanBtn.disabled = true; scanBtn.textContent = '扫描中…';
    const r = await api('POST', '/wifi/scan', { body: { showHidden: true }, csrf: true });
    if (!r.ok) { toast(errText(r), 'bad'); }
    else {
      const job = await pollJob(r.data.jobId, { timeout: 12000 });
      if (!job) toast('扫描超时', 'bad');
      else if (job.state !== 'succeeded') toast('扫描失败，保留上次结果', 'warn');
    }
    scanning = false; scanBtn.disabled = false; scanBtn.textContent = '重新扫描';
    render();
  } }, '扫描网络');

  function authLabel(m) {
    const map = { open: '开放', wpa2_psk: 'WPA2', wpa3_psk: 'WPA3', wpa_wpa2_psk: 'WPA/WPA2', wpa2_wpa3_psk: 'WPA2/WPA3', wpa_psk: 'WPA', wep: 'WEP', wpa2_enterprise: 'WPA2-EAP', unknown: '未知' };
    return map[m] || m || '未知';
  }

  async function render() {
    const r = await api('GET', '/wifi/scan');
    clear(metaBox); clear(chBox); clear(listBox);
    if (!r.ok) { listBox.append(errorBox(r)); return; }
    const d = r.data || {};
    metaBox.append(h('div', { class: 'banner ' + (d.stale ? 'warn' : ''), style: 'margin-bottom:14px' },
      d.scannedAt
        ? `扫描时间：${fmtTime(d.scannedAt)}（${d.ageSec} 秒前${d.stale ? '，已过期' : ''}） · 发现 ${d.totalFound} 个，保留 ${(d.items || []).length} 条${d.truncated ? '（已截断到最强 40 条）' : ''}`
        : '尚未扫描。点击右上角「扫描网络」开始分析附近 2.4 GHz 热点。'));

    const chs = d.channels || [];
    if (chs.length) {
      const maxAp = Math.max(...chs.map(c => c.apCount), 1);
      const bars = h('div');
      for (const c of chs) {
        bars.append(h('div', { class: 'bar-row' },
          h('span', { class: 'mono' }, `信道 ${c.channel}${c.current ? ' ★' : ''}`),
          h('div', { class: 'bar' + (c.current ? ' cur' : '') }, h('i', { style: `width:${Math.round(c.apCount * 100 / maxAp)}%` })),
          h('span', { class: 'small muted mono' }, `${c.apCount} AP · ${c.maxRssiDbm} dBm`)));
      }
      chBox.append(h('div', { class: 'card', style: 'margin-bottom:14px' },
        cardHead('信道分布', null, '仅统计可见 AP 数量，不代表真实空口利用率；★ 表示当前连接信道'),
        bars));
    }

    const items = d.items || [];
    if (!items.length) {
      listBox.append(emptyState('暂无扫描结果'));
    } else {
      listBox.append(h('div', { class: 'card' },
        cardHead('热点明细', badge(`${items.length} 个热点`, 'info')),
        h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['SSID', 'BSSID', '信道', '信号', '安全', '操作'].map(x => h('th', null, x)))),
          h('tbody', null, items.map(it => h('tr', null,
            h('td', null, h('span', { class: 'row', style: 'gap:6px;display:inline-flex' },
              h('span', null, it.ssid || (it.hidden ? '（隐藏网络）' : '—')),
              it.current ? badge('当前', 'ok') : null)),
            h('td', { class: 'mono small' }, it.bssid),
            h('td', { class: 'mono' }, it.channel),
            h('td', null, rssiView(it.rssiDbm)),
            h('td', null, badge(authLabel(it.authMode), it.authMode === 'open' ? 'warn' : '')),
            h('td', null, h('button', { class: 'sm', onClick: () => {
              if (!it.ssid) { toast('隐藏网络请手动输入 SSID', 'warn'); return; }
              const sec = it.authMode === 'open' ? 'open' : it.authMode === 'wpa3_psk' ? 'wpa3' : 'wpa2';
              sessionStorage.setItem('yb_pick_wifi', JSON.stringify({ ssid: it.ssid, security: sec, hidden: !!it.hidden }));
              ctx.navigate('#/wifi/connection');
            } }, '选网')))))))));
    }
  }

  wrap.append(
    pageHead('Wi-Fi 分析', '与配网页共用扫描缓存；30 秒最小间隔；存在关联/转发/升级/低内存时拒绝扫描', scanBtn),
    metaBox, chBox, listBox);
  await render();
  ctx.every(4000, render);
}

/* ------------------------------------------------------------------------- */
/* Tools: Diagnostics                                                        */
/* ------------------------------------------------------------------------- */

export async function toolsDiagnostics(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const typeSel = h('select', null, [['tcp', 'TCP 连接'], ['ping', 'Ping (ICMP)'], ['dns', 'DNS A 记录'], ['http', 'HTTP/HTTPS GET'], ['tunnel', '穿透状态/心跳']].map(([v, l]) => h('option', { value: v }, l)));
  const fields = h('div', { class: 'form-grid' });
  const hostIn = h('input', { type: 'text', placeholder: '192.168.10.58 或 host.example', maxlength: '253' });
  const portIn = h('input', { type: 'number', min: '1', max: '65535', value: '8080' });
  const timeoutIn = h('input', { type: 'number', min: '500', max: '8000', value: '3000' });
  const countIn = h('input', { type: 'number', min: '1', max: '5', value: '4' });
  const urlIn = h('input', { type: 'text', placeholder: 'https://host/path（禁止凭据、查询串）', maxlength: '256' });
  const expectedIn = h('input', { type: 'number', min: '100', max: '599', placeholder: '默认 2xx' });
  const resultBox = h('div');
  const errBox = h('div');
  let activeJob = null;

  function buildFields() {
    clear(fields);
    const t = typeSel.value;
    const add = (label, el, full) => fields.append(h('div', { class: full ? 'full' : '' }, h('label', null, label), el));
    if (t === 'ping') { add('目标主机（当前 STA 私网或额外授权网段）', hostIn, true); add('次数 (1-5)', countIn); }
    else if (t === 'dns') { add('域名', hostIn, true); }
    else if (t === 'tcp') { add('目标主机', hostIn, true); add('端口', portIn); add('总超时 ms (500-8000)', timeoutIn); }
    else if (t === 'http') { add('URL（http/https，≤256 字节，无查询串）', urlIn, true); add('期望状态码（可选）', expectedIn); }
    else { fields.append(h('div', { class: 'full banner', style: 'margin-top:8px;margin-bottom:0' }, '只读取当前隧道状态，并在控制在线时请求一次心跳。')); }
  }
  typeSel.addEventListener('change', buildFields);
  buildFields();

  function collectParams() {
    const t = typeSel.value;
    if (t === 'tunnel') return { type: 'tunnel' };
    if (t === 'ping') return { type: 'ping', host: hostIn.value.trim(), count: parseInt(countIn.value, 10) || 4 };
    if (t === 'dns') return { type: 'dns', host: hostIn.value.trim() };
    if (t === 'tcp') return { type: 'tcp', host: hostIn.value.trim(), port: parseInt(portIn.value, 10) || 0, timeoutMs: parseInt(timeoutIn.value, 10) || 3000 };
    const p = { type: 'http', url: urlIn.value.trim() };
    if (expectedIn.value.trim()) p.expectedStatus = parseInt(expectedIn.value, 10);
    return p;
  }

  function renderResult(job) {
    clear(resultBox);
    if (!job) return;
    const result = job.result;
    const ok = result && result.ok === true;
    const stateCls = job.state === 'failed' ? 'bad' : ok ? 'ok' : 'warn';
    resultBox.append(h('div', { class: 'card' },
      cardHead('执行结果', badge(job.state === 'failed' ? '作业失败' : job.state === 'canceled' ? '已取消' : ok ? '目标正常' : '未通过', stateCls)),
      h('div', { class: `banner ${stateCls}`, style: 'margin-top:0' },
        job.state === 'failed' ? `作业失败：${(job.error && job.error.message) || ''} (${(job.error && job.error.code) || ''})`
          : job.state === 'canceled' ? '作业已取消'
          : `工具执行完成：${ok ? '目标正常' : '目标未通过（ok=false）'} · ${result.code || ''} · ${result.durationMs ?? 0} ms`),
      kvGrid([
        ['作业 ID', mono(job.id)],
        ['状态 / 阶段', `${job.state} / ${job.phase || '—'}`],
        ['返回码', mono(result && result.code ? result.code : (job.error && job.error.code) || '—')],
        ['耗时', result && result.durationMs !== undefined ? mono(`${result.durationMs} ms`) : '—'],
      ]),
      result ? h('pre', { class: 'code-pre' }, JSON.stringify(result, null, 2)) : null));
  }

  const cancelBtn = h('button', { class: 'danger-outline', disabled: true, onClick: async () => {
    if (!activeJob) return;
    const r = await api('DELETE', `/jobs/${encodeURIComponent(activeJob)}`, { csrf: true });
    if (!r.ok) toast(errText(r), 'bad');
  } }, '取消当前作业');

  const runBtn = h('button', { class: 'primary', onClick: async () => {
    clear(errBox); clear(resultBox);
    if (activeJob) { errBox.append(warnBanner('已有诊断正在执行，请先取消或等待完成。')); return; }
    const params = collectParams();
    const r = await api('POST', '/tools/diagnostics', { body: params, csrf: true });
    if (!r.ok) { errBox.append(errorBox(r)); return; }
    const jobId = r.data.jobId;
    activeJob = jobId;
    cancelBtn.disabled = false;
    const statusBanner = h('div', { class: 'banner warn', style: 'margin:0' }, '作业已排队…');
    resultBox.append(h('div', { class: 'card' }, cardHead('执行中', badge('运行中', 'warn')), statusBanner));
    const job = await pollJob(jobId, { timeout: 15000, onUpdate: (j) => { statusBanner.textContent = `作业 ${j.id}：${j.state} / ${j.phase || ''}`; } });
    activeJob = null;
    cancelBtn.disabled = true;
    renderResult(job || { state: 'failed', result: null, error: { message: '等待结果超时' }, id: jobId });
  } }, '执行诊断');

  wrap.append(
    pageHead('网络诊断', '一次只允许一个明确目标；禁止网段、端口范围和任意脚本；默认仅允许当前 STA 私网及额外授权网段'),
    h('div', { class: 'card' },
      cardHead('诊断参数'),
      h('div', { class: 'form-grid' },
        h('div', null, h('label', null, '诊断类型'), typeSel),
        h('div', { class: 'full' }, fields)),
      errBox,
      h('div', { class: 'actions' }, runBtn, cancelBtn)),
    resultBox);
}

/* ------------------------------------------------------------------------- */
/* Tools: Scheduled tasks                                                    */
/* ------------------------------------------------------------------------- */

function taskForm(task, isNew) {
  const t = task || { enabled: false, timeoutSec: 15, retries: 0, schedule: { kind: 'weekly', days: [1, 2, 3, 4, 5], at: '09:00' }, action: { kind: 'diagnostic', params: { type: 'tcp', host: '', port: 8080, timeoutMs: 3000 } } };
  const idIn = h('input', { type: 'text', value: t.id || '', disabled: !isNew, maxlength: '32', placeholder: 'lab-check' });
  const nameIn = h('input', { type: 'text', value: t.name || '', maxlength: '48', placeholder: '内网服务巡检' });
  const enabledChk = h('input', { type: 'checkbox', checked: !!t.enabled });
  const timeoutIn = h('input', { type: 'number', min: '5', max: '30', value: String(t.timeoutSec ?? 15) });
  const retriesIn = h('input', { type: 'number', min: '0', max: '2', value: String(t.retries ?? 0) });
  const schedKind = h('select', null, [['interval', '固定周期'], ['daily', '每天'], ['weekly', '每周']].map(([v, l]) => h('option', { value: v, selected: (t.schedule && t.schedule.kind) === v }, l)));
  const everyIn = h('input', { type: 'number', min: '60', max: '86400', value: '600', placeholder: '扫描至少 300 秒' });
  const atIn = h('input', { type: 'time', value: (t.schedule && t.schedule.at) || '09:00' });
  const dayChks = [1, 2, 3, 4, 5, 6, 7].map(d => {
    const c = h('input', { type: 'checkbox', checked: !!(t.schedule && t.schedule.days && t.schedule.days.includes(d)) });
    return { d, c, el: h('label', { class: 'check', style: 'margin:0 12px 0 0' }, c, '周' + ['一', '二', '三', '四', '五', '六', '日'][d - 1]) };
  });
  if (t.schedule && t.schedule.kind === 'interval') everyIn.value = t.schedule.everySec || 300;
  const actionKind = h('select', null, [['diagnostic', '网络诊断'], ['wifiScan', 'Wi-Fi 扫描']].map(([v, l]) => h('option', { value: v, selected: (t.action && t.action.kind) === v }, l)));
  const diagType = h('select', null, [['tcp', 'TCP 连接'], ['ping', 'Ping'], ['dns', 'DNS'], ['http', 'HTTP GET'], ['tunnel', '穿透状态']].map(([v, l]) => h('option', { value: v, selected: (t.action && t.action.params && t.action.params.type) === v }, l)));
  const diagHost = h('input', { type: 'text', value: (t.action && t.action.params && t.action.params.host) || '', placeholder: '目标主机 / 域名', maxlength: '253' });
  const diagPort = h('input', { type: 'number', min: '1', max: '65535', value: String((t.action && t.action.params && t.action.params.port) || 8080) });
  const diagTimeout = h('input', { type: 'number', min: '500', max: '8000', value: String((t.action && t.action.params && t.action.params.timeoutMs) || 3000) });
  const diagUrl = h('input', { type: 'text', value: (t.action && t.action.params && t.action.params.url) || '', maxlength: '256', placeholder: 'http(s)://...' });
  const showHiddenChk = h('input', { type: 'checkbox', checked: !!(t.action && t.action.params && t.action.params.showHidden) });
  const schedExtra = h('div');
  const actionExtra = h('div');
  const errBox = h('div');

  function syncSched() {
    clear(schedExtra);
    if (schedKind.value === 'interval') schedExtra.append(h('div', null, h('label', null, '周期（秒）'), everyIn));
    else if (schedKind.value === 'daily') schedExtra.append(h('div', null, h('label', null, '每天时间'), atIn));
    else schedExtra.append(
      h('div', null, h('label', null, '星期'), h('div', { class: 'row', style: 'padding:4px 0' }, dayChks.map(x => x.el))),
      h('div', null, h('label', null, '时间'), atIn));
  }
  function syncAction() {
    clear(actionExtra);
    if (actionKind.value === 'wifiScan') {
      actionExtra.append(h('label', { class: 'check' }, showHiddenChk, '包含隐藏网络（扫描周期至少 300 秒，不重试）'));
    } else {
      actionExtra.append(h('div', { class: 'form-grid' },
        h('div', null, h('label', null, '诊断类型'), diagType),
        h('div', null, h('label', null, '诊断目标主机'), diagHost),
        h('div', null, h('label', null, '端口 (TCP)'), diagPort),
        h('div', null, h('label', null, '超时 ms (TCP)'), diagTimeout),
        h('div', { class: 'full' }, h('label', null, 'URL (HTTP)'), diagUrl)));
    }
  }
  schedKind.addEventListener('change', syncSched);
  actionKind.addEventListener('change', syncAction);
  syncSched(); syncAction();

  function collect() {
    const sched = { kind: schedKind.value };
    if (sched.kind === 'interval') sched.everySec = parseInt(everyIn.value, 10) || 60;
    else {
      sched.at = atIn.value || '09:00';
      if (sched.kind === 'weekly') sched.days = dayChks.filter(x => x.c.checked).map(x => x.d);
    }
    let action;
    if (actionKind.value === 'wifiScan') action = { kind: 'wifiScan', params: { showHidden: showHiddenChk.checked } };
    else {
      const dt = diagType.value;
      const params = { type: dt };
      if (dt !== 'tunnel') params.host = diagHost.value.trim();
      if (dt === 'tcp') { params.port = parseInt(diagPort.value, 10) || 0; params.timeoutMs = parseInt(diagTimeout.value, 10) || 3000; }
      if (dt === 'ping') params.count = 4;
      if (dt === 'http') params.url = diagUrl.value.trim();
      action = { kind: 'diagnostic', params };
    }
    return {
      id: idIn.value.trim(), name: nameIn.value.trim(), enabled: enabledChk.checked,
      schedule: sched, action,
      timeoutSec: parseInt(timeoutIn.value, 10) || 15,
      retries: parseInt(retriesIn.value, 10) || 0,
    };
  }
  const content = h('div', null,
    h('div', { class: 'form-grid' },
      h('div', { class: 'form-section' }, '基本信息'),
      h('div', null, h('label', null, '任务 ID（创建后只读）'), idIn),
      h('div', null, h('label', null, '名称'), nameIn),
      h('div', null, h('label', null, '超时 (5-30 秒)'), timeoutIn),
      h('div', null, h('label', null, '重试次数 (0-2)'), retriesIn),
      h('div', { class: 'full' }, h('label', { class: 'check' }, enabledChk, '启用该定时任务')),
      h('div', { class: 'form-section' }, '调度计划'),
      h('div', null, h('label', null, '计划类型'), schedKind),
      h('div', { class: 'full' }, schedExtra),
      h('div', { class: 'form-section' }, '执行动作'),
      h('div', null, h('label', null, '动作类型'), actionKind),
      h('div', { class: 'full' }, actionExtra)),
    h('div', { class: 'small muted', style: 'margin-top:10px' }, '定时任务不允许执行任意命令、修改穿透权限、重启或升级。临时错误（DNS/连接超时）在 5、15 秒后重试。'),
    errBox);
  return { content, collect, errBox };
}

export async function toolsTasks(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const listBox = h('div', { class: 'entity-list' });
  let cursor = null, nextCursor = null;
  let listRev = 0;
  const pageBox = h('div', { class: 'pager' });

  async function load() {
    const qs = new URLSearchParams({ limit: '20' });
    if (cursor) qs.set('cursor', cursor);
    const r = await api('GET', '/tasks?' + qs.toString());
    clear(listBox); clear(pageBox);
    if (!r.ok) { listBox.append(errorBox(r)); return; }
    listRev = r.revision;
    const items = (r.data && r.data.items) || [];
    nextCursor = r.data ? r.data.nextCursor : null;
    if (!items.length) listBox.append(emptyState('暂无定时任务，点击右上角「新增任务」创建巡检或扫描任务'));
    for (const t of items) {
      const btns = [
        h('button', { class: 'sm', onClick: async () => {
          const rr = await api('POST', `/tasks/${encodeURIComponent(t.id)}/run`, { body: {}, csrf: true });
          if (!rr.ok) { toast(errText(rr), 'bad'); return; }
          toast(`试跑已提交：${rr.data.jobId}`, 'ok');
          load();
        } }, '试跑'),
        h('button', { class: 'sm', onClick: () => showRuns(t) }, '执行记录'),
        h('button', { class: 'sm', onClick: () => editTask(t, false) }, '编辑'),
        h('button', { class: 'sm ' + (t.enabled ? '' : 'primary'), onClick: async () => {
          const rev = listRev;
          const rr = await api('POST', `/tasks/${encodeURIComponent(t.id)}/${t.enabled ? 'disable' : 'enable'}`, { body: {}, csrf: true, ifMatch: rev });
          if (!rr.ok) toast(errText(rr), 'bad'); else { toast(t.enabled ? '任务已停用' : '任务已启用', 'ok'); load(); }
        } }, t.enabled ? '停用' : '启用'),
        h('button', { class: 'sm danger-outline', onClick: async () => {
          const rev = listRev;
          const rr = await api('DELETE', `/tasks/${encodeURIComponent(t.id)}`, { csrf: true, ifMatch: rev });
          if (!rr.ok) toast(errText(rr), 'bad'); else { toast('任务已删除', 'ok'); load(); }
        } }, '删除'),
      ];
      const schedText = t.schedule.kind === 'interval' ? `每 ${t.schedule.everySec} 秒`
        : t.schedule.kind === 'daily' ? `每天 ${t.schedule.at}` : `每周 ${(t.schedule.days || []).join(',')} ${t.schedule.at}`;
      const actText = t.action.kind === 'wifiScan' ? 'Wi-Fi 扫描'
        : `诊断 ${t.action.params.type.toUpperCase()} ${t.action.params.host || ''}${t.action.params.port ? ':' + t.action.params.port : ''}${t.action.params.url || ''}`;
      const lastText = t.lastOutcome ? `${t.lastOutcome} · ${t.lastCode || ''} · ${fmtTime(t.lastRunAt)}` : '尚无记录';

      listBox.append(h('div', { class: 'entity-card' },
        h('div', { class: 'entity-head' },
          h('div', { class: 'entity-title' },
            h('span', null, t.name),
            h('span', { class: 'chip' }, t.id),
            badge(t.enabled ? '已启用' : '已停用', t.enabled ? 'ok' : ''),
            t.state ? badge(t.state, t.state === 'waiting_time' ? 'warn' : t.state === 'running' ? 'info' : '') : null),
          h('div', { class: 'row', style: 'gap:6px' }, btns)),
        h('div', { class: 'entity-meta' },
          h('div', { class: 'meta-pair' }, h('div', { class: 'meta-k' }, '计划'), h('div', { class: 'meta-v' }, schedText)),
          h('div', { class: 'meta-pair' }, h('div', { class: 'meta-k' }, '动作'), h('div', { class: 'meta-v mono' }, actText)),
          h('div', { class: 'meta-pair' }, h('div', { class: 'meta-k' }, '下次触发'), h('div', { class: 'meta-v' }, t.nextRunAt ? fmtTime(t.nextRunAt) : (t.state === 'waiting_time' ? '等待时间同步' : '—'))),
          h('div', { class: 'meta-pair' }, h('div', { class: 'meta-k' }, '上次结果'), h('div', { class: 'meta-v' }, lastText)),
          h('div', { class: 'meta-pair' }, h('div', { class: 'meta-k' }, '连续失败 / 超时 / 重试'),
            h('div', { class: 'meta-v mono' },
              h('span', { style: t.consecutiveFailures ? 'color:var(--bad);font-weight:600' : '' }, `${t.consecutiveFailures || 0} 次`),
              ` · ${t.timeoutSec}s / ${t.retries} 次重试`)),
          t.activeJobId ? h('div', { class: 'meta-pair' }, h('div', { class: 'meta-k' }, '当前作业'), h('div', { class: 'meta-v mono' }, t.activeJobId)) : null)));
    }
    if (cursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = null; load(); } }, '回到第一页'));
    if (nextCursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = nextCursor; load(); } }, '下一页'));
  }

  function editTask(task, isNew) {
    const f = taskForm(task, isNew);
    const modalRev = listRev;
    openModal({ title: isNew ? '新增定时任务' : '编辑定时任务', wide: true, content: f.content,
      actions: [{ label: '取消' },
        { label: '', ref: (btn) => {
          const b = h('button', { class: 'primary', onClick: async () => {
            clear(f.errBox);
            const body = f.collect();
            if (!body.id) { f.errBox.append(warnBanner('请填写任务 ID')); return; }
            const rev = modalRev;
            const r = isNew ? await api('POST', '/tasks', { body, csrf: true, ifMatch: rev })
              : await api('PUT', `/tasks/${encodeURIComponent(task.id)}`, { body, csrf: true, ifMatch: rev });
            if (!r.ok) { f.errBox.append(errorBox(r)); return; }
            closeAllModals(); toast(isNew ? '任务已创建' : '任务已保存', 'ok'); load();
          } }, isNew ? '创建任务' : '保存任务');
          btn.replaceWith(b);
        } }] });
  }

  async function showRuns(task) {
    const r = await api('GET', `/tasks/${encodeURIComponent(task.id)}/runs?limit=40`);
    const content = h('div');
    if (!r.ok) content.append(errorBox(r));
    else {
      const items = (r.data && r.data.items) || [];
      if (!items.length) content.append(emptyState('暂无执行记录'));
      else content.append(h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['计划时间', '开始', '结束', '次数', '结果', '代码', '耗时', '作业'].map(x => h('th', null, x)))),
        h('tbody', null, items.map(it => h('tr', null,
          h('td', { class: 'small' }, fmtTime(it.scheduledAt)),
          h('td', { class: 'small' }, fmtTime(it.startedAt)),
          h('td', { class: 'small' }, fmtTime(it.finishedAt)),
          h('td', { class: 'num' }, it.attempt),
          h('td', null, badge(it.outcome, it.outcome === 'ok' || it.outcome === 'succeeded' ? 'ok' : it.outcome === 'failed' ? 'bad' : 'warn')),
          h('td', { class: 'mono small' }, it.code),
          h('td', { class: 'mono small' }, fmtDuration(it.durationMs)),
          h('td', { class: 'mono small' }, it.jobId || '—')))))));
    }
    openModal({ title: `执行记录 · ${task.name}`, wide: true, content, actions: [{ label: '关闭' }] });
  }

  wrap.append(
    pageHead('定时任务', `最多 ${ctx.status?.capabilities?.maxTasks ?? 16} 条，默认停用；试跑不改变下一次计划时间`,
      h('button', { class: 'primary', onClick: () => editTask(null, true) }, '新增任务')),
    listBox,
    pageBox);
  await load();
  ctx.every(5000, load);
}

/* ------------------------------------------------------------------------- */
/* System: device                                                            */
/* ------------------------------------------------------------------------- */

export async function systemDevice(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const kpiBox = h('div');
  const infoBox = h('div');
  const selftestBox = h('div');
  const ledBox = h('div');
  let ledLoaded = false;

  async function runSelftest() {
    clear(selftestBox);
    const rr = await api('POST', '/system/selftest', { body: {}, csrf: true });
    if (!rr.ok) { selftestBox.append(errorBox(rr)); return; }
    selftestBox.append(h('div', { class: 'card' },
      cardHead('内存自检', badge('运行中', 'warn')),
      h('div', { class: 'banner warn', style: 'margin:0' }, '内存自检作业已提交，正在校验 RAM / PSRAM…')));
    const job = await pollJob(rr.data.jobId, { timeout: 15000 });
    clear(selftestBox);
    if (!job) { selftestBox.append(h('div', { class: 'card' }, cardHead('内存自检'), warnBanner('自检超时'))); return; }
    if (job.state !== 'succeeded') { selftestBox.append(h('div', { class: 'card' }, cardHead('内存自检'), errorBox(job.error ? { error: job.error } : null))); return; }
    const res = job.result || {};
    selftestBox.append(h('div', { class: 'card' },
      cardHead('内存自检结果', badge('已完成', 'ok')),
      kvGrid([
        ['PSRAM', res.psram && res.psram.supported
          ? `${res.psram.ok ? '通过' : '失败'} · 拷贝 ${Number(res.psram.copyMbps || 0).toFixed(1)} MB/s · 填充 ${Number(res.psram.fillMbps || 0).toFixed(1)} MB/s · 校验 ${res.psram.verified ? '通过' : '失败'}`
          : '当前板卡无 PSRAM'],
        ['内部 RAM', `${res.internal?.ok ? '通过' : '失败'} · 拷贝 ${Number(res.internal?.copyMbps || 0).toFixed(1)} MB/s · 填充 ${Number(res.internal?.fillMbps || 0).toFixed(1)} MB/s · 校验 ${res.internal?.verified ? '通过' : '失败'}`],
        ['当前内部堆', mono(`空闲 ${fmtBytes(res.heapInternalFree)} · 最大块 ${fmtBytes(res.heapInternalLargest)}`)],
      ])));
  }

  async function loadLed() {
    clear(ledBox);
    const lr = await api('GET', '/system/led');
    const led = lr.ok ? lr.data.led : null;
    if (!led) return;
    const modeSel = h('select', null, [['off', '关闭'], ['solid', '常亮'], ['breath', '呼吸'], ['rainbow', '彩虹']].map(([v, l]) => h('option', { value: v, selected: led.mode === v }, l)));
    const bright = h('input', { type: 'number', min: '0', max: '100', value: String(led.brightness) });
    const color = h('input', { type: 'color', class: 'color-input', value: '#' + [led.r, led.g, led.b].map(x => Number(x).toString(16).padStart(2, '0')).join('') });
    const pinIn = h('input', { type: 'number', min: '0', max: '48', value: String(led.pin) });
    ledBox.append(h('div', { class: 'card' },
      cardHead('板载 RGB 灯', null, '修改模式、亮度、颜色或 GPIO 引脚后点击应用'),
      h('div', { class: 'led-bar' },
        h('div', null, h('label', null, '灯光模式'), modeSel),
        h('div', null, h('label', null, '亮度 (0-100)'), bright),
        h('div', null, h('label', null, '颜色'), color),
        h('div', null, h('label', null, 'GPIO 引脚'), pinIn),
        h('div', null, h('button', { class: 'primary', style: 'width:100%', onClick: async () => {
          const c = color.value;
          const body = { mode: modeSel.value, brightness: parseInt(bright.value, 10), r: parseInt(c.slice(1, 3), 16), g: parseInt(c.slice(3, 5), 16), b: parseInt(c.slice(5, 7), 16), pin: parseInt(pinIn.value, 10) };
          const rr = await api('PUT', '/system/led', { body, csrf: true });
          if (!rr.ok) toast(errText(rr), 'bad'); else { toast('灯光设置已应用', 'ok'); loadLed(); }
        } }, '应用设置')))));
  }

  const renderInfo = async () => {
    const r = await api('GET', '/system/status');
    clear(kpiBox); clear(infoBox);
    if (!r.ok) { infoBox.append(errorBox(r)); return; }
    const s = r.data;

    kpiBox.append(h('div', { class: 'stat-grid' },
      statCard('固件版本', s.firmwareVersion || '—', {
        tone: 'info',
        badgeEl: badge(s.boardId || '—', 'info'),
        sub: `IDF ${s.idfVersion || '—'} · ${s.chipModel || ''}`,
      }),
      statCard('运行时长', fmtUptime(s.uptimeMs), {
        sub: `复位原因：${s.resetReason || '—'}`,
      }),
      statCard('内部堆空闲', fmtBytes(s.heap.internalFree), {
        tone: 'ok',
        sub: `最低 ${fmtBytes(s.heap.internalMinFree)} · 最大块 ${fmtBytes(s.heap.internalLargest)}`,
      }),
      statCard('硬件校验', s.hardwareOk ? '通过' : '异常', {
        tone: s.hardwareOk ? 'ok' : 'bad',
        badgeEl: badge(s.temperature === null || s.temperature === undefined ? '温度不可用' : `${Number(s.temperature).toFixed(1)} °C`, ''),
        sub: s.hardwareOk ? `Flash ${fmtBytes(s.flashBytes)} · PSRAM ${fmtBytes(s.psramBytes)}` : (s.hardwareIssues || []).join('；'),
      })));

    const slots = (s.flash?.otaSlots || []).map(x => badge(`${x.label}${x.running ? ' (运行中)' : ''} · ${x.version || '空'}`, x.running ? 'ok' : ''));
    infoBox.append(h('div', { class: 'card' },
      cardHead('硬件与系统信息', h('button', { class: 'sm primary', onClick: runSelftest }, '运行内存自检')),
      kvGrid([
        ['板型 ID / 目标', mono(`${s.boardId} / ${s.target}`)],
        ['布局 ID / 项目名', mono(`${s.layoutId} / ${s.projectName}`)],
        ['芯片 / 修订', mono(`${s.chipModel} / rev ${s.chipRevision}`)],
        ['Flash / PSRAM', mono(`${fmtBytes(s.flashBytes)} / ${fmtBytes(s.psramBytes)}`)],
        ['固件版本 / IDF', mono(`${s.firmwareVersion} / ${s.idfVersion}`)],
        ['复位原因 / 运行时长', `${s.resetReason} / ${fmtUptime(s.uptimeMs)}`],
        ['设备能力', `OTA=${s.capabilities.ota} · RGB=${s.capabilities.rgb} · 温度=${s.capabilities.temperature} · 规则 ${s.capabilities.maxRules}/${s.capabilities.maxEnabledRules} · 会话 ${s.capabilities.maxSessions} · 任务 ${s.capabilities.maxTasks}`],
        ['OTA 槽位', slots.length ? h('div', { class: 'chips' }, slots) : '—'],
      ])));

    const stacks = Object.entries(s.stackMinFreeBytes || {}).sort((a, b) => a[1] - b[1]);
    if (stacks.length) {
      infoBox.append(h('div', { class: 'card' },
        cardHead('关键任务最小剩余栈', badge('本次启动以来', 'info')),
        kvGrid(stacks.map(([name, bytes]) => [name, mono(`${bytes} B`)]))));
    }

    if (!ledLoaded && s.capabilities && s.capabilities.rgb) {
      ledLoaded = true;
      loadLed();
    }
  };

  wrap.append(
    pageHead('设备与硬件', '查看硬件规格、固件分区、内存状态并执行自检或控制板载 RGB 灯'),
    kpiBox,
    h('div', { class: 'list', style: 'gap:14px' }, infoBox, selftestBox, ledBox));
  await renderInfo();
  ctx.every(3000, renderInfo);
}

/* ------------------------------------------------------------------------- */
/* System: settings                                                          */
/* ------------------------------------------------------------------------- */

export async function systemSettings(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const msgBox = h('div');
  const nameIn = h('input', { type: 'text', maxlength: '32' });
  const offsetIn = h('input', { type: 'number', min: '-720', max: '840', step: '15' });
  const ntpIn = h('textarea', { placeholder: '每行一个 NTP 主机（1-3 个）' });
  const levelSel = h('select', null, ['error', 'warn', 'info', 'debug'].map(v => h('option', { value: v }, v)));
  const timeBox = h('div');
  let loadedRev = 0;

  async function load() {
    const r = await api('GET', '/system/settings');
    if (!r.ok) { clear(msgBox); msgBox.append(errorBox(r)); return; }
    const d = r.data;
    loadedRev = state.revision;
    nameIn.value = d.deviceName || '';
    offsetIn.value = d.utcOffsetMin ?? 480;
    ntpIn.value = (d.ntpServers || []).join('\n');
    levelSel.value = d.logLevel || 'info';
  }

  const renderTime = async () => {
    const r = await api('GET', '/system/status');
    clear(timeBox);
    if (!r.ok) return;
    const t = r.data.time || {};
    timeBox.append(h('div', { class: 'card' },
      cardHead(h('span', { class: 'card-head-title' }, h('h2', null, '系统时间'), badge(t.state || 'unsynced', t.synced ? 'ok' : 'warn')),
        h('button', { class: 'sm', onClick: async () => {
          clear(msgBox);
          msgBox.append(h('div', { class: 'banner warn' }, '正在请求时间同步…'));
          const rr = await api('POST', '/system/time/sync', { body: {}, csrf: true });
          clear(msgBox);
          if (!rr.ok) { msgBox.append(errorBox(rr)); return; }
          const d = rr.data || {};
          msgBox.append(h('div', { class: 'banner ' + (d.ok ? 'ok' : 'warn') },
            d.ok ? `校时成功（源：${(d.servers || []).join(', ')}，时差 ${d.offsetMs ?? 0} ms）` : `校时失败：${d.code || ''}（${(d.servers || []).join(', ')}）`));
          renderTime();
        } }, '立即校时')),
      kvList([
        ['同步状态', badge(t.state || 'unsynced', t.synced ? 'ok' : 'warn')],
        ['最近同步时间', fmtTime(t.lastSyncAt)],
        ['运行时长', fmtUptime(t.uptimeMs)],
        ['UTC 偏移', `${t.utcOffsetMin} 分钟`],
      ])));
  };

  const formCard = h('div', { class: 'card' },
    cardHead('基本配置', null, '修改设备名、日志输出级别与 NTP 校时参数'),
    h('div', { class: 'form-grid' },
      h('div', null, h('label', null, '设备名（1-32 字节）'), nameIn),
      h('div', null, h('label', null, '日志级别'), levelSel),
      h('div', null, h('label', null, 'UTC 偏移（-720～840，步长 15 分钟）'), offsetIn),
      h('div', { class: 'full' }, h('label', null, 'NTP 服务器（1-3 个，每行一个）'), ntpIn)),
    msgBox,
    h('div', { class: 'actions' },
      h('button', { class: 'primary', onClick: async () => {
        clear(msgBox);
        const body = {
          deviceName: nameIn.value,
          utcOffsetMin: parseInt(offsetIn.value, 10),
          ntpServers: ntpIn.value.split('\n').map(s => s.trim()).filter(Boolean),
          logLevel: levelSel.value,
        };
        const r = await api('PUT', '/system/settings', { body, csrf: true, ifMatch: loadedRev });
        if (!r.ok) { msgBox.append(errorBox(r)); return; }
        msgBox.append(h('div', { class: 'banner ok' }, '设置已保存并应用。'));
        ctx.refreshChrome();
        await load();
      } }, '保存设置'),
      h('button', { class: 'ghost', onClick: load }, '取消修改')));

  wrap.append(
    pageHead('基本设置', '管理设备标识、日志级别、时区偏移与网络校时'),
    h('div', { class: 'grid-split' }, formCard, timeBox));

  await load();
  await renderTime();
  ctx.every(3000, renderTime);
}

/* ------------------------------------------------------------------------- */
/* System: menu configuration                                                */
/* ------------------------------------------------------------------------- */

export async function systemMenu(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const preview = h('div', { class: 'menu-preview-box' });
  let data = null;
  let draft = null;
  let dataRev = 0;

  function clone(o) { return JSON.parse(JSON.stringify(o)); }

  function sortByOrder(nodes, parentId) {
    const order = (draft.order && draft.order[parentId]) || [];
    return [...(nodes || [])].sort((a, b) => {
      const ia = order.indexOf(a.id), ib = order.indexOf(b.id);
      return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib);
    });
  }

  function renderPreview() {
    clear(preview);
    const hidden = new Set(draft.hidden);
    const renderGroup = (node, depth) => {
      const el = h('div', { class: 'menu-preview-item', style: `padding-left:${depth * 14 + 6}px` },
        node.type === 'group' ? h('b', { class: 'small muted' }, node.label) : h('span', null, node.label),
        draft.home === node.id ? badge('默认页', 'info') : null);
      preview.append(el);
      if (node.type === 'group') {
        for (const c of sortByOrder(node.children || [], node.id)) {
          if (!hidden.has(c.id)) renderGroup(c, depth + 1);
        }
      }
    };
    for (const n of sortByOrder(data.tree, '/')) {
      if (!hidden.has(n.id)) renderGroup(n, 0);
    }
  }

  function renderEditor() {
    clear(wrap);
    const treeBox = h('div');
    function renderNode(node, parentId, siblings) {
      const isGroup = node.type === 'group';
      const chk = h('input', { type: 'checkbox', checked: !draft.hidden.includes(node.id), disabled: node.fixedVisible });
      chk.addEventListener('change', () => {
        if (chk.checked) draft.hidden = draft.hidden.filter(x => x !== node.id);
        else if (!draft.hidden.includes(node.id)) draft.hidden.push(node.id);
        if (draft.hidden.includes(draft.home)) {
          toast('当前默认页被隐藏，已切回运行概览', 'warn');
          draft.home = '/overview';
        }
        renderPreview();
      });
      const upBtn = h('button', { type: 'button', class: 'sm', title: '上移', onClick: () => move(node.id, parentId, siblings, -1) }, '↑');
      const downBtn = h('button', { type: 'button', class: 'sm', title: '下移', onClick: () => move(node.id, parentId, siblings, 1) }, '↓');
      const homeBtn = (!isGroup && !node.fixedVisible)
        ? h('button', { type: 'button', class: 'sm' + (draft.home === node.id ? ' primary' : ''), onClick: () => { draft.home = node.id; renderEditor(); } }, draft.home === node.id ? '当前默认页' : '设为默认页')
        : (draft.home === node.id ? badge('默认页', 'info') : null);
      const sortedKids = isGroup ? sortByOrder(node.children || [], node.id) : [];
      return h('div', { class: 'menu-node' },
        h('div', { class: 'row between', style: 'gap:8px' },
          h('label', { class: 'check', style: 'margin:0' }, chk, h('b', null, node.label), h('span', { class: 'small muted mono' }, node.id), node.fixedVisible ? badge('固定可见', '') : null),
          h('div', { class: 'row', style: 'gap:5px' }, upBtn, downBtn, homeBtn)),
        isGroup ? h('div', { class: 'menu-node-kids' }, sortedKids.map(c => renderNode(c, node.id, node.children))) : null);
    }
    for (const n of sortByOrder(data.tree, '/')) treeBox.append(renderNode(n, '/', data.tree));

    wrap.append(
      pageHead('菜单配置', '仅改变导航显示、排序与默认页，不启停任何功能或改变接口权限', [
        h('button', { class: 'sm', onClick: () => { const d = data.defaults; draft = { home: d.home, hidden: clone(d.hidden || []), order: clone(d.order || {}) }; renderEditor(); toast('已载入默认值，点击保存后生效', ''); } }, '恢复默认'),
        h('button', { class: 'sm ghost', onClick: () => { draft = clone({ home: data.home, hidden: data.hidden, order: data.order }); renderEditor(); } }, '取消修改'),
        h('button', { class: 'sm primary', onClick: save }, '保存菜单'),
      ]),
      h('div', { class: 'grid-split' },
        h('div', { class: 'card' },
          cardHead('菜单项编辑', null, '固定项不可隐藏；隐藏分组时其子项偏好会保留'),
          treeBox),
        h('div', { class: 'card' },
          cardHead('导航预览', badge(`默认页 ${draft.home}`, 'info')),
          preview)));
    renderPreview();
  }

  function move(id, parentId, siblings, dir) {
    const ids = siblings.map(s => s.id);
    const curOrder = (draft.order && draft.order[parentId]) || [];
    const full = [...curOrder.filter(x => ids.includes(x))];
    for (const s of ids) if (!full.includes(s)) full.push(s);
    const idx = full.indexOf(id);
    const swap = idx + dir;
    if (swap < 0 || swap >= full.length) return;
    [full[idx], full[swap]] = [full[swap], full[idx]];
    draft.order = draft.order || {};
    draft.order[parentId] = full;
    renderEditor();
  }

  async function save() {
    const r = await api('PUT', '/system/menu', { body: draft, csrf: true, ifMatch: dataRev });
    if (!r.ok) { toast(errText(r), 'bad'); return; }
    toast('菜单配置已保存', 'ok');
    await ctx.refreshMenu();
    await load();
  }

  async function load() {
    const r = await api('GET', '/system/menu');
    if (!r.ok) { clear(wrap); wrap.append(errorBox(r)); return; }
    data = r.data;
    dataRev = r.revision;
    draft = clone({ home: data.home, hidden: data.hidden || [], order: data.order || {} });
    renderEditor();
  }
  await load();
}

/* ------------------------------------------------------------------------- */
/* System: account                                                           */
/* ------------------------------------------------------------------------- */

export async function systemAccount(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const curIn = h('input', { type: 'password', autocomplete: 'current-password', placeholder: '输入当前密码' });
  const newIn = h('input', { type: 'password', autocomplete: 'new-password', minlength: '12', maxlength: '64', placeholder: '12～64 字节 UTF-8' });
  const new2In = h('input', { type: 'password', autocomplete: 'new-password', minlength: '12', maxlength: '64', placeholder: '再次输入新密码' });
  const msg = h('div');

  wrap.append(
    pageHead('账户安全', '管理设备管理员密码；修改成功后所有活跃会话将被立即注销'),
    h('div', { class: 'card', style: 'max-width:720px' },
      cardHead('修改管理员密码', badge(`${state.username || 'admin'} · 固定单管理员`, 'info')),
      h('div', { class: 'banner warn', style: 'margin-top:0' }, '修改密码后所有已登录的浏览器会话都会失效，需要使用新密码重新登录。'),
      h('div', { class: 'form-grid' },
        h('div', { class: 'full' }, h('label', null, '当前密码'), curIn),
        h('div', null, h('label', null, '新密码（12-64 字节 UTF-8）'), newIn),
        h('div', null, h('label', null, '确认新密码'), new2In)),
      msg,
      h('div', { class: 'actions' }, h('button', { class: 'primary', onClick: async () => {
        clear(msg);
        if (newIn.value !== new2In.value) { msg.append(warnBanner('两次输入的新密码不一致')); return; }
        if (newIn.value.length < 12 || newIn.value.length > 64) { msg.append(warnBanner('新密码长度需为 12～64 字节')); return; }
        const r = await api('PUT', '/auth/password', { body: { currentPassword: curIn.value, newPassword: newIn.value }, csrf: true });
        curIn.value = ''; newIn.value = ''; new2In.value = '';
        if (!r.ok) { msg.append(errorBox(r)); return; }
        toast('密码已修改，请重新登录', 'ok');
        setTimeout(() => location.replace('/login'), 600);
      } }, '更新密码'))));
}

/* ------------------------------------------------------------------------- */
/* System: logs                                                              */
/* ------------------------------------------------------------------------- */

export async function systemLogs(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const moduleIn = h('input', { type: 'text', placeholder: '例如 wifi / tunnel', maxlength: '24' });
  const levelSel = h('select', null, h('option', { value: '' }, '全部级别'), ...['error', 'warn', 'info', 'debug'].map(v => h('option', { value: v }, v)));
  const ruleIn = h('input', { type: 'text', placeholder: '规则 ID', maxlength: '32' });
  const listBox = h('div');
  const pageBox = h('div', { class: 'pager' });
  let cursor = null, nextCursor = null;

  function qs(extra) {
    const q = new URLSearchParams();
    if (moduleIn.value.trim()) q.set('module', moduleIn.value.trim());
    if (levelSel.value) q.set('level', levelSel.value);
    if (ruleIn.value.trim()) q.set('ruleId', ruleIn.value.trim());
    if (extra) for (const [k, v] of Object.entries(extra)) q.set(k, v);
    return q.toString();
  }

  async function load() {
    const params = { limit: '40' };
    if (cursor) params.cursor = cursor;
    const r = await api('GET', '/system/logs?' + qs(params));
    clear(listBox); clear(pageBox);
    if (!r.ok) { listBox.append(errorBox(r)); return; }
    const items = (r.data && r.data.items) || [];
    nextCursor = r.data ? r.data.nextCursor : null;
    if (!items.length) {
      listBox.append(emptyState('当前筛选条件下暂无日志'));
    } else {
      listBox.append(h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['时间', '级别', '模块', '事件', '代码', '规则', '请求', '耗时', '详情'].map(x => h('th', null, x)))),
        h('tbody', null, items.map(it => h('tr', null,
          h('td', { class: 'small mono nowrap' }, it.time ? fmtTime(it.time) : '未同步'),
          h('td', null, badge(it.level, it.level === 'error' ? 'bad' : it.level === 'warn' ? 'warn' : it.level === 'info' ? 'info' : '')),
          h('td', { class: 'mono small' }, it.module),
          h('td', { class: 'mono small' }, it.event),
          h('td', { class: 'mono small' }, it.code || '—'),
          h('td', { class: 'mono small' }, it.ruleId || '—'),
          h('td', { class: 'mono small' }, it.requestId || '—'),
          h('td', { class: 'mono small nowrap' }, it.durationMs === null || it.durationMs === undefined ? '—' : `${it.durationMs} ms`),
          h('td', { class: 'small' }, it.message || '')))))));
    }
    if (cursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = null; load(); } }, '回到第一页'));
    if (nextCursor) pageBox.append(h('button', { class: 'sm', onClick: () => { cursor = nextCursor; load(); } }, '下一页'));
  }

  const exportBtn = h('button', { class: 'sm', onClick: () => {
    const p = qs({ format: 'ndjson' });
    location.href = '/api/v1/system/logs?' + p;
  } }, '导出 NDJSON');

  const onEnter = (ev) => { if (ev.key === 'Enter') { cursor = null; load(); } };
  moduleIn.addEventListener('keydown', onEnter);
  ruleIn.addEventListener('keydown', onEnter);

  wrap.append(
    pageHead('运行日志', '详细日志仅保存在 RAM 环形缓冲区，重启后清空；密码、令牌、密钥与业务正文不会写入日志', exportBtn),
    h('div', { class: 'card', style: 'margin-bottom:14px' },
      h('div', { class: 'filter-bar', style: 'margin-bottom:0' },
        h('div', { class: 'filter-field' }, h('label', null, '模块'), moduleIn),
        h('div', { class: 'filter-field' }, h('label', null, '级别'), levelSel),
        h('div', { class: 'filter-field' }, h('label', null, '规则 ID'), ruleIn),
        h('div', { class: 'filter-actions' },
          h('button', { class: 'primary', onClick: () => { cursor = null; load(); } }, '筛选'),
          h('button', { onClick: () => { moduleIn.value = ''; levelSel.value = ''; ruleIn.value = ''; cursor = null; load(); } }, '重置')))),
    listBox,
    pageBox);
  await load();
  ctx.every(4000, load);
}

/* ------------------------------------------------------------------------- */
/* System: OTA                                                               */
/* ------------------------------------------------------------------------- */

export async function systemOta(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const kpiBox = h('div');
  const statusBox = h('div');
  const uploadBox = h('div');
  let otaStatus = null;
  const fileIn = h('input', { type: 'file', accept: '.bin,application/octet-stream' });
  const infoBox = h('div');
  const progress = h('div', { class: 'progress hidden' }, h('i'));
  const bar = progress.firstChild;
  const msgBox = h('div');
  let selectedFile = null;
  let parsedDesc = null;

  async function renderStatus() {
    const r = await api('GET', '/system/ota');
    clear(kpiBox); clear(statusBox);
    if (!r.ok) { statusBox.append(errorBox(r)); return; }
    otaStatus = r.data;
    const s = otaStatus;
    const stCls = s.state === 'valid' ? 'ok' : ['failed', 'rolled_back'].includes(s.state) ? 'bad' : s.state === 'pending_verify' ? 'warn' : '';

    kpiBox.append(h('div', { class: 'stat-grid' },
      statCard('当前版本', s.currentVersion || '—', { tone: 'info', sub: `${s.boardId} / ${s.layoutId}` }),
      statCard('启动槽位', s.runningSlot || '—', { sub: `备用槽：${s.nextSlot || '无'}` }),
      statCard('固件状态', s.state || '—', { tone: stCls, badgeEl: badge(s.state, stCls), sub: `单槽容量 ${fmtBytes(s.slotBytes)}` }),
      statCard('上次升级记录', s.lastResult ? (s.lastResult.result || '进行中') : '无记录', {
        sub: s.lastResult ? `${s.lastResult.fromVersion} → ${s.lastResult.toVersion} ${s.lastResult.code || ''}` : '尚无历史升级',
      })));

    statusBox.append(h('div', { class: 'card' },
      cardHead('升级槽与状态详情', badge(s.state, stCls)),
      kvList([
        ['板型 / 布局', mono(`${s.boardId} / ${s.layoutId}`)],
        ['当前版本', mono(s.currentVersion)],
        ['运行槽 / 备用槽', mono(`${s.runningSlot} / ${s.nextSlot || '无'}`)],
        ['槽容量', mono(fmtBytes(s.slotBytes))],
        ['本次写入进度', mono(`${fmtBytes(s.bytesWritten)} / ${fmtBytes(s.totalBytes || 0)}`)],
        ['上次结果', s.lastResult ? `${s.lastResult.fromVersion} → ${s.lastResult.toVersion} · ${s.lastResult.result || '进行中'} ${s.lastResult.code || ''}` : '无记录'],
      ])));
  }

  fileIn.addEventListener('change', async () => {
    clear(infoBox); clear(msgBox);
    selectedFile = fileIn.files && fileIn.files[0] ? fileIn.files[0] : null;
    parsedDesc = null;
    if (!selectedFile) return;
    if (!selectedFile.name.endsWith('.bin')) { infoBox.append(warnBanner('请选择未压缩的签名应用 .bin 文件。')); selectedFile = null; return; }
    if (otaStatus && selectedFile.size > otaStatus.slotBytes) { infoBox.append(warnBanner('文件超过备用槽容量。')); selectedFile = null; return; }
    try {
      const buf = await selectedFile.slice(0, 512).arrayBuffer();
      const dv = new DataView(buf);
      const magic = dv.getUint8(0);
      const descOff = 32;
      const descMagic = dv.getUint32(descOff, true);
      let version = '', project = '';
      const dec = new TextDecoder();
      if (buf.byteLength >= descOff + 64) {
        let vbytes = new Uint8Array(buf, descOff + 16, 32);
        let pbytes = new Uint8Array(buf, descOff + 48, 32);
        const z = (arr) => { let i = 0; while (i < arr.length && arr[i] !== 0) i++; return arr.slice(0, i); };
        version = dec.decode(z(vbytes)); project = dec.decode(z(pbytes));
      }
      parsedDesc = { version, project, descMagic: descMagic.toString(16) };
      const expectedProj = ctx.status?.projectName || '';
      const ok = magic === 0xE9 && descMagic === 0xABCD5432 && (!expectedProj || project === expectedProj);
      infoBox.append(h('div', { class: 'banner ' + (ok ? 'ok' : 'bad') },
        h('div', null, `文件：${selectedFile.name} · ${fmtBytes(selectedFile.size)} · 目标版本 ${version || '未知'} · 项目 ${project || '未知'}`),
        h('div', { class: 'small muted', style: 'margin-top:4px' }, ok ? '本地预检通过（最终以设备验签为准）。升级会中断穿透会话与正在进行的作业。' : '文件头预检失败：可能不是本板型的签名应用镜像（不能上传合并烧录镜像、分区表或配置备份）。')));
      if (!ok) selectedFile = null;
    } catch (e) {
      infoBox.append(warnBanner('无法读取文件头'));
      selectedFile = null;
    }
  });

  uploadBox.append(h('div', { class: 'card' },
    cardHead('上传固件镜像', null, '升级期间切勿断开电源；上传中断后需从头重传'),
    h('div', { class: 'dropzone' },
      h('label', null, '选择签名应用固件 (.bin)'),
      fileIn),
    infoBox, progress, msgBox,
    h('div', { class: 'actions' }, h('button', { class: 'primary', onClick: async () => {
      clear(msgBox); clear(infoBox);
      if (!selectedFile) { msgBox.append(warnBanner('请先选择并通过本地预检的 .bin 文件')); return; }
      let c;
      try { c = await requestPasswordConfirm('ota', `确认将固件 ${selectedFile.name}（版本 ${parsedDesc.version}）写入备用槽并重启？升级会中断当前会话。`); }
      catch (e) { return; }
      progress.classList.remove('hidden'); bar.style.width = '0%';
      msgBox.append(h('div', { class: 'banner warn' }, '正在上传并写入固件，请勿关闭页面…'));
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/v1/system/ota', true);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.setRequestHeader('X-CSRF-Token', state.csrfToken);
      xhr.setRequestHeader('X-Confirm-Token', c.token);
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const pct = Math.round(ev.loaded * 100 / ev.total);
          bar.style.width = pct + '%';
          msgBox.firstChild.textContent = `已上传 ${fmtBytes(ev.loaded)} / ${fmtBytes(ev.total)}（${pct}%），等待设备校验…`;
        }
      };
      xhr.onload = async () => {
        let j = null; try { j = JSON.parse(xhr.responseText); } catch (e) {}
        clear(msgBox);
        if (xhr.status >= 200 && xhr.status < 300) {
          msgBox.append(h('div', { class: 'banner ok' }, '固件校验通过，启动槽已切换，设备正在重启。等待重新上线（最多 120 秒）…'));
          bar.style.width = '100%';
          const t0 = Date.now();
          let back = false;
          while (Date.now() - t0 < 120000) {
            await new Promise(r => setTimeout(r, 3000));
            try {
              const res = await fetch('/api/v1/auth/status', { credentials: 'same-origin', cache: 'no-store' });
              if (res.status === 200) {
                const jj = await res.json();
                if (jj && jj.data && jj.data.authenticated === false) {
                  msgBox.append(h('div', { class: 'banner ok' }, '设备已重新上线，请重新登录查看升级结果。'));
                  back = true;
                  break;
                }
                if (res.ok) { back = true; break; }
              }
            } catch (e) { /* still rebooting */ }
          }
          if (!back) msgBox.append(h('div', { class: 'banner warn' }, '等待超时：请检查 IP 是否变化或重新连接配网热点后登录查看最终结果。'));
          else setTimeout(() => location.replace('/login?next=/admin%23/system/ota'), 1000);
        } else {
          const err = j && j.error ? `${j.error.message} (${j.error.code})` : `上传失败 HTTP ${xhr.status}`;
          msgBox.append(h('div', { class: 'banner bad' }, err));
          renderStatus();
        }
      };
      xhr.onerror = () => {
        clear(msgBox);
        msgBox.append(h('div', { class: 'banner bad' }, '上传中断或连接断开。若设备未重启，请从头重新上传。'));
        renderStatus();
      };
      xhr.send(selectedFile);
    } }, '开始升级'))));

  wrap.append(
    pageHead('固件升级 (OTA)', '上传与本板匹配的签名应用 .bin 文件写入备用分区槽并重启验证'),
    kpiBox,
    h('div', { class: 'grid-split' }, uploadBox, statusBox));
  await renderStatus();
  ctx.every(4000, renderStatus);
}

/* ------------------------------------------------------------------------- */
/* System: backup & maintenance                                              */
/* ------------------------------------------------------------------------- */

export async function systemMaintenance(ctx) {
  const wrap = h('div');
  ctx.root.append(wrap);
  const msgBox = h('div');
  const previewBox = h('div');
  let backupConfig = null;

  const backupCard = h('div', { class: 'card' },
    cardHead('备份与恢复', null, '导出或预检恢复非敏感设备配置'),
    h('div', { class: 'banner', style: 'margin-top:0' },
      '备份仅包含设备偏好（含菜单）、非敏感服务器参数、规则与任务定义；不包含 Wi-Fi 密码、管理员校验值、私钥、设备令牌和会话。恢复保留本机 Wi-Fi、管理员与管理证书，清除中转令牌，关闭穿透，所有规则和任务转为停用。'),
    h('div', { class: 'actions' },
      h('button', { class: 'primary', onClick: async () => {
        clear(msgBox);
        const r = await api('GET', '/system/backup');
        if (!r.ok) { msgBox.append(errorBox(r)); return; }
        const text = JSON.stringify(r.data, null, 2);
        const blob = new Blob([text], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob); a.download = `yeebox-backup-${new Date().toISOString().slice(0, 10)}.json`;
        a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        msgBox.append(h('div', { class: 'banner ok' }, '备份文件已导出。'));
      } }, '导出备份'),
      h('button', { onClick: () => {
        const input = h('input', { type: 'file', accept: '.json,application/json', style: 'display:none' });
        document.body.append(input);
        input.onchange = async () => {
          clear(previewBox); clear(msgBox);
          const f = input.files && input.files[0]; input.remove();
          if (!f) return;
          try {
            const txt = await f.text();
            backupConfig = JSON.parse(txt);
          } catch (e) { msgBox.append(warnBanner('备份文件不是有效的 JSON')); return; }
          const r = await api('POST', '/system/restore', { body: { dryRun: true, config: backupConfig }, csrf: true });
          if (!r.ok) { msgBox.append(errorBox(r)); return; }
          const d = r.data;
          const previewRev = r.revision;
          previewBox.append(h('div', { class: 'card' },
            cardHead('恢复预检结果', badge(`${(d.diff || []).length} 处变更`, 'warn')),
            (d.warnings && d.warnings.length) ? h('div', { class: 'banner warn', style: 'margin-top:0' }, d.warnings.join('；')) : null,
            h('div', { class: 'small muted', style: 'margin-bottom:10px' }, `缺失凭据：${(d.missingCredentials || []).join(', ') || '无'}`),
            h('div', { class: 'table-wrap' }, h('table', null,
              h('thead', null, h('tr', null, ['字段', '当前值', '恢复后'].map(x => h('th', null, x)))),
              h('tbody', null, (d.diff || []).map(it => h('tr', null,
                h('td', { class: 'mono small' }, it.path),
                h('td', { class: 'diff-old' }, JSON.stringify(it.from)),
                h('td', { class: 'diff-new' }, JSON.stringify(it.to))))))),
            h('div', { class: 'actions' },
              h('button', { class: 'danger', onClick: async () => {
                const rev = previewRev;
                const c = await confirmOrToast('restore', '确认按上述差异恢复配置？恢复后穿透关闭、令牌清除、全部规则与任务停用，需逐项复核并重新启用。');
                if (!c) return;
                const rr = await api('POST', '/system/restore', { body: { dryRun: false, config: backupConfig }, csrf: true, ifMatch: rev, confirm: c.token });
                if (!rr.ok) { msgBox.append(errorBox(rr)); return; }
                msgBox.append(h('div', { class: 'banner ok' }, '配置已恢复。旧规则默认停用且不再保留来源限制，请到「映射规则」逐项核对目标，重新填写令牌后逐条启用；设备 ID 不会被备份或覆盖。'));
                clear(previewBox);
                backupConfig = null;
              } }, '确认恢复'),
              h('button', { onClick: () => { clear(previewBox); backupConfig = null; } }, '取消'))));
        };
        input.click();
      } }, '导入备份并预检')),
    msgBox);

  const dangerCard = h('div', { class: 'card card-danger' },
    cardHead('危险操作', badge('需二次确认', 'bad')),
    h('div', { class: 'banner bad', style: 'margin-top:0' }, '重启会中断所有连接；恢复出厂将清除用户配置、令牌、管理员密码（恢复默认账户）、Wi-Fi 与所有规则任务，并重启进入免登录配网；设备随机 ID、管理证书与出厂密码基线保留。'),
    h('div', { class: 'actions' },
      h('button', { class: 'danger-outline', onClick: async () => {
        const c = await confirmOrToast('reboot', '确认重启设备？所有当前连接将断开。');
        if (!c) return;
        const r = await api('POST', '/system/reboot', { body: {}, csrf: true, confirm: c.token });
        if (!r.ok) toast(errText(r), 'bad'); else { toast('设备正在重启…', 'ok'); setTimeout(() => location.replace('/login'), 2500); }
      } }, '重启设备'),
      h('button', { class: 'danger', onClick: async () => {
        const c = await confirmOrToast('reset', '确认恢复出厂设置？所有用户设置、规则、任务、Wi-Fi 凭据和管理员改过的密码都会被清除，设备将重启并开启配网热点。');
        if (!c) return;
        const r = await api('POST', '/system/reset', { body: {}, csrf: true, confirm: c.token });
        if (!r.ok) toast(errText(r), 'bad'); else { toast('设备正在恢复出厂并重启…', 'ok'); setTimeout(() => location.replace('/login'), 3000); }
      } }, '恢复出厂设置')));

  wrap.append(
    pageHead('备份与维护', '执行配置备份/预检恢复，或进行设备重启与恢复出厂设置'),
    h('div', { class: 'list', style: 'gap:14px' }, backupCard, previewBox, dangerCard));
}

export const views = {
  '/overview': overview,
  '/wifi/connection': wifiConnection,
  '/wifi/hotspot': wifiHotspot,
  '/tunnel/server': tunnelServer,
  '/tunnel/rules': tunnelRules,
  '/tunnel/sessions': tunnelSessions,
  '/tools/wifi': toolsWifi,
  '/tools/diagnostics': toolsDiagnostics,
  '/tools/tasks': toolsTasks,
  '/system/device': systemDevice,
  '/system/settings': systemSettings,
  '/system/menu': systemMenu,
  '/system/account': systemAccount,
  '/system/logs': systemLogs,
  '/system/ota': systemOta,
  '/system/maintenance': systemMaintenance,
};

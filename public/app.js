'use strict';

const $ = id => document.getElementById(id);
const login = $('login'), modal = $('modal'), edit = $('edit');
let data = null, busy = false, requestId = 0, timer;
let rows = new Map();
let view = 'devices', logQuery = '';
let speedRun = null, speedHistory = [];
const filters = $('filters');

function element(tag, text, css) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (css) node.className = css;
  return node;
}

function toast(text) {
  clearTimeout(timer);
  $('toast').textContent = text;
  $('toast').hidden = false;
  timer = setTimeout(() => { $('toast').hidden = true; }, 3200);
}

async function api(path, payload) {
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), 15000);
  let response, body;
  try {
    response = await fetch(location.pathname.replace(/\/$/, '') + '/api/' + path, {
      method: payload ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
      redirect: 'error', signal: abort.signal,
      headers: payload ? {'Content-Type':'application/json'} : {},
      body: JSON.stringify(payload)
    });
    body = await response.json().catch(() => null);
  } catch {
    throw new Error('无法连接服务器，请检查网络后重试。');
  } finally {
    clearTimeout(timeout);
  }
  if (!response.ok || !body || body.error || (payload && !body.ok)) {
    const error = new Error(body?.error || `请求失败（${response.status}）`);
    error.status = response.status;
    throw error;
  }
  return body;
}

function signedOut(message = '') {
  stopSpeedtest(true);
  speedHistory = [];
  resetSpeedUI();
  if (modal.open) modal.close();
  data = null;
  filters.reset();
  logQuery = '';
  setView('devices');
  resetLogRows();
  clearSubscription();
  rows.clear();
  $('rows').replaceChildren();
  for (const id of ['up','down','enabled','online','sync','udpStatus','udpUp','udpDown','udpOnline','tcpOnline','activeDevices','version','hostAge','serviceAge','cpu','processCpu','ram','ramSize','rss']) $(id).textContent = '';
  $('monitor').hidden = true;
  $('cpuBar').value = $('ramBar').value = 0;
  $('panel').hidden = true;
  $('entry').hidden = login.hidden = false;
  $('loading').hidden = $('toast').hidden = true;
  $('loginError').textContent = message;
  login.reset();
}

async function refresh(manual = false) {
  if (view === 'speed') return;
  const ticket = ++requestId;
  $('refresh').disabled = true;
  const currentView = view;
  try {
    const next = await api(currentView === 'logs' ? 'logs' + logQuery : 'me');
    if (ticket !== requestId) return;
    if (currentView === 'logs') renderLogs(next);
    else {
      data = next;
      render();
    }
    $('entry').hidden = true;
    $('panel').hidden = false;
    $('sync').textContent = new Date().toLocaleTimeString('zh-CN') + ' 更新';
    $('sync').className = '';
    if (manual) toast('数据已刷新');
  } catch (error) {
    if (ticket !== requestId) return;
    if (error.status === 401) signedOut(data ? '登录已过期，请重新登录。' : '');
    else if (!data) signedOut(error.message);
    else {
      if (currentView === 'logs' && !$('logRows').childElementCount) $('logStatus').textContent = error.message;
      $('sync').textContent = currentView === 'logs' ? '日志刷新失败' : '刷新失败，显示上次数据';
      $('sync').className = 'error';
      if (manual) toast(error.message);
    }
  } finally {
    if (ticket === requestId) $('refresh').disabled = false;
  }
}

async function save(path, payload, message) {
  if (busy) return;
  busy = true;
  ++requestId; // Ignore an older poll that could undo this update.
  const form = modal.open ? edit : login;
  const errorBox = $(modal.open ? 'error' : 'loginError');
  errorBox.textContent = '';
  const controls = [...form.elements, ...filters.elements, $('devicesTab'), $('speedTab'), $('logsTab'), $('clearLogs'),
    $('refresh'), $('logout'), $('add'), ...$('rows').querySelectorAll('button:enabled')];
  controls.forEach(node => { node.disabled = true; });
  try {
    await api(path, payload);
    if (path === 'logs/clear') resetLogRows('正在刷新…');
    if (modal.open) modal.close();
    login.reset();
    if (path === 'logout') signedOut();
    else await refresh();
    if (message && (data || path === 'logout')) toast(message);
  } catch (error) {
    if (error.status === 401 && path !== 'login') signedOut(error.message);
    else if (path === 'logout') toast(error.message);
    else errorBox.textContent = error.message;
  } finally {
    busy = false;
    controls.forEach(node => { node.disabled = false; });
  }
}

function setView(next) {
  if (view === 'speed' && next !== 'speed') stopSpeedtest(true);
  view = next;
  $('devicesTab').setAttribute('aria-pressed', String(next === 'devices'));
  $('speedTab').setAttribute('aria-pressed', String(next === 'speed'));
  $('logsTab').setAttribute('aria-pressed', String(next === 'logs'));
  $('devicesView').hidden = next !== 'devices';
  $('speedView').hidden = next !== 'speed';
  $('logsView').hidden = next !== 'logs';
  $('refresh').hidden = next === 'speed';
  $('heading').textContent = next === 'logs' ? '日志管理' : next === 'speed' ? '测速测试' : '使用概览';
  $('sync').textContent = '';
}

function resetLogRows(message = '') {
  $('logRows').replaceChildren();
  $('logStatus').textContent = message;
}

function switchView(next) {
  if (busy || !data || view === next) return;
  setView(next);
  if (next === 'logs') resetLogRows('正在加载日志…');
  if (next !== 'speed') refresh();
}
$('devicesTab').onclick = () => switchView('devices');
$('speedTab').onclick = () => switchView('speed');
$('logsTab').onclick = () => switchView('logs');

function applyFilters() {
  if (busy || view !== 'logs') return;
  const values = Object.fromEntries(new FormData(filters));
  const params = new URLSearchParams();
  for (const key of ['type','device','ip']) {
    const value = values[key].trim();
    if (value) params.set(key, value);
  }
  const from = Date.parse(values.from), to = Date.parse(values.to);
  if (from > to) {
    toast('开始时间不能晚于结束时间。');
    filters.elements.from.focus();
    return;
  }
  if (Number.isFinite(from)) params.set('from', from);
  if (Number.isFinite(to)) params.set('to', to + 59999);
  const query = params.toString();
  logQuery = query ? '?' + query : '';
  $('sync').textContent = '';
  resetLogRows('正在查询日志…');
  refresh();
}
filters.onsubmit = event => { event.preventDefault(); applyFilters(); };
$('resetFilters').onclick = () => { filters.reset(); applyFilters(); };
$('clearLogs').onclick = () => openForm('清空全部日志？',
  '将清空所有历史日志，包括当前筛选范围以外的记录。此操作不可撤销，系统将保留一条清空审计记录。',
  '确认清空', () => save('logs/clear', {confirm:true}, '已清空历史日志，保留清空审计记录'), true);

const logTypes = new Map([['system','系统'], ['access','访问'], ['proxy','代理'], ['error','错误']]);
const logLevels = new Map([['info','信息'], ['warn','警告'], ['warning','警告'], ['error','错误'], ['debug','调试']]);
function renderLogs({enabled, retention, entries}) {
  const nodes = entries.map(entry => {
    const row = element('article', null, 'log');
    const type = logTypes.get(entry.type) || entry.type;
    const level = logLevels.get(entry.level) || entry.level;
    const tone = entry.type === 'error' || level === '错误' ? ' danger' : level === '警告' ? ' warn' : '';
    const summary = element('div');
    summary.append(element('strong', entry.event));
    if (entry.detail) summary.append(element('small', typeof entry.detail === 'string' ? entry.detail : JSON.stringify(entry.detail)));
    const source = element('div');
    if (entry.device || entry.deviceId != null) source.append(element('small', '设备：' + (entry.device || '#' + entry.deviceId)));
    if (entry.ip) source.append(element('small', 'IP：' + entry.ip));
    row.append(element('time', new Date(entry.time).toLocaleString('zh-CN', {hour12:false})),
      element('span', [type,level].filter(Boolean).join(' · '), 'pill' + tone), summary, source);
    return row;
  });
  if (!nodes.length) nodes.push(element('div', logQuery ? '没有符合筛选条件的日志' : '暂无日志记录', 'empty'));
  $('logRows').replaceChildren(...nodes);
  $('logStatus').textContent = `日志记录${enabled ? '已启用' : '已关闭'} · 保留 ${retention} 天 · 当前显示 ${entries.length} 条`;
}

function bytes(n) {
  if (!Number.isFinite(n)) return '—';
  const units = ['B','KiB','MiB','GiB','TiB','PiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${Number(n.toFixed(2))} ${units[i]}`;
}

function hideUrl() {
  $('url').type = 'password';
  $('reveal').textContent = '显示';
}

function clearSubscription() {
  $('subscription').hidden = true;
  $('url').value = '';
  $('format').value = '';
  $('format').onchange = null;
  hideUrl();
}

function duration(seconds) {
  if (!Number.isFinite(seconds)) return '—';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds / 3600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  if (days) return `${days} 天 ${hours} 小时`;
  if (hours) return `${hours} 小时 ${minutes} 分`;
  return `${minutes} 分 ${Math.floor(seconds % 60)} 秒`;
}

function renderMonitor(server) {
  $('monitor').hidden = !server;
  if (!server) { $('version').textContent = ''; return; }
  const percent = n => Number.isFinite(n) ? `${n.toFixed(1)}%` : '—';
  const memory = server.memoryTotal > 0 && Number.isFinite(server.memoryUsed)
    ? 100 * server.memoryUsed / server.memoryTotal : null;
  $('hostAge').textContent = duration(server.uptimeSeconds);
  $('serviceAge').textContent = duration(server.serviceSeconds);
  $('cpu').textContent = server.cpuPercent == null && server.serviceSeconds < 3 ? '采样中' : percent(server.cpuPercent);
  $('processCpu').textContent = percent(server.processCpuPercent);
  $('ram').textContent = percent(memory);
  $('ramSize').textContent = `${bytes(server.memoryUsed)} / ${bytes(server.memoryTotal)}`;
  $('rss').textContent = bytes(server.rss);
  for (const [id,value] of [['cpuBar',server.cpuPercent],['ramBar',memory]]) {
    $(id).value = value ?? 0;
    $(id).hidden = !Number.isFinite(value);
    $(id).classList.toggle('high',value >= 90);
  }
  $('version').textContent = [`v${server.version}`,server.runtime,server.platform,server.build].filter(Boolean).join(' · ');
}

function render() {
  const {devices} = data;
  renderMonitor(data.server);
  $('down').textContent = bytes(data.down);
  $('up').textContent = bytes(data.up);
  const online = devices.reduce((sum, d) => sum + d.online, 0);
  const udpOnline = devices.reduce((sum, d) => sum + d.udpOnline, 0);
  $('online').textContent = online;
  $('tcpOnline').textContent = Math.max(0, online - udpOnline);
  $('activeDevices').textContent = devices.filter(d => d.online > 0).length;
  $('enabled').textContent = devices.filter(d => d.enabled).length + ' / ' + devices.length;
  $('udpStatus').textContent = data.udpEnabled ? '全局 UDP 已开启' : '全局 UDP 已关闭';
  $('udpStatus').className = data.udpEnabled ? 'pill' : 'pill off';
  $('udpDown').textContent = bytes(data.udpDown);
  $('udpUp').textContent = bytes(data.udpUp);
  $('udpOnline').textContent = udpOnline;
  const list = $('rows');
  const current = new Map();
  let index = 0;
  for (const item of devices) {
    const key = JSON.stringify([data.udpEnabled, item]);
    const row = rows.get(key) || makeRow(item);
    current.set(key, row);
    if (list.children[index] !== row) list.insertBefore(row, list.children[index] || null);
    index++;
  }
  rows = current;
  while (list.children.length > index) list.lastChild.remove();
  if (!index) {
    const empty = element('div', null, 'empty');
    empty.append(element('strong', '暂无设备记录'),
      element('p', '点击「添加设备」，为第一台设备创建独立订阅。'));
    list.append(empty);
  }
}

function makeRow(item) {
  const row = element('article', null, 'row');
  function cell(main, sub) {
    const box = element('div');
    box.append(main, element('small', sub));
    row.append(box);
  }
  cell(element('strong', item.name), '最近订阅客户端：' + (item.client || '暂无记录'));
  cell(element('span', item.enabled ? '已启用' : '已停用', item.enabled ? 'pill' : 'pill off'), `${item.online} 个连接`);
  cell('下载 ' + bytes(item.down), '上传 ' + bytes(item.up));
  cell(item.ip || '暂无 IP', item.last ? '最近活动：' + new Date(item.last).toLocaleString('zh-CN', {hour12:false}) : '暂无活动记录');
  const actions = element('div', null, 'actions');
  row.append(actions);
  function button(label, fn, css) {
    const node = element('button', label, css);
    node.onclick = () => { if (!busy) fn(); };
    actions.append(node);
  }
  button('订阅', () => subscription(item), 'primary');
  button('重命名', () => deviceName(item));
  const label = item.enabled ? '禁用' : '恢复';
  button(label, () => openForm(label + ' · ' + item.name, '此操作影响使用该设备凭据的所有客户端。', label, () =>
    save('device', {id:item.id, action:'toggle'}, '设备已' + label), item.enabled));
  button('重置', () => openForm('重置订阅 · ' + item.name, '旧地址和凭据将永久失效，请在该设备上重新导入新订阅。', '确认重置', () =>
    save('device', {id:item.id, action:'rotate'}, '订阅已重置，请重新导入'), true), 'danger');

  const protocols = element('div', null, 'protocols');
  function traffic(protocol, down, up, online) {
    const group = element('div');
    group.append(element('b', protocol), element('span', '下载 ' + bytes(down)),
      element('span', '上传 ' + bytes(up)), element('span', `${online} 个连接`));
    protocols.append(group);
  }
  traffic('TCP', item.down - item.udpDown, item.up - item.udpUp, item.online - item.udpOnline);
  traffic('UDP', item.udpDown, item.udpUp, item.udpOnline);
  const state = item.udpEnabled ? 'UDP 已开启' : 'UDP 已关闭';
  const toggle = element('button', data.udpEnabled ? state : state + '（全局关闭）', 'udp-switch');
  toggle.setAttribute('role', 'switch');
  toggle.setAttribute('aria-label', item.name + ' 的 UDP 设置');
  toggle.setAttribute('aria-checked', String(item.udpEnabled));
  toggle.disabled = !data.udpEnabled;
  if (toggle.disabled) toggle.title = '全局 UDP 已关闭，设备设置暂不生效';
  toggle.onclick = () => {
    if (busy || !data?.udpEnabled) return;
    const action = item.udpEnabled ? '关闭 UDP' : '开启 UDP';
    openForm(action + ' · ' + item.name, '此操作仅修改该设备的 UDP 设置。确认后，请在客户端更新订阅。', action, () => {
      if (!data.udpEnabled) { $('error').textContent = '全局 UDP 已关闭，无法修改。'; return; }
      save('device', {id:item.id, action:'udp', enabled:!item.udpEnabled}, 'UDP 设置已更改，请在客户端更新订阅');
    });
  };
  protocols.append(toggle);
  row.append(protocols);
  return row;
}

function openForm(title, hint, action, submit, danger = false) {
  clearSubscription();
  $('title').textContent = title;
  $('hint').textContent = hint;
  $('fields').replaceChildren();
  $('error').textContent = '';
  $('confirm').textContent = action;
  $('confirm').className = danger ? 'primary danger' : 'primary';
  edit.onsubmit = event => {
    event.preventDefault();
    if (!busy) submit(Object.fromEntries(new FormData(edit)));
  };
  modal.showModal();
}

function subscription(item) {
  openForm('订阅 · ' + item.name, '复制地址后，在客户端中添加 URL 订阅。请勿分享凭据，多台设备共用会合并统计。', '复制地址', copyUrl);
  $('subscription').hidden = false;
  $('format').onchange = () => {
    const url = new URL(item.url);
    if ($('format').value) url.searchParams.set('format', $('format').value);
    $('url').value = url.href;
  };
  $('format').onchange();
  $('format').focus();
}
$('url').onclick = () => $('url').select();
$('reveal').onclick = () => {
  if ($('url').type === 'text') hideUrl();
  else {
    $('url').type = 'text';
    $('reveal').textContent = '隐藏';
  }
};
async function copyUrl() {
  const value = $('url').value;
  try {
    await navigator.clipboard.writeText(value);
    if (modal.open && $('url').value === value) {
      modal.close();
      toast('订阅地址已复制');
    }
  } catch {
    if (!modal.open || $('url').value !== value) return;
    if ($('url').type === 'password') $('reveal').click();
    $('url').focus();
    $('url').select();
    $('error').textContent = '浏览器未允许复制，请手动复制选中的地址。';
  }
}

function deviceName(item) {
  openForm(item ? '重命名设备' : '添加设备', '输入 1–40 个字符，方便辨认这台设备。', item ? '保存' : '添加', values => {
    const name = values.name.trim();
    if (!name) { $('error').textContent = '设备名称不能为空。'; return; }
    if (item) save('device', {id:item.id, action:'rename', name}, '设备已重命名');
    else save('devices', {name}, '设备已添加，点击「订阅」获取地址');
  });
  const box = element('label', '设备名称');
  const input = Object.assign(element('input'), {name:'name', value:item?.name || '', required:true,
    maxLength:40, autocomplete:'off', placeholder:'例如：我的手机'});
  box.append(input);
  $('fields').append(box);
  input.focus();
  input.select();
}
$('add').onclick = () => deviceName();
$('cancel').onclick = () => modal.close();
modal.oncancel = event => { if (busy) event.preventDefault(); };
modal.onclose = () => {
  if (modal.open) return;
  clearSubscription();
  $('fields').replaceChildren();
  $('title').textContent = $('error').textContent = '';
  edit.onsubmit = null;
};
login.onsubmit = event => {
  event.preventDefault();
  save('login', Object.fromEntries(new FormData(login)));
};
$('logout').onclick = () => save('logout', {}, '已退出登录');
$('refresh').onclick = () => refresh(true);
function formatMbps(bytesPerSec) {
  const mbps = (bytesPerSec * 8) / 1e6;
  return mbps >= 100 ? mbps.toFixed(1) + ' Mbps' : mbps.toFixed(2) + ' Mbps';
}

function formatMBs(bytesPerSec) {
  return (bytesPerSec / 1048576).toFixed(2) + ' MB/s';
}

function resetSpeedUI() {
  $('speedPing').textContent = '—';
  $('speedJitter').textContent = '最低 — · 抖动 —';
  $('speedDown').textContent = '—';
  $('speedDownSub').textContent = '等待测试';
  $('speedUp').textContent = '—';
  $('speedUpSub').textContent = '等待测试';
  $('speedState').textContent = '待开始';
  $('speedNote').textContent = '点击「开始测速」依次测试延迟、下载与上传';
  $('speedProgress').value = 0;
  renderSpeedHistory();
}

function renderSpeedHistory() {
  const list = $('speedRows');
  if (!speedHistory.length) {
    list.replaceChildren(element('div', '暂无测速记录', 'empty'));
    return;
  }
  list.replaceChildren(...speedHistory.map(item => {
    const row = element('div', null, 'speed-row');
    row.append(
      element('span', item.time),
      element('span', item.threads + ' 线程', 'pill off'),
      (() => { const d = element('div'); d.append(element('strong', item.ping), element('small', item.jitter)); return d; })(),
      (() => { const d = element('div'); d.append(element('strong', item.down), element('small', '下载')); return d; })(),
      (() => { const d = element('div'); d.append(element('strong', item.up), element('small', '上传')); return d; })()
    );
    return row;
  }));
}

function stopSpeedtest(silent = false) {
  if (!speedRun) return;
  const run = speedRun;
  run.stopped = true;
  speedRun = null;
  for (const a of run.aborts) { try { a.abort(); } catch {} }
  for (const x of run.xhrs) { try { x.abort(); } catch {} }
  $('speedStart').textContent = '开始测速';
  $('speedStart').className = 'primary';
  $('speedThreads').disabled = false;
  if (!silent) {
    $('speedState').textContent = '已中止';
    $('speedNote').textContent = '测速已手动停止';
  }
}

function makeRandomPayload(size) {
  const buf = new Uint8Array(size);
  for (let offset = 0; offset < size; offset += 65536) {
    crypto.getRandomValues(buf.subarray(offset, Math.min(offset + 65536, size)));
  }
  return buf;
}

async function measurePing(run, base) {
  $('speedState').textContent = '测试延迟中…';
  $('speedNote').textContent = '正在采样 HTTPS 往返延迟（1 次预热 + 8 次测量）';
  const samples = [];
  for (let i = 0; i < 9; i++) {
    if (run.stopped) return null;
    const abort = new AbortController();
    run.aborts.push(abort);
    const start = performance.now();
    const res = await fetch(base + 'ping?_=' + Date.now() + '_' + i, {
      credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: abort.signal
    });
    const elapsed = performance.now() - start;
    if (res.status === 401) { const err = new Error('登录已过期'); err.status = 401; throw err; }
    if (!res.ok) throw new Error(`延迟测试失败（${res.status}）`);
    await res.text();
    if (i > 0) {
      samples.push(elapsed);
      const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
      const min = Math.min(...samples);
      let jitter = 0;
      for (let j = 1; j < samples.length; j++) jitter += Math.abs(samples[j] - samples[j - 1]);
      if (samples.length > 1) jitter /= samples.length - 1;
      $('speedPing').textContent = avg.toFixed(1) + ' ms';
      $('speedJitter').textContent = `最低 ${min.toFixed(1)} ms · 抖动 ${jitter.toFixed(1)} ms`;
      $('speedProgress').value = Math.round((samples.length / 8) * 20);
    }
  }
  return {ping: $('speedPing').textContent, jitter: $('speedJitter').textContent};
}

async function measureDownload(run, base, threads) {
  $('speedState').textContent = '测试下载中…';
  $('speedNote').textContent = `正在使用 ${threads} 条 HTTPS 流下载测速（持续 6 秒）`;
  const duration = 6000;
  const start = performance.now();
  let received = 0;
  let authExpired = false;
  const phaseAborts = [];
  const ticker = setInterval(() => {
    const elapsed = Math.max((performance.now() - start) / 1000, 0.05);
    const rate = received / elapsed;
    $('speedDown').textContent = formatMbps(rate);
    $('speedDownSub').textContent = `${formatMBs(rate)} · 已接收 ${bytes(received)}`;
    $('speedProgress').value = 20 + Math.min(40, Math.round((elapsed / (duration / 1000)) * 40));
  }, 150);
  const deadline = setTimeout(() => {
    for (const a of phaseAborts) { try { a.abort(); } catch {} }
  }, duration);
  async function worker(index) {
    while (!run.stopped && performance.now() - start < duration) {
      const abort = new AbortController();
      run.aborts.push(abort);
      phaseAborts.push(abort);
      try {
        const res = await fetch(base + 'download?mb=16&_=' + Date.now() + '_' + index + '_' + Math.random(), {
          credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: abort.signal
        });
        if (res.status === 401) { authExpired = true; return; }
        if (!res.ok) break;
        const reader = res.body.getReader();
        for (;;) {
          const {done, value} = await reader.read();
          if (done) break;
          received += value.byteLength;
        }
      } catch {
        break;
      }
    }
  }
  try {
    await Promise.all(Array.from({length: threads}, (_, i) => worker(i)));
  } finally {
    clearInterval(ticker);
    clearTimeout(deadline);
  }
  if (authExpired) { const err = new Error('登录已过期'); err.status = 401; throw err; }
  if (run.stopped) return null;
  const elapsed = Math.max((performance.now() - start) / 1000, 0.05);
  const rate = received / elapsed;
  const label = formatMbps(rate);
  $('speedDown').textContent = label;
  $('speedDownSub').textContent = `${formatMBs(rate)} · 已接收 ${bytes(received)}`;
  $('speedProgress').value = 60;
  return label;
}

async function measureUpload(run, base, threads) {
  $('speedState').textContent = '测试上传中…';
  $('speedNote').textContent = `正在使用 ${threads} 条 HTTPS 流上传测速（持续 6 秒）`;
  const duration = 6000;
  const payload = makeRandomPayload(1024 * 1024);
  const start = performance.now();
  let sent = 0;
  let authExpired = false;
  const phaseXhrs = [];
  const ticker = setInterval(() => {
    const elapsed = Math.max((performance.now() - start) / 1000, 0.05);
    const rate = sent / elapsed;
    $('speedUp').textContent = formatMbps(rate);
    $('speedUpSub').textContent = `${formatMBs(rate)} · 已发送 ${bytes(sent)}`;
    $('speedProgress').value = 60 + Math.min(40, Math.round((elapsed / (duration / 1000)) * 40));
  }, 150);
  const deadline = setTimeout(() => {
    for (const x of phaseXhrs) { try { x.abort(); } catch {} }
  }, duration);
  function sendOnce() {
    return new Promise(resolve => {
      const xhr = new XMLHttpRequest();
      run.xhrs.push(xhr);
      phaseXhrs.push(xhr);
      let last = 0;
      xhr.upload.onprogress = e => {
        if (e.loaded > last) { sent += e.loaded - last; last = e.loaded; }
      };
      xhr.onload = () => {
        if (xhr.status === 401) authExpired = true;
        resolve(xhr.status >= 200 && xhr.status < 300);
      };
      xhr.onerror = xhr.onabort = () => resolve(false);
      xhr.open('POST', base + 'upload?_=' + Date.now() + '_' + Math.random());
      xhr.withCredentials = true;
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.send(payload);
    });
  }
  async function worker() {
    while (!run.stopped && performance.now() - start < duration) {
      const ok = await sendOnce();
      if (!ok || authExpired) break;
    }
  }
  try {
    await Promise.all(Array.from({length: threads}, () => worker()));
  } finally {
    clearInterval(ticker);
    clearTimeout(deadline);
  }
  if (authExpired) { const err = new Error('登录已过期'); err.status = 401; throw err; }
  if (run.stopped) return null;
  const elapsed = Math.max((performance.now() - start) / 1000, 0.05);
  const rate = sent / elapsed;
  const label = formatMbps(rate);
  $('speedUp').textContent = label;
  $('speedUpSub').textContent = `${formatMBs(rate)} · 已发送 ${bytes(sent)}`;
  $('speedProgress').value = 100;
  return label;
}

async function startSpeedtest() {
  if (speedRun) { stopSpeedtest(); return; }
  if (busy || !data) return;
  const threads = Number($('speedThreads').value) || 2;
  const base = location.pathname.replace(/\/$/, '') + '/api/speedtest/';
  const run = {aborts: [], xhrs: [], stopped: false};
  speedRun = run;
  $('speedStart').textContent = '停止测速';
  $('speedStart').className = 'primary danger';
  $('speedThreads').disabled = true;
  $('speedPing').textContent = $('speedDown').textContent = $('speedUp').textContent = '—';
  $('speedJitter').textContent = '最低 — · 抖动 —';
  $('speedDownSub').textContent = $('speedUpSub').textContent = '等待测试';
  $('speedProgress').value = 0;
  try {
    const ping = await measurePing(run, base);
    if (!ping || run.stopped) return;
    const down = await measureDownload(run, base, threads);
    if (!down || run.stopped) return;
    const up = await measureUpload(run, base, threads);
    if (!up || run.stopped) return;
    $('speedState').textContent = '测试完成';
    $('speedNote').textContent = new Date().toLocaleTimeString('zh-CN') + ' 完成本次测速';
    speedHistory.unshift({
      time: new Date().toLocaleTimeString('zh-CN', {hour12:false}),
      threads, ping: ping.ping, jitter: ping.jitter, down, up
    });
    if (speedHistory.length > 10) speedHistory.length = 10;
    renderSpeedHistory();
    toast('网络测速完成');
  } catch (error) {
    if (run.stopped) return;
    if (error.status === 401) signedOut('登录已过期，请重新登录。');
    else {
      $('speedState').textContent = '测试失败';
      $('speedNote').textContent = error.message || '网络请求异常';
      toast(error.message || '测速失败');
    }
  } finally {
    if (speedRun === run) {
      speedRun = null;
      $('speedStart').textContent = '开始测速';
      $('speedStart').className = 'primary';
      $('speedThreads').disabled = false;
    }
  }
}
$('speedStart').onclick = startSpeedtest;

function poll() {
  if (data && view !== 'speed' && !document.hidden && !busy && !modal.open && !$('refresh').disabled) refresh();
}
setInterval(() => { if (view === 'devices') poll(); }, 5000);
setInterval(() => { if (view === 'logs') poll(); }, 15000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hideUrl();
  else poll();
});
refresh();

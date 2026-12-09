let token = localStorage.getItem('wg_token') || '';

function toast(message, isError = false) {
  const el = document.getElementById('toast');
  el.textContent = message;
  el.className = 'toast show' + (isError ? ' error' : '');
  setTimeout(() => { el.className = 'toast'; }, 2600);
}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (token) headers['Authorization'] = 'Bearer ' + token;
  const res = await fetch(path, Object.assign({}, options, { headers, credentials: 'same-origin' }));
  if (res.status === 401) {
    document.getElementById('token-card').style.display = 'block';
    throw new Error('需要管理员令牌或登录');
  }
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch (e) {}
    throw new Error(detail);
  }
  const ct = res.headers.get('content-type') || '';
  return ct.includes('json') ? res.json() : res;
}

function saveToken() {
  token = document.getElementById('token-input').value.trim();
  localStorage.setItem('wg_token', token);
  document.getElementById('token-card').style.display = 'none';
  boot();
}

function copyText(text) {
  navigator.clipboard.writeText(text).then(() => toast('已复制')).catch(() => toast('复制失败', true));
}

function fmtBytes(n) {
  if (!n) return '0';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return (n / Math.pow(1024, i)).toFixed(1) + units[i];
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showModal(title, body) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').textContent = body;
  document.getElementById('modal').style.display = 'flex';
}
function closeModal() { document.getElementById('modal').style.display = 'none'; }

async function loadSettings() {
  const s = await api('/api/settings');
  ['listen_port', 'address', 'public_host', 'dns', 'mtu', 'client_allowed_ips', 'post_up', 'post_down'].forEach(k => {
    const el = document.getElementById('s-' + k);
    if (el) el.value = s[k] ?? '';
  });
  document.getElementById('s-public_key').textContent = s.public_key;
}

async function saveSettings() {
  const payload = {};
  ['listen_port', 'address', 'public_host', 'dns', 'mtu', 'client_allowed_ips', 'post_up', 'post_down'].forEach(k => {
    const el = document.getElementById('s-' + k);
    payload[k] = (el.type === 'number') ? Number(el.value) : el.value;
  });
  try { await api('/api/settings', {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)}); toast('设置已保存'); loadSettings(); }
  catch (e) { toast(e.message, true); }
}

async function regenServerKey() {
  if (!confirm('重新生成服务端密钥会让所有客户端配置失效，确定继续？')) return;
  try { await api('/api/settings/regenerate-key', {method:'POST'}); toast('服务端密钥已更新，请重新下载所有客户端配置'); loadSettings(); }
  catch (e) { toast(e.message, true); }
}

async function showTrafficRules() {
  try {
    const r = await api('/api/server/traffic-rules');
    showModal('限速规则（加入 PostUp / PostDown）', '# PostUp:\n' + r.up + '\n# PostDown:\n' + r.down);
  } catch (e) { toast(e.message, true); }
}

async function loadPeers() {
  const peers = await api('/api/peers');
  const body = document.getElementById('peer-body');
  if (!peers.length) {
    body.innerHTML = '<tr><td colspan="8" class="muted">还没有 Peer，先在上方添加一个。</td></tr>';
    return;
  }
  body.innerHTML = peers.map(p => {
    const st = p.status || {};
    const online = st.last_handshake && st.last_handshake !== '1970-01-01T00:00:00+00:00';
    const usedGB = (p.quota_used_bytes / (1024**3)).toFixed(2);
    const quota = p.quota_gb ? `${usedGB} / ${p.quota_gb} GB` : `${usedGB} GB (不限)`;
    const limits = `${p.rx_limit_mbps || '—'} / ${p.tx_limit_mbps || '—'}`;
    return `<tr>
      <td><strong>${esc(p.name)}</strong>${p.notes ? `<br><span class="muted">${esc(p.notes)}</span>` : ''}</td>
      <td><code>${esc(p.address)}</code></td>
      <td>${fmtBytes(st.rx_bytes)} / ${fmtBytes(st.tx_bytes)}</td>
      <td>${quota}</td>
      <td>${limits}</td>
      <td>${st.last_handshake ? esc(st.last_handshake.replace('T',' ').slice(0,19)) : '<span class="muted">从未</span>'}</td>
      <td><span class="status-dot ${online ? 'on' : 'off'}"></span>${p.enabled ? (online ? '在线' : '离线') : '已禁用'}</td>
      <td><div class="row-actions">
        <button class="small ghost" onclick="showQR(${p.id}, '${esc(p.name)}')">二维码</button>
        <button class="small ghost" onclick="downloadConfig(${p.id})">配置</button>
        <button class="small ghost" onclick="viewUsage(${p.id}, '${esc(p.name)}')">流量图</button>
        <button class="small ghost" onclick="editLimits(${p.id},${p.rx_limit_mbps},${p.tx_limit_mbps},${p.quota_gb})">限额</button>
        <button class="small ghost" onclick="rotateKey(${p.id})">换密钥</button>
        <button class="small ghost" onclick="togglePeer(${p.id},${!p.enabled})">${p.enabled ? '禁用' : '启用'}</button>
        <button class="small danger ghost" onclick="deletePeer(${p.id})">删除</button>
      </div></td>
    </tr>`;
  }).join('');
}

async function addPeer() {
  const name = document.getElementById('p-name').value.trim();
  if (!name) return toast('请输入名称', true);
  const payload = {
    name,
    allowed_ips: document.getElementById('p-allowed').value.trim(),
    notes: document.getElementById('p-notes').value.trim(),
    rx_limit_mbps: Number(document.getElementById('p-rx').value) || 0,
    tx_limit_mbps: Number(document.getElementById('p-tx').value) || 0,
    quota_gb: Number(document.getElementById('p-quota').value) || 0,
    use_preshared_key: document.getElementById('p-psk').checked
  };
  try {
    await api('/api/peers', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
    toast('Peer 已创建，请下载配置');
    ['p-name','p-allowed','p-notes'].forEach(id => document.getElementById(id).value = '');
    loadPeers();
  } catch (e) { toast(e.message, true); }
}

async function editLimits(id, rx, tx, quota) {
  const r = prompt('下行限速 Mbit/s（0=不限）', rx);
  if (r === null) return;
  const t = prompt('上行限速 Mbit/s（0=不限）', tx);
  if (t === null) return;
  const q = prompt('配额 GB（0=不限）', quota);
  if (q === null) return;
  try {
    await api(`/api/peers/${id}`, {method:'PUT', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({rx_limit_mbps:Number(r)||0, tx_limit_mbps:Number(t)||0, quota_gb:Number(q)||0})});
    toast('限额已更新'); loadPeers();
  } catch (e) { toast(e.message, true); }
}

// ---------- mobile QR ----------
async function showQR(id, name) {
  try {
    const data = await api(`/api/peers/${id}/qrdata`);
    document.getElementById('qr-title').textContent = `扫码导入 · ${name}`;
    document.getElementById('qr-image').innerHTML = `<img src="${data.uri}" alt="WireGuard QR">`;
    const pid = id;
    document.getElementById('qr-actions').innerHTML =
      `<a class="btn" href="/api/peers/${pid}/qrcode?format=png&download=1" onclick="return authDownload(this)">下载 PNG</a>` +
      `<button class="ghost" onclick="copyText(document.getElementById('qr-config').value)">复制配置文本</button>`;
    // hidden textarea holding config for copy
    let ta = document.getElementById('qr-config');
    if (!ta) { ta = document.createElement('textarea'); ta.id = 'qr-config'; ta.style.display = 'none'; document.body.appendChild(ta); }
    ta.value = data.config;
    document.getElementById('qr-modal').style.display = 'flex';
  } catch (e) { toast(e.message, true); }
}
function closeQR() { document.getElementById('qr-modal').style.display = 'none'; }

// Add bearer token to direct-download links (fetch-based because <a> can't set headers).
function authDownload(link) {
  if (!token) return true; // cookie / no-auth mode: let the browser navigate
  fetch(link.href, { headers: { Authorization: 'Bearer ' + token } })
    .then(r => r.blob())
    .then(blob => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      const cd = 'qr-' + link.href.match(/peers\/(\d+)/)?.[1] + '.png';
      a.download = cd; a.click(); URL.revokeObjectURL(a.href);
    })
    .catch(e => toast(e.message, true));
  return false;
}

// ---------- traffic chart ----------
let currentChartPeer = null;
let currentChartName = '';
async function viewUsage(id, name) {
  currentChartPeer = id;
  currentChartName = name || ('Peer ' + id);
  document.getElementById('chart-title').textContent = `流量趋势 · ${currentChartName}`;
  document.getElementById('chart-modal').style.display = 'flex';
  await loadChart(id, '1h');
}
function closeChart() { document.getElementById('chart-modal').style.display = 'none'; }

async function loadChart(id, range) {
  if (id == null) return;
  try {
    const data = await api(`/api/peers/${id}/usage/chart?range=${range}`);
    document.querySelectorAll('.range-btn').forEach(b => b.classList.toggle('active', b.dataset.range === range));
    document.getElementById('chart-summary').innerHTML =
      `<div class="stat"><span class="label">下行合计</span><strong class="rx">↓ ${fmtBytes(data.total_rx_bytes)}</strong></div>` +
      `<div class="stat"><span class="label">上行合计</span><strong class="tx">↑ ${fmtBytes(data.total_tx_bytes)}</strong></div>` +
      `<div class="stat"><span class="label">采样点</span><strong>${data.points}</strong></div>`;
    document.getElementById('chart-canvas').innerHTML = renderChart(data.series);
    document.getElementById('chart-note').textContent = data.points
      ? '每个点为采样间隔内的增量流量（后台定时采样，默认每 60 秒一次）。'
      : '暂无采样记录；启动服务端并产生流量后，后台会定时采样。';
  } catch (e) { toast(e.message, true); }
}

function renderChart(series) {
  if (!series || series.length < 2) return '<div class="muted center" style="padding:40px 0">至少需要 2 个采样点才能绘制趋势图</div>';
  const W = 720, H = 300, pad = { l: 56, r: 16, t: 16, b: 34 };
  const plotW = W - pad.l - pad.r, plotH = H - pad.t - pad.b;
  const rx = series.map(s => s.rx_delta), tx = series.map(s => s.tx_delta);
  const max = Math.max(1, ...rx, ...tx);
  const n = series.length;
  const xAt = i => pad.l + (n === 1 ? 0 : (i / (n - 1)) * plotW);
  const yAt = v => pad.t + plotH - (v / max) * plotH;

  // horizontal grid + y labels
  let grid = '';
  for (let g = 0; g <= 4; g++) {
    const val = (max / 4) * g, y = yAt(val);
    grid += `<line x1="${pad.l}" y1="${y}" x2="${W - pad.r}" y2="${y}" class="grid-line"/>`;
    grid += `<text x="${pad.l - 8}" y="${y + 4}" text-anchor="end" class="axis-label">${fmtBytes(Math.round(val))}</text>`;
  }
  // x labels: first / middle / last
  const idxs = [...new Set([0, Math.floor((n - 1) / 2), n - 1])];
  idxs.forEach(i => {
    const label = series[i].time.slice(11, 16);
    const anchor = i === 0 ? 'start' : (i === n - 1 ? 'end' : 'middle');
    grid += `<text x="${xAt(i)}" y="${H - 10}" text-anchor="${anchor}" class="axis-label">${label}</text>`;
  });

  const path = arr => arr.map((v, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(' ');
  const area = arr => `${path(arr)} L${xAt(n - 1).toFixed(1)},${(pad.t + plotH).toFixed(1)} L${xAt(0).toFixed(1)},${(pad.t + plotH).toFixed(1)} Z`;

  return `<svg viewBox="0 0 ${W} ${H}" class="chart-svg" preserveAspectRatio="xMidYMid meet">
    ${grid}
    <path d="${area(rx)}" class="area-rx"/>
    <path d="${area(tx)}" class="area-tx"/>
    <path d="${path(rx)}" class="line-rx"/>
    <path d="${path(tx)}" class="line-tx"/>
    <circle cx="${xAt(n - 1)}" cy="${yAt(rx[n - 1])}" r="3.5" class="dot-rx"/>
    <circle cx="${xAt(n - 1)}" cy="${yAt(tx[n - 1])}" r="3.5" class="dot-tx"/>
  </svg>
  <div class="chart-legend"><span class="rx">● 下行 ↓</span><span class="tx">● 上行 ↑</span></div>`;
}

async function rotateKey(id) {
  if (!confirm('轮换后将作废旧公钥，需要重新下载该客户端配置。继续？')) return;
  try { await api(`/api/peers/${id}/rotate`, {method:'POST'}); toast('密钥已轮换'); loadPeers(); }
  catch (e) { toast(e.message, true); }
}

async function togglePeer(id, enabled) {
  try { await api(`/api/peers/${id}`, {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify({enabled})}); loadPeers(); }
  catch (e) { toast(e.message, true); }
}

async function deletePeer(id) {
  if (!confirm('确定删除这个 Peer？')) return;
  try { await api(`/api/peers/${id}`, {method:'DELETE'}); toast('已删除'); loadPeers(); }
  catch (e) { toast(e.message, true); }
}

async function downloadConfig(id) {
  try {
    const res = await api(`/api/peers/${id}/config`);
    const blob = await res.blob();
    const cd = res.headers.get('content-disposition') || '';
    const filename = cd.match(/filename="?([^";]+)"?/)?.[1] || 'peer.conf';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = filename; a.click();
    URL.revokeObjectURL(a.href);
    toast('配置已下载');
  } catch (e) { toast(e.message, true); }
}

async function bulkImport(dryRun) {
  const text = document.getElementById('bulk-input').value.trim();
  if (!text) return toast('请输入 CSV 或 JSON', true);
  const isJson = text.startsWith('[') || text.startsWith('{');
  let url, opts;
  if (isJson) {
    const parsed = JSON.parse(text);
    url = '/api/peers/import';
    opts = {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({rows: Array.isArray(parsed) ? parsed : [parsed], dry_run: dryRun})};
  } else {
    url = `/api/peers/import-csv?dry_run=${dryRun}`;
    opts = {method:'POST', headers:{'Content-Type':'text/plain'}, body: text};
  }
  try {
    const res = await api(url, opts);
    if (res.dry_run) {
      document.getElementById('bulk-result').innerHTML = `<div class="audit-item"><span class="action">预览</span><span>将创建 ${res.would_create} 个 Peer</span></div>` +
        res.rows.map(r => `<div class="audit-item"><span class="action">${esc(r.name)}</span><span class="${r.error ? 'muted' : ''}">${r.error || 'OK · ' + esc(r.allowed_ips || '无额外网段')}</span></div>`).join('');
    } else {
      toast(`已导入 ${res.created.length} 个 Peer`);
      document.getElementById('bulk-result').innerHTML = `<div class="audit-item"><span class="action">完成</span><span>创建: ${res.created.join(', ') || '无'} · 跳过: ${res.skipped}</span></div>`;
      loadPeers();
    }
  } catch (e) { toast(e.message, true); }
}

async function loadAudit() {
  const items = await api('/api/audit');
  document.getElementById('audit-list').innerHTML = items.length
    ? items.map(i => `<div class="audit-item"><time>${esc(i.timestamp)}</time><span class="action">${esc(i.action)}</span><span>${esc(i.detail)}</span></div>`).join('')
    : '<div class="muted">暂无记录</div>';
}

async function boot() {
  try {
    await api('/api/health');
    document.getElementById('api-status').textContent = '服务正常';
    document.getElementById('api-status').className = 'badge ok';
    const [me, auth] = await Promise.all([api('/api/me'), api('/api/auth/config')]);
    document.getElementById('identity').textContent = me.subject ? `👤 ${me.subject}` : '本地令牌';
    document.getElementById('identity').className = 'badge ' + (me.subject ? 'ok' : '');
    document.getElementById('auth-status').textContent = auth.oidc_enabled ? 'SSO 已启用' : (auth.token_auth ? '令牌认证' : '无认证');
    document.getElementById('auth-status').className = 'badge ' + (auth.oidc_enabled ? 'ok' : 'warn');
    if (!token && !me.subject && auth.token_auth) document.getElementById('token-card').style.display = 'block';
    await Promise.all([loadSettings(), loadPeers(), loadAudit()]);
  } catch (e) {
    if (e.message !== '需要管理员令牌或登录') toast(e.message, true);
  }
}
boot();

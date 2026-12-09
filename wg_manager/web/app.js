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
  const res = await fetch(path, Object.assign({}, options, { headers }));
  if (res.status === 401) {
    document.getElementById('token-card').style.display = 'block';
    throw new Error('需要管理员令牌');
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

async function loadSettings() {
  const s = await api('/api/settings');
  ['interface', 'listen_port', 'address', 'public_host', 'dns', 'mtu', 'client_allowed_ips', 'post_up', 'post_down'].forEach(k => {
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
  try {
    await api('/api/settings', {
      method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
    });
    toast('设置已保存');
    loadSettings();
  } catch (e) { toast(e.message, true); }
}

async function regenServerKey() {
  if (!confirm('重新生成服务端密钥会让所有客户端配置失效，确定继续？')) return;
  try {
    await api('/api/settings/regenerate-key', {method: 'POST'});
    toast('服务端密钥已更新，请重新下载所有客户端配置');
    loadSettings();
  } catch (e) { toast(e.message, true); }
}

async function loadPeers() {
  const peers = await api('/api/peers');
  const body = document.getElementById('peer-body');
  if (!peers.length) {
    body.innerHTML = '<tr><td colspan="7" class="muted">还没有 Peer，先在上方添加一个。</td></tr>';
    return;
  }
  body.innerHTML = peers.map(p => {
    const st = p.status || {};
    const online = st.last_handshake && st.last_handshake !== '1970-01-01T00:00:00+00:00';
    return `<tr>
      <td><strong>${esc(p.name)}</strong>${p.notes ? `<br><span class="muted">${esc(p.notes)}</span>` : ''}</td>
      <td><code>${esc(p.address)}</code></td>
      <td><code title="${esc(p.public_key)}">${esc(p.public_key.slice(0, 12))}…</code></td>
      <td>${st.last_handshake ? esc(st.last_handshake.replace('T', ' ').slice(0, 19)) : '<span class="muted">从未</span>'}</td>
      <td>${fmtBytes(st.rx_bytes)} / ${fmtBytes(st.tx_bytes)}</td>
      <td><span class="status-dot ${online ? 'on' : 'off'}"></span>${p.enabled ? (online ? '在线' : '离线') : '已禁用'}</td>
      <td><div class="row-actions">
        <button class="small ghost" onclick="downloadConfig(${p.id})">配置</button>
        <button class="small ghost" onclick="rotateKey(${p.id})">轮换密钥</button>
        <button class="small ghost" onclick="togglePeer(${p.id}, ${!p.enabled})">${p.enabled ? '禁用' : '启用'}</button>
        <button class="small danger ghost" onclick="deletePeer(${p.id})">删除</button>
      </div></td>
    </tr>`;
  }).join('');
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function addPeer() {
  const name = document.getElementById('p-name').value.trim();
  if (!name) return toast('请输入名称', true);
  const payload = {
    name,
    allowed_ips: document.getElementById('p-allowed').value.trim(),
    notes: document.getElementById('p-notes').value.trim(),
    use_preshared_key: document.getElementById('p-psk').checked
  };
  try {
    await api('/api/peers', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)});
    toast('Peer 已创建，请下载配置');
    document.getElementById('p-name').value = '';
    document.getElementById('p-allowed').value = '';
    document.getElementById('p-notes').value = '';
    loadPeers();
  } catch (e) { toast(e.message, true); }
}

async function rotateKey(id) {
  if (!confirm('轮换后将作废旧公钥，需要重新下载该客户端配置。继续？')) return;
  try { await api(`/api/peers/${id}/rotate`, {method: 'POST'}); toast('密钥已轮换'); loadPeers(); }
  catch (e) { toast(e.message, true); }
}

async function togglePeer(id, enabled) {
  try { await api(`/api/peers/${id}`, {method:'PUT', headers:{'Content-Type':'application/json'}, body: JSON.stringify({enabled})}); loadPeers(); }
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
    document.getElementById('auth-status').textContent = token ? '已认证' : '无令牌模式';
    document.getElementById('auth-status').className = 'badge ' + (token ? 'ok' : 'warn');
    await Promise.all([loadSettings(), loadPeers(), loadAudit()]);
  } catch (e) {
    if (e.message !== '需要管理员令牌') toast(e.message, true);
  }
}
boot();

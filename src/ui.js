export const HTML = String.raw`<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>BAOSTAT SMM Panel</title>
  <style>
    :root{--bg:#0b1020;--card:#131b31;--line:#253252;--text:#e6ecff;--muted:#93a4d4;--accent:#3b82f6}
    body.light{--bg:#f4f7fb;--card:#ffffff;--line:#dce3f0;--text:#0f172a;--muted:#5b6b8c;--accent:#2563eb}
    *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}
    .wrap{max-width:1120px;margin:0 auto;padding:14px}
    .wrap.boxed{max-width:860px}
    .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin-bottom:12px}
    .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
    .tabs{display:flex;gap:6px;overflow:auto;padding-bottom:4px;margin-bottom:12px}
    button,input,select,textarea{background:transparent;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 11px;font-size:13px}
    select option{background:#0f172a;color:#e6ecff}
    button{cursor:pointer} button.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
    button.active{background:var(--accent);border-color:var(--accent);color:#fff}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}
    .muted{color:var(--muted);font-size:13px}
    table{width:100%;border-collapse:collapse;font-size:13px} th,td{border-bottom:1px solid var(--line);padding:8px;text-align:left}
    .modal{position:fixed;inset:0;background:rgba(0,0,0,.65);display:none;align-items:center;justify-content:center;padding:16px;z-index:50}
    .modal.show{display:flex}
    .toast{position:fixed;right:16px;bottom:16px;background:#1d4ed8;color:#fff;padding:10px 14px;border-radius:10px;display:none;z-index:60}
    .hide{display:none}
  </style>
</head>
<body>
<div id="mainWrap" class="wrap">
  <div id="bannerBox" class="card hide"></div>

  <div id="authBox" class="card hide">
    <h3 style="margin:0 0 10px">Đăng nhập / Đăng ký</h3>
    <div class="row">
      <input id="authEmail" type="email" placeholder="Email" />
      <input id="authPass" type="password" placeholder="Mật khẩu (>=6 ký tự)" />
      <input id="authRef" placeholder="Mã giới thiệu (tuỳ chọn)" />
      <button class="primary" onclick="auth('login')">Đăng nhập</button>
      <button onclick="auth('register')">Đăng ký</button>
    </div>
  </div>

  <div id="appBox" class="hide">
    <div class="card row" style="justify-content:space-between">
      <div>
        <strong id="uEmail"></strong>
        <div class="muted">Số dư: <span id="uBal">0đ</span> · Giảm: <span id="uDisc">0%</span> · Role: <span id="uRole">user</span></div>
      </div>
      <div class="row">
        <button onclick="openThemeModal()">Giao diện</button>
        <button onclick="logout()">Đăng xuất</button>
      </div>
    </div>

    <div id="tabBar" class="tabs"></div>

    <section id="tab-home" class="tab-panel card"></section>
    <section id="tab-order" class="tab-panel card hide"></section>
    <section id="tab-history" class="tab-panel card hide"></section>
    <section id="tab-deposit" class="tab-panel card hide"></section>
    <section id="tab-logs" class="tab-panel card hide"></section>
    <section id="tab-prices" class="tab-panel card hide"></section>
    <section id="tab-support" class="tab-panel card hide"></section>
    <section id="tab-ref" class="tab-panel card hide"></section>
    <section id="tab-account" class="tab-panel card hide"></section>
    <section id="tab-admin" class="tab-panel card hide"></section>
  </div>
</div>

<div id="popupModal" class="modal">
  <div class="card" style="max-width:460px;width:100%">
    <h3 id="popupTitle" style="margin-top:0"></h3>
    <p id="popupBody" class="muted"></p>
    <div class="row" style="justify-content:flex-end">
      <button onclick="dismissPopupToday()">Không hiện lại hôm nay</button>
      <button class="primary" onclick="closePopup()">Đóng</button>
    </div>
  </div>
</div>

<div id="themeModal" class="modal">
  <div class="card" style="max-width:420px;width:100%">
    <h3 style="margin-top:0">Cài đặt giao diện</h3>
    <div class="row" style="margin-bottom:10px">
      <button onclick="setTheme('dark')">Dark Mode</button>
      <button onclick="setTheme('light')">Light Mode</button>
    </div>
    <div class="row" style="margin-bottom:12px">
      <button onclick="setLayout('fluid')">Fluid</button>
      <button onclick="setLayout('boxed')">Boxed</button>
    </div>
    <button class="primary" onclick="document.getElementById('themeModal').classList.remove('show')">Xong</button>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
const state = { user: null, settings: {}, services: [], platform: 'All', adminData: null };
const fmt = (n) => Number(n || 0).toLocaleString('vi-VN') + 'đ';

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg; el.style.display = 'block';
  clearTimeout(window._t); window._t = setTimeout(() => el.style.display = 'none', 2600);
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Lỗi API');
  return data;
}

function setTheme(mode) {
  localStorage.setItem('smm_theme', mode);
  document.body.classList.toggle('light', mode === 'light');
}
function setLayout(mode) {
  localStorage.setItem('smm_layout', mode);
  document.getElementById('mainWrap').classList.toggle('boxed', mode === 'boxed');
}
function openThemeModal() { document.getElementById('themeModal').classList.add('show'); }
function closePopup() { document.getElementById('popupModal').classList.remove('show'); }
function dismissPopupToday() {
  localStorage.setItem('hide_popup_date', new Date().toISOString().slice(0, 10));
  closePopup();
}

function switchTab(id) {
  document.querySelectorAll('.tab-panel').forEach((el) => el.classList.add('hide'));
  document.getElementById('tab-' + id)?.classList.remove('hide');
  document.querySelectorAll('#tabBar button').forEach((b) => b.classList.toggle('active', b.dataset.tab === id));
  if (id === 'history') loadOrders();
  if (id === 'deposit') loadDeposits();
  if (id === 'logs') loadLogs();
  if (id === 'prices') renderPrices();
  if (id === 'support') loadTickets();
  if (id === 'ref') renderRef();
  if (id === 'admin') loadAdmin();
}

async function boot() {
  setTheme(localStorage.getItem('smm_theme') || 'dark');
  setLayout(localStorage.getItem('smm_layout') || 'fluid');

  const data = await api('/api/bootstrap');
  state.user = data.user; state.settings = data.settings || {}; state.services = data.services || [];

  const banner = document.getElementById('bannerBox');
  if (state.settings.banner) { banner.textContent = state.settings.banner; banner.classList.remove('hide'); }

  const today = new Date().toISOString().slice(0, 10);
  if (state.settings.popup_enabled === '1' && localStorage.getItem('hide_popup_date') !== today) {
    document.getElementById('popupTitle').textContent = state.settings.popup_title || 'Thông báo chung';
    document.getElementById('popupBody').textContent = state.settings.popup_body || '';
    document.getElementById('popupModal').classList.add('show');
  }

  if (!state.user) {
    document.getElementById('authBox').classList.remove('hide');
    document.getElementById('appBox').classList.add('hide');
    return;
  }

  document.getElementById('authBox').classList.add('hide');
  document.getElementById('appBox').classList.remove('hide');
  document.getElementById('uEmail').textContent = state.user.email;
  document.getElementById('uBal').textContent = fmt(state.user.balance);
  document.getElementById('uDisc').textContent = (state.user.discount || 0) + '%';
  document.getElementById('uRole').textContent = state.user.role;

  const tabs = [
    ['home', 'Trang chủ'], ['order', 'Đặt đơn'], ['history', 'Lịch sử đơn'],
    ['deposit', 'Nạp tiền'], ['logs', 'Nhật ký'], ['prices', 'Bảng giá'],
    ['support', 'Hỗ trợ'], ['ref', 'Tiếp thị'], ['account', 'Tài khoản'],
  ];
  if (state.user.role === 'admin') tabs.push(['admin', 'Admin']);
  document.getElementById('tabBar').innerHTML = tabs
    .map(([id, label]) => '<button data-tab="' + id + '" onclick="switchTab(\'' + id + '\')">' + label + '</button>')
    .join('');

  renderHome(); renderOrder(); renderAccount();
  switchTab('home');
}

function renderHome() {
  document.getElementById('tab-home').innerHTML =
    '<h3 style="margin-top:0">Tổng quan</h3>' +
    '<div class="grid">' +
      '<div class="card"><div class="muted">Số dư</div><strong>' + fmt(state.user.balance) + '</strong></div>' +
      '<div class="card"><div class="muted">Gói dịch vụ</div><strong>' + state.services.length + '</strong></div>' +
      '<div class="card"><div class="muted">Hoa hồng ref</div><strong>' + (state.settings.ref_commission || 0) + '%</strong></div>' +
    '</div>' +
    '<div class="row" style="margin-top:12px">' +
      '<button class="primary" onclick="switchTab(\'order\')">Đặt đơn</button>' +
      '<button onclick="switchTab(\'deposit\')">Nạp tiền</button>' +
      '<button onclick="switchTab(\'logs\')">Dòng tiền</button>' +
    '</div>';
}

function renderOrder() {
  const plats = ['All', 'Facebook', 'TikTok', 'Instagram', 'YouTube', 'Khác'];
  const filtered = state.platform === 'All' ? state.services : state.services.filter((s) => s.platform === state.platform);
  const opts = filtered.map((s) => {
    const min = s.min_order ?? s.min ?? 100;
    const max = s.max_order ?? s.max ?? 100000;
    const rate = s.rate_per_1k ?? s.rate ?? 0;
    return '<option value="' + s.id + '" data-rate="' + rate + '" data-min="' + min + '" data-max="' + max +
      '" data-desc="' + (s.description || '') + '" data-warranty="' + (s.warranty || '') + '">' +
      '[' + s.platform + '] ' + s.name + ' - ' + fmt(rate) + '/1k</option>';
  }).join('');

  document.getElementById('tab-order').innerHTML =
    '<h3 style="margin-top:0">Tạo đơn mới</h3>' +
    '<div class="row" style="margin-bottom:10px">' +
      plats.map((p) => '<button class="' + (state.platform === p ? 'active' : '') + '" onclick="state.platform=\'' + p + '\';renderOrder()">' + p + '</button>').join('') +
    '</div>' +
    '<div style="display:grid;gap:10px">' +
      '<select id="svcSelect" onchange="updateSvcMeta()">' + (opts || '<option>Không có gói</option>') + '</select>' +
      '<div id="svcMeta" class="muted"></div>' +
      '<input id="orderLink" placeholder="https://..." />' +
      '<input id="orderQty" type="number" value="1000" oninput="updateSvcMeta()" />' +
      '<div>Tạm tính: <strong id="orderTotal">0đ</strong></div>' +
      '<button class="primary" onclick="submitOrder()">Đặt đơn</button>' +
    '</div>';
  updateSvcMeta();
}

function updateSvcMeta() {
  const opt = document.getElementById('svcSelect')?.selectedOptions?.[0];
  if (!opt || !opt.dataset.rate) return;
  const qty = Number(document.getElementById('orderQty')?.value || 0);
  const rate = Number(opt.dataset.rate || 0);
  document.getElementById('svcMeta').textContent =
    'Min: ' + opt.dataset.min + ' · Max: ' + opt.dataset.max + ' · ' + opt.dataset.warranty + ' · ' + opt.dataset.desc;
  const charge = Math.round(Math.ceil((qty / 1000) * rate) * (1 - (state.user.discount || 0) / 100));
  document.getElementById('orderTotal').textContent = fmt(charge);
}

async function submitOrder() {
  try {
    const r = await api('/api/orders', {
      method: 'POST',
      body: {
        service_id: document.getElementById('svcSelect').value,
        link: document.getElementById('orderLink').value,
        quantity: document.getElementById('orderQty').value,
      },
    });
    toast('Đặt đơn thành công · Trừ ' + fmt(r.charge));
    await boot(); switchTab('history');
  } catch (e) { toast(e.message); }
}

async function loadOrders() {
  const { orders } = await api('/api/orders');
  document.getElementById('tab-history').innerHTML =
    '<div class="row" style="justify-content:space-between"><h3 style="margin:0">Lịch sử đơn</h3>' +
    '<button onclick="api(\'/api/orders/sync\',{method:\'POST\'}).then(()=>{toast(\'Đã đồng bộ\');loadOrders()})">Đồng bộ trạng thái</button></div>' +
    '<table><thead><tr><th>#</th><th>EXT</th><th>Dịch vụ</th><th>SL</th><th>Giá</th><th>Trạng thái</th><th>Hoàn</th></tr></thead><tbody>' +
    (orders.map((o) => '<tr><td>' + o.id + '</td><td>' + (o.external_id || '-') + '</td><td>' + o.service_name + '</td><td>' +
      o.quantity + '</td><td>' + fmt(o.charge) + '</td><td>' + o.status + '</td><td>' +
      (o.status !== 'refunded' && o.status !== 'completed' ? '<button onclick="refundOrder(' + o.id + ')">Hoàn</button>' : '-') +
      '</td></tr>').join('') || '<tr><td colspan="7">Chưa có đơn</td></tr>') +
    '</tbody></table>';
}

async function refundOrder(id) {
  try { await api('/api/orders/refund', { method: 'POST', body: { id } }); toast('Đã hoàn tiền'); await boot(); switchTab('history'); }
  catch (e) { toast(e.message); }
}

function renderQrBox(code, amount) {
  const b = state.settings.bank_bank || 'MSB';
  const acc = state.settings.bank_acc || '80002213827';
  const name = state.settings.bank_name || 'NGUYEN DINH TUAN';
  const qr = 'https://img.vietqr.io/image/' + encodeURIComponent(b) + '-' + encodeURIComponent(acc) +
    '-compact2.png?amount=' + Number(amount || 0) + '&addInfo=' + encodeURIComponent(code || 'NAPSMM') +
    '&accountName=' + encodeURIComponent(name);
  return '<div class="card row" style="gap:14px"><img src="' + qr + '" style="width:180px;border-radius:10px;background:#fff" />' +
    '<div><div><b>' + b + '</b> · ' + acc + '</div><div>' + name + '</div><div>Nội dung: <code>' + code + '</code></div></div></div>';
}

async function loadDeposits() {
  const { deposits } = await api('/api/deposits');
  const last = deposits.find((d) => d.status === 'pending');
  document.getElementById('tab-deposit').innerHTML =
    '<h3 style="margin-top:0">Nạp tiền (MSB VietQR)</h3>' +
    '<div class="row" style="margin-bottom:10px"><input id="depAmount" type="number" value="20000" />' +
    '<button class="primary" onclick="createDeposit()">Tạo phiếu & QR</button></div>' +
    renderQrBox(last?.code || 'NAPSMM', last?.amount || 20000) +
    '<table><thead><tr><th>Mã</th><th>Số tiền</th><th>Trạng thái</th></tr></thead><tbody>' +
    (deposits.map((d) => '<tr><td>' + d.code + '</td><td>' + fmt(d.amount) + '</td><td>' + d.status + '</td></tr>').join('') || '<tr><td colspan="3">Chưa có phiếu</td></tr>') +
    '</tbody></table>';
}

async function createDeposit() {
  try {
    const r = await api('/api/deposits', { method: 'POST', body: { amount: Number(document.getElementById('depAmount').value) } });
    toast('Mã CK: ' + r.code); loadDeposits();
  } catch (e) { toast(e.message); }
}

async function loadLogs() {
  const { logs } = await api('/api/logs');
  document.getElementById('tab-logs').innerHTML =
    '<h3 style="margin-top:0">Nhật ký hoạt động & dòng tiền</h3>' +
    '<table><thead><tr><th>Loại</th><th>Biến động</th><th>Ghi chú</th><th>Thời gian</th></tr></thead><tbody>' +
    (logs.map((l) => '<tr><td>' + l.type + '</td><td>' + fmt(l.amount) + '</td><td>' + l.note + '</td><td>' + l.created_at + '</td></tr>').join('') || '<tr><td colspan="4">Chưa có log</td></tr>') +
    '</tbody></table>';
}

function renderPrices() {
  document.getElementById('tab-prices').innerHTML =
    '<h3 style="margin-top:0">Bảng giá & cấp bậc</h3>' +
    '<table><thead><tr><th>ID</th><th>Nền tảng</th><th>Tên gói</th><th>Giá/1k</th><th>Min/Max</th></tr></thead><tbody>' +
    state.services.map((s) => '<tr><td>' + s.id + '</td><td>' + s.platform + '</td><td>' + s.name + '</td><td>' + fmt(s.rate_per_1k) + '</td><td>' + s.min_order + ' - ' + s.max_order + '</td></tr>').join('') +
    '</tbody></table>';
}

async function loadTickets() {
  const { tickets } = await api('/api/tickets');
  document.getElementById('tab-support').innerHTML =
    '<h3 style="margin-top:0">Gửi hỗ trợ</h3>' +
    '<div class="row" style="margin-bottom:10px"><input id="tkOrder" placeholder="Mã đơn" /><input id="tkSub" placeholder="Tiêu đề" />' +
    '<input id="tkMsg" placeholder="Nội dung" /><button class="primary" onclick="createTicket()">Gửi</button></div>' +
    '<table><thead><tr><th>#</th><th>Tiêu đề</th><th>Phản hồi</th><th>Trạng thái</th></tr></thead><tbody>' +
    (tickets.map((t) => '<tr><td>' + t.id + '</td><td>' + t.subject + '</td><td>' + (t.reply || '-') + '</td><td>' + t.status + '</td></tr>').join('') || '<tr><td colspan="4">Chưa có ticket</td></tr>') +
    '</tbody></table>';
}

async function createTicket() {
  try {
    await api('/api/tickets', {
      method: 'POST',
      body: { order_id: document.getElementById('tkOrder').value, subject: document.getElementById('tkSub').value, message: document.getElementById('tkMsg').value },
    });
    toast('Đã gửi ticket'); loadTickets();
  } catch (e) { toast(e.message); }
}

function renderRef() {
  const link = location.origin + '?ref=' + (state.user.ref_code || '');
  document.getElementById('tab-ref').innerHTML =
    '<h3 style="margin-top:0">Tiếp thị liên kết</h3>' +
    '<p class="muted">Hoa hồng: ' + (state.settings.ref_commission || 0) + '% trên mỗi đơn của người được giới thiệu.</p>' +
    '<input readonly value="' + link + '" style="width:100%" />';
}

function renderAccount() {
  document.getElementById('tab-account').innerHTML =
    '<h3 style="margin-top:0">Tài khoản & API</h3>' +
    '<div class="row" style="margin-bottom:10px"><input id="newPass" type="password" placeholder="Mật khẩu mới" /><button onclick="changePass()">Đổi mật khẩu</button></div>' +
    '<div class="row"><input id="apiKeyBox" readonly value="' + (state.user.api_key || '') + '" style="flex:1" /><button onclick="rotateKey()">Đổi API Key</button></div>';
}

async function changePass() {
  try { await api('/api/account/password', { method: 'POST', body: { newPassword: document.getElementById('newPass').value } }); toast('Đã đổi'); }
  catch (e) { toast(e.message); }
}
async function rotateKey() {
  try { const r = await api('/api/account/rotate-key', { method: 'POST' }); document.getElementById('apiKeyBox').value = r.api_key; toast('Key mới'); }
  catch (e) { toast(e.message); }
}

async function loadAdmin() {
  const d = await api('/api/admin/overview');
  state.adminData = d;
  document.getElementById('tab-admin').innerHTML =
    '<h3 style="margin-top:0">Quản trị toàn bộ</h3>' +
    '<div class="grid" style="margin-bottom:12px">' +
      '<div class="card"><div class="muted">Users</div><b>' + d.stats.users + '</b></div>' +
      '<div class="card"><div class="muted">Doanh thu</div><b>' + fmt(d.stats.revenue) + '</b></div>' +
      '<div class="card"><div class="muted">Nạp chờ</div><b>' + d.stats.pendingDeposits + '</b></div>' +
      '<div class="card"><div class="muted">Services</div><b>' + d.services.length + '</b></div>' +
    '</div>' +
    '<div class="row" style="margin-bottom:12px">' +
      '<button class="primary" onclick="syncProvider()">Đồng bộ gói từ baostat.org</button>' +
      '<button onclick="checkProviderBal()">Xem số dư provider</button>' +
    '</div>' +
    '<h4>Cấu hình Provider, Banner, Popup & MSB</h4>' +
    '<div style="display:grid;gap:8px;margin-bottom:12px">' +
      '<input id="cfgUrl" value="' + (state.settings.provider_url || 'https://baostat.org/api/v2') + '" placeholder="Provider URL" />' +
      '<div class="row"><input id="cfgMarkup" type="number" value="' + (state.settings.price_markup || 20) + '" /><input id="cfgRef" type="number" value="' + (state.settings.ref_commission || 5) + '" /></div>' +
      '<input id="cfgBanner" value="' + (state.settings.banner || '') + '" placeholder="Banner" />' +
      '<input id="cfgPopupTitle" value="' + (state.settings.popup_title || '') + '" placeholder="Tiêu đề popup" />' +
      '<textarea id="cfgPopupBody" placeholder="Nội dung popup">' + (state.settings.popup_body || '') + '</textarea>' +
      '<div class="row"><input id="cfgBank" value="' + (state.settings.bank_bank || 'MSB') + '" /><input id="cfgAcc" value="' + (state.settings.bank_acc || '80002213827') + '" /><input id="cfgName" value="' + (state.settings.bank_name || 'NGUYEN DINH TUAN') + '" /></div>' +
      '<button class="primary" onclick="saveAdminSettings()">Lưu cấu hình</button>' +
    '</div>' +
    '<h4>Duyệt nạp tiền</h4>' +
    '<table><thead><tr><th>Mã</th><th>Tiền</th><th>Thao tác</th></tr></thead><tbody>' +
    (d.deposits.filter((x) => x.status === 'pending').map((x) =>
      '<tr><td>' + x.code + '</td><td>' + fmt(x.amount) + '</td><td><button class="primary" onclick="approveDep(' + x.id + ',\'approve\')">Duyệt</button> <button onclick="approveDep(' + x.id + ',\'reject\')">Từ chối</button></td></tr>'
    ).join('') || '<tr><td colspan="3">Trống</td></tr>') +
    '</tbody></table>' +
    '<h4>Đơn hàng</h4>' +
    '<table><thead><tr><th>#</th><th>EXT</th><th>Gói</th><th>Giá</th><th>Trạng thái</th><th>Đổi</th></tr></thead><tbody>' +
    d.orders.slice(0, 20).map((o) =>
      '<tr><td>' + o.id + '</td><td>' + (o.external_id || '-') + '</td><td>' + o.service_name + '</td><td>' + fmt(o.charge) + '</td><td>' + o.status + '</td><td>' +
      '<select onchange="setOrderStatus(' + o.id + ', this.value)"><option value="">--</option><option value="processing">processing</option><option value="completed">completed</option><option value="refunded">refunded</option></select></td></tr>'
    ).join('') +
    '</tbody></table>' +
    '<h4>Tickets</h4>' +
    '<table><thead><tr><th>#</th><th>Tiêu đề</th><th>Trả lời</th></tr></thead><tbody>' +
    d.tickets.map((t) =>
      '<tr><td>' + t.id + '</td><td>' + t.subject + '<div class="muted">' + t.message + '</div></td><td>' +
      '<input id="rep_' + t.id + '" value="' + (t.reply || '') + '" /><button onclick="replyTicket(' + t.id + ')">Gửi</button></td></tr>'
    ).join('') +
    '</tbody></table>' +
    '<h4>Users</h4>' +
    '<table><thead><tr><th>ID</th><th>Email</th><th>Role</th><th>Giảm %</th><th>Số dư</th><th>Cộng/Trừ</th></tr></thead><tbody>' +
    d.users.slice(0, 25).map((u) =>
      '<tr><td>' + u.id + '</td><td>' + u.email + '</td><td><select id="role_' + u.id + '"><option ' + (u.role === 'user' ? 'selected' : '') + '>user</option><option ' + (u.role === 'admin' ? 'selected' : '') + '>admin</option></select></td>' +
      '<td><input id="disc_' + u.id + '" type="number" value="' + u.discount + '" style="width:65px" /></td><td>' + fmt(u.balance) + '</td>' +
      '<td><input id="add_' + u.id + '" type="number" value="0" style="width:90px" /><button onclick="saveUser(' + u.id + ')">Lưu</button></td></tr>'
    ).join('') +
    '</tbody></table>';
}

async function syncProvider() {
  try { const r = await api('/api/admin/provider/sync', { method: 'POST' }); toast('Đã đồng bộ ' + r.synced + ' gói'); await boot(); switchTab('admin'); }
  catch (e) { toast(e.message); }
}
async function checkProviderBal() {
  try { const r = await api('/api/admin/provider/balance'); toast('Provider: ' + JSON.stringify(r.balance)); }
  catch (e) { toast(e.message); }
}
async function saveAdminSettings() {
  await api('/api/admin/settings', {
    method: 'POST',
    body: {
      provider_url: document.getElementById('cfgUrl').value,
      price_markup: document.getElementById('cfgMarkup').value,
      ref_commission: document.getElementById('cfgRef').value,
      banner: document.getElementById('cfgBanner').value,
      popup_title: document.getElementById('cfgPopupTitle').value,
      popup_body: document.getElementById('cfgPopupBody').value,
      bank_bank: document.getElementById('cfgBank').value,
      bank_acc: document.getElementById('cfgAcc').value,
      bank_name: document.getElementById('cfgName').value,
    },
  });
  toast('Đã lưu'); await boot(); switchTab('admin');
}
async function approveDep(id, action) { await api('/api/admin/deposits/approve', { method: 'POST', body: { id, action } }); toast('OK'); loadAdmin(); }
async function setOrderStatus(id, status) { if (!status) return; await api('/api/admin/orders/status', { method: 'POST', body: { id, status } }); toast('OK'); loadAdmin(); }
async function replyTicket(id) { await api('/api/admin/tickets/reply', { method: 'POST', body: { id, reply: document.getElementById('rep_' + id).value, status: 'answered' } }); toast('Đã trả lời'); loadAdmin(); }
async function saveUser(id) {
  await api('/api/admin/users/update', {
    method: 'POST',
    body: { id, role: document.getElementById('role_' + id).value, discount: document.getElementById('disc_' + id).value, add_balance: document.getElementById('add_' + id).value },
  });
  toast('Đã cập nhật user'); loadAdmin();
}

async function auth(mode) {
  try {
    await api('/api/auth/' + mode, {
      method: 'POST',
      body: { email: document.getElementById('authEmail').value, password: document.getElementById('authPass').value, ref: document.getElementById('authRef').value },
    });
    await boot();
  } catch (e) { toast(e.message); }
}
async function logout() { await api('/api/auth/logout', { method: 'POST' }); await boot(); }

boot();
</script>
</body>
</html>`;

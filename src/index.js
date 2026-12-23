const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8' };

const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders },
  });

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function getCookie(req, name) {
  const raw = req.headers.get('Cookie') || '';
  const hit = raw.split(';').map((s) => s.trim()).find((s) => s.startsWith(name + '='));
  return hit ? decodeURIComponent(hit.slice(name.length + 1)) : null;
}

async function getCurrentUser(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const apiKey = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  if (apiKey) {
    return env.DB.prepare(
      'SELECT id, email, role, balance, discount, api_key FROM users WHERE api_key = ?'
    ).bind(apiKey).first();
  }

  const token = getCookie(request, 'smm_session');
  if (!token) return null;
  const session = await env.DB.prepare(
    "SELECT user_id FROM sessions WHERE token = ? AND expires_at > datetime('now')"
  ).bind(token).first();
  if (!session) return null;

  return env.DB.prepare(
    'SELECT id, email, role, balance, discount, api_key FROM users WHERE id = ?'
  ).bind(session.user_id).first();
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);

    if (pathname === '/api/health') return json({ ok: true, time: new Date().toISOString() });

    if (pathname === '/api/auth/register' && request.method === 'POST') {
      const { email, password } = await request.json().catch(() => ({}));
      if (!email || !password || String(password).length < 6) {
        return json({ error: 'Email hoặc mật khẩu (>=6 ký tự) không hợp lệ' }, 400);
      }
      const normEmail = String(email).trim().toLowerCase();
      const exists = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(normEmail).first();
      if (exists) return json({ error: 'Email đã tồn tại' }, 409);

      const countRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
      const role = Number(countRow?.c || 0) === 0 ? 'admin' : 'user';
      const hash = await sha256(String(password));
      const apiKey = 'smm_' + crypto.randomUUID().replace(/-/g, '');

      await env.DB.prepare(
        'INSERT INTO users (email, password_hash, role, api_key) VALUES (?, ?, ?, ?)'
      ).bind(normEmail, hash, role, apiKey).run();
      return json({ ok: true, role });
    }

    if (pathname === '/api/auth/login' && request.method === 'POST') {
      const { email, password } = await request.json().catch(() => ({}));
      const normEmail = String(email || '').trim().toLowerCase();
      const hash = await sha256(String(password || ''));
      const user = await env.DB.prepare(
        'SELECT id, email, role, balance, discount, api_key FROM users WHERE email = ? AND password_hash = ?'
      ).bind(normEmail, hash).first();
      if (!user) return json({ error: 'Sai email hoặc mật khẩu' }, 401);

      const token = crypto.randomUUID();
      await env.DB.prepare(
        "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, datetime('now', '+7 days'))"
      ).bind(token, user.id).run();

      return json({ ok: true, user }, 200, {
        'Set-Cookie': `smm_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800`,
      });
    }

    if (pathname === '/api/auth/logout' && request.method === 'POST') {
      const token = getCookie(request, 'smm_session');
      if (token) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
      return json({ ok: true }, 200, {
        'Set-Cookie': 'smm_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0',
      });
    }

    const user = await getCurrentUser(request, env);

    if (pathname === '/api/bootstrap') {
      const rows = await env.DB.prepare('SELECT key, value FROM settings').all();
      const settings = Object.fromEntries((rows.results || []).map((r) => [r.key, r.value]));
      const services = (await env.DB.prepare('SELECT * FROM services WHERE active = 1 ORDER BY id ASC').all()).results || [];
      return json({ user: user || null, settings, services });
    }

    if (!user && pathname.startsWith('/api/')) return json({ error: 'Chưa đăng nhập' }, 401);

    if (pathname === '/api/account/password' && request.method === 'POST') {
      const { newPassword } = await request.json().catch(() => ({}));
      if (!newPassword || String(newPassword).length < 6) return json({ error: 'Mật khẩu tối thiểu 6 ký tự' }, 400);
      await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?')
        .bind(await sha256(String(newPassword)), user.id).run();
      return json({ ok: true });
    }

    if (pathname === '/api/account/rotate-key' && request.method === 'POST') {
      const apiKey = 'smm_' + crypto.randomUUID().replace(/-/g, '');
      await env.DB.prepare('UPDATE users SET api_key = ? WHERE id = ?').bind(apiKey, user.id).run();
      return json({ ok: true, api_key: apiKey });
    }

    if (pathname === '/api/orders' && request.method === 'GET') {
      const rows = await env.DB.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').bind(user.id).all();
      return json({ orders: rows.results || [] });
    }

    if (pathname === '/api/orders' && request.method === 'POST') {
      const { service_id, link, quantity } = await request.json().catch(() => ({}));
      const svc = await env.DB.prepare('SELECT * FROM services WHERE id = ? AND active = 1').bind(Number(service_id)).first();
      if (!svc) return json({ error: 'Dịch vụ không tồn tại' }, 404);
      const qty = Number(quantity);
      const minO = Number(svc.min_order || 1);
      const maxO = Number(svc.max_order || 100000000);
      if (!link || !Number.isFinite(qty) || qty < minO || qty > maxO) {
        return json({ error: `Số lượng phải từ ${minO} đến ${maxO}` }, 400);
      }
      const rawCharge = Math.ceil((qty / 1000) * Number(svc.rate_per_1k || 0));
      const charge = Math.max(1, Math.round(rawCharge * (1 - Number(user.discount || 0) / 100)));
      if (Number(user.balance || 0) < charge) return json({ error: 'Số dư không đủ' }, 400);

      await env.DB.prepare('UPDATE users SET balance = balance - ? WHERE id = ?').bind(charge, user.id).run();
      await env.DB.prepare(
        'INSERT INTO orders (user_id, service_id, service_name, link, quantity, charge, status) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ).bind(user.id, svc.id, svc.name, String(link).trim(), qty, charge, 'pending').run();
      return json({ ok: true, charge });
    }

    if (pathname === '/api/deposits' && request.method === 'GET') {
      const rows = await env.DB.prepare('SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC').bind(user.id).all();
      return json({ deposits: rows.results || [] });
    }

    if (pathname === '/api/deposits' && request.method === 'POST') {
      const { amount, method } = await request.json().catch(() => ({}));
      const amt = Number(amount);
      if (!Number.isFinite(amt) || amt < 2000) return json({ error: 'Nạp tối thiểu 2.000đ' }, 400);
      const code = 'SMM' + user.id + Math.floor(100000 + Math.random() * 900000);
      await env.DB.prepare('INSERT INTO deposits (user_id, code, amount, method) VALUES (?, ?, ?, ?)')
        .bind(user.id, code, amt, String(method || 'MSB_VIETQR')).run();
      return json({ ok: true, code, amount: amt });
    }

    if (pathname === '/api/tickets' && request.method === 'GET') {
      const rows = await env.DB.prepare('SELECT * FROM tickets WHERE user_id = ? ORDER BY id DESC').bind(user.id).all();
      return json({ tickets: rows.results || [] });
    }

    if (pathname === '/api/tickets' && request.method === 'POST') {
      const { order_id, subject, message } = await request.json().catch(() => ({}));
      if (!subject || !message) return json({ error: 'Thiếu tiêu đề hoặc nội dung' }, 400);
      await env.DB.prepare('INSERT INTO tickets (user_id, order_id, subject, message) VALUES (?, ?, ?, ?)')
        .bind(user.id, String(order_id || ''), String(subject).trim(), String(message).trim()).run();
      return json({ ok: true });
    }

    if (pathname.startsWith('/api/admin/')) {
      if (user.role !== 'admin') return json({ error: 'Forbidden' }, 403);

      if (pathname === '/api/admin/overview') {
        const u = await env.DB.prepare('SELECT COUNT(*) AS c, COALESCE(SUM(balance),0) AS bal FROM users').first();
        const o = await env.DB.prepare('SELECT COUNT(*) AS c, COALESCE(SUM(charge),0) AS rev FROM orders').first();
        const d = await env.DB.prepare("SELECT COUNT(*) AS c FROM deposits WHERE status = 'pending'").first();
        const services = (await env.DB.prepare('SELECT * FROM services ORDER BY id ASC').all()).results || [];
        const deposits = (await env.DB.prepare('SELECT * FROM deposits ORDER BY id DESC LIMIT 50').all()).results || [];
        const orders = (await env.DB.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 50').all()).results || [];
        const tickets = (await env.DB.prepare('SELECT * FROM tickets ORDER BY id DESC LIMIT 50').all()).results || [];
        const users = (await env.DB.prepare('SELECT id, email, role, balance, discount FROM users ORDER BY id DESC').all()).results || [];
        return json({ stats: { users: u.c, balance: u.bal, orders: o.c, revenue: o.rev, pendingDeposits: d.c }, services, deposits, orders, tickets, users });
      }

      if (pathname === '/api/admin/settings' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        for (const [k, v] of Object.entries(body)) {
          await env.DB.prepare(
            'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
          ).bind(k, String(v ?? '')).run();
        }
        return json({ ok: true });
      }

      if (pathname === '/api/admin/services' && request.method === 'POST') {
        const s = await request.json().catch(() => ({}));
        await env.DB.prepare(
          'INSERT INTO services (platform, category, name, rate_per_1k, min_order, max_order, description, speed, warranty, active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)'
        ).bind(
          s.platform || 'Other', s.category || 'General', s.name,
          Number(s.rate_per_1k || 1000), Number(s.min_order || 100), Number(s.max_order || 100000),
          s.description || '', s.speed || 'Nhanh', s.warranty || 'Không bảo hành'
        ).run();
        return json({ ok: true });
      }

      if (pathname === '/api/admin/deposits/approve' && request.method === 'POST') {
        const { id, action } = await request.json().catch(() => ({}));
        const dep = await env.DB.prepare('SELECT * FROM deposits WHERE id = ?').bind(Number(id)).first();
        if (!dep || dep.status !== 'pending') return json({ error: 'Phiếu không hợp lệ' }, 400);
        if (action === 'approve') {
          await env.DB.prepare("UPDATE deposits SET status = 'approved' WHERE id = ?").bind(dep.id).run();
          await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(dep.amount, dep.user_id).run();
        } else {
          await env.DB.prepare("UPDATE deposits SET status = 'rejected' WHERE id = ?").bind(dep.id).run();
        }
        return json({ ok: true });
      }

      if (pathname === '/api/admin/orders/status' && request.method === 'POST') {
        const { id, status } = await request.json().catch(() => ({}));
        await env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?').bind(String(status), Number(id)).run();
        return json({ ok: true });
      }

      if (pathname === '/api/admin/tickets/reply' && request.method === 'POST') {
        const { id, reply, status } = await request.json().catch(() => ({}));
        await env.DB.prepare('UPDATE tickets SET reply = ?, status = ? WHERE id = ?')
          .bind(String(reply || ''), String(status || 'answered'), Number(id)).run();
        return json({ ok: true });
      }

      if (pathname === '/api/admin/users/update' && request.method === 'POST') {
        const { id, role, discount, add_balance } = await request.json().catch(() => ({}));
        await env.DB.prepare('UPDATE users SET role = ?, discount = ?, balance = balance + ? WHERE id = ?')
          .bind(String(role || 'user'), Number(discount || 0), Number(add_balance || 0), Number(id)).run();
        return json({ ok: true });
      }
    }

    return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  },

  async scheduled(_event, env) {
    await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= datetime('now')").run();
  },
};

const HTML = `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SMM Panel</title>
  <style>
    :root{--bg:#0b1020;--card:#131b31;--line:#253252;--text:#e6ecff;--muted:#93a4d4;--accent:#3b82f6}
    *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}
    .wrap{max-width:980px;margin:0 auto;padding:16px}
    .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin-bottom:12px}
    .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
    .tabs{display:flex;gap:8px;overflow:auto;padding-bottom:4px;margin-bottom:12px}
    button,input,select,textarea{background:#0e1528;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:9px 12px;font-size:14px}
    button{cursor:pointer} button.primary{background:var(--accent);border-color:var(--accent);font-weight:600}
    button.active{background:var(--accent);border-color:var(--accent)}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
    .muted{color:var(--muted);font-size:13px}
    table{width:100%;border-collapse:collapse;font-size:13px} th,td{border-bottom:1px solid var(--line);padding:8px;text-align:left}
    .modal{position:fixed;inset:0;background:rgba(0,0,0,.65);display:none;align-items:center;justify-content:center;padding:16px;z-index:50}
    .modal.show{display:flex}
    .toast{position:fixed;right:16px;bottom:16px;background:#1d4ed8;color:#fff;padding:10px 14px;border-radius:10px;display:none;z-index:60}
    .hide{display:none}
  </style>
</head>
<body>
<div class="wrap">
  <div id="bannerBox" class="card hide"></div>

  <div id="authBox" class="card hide">
    <h3 style="margin:0 0 10px">Đăng nhập / Đăng ký</h3>
    <div class="row">
      <input id="authEmail" type="email" placeholder="Email" />
      <input id="authPass" type="password" placeholder="Mật khẩu (>=6 ký tự)" />
      <button class="primary" onclick="auth('login')">Đăng nhập</button>
      <button onclick="auth('register')">Đăng ký</button>
    </div>
  </div>

  <div id="appBox" class="hide">
    <div class="card row" style="justify-content:space-between">
      <div>
        <strong id="uEmail"></strong>
        <div class="muted">Số dư: <span id="uBal">0đ</span> · Giảm giá: <span id="uDisc">0%</span> · Role: <span id="uRole">user</span></div>
      </div>
      <button onclick="logout()">Đăng xuất</button>
    </div>

    <div id="tabBar" class="tabs"></div>

    <section id="tab-home" class="tab-panel card"></section>
    <section id="tab-order" class="tab-panel card hide"></section>
    <section id="tab-history" class="tab-panel card hide"></section>
    <section id="tab-deposit" class="tab-panel card hide"></section>
    <section id="tab-support" class="tab-panel card hide"></section>
    <section id="tab-account" class="tab-panel card hide"></section>
    <section id="tab-admin" class="tab-panel card hide"></section>
  </div>
</div>

<div id="popupModal" class="modal">
  <div class="card" style="max-width:460px;width:100%">
    <h3 id="popupTitle" style="margin-top:0"></h3>
    <p id="popupBody" class="muted"></p>
    <div class="row" style="justify-content:flex-end">
      <button onclick="dismissPopupToday()">Ẩn hôm nay</button>
      <button class="primary" onclick="closePopup()">Đóng</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
const state = { user: null, settings: {}, services: [] };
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
  if (id === 'support') loadTickets();
  if (id === 'admin') loadAdmin();
}

async function boot() {
  const data = await api('/api/bootstrap');
  state.user = data.user; state.settings = data.settings || {}; state.services = data.services || [];

  const banner = document.getElementById('bannerBox');
  if (state.settings.banner) { banner.textContent = state.settings.banner; banner.classList.remove('hide'); }

  const today = new Date().toISOString().slice(0, 10);
  if (state.settings.popup_enabled === '1' && localStorage.getItem('hide_popup_date') !== today) {
    document.getElementById('popupTitle').textContent = state.settings.popup_title || 'Thông báo';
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
    ['home', 'Trang chủ'],
    ['order', 'Đặt đơn'],
    ['history', 'Lịch sử đơn'],
    ['deposit', 'Nạp tiền'],
    ['support', 'Hỗ trợ'],
    ['account', 'Tài khoản'],
  ];
  if (state.user.role === 'admin') tabs.push(['admin', 'Admin']);

  document.getElementById('tabBar').innerHTML = tabs
    .map(([id, label]) => `<button data-tab="${id}" onclick="switchTab('${id}')">${label}</button>`).join('');

  renderHome(); renderOrder(); renderAccount();
  switchTab('home');
}

function renderHome() {
  document.getElementById('tab-home').innerHTML = `
    <h3 style="margin-top:0">Tổng quan</h3>
    <div class="grid">
      <div class="card"><div class="muted">Số dư</div><strong>${fmt(state.user.balance)}</strong></div>
      <div class="card"><div class="muted">Dịch vụ khả dụng</div><strong>${state.services.length} gói</strong></div>
      <div class="card"><div class="muted">Chiết khấu</div><strong>${state.user.discount || 0}%</strong></div>
    </div>
    <div class="row" style="margin-top:12px">
      <button class="primary" onclick="switchTab('order')">Đặt đơn ngay</button>
      <button onclick="switchTab('deposit')">Nạp tiền</button>
      <a href="${state.settings.support_link || 'https://t.me/'}" target="_blank" class="muted">Liên hệ hỗ trợ</a>
    </div>`;
}

function renderOrder() {
  const opts = state.services.map((s) => {
    const min = s.min_order ?? s.min ?? 100;
    const max = s.max_order ?? s.max ?? 100000;
    const rate = s.rate_per_1k ?? s.rate ?? 0;
    return `<option value="${s.id}" data-rate="${rate}" data-min="${min}" data-max="${max}" data-desc="${s.description || ''}" data-speed="${s.speed || ''}" data-warranty="${s.warranty || ''}">[${s.platform}] ${s.name} - ${fmt(rate)}/1k</option>`;
  }).join('');

  document.getElementById('tab-order').innerHTML = `
    <h3 style="margin-top:0">Tạo đơn mới</h3>
    <div style="display:grid;gap:10px">
      <select id="svcSelect" onchange="updateSvcMeta()">${opts}</select>
      <div id="svcMeta" class="muted"></div>
      <input id="orderLink" placeholder="https://..." />
      <input id="orderQty" type="number" value="1000" oninput="updateSvcMeta()" />
      <div>Tạm tính: <strong id="orderTotal">0đ</strong></div>
      <button class="primary" onclick="submitOrder()">Đặt đơn</button>
    </div>`;
  updateSvcMeta();
}

function updateSvcMeta() {
  const opt = document.getElementById('svcSelect')?.selectedOptions?.[0];
  if (!opt) return;
  const min = Number(opt.dataset.min || 0);
  const max = Number(opt.dataset.max || 0);
  const rate = Number(opt.dataset.rate || 0);
  const qty = Number(document.getElementById('orderQty')?.value || 0);
  document.getElementById('svcMeta').textContent =
    `Min: ${min} · Max: ${max} · Tốc độ: ${opt.dataset.speed} · Bảo hành: ${opt.dataset.warranty} · ${opt.dataset.desc}`;
  const charge = Math.round(Math.ceil((qty / 1000) * rate) * (1 - (state.user.discount || 0) / 100));
  document.getElementById('orderTotal').textContent = fmt(charge);
}

async function submitOrder() {
  try {
    const res = await api('/api/orders', {
      method: 'POST',
      body: {
        service_id: document.getElementById('svcSelect').value,
        link: document.getElementById('orderLink').value,
        quantity: document.getElementById('orderQty').value,
      },
    });
    toast('Tạo đơn thành công · Trừ ' + fmt(res.charge));
    await boot(); switchTab('history');
  } catch (e) { toast(e.message); }
}

async function loadOrders() {
  const { orders } = await api('/api/orders');
  document.getElementById('tab-history').innerHTML = `
    <h3 style="margin-top:0">Lịch sử đơn</h3>
    <table><thead><tr><th>#</th><th>Dịch vụ</th><th>SL</th><th>Giá</th><th>Trạng thái</th></tr></thead><tbody>
      ${orders.map((o) => `<tr><td>${o.id}</td><td>${o.service_name}</td><td>${o.quantity}</td><td>${fmt(o.charge)}</td><td>${o.status}</td></tr>`).join('') || '<tr><td colspan="5">Chưa có đơn</td></tr>'}
    </tbody></table>`;
}

function renderQrBox(code, amount) {
  const bank = state.settings.bank_bank || 'MSB';
  const acc = state.settings.bank_acc || '80002213827';
  const name = state.settings.bank_name || 'NGUYEN DINH TUAN';
  const addInfo = encodeURIComponent(code || 'NAPSMM');
  const qrUrl = `https://img.vietqr.io/image/${encodeURIComponent(bank)}-${encodeURIComponent(acc)}-compact2.png?amount=${Number(amount || 0)}&addInfo=${addInfo}&accountName=${encodeURIComponent(name)}`;
  return `
    <div class="card row" style="gap:16px">
      <img src="${qrUrl}" alt="VietQR" style="width:190px;border-radius:10px;background:#fff" />
      <div>
        <div><strong>Ngân hàng:</strong> ${bank}</div>
        <div><strong>STK:</strong> ${acc}</div>
        <div><strong>Chủ TK:</strong> ${name}</div>
        <div><strong>Nội dung CK:</strong> <code>${code}</code></div>
        <div class="muted">Sau khi chuyển, chờ Admin duyệt phiếu nạp.</div>
      </div>
    </div>`;
}

async function loadDeposits() {
  const { deposits } = await api('/api/deposits');
  const last = deposits[0];
  document.getElementById('tab-deposit').innerHTML = `
    <h3 style="margin-top:0">Nạp tiền</h3>
    <div class="row" style="margin-bottom:12px">
      <input id="depAmount" type="number" value="20000" placeholder="Số tiền (>= 2000)" />
      <button class="primary" onclick="createDeposit()">Tạo phiếu & QR</button>
    </div>
    <div id="qrArea">${last && last.status === 'pending' ? renderQrBox(last.code, last.amount) : renderQrBox('NAPSMM', 20000)}</div>
    <table><thead><tr><th>Mã</th><th>Số tiền</th><th>Trạng thái</th></tr></thead><tbody>
      ${deposits.map((d) => `<tr><td>${d.code}</td><td>${fmt(d.amount)}</td><td>${d.status}</td></tr>`).join('') || '<tr><td colspan="3">Chưa có phiếu nạp</td></tr>'}
    </tbody></table>`;
}

async function createDeposit() {
  try {
    const amt = Number(document.getElementById('depAmount').value);
    const res = await api('/api/deposits', { method: 'POST', body: { amount: amt } });
    toast('Tạo phiếu ' + res.code);
    await loadDeposits();
    document.getElementById('qrArea').innerHTML = renderQrBox(res.code, res.amount);
  } catch (e) { toast(e.message); }
}

async function loadTickets() {
  const { tickets } = await api('/api/tickets');
  document.getElementById('tab-support').innerHTML = `
    <h3 style="margin-top:0">Hỗ trợ</h3>
    <div class="row" style="margin-bottom:12px">
      <input id="tkOrder" placeholder="Mã đơn (tuỳ chọn)" />
      <input id="tkSub" placeholder="Tiêu đề" />
      <input id="tkMsg" placeholder="Nội dung" />
      <button class="primary" onclick="createTicket()">Gửi ticket</button>
    </div>
    <table><thead><tr><th>#</th><th>Tiêu đề</th><th>Phản hồi</th><th>Trạng thái</th></tr></thead><tbody>
      ${tickets.map((t) => `<tr><td>${t.id}</td><td>${t.subject}</td><td>${t.reply || '-'}</td><td>${t.status}</td></tr>`).join('') || '<tr><td colspan="4">Chưa có ticket</td></tr>'}
    </tbody></table>`;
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

function renderAccount() {
  document.getElementById('tab-account').innerHTML = `
    <h3 style="margin-top:0">Tài khoản</h3>
    <div class="row" style="margin-bottom:12px">
      <input id="newPass" type="password" placeholder="Mật khẩu mới" />
      <button onclick="changePass()">Đổi mật khẩu</button>
    </div>
    <div class="row">
      <input id="apiKeyBox" readonly value="${state.user.api_key || ''}" style="flex:1" />
      <button onclick="rotateKey()">Đổi API Key</button>
    </div>`;
}

async function changePass() {
  try { await api('/api/account/password', { method: 'POST', body: { newPassword: document.getElementById('newPass').value } }); toast('Đã đổi mật khẩu'); }
  catch (e) { toast(e.message); }
}

async function rotateKey() {
  try { const r = await api('/api/account/rotate-key', { method: 'POST' }); document.getElementById('apiKeyBox').value = r.api_key; toast('Đã cấp API Key mới'); }
  catch (e) { toast(e.message); }
}

async function loadAdmin() {
  const d = await api('/api/admin/overview');
  document.getElementById('tab-admin').innerHTML = `
    <h3 style="margin-top:0">Quản trị</h3>
    <div class="grid" style="margin-bottom:12px">
      <div class="card"><div class="muted">Users</div><strong>${d.stats.users}</strong></div>
      <div class="card"><div class="muted">Doanh thu đơn</div><strong>${fmt(d.stats.revenue)}</strong></div>
      <div class="card"><div class="muted">Nạp chờ duyệt</div><strong>${d.stats.pendingDeposits}</strong></div>
    </div>
    <h4>Cài đặt Banner, Thông báo nổi & Ngân hàng</h4>
    <div style="display:grid;gap:8px;margin-bottom:12px">
      <input id="cfgBanner" value="${state.settings.banner || ''}" placeholder="Banner" />
      <input id="cfgPopupTitle" value="${state.settings.popup_title || ''}" placeholder="Tiêu đề popup" />
      <textarea id="cfgPopupBody" placeholder="Nội dung popup">${state.settings.popup_body || ''}</textarea>
      <div class="row">
        <input id="cfgBank" value="${state.settings.bank_bank || 'MSB'}" placeholder="Ngân hàng" />
        <input id="cfgAcc" value="${state.settings.bank_acc || '80002213827'}" placeholder="STK" />
        <input id="cfgName" value="${state.settings.bank_name || 'NGUYEN DINH TUAN'}" placeholder="Chủ TK" />
      </div>
      <button class="primary" onclick="saveSettings()">Lưu cấu hình</button>
    </div>
    <h4>Phiếu nạp chờ duyệt</h4>
    <table><thead><tr><th>ID</th><th>Mã</th><th>Tiền</th><th>Thao tác</th></tr></thead><tbody>
      ${d.deposits.filter((x) => x.status === 'pending').map((x) => `<tr><td>${x.id}</td><td>${x.code}</td><td>${fmt(x.amount)}</td><td>
        <button class="primary" onclick="approveDep(${x.id},'approve')">Duyệt</button>
        <button onclick="approveDep(${x.id},'reject')">Từ chối</button>
      </td></tr>`).join('') || '<tr><td colspan="4">Không có phiếu chờ</td></tr>'}
    </tbody></table>`;
}

async function saveSettings() {
  await api('/api/admin/settings', {
    method: 'POST',
    body: {
      banner: document.getElementById('cfgBanner').value,
      popup_title: document.getElementById('cfgPopupTitle').value,
      popup_body: document.getElementById('cfgPopupBody').value,
      bank_bank: document.getElementById('cfgBank').value,
      bank_acc: document.getElementById('cfgAcc').value,
      bank_name: document.getElementById('cfgName').value,
    },
  });
  toast('Đã lưu cấu hình'); await boot(); switchTab('admin');
}

async function approveDep(id, action) {
  await api('/api/admin/deposits/approve', { method: 'POST', body: { id, action } });
  toast('Đã cập nhật phiếu nạp'); loadAdmin();
}

async function auth(mode) {
  try {
    await api('/api/auth/' + mode, {
      method: 'POST',
      body: { email: document.getElementById('authEmail').value, password: document.getElementById('authPass').value },
    });
    await boot();
  } catch (e) { toast(e.message); }
}

async function logout() { await api('/api/auth/logout', { method: 'POST' }); await boot(); }

boot();
</script>
</body>
</html>`;

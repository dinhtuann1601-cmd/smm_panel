const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8' };

function corsHeaders(request) {
  const origin = request.headers.get('Origin') || '*';
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin-Key, X-Webhook-Token',
    'Access-Control-Allow-Credentials': 'true',
    'Vary': 'Origin'
  };
}

function json(data, status = 200, request = null, extraHeaders = {}) {
  const cors = request ? corsHeaders(request) : {};
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...cors, ...extraHeaders }
  });
}

function html(body, status = 200, extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders
    }
  });
}

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  return diff === 0;
}

async function hashPassword(password, saltHex = null) {
  const salt = saltHex || toHex(crypto.getRandomValues(new Uint8Array(16)));
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: new TextEncoder().encode(salt), iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return `${salt}:${toHex(bits)}`;
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const computed = await hashPassword(password, salt);
  return timingSafeEqual(computed, `${salt}:${hash}`);
}

async function signHmac(payload, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

function parseCookies(request) {
  const header = request.headers.get('Cookie') || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function isHttpsRequest(request) {
  const proto = request.headers.get('X-Forwarded-Proto') || new URL(request.url).protocol.replace(':', '');
  return proto === 'https';
}

async function createSessionCookie(userId, env, request) {
  const secret = env.COOKIE_SECRET || env.ADMIN_SECRET || 'dev-secret';
  const exp = Math.floor(Date.now() / 1000) + 7 * 86400;
  const payload = `${userId}.${exp}`;
  const sig = await signHmac(payload, secret);
  const token = `${payload}.${sig}`;
  const secureFlag = isHttpsRequest(request) ? '; Secure' : '';
  return `smm_session=${encodeURIComponent(token)}; Path=/; HttpOnly${secureFlag}; SameSite=Lax; Max-Age=${7 * 86400}`;
}

function clearSessionCookie(request) {
  const secureFlag = isHttpsRequest(request) ? '; Secure' : '';
  return `smm_session=; Path=/; HttpOnly${secureFlag}; SameSite=Lax; Max-Age=0`;
}

let cachedHasRoleColumn = null;
async function hasUsersRoleColumn(env) {
  if (cachedHasRoleColumn !== null) return cachedHasRoleColumn;
  try {
    const info = await env.DB.prepare('PRAGMA table_info(users)').all();
    const cols = (info.results || []).map((r) => String(r.name || '').toLowerCase());
    cachedHasRoleColumn = cols.includes('role');
    return cachedHasRoleColumn;
  } catch {
    return false;
  }
}

async function getAuthUser(request, env) {
  const cookies = parseCookies(request);
  const token = cookies.smm_session;
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [userIdStr, expStr, sig] = parts;
  const secret = env.COOKIE_SECRET || env.ADMIN_SECRET || 'dev-secret';
  const expected = await signHmac(`${userIdStr}.${expStr}`, secret);
  if (!timingSafeEqual(sig, expected)) return null;
  if (Number(expStr) < Math.floor(Date.now() / 1000)) return null;
  const userId = Number(userIdStr);
  if (!Number.isInteger(userId) || userId <= 0) return null;

  const hasRole = await hasUsersRoleColumn(env);
  const sql = hasRole
    ? 'SELECT id, email, balance, role, created_at FROM users WHERE id = ?'
    : 'SELECT id, email, balance, created_at FROM users WHERE id = ?';
  const row = await env.DB.prepare(sql).bind(userId).first();
  if (!row) return null;
  return { ...row, role: hasRole ? (row.role || 'user') : 'user' };
}

async function isAdminAuthorized(request, env) {
  const adminKey = request.headers.get('X-Admin-Key') || '';
  if (env.ADMIN_SECRET && timingSafeEqual(adminKey, env.ADMIN_SECRET)) {
    return true;
  }
  const user = await getAuthUser(request, env);
  return Boolean(user && user.role === 'admin');
}

async function getDiscountPct(env) {
  try {
    const row = await env.DB.prepare('SELECT discount_pct FROM site_config WHERE id = 1').first();
    const pct = Number(row?.discount_pct || 0);
    return Number.isFinite(pct) ? Math.min(90, Math.max(0, pct)) : 0;
  } catch {
    return 0;
  }
}

function applyDiscount(rate, pct) {
  return Math.max(1, Math.round(Number(rate) * (1 - pct / 100)));
}

async function callBaostar(env, params) {
  if (!env.BAOSTAR_API_URL || !env.BAOSTAR_API_KEY) {
    throw new Error('Thiếu BAOSTAR_API_URL hoặc BAOSTAR_API_KEY');
  }
  const body = new URLSearchParams({ key: env.BAOSTAR_API_KEY, ...params });
  const res = await fetch(env.BAOSTAR_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString()
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data || data.error) {
    throw new Error(data?.error ? String(data.error) : `Baostar HTTP ${res.status}`);
  }
  return data;
}

async function refundOnce(env, orderRow, reason = 'Provider error') {
  const cleanReason = String(reason || 'Provider error').slice(0, 250);
  const upd = await env.DB.prepare(
    `UPDATE orders
     SET status = 'refunded', refunded = 1, provider_error = ?, updated_at = datetime('now')
     WHERE id = ? AND refunded = 0`
  ).bind(cleanReason, orderRow.id).run();

  if ((upd.meta?.changes || 0) > 0) {
    await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?')
      .bind(orderRow.charge, orderRow.user_id).run();
    await env.DB.prepare(
      `INSERT INTO balance_logs (user_id, amount, type, note, created_at)
       VALUES (?, ?, 'refund', ?, datetime('now'))`
    ).bind(orderRow.user_id, orderRow.charge, `Hoàn tiền đơn #${orderRow.id}: ${cleanReason}`).run();
  }
}

async function creditDepositOnce(env, { gateway, txCode, amount, userId, rawNote }) {
  const numAmount = Number(amount);
  if (!txCode || !Number.isFinite(numAmount) || numAmount <= 0 || !userId) {
    return { credited: false, reason: 'invalid_deposit' };
  }
  const ins = await env.DB.prepare(
    `INSERT OR IGNORE INTO deposits (gateway, tx_code, user_id, amount, note, created_at)
     VALUES (?, ?, ?, ?, ?, datetime('now'))`
  ).bind(gateway, String(txCode), Number(userId), numAmount, String(rawNote || '').slice(0, 250)).run();

  if ((ins.meta?.changes || 0) === 0) {
    return { credited: false, reason: 'duplicate' };
  }

  await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?')
    .bind(numAmount, Number(userId)).run();
  await env.DB.prepare(
    `INSERT INTO balance_logs (user_id, amount, type, note, created_at)
     VALUES (?, ?, 'deposit', ?, datetime('now'))`
  ).bind(Number(userId), numAmount, `${gateway} #${txCode}`).run();

  return { credited: true };
}

function mapBaostarStatus(statusText) {
  const s = String(statusText || '').toLowerCase();
  if (s.includes('cancel')) return 'canceled';
  if (s.includes('refund')) return 'refunded';
  if (s.includes('partial')) return 'partial';
  if (s.includes('complet')) return 'completed';
  if (s.includes('progress') || s.includes('processing')) return 'in_progress';
  return 'pending';
}

async function syncPendingOrders(env, limit = 50) {
  const pendingRows = await env.DB.prepare(
    `SELECT * FROM orders
     WHERE status IN ('pending', 'in_progress') AND provider_order_id IS NOT NULL
     ORDER BY id DESC LIMIT ?`
  ).bind(limit).all();

  let synced = 0;
  for (const orderRow of pendingRows.results || []) {
    try {
      const st = await callBaostar(env, { action: 'status', order: orderRow.provider_order_id });
      const mapped = mapBaostarStatus(st.status);
      await env.DB.prepare(
        `UPDATE orders SET status = ?, updated_at = datetime('now') WHERE id = ?`
      ).bind(mapped, orderRow.id).run();
      if (mapped === 'canceled' || mapped === 'refunded') {
        await refundOnce(env, orderRow, `Provider status: ${st.status}`);
      }
      synced++;
    } catch {
      // bỏ qua đơn lỗi tạm thời
    }
  }
  return synced;
}

const APP_HTML = `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SMM Panel</title>
  <style>
    :root { --bg:#0b1020; --card:#131b31; --text:#e8eefc; --muted:#9fb0d3; --pri:#3b82f6; --ok:#10b981; --err:#ef4444; --bd:#243154; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
    .wrap { max-width:960px; margin:0 auto; padding:18px; }
    .card { background:var(--card); border:1px solid var(--bd); border-radius:14px; padding:18px; margin-bottom:14px; }
    h1,h2,h3 { margin:0 0 10px; }
    .muted { color:var(--muted); font-size:14px; }
    label { display:block; font-size:13px; color:var(--muted); margin:10px 0 4px; }
    input,select,textarea { width:100%; padding:10px 12px; border-radius:10px; border:1px solid var(--bd); background:#0d1426; color:var(--text); }
    button { width:100%; padding:11px 14px; border:0; border-radius:10px; background:var(--pri); color:#fff; font-weight:600; cursor:pointer; margin-top:10px; }
    button.secondary { background:#1e2b4d; }
    button.small { width:auto; padding:7px 11px; margin-top:0; font-size:13px; }
    button:disabled { opacity:.6; cursor:not-allowed; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; justify-content:space-between; }
    .tabs { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }
    .tabs button { width:auto; margin-top:0; background:#1a2544; }
    .tabs button.active { background:var(--pri); }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th,td { padding:8px; border-bottom:1px solid var(--bd); text-align:left; }
    .notice { border-left:4px solid var(--pri); background:#0f1933; padding:12px; border-radius:10px; margin-bottom:12px; display:none; }
    #toast { position:fixed; right:16px; bottom:16px; max-width:320px; background:#0f172a; border:1px solid var(--ok); border-left:5px solid var(--ok); color:var(--text); padding:11px 14px; border-radius:10px; z-index:9999; display:none; font-size:14px; }
    #toast.show { display:block; }
    #toast.err { border-color:var(--err); border-left-color:var(--err); }
  </style>
</head>
<body>
  <div class="wrap">
    <div id="noticeBox" class="notice">
      <strong id="noticeTitle"></strong>
      <div id="noticeContent" class="muted" style="margin-top:4px;"></div>
    </div>

    <div id="authCard" class="card" style="max-width:440px;margin:28px auto;">
      <h2 id="authTitle">Đăng nhập</h2>
      <div class="muted">Tài khoản mới mặc định 0đ.</div>
      <form id="authForm" data-mode="login">
        <label for="authEmail">Email</label>
        <input id="authEmail" type="email" required autocomplete="email" placeholder="you@example.com" />
        <label for="authPass">Mật khẩu</label>
        <input id="authPass" type="password" required minlength="6" autocomplete="current-password" placeholder="Tối thiểu 6 ký tự" />
        <button id="authSubmit" type="submit">Đăng nhập</button>
        <button id="authSwitch" type="button" class="secondary">Chuyển sang Đăng ký</button>
      </form>
    </div>

    <div id="appSection" style="display:none;">
      <div class="card row">
        <div>
          <strong id="userEmail"></strong>
          <div class="muted">Số dư: <strong id="userBalance">0</strong>đ · Giảm giá: <strong id="discountPct">0</strong>%</div>
        </div>
        <div class="row">
          <button id="btnLogout" type="button" class="secondary small">Đăng xuất</button>
        </div>
      </div>

      <div class="tabs">
        <button type="button" data-tab="order" class="active">Đặt đơn</button>
        <button type="button" data-tab="orders">Lịch sử đơn</button>
        <button type="button" data-tab="deposit">Nạp tiền</button>
        <button type="button" data-tab="support">Hỗ trợ</button>
        <button type="button" data-tab="admin" id="tabAdmin" style="display:none;">Admin</button>
      </div>

      <div id="tab-order" class="card">
        <h3>Tạo đơn mới</h3>
        <form id="orderForm">
          <label for="serviceSelect">Dịch vụ</label>
          <select id="serviceSelect" required></select>
          <div class="muted" id="serviceHint" style="margin-top:6px;"></div>
          <label for="orderLink">Link</label>
          <input id="orderLink" type="url" required placeholder="https://..." />
          <label for="orderQty">Số lượng</label>
          <input id="orderQty" type="number" required min="1" value="100" />
          <div class="muted" style="margin-top:8px;">Tạm tính: <strong id="estCharge">0</strong>đ</div>
          <button type="submit">Đặt đơn</button>
        </form>
      </div>

      <div id="tab-orders" class="card" style="display:none;">
        <div class="row" style="margin-bottom:8px;">
          <h3 style="margin:0;">Lịch sử đơn</h3>
          <button type="button" id="btnRefreshOrders" class="secondary small">Tải lại</button>
        </div>
        <div style="overflow:auto;">
          <table>
            <thead><tr><th>#</th><th>Dịch vụ</th><th>SL</th><th>Giá</th><th>Trạng thái</th><th>Sync</th></tr></thead>
            <tbody id="ordersBody"></tbody>
          </table>
        </div>
      </div>

      <div id="tab-deposit" class="card" style="display:none;">
        <h3>Nạp tiền tự động (SePay / PayOS)</h3>
        <p class="muted">Nội dung chuyển khoản bắt buộc: <strong id="depositMemo">SMM0</strong></p>
        <p class="muted">Webhook nhận giao dịch sẽ tự cộng số dư và chống cộng trùng.</p>
      </div>

      <div id="tab-support" class="card" style="display:none;">
        <h3>Gửi ticket hỗ trợ</h3>
        <form id="supportForm">
          <label for="supportMsg">Nội dung</label>
          <textarea id="supportMsg" rows="3" required placeholder="Mã đơn, mô tả lỗi..."></textarea>
          <button type="submit">Gửi ticket</button>
        </form>
        <div style="margin-top:14px;overflow:auto;">
          <table>
            <thead><tr><th>Mã</th><th>Nội dung</th><th>Trạng thái</th><th>Phản hồi</th></tr></thead>
            <tbody id="ticketsBody"></tbody>
          </table>
        </div>
      </div>

      <div id="tab-admin" class="card" style="display:none;">
        <h3>Quản trị hệ thống</h3>
        <label for="adminNoticeTitle">Tiêu đề thông báo</label>
        <input id="adminNoticeTitle" placeholder="Thông báo hệ thống" />
        <label for="adminNoticeContent">Nội dung thông báo</label>
        <textarea id="adminNoticeContent" rows="2"></textarea>
        <label><input id="adminNoticeEnabled" type="checkbox" style="width:auto;" /> Bật thông báo</label>
        <button type="button" id="btnSaveNotice">Lưu thông báo</button>

        <label for="adminDiscount">Giảm giá toàn hệ thống (%)</label>
        <input id="adminDiscount" type="number" min="0" max="90" value="0" />
        <button type="button" id="btnSaveDiscount">Cập nhật giảm giá</button>

        <div class="row" style="margin-top:12px;">
          <button type="button" id="btnSyncServices" class="secondary small">Sync dịch vụ Baostar</button>
          <button type="button" id="btnSyncOrders" class="secondary small">Sync đơn hàng</button>
        </div>
      </div>
    </div>
  </div>

  <div id="toast"></div>

  <script>
    const toastEl = document.getElementById('toast');
    let toastTimer = null;
    let servicesCache = [];
    let currentUser = null;

    function showToast(msg, isErr = false) {
      toastEl.textContent = msg;
      toastEl.className = 'show' + (isErr ? ' err' : '');
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => { toastEl.className = ''; }, 2600);
    }

    function setAuthMode(mode) {
      const form = document.getElementById('authForm');
      form.dataset.mode = mode;
      const isReg = mode === 'register';
      document.getElementById('authTitle').textContent = isReg ? 'Đăng ký' : 'Đăng nhập';
      document.getElementById('authSubmit').textContent = isReg ? 'Đăng ký' : 'Đăng nhập';
      document.getElementById('authPass').autocomplete = isReg ? 'new-password' : 'current-password';
      document.getElementById('authSwitch').textContent = isReg ? 'Chuyển sang Đăng nhập' : 'Chuyển sang Đăng ký';
    }

    function calcCharge() {
      const sid = Number(document.getElementById('serviceSelect').value);
      const qty = Math.max(0, Number(document.getElementById('orderQty').value || 0));
      const svc = servicesCache.find((s) => Number(s.id) === sid);
      if (!svc) { document.getElementById('estCharge').textContent = '0'; return; }
      document.getElementById('serviceHint').textContent =
        'Giá: ' + svc.rate + 'đ/1k (Min: ' + svc.min + ', Max: ' + svc.max + ')';
      const est = Math.max(1, Math.round((qty / 1000) * Number(svc.rate)));
      document.getElementById('estCharge').textContent = String(est);
    }

    async function loadNotice() {
      const r = await fetch('/api/notice', { credentials: 'include' });
      const d = await r.json().catch(() => ({}));
      const n = d.notice;
      const box = document.getElementById('noticeBox');
      if (n && Number(n.enabled) === 1 && (n.title || n.content)) {
        document.getElementById('noticeTitle').textContent = n.title || 'Thông báo';
        document.getElementById('noticeContent').textContent = n.content || '';
        box.style.display = 'block';
      } else {
        box.style.display = 'none';
      }
    }

    async function loadServices() {
      const r = await fetch('/api/services', { credentials: 'include' });
      const d = await r.json().catch(() => ({}));
      servicesCache = d.services || [];
      document.getElementById('discountPct').textContent = String(d.discount_pct || 0);
      const sel = document.getElementById('serviceSelect');
      sel.innerHTML = servicesCache.map((s) =>
        '<option value="' + s.id + '">' + s.name + ' - ' + s.rate + 'đ/1k</option>'
      ).join('');
      calcCharge();
    }

    async function loadOrders() {
      const r = await fetch('/api/orders', { credentials: 'include' });
      if (!r.ok) return;
      const d = await r.json().catch(() => ({}));
      const body = document.getElementById('ordersBody');
      body.innerHTML = (d.orders || []).map((o) =>
        '<tr><td>' + o.id + '</td><td>' + (o.service_name || o.service_id) + '</td><td>' + o.quantity +
        '</td><td>' + o.charge + 'đ</td><td>' + o.status + '</td><td>' +
        (o.provider_order_id ? '<button class="secondary small" onclick="syncOrder(' + o.id + ')">Sync</button>' : '-') +
        '</td></tr>'
      ).join('');
    }

    async function loadTickets() {
      const r = await fetch('/api/support', { credentials: 'include' });
      if (!r.ok) return;
      const d = await r.json().catch(() => ({}));
      document.getElementById('ticketsBody').innerHTML = (d.tickets || []).map((t) =>
        '<tr><td>' + t.ref_code + '</td><td>' + t.message + '</td><td>' + t.status + '</td><td>' + (t.admin_reply || '-') + '</td></tr>'
      ).join('');
    }

    window.syncOrder = async function(id) {
      const r = await fetch('/api/orders/' + id + '/sync', { method: 'POST', credentials: 'include' });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) return showToast(d.error || 'Sync lỗi', true);
      showToast('Trạng thái: ' + d.status);
      await loadOrders();
    };

    async function bootApp() {
      await loadNotice();
      const r = await fetch('/api/auth/me', { credentials: 'include' });
      if (!r.ok) {
        currentUser = null;
        document.getElementById('authCard').style.display = 'block';
        document.getElementById('appSection').style.display = 'none';
        return;
      }
      const d = await r.json();
      currentUser = d.user;
      document.getElementById('authCard').style.display = 'none';
      document.getElementById('appSection').style.display = 'block';
      document.getElementById('userEmail').textContent = currentUser.email;
      document.getElementById('userBalance').textContent = Number(currentUser.balance || 0).toLocaleString('vi-VN');
      document.getElementById('depositMemo').textContent = 'SMM' + currentUser.id;
      document.getElementById('tabAdmin').style.display = currentUser.role === 'admin' ? 'inline-block' : 'none';
      await Promise.all([loadServices(), loadOrders(), loadTickets()]);
    }

    document.getElementById('authSwitch').addEventListener('click', () => {
      const cur = document.getElementById('authForm').dataset.mode;
      setAuthMode(cur === 'login' ? 'register' : 'login');
    });

    document.getElementById('authForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('authSubmit');
      const mode = e.currentTarget.dataset.mode || 'login';
      const email = document.getElementById('authEmail').value.trim();
      const password = document.getElementById('authPass').value;
      btn.disabled = true;
      try {
        const r = await fetch('/api/auth/' + mode, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ email, password })
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) return showToast(d.error || 'Thất bại', true);
        showToast(mode === 'register' ? 'Đăng ký thành công' : 'Đăng nhập thành công');
        await bootApp();
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('btnLogout').addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
      showToast('Đã đăng xuất');
      await bootApp();
    });

    document.querySelectorAll('.tabs button[data-tab]').forEach((b) => {
      b.addEventListener('click', () => {
        const tab = b.dataset.tab;
        document.querySelectorAll('.tabs button[data-tab]').forEach((x) => x.classList.toggle('active', x === b));
        ['order', 'orders', 'deposit', 'support', 'admin'].forEach((t) => {
          document.getElementById('tab-' + t).style.display = t === tab ? 'block' : 'none';
        });
      });
    });

    document.getElementById('serviceSelect').addEventListener('change', calcCharge);
    document.getElementById('orderQty').addEventListener('input', calcCharge);
    document.getElementById('btnRefreshOrders').addEventListener('click', loadOrders);

    document.getElementById('orderForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = e.currentTarget.querySelector('button[type="submit"]');
      btn.disabled = true;
      try {
        const r = await fetch('/api/orders', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({
            service_id: Number(document.getElementById('serviceSelect').value),
            link: document.getElementById('orderLink').value.trim(),
            quantity: Number(document.getElementById('orderQty').value)
          })
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) return showToast(d.error || 'Đặt đơn thất bại', true);
        showToast('Tạo đơn #' + d.order_id + ' thành công');
        await bootApp();
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('supportForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const msgEl = document.getElementById('supportMsg');
      const r = await fetch('/api/support', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ message: msgEl.value.trim() })
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) return showToast(d.error || 'Gửi thất bại', true);
      msgEl.value = '';
      showToast('Đã gửi ticket ' + d.ref_code);
      await loadTickets();
    });

    document.getElementById('btnSaveNotice').addEventListener('click', async () => {
      const r = await fetch('/api/admin/notice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          title: document.getElementById('adminNoticeTitle').value,
          content: document.getElementById('adminNoticeContent').value,
          enabled: document.getElementById('adminNoticeEnabled').checked
        })
      });
      showToast(r.ok ? 'Đã lưu thông báo' : 'Lỗi lưu thông báo', !r.ok);
      await loadNotice();
    });

    document.getElementById('btnSaveDiscount').addEventListener('click', async () => {
      const r = await fetch('/api/admin/discount', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ discount_pct: Number(document.getElementById('adminDiscount').value || 0) })
      });
      showToast(r.ok ? 'Đã cập nhật giảm giá' : 'Lỗi cập nhật', !r.ok);
      await loadServices();
    });

    document.getElementById('btnSyncServices').addEventListener('click', async () => {
      const r = await fetch('/api/admin/services/sync', { method: 'POST', credentials: 'include' });
      const d = await r.json().catch(() => ({}));
      showToast(r.ok ? 'Đã sync ' + d.synced + ' dịch vụ' : (d.error || 'Sync lỗi'), !r.ok);
      await loadServices();
    });

    document.getElementById('btnSyncOrders').addEventListener('click', async () => {
      const r = await fetch('/api/admin/orders/sync', { method: 'POST', credentials: 'include' });
      const d = await r.json().catch(() => ({}));
      showToast(r.ok ? 'Đã sync ' + d.synced + ' đơn' : (d.error || 'Sync lỗi'), !r.ok);
      await loadOrders();
    });

    bootApp();
  </script>
</body>
</html>`;

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (request.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return html(APP_HTML);
      }

      if (pathname === '/api/health' && request.method === 'GET') {
        return json({ ok: true, time: new Date().toISOString() }, 200, request);
      }

      // Auth: Register
      if (pathname === '/api/auth/register' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const email = String(body?.email || '').trim().toLowerCase();
        const password = String(body?.password || '');
        if (!email || !email.includes('@') || password.length < 6) {
          return json({ error: 'Email không hợp lệ hoặc mật khẩu tối thiểu 6 ký tự' }, 400, request);
        }
        const exists = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
        if (exists) {
          return json({ error: 'Email đã tồn tại' }, 409, request);
        }
        const pwHash = await hashPassword(password);
        const hasRole = await hasUsersRoleColumn(env);
        const res = hasRole
          ? await env.DB.prepare(
              `INSERT INTO users (email, password_hash, balance, role, created_at)
               VALUES (?, ?, 0, 'user', datetime('now'))`
            ).bind(email, pwHash).run()
          : await env.DB.prepare(
              `INSERT INTO users (email, password_hash, balance, created_at)
               VALUES (?, ?, 0, datetime('now'))`
            ).bind(email, pwHash).run();

        const userId = res.meta?.last_row_id;
        const cookie = await createSessionCookie(userId, env, request);
        return json({ ok: true, user: { id: userId, email, balance: 0, role: 'user' } }, 201, request, {
          'Set-Cookie': cookie
        });
      }

      // Auth: Login
      if (pathname === '/api/auth/login' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const email = String(body?.email || '').trim().toLowerCase();
        const password = String(body?.password || '');
        const hasRole = await hasUsersRoleColumn(env);
        const sql = hasRole
          ? 'SELECT id, email, password_hash, balance, role FROM users WHERE email = ?'
          : 'SELECT id, email, password_hash, balance FROM users WHERE email = ?';
        const userRow = await env.DB.prepare(sql).bind(email).first();
        if (!userRow || !(await verifyPassword(password, userRow.password_hash))) {
          return json({ error: 'Sai email hoặc mật khẩu' }, 401, request);
        }
        const role = hasRole ? (userRow.role || 'user') : 'user';
        const cookie = await createSessionCookie(userRow.id, env, request);
        return json({
          ok: true,
          user: { id: userRow.id, email: userRow.email, balance: userRow.balance, role }
        }, 200, request, { 'Set-Cookie': cookie });
      }

      if (pathname === '/api/auth/logout' && request.method === 'POST') {
        return json({ ok: true }, 200, request, { 'Set-Cookie': clearSessionCookie(request) });
      }

      if (pathname === '/api/auth/me' && request.method === 'GET') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);
        return json({ user }, 200, request);
      }

      // Notice & Discount & Services
      if (pathname === '/api/notice' && request.method === 'GET') {
        const row = await env.DB.prepare(
          'SELECT title, content, enabled, updated_at FROM site_notice WHERE id = 1'
        ).first().catch(() => null);
        return json({
          notice: row || { title: 'Thông báo hệ thống', content: '', enabled: 0, updated_at: null }
        }, 200, request);
      }

      if (pathname === '/api/discount' && request.method === 'GET') {
        const discountPct = await getDiscountPct(env);
        return json({ discount_pct: discountPct }, 200, request);
      }

      if (pathname === '/api/services' && request.method === 'GET') {
        const discountPct = await getDiscountPct(env);
        const serviceRows = await env.DB.prepare(
          'SELECT * FROM services WHERE is_active = 1 ORDER BY id ASC'
        ).all();
        const services = (serviceRows.results || []).map((s) => ({
          ...s,
          base_rate: Number(s.rate),
          rate: applyDiscount(s.rate, discountPct)
        }));
        return json({ services, discount_pct: discountPct }, 200, request);
      }

      // Orders: List
      if (pathname === '/api/orders' && request.method === 'GET') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);
        const orderRows = await env.DB.prepare(
          `SELECT o.id, o.service_id, s.name AS service_name, o.link, o.quantity,
                  o.charge, o.status, o.provider_order_id, o.provider_error, o.refunded, o.created_at, o.updated_at
           FROM orders o
           LEFT JOIN services s ON s.id = o.service_id
           WHERE o.user_id = ?
           ORDER BY o.id DESC LIMIT 200`
        ).bind(user.id).all();
        return json({ orders: orderRows.results || [] }, 200, request);
      }

      // Orders: Create
      if (pathname === '/api/orders' && request.method === 'POST') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);

        const body = await request.json().catch(() => null);
        const serviceId = Number(body?.service_id);
        const link = String(body?.link || '').trim();
        const quantity = Number(body?.quantity);
        if (!serviceId || !link || !Number.isFinite(quantity) || quantity <= 0) {
          return json({ error: 'Thiếu service_id, link hoặc quantity hợp lệ' }, 400, request);
        }

        const service = await env.DB.prepare(
          'SELECT * FROM services WHERE id = ? AND is_active = 1'
        ).bind(serviceId).first();
        if (!service) return json({ error: 'Dịch vụ không tồn tại' }, 404, request);
        if (quantity < Number(service.min || 1) || quantity > Number(service.max || 100000000)) {
          return json({ error: `Số lượng phải từ ${service.min} đến ${service.max}` }, 400, request);
        }

        const discountPct = await getDiscountPct(env);
        const unitRate = applyDiscount(service.rate, discountPct);
        const charge = Math.max(1, Math.round((quantity / 1000) * unitRate));

        const deduct = await env.DB.prepare(
          'UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?'
        ).bind(charge, user.id, charge).run();
        if ((deduct.meta?.changes || 0) === 0) {
          return json({ error: 'Số dư không đủ' }, 400, request);
        }

        const ins = await env.DB.prepare(
          `INSERT INTO orders (user_id, service_id, link, quantity, charge, status, refunded, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'pending', 0, datetime('now'), datetime('now'))`
        ).bind(user.id, service.id, link, quantity, charge).run();
        const orderId = ins.meta?.last_row_id;

        await env.DB.prepare(
          `INSERT INTO balance_logs (user_id, amount, type, note, created_at)
           VALUES (?, ?, 'order', ?, datetime('now'))`
        ).bind(user.id, -charge, `Tạo đơn #${orderId} (${service.name})`).run();

        const orderRow = { id: orderId, user_id: user.id, charge, refunded: 0 };
        try {
          const providerRes = await callBaostar(env, {
            action: 'add',
            service: service.provider_service_id || service.id,
            link,
            quantity
          });
          const providerOrderId = String(providerRes.order || providerRes.data?.order || '');
          await env.DB.prepare(
            `UPDATE orders SET provider_order_id = ?, status = 'in_progress', updated_at = datetime('now')
             WHERE id = ?`
          ).bind(providerOrderId, orderId).run();
          return json({ ok: true, order_id: orderId, provider_order_id: providerOrderId, charge }, 201, request);
        } catch (err) {
          await refundOnce(env, orderRow, err?.message || 'Baostar add failed');
          return json({ error: 'Lỗi nhà cung cấp, đã hoàn tiền tự động', detail: err?.message }, 502, request);
        }
      }

      // Orders: Sync single
      if (pathname.startsWith('/api/orders/') && pathname.endsWith('/sync') && request.method === 'POST') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);
        const orderId = Number(pathname.split('/')[3]);
        const orderRow = await env.DB.prepare(
          'SELECT * FROM orders WHERE id = ? AND user_id = ?'
        ).bind(orderId, user.id).first();
        if (!orderRow) return json({ error: 'Không tìm thấy đơn' }, 404, request);
        if (!orderRow.provider_order_id) return json({ error: 'Đơn chưa có provider_order_id' }, 400, request);

        const st = await callBaostar(env, { action: 'status', order: orderRow.provider_order_id });
        const mapped = mapBaostarStatus(st.status);
        await env.DB.prepare(
          `UPDATE orders SET status = ?, updated_at = datetime('now') WHERE id = ?`
        ).bind(mapped, orderRow.id).run();
        if (mapped === 'canceled' || mapped === 'refunded') {
          await refundOnce(env, orderRow, `Provider status: ${st.status}`);
        }
        return json({ ok: true, order_id: orderRow.id, status: mapped, provider: st }, 200, request);
      }

      // Support
      if (pathname === '/api/support' && request.method === 'GET') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);
        const rows = await env.DB.prepare(
          'SELECT id, ref_code, message, status, admin_reply, created_at FROM support_tickets WHERE user_id = ? ORDER BY id DESC LIMIT 100'
        ).bind(user.id).all();
        return json({ tickets: rows.results || [] }, 200, request);
      }

      if (pathname === '/api/support' && request.method === 'POST') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);
        const body = await request.json().catch(() => null);
        const message = String(body?.message || '').trim();
        if (!message) return json({ error: 'Thiếu nội dung hỗ trợ' }, 400, request);
        const refCode = `TK${Date.now().toString(36).toUpperCase()}`;
        await env.DB.prepare(
          `INSERT INTO support_tickets (user_id, ref_code, message, status, created_at)
           VALUES (?, ?, ?, 'open', datetime('now'))`
        ).bind(user.id, refCode, message.slice(0, 2000)).run();
        return json({ ok: true, ref_code: refCode }, 201, request);
      }

      // Webhooks
      if (pathname === '/api/webhook/sepay' && request.method === 'POST') {
        const token = request.headers.get('Authorization') || request.headers.get('X-Webhook-Token') || '';
        if (env.SEPAY_WEBHOOK_TOKEN && !token.includes(env.SEPAY_WEBHOOK_TOKEN)) {
          return json({ error: 'Unauthorized webhook' }, 401, request);
        }
        const body = await request.json().catch(() => null);
        const txCode = String(body?.id || body?.referenceCode || '').trim();
        const amount = Number(body?.transferAmount || 0);
        const content = String(body?.content || body?.description || '');
        const match = content.match(/SMM\s*([0-9]+)/i);
        const userId = match ? Number(match[1]) : 0;
        const result = await creditDepositOnce(env, { gateway: 'sepay', txCode, amount, userId, rawNote: content });
        return json({ ok: true, ...result }, 200, request);
      }

      if (pathname === '/api/webhook/payos' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const data = body?.data || {};
        const txCode = String(data?.reference || data?.orderCode || '').trim();
        const amount = Number(data?.amount || 0);
        const desc = String(data?.description || '');
        const match = desc.match(/SMM\s*([0-9]+)/i);
        const userId = match ? Number(match[1]) : 0;
        const result = await creditDepositOnce(env, { gateway: 'payos', txCode, amount, userId, rawNote: desc });
        return json({ ok: true, ...result }, 200, request);
      }

      // Admin
      if (pathname.startsWith('/api/admin/')) {
        if (!(await isAdminAuthorized(request, env))) {
          return json({ error: 'Forbidden' }, 403, request);
        }

        if (pathname === '/api/admin/notice' && request.method === 'POST') {
          const body = await request.json().catch(() => null);
          const title = String(body?.title || 'Thông báo hệ thống').slice(0, 200);
          const content = String(body?.content || '').slice(0, 4000);
          const enabled = body?.enabled ? 1 : 0;
          await env.DB.prepare(
            `INSERT INTO site_notice (id, title, content, enabled, updated_at)
             VALUES (1, ?, ?, ?, datetime('now'))
             ON CONFLICT(id) DO UPDATE SET
               title = excluded.title, content = excluded.content, enabled = excluded.enabled, updated_at = datetime('now')`
          ).bind(title, content, enabled).run();
          return json({ ok: true }, 200, request);
        }

        if (pathname === '/api/admin/discount' && request.method === 'POST') {
          const body = await request.json().catch(() => null);
          const pct = Math.min(90, Math.max(0, Number(body?.discount_pct || 0)));
          await env.DB.prepare(
            `INSERT INTO site_config (id, discount_pct, updated_at)
             VALUES (1, ?, datetime('now'))
             ON CONFLICT(id) DO UPDATE SET discount_pct = excluded.discount_pct, updated_at = datetime('now')`
          ).bind(pct).run();
          return json({ ok: true, discount_pct: pct }, 200, request);
        }

        if (pathname === '/api/admin/services/sync' && request.method === 'POST') {
          const list = await callBaostar(env, { action: 'services' });
          if (!Array.isArray(list)) return json({ error: 'Danh sách dịch vụ không hợp lệ' }, 502, request);
          let count = 0;
          for (const item of list.slice(0, 300)) {
            const providerServiceId = Number(item.service);
            if (!providerServiceId) continue;
            const name = String(item.name || `Service #${providerServiceId}`).slice(0, 250);
            const rate = Math.max(1, Number(item.rate || 0));
            const min = Math.max(1, Number(item.min || 1));
            const max = Math.max(min, Number(item.max || 1000000));
            const exists = await env.DB.prepare(
              'SELECT id FROM services WHERE provider_service_id = ?'
            ).bind(providerServiceId).first();
            if (exists) {
              await env.DB.prepare(
                'UPDATE services SET name = ?, rate = ?, min = ?, max = ?, is_active = 1 WHERE id = ?'
              ).bind(name, rate, min, max, exists.id).run();
            } else {
              await env.DB.prepare(
                `INSERT INTO services (provider_service_id, name, rate, min, max, is_active)
                 VALUES (?, ?, ?, ?, ?, 1)`
              ).bind(providerServiceId, name, rate, min, max).run();
            }
            count++;
          }
          return json({ ok: true, synced: count }, 200, request);
        }

        if (pathname === '/api/admin/orders/sync' && request.method === 'POST') {
          const synced = await syncPendingOrders(env, 50);
          return json({ ok: true, synced }, 200, request);
        }

        if (pathname === '/api/admin/support' && request.method === 'GET') {
          const rows = await env.DB.prepare(
            `SELECT t.id, t.ref_code, t.user_id, u.email, t.message, t.status, t.admin_reply, t.created_at
             FROM support_tickets t LEFT JOIN users u ON u.id = t.user_id
             ORDER BY t.id DESC LIMIT 200`
          ).all();
          return json({ tickets: rows.results || [] }, 200, request);
        }
      }

      return json({ error: 'Not found' }, 404, request);
    } catch (err) {
      return json({ error: err?.message || 'Internal Server Error' }, 500, request);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(syncPendingOrders(env, 50));
  }
};

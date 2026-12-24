const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8' };
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...extra } });

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function getCookie(req, name) {
  const raw = req.headers.get('Cookie') || '';
  const hit = raw.split(';').map((s) => s.trim()).find((s) => s.startsWith(name + '='));
  return hit ? decodeURIComponent(hit.slice(name.length + 1)) : null;
}

async function getSettings(env) {
  const rows = await env.DB.prepare('SELECT key, value FROM settings').all();
  return Object.fromEntries((rows.results || []).map((r) => [r.key, r.value]));
}

async function logBalance(env, userId, type, amount, note = '') {
  await env.DB.prepare(
    'INSERT INTO balance_logs (user_id, type, amount, note) VALUES (?, ?, ?, ?)'
  ).bind(userId, type, Number(amount || 0), note).run();
}

async function callProvider(env, params) {
  const cfg = await getSettings(env);
  const url = cfg.provider_url || 'https://baostat.org/api/v2';
  const key = env.PROVIDER_API_KEY || cfg.provider_key || '';
  if (!key) throw new Error('Chưa cấu hình provider_key');

  const body = new URLSearchParams({ key, ...params });
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Provider trả về dữ liệu không phải JSON');
  }
}

function detectPlatform(category = '', name = '') {
  const s = `${category} ${name}`.toLowerCase();
  if (s.includes('tiktok') || s.includes('tt')) return 'TikTok';
  if (s.includes('instagram') || s.includes('ig')) return 'Instagram';
  if (s.includes('youtube') || s.includes('yt')) return 'YouTube';
  if (s.includes('facebook') || s.includes('fb')) return 'Facebook';
  return 'Khác';
}

async function getCurrentUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (bearer) {
    return env.DB.prepare(
      'SELECT id, email, role, balance, discount, api_key, ref_code FROM users WHERE api_key = ?'
    ).bind(bearer).first();
  }
  const token = getCookie(request, 'smm_session');
  if (!token) return null;
  const sess = await env.DB.prepare(
    "SELECT user_id FROM sessions WHERE token = ? AND expires_at > datetime('now')"
  ).bind(token).first();
  if (!sess) return null;
  return env.DB.prepare(
    'SELECT id, email, role, balance, discount, api_key, ref_code FROM users WHERE id = ?'
  ).bind(sess.user_id).first();
}

async function syncOrdersFromProvider(env) {
  const rows = (await env.DB.prepare(
    "SELECT * FROM orders WHERE external_id IS NOT NULL AND external_id != '' AND status NOT IN ('completed','refunded','cancelled')"
  ).all()).results || [];

  for (const o of rows) {
    try {
      const data = await callProvider(env, { action: 'status', order: String(o.external_id) });
      const st = String(data.status || '').toLowerCase();
      if (!st) continue;
      if ((st === 'refunded' || st === 'canceled' || st === 'cancelled') && o.status !== 'refunded') {
        await env.DB.prepare("UPDATE orders SET status = 'refunded' WHERE id = ?").bind(o.id).run();
        await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(o.charge, o.user_id).run();
        await logBalance(env, o.user_id, 'refund', o.charge, `Hoàn đơn #${o.id}`);
      } else {
        const mapped = st === 'completed' ? 'completed' : st === 'in progress' || st === 'processing' ? 'processing' : o.status;
        await env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?').bind(mapped, o.id).run();
      }
    } catch {}
  }
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);

    if (pathname === '/api/health') return json({ ok: true, time: new Date().toISOString() });

    if (pathname === '/api/auth/register' && request.method === 'POST') {
      const { email, password, ref } = await request.json().catch(() => ({}));
      if (!email || !password || String(password).length < 6) {
        return json({ error: 'Email hoặc mật khẩu (>=6 ký tự) không hợp lệ' }, 400);
      }
      const norm = String(email).trim().toLowerCase();
      if (await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(norm).first()) {
        return json({ error: 'Email đã tồn tại' }, 409);
      }
      const countRow = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
      const role = Number(countRow?.c || 0) === 0 ? 'admin' : 'user';
      const refOwner = ref ? await env.DB.prepare('SELECT id FROM users WHERE ref_code = ?').bind(String(ref).trim()).first() : null;
      const refCode = 'REF' + crypto.randomUUID().slice(0, 6).toUpperCase();
      const apiKey = 'smm_' + crypto.randomUUID().replace(/-/g, '');

      await env.DB.prepare(
        'INSERT INTO users (email, password_hash, role, api_key, ref_code, referred_by) VALUES (?, ?, ?, ?, ?, ?)'
      ).bind(norm, await sha256(String(password)), role, apiKey, refCode, refOwner?.id || null).run();
      return json({ ok: true, role });
    }

    if (pathname === '/api/auth/login' && request.method === 'POST') {
      const { email, password } = await request.json().catch(() => ({}));
      const norm = String(email || '').trim().toLowerCase();
      const user = await env.DB.prepare(
        'SELECT id, email, role, balance, discount, api_key, ref_code FROM users WHERE email = ? AND password_hash = ?'
      ).bind(norm, await sha256(String(password || ''))).first();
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
    const settings = await getSettings(env);

    if (pathname === '/api/bootstrap') {
      const services = (await env.DB.prepare('SELECT * FROM services WHERE active = 1 ORDER BY id ASC').all()).results || [];
      const safeSettings = { ...settings };
      delete safeSettings.provider_key;
      return json({ user: user || null, settings: safeSettings, services });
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

    if (pathname === '/api/logs' && request.method === 'GET') {
      const logs = (await env.DB.prepare('SELECT * FROM balance_logs WHERE user_id = ? ORDER BY id DESC LIMIT 100').bind(user.id).all()).results || [];
      return json({ logs });
    }

    if (pathname === '/api/orders' && request.method === 'GET') {
      const orders = (await env.DB.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 100').bind(user.id).all()).results || [];
      return json({ orders });
    }

    if (pathname === '/api/orders/sync' && request.method === 'POST') {
      await syncOrdersFromProvider(env);
      return json({ ok: true });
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
      await logBalance(env, user.id, 'order', -charge, `Đặt ${svc.name} (${qty})`);

      let externalId = '';
      if (svc.external_service_id) {
        try {
          const res = await callProvider(env, {
            action: 'add',
            service: String(svc.external_service_id),
            link: String(link).trim(),
            quantity: String(qty),
          });
          if (res.error) {
            await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(charge, user.id).run();
            await logBalance(env, user.id, 'refund', charge, `Lỗi provider: ${res.error}`);
            return json({ error: `Provider: ${res.error}` }, 400);
          }
          externalId = String(res.order || '');
        } catch (e) {
          await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(charge, user.id).run();
          await logBalance(env, user.id, 'refund', charge, `Lỗi kết nối provider`);
          return json({ error: e.message }, 502);
        }
      }

      await env.DB.prepare(
        'INSERT INTO orders (user_id, service_id, service_name, link, quantity, charge, status, external_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ).bind(user.id, svc.id, svc.name, String(link).trim(), qty, charge, 'processing', externalId).run();

      const uRow = await env.DB.prepare('SELECT referred_by FROM users WHERE id = ?').bind(user.id).first();
      const commPct = Number(settings.ref_commission || 0);
      if (uRow?.referred_by && commPct > 0) {
        const bonus = Math.max(1, Math.round((charge * commPct) / 100));
        await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(bonus, uRow.referred_by).run();
        await logBalance(env, uRow.referred_by, 'referral', bonus, `Hoa hồng từ đơn của #${user.id}`);
      }
      return json({ ok: true, charge, external_id: externalId });
    }

    if (pathname === '/api/orders/refund' && request.method === 'POST') {
      const { id } = await request.json().catch(() => ({}));
      const order = await env.DB.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').bind(Number(id), user.id).first();
      if (!order) return json({ error: 'Không tìm thấy đơn' }, 404);
      if (order.status === 'refunded' || order.status === 'completed') return json({ error: 'Đơn không thể hoàn' }, 400);
      if (order.external_id) {
        try { await callProvider(env, { action: 'refill', order: String(order.external_id) }); } catch {}
      }
      await env.DB.prepare("UPDATE orders SET status = 'refunded' WHERE id = ?").bind(order.id).run();
      await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(order.charge, user.id).run();
      await logBalance(env, user.id, 'refund', order.charge, `Yêu cầu hoàn đơn #${order.id}`);
      return json({ ok: true });
    }

    if (pathname === '/api/deposits' && request.method === 'GET') {
      const deposits = (await env.DB.prepare('SELECT * FROM deposits WHERE user_id = ? ORDER BY id DESC LIMIT 50').bind(user.id).all()).results || [];
      return json({ deposits });
    }

    if (pathname === '/api/deposits' && request.method === 'POST') {
      const { amount } = await request.json().catch(() => ({}));
      const amt = Number(amount);
      if (!Number.isFinite(amt) || amt < 2000) return json({ error: 'Nạp tối thiểu 2.000đ' }, 400);
      const code = 'SMM' + user.id + Math.floor(100000 + Math.random() * 900000);
      await env.DB.prepare('INSERT INTO deposits (user_id, code, amount, method) VALUES (?, ?, ?, ?)')
        .bind(user.id, code, amt, 'MSB_VIETQR').run();
      return json({ ok: true, code, amount: amt });
    }

    if (pathname === '/api/tickets' && request.method === 'GET') {
      const tickets = (await env.DB.prepare('SELECT * FROM tickets WHERE user_id = ? ORDER BY id DESC LIMIT 50').bind(user.id).all()).results || [];
      return json({ tickets });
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
        const orders = (await env.DB.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 80').all()).results || [];
        const tickets = (await env.DB.prepare('SELECT * FROM tickets ORDER BY id DESC LIMIT 50').all()).results || [];
        const users = (await env.DB.prepare('SELECT id, email, role, balance, discount FROM users ORDER BY id DESC LIMIT 100').all()).results || [];
        return json({ stats: { users: u.c, balance: u.bal, orders: o.c, revenue: o.rev, pendingDeposits: d.c }, services, deposits, orders, tickets, users });
      }

      if (pathname === '/api/admin/provider/sync' && request.method === 'POST') {
        const list = await callProvider(env, { action: 'services' });
        if (!Array.isArray(list)) return json({ error: 'Danh sách dịch vụ provider không hợp lệ' }, 400);
        const markup = 1 + Number(settings.price_markup || 20) / 100;
        let synced = 0;

        for (const s of list.slice(0, 300)) {
          const extId = Number(s.service);
          if (!extId) continue;
          const rate = Math.max(100, Math.round(Number(s.rate || 0) * markup));
          const minO = Number(s.min || 100);
          const maxO = Number(s.max || 100000);
          const cat = String(s.category || 'General');
          const name = String(s.name || `Service ${extId}`);
          const plat = detectPlatform(cat, name);

          const exists = await env.DB.prepare('SELECT id FROM services WHERE external_service_id = ?').bind(extId).first();
          if (exists) {
            await env.DB.prepare(
              'UPDATE services SET platform=?, category=?, name=?, rate_per_1k=?, min_order=?, max_order=?, active=1 WHERE id=?'
            ).bind(plat, cat, name, rate, minO, maxO, exists.id).run();
          } else {
            await env.DB.prepare(
              'INSERT INTO services (platform, category, name, rate_per_1k, min_order, max_order, description, speed, warranty, active, external_service_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)'
            ).bind(plat, cat, name, rate, minO, maxO, cat, 'API', s.refill ? 'Refill' : 'Không bảo hành', extId).run();
          }
          synced++;
        }
        return json({ ok: true, synced });
      }

      if (pathname === '/api/admin/provider/balance' && request.method === 'GET') {
        const bal = await callProvider(env, { action: 'balance' });
        return json({ balance: bal });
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
        if (s.id) {
          await env.DB.prepare(
            'UPDATE services SET platform=?, category=?, name=?, rate_per_1k=?, min_order=?, max_order=?, active=?, external_service_id=? WHERE id=?'
          ).bind(
            s.platform || 'Khác', s.category || 'General', s.name,
            Number(s.rate_per_1k || 1000), Number(s.min_order || 100), Number(s.max_order || 100000),
            Number(s.active ?? 1), s.external_service_id ? Number(s.external_service_id) : null, Number(s.id)
          ).run();
        } else {
          await env.DB.prepare(
            'INSERT INTO services (platform, category, name, rate_per_1k, min_order, max_order, description, speed, warranty, active, external_service_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)'
          ).bind(
            s.platform || 'Khác', s.category || 'General', s.name,
            Number(s.rate_per_1k || 1000), Number(s.min_order || 100), Number(s.max_order || 100000),
            s.description || '', s.speed || 'Nhanh', s.warranty || 'Không bảo hành',
            s.external_service_id ? Number(s.external_service_id) : null
          ).run();
        }
        return json({ ok: true });
      }

      if (pathname === '/api/admin/deposits/approve' && request.method === 'POST') {
        const { id, action } = await request.json().catch(() => ({}));
        const dep = await env.DB.prepare('SELECT * FROM deposits WHERE id = ?').bind(Number(id)).first();
        if (!dep || dep.status !== 'pending') return json({ error: 'Phiếu không hợp lệ' }, 400);
        if (action === 'approve') {
          await env.DB.prepare("UPDATE deposits SET status = 'approved' WHERE id = ?").bind(dep.id).run();
          await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(dep.amount, dep.user_id).run();
          await logBalance(env, dep.user_id, 'deposit', dep.amount, `Duyệt nạp ${dep.code}`);
        } else {
          await env.DB.prepare("UPDATE deposits SET status = 'rejected' WHERE id = ?").bind(dep.id).run();
        }
        return json({ ok: true });
      }

      if (pathname === '/api/admin/orders/status' && request.method === 'POST') {
        const { id, status } = await request.json().catch(() => ({}));
        const o = await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(Number(id)).first();
        if (!o) return json({ error: 'Không tìm thấy đơn' }, 404);
        await env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?').bind(String(status), o.id).run();
        if (status === 'refunded' && o.status !== 'refunded') {
          await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(o.charge, o.user_id).run();
          await logBalance(env, o.user_id, 'refund', o.charge, `Admin hoàn đơn #${o.id}`);
        }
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
        const delta = Number(add_balance || 0);
        await env.DB.prepare('UPDATE users SET role = ?, discount = ?, balance = balance + ? WHERE id = ?')
          .bind(String(role || 'user'), Number(discount || 0), delta, Number(id)).run();
        if (delta !== 0) await logBalance(env, Number(id), 'admin_adjust', delta, 'Admin điều chỉnh số dư');
        return json({ ok: true });
      }
    }

    return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  },

  async scheduled(_event, env) {
    await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= datetime('now')").run();
    await syncOrdersFromProvider(env);
  },
};

const HTML = `<!doctype html>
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
    .map(([id, label]) => `<button data-tab="${id}" onclick="switchTab('${id}')">${label}</button>`).join('');

  renderHome(); renderOrder(); renderAccount();
  switchTab('home');
}

function renderHome() {
  document.getElementById('tab-home').innerHTML = `
    <h3 style="margin-top:0">Tổng quan</h3>
    <div class="grid">
      <div class="card"><div class="muted">Số dư</div><strong>${fmt(state.user.balance)}</strong></div>
      <div class="card"><div class="muted">Gói dịch vụ</div><strong>${state.services.length}</strong></div>
      <div class="card"><div class="muted">Hoa hồng ref</div><strong>${state.settings.ref_commission || 0}%</strong></div>
    </div>
    <div class="row" style="margin-top:12px">
      <button class="primary" onclick="switchTab('order')">Đặt đơn</button>
      <button onclick="switchTab('deposit')">Nạp tiền</button>
      <button onclick="switchTab('logs')">Dòng tiền</button>
    </div>`;
}

function renderOrder() {
  const plats = ['All', 'Facebook', 'TikTok', 'Instagram', 'YouTube', 'Khác'];
  const filtered = state.platform === 'All' ? state.services : state.services.filter((s) => s.platform === state.platform);
  const opts = filtered.map((s) =>
    `<option value="${s.id}" data-rate="${s.rate_per_1k}" data-min="${s.min_order}" data-max="${s.max_order}" data-desc="${s.description || ''}" data-warranty="${s.warranty || ''}">[${s.platform}] ${s.name} - ${fmt(s.rate_per_1k)}/1k</option>`
  ).join('');

  document.getElementById('tab-order').innerHTML = `
    <h3 style="margin-top:0">Tạo đơn mới</h3>
    <div class="row" style="margin-bottom:10px">
      ${plats.map((p) => `<button class="${state.platform === p ? 'active' : ''}" onclick="state.platform='${p}';renderOrder()">${p}</button>`).join('')}
    </div>
    <div style="display:grid;gap:10px">
      <select id="svcSelect" onchange="updateSvcMeta()">${opts || '<option>Không có gói</option>'}</select>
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
  if (!opt || !opt.dataset.rate) return;
  const qty = Number(document.getElementById('orderQty')?.value || 0);
  const rate = Number(opt.dataset.rate || 0);
  document.getElementById('svcMeta').textContent =
    `Min: ${opt.dataset.min} · Max: ${opt.dataset.max} · ${opt.dataset.warranty} · ${opt.dataset.desc}`;
  const charge = Math.round(Math.ceil((qty / 1000) * rate) * (1 - (state.user.discount || 0) / 100));
  document.getElementById('orderTotal').textContent = fmt(charge);
}

async function submitOrder() {
  try {
    const r = await api('/api/orders', {
      method: 'POST',
      body: { service_id: document.getElementById('svcSelect').value, link: document.getElementById('orderLink').value, quantity: document.getElementById('orderQty').value },
    });
    toast('Đặt đơn thành công · Trừ ' + fmt(r.charge));
    await boot(); switchTab('history');
  } catch (e) { toast(e.message); }
}

async function loadOrders() {
  const { orders } = await api('/api/orders');
  document.getElementById('tab-history').innerHTML = `
    <div class="row" style="justify-content:space-between">
      <h3 style="margin:0">Lịch sử đơn</h3>
      <button onclick="api('/api/orders/sync',{method:'POST'}).then(()=>{toast('Đã đồng bộ');loadOrders()})">Đồng bộ trạng thái</button>
    </div>
    <table><thead><tr><th>#</th><th>EXT</th><th>Dịch vụ</th><th>SL</th><th>Giá</th><th>Trạng thái</th><th>Hoàn</th></tr></thead><tbody>
      ${orders.map((o) => `<tr><td>${o.id}</td><td>${o.external_id || '-'}</td><td>${o.service_name}</td><td>${o.quantity}</td><td>${fmt(o.charge)}</td><td>${o.status}</td><td>${o.status !== 'refunded' && o.status !== 'completed' ? `<button onclick="refundOrder(${o.id})">Hoàn</button>` : '-'}</td></tr>`).join('') || '<tr><td colspan="7">Chưa có đơn</td></tr>'}
    </tbody></table>`;
}

async function refundOrder(id) {
  try { await api('/api/orders/refund', { method: 'POST', body: { id } }); toast('Đã hoàn tiền'); await boot(); switchTab('history'); }
  catch (e) { toast(e.message); }
}

function renderQrBox(code, amount) {
  const b = state.settings.bank_bank || 'MSB';
  const acc = state.settings.bank_acc || '80002213827';
  const name = state.settings.bank_name || 'NGUYEN DINH TUAN';
  const qr = `https://img.vietqr.io/image/${encodeURIComponent(b)}-${encodeURIComponent(acc)}-compact2.png?amount=${Number(amount || 0)}&addInfo=${encodeURIComponent(code || 'NAPSMM')}&accountName=${encodeURIComponent(name)}`;
  return `<div class="card row" style="gap:14px"><img src="${qr}" style="width:180px;border-radius:10px;background:#fff" /><div><div><b>${b}</b> · ${acc}</div><div>${name}</div><div>Nội dung: <code>${code}</code></div></div></div>`;
}

async function loadDeposits() {
  const { deposits } = await api('/api/deposits');
  const last = deposits.find((d) => d.status === 'pending');
  document.getElementById('tab-deposit').innerHTML = `
    <h3 style="margin-top:0">Nạp tiền (MSB VietQR)</h3>
    <div class="row" style="margin-bottom:10px">
      <input id="depAmount" type="number" value="20000" />
      <button class="primary" onclick="createDeposit()">Tạo phiếu & QR</button>
    </div>
    ${renderQrBox(last?.code || 'NAPSMM', last?.amount || 20000)}
    <table><thead><tr><th>Mã</th><th>Số tiền</th><th>Trạng thái</th></tr></thead><tbody>
      ${deposits.map((d) => `<tr><td>${d.code}</td><td>${fmt(d.amount)}</td><td>${d.status}</td></tr>`).join('') || '<tr><td colspan="3">Chưa có phiếu</td></tr>'}
    </tbody></table>`;
}

async function createDeposit() {
  try {
    const r = await api('/api/deposits', { method: 'POST', body: { amount: Number(document.getElementById('depAmount').value) } });
    toast('Mã CK: ' + r.code); loadDeposits();
  } catch (e) { toast(e.message); }
}

async function loadLogs() {
  const { logs } = await api('/api/logs');
  document.getElementById('tab-logs').innerHTML = `
    <h3 style="margin-top:0">Nhật ký hoạt động & dòng tiền</h3>
    <table><thead><tr><th>Loại</th><th>Biến động</th><th>Ghi chú</th><th>Thời gian</th></tr></thead><tbody>
      ${logs.map((l) => `<tr><td>${l.type}</td><td>${fmt(l.amount)}</td><td>${l.note}</td><td>${l.created_at}</td></tr>`).join('') || '<tr><td colspan="4">Chưa có log</td></tr>'}
    </tbody></table>`;
}

function renderPrices() {
  document.getElementById('tab-prices').innerHTML = `
    <h3 style="margin-top:0">Bảng giá & cấp bậc</h3>
    <table><thead><tr><th>ID</th><th>Nền tảng</th><th>Tên gói</th><th>Giá/1k</th><th>Min/Max</th></tr></thead><tbody>
      ${state.services.map((s) => `<tr><td>${s.id}</td><td>${s.platform}</td><td>${s.name}</td><td>${fmt(s.rate_per_1k)}</td><td>${s.min_order} - ${s.max_order}</td></tr>`).join('')}
    </tbody></table>`;
}

async function loadTickets() {
  const { tickets } = await api('/api/tickets');
  document.getElementById('tab-support').innerHTML = `
    <h3 style="margin-top:0">Gửi hỗ trợ</h3>
    <div class="row" style="margin-bottom:10px">
      <input id="tkOrder" placeholder="Mã đơn" />
      <input id="tkSub" placeholder="Tiêu đề" />
      <input id="tkMsg" placeholder="Nội dung" />
      <button class="primary" onclick="createTicket()">Gửi</button>
    </div>
    <table><thead><tr><th>#</th><th>Tiêu đề</th><th>Phản hồi</th><th>Trạng thái</th></tr></thead><tbody>
      ${tickets.map((t) => `<tr><td>${t.id}</td><td>${t.subject}</td><td>${t.reply || '-'}</td><td>${t.status}</td></tr>`).join('') || '<tr><td colspan="4">Chưa có ticket</td></tr>'}
    </tbody></table>`;
}

async function createTicket() {
  try {
    await api('/api/tickets', { method: 'POST', body: { order_id: document.getElementById('tkOrder').value, subject: document.getElementById('tkSub').value, message: document.getElementById('tkMsg').value } });
    toast('Đã gửi ticket'); loadTickets();
  } catch (e) { toast(e.message); }
}

function renderRef() {
  const link = `${location.origin}?ref=${state.user.ref_code || ''}`;
  document.getElementById('tab-ref').innerHTML = `
    <h3 style="margin-top:0">Tiếp thị liên kết</h3>
    <p class="muted">Hoa hồng: ${state.settings.ref_commission || 0}% trên mỗi đơn của người được giới thiệu.</p>
    <input readonly value="${link}" style="width:100%" />`;
}

function renderAccount() {
  document.getElementById('tab-account').innerHTML = `
    <h3 style="margin-top:0">Tài khoản & API</h3>
    <div class="row" style="margin-bottom:10px">
      <input id="newPass" type="password" placeholder="Mật khẩu mới" />
      <button onclick="changePass()">Đổi mật khẩu</button>
    </div>
    <div class="row">
      <input id="apiKeyBox" readonly value="${state.user.api_key || ''}" style="flex:1" />
      <button onclick="rotateKey()">Đổi API Key</button>
    </div>`;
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
  document.getElementById('tab-admin').innerHTML = `
    <h3 style="margin-top:0">Quản trị toàn bộ</h3>
    <div class="grid" style="margin-bottom:12px">
      <div class="card"><div class="muted">Users</div><b>${d.stats.users}</b></div>
      <div class="card"><div class="muted">Doanh thu</div><b>${fmt(d.stats.revenue)}</b></div>
      <div class="card"><div class="muted">Nạp chờ</div><b>${d.stats.pendingDeposits}</b></div>
      <div class="card"><div class="muted">Services</div><b>${d.services.length}</b></div>
    </div>

    <div class="row" style="margin-bottom:12px">
      <button class="primary" onclick="syncProvider()">Đồng bộ gói từ baostat.org</button>
      <button onclick="checkProviderBal()">Xem số dư provider</button>
    </div>

    <h4>Cấu hình Provider, Banner, Popup & MSB</h4>
    <div style="display:grid;gap:8px;margin-bottom:12px">
      <input id="cfgUrl" value="${state.settings.provider_url || 'https://baostat.org/api/v2'}" placeholder="Provider URL" />
      <div class="row">
        <input id="cfgMarkup" type="number" value="${state.settings.price_markup || 20}" placeholder="% lãi" />
        <input id="cfgRef" type="number" value="${state.settings.ref_commission || 5}" placeholder="% ref" />
      </div>
      <input id="cfgBanner" value="${state.settings.banner || ''}" placeholder="Banner" />
      <input id="cfgPopupTitle" value="${state.settings.popup_title || ''}" placeholder="Tiêu đề popup" />
      <textarea id="cfgPopupBody" placeholder="Nội dung popup">${state.settings.popup_body || ''}</textarea>
      <div class="row">
        <input id="cfgBank" value="${state.settings.bank_bank || 'MSB'}" />
        <input id="cfgAcc" value="${state.settings.bank_acc || '80002213827'}" />
        <input id="cfgName" value="${state.settings.bank_name || 'NGUYEN DINH TUAN'}" />
      </div>
      <button class="primary" onclick="saveAdminSettings()">Lưu cấu hình</button>
    </div>

    <h4>Duyệt nạp tiền</h4>
    <table><thead><tr><th>Mã</th><th>Tiền</th><th>Thao tác</th></tr></thead><tbody>
      ${d.deposits.filter((x) => x.status === 'pending').map((x) => `<tr><td>${x.code}</td><td>${fmt(x.amount)}</td><td>
        <button class="primary" onclick="approveDep(${x.id},'approve')">Duyệt</button>
        <button onclick="approveDep(${x.id},'reject')">Từ chối</button>
      </td></tr>`).join('') || '<tr><td colspan="3">Trống</td></tr>'}
    </tbody></table>

    <h4>Đơn hàng</h4>
    <table><thead><tr><th>#</th><th>EXT</th><th>Gói</th><th>Giá</th><th>Trạng thái</th><th>Đổi</th></tr></thead><tbody>
      ${d.orders.slice(0, 20).map((o) => `<tr><td>${o.id}</td><td>${o.external_id || '-'}</td><td>${o.service_name}</td><td>${fmt(o.charge)}</td><td>${o.status}</td><td>
        <select onchange="setOrderStatus(${o.id}, this.value)">
          <option value="">--</option><option value="processing">processing</option><option value="completed">completed</option><option value="refunded">refunded</option>
        </select>
      </td></tr>`).join('')}
    </tbody></table>

    <h4>Tickets</h4>
    <table><thead><tr><th>#</th><th>Tiêu đề</th><th>Trả lời</th></tr></thead><tbody>
      ${d.tickets.map((t) => `<tr><td>${t.id}</td><td>${t.subject}<div class="muted">${t.message}</div></td><td>
        <input id="rep_${t.id}" value="${t.reply || ''}" placeholder="Phản hồi" />
        <button onclick="replyTicket(${t.id})">Gửi</button>
      </td></tr>`).join('')}
    </tbody></table>

    <h4>Users</h4>
    <table><thead><tr><th>ID</th><th>Email</th><th>Role</th><th>Giảm %</th><th>Số dư</th><th>Cộng/Trừ</th></tr></thead><tbody>
      ${d.users.slice(0, 25).map((u) => `<tr><td>${u.id}</td><td>${u.email}</td><td>
        <select id="role_${u.id}"><option ${u.role==='user'?'selected':''}>user</option><option ${u.role==='admin'?'selected':''}>admin</option></select>
      </td><td><input id="disc_${u.id}" type="number" value="${u.discount}" style="width:65px" /></td><td>${fmt(u.balance)}</td><td>
        <input id="add_${u.id}" type="number" value="0" style="width:90px" />
        <button onclick="saveUser(${u.id})">Lưu</button>
      </td></tr>`).join('')}
    </tbody></table>`;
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

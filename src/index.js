import { HTML } from './ui.js';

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
          await logBalance(env, user.id, 'refund', charge, 'Lỗi kết nối provider');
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
import { HTML } from './ui.js';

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
  if (!env?.DB) return {};
  try {
    const rows = await env.DB.prepare('SELECT key, value FROM settings').all();
    return Object.fromEntries((rows.results || []).map((r) => [r.key, r.value]));
  } catch {
    return {};
  }
}

async function logBalance(env, userId, type, amount, note = '') {
  try {
    await env.DB.prepare(
      'INSERT INTO balance_logs (user_id, type, amount, note) VALUES (?, ?, ?, ?)'
    ).bind(userId, type, Number(amount || 0), note).run();
  } catch {}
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
  if (!env?.DB) return null;
  try {
    const auth = request.headers.get('Authorization') || '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
    if (bearer) {
      return await env.DB.prepare(
        'SELECT id, email, role, balance, discount, api_key, ref_code FROM users WHERE api_key = ?'
      ).bind(bearer).first();
    }
    const token = getCookie(request, 'smm_session');
    if (!token) return null;
    const sess = await env.DB.prepare(
      "SELECT user_id FROM sessions WHERE token = ? AND expires_at > datetime('now')"
    ).bind(token).first();
    if (!sess) return null;
    return await env.DB.prepare(
      'SELECT id, email, role, balance, discount, api_key, ref_code FROM users WHERE id = ?'
    ).bind(sess.user_id).first();
  } catch {
    return null;
  }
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
    try {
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
        let services = [];
        try {
          services = (await env.DB.prepare('SELECT * FROM services WHERE active = 1 ORDER BY id ASC').all()).results || [];
        } catch {}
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
            await logBalance(env, user.id, 'refund', charge, 'Lỗi kết nối provider');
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

      if (typeof HTML !== 'string' || !HTML.trim()) {
        return new Response('UI_EMPTY: src/ui.js không export HTML', { status: 500 });
      }
      return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    } catch (e) {
      return new Response(`WORKER_ERR: ${e?.message || String(e)}`, { status: 500 });
    }
  },

  async scheduled(_event, env) {
    try {
      await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= datetime('now')").run();
      await syncOrdersFromProvider(env);
    } catch {}
  },
};

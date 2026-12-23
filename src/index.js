function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders },
  });
}

function parseCookies(req) {
  const raw = req.headers.get('cookie') || '';
  return Object.fromEntries(
    raw.split(';').map((s) => s.trim()).filter(Boolean).map((s) => {
      const i = s.indexOf('=');
      return [s.slice(0, i), decodeURIComponent(s.slice(i + 1))];
    })
  );
}

function randHex(bytes = 24) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hashPassword(password, saltHex) {
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{2}/g).map((b) => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  const sHex = [...salt].map((b) => b.toString(16).padStart(2, '0')).join('');
  const dHex = [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${sHex}:${dHex}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, hashHex] = String(stored || '').split(':');
  if (!saltHex || !hashHex) return false;
  return (await hashPassword(password, saltHex)).split(':')[1] === hashHex;
}

async function hmacSha256Hex(secret, payload) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function getSessionUser(request, env) {
  const token = parseCookies(request).smm_session;
  if (!token) return null;
  const now = Math.floor(Date.now() / 1000);
  return (await env.DB.prepare(
    `SELECT u.id, u.email, u.balance, u.created_at
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token = ? AND s.expires_at > ?`
  ).bind(token, now).first()) || null;
}

async function isAdminAuthorized(request, env) {
  const headerToken = request.headers.get('x-admin-token') || '';
  if (env.ADMIN_SYNC_TOKEN && headerToken && headerToken === env.ADMIN_SYNC_TOKEN) return true;
  const cookieToken = parseCookies(request).smm_admin;
  if (!cookieToken) return false;
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT token FROM admin_sessions WHERE token = ? AND expires_at > ?').bind(cookieToken, now).first();
  return Boolean(row);
}
async function refundOnce(env, orderRow, reason = 'Provider error') {
  const upd = await env.DB.prepare(
    `UPDATE orders SET status = 'refunded', refunded = 1, provider_error = ?, updated_at = datetime('now')
     WHERE id = ? AND refunded = 0`
  ).bind(String(reason).slice(0, 250), orderRow.id).run();

  if ((upd.meta?.changes || 0) > 0) {
    await env.DB.prepare(
      'UPDATE users SET balance = balance + ? WHERE id = ?'
    ).bind(orderRow.charge, orderRow.user_id).run();

    await env.DB.prepare(
      `INSERT INTO balance_logs (user_id, amount, type, note, created_at)
       VALUES (?, ?, 'refund', ?, datetime('now'))`
    ).bind(orderRow.user_id, orderRow.charge, `Hoàn tiền đơn #${orderRow.id}: ${reason}`).run();
  }
}
export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === '/api/health') return json({ ok: true });

      if (pathname === '/api/auth/register' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const email = String(body?.email || '').trim().toLowerCase();
        const password = String(body?.password || '');
        if (!email.includes('@') || password.length < 6) {
          return json({ error: 'Email không hợp lệ hoặc mật khẩu tối thiểu 6 ký tự' }, 400);
        }
        if (await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first()) {
          return json({ error: 'Email đã tồn tại' }, 409);
        }
        const user = await env.DB.prepare(
          'INSERT INTO users (email, password_hash, balance) VALUES (?, ?, 0) RETURNING id, email, balance, created_at'
        ).bind(email, await hashPassword(password)).first();
        const token = randHex(24);
        const exp = Math.floor(Date.now() / 1000) + 604800;
        await env.DB.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').bind(token, user.id, exp).run();
        return json({ ok: true, user }, 201, {
          'Set-Cookie': `smm_session=${token}; HttpOnly; Path=/; Max-Age=604800; SameSite=Lax; Secure`,
        });
      }

      if (pathname === '/api/auth/login' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const email = String(body?.email || '').trim().toLowerCase();
        const password = String(body?.password || '');
        const row = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
        if (!row || !(await verifyPassword(password, row.password_hash))) {
          return json({ error: 'Sai email hoặc mật khẩu' }, 401);
        }
        const token = randHex(24);
        const exp = Math.floor(Date.now() / 1000) + 604800;
        await env.DB.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').bind(token, row.id, exp).run();
        return json({ ok: true, user: { id: row.id, email: row.email, balance: row.balance, created_at: row.created_at } }, 200, {
          'Set-Cookie': `smm_session=${token}; HttpOnly; Path=/; Max-Age=604800; SameSite=Lax; Secure`,
        });
      }

      if (pathname === '/api/auth/logout' && request.method === 'POST') {
        const token = parseCookies(request).smm_session;
        if (token) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
        return json({ ok: true }, 200, { 'Set-Cookie': 'smm_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax; Secure' });
      }

      if (pathname === '/api/admin/login' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const tokenInput = String(body?.token || '');
        if (!env.ADMIN_SYNC_TOKEN || tokenInput !== env.ADMIN_SYNC_TOKEN) {
          return json({ error: 'Sai ADMIN_SYNC_TOKEN' }, 401);
        }
        const sessionToken = randHex(24);
        const exp = Math.floor(Date.now() / 1000) + 86400;
        await env.DB.prepare('INSERT INTO admin_sessions (token, expires_at) VALUES (?, ?)').bind(sessionToken, exp).run();
        return json({ ok: true }, 200, {
          'Set-Cookie': `smm_admin=${sessionToken}; HttpOnly; Path=/; Max-Age=86400; SameSite=Lax; Secure`,
        });
      }

      if (pathname === '/api/admin/logout' && request.method === 'POST') {
        const token = parseCookies(request).smm_admin;
        if (token) await env.DB.prepare('DELETE FROM admin_sessions WHERE token = ?').bind(token).run();
        return json({ ok: true }, 200, { 'Set-Cookie': 'smm_admin=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax; Secure' });
      }

      if (pathname === '/api/admin/session' && request.method === 'GET') {
        return json({ authorized: await isAdminAuthorized(request, env) });
      }

      const user = await getSessionUser(request, env);

      if (pathname === '/api/user' && request.method === 'GET') return json({ user });

      if (pathname === '/api/services' && request.method === 'GET') {
        const { results } = await env.DB.prepare(
          'SELECT id, provider_service_id, name, category, rate, min_qty, max_qty FROM services WHERE is_active = 1 ORDER BY id ASC'
        ).all();
        return json({ services: results || [] });
      }

      if (pathname === '/api/orders' && request.method === 'GET') {
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401);
        const { results } = await env.DB.prepare(
          `SELECT o.id, o.service_id, s.name AS service_name, o.link, o.quantity, o.charge, o.status, o.created_at
           FROM orders o LEFT JOIN services s ON s.id = o.service_id
           WHERE o.user_id = ? ORDER BY o.id DESC LIMIT 50`
        ).bind(user.id).all();
        return json({ orders: results || [] });
      }

      if (pathname === '/api/orders' && request.method === 'POST') {
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401);
        const body = await request.json().catch(() => null);
        const serviceId = Number(body?.service_id);
        const quantity = Number(body?.quantity);
        const link = String(body?.link || '').trim();
        if (!serviceId || !link || !Number.isFinite(quantity) || quantity <= 0) return json({ error: 'Thiếu thông tin đơn' }, 400);
        const service = await env.DB.prepare('SELECT * FROM services WHERE id = ? AND is_active = 1').bind(serviceId).first();
        if (!service) return json({ error: 'Dịch vụ không tồn tại' }, 404);
        if (quantity < service.min_qty || quantity > service.max_qty) return json({ error: `SL từ ${service.min_qty} đến ${service.max_qty}` }, 400);
        const charge = Number(((quantity / 1000) * service.rate).toFixed(2));
        if (user.balance < charge) return json({ error: 'Số dư không đủ' }, 400);
        await env.DB.prepare('UPDATE users SET balance = balance - ? WHERE id = ?').bind(charge, user.id).run();
        const inserted = await env.DB.prepare(
          'INSERT INTO orders (user_id, service_id, link, quantity, charge, status) VALUES (?, ?, ?, ?, ?, ?) RETURNING id'
        ).bind(user.id, service.id, link, quantity, charge, 'pending').first();
        return json({ ok: true, order_id: inserted?.id, charge }, 201);
      }

      if (pathname === '/api/deposits/create' && request.method === 'POST') {
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401);
        const body = await request.json().catch(() => null);
        const amount = Math.round(Number(body?.amount));
        if (!Number.isFinite(amount) || amount < 2000) return json({ error: 'Tối thiểu 2.000đ' }, 400);
        if (!env.PAYOS_CLIENT_ID || !env.PAYOS_API_KEY || !env.PAYOS_CHECKSUM_KEY) {
          return json({ error: 'Thiếu cấu hình PayOS trên Worker' }, 500);
        }
        const orderCode = Number(`${Date.now().toString().slice(-8)}${Math.floor(Math.random() * 90 + 10)}`);
        const returnUrl = `${url.origin}/#deposit`;
        const cancelUrl = `${url.origin}/#deposit`;
        const description = `NAP ${orderCode}`.slice(0, 25);
        const signature = await hmacSha256Hex(env.PAYOS_CHECKSUM_KEY, `amount=${amount}&cancelUrl=${cancelUrl}&description=${description}&orderCode=${orderCode}&returnUrl=${returnUrl}`);
        const res = await fetch('https://api-merchant.payos.vn/v2/payment-requests', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-client-id': env.PAYOS_CLIENT_ID, 'x-api-key': env.PAYOS_API_KEY },
          body: JSON.stringify({ orderCode, amount, description, returnUrl, cancelUrl, signature }),
        });
        const payosData = await res.json().catch(() => ({}));
        const checkoutUrl = payosData?.data?.checkoutUrl || '';
        const qrCode = payosData?.data?.qrCode || '';
        await env.DB.prepare('INSERT INTO deposits (user_id, order_code, amount, checkout_url, qr_code, status) VALUES (?, ?, ?, ?, ?, ?)')
          .bind(user.id, orderCode, amount, checkoutUrl, qrCode, 'pending').run();
        if (!res.ok || !checkoutUrl) return json({ ok: false, error: payosData?.desc || 'PayOS từ chối tạo đơn' }, 502);
        return json({ ok: true, order_code: orderCode, amount, checkout_url: checkoutUrl, qr_code: qrCode });
      }

      if (pathname === '/api/webhooks/payos' && request.method === 'POST') {
        const payload = await request.json().catch(() => null);
        const data = payload?.data || {};
        const orderCode = Number(data.orderCode);
        if (!orderCode) return json({ error: 'Invalid orderCode' }, 400);
        if (env.PAYOS_CHECKSUM_KEY && payload?.signature) {
          const raw = Object.keys(data).sort().map((k) => `${k}=${data[k] ?? ''}`).join('&');
          if ((await hmacSha256Hex(env.PAYOS_CHECKSUM_KEY, raw)) !== payload.signature) return json({ error: 'Invalid signature' }, 401);
        }
        const deposit = await env.DB.prepare('SELECT * FROM deposits WHERE order_code = ?').bind(orderCode).first();
        if (deposit && deposit.status !== 'paid') {
          await env.DB.prepare('UPDATE deposits SET status = ? WHERE order_code = ?').bind('paid', orderCode).run();
          await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(deposit.amount, deposit.user_id).run();
        }
        return json({ ok: true });
      }

      if (pathname.startsWith('/api/admin/') && !['/api/admin/login', '/api/admin/logout', '/api/admin/session'].includes(pathname)) {
        if (!(await isAdminAuthorized(request, env))) return json({ error: 'Unauthorized' }, 401);
      }

      if (pathname === '/api/admin/sync-services' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const items = Array.isArray(body?.services) ? body.services : [];
        for (const item of items) {
          await env.DB.prepare(
            `INSERT INTO services (provider_service_id, name, category, rate, min_qty, max_qty, is_active)
             VALUES (?, ?, ?, ?, ?, ?, 1)
             ON CONFLICT(provider_service_id) DO UPDATE SET
               name = excluded.name, category = excluded.category, rate = excluded.rate,
               min_qty = excluded.min_qty, max_qty = excluded.max_qty, is_active = 1`
          ).bind(String(item.provider_service_id), String(item.name || 'Service'), String(item.category || 'General'), Number(item.rate || 10), Number(item.min_qty || 10), Number(item.max_qty || 100000)).run();
        }
        return json({ ok: true, synced: items.length });
      }

      if (pathname === '/api/admin/orders' && request.method === 'GET') {
        const { results } = await env.DB.prepare(
          `SELECT o.id, u.email, s.name AS service_name, o.link, o.quantity, o.charge, o.status, o.created_at
           FROM orders o LEFT JOIN users u ON u.id = o.user_id LEFT JOIN services s ON s.id = o.service_id
           ORDER BY o.id DESC LIMIT 100`
        ).all();
        return json({ orders: results || [] });
      }

      if (pathname === '/api/admin/orders/status' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const id = Number(body?.id);
        const status = String(body?.status || '');
        if (!id || !['pending', 'processing', 'completed', 'refunded'].includes(status)) return json({ error: 'Dữ liệu không hợp lệ' }, 400);
        const order = await env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(id).first();
        if (!order) return json({ error: 'Không thấy đơn' }, 404);
        if (status === 'refunded' && order.status !== 'refunded') {
          await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(order.charge, order.user_id).run();
        }
        await env.DB.prepare('UPDATE orders SET status = ? WHERE id = ?').bind(status, id).run();
        return json({ ok: true });
      }

      if (pathname === '/api/admin/deposits' && request.method === 'GET') {
        const { results } = await env.DB.prepare(
          `SELECT d.id, u.email, d.order_code, d.amount, d.status, d.created_at
           FROM deposits d LEFT JOIN users u ON u.id = d.user_id ORDER BY d.id DESC LIMIT 100`
        ).all();
        return json({ deposits: results || [] });
      }

      if (pathname === '/api/admin/users' && request.method === 'GET') {
        const { results } = await env.DB.prepare('SELECT id, email, balance, created_at FROM users ORDER BY id DESC LIMIT 100').all();
        return json({ users: results || [] });
      }

      if (pathname === '/api/admin/users/balance' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const userId = Number(body?.user_id);
        const delta = Number(body?.delta);
        const reason = String(body?.reason || 'Admin adjust').trim();
        if (!userId || !Number.isFinite(delta) || delta === 0) return json({ error: 'Thiếu user_id hoặc delta' }, 400);
        await env.DB.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').bind(delta, userId).run();
        await env.DB.prepare('INSERT INTO balance_logs (user_id, delta, reason) VALUES (?, ?, ?)').bind(userId, delta, reason).run();
        return json({ ok: true });
      }

      return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
    } catch (err) {
      return json({ error: 'Server error: ' + (err?.message || String(err)) }, 500);
    }
  },
};
async function getDiscountPct(env) {
  const row = await env.DB.prepare('SELECT discount_pct FROM site_config WHERE id = 1').first();
  const pct = Number(row?.discount_pct || 0);
  return Number.isFinite(pct) ? Math.min(90, Math.max(0, pct)) : 0;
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
    body: body.toString(),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data || data.error) {
    throw new Error(data?.error ? String(data.error) : `Baostar HTTP ${res.status}`);
  }
  return data;
}


if (pathname === '/api/notice' && request.method === 'GET') {
  const row = await env.DB.prepare(
    'SELECT title, content, enabled, updated_at FROM site_notice WHERE id = 1'
  ).first();

  return json({
    notice: row || { title: 'Thông báo hệ thống', content: '', enabled: 0 },
  });
}
if (pathname === '/api/admin/notice' && request.method === 'POST') {
  const body = await request.json().catch(() => null);
  const title = String(body?.title || 'Thông báo hệ thống').trim().slice(0, 120);
  const content = String(body?.content || '').trim().slice(0, 2000);
  const enabled = body?.enabled ? 1 : 0;

  await env.DB.prepare(
    `INSERT INTO site_notice (id, title, content, enabled, updated_at)
     VALUES (1, ?, ?, ?, datetime('now'))
     ON CONFLICT(id) DO UPDATE SET
       title = excluded.title,
       content = excluded.content,
       enabled = excluded.enabled,
       updated_at = datetime('now')`
  ).bind(title, content, enabled).run();

  return json({ ok: true });
}
if (pathname === '/api/admin/discount' && request.method === 'GET') {
  const row = await env.DB.prepare(
    'SELECT discount_pct, updated_at FROM site_config WHERE id = 1'
  ).first();

  return json({ discount_pct: Number(row?.discount_pct || 0) });
}

if (pathname === '/api/admin/discount' && request.method === 'POST') {
  const body = await request.json().catch(() => null);
  const raw = Number(body?.discount_pct ?? 0);
  const discountPct = Number.isFinite(raw) ? Math.min(90, Math.max(0, raw)) : 0;

  await env.DB.prepare(
    `INSERT INTO site_config (id, discount_pct, updated_at)
     VALUES (1, ?, datetime('now'))
     ON CONFLICT(id) DO UPDATE SET
       discount_pct = excluded.discount_pct,
       updated_at = datetime('now')`
  ).bind(discountPct).run();

  return json({ ok: true, discount_pct: discountPct });
}
if (pathname === '/api/support' && request.method === 'POST') {
  if (!user) return json({ error: 'Chưa đăng nhập' }, 401);

  const body = await request.json().catch(() => null);
  const refCode = String(body?.ref || '').trim().slice(0, 100);
  const message = String(body?.message || '').trim().slice(0, 2000);
  if (!message) return json({ error: 'Thiếu nội dung hỗ trợ' }, 400);

  await env.DB.prepare(
    'INSERT INTO support_tickets (user_id, ref_code, message) VALUES (?, ?, ?)'
  ).bind(user.id, refCode, message).run();

  return json({ ok: true });
}
const cfg = await env.DB.prepare(
  'SELECT discount_pct FROM site_config WHERE id = 1'
).first();
const discountPct = Math.min(90, Math.max(0, Number(cfg?.discount_pct || 0)));

const serviceRows = await env.DB.prepare(
  'SELECT * FROM services WHERE is_active = 1 ORDER BY id ASC'
).all();

const services = (serviceRows.results || []).mapl((s) => ({
  ...s,
  base_rate: Number(s.rate),
  rate: Math.max(1, Math.round(Number(s.rate) * (1 - discountPct / 100))),
}));

return json({ services, discount_pct: discountPct });
const orderRows = await env.DB.prepare(
  `SELECT o.id, o.service_id, s.name AS service_name, o.link, o.quantity,
          o.charge, o.status, o.provider_order_id, o.created_at
   FROM orders o
   LEFT JOIN services s ON s.id = o.service_id
   WHERE o.user_id = ?
   ORDER BY o.id DESC LIMIT 200`
).bind(user.id).all();

return json({ orders: orderRows.results || [] });

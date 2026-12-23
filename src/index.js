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

async function createSessionCookie(userId, env) {
  const secret = env.COOKIE_SECRET || env.ADMIN_SECRET || 'dev-secret';
  const exp = Math.floor(Date.now() / 1000) + 7 * 86400;
  const payload = `${userId}.${exp}`;
  const sig = await signHmac(payload, secret);
  const token = `${payload}.${sig}`;
  return `smm_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${7 * 86400}`;
}

function clearSessionCookie() {
  return 'smm_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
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

  return await env.DB.prepare(
    'SELECT id, email, balance, role, created_at FROM users WHERE id = ?'
  ).bind(userId).first();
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
  const row = await env.DB.prepare(
    'SELECT discount_pct FROM site_config WHERE id = 1'
  ).first();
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
    await env.DB.prepare(
      'UPDATE users SET balance = balance + ? WHERE id = ?'
    ).bind(orderRow.charge, orderRow.user_id).run();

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

  await env.DB.prepare(
    'UPDATE users SET balance = balance + ? WHERE id = ?'
  ).bind(numAmount, Number(userId)).run();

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

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    try {
      const url = new URL(request.url);
      const { pathname } = url;

      // Health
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
        const res = await env.DB.prepare(
          `INSERT INTO users (email, password_hash, balance, role, created_at)
           VALUES (?, ?, 0, 'user', datetime('now'))`
        ).bind(email, pwHash).run();
        const userId = res.meta?.last_row_id;
        const cookie = await createSessionCookie(userId, env);
        return json({ ok: true, user: { id: userId, email, balance: 0, role: 'user' } }, 201, request, {
          'Set-Cookie': cookie
        });
      }

      // Auth: Login
      if (pathname === '/api/auth/login' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const email = String(body?.email || '').trim().toLowerCase();
        const password = String(body?.password || '');
        const userRow = await env.DB.prepare(
          'SELECT id, email, password_hash, balance, role FROM users WHERE email = ?'
        ).bind(email).first();
        if (!userRow || !(await verifyPassword(password, userRow.password_hash))) {
          return json({ error: 'Sai email hoặc mật khẩu' }, 401, request);
        }
        const cookie = await createSessionCookie(userRow.id, env);
        return json({
          ok: true,
          user: { id: userRow.id, email: userRow.email, balance: userRow.balance, role: userRow.role }
        }, 200, request, { 'Set-Cookie': cookie });
      }

      // Auth: Logout & Me
      if (pathname === '/api/auth/logout' && request.method === 'POST') {
        return json({ ok: true }, 200, request, { 'Set-Cookie': clearSessionCookie() });
      }

      if (pathname === '/api/auth/me' && request.method === 'GET') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Chưa đăng nhập' }, 401, request);
        return json({ user }, 200, request);
      }

      // Notice (Public)
      if (pathname === '/api/notice' && request.method === 'GET') {
        const row = await env.DB.prepare(
          'SELECT title, content, enabled, updated_at FROM site_notice WHERE id = 1'
        ).first();
        return json({
          notice: row || { title: 'Thông báo hệ thống', content: '', enabled: 0, updated_at: null }
        }, 200, request);
      }

      // Discount (Public)
      if (pathname === '/api/discount' && request.method === 'GET') {
        const discountPct = await getDiscountPct(env);
        return json({ discount_pct: discountPct }, 200, request);
      }

      // Services (Public + Dynamic Discount)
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

      // Orders: List current user's orders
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

      // Orders: Create + call Baostar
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

      // Orders: Sync single order status from Baostar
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

      // Support tickets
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

      // Webhook: SePay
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

        const result = await creditDepositOnce(env, {
          gateway: 'sepay',
          txCode,
          amount,
          userId,
          rawNote: content
        });
        return json({ ok: true, ...result }, 200, request);
      }

      // Webhook: PayOS
      if (pathname === '/api/webhook/payos' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        const data = body?.data || {};
        const txCode = String(data?.reference || data?.orderCode || '').trim();
        const amount = Number(data?.amount || 0);
        const desc = String(data?.description || '');
        const match = desc.match(/SMM\s*([0-9]+)/i);
        const userId = match ? Number(match[1]) : 0;

        const result = await creditDepositOnce(env, {
          gateway: 'payos',
          txCode,
          amount,
          userId,
          rawNote: desc
        });
        return json({ ok: true, ...result }, 200, request);
      }

      // Admin routes
      if (pathname.startsWith('/api/admin/')) {
        const allowed = await isAdminAuthorized(request, env);
        if (!allowed) return json({ error: 'Forbidden' }, 403, request);

        if (pathname === '/api/admin/notice' && request.method === 'POST') {
          const body = await request.json().catch(() => null);
          const title = String(body?.title || 'Thông báo hệ thống').slice(0, 200);
          const content = String(body?.content || '').slice(0, 4000);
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
          return json({ ok: true }, 200, request);
        }

        if (pathname === '/api/admin/discount' && request.method === 'POST') {
          const body = await request.json().catch(() => null);
          const pct = Math.min(90, Math.max(0, Number(body?.discount_pct || 0)));
          await env.DB.prepare(
            `INSERT INTO site_config (id, discount_pct, updated_at)
             VALUES (1, ?, datetime('now'))
             ON CONFLICT(id) DO UPDATE SET
               discount_pct = excluded.discount_pct,
               updated_at = datetime('now')`
          ).bind(pct).run();
          return json({ ok: true, discount_pct: pct }, 200, request);
        }

        if (pathname === '/api/admin/services/sync' && request.method === 'POST') {
          const list = await callBaostar(env, { action: 'services' });
          if (!Array.isArray(list)) {
            return json({ error: 'Danh sách dịch vụ không hợp lệ' }, 502, request);
          }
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
          const pendingRows = await env.DB.prepare(
            `SELECT * FROM orders
             WHERE status IN ('pending', 'in_progress') AND provider_order_id IS NOT NULL
             ORDER BY id DESC LIMIT 50`
          ).all();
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
              // bỏ qua từng đơn lỗi để không chặn batch
            }
          }
          return json({ ok: true, synced }, 200, request);
        }

        if (pathname === '/api/admin/support' && request.method === 'GET') {
          const rows = await env.DB.prepare(
            `SELECT t.id, t.ref_code, t.user_id, u.email, t.message, t.status, t.admin_reply, t.created_at
             FROM support_tickets t
             LEFT JOIN users u ON u.id = t.user_id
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
    ctx.waitUntil((async () => {
      const pendingRows = await env.DB.prepare(
        `SELECT * FROM orders
         WHERE status IN ('pending', 'in_progress') AND provider_order_id IS NOT NULL
         ORDER BY id DESC LIMIT 50`
      ).all();
      for (const orderRow of pendingRows.results || []) {
        try {
          const st = await callBaostar(env, { action: 'status', order: orderRow.provider_order_id });
          const mapped = mapBaostarStatus(st.status);
          await env.DB.prepare(
            `UPDATE orders SET status = ?, updated_at = datetime('now') WHERE id = ?`
          ).bind(mapped, orderRow.id).run();
          if (mapped === 'canceled' || mapped === 'refunded') {
            await refundOnce(env, orderRow, `Cron status: ${st.status}`);
          }
        } catch {
          // bỏ qua đơn lỗi tạm thời
        }
      }
    })());
  }
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/api/health' && request.method === 'GET') {
      return json({ ok: true, service: 'smm-panel' });
    }

    if (path === '/api/services' && request.method === 'GET') {
      const { results } = await env.DB
        .prepare('SELECT id, provider_service_id, name, category, rate, min_qty, max_qty FROM services WHERE is_active = 1 ORDER BY id ASC')
        .all();
      return json({ services: results || [] });
    }

    if (path === '/api/user' && request.method === 'GET') {
      const user = await env.DB
        .prepare('SELECT id, email, balance FROM users WHERE id = 1')
        .first();
      return json({ user: user || { id: 1, email: 'demo@smm.local', balance: 0 } });
    }

    if (path === '/api/orders' && request.method === 'GET') {
      const { results } = await env.DB
        .prepare(`
          SELECT o.id, o.link, o.quantity, o.charge, o.status, o.created_at, s.name AS service_name
          FROM orders o
          LEFT JOIN services s ON s.id = o.service_id
          ORDER BY o.id DESC
          LIMIT 50
        `)
        .all();
      return json({ orders: results || [] });
    }

    if (path === '/api/orders' && request.method === 'POST') {
      const body = await request.json().catch(() => null);
      const serviceId = Number(body?.service_id);
      const link = String(body?.link || '').trim();
      const quantity = Number(body?.quantity);

      if (!serviceId || !link || !Number.isFinite(quantity) || quantity <= 0) {
        return json({ error: 'Thiếu service_id, link hoặc quantity hợp lệ' }, 400);
      }

      const service = await env.DB
        .prepare('SELECT * FROM services WHERE id = ? AND is_active = 1')
        .bind(serviceId)
        .first();

      if (!service) {
        return json({ error: 'Không tìm thấy dịch vụ' }, 404);
      }

      if (quantity < service.min_qty || quantity > service.max_qty) {
        return json({ error: `Số lượng phải từ ${service.min_qty} đến ${service.max_qty}` }, 400);
      }

      const charge = Number(((quantity / 1000) * service.rate).toFixed(2));
      const user = await env.DB
        .prepare('SELECT id, balance FROM users WHERE id = 1')
        .first();

      if (!user || user.balance < charge) {
        return json({ error: 'Số dư không đủ' }, 400);
      }

      await env.DB
        .prepare('UPDATE users SET balance = balance - ? WHERE id = 1')
        .bind(charge)
        .run();

      const insertResult = await env.DB
        .prepare('INSERT INTO orders (user_id, service_id, link, quantity, charge, status) VALUES (1, ?, ?, ?, ?, ?)')
        .bind(serviceId, link, quantity, charge, 'pending')
        .run();

      return json({
        order_id: insertResult.meta?.last_row_id,
        charge,
        status: 'pending'
      }, 201);
    }

    if (path === '/api/deposits/payos' && request.method === 'POST') {
      const body = await request.json().catch(() => null);
      const amount = Number(body?.amount);
      if (!Number.isFinite(amount) || amount < 10000) {
        return json({ error: 'Số tiền nạp tối thiểu 10.000' }, 400);
      }

      if (!env.PAYOS_CLIENT_ID || !env.PAYOS_API_KEY || !env.PAYOS_CHECKSUM_KEY) {
        return json({ error: 'Chưa cấu hình đầy đủ Secrets PayOS trên Worker' }, 500);
      }

      const orderCode = Number(`${Date.now().toString().slice(-8)}${Math.floor(Math.random() * 90 + 10)}`);
      const returnUrl = `${url.origin}/?deposit=success`;
      const cancelUrl = `${url.origin}/?deposit=cancel`;
      const description = `NAP ${orderCode}`.slice(0, 25);

      const rawSign = `amount=${Math.round(amount)}&cancelUrl=${cancelUrl}&description=${description}&orderCode=${orderCode}&returnUrl=${returnUrl}`;
      const signature = await hmacSha256Hex(env.PAYOS_CHECKSUM_KEY, rawSign);

      const payosRes = await fetch('https://api-merchant.payos.vn/v2/payment-requests', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-client-id': env.PAYOS_CLIENT_ID,
          'x-api-key': env.PAYOS_API_KEY
        },
        body: JSON.stringify({
          orderCode,
          amount: Math.round(amount),
          description,
          cancelUrl,
          returnUrl,
          signature
        })
      });

      const payosData = await payosRes.json().catch(() => ({}));
      if (!payosRes.ok || payosData.code !== '00') {
        return json({ error: 'Tạo giao dịch PayOS thất bại', detail: payosData }, 502);
      }

      await env.DB
        .prepare('INSERT INTO deposits (user_id, order_code, amount, status) VALUES (1, ?, ?, ?)')
        .bind(orderCode, Math.round(amount), 'pending')
        .run();

      return json({
        orderCode,
        checkoutUrl: payosData.data?.checkoutUrl,
        qrCode: payosData.data?.qrCode
      });
    }

    if (path === '/api/webhooks/payos' && request.method === 'POST') {
      const payload = await request.json().catch(() => null);
      const data = payload?.data;
      if (!data?.orderCode || !payload?.signature || !env.PAYOS_CHECKSUM_KEY) {
        return json({ error: 'Webhook không hợp lệ' }, 400);
      }

      const sortedKeys = Object.keys(data).sort();
      const signString = sortedKeys
        .map((k) => `${k}=${data[k] === null || data[k] === undefined ? '' : data[k]}`)
        .join('&');
      const expectedSig = await hmacSha256Hex(env.PAYOS_CHECKSUM_KEY, signString);

      if (expectedSig !== payload.signature) {
        return json({ error: 'Sai chữ ký webhook' }, 401);
      }

      const deposit = await env.DB
        .prepare('SELECT * FROM deposits WHERE order_code = ?')
        .bind(Number(data.orderCode))
        .first();

      if (deposit && deposit.status !== 'paid') {
        await env.DB
          .prepare('UPDATE deposits SET status = ? WHERE id = ?')
          .bind('paid', deposit.id)
          .run();
        await env.DB
          .prepare('UPDATE users SET balance = balance + ? WHERE id = ?')
          .bind(deposit.amount, deposit.user_id)
          .run();
      }

      return json({ ok: true });
    }

    if (path === '/api/admin/sync-services' && request.method === 'POST') {
      const token = request.headers.get('x-admin-token') || '';
      if (!env.ADMIN_SYNC_TOKEN || token !== env.ADMIN_SYNC_TOKEN) {
        return json({ error: 'Unauthorized' }, 401);
      }
      return json({ ok: true, message: 'Token hợp lệ; hãy nối endpoint nhà cung cấp theo nhu cầu' });
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response('Not found', { status: 404 });
  }
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

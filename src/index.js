const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate",
};

const enc = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders },
  });
}

function parseCookies(req) {
  const raw = req.headers.get("Cookie") || "";
  const out = {};
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function randHex(bytes = 24) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, saltHex = null) {
  const salt = saltHex || randHex(16);
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  const hashHex = [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${salt}:${hashHex}`;
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, expected] = stored.split(":");
  const computed = (await hashPassword(password, salt)).split(":")[1];
  return computed === expected;
}

async function signSessionCookie(sessionId, secret, maxAgeSec = 60 * 60 * 24 * 7) {
  const sig = await sha256Hex(`${sessionId}.${secret || "dev-secret"}`);
  const token = `${sessionId}.${sig.slice(0, 24)}`;
  return `smm_sid=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${maxAgeSec}`;
}

function clearSessionCookie() {
  return "smm_sid=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0";
}

async function getCurrentUser(req, env) {
  const cookies = parseCookies(req);
  const token = cookies.smm_sid;
  if (!token || !token.includes(".")) return null;
  const [sid, sig] = token.split(".");
  const expectedSig = (await sha256Hex(`${sid}.${env.SESSION_SECRET || "dev-secret"}`)).slice(0, 24);
  if (sig !== expectedSig) return null;

  const row = await env.DB.prepare(
    `SELECT u.id, u.email, u.role, u.status, u.balance, u.ref_code
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.id = ? AND s.expires_at > datetime('now')`
  )
    .bind(sid)
    .first();

  if (!row || row.status === "banned") return null;
  return row;
}

async function getSettingsMap(env) {
  const res = await env.DB.prepare("SELECT key, value FROM settings").all();
  const map = {};
  for (const r of res.results || []) map[r.key] = r.value;
  return map;
}

async function writeBalanceLog(env, { userId, delta, balanceAfter, reason, refType = null, refId = null }) {
  await env.DB.prepare(
    `INSERT INTO balance_logs (user_id, delta, balance_after, reason, ref_type, ref_id)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(userId, delta, balanceAfter, reason, refType, refId ? String(refId) : null)
    .run();
}

async function readJsonBody(req) {
  try {
    return await req.json();
  } catch {
    return null;
  }
}

async function callProviderApi(apiUrl, apiKey, params) {
  const body = new URLSearchParams({ key: apiKey, ...params });
  const res = await fetch(apiUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  const data = await res.json();
  if (!res.ok || data?.error) {
    throw new Error(data?.error || `Provider HTTP ${res.status}`);
  }
  return data;
}

async function handleApi(req, env, url) {
  const path = url.pathname;
  const method = req.method;

  if (path === "/api/health") {
    return json({ ok: true, time: new Date().toISOString() });
  }

  // Bootstrap public config + services + current user (nếu có)
  if (path === "/api/bootstrap" && method === "GET") {
    const settings = await getSettingsMap(env);
    const user = await getCurrentUser(req, env);
    const servicesRes = await env.DB.prepare(
      `SELECT id, category, name, description, rate_per_1k, min_qty, max_qty, refill_supported, cancel_supported
       FROM services WHERE enabled = 1 ORDER BY category ASC, sort_order ASC, id ASC`
    ).all();

    let bankInfo = null;
    try {
      bankInfo = JSON.parse(settings.bank_info || "null");
    } catch {
      bankInfo = null;
    }

    return json({
      appName: env.APP_NAME || "Hệ thống tăng tương tác",
      notice: {
        enabled: settings.notice_enabled === "1",
        type: settings.notice_type || "warn",
        text: settings.notice || "",
      },
      bankInfo,
      services: servicesRes.results || [],
      user,
    });
  }

  // Auth: register
  if (path === "/api/auth/register" && method === "POST") {
    const body = await readJsonBody(req);
    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "");
    if (!email.includes("@") || password.length < 6) {
      return json({ error: "Email không hợp lệ hoặc mật khẩu tối thiểu 6 ký tự" }, 400);
    }
    const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
    if (exists) return json({ error: "Email đã tồn tại" }, 409);

    const hash = await hashPassword(password);
    const refCode = `REF${randHex(4).toUpperCase()}`;
    const ins = await env.DB.prepare(
      "INSERT INTO users (email, password_hash, ref_code) VALUES (?, ?, ?)"
    )
      .bind(email, hash, refCode)
      .run();

    const userId = ins.meta.last_row_id;
    const sid = randHex(24);
    await env.DB.prepare(
      "INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, datetime('now', '+7 days'))"
    )
      .bind(sid, userId)
      .run();

    const cookie = await signSessionCookie(sid, env.SESSION_SECRET);
    return json({ ok: true, user: { id: userId, email, role: "user", balance: 0, ref_code: refCode } }, 201, {
      "Set-Cookie": cookie,
    });
  }

  // Auth: login
  if (path === "/api/auth/login" && method === "POST") {
    const body = await readJsonBody(req);
    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "");
    const user = await env.DB.prepare(
      "SELECT id, email, password_hash, role, status, balance, ref_code FROM users WHERE email = ?"
    )
      .bind(email)
      .first();

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return json({ error: "Sai email hoặc mật khẩu" }, 401);
    }
    if (user.status === "banned") {
      return json({ error: "Tài khoản đã bị khóa" }, 403);
    }

    const sid = randHex(24);
    await env.DB.prepare(
      "INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, datetime('now', '+7 days'))"
    )
      .bind(sid, user.id)
      .run();

    const cookie = await signSessionCookie(sid, env.SESSION_SECRET);
    return json(
      {
        ok: true,
        user: { id: user.id, email: user.email, role: user.role, balance: user.balance, ref_code: user.ref_code },
      },
      200,
      { "Set-Cookie": cookie }
    );
  }

  // Auth: logout
  if (path === "/api/auth/logout" && method === "POST") {
    const cookies = parseCookies(req);
    const token = cookies.smm_sid;
    if (token && token.includes(".")) {
      const sid = token.split(".")[0];
      await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(sid).run();
    }
    return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
  }

  // Webhook nạp tiền (SePay / PayOS / generic) - idempotent
  if (path === "/api/webhook/deposit" && method === "POST") {
    const secret = req.headers.get("X-Webhook-Secret") || url.searchParams.get("secret") || "";
    if (env.WEBHOOK_SECRET && secret !== env.WEBHOOK_SECRET) {
      return json({ error: "Unauthorized webhook" }, 401);
    }
    const body = await readJsonBody(req);
    const code = String(body?.code || "").trim().toUpperCase();
    const amount = Number(body?.amount || 0);
    const txId = String(body?.tx_id || body?.id || "").trim();
    const gateway = String(body?.gateway || "webhook").trim();

    if (!code || !Number.isFinite(amount) || amount <= 0) {
      return json({ error: "Thiếu code hoặc amount hợp lệ" }, 400);
    }

    const dep = await env.DB.prepare("SELECT * FROM deposits WHERE code = ?").bind(code).first();
    if (!dep) return json({ error: "Không tìm thấy mã nạp" }, 404);
    if (dep.status === "approved") {
      return json({ ok: true, idempotent: true, deposit_id: dep.id });
    }
    if (amount < dep.amount) {
      return json({ error: "Số tiền chuyển nhỏ hơn yêu cầu" }, 400);
    }

    await env.DB.prepare(
      `UPDATE deposits
       SET status = 'approved', gateway = ?, external_tx_id = ?, raw_payload = ?, updated_at = datetime('now')
       WHERE id = ? AND status = 'pending'`
    )
      .bind(gateway, txId || null, JSON.stringify(body).slice(0, 4000), dep.id)
      .run();

    const updUser = await env.DB.prepare(
      "UPDATE users SET balance = balance + ? WHERE id = ? RETURNING balance"
    )
      .bind(dep.amount, dep.user_id)
      .first();

    await writeBalanceLog(env, {
      userId: dep.user_id,
      delta: dep.amount,
      balanceAfter: updUser?.balance ?? 0,
      reason: "deposit",
      refType: "deposit",
      refId: dep.id,
    });

    return json({ ok: true, deposit_id: dep.id, balance: updUser?.balance });
  }

  // Các route dưới đây yêu cầu đăng nhập
  const user = await getCurrentUser(req, env);
  if (!user) return json({ error: "Chưa đăng nhập" }, 401);

  // User: orders list
  if (path === "/api/orders" && method === "GET") {
    const q = (url.searchParams.get("q") || "").trim();
    const status = (url.searchParams.get("status") || "").trim();
    let sql = `SELECT o.*, s.name AS service_name, s.category
               FROM orders o JOIN services s ON s.id = o.service_id
               WHERE o.user_id = ?`;
    const binds = [user.id];
    if (status) {
      sql += " AND o.status = ?";
      binds.push(status);
    }
    if (q) {
      sql += " AND (o.link LIKE ? OR CAST(o.id AS TEXT) = ? OR o.provider_order_id LIKE ?)";
      binds.push(`%${q}%`, q, `%${q}%`);
    }
    sql += " ORDER BY o.id DESC LIMIT 200";
    const res = await env.DB.prepare(sql).bind(...binds).all();
    return json({ orders: res.results || [] });
  }

  // User: place order (atomic balance deduction)
  if (path === "/api/orders" && method === "POST") {
    const body = await readJsonBody(req);
    const serviceId = Number(body?.service_id);
    const link = String(body?.link || "").trim();
    const qty = Number(body?.quantity);
    const note = String(body?.note || "").trim().slice(0, 200);

    if (!/^https?:\/\//i.test(link)) return json({ error: "Link phải bắt đầu bằng http:// hoặc https://" }, 400);
    const svc = await env.DB.prepare("SELECT * FROM services WHERE id = ? AND enabled = 1").bind(serviceId).first();
    if (!svc) return json({ error: "Dịch vụ không tồn tại hoặc đã tắt" }, 404);
    if (!Number.isInteger(qty) || qty < svc.min_qty || qty > svc.max_qty) {
      return json({ error: `Số lượng phải từ ${svc.min_qty} đến ${svc.max_qty}` }, 400);
    }

    const charge = Math.max(1, Math.ceil((qty / 1000) * Number(svc.rate_per_1k)));

    // Trừ số dư atomic
    const deducted = await env.DB.prepare(
      "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ? RETURNING balance"
    )
      .bind(charge, user.id, charge)
      .first();

    if (!deducted) return json({ error: "Số dư không đủ" }, 400);

    const ins = await env.DB.prepare(
      `INSERT INTO orders (user_id, service_id, link, quantity, charge, status, note)
       VALUES (?, ?, ?, ?, ?, 'pending', ?)`
    )
      .bind(user.id, svc.id, link, qty, charge, note)
      .run();

    const orderId = ins.meta.last_row_id;
    await writeBalanceLog(env, {
      userId: user.id,
      delta: -charge,
      balanceAfter: deducted.balance,
      reason: "order",
      refType: "order",
      refId: orderId,
    });

    // Thử gửi sang provider nếu cấu hình sẵn
    const settings = await getSettingsMap(env);
    let providerOrderId = null;
    if (settings.provider_api_url && env.PROVIDER_API_KEY && svc.provider_service_id) {
      try {
        const pRes = await callProviderApi(settings.provider_api_url, env.PROVIDER_API_KEY, {
          action: "add",
          service: String(svc.provider_service_id),
          link,
          quantity: String(qty),
        });
        providerOrderId = pRes?.order ? String(pRes.order) : null;
        if (providerOrderId) {
          await env.DB.prepare(
            "UPDATE orders SET provider_order_id = ?, status = 'processing', updated_at = datetime('now') WHERE id = ?"
          )
            .bind(providerOrderId, orderId)
            .run();
        }
      } catch (e) {
        await env.DB.prepare("UPDATE orders SET note = ? WHERE id = ?")
          .bind(`${note} [API err: ${String(e.message).slice(0, 120)}]`.trim(), orderId)
          .run();
      }
    }

    return json({ ok: true, order_id: orderId, charge, balance: deducted.balance, provider_order_id: providerOrderId }, 201);
  }

  // User: deposits
  if (path === "/api/deposits" && method === "GET") {
    const res = await env.DB.prepare(
      "SELECT id, code, gateway, amount, status, external_tx_id, created_at FROM deposits WHERE user_id = ? ORDER BY id DESC LIMIT 100"
    )
      .bind(user.id)
      .all();
    return json({ deposits: res.results || [] });
  }

  if (path === "/api/deposits" && method === "POST") {
    const body = await readJsonBody(req);
    const amount = Number(body?.amount);
    if (!Number.isInteger(amount) || amount < 10000) {
      return json({ error: "Số tiền nạp tối thiểu 10.000đ" }, 400);
    }
    const code = `NAP${user.id}${randHex(3).toUpperCase()}`;
    const ins = await env.DB.prepare(
      "INSERT INTO deposits (user_id, code, gateway, amount, status) VALUES (?, ?, 'manual', ?, 'pending')"
    )
      .bind(user.id, code, amount)
      .run();
    return json({ ok: true, id: ins.meta.last_row_id, code, amount }, 201);
  }

  // User: balance logs
  if (path === "/api/balance-logs" && method === "GET") {
    const res = await env.DB.prepare(
      "SELECT id, delta, balance_after, reason, ref_type, ref_id, created_at FROM balance_logs WHERE user_id = ? ORDER BY id DESC LIMIT 100"
    )
      .bind(user.id)
      .all();
    return json({ logs: res.results || [] });
  }

  // Tickets
  if (path === "/api/tickets" && method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT * FROM tickets WHERE user_id = ? ORDER BY id DESC LIMIT 100"
    )
      .bind(user.id)
      .all();
    return json({ tickets: rows.results || [] });
  }

  if (path === "/api/tickets" && method === "POST") {
    const body = await readJsonBody(req);
    const subject = String(body?.subject || "").trim();
    const message = String(body?.message || "").trim();
    const orderId = body?.order_id ? Number(body.order_id) : null;
    if (!subject || !message) return json({ error: "Thiếu tiêu đề hoặc nội dung" }, 400);

    const ins = await env.DB.prepare(
      "INSERT INTO tickets (user_id, order_id, subject, status) VALUES (?, ?, ?, 'open')"
    )
      .bind(user.id, orderId || null, subject)
      .run();
    const tid = ins.meta.last_row_id;
    await env.DB.prepare(
      "INSERT INTO ticket_messages (ticket_id, sender_role, sender_id, body) VALUES (?, 'user', ?, ?)"
    )
      .bind(tid, user.id, message)
      .run();
    return json({ ok: true, id: tid }, 201);
  }

  const ticketMsgMatch = path.match(/^\/api\/tickets\/(\d+)\/messages$/);
  if (ticketMsgMatch && method === "GET") {
    const tid = Number(ticketMsgMatch[1]);
    const t = await env.DB.prepare("SELECT * FROM tickets WHERE id = ?").bind(tid).first();
    if (!t || (t.user_id !== user.id && user.role !== "admin")) return json({ error: "Forbidden" }, 403);
    const msgs = await env.DB.prepare(
      "SELECT * FROM ticket_messages WHERE ticket_id = ? ORDER BY id ASC"
    )
      .bind(tid)
      .all();
    return json({ ticket: t, messages: msgs.results || [] });
  }

  if (ticketMsgMatch && method === "POST") {
    const tid = Number(ticketMsgMatch[1]);
    const t = await env.DB.prepare("SELECT * FROM tickets WHERE id = ?").bind(tid).first();
    if (!t || (t.user_id !== user.id && user.role !== "admin")) return json({ error: "Forbidden" }, 403);
    const body = await readJsonBody(req);
    const message = String(body?.message || "").trim();
    if (!message) return json({ error: "Nội dung trống" }, 400);

    await env.DB.prepare(
      "INSERT INTO ticket_messages (ticket_id, sender_role, sender_id, body) VALUES (?, ?, ?, ?)"
    )
      .bind(tid, user.role === "admin" ? "admin" : "user", user.id, message)
      .run();

    const nextStatus = user.role === "admin" ? "answered" : "open";
    await env.DB.prepare("UPDATE tickets SET status = ?, updated_at = datetime('now') WHERE id = ?")
      .bind(nextStatus, tid)
      .run();
    return json({ ok: true });
  }

  // ==================== ADMIN ROUTES ====================
  if (!path.startsWith("/api/admin/")) {
    return json({ error: "Not found" }, 404);
  }
  if (user.role !== "admin") {
    return json({ error: "Admin only" }, 403);
  }

  if (path === "/api/admin/stats" && method === "GET") {
    const usersCnt = await env.DB.prepare("SELECT COUNT(*) AS c, COALESCE(SUM(balance),0) AS bal FROM users").first();
    const ordersCnt = await env.DB.prepare("SELECT COUNT(*) AS c, COALESCE(SUM(charge),0) AS rev FROM orders WHERE status != 'refunded'").first();
    const pendingDep = await env.DB.prepare("SELECT COUNT(*) AS c FROM deposits WHERE status = 'pending'").first();
    const openTickets = await env.DB.prepare("SELECT COUNT(*) AS c FROM tickets WHERE status != 'closed'").first();
    return json({
      users: usersCnt?.c || 0,
      total_balance: usersCnt?.bal || 0,
      orders: ordersCnt?.c || 0,
      revenue: ordersCnt?.rev || 0,
      pending_deposits: pendingDep?.c || 0,
      open_tickets: openTickets?.c || 0,
    });
  }

  if (path === "/api/admin/settings" && method === "GET") {
    return json({ settings: await getSettingsMap(env) });
  }

  if (path === "/api/admin/settings" && method === "POST") {
    const body = await readJsonBody(req);
    const allowedKeys = ["notice_enabled", "notice_type", "notice", "bank_info", "provider_api_url", "markup_pct"];
    for (const k of allowedKeys) {
      if (Object.prototype.hasOwnProperty.call(body || {}, k)) {
        const val = typeof body[k] === "string" ? body[k] : JSON.stringify(body[k]);
        await env.DB.prepare(
          `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`
        )
          .bind(k, val)
          .run();
      }
    }
    return json({ ok: true, settings: await getSettingsMap(env) });
  }

  if (path === "/api/admin/users" && method === "GET") {
    const q = `%${(url.searchParams.get("q") || "").trim()}%`;
    const rows = await env.DB.prepare(
      "SELECT id, email, role, status, balance, created_at FROM users WHERE email LIKE ? ORDER BY id DESC LIMIT 100"
    )
      .bind(q)
      .all();
    return json({ users: rows.results || [] });
  }

  if (path === "/api/admin/users/balance" && method === "POST") {
    const body = await readJsonBody(req);
    const targetId = Number(body?.user_id);
    const delta = Number(body?.delta);
    const reason = String(body?.reason || "admin_adjust").trim().slice(0, 120);
    if (!targetId || !Number.isInteger(delta) || delta === 0) {
      return json({ error: "user_id và delta (số nguyên khác 0) bắt buộc" }, 400);
    }

    const upd = await env.DB.prepare(
      "UPDATE users SET balance = balance + ? WHERE id = ? AND (balance + ?) >= 0 RETURNING balance"
    )
      .bind(delta, targetId, delta)
      .first();
    if (!upd) return json({ error: "Không tìm thấy user hoặc số dư âm" }, 400);

    await writeBalanceLog(env, {
      userId: targetId,
      delta,
      balanceAfter: upd.balance,
      reason: `admin:${reason}`,
      refType: "manual",
      refId: user.id,
    });
    return json({ ok: true, balance: upd.balance });
  }

  const userStatusMatch = path.match(/^\/api\/admin\/users\/(\d+)\/status$/);
  if (userStatusMatch && method === "POST") {
    const targetId = Number(userStatusMatch[1]);
    const body = await readJsonBody(req);
    const status = body?.status === "banned" ? "banned" : "active";
    await env.DB.prepare("UPDATE users SET status = ? WHERE id = ?").bind(status, targetId).run();
    return json({ ok: true, status });
  }

  if (path === "/api/admin/deposits" && method === "GET") {
    const rows = await env.DB.prepare(
      `SELECT d.*, u.email FROM deposits d JOIN users u ON u.id = d.user_id ORDER BY d.id DESC LIMIT 150`
    ).all();
    return json({ deposits: rows.results || [] });
  }

  const depReviewMatch = path.match(/^\/api\/admin\/deposits\/(\d+)\/(approve|reject)$/);
  if (depReviewMatch && method === "POST") {
    const depId = Number(depReviewMatch[1]);
    const action = depReviewMatch[2];
    const dep = await env.DB.prepare("SELECT * FROM deposits WHERE id = ?").bind(depId).first();
    if (!dep) return json({ error: "Không tìm thấy nạp" }, 404);
    if (dep.status !== "pending") return json({ error: "Phiếu nạp đã xử lý" }, 409);

    if (action === "reject") {
      await env.DB.prepare(
        "UPDATE deposits SET status = 'rejected', reviewed_by = ?, updated_at = datetime('now') WHERE id = ?"
      )
        .bind(user.id, depId)
        .run();
      return json({ ok: true, status: "rejected" });
    }

    await env.DB.prepare(
      "UPDATE deposits SET status = 'approved', reviewed_by = ?, updated_at = datetime('now') WHERE id = ? AND status = 'pending'"
    )
      .bind(user.id, depId)
      .run();

    const upd = await env.DB.prepare(
      "UPDATE users SET balance = balance + ? WHERE id = ? RETURNING balance"
    )
      .bind(dep.amount, dep.user_id)
      .first();

    await writeBalanceLog(env, {
      userId: dep.user_id,
      delta: dep.amount,
      balanceAfter: upd?.balance ?? 0,
      reason: "deposit_approved",
      refType: "deposit",
      refId: depId,
    });
    return json({ ok: true, status: "approved", balance: upd?.balance });
  }

  if (path === "/api/admin/orders" && method === "GET") {
    const rows = await env.DB.prepare(
      `SELECT o.*, u.email, s.name AS service_name
       FROM orders o
       JOIN users u ON u.id = o.user_id
       JOIN services s ON s.id = o.service_id
       ORDER BY o.id DESC LIMIT 200`
    ).all();
    return json({ orders: rows.results || [] });
  }

  const orderUpdateMatch = path.match(/^\/api\/admin\/orders\/(\d+)$/);
  if (orderUpdateMatch && method === "POST") {
    const orderId = Number(orderUpdateMatch[1]);
    const body = await readJsonBody(req);
    const order = await env.DB.prepare("SELECT * FROM orders WHERE id = ?").bind(orderId).first();
    if (!order) return json({ error: "Không tìm thấy đơn" }, 404);

    const status = String(body?.status || order.status);
    const providerOrderId = body?.provider_order_id !== undefined ? String(body.provider_order_id) : order.provider_order_id;
    const refundAmount = Number(body?.refund_amount || 0);

    await env.DB.prepare(
      "UPDATE orders SET status = ?, provider_order_id = ?, updated_at = datetime('now') WHERE id = ?"
    )
      .bind(status, providerOrderId || null, orderId)
      .run();

    if (refundAmount > 0 && order.status !== "refunded") {
      const cappedRefund = Math.min(refundAmount, order.charge);
      const upd = await env.DB.prepare(
        "UPDATE users SET balance = balance + ? WHERE id = ? RETURNING balance"
      )
        .bind(cappedRefund, order.user_id)
        .first();
      await writeBalanceLog(env, {
        userId: order.user_id,
        delta: cappedRefund,
        balanceAfter: upd?.balance ?? 0,
        reason: "refund",
        refType: "order",
        refId: orderId,
      });
    }
    return json({ ok: true });
  }

  if (path === "/api/admin/services" && method === "GET") {
    const rows = await env.DB.prepare("SELECT * FROM services ORDER BY id DESC LIMIT 300").all();
    return json({ services: rows.results || [] });
  }

  if (path === "/api/admin/services/upsert" && method === "POST") {
    const body = await readJsonBody(req);
    const items = Array.isArray(body?.items) ? body.items : body ? [body] : [];
    const settings = await getSettingsMap(env);
    const markupPct = Number(body?.markup_pct ?? settings.markup_pct ?? env.DEFAULT_MARKUP_PCT ?? 20);
    const factor = 1 + (Number.isFinite(markupPct) ? markupPct : 0) / 100;

    let count = 0;
    for (const s of items) {
      const providerName = String(s.provider_name || "manual").trim();
      const providerServiceId = String(s.provider_service_id || s.service || s.id || "").trim();
      const name = String(s.name || "").trim();
      const category = String(s.category || "Khác").trim();
      if (!name) continue;

      const cost = Number(s.cost_per_1k ?? s.rate ?? 0);
      const sell = Number(s.rate_per_1k ?? Math.round(cost * factor));
      const minQty = Number(s.min_qty ?? s.min ?? 10);
      const maxQty = Number(s.max_qty ?? s.max ?? 100000);
      const enabled = s.enabled === 0 || s.enabled === false ? 0 : 1;

      await env.DB.prepare(
        `INSERT INTO services
          (provider_name, provider_service_id, category, name, description, cost_per_1k, rate_per_1k, min_qty, max_qty, enabled, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
         ON CONFLICT(provider_name, provider_service_id) DO UPDATE SET
           category = excluded.category,
           name = excluded.name,
           description = excluded.description,
           cost_per_1k = excluded.cost_per_1k,
           rate_per_1k = excluded.rate_per_1k,
           min_qty = excluded.min_qty,
           max_qty = excluded.max_qty,
           enabled = excluded.enabled,
           updated_at = datetime('now')`
      )
        .bind(providerName, providerServiceId, category, name, String(s.description || ""), cost, sell, minQty, maxQty, enabled)
        .run();
      count++;
    }
    return json({ ok: true, synced: count });
  }

  if (path === "/api/admin/services/sync-provider" && method === "POST") {
    const body = await readJsonBody(req);
    const settings = await getSettingsMap(env);
    const apiUrl = settings.provider_api_url;
    if (!apiUrl || !env.PROVIDER_API_KEY) {
      return json({ error: "Chưa cấu hình provider_api_url hoặc PROVIDER_API_KEY" }, 400);
    }
    const markupPct = Number(body?.markup_pct ?? settings.markup_pct ?? 20);
    const factor = 1 + markupPct / 100;
    const list = await callProviderApi(apiUrl, env.PROVIDER_API_KEY, { action: "services" });
    const items = (Array.isArray(list) ? list : []).slice(0, 500);

    let synced = 0;
    for (const s of items) {
      const cost = Number(s.rate || 0);
      const sell = Math.max(1, Math.round(cost * factor));
      await env.DB.prepare(
        `INSERT INTO services
          (provider_name, provider_service_id, category, name, cost_per_1k, rate_per_1k, min_qty, max_qty, refill_supported, cancel_supported, enabled, updated_at)
         VALUES ('provider', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, datetime('now'))
         ON CONFLICT(provider_name, provider_service_id) DO UPDATE SET
           category = excluded.category,
           name = excluded.name,
           cost_per_1k = excluded.cost_per_1k,
           rate_per_1k = excluded.rate_per_1k,
           min_qty = excluded.min_qty,
           max_qty = excluded.max_qty,
           updated_at = datetime('now')`
      )
        .bind(
          String(s.service),
          String(s.category || "Provider"),
          String(s.name || `Service ${s.service}`),
          cost,
          sell,
          Number(s.min || 10),
          Number(s.max || 100000),
          s.refill ? 1 : 0,
          s.cancel ? 1 : 0
        )
        .run();
      synced++;
    }
    return json({ ok: true, synced });
  }

  if (path === "/api/admin/tickets" && method === "GET") {
    const rows = await env.DB.prepare(
      `SELECT t.*, u.email FROM tickets t JOIN users u ON u.id = t.user_id ORDER BY t.id DESC LIMIT 150`
    ).all();
    return json({ tickets: rows.results || [] });
  }

  const ticketCloseMatch = path.match(/^\/api\/admin\/tickets\/(\d+)\/close$/);
  if (ticketCloseMatch && method === "POST") {
    await env.DB.prepare("UPDATE tickets SET status = 'closed', updated_at = datetime('now') WHERE id = ?")
      .bind(Number(ticketCloseMatch[1]))
      .run();
    return json({ ok: true });
  }

  return json({ error: "Not found" }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      return handleApi(req, env, url);
    }
    return env.ASSETS.fetch(req);
  },

  async scheduled(_event, env) {
    const settings = await getSettingsMap(env);
    if (!settings.provider_api_url || !env.PROVIDER_API_KEY) return;

    const rows = await env.DB.prepare(
      `SELECT id, provider_order_id FROM orders
       WHERE provider_order_id IS NOT NULL
         AND status IN ('pending', 'processing', 'in_progress')
       ORDER BY id ASC LIMIT 50`
    ).all();

    for (const o of rows.results || []) {
      try {
        const st = await callProviderApi(settings.provider_api_url, env.PROVIDER_API_KEY, {
          action: "status",
          order: String(o.provider_order_id),
        });
        const rawStatus = String(st?.status || "").toLowerCase();
        const mapped =
          rawStatus.includes("complet") ? "completed" :
          rawStatus.includes("cancel") ? "canceled" :
          rawStatus.includes("partial") ? "partial" :
          "processing";

        await env.DB.prepare(
          `UPDATE orders
           SET status = ?, start_count = ?, remains = ?, updated_at = datetime('now')
           WHERE id = ?`
        )
          .bind(mapped, st?.start_count ?? null, st?.remains ?? null, o.id)
          .run();
      } catch {
        // Bỏ qua lỗi từng đơn để không chặn vòng cron
      }
    }
  },
};

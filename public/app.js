const state = {
  user: null,
  services: [],
  orders: [],
  deposits: [],
  tickets: [],
  settings: {},
};

const $ = (id) => document.getElementById(id);

function toast(msg, isError = false) {
  let box = $("toastBox");
  if (!box) {
    box = document.createElement("div");
    box.id = "toastBox";
    box.style.cssText =
      "position:fixed;right:16px;bottom:16px;z-index:9999;max-width:340px;padding:10px 14px;border-radius:10px;font-size:13px;color:#fff;box-shadow:0 8px 24px rgba(0,0,0,.35);";
    document.body.appendChild(box);
  }
  box.textContent = String(msg || "");
  box.style.background = isError ? "#b91c1c" : "#1d4ed8";
  box.style.display = "block";
  clearTimeout(box._timer);
  box._timer = setTimeout(() => {
    box.style.display = "none";
  }, 4000);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text || `HTTP ${res.status}` };
  }
  if (!res.ok) {
    throw new Error(data.error || data.message || `HTTP ${res.status}`);
  }
  return data;
}

function formatMoney(v) {
  const n = Number(v || 0);
  return `${n.toLocaleString("vi-VN")}đ`;
}

function renderAuth() {
  const statusEl = $("authStatus") || $("userStatus");
  const balEl = $("userBalance");
  const logoutBtn = $("btnLogout");

  if (state.user) {
    if (statusEl) {
      statusEl.textContent = `${state.user.email} (${state.user.role || "user"})`;
    }
    if (balEl) balEl.textContent = formatMoney(state.user.balance);
    if (logoutBtn) logoutBtn.style.display = "";
  } else {
    if (statusEl) statusEl.textContent = "Chưa đăng nhập";
    if (balEl) balEl.textContent = "0đ";
    if (logoutBtn) logoutBtn.style.display = "none";
  }
}

function renderServices() {
  const catSel = $("catSelect") || $("categorySelect");
  const svcSel = $("serviceSelect");
  if (!catSel || !svcSel) return;

  const categories = [...new Set(state.services.map((s) => s.category || "Khác"))];
  catSel.innerHTML = categories
    .map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`)
    .join("");

  const updateServiceList = () => {
    const selectedCat = catSel.value;
    const list = state.services.filter((s) => (s.category || "Khác") === selectedCat);
    svcSel.innerHTML = list
      .map(
        (s) =>
          `<option value="${s.id}" data-price="${s.price_per_1k || s.rate || 0}">${escapeHtml(
            s.name
          )} - ${formatMoney(s.price_per_1k || s.rate || 0)}/1k</option>`
      )
      .join("");
    updateEstimate();
  };

  catSel.onchange = updateServiceList;
  svcSel.onchange = updateEstimate;
  updateServiceList();
}

function updateEstimate() {
  const estEl = $("priceEstimate") || $("estimatedPrice");
  const svcSel = $("serviceSelect");
  const qtyEl = $("orderQty") || $("quantity");
  if (!estEl || !svcSel || !qtyEl) return;

  const opt = svcSel.selectedOptions?.[0];
  const rate = Number(opt?.dataset?.price || 0);
  const qty = Number(qtyEl.value || 0);
  estEl.textContent = formatMoney((rate * qty) / 1000);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderLists() {
  const ordersBox = $("ordersList");
  if (ordersBox) {
    ordersBox.innerHTML = state.orders.length
      ? state.orders
          .map(
            (o) =>
              `<div class="item">#${o.id} · ${escapeHtml(o.link || "")} · SL ${o.quantity} · ${escapeHtml(
                o.status || "pending"
              )}</div>`
          )
          .join("")
      : `<div class="muted">Chưa có đơn hàng.</div>`;
  }

  const depositsBox = $("depositsList");
  if (depositsBox) {
    depositsBox.innerHTML = state.deposits.length
      ? state.deposits
          .map(
            (d) =>
              `<div class="item">#${d.id} · ${formatMoney(d.amount)} · ${escapeHtml(
                d.status || "pending"
              )}</div>`
          )
          .join("")
      : `<div class="muted">Chưa có lịch sử nạp tiền.</div>`;
  }

  const ticketsBox = $("ticketsList");
  if (ticketsBox) {
    ticketsBox.innerHTML = state.tickets.length
      ? state.tickets
          .map(
            (t) =>
              `<div class="item">#${t.id} · ${escapeHtml(t.subject || "")} · ${escapeHtml(
                t.status || "open"
              )}</div>`
          )
          .join("")
      : `<div class="muted">Chưa có ticket.</div>`;
  }

  const bankBox = $("bankBox");
  if (bankBox && state.settings) {
    const info = state.settings.bank_info || state.settings.notice || "";
    if (info) bankBox.textContent = info;
  }
}

async function loadBootstrap() {
  const data = await api("/api/bootstrap", { method: "GET" });
  state.user = data.user || null;
  state.services = Array.isArray(data.services) ? data.services : [];
  state.orders = Array.isArray(data.orders) ? data.orders : [];
  state.deposits = Array.isArray(data.deposits) ? data.deposits : [];
  state.tickets = Array.isArray(data.tickets) ? data.tickets : [];
  state.settings = data.settings || {};

  if (data.appName && $("appName")) {
    $("appName").textContent = data.appName;
  }

  renderAuth();
  renderServices();
  renderLists();
}

function bindEvents() {
  const emailEl = $("authEmail");
  const passEl = $("authPass");
  const btnLogin = $("btnLogin");
  const btnRegister = $("btnRegister");
  const btnLogout = $("btnLogout");

  if (btnLogin) {
    btnLogin.addEventListener("click", async () => {
      try {
        const email = (emailEl?.value || "").trim();
        const password = passEl?.value || "";
        await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        toast("Đăng nhập thành công");
        await loadBootstrap();
      } catch (e) {
        toast(e.message, true);
      }
    });
  }

  if (btnRegister) {
    btnRegister.addEventListener("click", async () => {
      try {
        const email = (emailEl?.value || "").trim();
        const password = passEl?.value || "";
        await api("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        toast("Đăng ký thành công");
        await loadBootstrap();
      } catch (e) {
        toast(e.message, true);
      }
    });
  }

  if (btnLogout) {
    btnLogout.addEventListener("click", async () => {
      try {
        await api("/api/auth/logout", { method: "POST" });
        toast("Đã đăng xuất");
        await loadBootstrap();
      } catch (e) {
        toast(e.message, true);
      }
    });
  }

  const qtyEl = $("orderQty") || $("quantity");
  if (qtyEl) qtyEl.addEventListener("input", updateEstimate);

  const btnOrder = $("btnCreateOrder") || $("btnOrder");
  if (btnOrder) {
    btnOrder.addEventListener("click", async () => {
      try {
        const service_id = Number($("serviceSelect")?.value || 0);
        const quantity = Number(qtyEl?.value || 0);
        const link = ($("orderLink")?.value || "").trim();
        const note = ($("orderNote")?.value || "").trim();
        await api("/api/orders", {
          method: "POST",
          body: JSON.stringify({ service_id, quantity, link, note }),
        });
        toast("Tạo đơn thành công");
        await loadBootstrap();
      } catch (e) {
        toast(e.message, true);
      }
    });
  }

  const btnDeposit = $("btnDeposit");
  if (btnDeposit) {
    btnDeposit.addEventListener("click", async () => {
      try {
        const amount = Number($("depositAmount")?.value || 0);
        const method = ($("depositMethod")?.value || "bank").trim();
        await api("/api/deposits", {
          method: "POST",
          body: JSON.stringify({ amount, method }),
        });
        toast("Đã gửi yêu cầu nạp tiền");
        await loadBootstrap();
      } catch (e) {
        toast(e.message, true);
      }
    });
  }

  const btnTicket = $("btnTicket");
  if (btnTicket) {
    btnTicket.addEventListener("click", async () => {
      try {
        const subject = ($("ticketSubject")?.value || "").trim();
        const message = ($("ticketMessage")?.value || "").trim();
        await api("/api/tickets", {
          method: "POST",
          body: JSON.stringify({ subject, message }),
        });
        toast("Đã gửi ticket");
        await loadBootstrap();
      } catch (e) {
        toast(e.message, true);
      }
    });
  }

  document.querySelectorAll("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll("[data-panel]").forEach((panel) => {
        panel.style.display = panel.getAttribute("data-panel") === target ? "" : "none";
      });
    });
  });
}

bindEvents();
loadBootstrap().catch((e) => toast(e.message, true));

const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8' };
const json = (d, s = 200, h = {}) =>
  new Response(JSON.stringify(d), { status: s, headers: { ...JSON_HEADERS, ...h } });

const sha256 = async (t) => {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
};

const getCookie = (req, k) => {
  const hit = (req.headers.get('Cookie') || '')
    .split(';')
    .map((s) => s.trim())
    .find((s) => s.startsWith(k + '='));
  return hit ? decodeURIComponent(hit.slice(k.length + 1)) : null;
};

const qAll = async (env, sql, p = []) => {
  try {
    return (await env.DB.prepare(sql).bind(...p).all()).results || [];
  } catch {
    return [];
  }
};

const qFirst = async (env, sql, p = []) => {
  try {
    return await env.DB.prepare(sql).bind(...p).first();
  } catch {
    return null;
  }
};

const qRun = async (env, sql, p = []) => {
  try {
    return await env.DB.prepare(sql).bind(...p).run();
  } catch {
    return null;
  }
};

const getSettings = async (env) =>
  Object.fromEntries((await qAll(env, 'SELECT key, value FROM settings')).map((r) => [r.key, r.value]));

const logBalance = (env, uid, type, amt, note = '') =>
  qRun(env, 'INSERT INTO balance_logs (user_id, type, amount, note) VALUES (?, ?, ?, ?)', [
    uid,
    type,
    Number(amt || 0),
    note,
  ]);

async function callProvider(env, params) {
  const cfg = await getSettings(env);
  const key = env.PROVIDER_API_KEY || cfg.provider_key || '';
  if (!key) throw new Error('Chưa cấu hình provider_key');
  const res = await fetch(cfg.provider_url || 'https://baostat.org/api/v2', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ key, ...params }),
  });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('Provider trả về dữ liệu không phải JSON');
  }
}

const detectPlatform = (c = '', n = '') => {
  const s = `${c} ${n}`.toLowerCase();
  if (s.includes('tiktok') || s.includes('tt')) return 'TikTok';
  if (s.includes('instagram') || s.includes('ig')) return 'Instagram';
  if (s.includes('youtube') || s.includes('yt')) return 'YouTube';
  if (s.includes('facebook') || s.includes('fb')) return 'Facebook';
  return 'Khác';
};

async function getCurrentUser(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  if (bearer) {
    return qFirst(
      env,
      'SELECT id,email,role,balance,discount,api_key,ref_code FROM users WHERE api_key=?',
      [bearer]
    );
  }
  const tok = getCookie(req, 'smm_session');
  if (!tok) return null;
  const sess = await qFirst(
    env,
    "SELECT user_id FROM sessions WHERE token=? AND expires_at>datetime('now')",
    [tok]
  );
  if (!sess) return null;
  return qFirst(
    env,
    'SELECT id,email,role,balance,discount,api_key,ref_code FROM users WHERE id=?',
    [sess.user_id]
  );
}

async function syncOrdersFromProvider(env) {
  const rows = await qAll(
    env,
    "SELECT * FROM orders WHERE external_id IS NOT NULL AND external_id!='' AND status NOT IN ('completed','refunded','cancelled')"
  );
  for (const o of rows) {
    try {
      const data = await callProvider(env, { action: 'status', order: String(o.external_id) });
      const st = String(data.status || '').toLowerCase();
      if (!st) continue;
      if ((st === 'refunded' || st === 'canceled' || st === 'cancelled') && o.status !== 'refunded') {
        await qRun(env, "UPDATE orders SET status='refunded' WHERE id=?", [o.id]);
        await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [o.charge, o.user_id]);
        await logBalance(env, o.user_id, 'refund', o.charge, `Hoàn đơn #${o.id}`);
      } else {
        const mapped =
          st === 'completed'
            ? 'completed'
            : st === 'in progress' || st === 'processing'
              ? 'processing'
              : o.status;
        await qRun(env, 'UPDATE orders SET status=? WHERE id=?', [mapped, o.id]);
      }
    } catch {}
  }
}

const HTML = String.raw`<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SMM Panel</title>
<style>
:root{--bg:#0b1020;--card:#131b31;--line:#253252;--t:#e6ecff;--m:#93a4d4;--a:#3b82f6;--ok:#10b981;--err:#ef4444;--warn:#f59e0b}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--t)}
.w{max-width:1260px;margin:0 auto;padding:12px}
.c{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px;margin-bottom:10px}
.r{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.grid4{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-bottom:10px}
.stat{background:#0d1427;border:1px solid var(--line);border-radius:8px;padding:10px}
.stat b{display:block;font-size:18px;margin-top:4px}
input,select,button,textarea{background:#0d1427;color:var(--t);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font-size:13px}
textarea{min-height:66px;width:100%}
button{cursor:pointer}button.p{background:var(--a);border-color:var(--a);color:#fff;font-weight:600}
button.ok{background:var(--ok);border-color:var(--ok);color:#062318;font-weight:600}
button.err{background:var(--err);border-color:var(--err);color:#fff}
.m{color:var(--m);font-size:12px}.hide{display:none}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{border-bottom:1px solid var(--line);padding:6px;text-align:left;vertical-align:top}
.tabs button.active{border-color:var(--a);color:#fff;background:#1b2a4b}
.subtabs button.active{border-color:var(--ok);color:#fff;background:#11312a}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px;border:1px solid var(--line)}
.notice{border-left:4px solid var(--a);background:#101a33}
.notice.ok{border-left-color:var(--ok);background:#0c241d;color:#d1fae5}
.notice.warn{border-left-color:var(--warn);background:#261d0b;color:#fef3c7}
.notice.err{border-left-color:var(--err);background:#281016;color:#fee2e2}
.link-cell a{color:#7dd3fc;text-decoration:none;word-break:break-all}
.link-cell a:hover{text-decoration:underline}
.mini{padding:2px 6px;font-size:11px;margin-top:4px}
#toastWrap{position:fixed;top:14px;right:14px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:360px}
.toast{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:#101930;box-shadow:0 10px 28px rgba(0,0,0,.45);font-size:13px;animation:pop .18s ease-out}
.toast.ok{border-color:var(--ok);color:#d1fae5}.toast.err{border-color:var(--err);color:#fee2e2}.toast.warn{border-color:var(--warn);color:#fef3c7}
.toast button{padding:0 6px;border:none;background:transparent;color:inherit;font-weight:700}
@keyframes pop{from{transform:translateY(-6px);opacity:0}to{transform:none;opacity:1}}
</style></head>
<body>
<div id="toastWrap"></div>
<div class="w">
  <div id="noticeBanner" class="c notice hide"></div>
  <div id="err" class="c hide" style="border-color:var(--err);color:#fca5a5"></div>
  <div id="auth" class="c">
    <h3 style="margin:0 0 8px">Đăng nhập / Đăng ký</h3>
    <div class="r">
      <input id="em" placeholder="Email">
      <input id="pw" type="password" placeholder="Mật khẩu (>=6 ký tự)">
      <input id="rf" placeholder="Mã giới thiệu (tuỳ chọn)">
      <button class="p" onclick="auth('login')">Đăng nhập</button>
      <button onclick="auth('register')">Đăng ký</button>
    </div>
  </div>

  <div id="app" class="hide">
    <div class="c r" style="justify-content:space-between">
      <div><b id="ue"></b> <span class="m" id="ub"></span> <span class="m" id="ur"></span></div>
      <div class="r tabs">
        <button class="active" onclick="tab('order',this)">Đặt đơn</button>
        <button onclick="tab('orders',this)">Đơn hàng</button>
        <button onclick="tab('dep',this)">Nạp tiền</button>
        <button onclick="tab('tk',this)">Hỗ trợ</button>
        <button onclick="tab('acc',this)">Tài khoản</button>
        <button id="admTab" class="hide" onclick="tab('adm',this)">Admin</button>
        <button onclick="logout()">Thoát</button>
      </div>
    </div>

    <div id="t-order" class="c">
      <div class="r">
        <select id="plat" onchange="renderSvc()"></select>
        <select id="svc" onchange="calc()" style="min-width:260px"></select>
        <input id="link" placeholder="Link mục tiêu" style="min-width:220px">
        <input id="qty" type="number" placeholder="Số lượng" oninput="calc()">
        <button class="p" onclick="makeOrder()">Đặt đơn</button>
      </div>
      <div class="m" id="calcTxt" style="margin-top:6px"></div>
    </div>

    <div id="t-orders" class="c hide">
      <div class="r" style="margin-bottom:8px">
        <input id="ordSearch" placeholder="Tìm ID, tên DV, link, mã Ext..." oninput="renderOrders()" style="min-width:240px">
        <button onclick="api('/api/orders/sync',{}).then(()=>{toast('Đã đồng bộ đơn','ok');loadAll()})">Đồng bộ Provider</button>
        <button onclick="loadAll()">Làm mới</button>
      </div>
      <table><thead><tr><th>ID</th><th>Ngày tạo</th><th>Dịch vụ</th><th>Link tra cứu</th><th>Mã Ext</th><th>SL</th><th>Giá</th><th>TT</th><th>Thao tác</th></tr></thead><tbody id="ordersTb"></tbody></table>
    </div>

    <div id="t-dep" class="c hide">
      <div class="r">
        <input id="amt" type="number" placeholder="Số tiền >= 2000">
        <button class="p" onclick="makeDep()">Tạo mã nạp / QR</button>
      </div>
      <div id="qrBox" class="m" style="margin-top:8px"></div>
      <table style="margin-top:8px"><thead><tr><th>Mã</th><th>Số tiền</th><th>TT</th></tr></thead><tbody id="depTb"></tbody></table>
    </div>

    <div id="t-tk" class="c hide">
      <h4 style="margin:0 0 8px">Gửi yêu cầu hỗ trợ</h4>
      <div class="r" style="margin-bottom:8px">
        <input id="tOrd" placeholder="Mã đơn (tuỳ chọn)">
        <input id="tSub" placeholder="Tiêu đề" style="min-width:220px">
        <select id="tFilter" onchange="renderTickets()"><option value="all">Tất cả</option><option value="open">Đang mở</option><option value="answered">Đã trả lời</option><option value="closed">Đã đóng</option></select>
      </div>
      <textarea id="tMsg" placeholder="Mô tả chi tiết vấn đề cần hỗ trợ..."></textarea>
      <div class="r" style="margin-top:8px"><button class="p" onclick="makeTicket()">Gửi Ticket</button></div>
      <table style="margin-top:10px"><thead><tr><th>ID</th><th>Đơn</th><th>Tiêu đề</th><th>Nội dung</th><th>TT</th><th>Phản hồi Admin</th></tr></thead><tbody id="tkTb"></tbody></table>
    </div>

    <div id="t-acc" class="c hide">
      <div class="m" id="apiKeyBox"></div>
      <div class="r" style="margin-top:8px">
        <button onclick="api('/api/account/rotate-key',{}).then(r=>{toast('Key mới: '+r.api_key,'ok');boot()})">Đổi API Key</button>
        <input id="npw" type="password" placeholder="Mật khẩu mới (>=6)">
        <button onclick="api('/api/account/password',{newPassword:npw.value}).then(()=>{npw.value='';toast('Đã đổi mật khẩu','ok')})">Đổi MK</button>
      </div>
      <table style="margin-top:10px"><thead><tr><th>Loại</th><th>Biến động</th><th>Ghi chú</th></tr></thead><tbody id="logTb"></tbody></table>
    </div>

    <div id="t-adm" class="c hide">
      <div class="grid4" id="admStats"></div>
      <div class="r subtabs" style="margin-bottom:10px">
        <button class="active" onclick="admTabView('dep',this)">Nạp tiền</button>
        <button onclick="admTabView('svc',this)">Dịch vụ</button>
        <button onclick="admTabView('ord',this)">Đơn hàng</button>
        <button onclick="admTabView('tk',this)">Hỗ trợ</button>
        <button onclick="admTabView('usr',this)">Người dùng</button>
        <button onclick="admTabView('cfg',this)">Cấu hình & Thông báo</button>
      </div>

      <div id="a-dep"><table><thead><tr><th>Mã</th><th>User</th><th>Tiền</th><th>TT</th><th>Thao tác</th></tr></thead><tbody id="admDep"></tbody></table></div>

      <div id="a-svc" class="hide">
        <div class="r" style="margin-bottom:8px">
          <input id="sId" placeholder="ID (để trống = mới)" style="width:120px">
          <input id="sPlat" placeholder="Nền tảng (TikTok...)" style="width:130px">
          <input id="sCat" placeholder="Danh mục" style="width:140px">
          <input id="sName" placeholder="Tên dịch vụ" style="min-width:200px">
          <input id="sRate" type="number" placeholder="Giá/1k" style="width:100px">
          <input id="sMin" type="number" placeholder="Min" style="width:80px">
          <input id="sMax" type="number" placeholder="Max" style="width:90px">
          <input id="sExt" type="number" placeholder="Ext ID" style="width:90px">
          <select id="sAct"><option value="1">Bật</option><option value="0">Tắt</option></select>
          <button class="p" onclick="saveSvc()">Lưu DV</button>
        </div>
        <table><thead><tr><th>ID</th><th>Nền tảng</th><th>Tên</th><th>Giá/1k</th><th>Min-Max</th><th>Ext</th><th>TT</th><th>Sửa</th></tr></thead><tbody id="admSvc"></tbody></table>
      </div>

      <div id="a-ord" class="hide">
        <table><thead><tr><th>ID</th><th>Ngày tạo</th><th>User</th><th>Tên DV</th><th>Link tra cứu</th><th>Mã Ext</th><th>Giá</th><th>TT</th><th>Đổi TT</th></tr></thead><tbody id="admOrd"></tbody></table>
      </div>

      <div id="a-tk" class="hide">
        <table><thead><tr><th>ID</th><th>User</th><th>Tiêu đề</th><th>Nội dung</th><th>TT</th><th>Trả lời & Lưu</th></tr></thead><tbody id="admTk"></tbody></table>
      </div>

      <div id="a-usr" class="hide">
        <table><thead><tr><th>ID</th><th>Email</th><th>Role</th><th>Số dư</th><th>Discount %</th><th>Cộng/trừ dư</th><th>Lưu</th></tr></thead><tbody id="admUsr"></tbody></table>
      </div>

      <div id="a-cfg" class="hide">
        <div class="r" style="margin-bottom:8px">
          <button class="p" onclick="api('/api/admin/provider/sync',{}).then(r=>{toast('Đã sync '+r.synced+' dịch vụ','ok');boot()})">Sync Provider</button>
          <button onclick="api('/api/admin/provider/balance').then(r=>toast('Provider: '+JSON.stringify(r.balance),'ok'))">Xem số dư Provider</button>
        </div>
        <div class="r" style="margin-bottom:10px">
          <input id="cfgUrl" placeholder="Provider URL" style="min-width:240px">
          <input id="cfgKey" placeholder="Provider API Key" style="min-width:220px">
          <input id="cfgMk" placeholder="Markup %" style="width:100px">
          <input id="cfgRef" placeholder="Ref hoa hồng %" style="width:110px">
          <input id="cfgMsb" placeholder="STK MSB" style="width:140px">
        </div>
        <div class="c" style="background:#0d1427">
          <h4 style="margin:0 0 8px">Thông báo nổi toàn hệ thống</h4>
          <div class="r" style="margin-bottom:8px">
            <select id="cfgNoticeEnabled"><option value="1">Bật thông báo</option><option value="0">Tắt thông báo</option></select>
            <select id="cfgNoticeType"><option value="info">Info (Xanh dương)</option><option value="ok">OK (Xanh lá)</option><option value="warn">Cảnh báo (Vàng)</option><option value="err">Khẩn (Đỏ)</option></select>
          </div>
          <textarea id="cfgNotice" placeholder="Nhập nội dung thông báo nổi hiển thị cho người dùng..."></textarea>
        </div>
        <div class="r"><button class="ok" onclick="saveCfg()">Lưu cấu hình & Thông báo</button></div>
      </div>
    </div>
  </div>
</div>

<script>
let S={services:[],user:null,settings:{}}, ADM={deposits:[],services:[],orders:[],tickets:[],users:[],stats:{}}, TICKETS=[], ORDERS=[];
const toast=(msg,type='info')=>{
  const el=document.createElement('div');
  el.className='toast '+type;
  const toast = (msg, type = 'info') => {
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  const span = document.createElement('span');
  span.textContent = String(msg ?? '');
  const btn = document.createElement('button');
  btn.textContent = '×';
  btn.onclick = () => el.remove();
  el.append(span, btn);
  toastWrap.appendChild(el);
  setTimeout(() => el.remove(), 4200);
};
  toastWrap.appendChild(el);
  setTimeout(()=>el.remove(),4200);
};
const esc=(v)=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeUrl=(u)=>{const s=String(u||'').trim();return /^https?:\/\//i.test(s)?s:'#';};
const copyText=(v)=>{navigator.clipboard?.writeText(String(v||''));toast('Đã sao chép','ok');};
const fmtDate=(v)=>{
  if(!v)return '-';
  const d=new Date(String(v).replace(' ','T')+(String(v).includes('Z')?'':'Z'));
  if(isNaN(d))return esc(v);
  const p=(n)=>String(n).padStart(2,'0');
  return `${p(d.getDate())}/${p(d.getMonth()+1)}/${d.getFullYear()} ${p(d.getHours())}:${p(d.getMinutes())}`;
};
const renderLinkCell=(link)=>{
  const raw=String(link||'').trim();
  if(!raw)return '-';
  const href=safeUrl(raw);
  return `<div class="link-cell"><a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(raw)}</a><br><button class="mini" onclick="copyText(${JSON.stringify(raw)})">Copy link</button></div>`;
};
const renderNotice=()=>{
  const cfg=S.settings||{};
  const enabled=String(cfg.notice_enabled||'0')==='1';
  const msg=String(cfg.notice||'').trim();
  if(!enabled||!msg){noticeBanner.classList.add('hide');return;}
  const t=['ok','warn','err','info'].includes(cfg.notice_type)?cfg.notice_type:'info';
  noticeBanner.className='c notice '+t;
  noticeBanner.innerHTML=`<b>Thông báo:</b> ${esc(msg)}`;
};
const showErr=(m)=>{err.textContent=m;err.classList.remove('hide');};
async function api(p,b){
  const r=await fetch(p,{method:b?'POST':'GET',headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){const msg=d.error||('HTTP '+r.status);toast(msg,'err');throw new Error(msg);}
  return d;
}
function tab(k,el){
  document.querySelectorAll('[id^="t-"]').forEach(x=>x.classList.add('hide'));
  document.getElementById('t-'+k).classList.remove('hide');
  document.querySelectorAll('.tabs button').forEach(b=>b.classList.remove('active'));
  if(el)el.classList.add('active');
}
function admTabView(k,el){
  document.querySelectorAll('[id^="a-"]').forEach(x=>x.classList.add('hide'));
  document.getElementById('a-'+k).classList.remove('hide');
  document.querySelectorAll('.subtabs button').forEach(b=>b.classList.remove('active'));
  if(el)el.classList.add('active');
}
async function boot(){
  try{
    S=await api('/api/bootstrap');
    renderNotice();
    if(!S.user){auth.classList.remove('hide');app.classList.add('hide');return;}
    auth.classList.add('hide');app.classList.remove('hide');
    ue.textContent=S.user.email;
    ub.textContent=Number(S.user.balance||0).toLocaleString('vi-VN')+'đ';
    ur.textContent='Ref: '+S.user.ref_code;
    admTab.classList.toggle('hide',S.user.role!=='admin');
    renderPlat();await loadAll();
  }catch(e){showErr(e.message);}
}
function renderPlat(){
  const ps=[...new Set(S.services.map(x=>x.platform||'Khác'))];
  plat.innerHTML=ps.map(p=>`<option>${esc(p)}</option>`).join('');
  renderSvc();
}
function renderSvc(){
  const list=S.services.filter(x=>x.platform===plat.value);
  svc.innerHTML=list.map(x=>`<option value="${x.id}">${esc(x.name)} (${x.rate_per_1k}/1k)</option>`).join('');
  calc();
}
function calc(){
  const s=S.services.find(x=>x.id==svc.value);const q=Number(qty.value||0);
  if(!s){calcTxt.textContent='';return;}
  const c=Math.max(1,Math.round(Math.ceil(q/1000*s.rate_per_1k)*(1-(S.user.discount||0)/100)));
  calcTxt.textContent=`Min ${s.min_order} - Max ${s.max_order} · Tạm tính: ${q?c.toLocaleString('vi-VN')+'đ':'0đ'}`;
}
async function auth(m){
  try{await api('/api/auth/'+m,{email:em.value,password:pw.value,ref:rf.value});toast(m==='login'?'Đăng nhập thành công':'Đăng ký thành công','ok');await boot();}catch{}
}
async function logout(){await api('/api/auth/logout',{});toast('Đã đăng xuất','warn');await boot();}
async function makeOrder(){
  try{const r=await api('/api/orders',{service_id:svc.value,link:link.value,quantity:qty.value});toast(`Đã đặt đơn (${Number(r.charge||0).toLocaleString('vi-VN')}đ)`,'ok');await boot();}catch{}
}
async function makeDep(){
  try{
    const r=await api('/api/deposits',{amount:amt.value});
    const bank=S.settings.msb_account||'';
    const qr=bank?`https://img.vietqr.io/image/MSB-${encodeURIComponent(bank)}-compact2.png?amount=${r.amount}&addInfo=${r.code}`:'';
    qrBox.innerHTML=`Mã: <b>${esc(r.code)}</b> · ${Number(r.amount).toLocaleString('vi-VN')}đ`+(qr?`<br><img src="${qr}" style="max-width:220px;margin-top:6px">`:'');
    toast('Đã tạo mã nạp '+r.code,'ok');await loadAll();
  }catch{}
}
async function makeTicket(){
  try{await api('/api/tickets',{order_id:tOrd.value,subject:tSub.value,message:tMsg.value});tSub.value='';tMsg.value='';toast('Đã gửi hỗ trợ','ok');await loadAll();}catch{}
}
function renderOrders(){
  const q=String(ordSearch?.value||'').trim().toLowerCase();
  const rows=ORDERS.filter(x=>!q||[x.id,x.service_name,x.link,x.external_id,x.status].some(v=>String(v||'').toLowerCase().includes(q)));
  ordersTb.innerHTML=rows.map(x=>`<tr><td>#${x.id}</td><td class="m">${fmtDate(x.created_at)}</td><td>${esc(x.service_name)}</td><td>${renderLinkCell(x.link)}</td><td class="m">${esc(x.external_id||'-')}</td><td>${x.quantity}</td><td>${Number(x.charge).toLocaleString('vi-VN')}đ</td><td><span class="badge">${esc(x.status)}</span></td><td>${x.status!=='refunded'&&x.status!=='completed'?`<button onclick="api('/api/orders/refund',{id:${x.id}}).then(()=>{toast('Đã hoàn đơn #${x.id}','ok');boot()})">Hoàn</button>`:''}</td></tr>`).join('');
}
function renderTickets(){
  const f=tFilter.value;
  const rows=TICKETS.filter(x=>f==='all'||x.status===f);
  tkTb.innerHTML=rows.map(x=>`<tr><td>${x.id}</td><td>${esc(x.order_id||'')}</td><td>${esc(x.subject)}</td><td>${esc(x.message)}</td><td><span class="badge">${esc(x.status)}</span></td><td>${esc(x.reply||'')}</td></tr>`).join('');
}
async function loadAll(){
  const [o,d,t,l]=await Promise.all([api('/api/orders'),api('/api/deposits'),api('/api/tickets'),api('/api/logs')]);
  ORDERS=o.orders||[];
  TICKETS=t.tickets||[];
  renderOrders();
  depTb.innerHTML=(d.deposits||[]).map(x=>`<tr><td>${esc(x.code)}</td><td>${Number(x.amount).toLocaleString('vi-VN')}đ</td><td><span class="badge">${esc(x.status)}</span></td></tr>`).join('');
  renderTickets();
  apiKeyBox.textContent='API Key: '+S.user.api_key;
  logTb.innerHTML=(l.logs||[]).map(x=>`<tr><td>${esc(x.type)}</td><td>${Number(x.amount).toLocaleString('vi-VN')}đ</td><td>${esc(x.note||'')}</td></tr>`).join('');

  if(S.user.role==='admin'){
    ADM=await api('/api/admin/overview');
    const st=ADM.stats||{};
    admStats.innerHTML=`<div class="stat"><span class="m">Users</span><b>${st.users||0}</b></div><div class="stat"><span class="m">Tổng số dư</span><b>${Number(st.balance||0).toLocaleString('vi-VN')}đ</b></div><div class="stat"><span class="m">Đơn hàng</span><b>${st.orders||0}</b></div><div class="stat"><span class="m">Doanh thu</span><b>${Number(st.revenue||0).toLocaleString('vi-VN')}đ</b></div><div class="stat"><span class="m">Chờ duyệt nạp</span><b>${st.pendingDeposits||0}</b></div>`;
    admDep.innerHTML=(ADM.deposits||[]).filter(x=>x.status==='pending').map(x=>`<tr><td>${esc(x.code)}</td><td>#${x.user_id}</td><td>${Number(x.amount).toLocaleString('vi-VN')}đ</td><td>${esc(x.status)}</td><td class="r"><button class="ok" onclick="api('/api/admin/deposits/approve',{id:${x.id},action:'approve'}).then(()=>{toast('Đã duyệt nạp','ok');boot()})">Duyệt</button><button class="err" onclick="api('/api/admin/deposits/approve',{id:${x.id},action:'reject'}).then(()=>{toast('Đã từ chối','warn');boot()})">Từ chối</button></td></tr>`).join('');
    admSvc.innerHTML=(ADM.services||[]).map(x=>`<tr><td>${x.id}</td><td>${esc(x.platform)}</td><td>${esc(x.name)}</td><td>${x.rate_per_1k}</td><td>${x.min_order}-${x.max_order}</td><td>${x.external_service_id||''}</td><td>${x.active?'Bật':'Tắt'}</td><td><button onclick='fillSvc(${JSON.stringify(x)})'>Sửa</button></td></tr>`).join('');
    admOrd.innerHTML=(ADM.orders||[]).map(x=>`<tr><td>#${x.id}</td><td class="m">${fmtDate(x.created_at)}</td><td>#${x.user_id}</td><td>${esc(x.service_name)}</td><td>${renderLinkCell(x.link)}</td><td class="m">${esc(x.external_id||'-')}</td><td>${Number(x.charge).toLocaleString('vi-VN')}đ</td><td>${esc(x.status)}</td><td><select onchange="api('/api/admin/orders/status',{id:${x.id},status:this.value}).then(()=>{toast('Đã cập nhật đơn #${x.id}','ok');boot()})">${['pending','processing','completed','refunded','cancelled'].map(v=>`<option ${x.status===v?'selected':''}>${v}</option>`).join('')}</select></td></tr>`).join('');
    admTk.innerHTML=(ADM.tickets||[]).map(x=>`<tr><td>${x.id}</td><td>#${x.user_id}</td><td>${esc(x.subject)}</td><td>${esc(x.message)}</td><td>${esc(x.status)}</td><td><input id="tr-${x.id}" value="${esc(x.reply||'')}" placeholder="Nhập phản hồi"><select id="ts-${x.id}"><option ${x.status==='answered'?'selected':''}>answered</option><option ${x.status==='closed'?'selected':''}>closed</option><option ${x.status==='open'?'selected':''}>open</option></select><button class="p" onclick="api('/api/admin/tickets/reply',{id:${x.id},reply:document.getElementById('tr-${x.id}').value,status:document.getElementById('ts-${x.id}').value}).then(()=>{toast('Đã trả lời ticket #${x.id}','ok');boot()})">Lưu</button></td></tr>`).join('');
    admUsr.innerHTML=(ADM.users||[]).map(x=>`<tr><td>${x.id}</td><td>${esc(x.email)}</td><td><select id="ur-${x.id}"><option ${x.role==='user'?'selected':''}>user</option><option ${x.role==='admin'?'selected':''}>admin</option></select></td><td>${Number(x.balance).toLocaleString('vi-VN')}đ</td><td><input id="ud-${x.id}" type="number" value="${x.discount||0}" style="width:70px"></td><td><input id="ua-${x.id}" type="number" value="0" style="width:95px"></td><td><button class="ok" onclick="api('/api/admin/users/update',{id:${x.id},role:document.getElementById('ur-${x.id}').value,discount:document.getElementById('ud-${x.id}').value,add_balance:document.getElementById('ua-${x.id}').value}).then(()=>{toast('Đã cập nhật user #${x.id}','ok');boot()})">Lưu</button></td></tr>`).join('');
    cfgUrl.value=S.settings.provider_url||'https://baostat.org/api/v2';
    cfgMk.value=S.settings.price_markup||'20';
    cfgRef.value=S.settings.ref_commission||'0';
    cfgMsb.value=S.settings.msb_account||'';
    cfgNotice.value=S.settings.notice||'';
    cfgNoticeType.value=S.settings.notice_type||'info';
    cfgNoticeEnabled.value=String(S.settings.notice_enabled||'0')==='1'?'1':'0';
  }
}
function fillSvc(x){
  admTabView('svc',document.querySelector('.subtabs button:nth-child(2)'));
  sId.value=x.id;sPlat.value=x.platform||'';sCat.value=x.category||'';sName.value=x.name||'';sRate.value=x.rate_per_1k||'';sMin.value=x.min_order||'';sMax.value=x.max_order||'';sExt.value=x.external_service_id||'';sAct.value=x.active?1:0;
}
async function saveSvc(){
  await api('/api/admin/services',{id:sId.value||undefined,platform:sPlat.value,category:sCat.value,name:sName.value,rate_per_1k:sRate.value,min_order:sMin.value,max_order:sMax.value,external_service_id:sExt.value||null,active:sAct.value});
  sId.value='';toast('Đã lưu dịch vụ','ok');await boot();
}
async function saveCfg(){
  const body={provider_url:cfgUrl.value,price_markup:cfgMk.value,ref_commission:cfgRef.value,msb_account:cfgMsb.value,notice:cfgNotice.value,notice_type:cfgNoticeType.value,notice_enabled:cfgNoticeEnabled.value};
  if(cfgKey.value.trim())body.provider_key=cfgKey.value.trim();
  await api('/api/admin/settings',body);cfgKey.value='';toast('Đã lưu cấu hình & thông báo','ok');await boot();
}
boot();
</script></body></html>`;

export default {
  async fetch(request, env) {
    try {
      const { pathname } = new URL(request.url);
      if (pathname === '/api/health') return json({ ok: true, time: new Date().toISOString() });

      if (pathname === '/api/auth/register' && request.method === 'POST') {
        const { email, password, ref } = await request.json().catch(() => ({}));
        if (!email || !password || String(password).length < 6) {
          return json({ error: 'Email/MK không hợp lệ' }, 400);
        }
        const norm = String(email).trim().toLowerCase();
        if (await qFirst(env, 'SELECT id FROM users WHERE email=?', [norm])) {
          return json({ error: 'Email đã tồn tại' }, 409);
        }
        const c = await qFirst(env, 'SELECT COUNT(*) AS c FROM users');
        const role = Number(c?.c || 0) === 0 ? 'admin' : 'user';
        const refOwner = ref
          ? await qFirst(env, 'SELECT id FROM users WHERE ref_code=?', [String(ref).trim()])
          : null;
        await qRun(
          env,
          'INSERT INTO users (email,password_hash,role,api_key,ref_code,referred_by) VALUES (?,?,?,?,?,?)',
          [
            norm,
            await sha256(String(password)),
            role,
            'smm_' + crypto.randomUUID().replace(/-/g, ''),
            'REF' + crypto.randomUUID().slice(0, 6).toUpperCase(),
            refOwner?.id || null,
          ]
        );
        return json({ ok: true, role });
      }

      if (pathname === '/api/auth/login' && request.method === 'POST') {
        const { email, password } = await request.json().catch(() => ({}));
        const u = await qFirst(
          env,
          'SELECT id,email,role,balance,discount,api_key,ref_code FROM users WHERE email=? AND password_hash=?',
          [String(email || '').trim().toLowerCase(), await sha256(String(password || ''))]
        );
        if (!u) return json({ error: 'Sai thông tin' }, 401);
        const tok = crypto.randomUUID();
        await qRun(
          env,
          "INSERT INTO sessions (token,user_id,expires_at) VALUES (?,?,datetime('now','+7 days'))",
          [tok, u.id]
        );
        return json({ ok: true, user: u }, 200, {
          'Set-Cookie': `smm_session=${encodeURIComponent(tok)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800`,
        });
      }

      if (pathname === '/api/auth/logout' && request.method === 'POST') {
        const tok = getCookie(request, 'smm_session');
        if (tok) await qRun(env, 'DELETE FROM sessions WHERE token=?', [tok]);
        return json({ ok: true }, 200, {
          'Set-Cookie': 'smm_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0',
        });
      }

      const user = await getCurrentUser(request, env);
      const settings = await getSettings(env);
      if (pathname === '/api/bootstrap') {
        const services = await qAll(env, 'SELECT * FROM services WHERE active=1 ORDER BY id ASC');
        const safe = { ...settings };
        delete safe.provider_key;
        return json({ user: user || null, settings: safe, services });
      }

      if (!user && pathname.startsWith('/api/')) return json({ error: 'Chưa đăng nhập' }, 401);

      if (pathname === '/api/account/password' && request.method === 'POST') {
        const { newPassword } = await request.json().catch(() => ({}));
        if (!newPassword || String(newPassword).length < 6) return json({ error: 'MK >= 6' }, 400);
        await qRun(env, 'UPDATE users SET password_hash=? WHERE id=?', [
          await sha256(String(newPassword)),
          user.id,
        ]);
        return json({ ok: true });
      }

      if (pathname === '/api/account/rotate-key' && request.method === 'POST') {
        const apiKey = 'smm_' + crypto.randomUUID().replace(/-/g, '');
        await qRun(env, 'UPDATE users SET api_key=? WHERE id=?', [apiKey, user.id]);
        return json({ ok: true, api_key: apiKey });
      }

      if (pathname === '/api/logs' && request.method === 'GET') {
        return json({
          logs: await qAll(env, 'SELECT * FROM balance_logs WHERE user_id=? ORDER BY id DESC LIMIT 100', [user.id]),
        });
      }

      if (pathname === '/api/orders' && request.method === 'GET') {
        return json({
          orders: await qAll(env, 'SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 100', [user.id]),
        });
      }

      if (pathname === '/api/orders/sync' && request.method === 'POST') {
        await syncOrdersFromProvider(env);
        return json({ ok: true });
      }

      if (pathname === '/api/orders' && request.method === 'POST') {
        const { service_id, link, quantity } = await request.json().catch(() => ({}));
        const svc = await qFirst(env, 'SELECT * FROM services WHERE id=? AND active=1', [Number(service_id)]);
        if (!svc) return json({ error: 'Dịch vụ không tồn tại' }, 404);
        const qty = Number(quantity);
        if (!link || !Number.isFinite(qty) || qty < (svc.min_order || 1) || qty > (svc.max_order || 1e8)) {
          return json({ error: 'SL không hợp lệ' }, 400);
        }
        const charge = Math.max(
          1,
          Math.round(Math.ceil((qty / 1000) * Number(svc.rate_per_1k || 0)) * (1 - Number(user.discount || 0) / 100))
        );
        if (Number(user.balance || 0) < charge) return json({ error: 'Không đủ số dư' }, 400);

        await qRun(env, 'UPDATE users SET balance=balance-? WHERE id=?', [charge, user.id]);
        await logBalance(env, user.id, 'order', -charge, `Đặt ${svc.name} (${qty})`);

        let extId = '';
        if (svc.external_service_id) {
          try {
            const r = await callProvider(env, {
              action: 'add',
              service: String(svc.external_service_id),
              link: String(link).trim(),
              quantity: String(qty),
            });
            if (r.error) {
              await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [charge, user.id]);
              await logBalance(env, user.id, 'refund', charge, `Hoàn do provider lỗi: ${r.error}`);
              return json({ error: r.error }, 400);
            }
            extId = String(r.order || '');
          } catch (e) {
            await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [charge, user.id]);
            await logBalance(env, user.id, 'refund', charge, 'Hoàn do mất kết nối provider');
            return json({ error: e.message }, 502);
          }
        }

        await qRun(
          env,
          'INSERT INTO orders (user_id,service_id,service_name,link,quantity,charge,status,external_id) VALUES (?,?,?,?,?,?,?,?)',
          [user.id, svc.id, svc.name, String(link).trim(), qty, charge, 'processing', extId]
        );

        const uRow = await qFirst(env, 'SELECT referred_by FROM users WHERE id=?', [user.id]);
        const pct = Number(settings.ref_commission || 0);
        if (uRow?.referred_by && pct > 0) {
          const bonus = Math.max(1, Math.round((charge * pct) / 100));
          await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [bonus, uRow.referred_by]);
          await logBalance(env, uRow.referred_by, 'referral', bonus, `Ref #${user.id}`);
        }
        return json({ ok: true, charge, external_id: extId });
      }

      if (pathname === '/api/orders/refund' && request.method === 'POST') {
        const { id } = await request.json().catch(() => ({}));
        const o = await qFirst(env, 'SELECT * FROM orders WHERE id=? AND user_id=?', [Number(id), user.id]);
        if (!o || ['refunded', 'completed'].includes(o.status)) return json({ error: 'Không thể hoàn' }, 400);
        if (o.external_id) {
          try {
            await callProvider(env, { action: 'refill', order: String(o.external_id) });
          } catch {}
        }
        await qRun(env, "UPDATE orders SET status='refunded' WHERE id=?", [o.id]);
        await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [o.charge, user.id]);
        await logBalance(env, user.id, 'refund', o.charge, `Hoàn #${o.id}`);
        return json({ ok: true });
      }

      if (pathname === '/api/deposits' && request.method === 'GET') {
        return json({
          deposits: await qAll(env, 'SELECT * FROM deposits WHERE user_id=? ORDER BY id DESC LIMIT 50', [user.id]),
        });
      }

      if (pathname === '/api/deposits' && request.method === 'POST') {
        const amt = Number((await request.json().catch(() => ({}))).amount);
        if (!Number.isFinite(amt) || amt < 2000) return json({ error: 'Tối thiểu 2.000đ' }, 400);
        const code = 'SMM' + user.id + Math.floor(100000 + Math.random() * 900000);
        await qRun(env, 'INSERT INTO deposits (user_id,code,amount,method) VALUES (?,?,?,?)', [
          user.id,
          code,
          amt,
          'MSB_VIETQR',
        ]);
        return json({ ok: true, code, amount: amt });
      }

      if (pathname === '/api/tickets' && request.method === 'GET') {
        return json({
          tickets: await qAll(env, 'SELECT * FROM tickets WHERE user_id=? ORDER BY id DESC LIMIT 50', [user.id]),
        });
      }

      if (pathname === '/api/tickets' && request.method === 'POST') {
        const { order_id, subject, message } = await request.json().catch(() => ({}));
        if (!subject || !message) return json({ error: 'Thiếu dữ liệu' }, 400);
        await qRun(env, 'INSERT INTO tickets (user_id,order_id,subject,message,status) VALUES (?,?,?,?,?)', [
          user.id,
          String(order_id || ''),
          String(subject).trim(),
          String(message).trim(),
          'open',
        ]);
        return json({ ok: true });
      }

      if (pathname.startsWith('/api/admin/')) {
        if (user.role !== 'admin') return json({ error: 'Forbidden' }, 403);

        if (pathname === '/api/admin/overview') {
          const u = await qFirst(env, 'SELECT COUNT(*) AS c, COALESCE(SUM(balance),0) AS bal FROM users');
          const o = await qFirst(env, 'SELECT COUNT(*) AS c, COALESCE(SUM(charge),0) AS rev FROM orders');
          const d = await qFirst(env, "SELECT COUNT(*) AS c FROM deposits WHERE status='pending'");
          return json({
            stats: {
              users: u?.c || 0,
              balance: u?.bal || 0,
              orders: o?.c || 0,
              revenue: o?.rev || 0,
              pendingDeposits: d?.c || 0,
            },
            deposits: await qAll(env, 'SELECT * FROM deposits ORDER BY id DESC LIMIT 50'),
            services: await qAll(env, 'SELECT * FROM services ORDER BY id ASC'),
            orders: await qAll(env, 'SELECT * FROM orders ORDER BY id DESC LIMIT 80'),
            tickets: await qAll(env, 'SELECT * FROM tickets ORDER BY id DESC LIMIT 50'),
            users: await qAll(env, 'SELECT id,email,role,balance,discount FROM users ORDER BY id DESC LIMIT 100'),
          });
        }

        if (pathname === '/api/admin/provider/sync' && request.method === 'POST') {
          const list = await callProvider(env, { action: 'services' });
          if (!Array.isArray(list)) return json({ error: 'Invalid provider list' }, 400);
          const mk = 1 + Number(settings.price_markup || 20) / 100;
          let synced = 0;
          for (const s of list.slice(0, 300)) {
            const extId = Number(s.service);
            if (!extId) continue;
            const rate = Math.max(100, Math.round(Number(s.rate || 0) * mk));
            const cat = String(s.category || 'General');
            const name = String(s.name || `Service ${extId}`);
            const ex = await qFirst(env, 'SELECT id FROM services WHERE external_service_id=?', [extId]);
            if (ex) {
              await qRun(
                env,
                'UPDATE services SET platform=?,category=?,name=?,rate_per_1k=?,min_order=?,max_order=?,active=1 WHERE id=?',
                [detectPlatform(cat, name), cat, name, rate, Number(s.min || 100), Number(s.max || 1e5), ex.id]
              );
            } else {
              await qRun(
                env,
                'INSERT INTO services (platform,category,name,rate_per_1k,min_order,max_order,description,speed,warranty,active,external_service_id) VALUES (?,?,?,?,?,?,?,?,?,1,?)',
                [
                  detectPlatform(cat, name),
                  cat,
                  name,
                  rate,
                  Number(s.min || 100),
                  Number(s.max || 1e5),
                  cat,
                  'API',
                  s.refill ? 'Refill' : 'Không bảo hành',
                  extId,
                ]
              );
            }
            synced++;
          }
          return json({ ok: true, synced });
        }

        if (pathname === '/api/admin/provider/balance' && request.method === 'GET') {
          return json({ balance: await callProvider(env, { action: 'balance' }) });
        }

        if (pathname === '/api/admin/settings' && request.method === 'POST') {
          for (const [k, v] of Object.entries(await request.json().catch(() => ({})))) {
            await qRun(
              env,
              'INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
              [k, String(v ?? '')]
            );
          }
          return json({ ok: true });
        }

        if (pathname === '/api/admin/services' && request.method === 'POST') {
          const s = await request.json().catch(() => ({}));
          if (!s.name) return json({ error: 'Thiếu tên dịch vụ' }, 400);
          if (s.id) {
            await qRun(
              env,
              'UPDATE services SET platform=?,category=?,name=?,rate_per_1k=?,min_order=?,max_order=?,active=?,external_service_id=? WHERE id=?',
              [
                s.platform || 'Khác',
                s.category || 'General',
                String(s.name).trim(),
                Number(s.rate_per_1k || 1000),
                Number(s.min_order || 100),
                Number(s.max_order || 100000),
                Number(s.active ?? 1),
                s.external_service_id ? Number(s.external_service_id) : null,
                Number(s.id),
              ]
            );
          } else {
            await qRun(
              env,
              'INSERT INTO services (platform,category,name,rate_per_1k,min_order,max_order,description,speed,warranty,active,external_service_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
              [
                s.platform || 'Khác',
                s.category || 'General',
                String(s.name).trim(),
                Number(s.rate_per_1k || 1000),
                Number(s.min_order || 100),
                Number(s.max_order || 100000),
                s.description || '',
                s.speed || 'Nhanh',
                s.warranty || 'Không bảo hành',
                Number(s.active ?? 1),
                s.external_service_id ? Number(s.external_service_id) : null,
              ]
            );
          }
          return json({ ok: true });
        }

        if (pathname === '/api/admin/deposits/approve' && request.method === 'POST') {
          const { id, action } = await request.json().catch(() => ({}));
          const dep = await qFirst(env, "SELECT * FROM deposits WHERE id=? AND status='pending'", [Number(id)]);
          if (!dep) return json({ error: 'Invalid' }, 400);
          if (action === 'approve') {
            await qRun(env, "UPDATE deposits SET status='approved' WHERE id=?", [dep.id]);
            await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [dep.amount, dep.user_id]);
            await logBalance(env, dep.user_id, 'deposit', dep.amount, `Duyệt ${dep.code}`);
          } else {
            await qRun(env, "UPDATE deposits SET status='rejected' WHERE id=?", [dep.id]);
          }
          return json({ ok: true });
        }

        if (pathname === '/api/admin/orders/status' && request.method === 'POST') {
          const { id, status } = await request.json().catch(() => ({}));
          const o = await qFirst(env, 'SELECT * FROM orders WHERE id=?', [Number(id)]);
          if (!o) return json({ error: 'Không tìm thấy đơn' }, 404);
          await qRun(env, 'UPDATE orders SET status=? WHERE id=?', [String(status), o.id]);
          if (status === 'refunded' && o.status !== 'refunded') {
            await qRun(env, 'UPDATE users SET balance=balance+? WHERE id=?', [o.charge, o.user_id]);
            await logBalance(env, o.user_id, 'refund', o.charge, `Admin hoàn đơn #${o.id}`);
          }
          return json({ ok: true });
        }

        if (pathname === '/api/admin/tickets/reply' && request.method === 'POST') {
          const { id, reply, status } = await request.json().catch(() => ({}));
          await qRun(env, 'UPDATE tickets SET reply=?,status=? WHERE id=?', [
            String(reply || ''),
            String(status || 'answered'),
            Number(id),
          ]);
          return json({ ok: true });
        }

        if (pathname === '/api/admin/users/update' && request.method === 'POST') {
          const { id, role, discount, add_balance } = await request.json().catch(() => ({}));
          const delta = Number(add_balance || 0);
          await qRun(env, 'UPDATE users SET role=?,discount=?,balance=balance+? WHERE id=?', [
            String(role || 'user'),
            Number(discount || 0),
            delta,
            Number(id),
          ]);
          if (delta !== 0) {
            await logBalance(env, Number(id), 'admin_adjust', delta, 'Admin điều chỉnh số dư');
          }
          return json({ ok: true });
        }
      }

      return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    } catch (e) {
      return new Response('WORKER_ERR: ' + (e?.message || String(e)), { status: 500 });
    }
  },

  async scheduled(_e, env) {
    await qRun(env, "DELETE FROM sessions WHERE expires_at<=datetime('now')");
    await syncOrdersFromProvider(env);
  },
};

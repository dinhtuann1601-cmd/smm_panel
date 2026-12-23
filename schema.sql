CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  balance REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider_service_id TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  rate REAL NOT NULL,
  min_qty INTEGER NOT NULL DEFAULT 10,
  max_qty INTEGER NOT NULL DEFAULT 100000,
  is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  service_id INTEGER NOT NULL,
  provider_order_id TEXT,
  link TEXT NOT NULL,
  quantity INTEGER NOT NULL,
  charge REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  order_code INTEGER NOT NULL UNIQUE,
  amount REAL NOT NULL,
  checkout_url TEXT,
  qr_code TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

INSERT OR IGNORE INTO services (provider_service_id, name, category, rate, min_qty, max_qty, is_active) VALUES
('201', '[FB] Like bài viết VN - Nhanh', 'Facebook', 25, 50, 50000, 1),
('202', '[FB] Follow trang cá nhân / Profile', 'Facebook', 45, 100, 100000, 1),
('203', '[FB VIP] VIP Like tháng (30 ngày)', 'Facebook Vip', 350, 1, 10, 1),
('301', '[TT] Tim video TikTok - Giá rẻ', 'TikTok', 12, 100, 1000000, 1),
('302', '[TT] Follow kênh TikTok', 'TikTok', 55, 100, 500000, 1),
('401', '[IG] Like ảnh Instagram', 'Instagram', 18, 50, 200000, 1),
('501', '[YT] View YouTube retention', 'Youtube', 40, 500, 1000000, 1),
('601', '[TG] Member nhóm Telegram', 'Telegram', 60, 100, 100000, 1),
('701', '[SP] Follow Shopee', 'Shopee', 30, 100, 50000, 1),
('801', '[GG] Traffic / Map', 'Google', 120, 10, 10000, 1);

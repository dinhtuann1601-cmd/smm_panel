CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  balance REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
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
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (service_id) REFERENCES services(id)
);

CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  order_code INTEGER NOT NULL UNIQUE,
  amount REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

INSERT OR IGNORE INTO users (id, email, balance)
VALUES (1, 'demo@smm.local', 100000);

INSERT OR IGNORE INTO services (provider_service_id, name, category, rate, min_qty, max_qty, is_active)
VALUES
  ('101', 'TikTok Views - Nhanh', 'TikTok', 15, 100, 1000000, 1),
  ('102', 'Instagram Likes - Chất lượng', 'Instagram', 45, 50, 100000, 1);
INSERT OR IGNORE INTO services (provider_service_id, name, category, rate, min_qty, max_qty, is_active) VALUES
('201', 'Like bài viết VN', 'Facebook', 25, 50, 50000, 1),
('202', 'Follow trang cá nhân', 'Facebook', 45, 100, 100000, 1),
('203', 'VIP Like tháng (30 ngày)', 'Facebook Vip', 350, 1, 10, 1),
('301', 'Tim video TikTok', 'TikTok', 12, 100, 1000000, 1),
('302', 'Follow kênh TikTok', 'TikTok', 55, 100, 500000, 1),
('401', 'Like ảnh Instagram', 'Instagram', 18, 50, 200000, 1),
('501', 'View YouTube retention', 'Youtube', 40, 500, 1000000, 1),
('601', 'Member nhóm Telegram', 'Telegram', 60, 100, 100000, 1),
('701', 'Follow Shopee', 'Shopee', 30, 100, 50000, 1),
('801', 'Đánh giá Map / Traffic', 'Google', 120, 10, 10000, 1);

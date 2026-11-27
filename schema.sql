CREATE TABLE IF NOT EXISTS transactions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 transaction_id TEXT NOT NULL UNIQUE,
 amount INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL,
 provider_reference TEXT,
 checkout_url TEXT,
 qris_string TEXT,
 raw_payload TEXT,
 created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transactions_status ON transactions(status);
CREATE INDEX IF NOT EXISTS idx_transactions_created ON transactions(created_at);

CREATE TABLE IF NOT EXISTS auth_keys (
    auth_key_id INTEGER PRIMARY KEY,
    key         BLOB NOT NULL,
    user_id     INTEGER,
    expires_at  INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_keys_user ON auth_keys (user_id);

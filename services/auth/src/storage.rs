use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthKey {
    pub auth_key_id: i64,
    pub key: Vec<u8>,
    pub user_id: Option<i64>,
    pub expires_at: Option<i64>,
}

pub struct AuthStore {
    connection: Mutex<Connection>,
}

impl AuthStore {
    pub fn open(path: &str) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        connection.execute_batch(include_str!("../migrations/0001_auth.sql"))?;
        Ok(Self { connection: Mutex::new(connection) })
    }

    pub fn put(&self, auth_key: &AuthKey) -> Result<(), StoreError> {
        let connection = self.connection.lock().expect("store lock");
        connection.execute(
            "INSERT INTO auth_keys (auth_key_id, key, user_id, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(auth_key_id) DO UPDATE SET
                 key = excluded.key,
                 user_id = COALESCE(excluded.user_id, auth_keys.user_id),
                 expires_at = excluded.expires_at",
            params![auth_key.auth_key_id, auth_key.key, auth_key.user_id, auth_key.expires_at, now_seconds()],
        )?;
        Ok(())
    }

    pub fn bind(&self, auth_key_id: i64, user_id: i64) -> Result<bool, StoreError> {
        let connection = self.connection.lock().expect("store lock");
        let updated = connection.execute(
            "UPDATE auth_keys SET user_id = ?2 WHERE auth_key_id = ?1",
            params![auth_key_id, user_id],
        )?;
        Ok(updated > 0)
    }

    pub fn get(&self, auth_key_id: i64) -> Result<Option<AuthKey>, StoreError> {
        let connection = self.connection.lock().expect("store lock");
        let record = connection
            .query_row(
                "SELECT auth_key_id, key, user_id, expires_at FROM auth_keys WHERE auth_key_id = ?1",
                params![auth_key_id],
                |row| {
                    Ok(AuthKey {
                        auth_key_id: row.get(0)?,
                        key: row.get(1)?,
                        user_id: row.get(2)?,
                        expires_at: row.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }
}

fn now_seconds() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: i64) -> AuthKey {
        AuthKey { auth_key_id: id, key: vec![7u8; 256], user_id: None, expires_at: None }
    }

    #[test]
    fn put_get_and_bind() {
        let store = AuthStore::open(":memory:").expect("open");
        assert_eq!(store.get(1).expect("get"), None);
        store.put(&key(1)).expect("put");
        let stored = store.get(1).expect("get").expect("found");
        assert_eq!(stored.auth_key_id, 1);
        assert_eq!(stored.user_id, None);

        assert!(store.bind(1, 42).expect("bind"));
        assert_eq!(store.get(1).expect("get").expect("found").user_id, Some(42));

        assert!(!store.bind(9, 42).expect("bind missing"));
    }

    #[test]
    fn put_is_idempotent_and_keeps_binding() {
        let store = AuthStore::open(":memory:").expect("open");
        store.put(&key(3)).expect("put");
        store.bind(3, 5).expect("bind");
        store.put(&key(3)).expect("put again");
        assert_eq!(store.get(3).expect("get").expect("found").user_id, Some(5));
    }
}

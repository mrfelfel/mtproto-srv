use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use mtproto_proto::auth::auth_service_client::AuthServiceClient;
use mtproto_proto::auth::{BindAuthKeyRequest, PutAuthKeyRequest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthKeyRecord {
    pub auth_key_id: i64,
    pub key: [u8; 256],
    pub user_id: Option<i64>,
    pub expires_at: Option<i64>,
}

pub trait AuthDirectory: Send + Sync {
    fn put_auth_key(&self, record: &AuthKeyRecord) -> Result<(), String>;
    fn bind_auth_key(&self, auth_key_id: i64, user_id: i64) -> Result<(), String>;
}

#[derive(Default)]
pub struct MemoryDirectory {
    keys: Mutex<HashMap<i64, AuthKeyRecord>>,
}

impl AuthDirectory for MemoryDirectory {
    fn put_auth_key(&self, record: &AuthKeyRecord) -> Result<(), String> {
        self.keys.lock().expect("directory lock").insert(record.auth_key_id, record.clone());
        Ok(())
    }

    fn bind_auth_key(&self, auth_key_id: i64, user_id: i64) -> Result<(), String> {
        let mut keys = self.keys.lock().expect("directory lock");
        match keys.get_mut(&auth_key_id) {
            Some(record) => {
                record.user_id = Some(user_id);
                Ok(())
            }
            None => Err("auth key not found".to_owned()),
        }
    }
}

pub struct GrpcDirectory {
    runtime: tokio::runtime::Runtime,
    client: Mutex<AuthServiceClient<tonic::transport::Channel>>,
}

impl GrpcDirectory {
    pub fn connect(url: &str) -> Result<Arc<Self>, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("runtime: {err}"))?;
        let client = runtime.block_on(async {
            let channel = tonic::transport::Channel::from_shared(url.to_owned())
                .map_err(|err| format!("invalid auth service url: {err}"))?
                .connect()
                .await
                .map_err(|err| format!("cannot reach auth service at {url}: {err}"))?;
            Ok::<_, String>(AuthServiceClient::new(channel))
        })?;
        Ok(Arc::new(Self { runtime, client: Mutex::new(client) }))
    }
}

impl AuthDirectory for GrpcDirectory {
    fn put_auth_key(&self, record: &AuthKeyRecord) -> Result<(), String> {
        let message = PutAuthKeyRequest {
            auth_key_id: record.auth_key_id,
            key: record.key.to_vec(),
            user_id: record.user_id,
            expires_at: record.expires_at,
        };
        let mut client = self.client.lock().expect("client lock").clone();
        self.runtime.block_on(async move {
            client.put_auth_key(message).await.map(|_| ()).map_err(|err| err.to_string())
        })
    }

    fn bind_auth_key(&self, auth_key_id: i64, user_id: i64) -> Result<(), String> {
        let message = BindAuthKeyRequest { auth_key_id, user_id };
        let mut client = self.client.lock().expect("client lock").clone();
        self.runtime
            .block_on(async move { client.bind_auth_key(message).await.map(|_| ()).map_err(|err| err.to_string()) })
    }
}

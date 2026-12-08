use std::sync::Arc;

use tonic::{Request, Response, Status};

use mtproto_proto::auth::auth_service_server::AuthService;
use mtproto_proto::auth::{
    BindAuthKeyRequest, BindAuthKeyResponse, GetAuthKeyRequest, GetAuthKeyResponse, PutAuthKeyRequest,
    PutAuthKeyResponse,
};

use crate::storage::{AuthKey, AuthStore};

const AUTH_KEY_LEN: usize = 256;

pub struct AuthApi {
    store: Arc<AuthStore>,
}

impl AuthApi {
    pub fn new(store: Arc<AuthStore>) -> Self {
        Self { store }
    }
}

#[tonic::async_trait]
impl AuthService for AuthApi {
    async fn put_auth_key(
        &self,
        request: Request<PutAuthKeyRequest>,
    ) -> Result<Response<PutAuthKeyResponse>, Status> {
        let message = request.into_inner();
        if message.key.len() != AUTH_KEY_LEN {
            return Err(Status::invalid_argument(format!(
                "auth key must be {AUTH_KEY_LEN} bytes, got {}",
                message.key.len()
            )));
        }
        let record = AuthKey {
            auth_key_id: message.auth_key_id,
            key: message.key,
            user_id: message.user_id,
            expires_at: message.expires_at,
        };
        self.store.put(&record).map_err(|err| Status::internal(err.to_string()))?;
        Ok(Response::new(PutAuthKeyResponse {}))
    }

    async fn bind_auth_key(
        &self,
        request: Request<BindAuthKeyRequest>,
    ) -> Result<Response<BindAuthKeyResponse>, Status> {
        let message = request.into_inner();
        let bound = self
            .store
            .bind(message.auth_key_id, message.user_id)
            .map_err(|err| Status::internal(err.to_string()))?;
        if !bound {
            return Err(Status::not_found("auth key not found"));
        }
        Ok(Response::new(BindAuthKeyResponse {}))
    }

    async fn get_auth_key(
        &self,
        request: Request<GetAuthKeyRequest>,
    ) -> Result<Response<GetAuthKeyResponse>, Status> {
        let message = request.into_inner();
        let record = self
            .store
            .get(message.auth_key_id)
            .map_err(|err| Status::internal(err.to_string()))?;
        Ok(Response::new(match record {
            Some(record) => GetAuthKeyResponse {
                found: true,
                key: record.key,
                user_id: record.user_id,
                expires_at: record.expires_at,
            },
            None => GetAuthKeyResponse { found: false, key: Vec::new(), user_id: None, expires_at: None },
        }))
    }
}

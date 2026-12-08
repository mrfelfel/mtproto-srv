use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use num_bigint::BigUint;

use mtproto_core::auth_key::AuthKey;
use mtproto_core::crypto::{
    KNOWN_DH_PRIME, SecureRandom, aes_ige_decrypt, aes_ige_encrypt, check_g_a_or_b, handshake_tmp_aes,
    is_probable_prime, sha1, sha1_parts, sha256, sha256_parts, to_fixed_be,
};
use mtproto_core::message::{decode_plain_message, encode_plain_message};
use mtproto_core::msg_id::MsgIdGenerator;
use mtproto_core::tl::mtproto::{
    ClientDhInnerData, DhGenKind, PqInnerData, ResPq, ServerDhInnerData, ServerDhParams, SetClientDhParamsAnswer,
};
use mtproto_core::tl::{Reader, TlRead, TlWrite, ids};

use crate::key::ServerKey;

#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("malformed plain message")]
    Message,
    #[error("malformed TL object")]
    Tl,
    #[error("unexpected constructor {0:#010x} in the current state")]
    UnexpectedConstructor(u32),
    #[error("nonce mismatch")]
    NonceMismatch,
    #[error("unknown RSA fingerprint")]
    UnknownFingerprint,
    #[error("client answered with a different pq")]
    BadPq,
    #[error("cannot decrypt the RSA block")]
    RsaDecrypt,
    #[error("answer hash mismatch")]
    BadHash,
    #[error("diffie-hellman value is out of range")]
    DhRange,
    #[error("auth key is malformed")]
    BadAuthKey,
}

pub struct Outcome {
    pub auth_key: AuthKey,
    pub salt: i64,
    pub dc: i32,
    #[allow(dead_code)]
    pub expires_in: Option<i32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    WaitingReqPq,
    WaitingReqDh,
    WaitingSetClientDh,
    Done,
}

pub struct ServerHandshake {
    key: Arc<ServerKey>,
    state: State,
    msg_ids: MsgIdGenerator,
    nonce: [u8; 16],
    server_nonce: [u8; 16],
    new_nonce: [u8; 32],
    pq: Vec<u8>,
    p: Vec<u8>,
    q: Vec<u8>,
    b: BigUint,
    dc: i32,
    expires_in: Option<i32>,
    outcome: Option<Outcome>,
}

impl ServerHandshake {
    pub fn new(key: Arc<ServerKey>) -> Self {
        Self {
            key,
            state: State::WaitingReqPq,
            msg_ids: MsgIdGenerator::new(),
            nonce: [0; 16],
            server_nonce: [0; 16],
            new_nonce: [0; 32],
            pq: Vec::new(),
            p: Vec::new(),
            q: Vec::new(),
            b: BigUint::default(),
            dc: 0,
            expires_in: None,
            outcome: None,
        }
    }

    pub fn fingerprint(&self) -> i64 {
        self.key.fingerprint()
    }

    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }

    pub fn take_outcome(&mut self) -> Option<Outcome> {
        self.outcome.take()
    }

    pub fn handle(&mut self, packet: &[u8], rng: &mut impl SecureRandom) -> Result<Option<Vec<u8>>, HandshakeError> {
        let message = decode_plain_message(packet).map_err(|_| HandshakeError::Message)?;
        let mut reader = Reader::new(message.body);
        let constructor = reader.read_u32().map_err(|_| HandshakeError::Tl)?;
        match (self.state, constructor) {
            (State::WaitingReqPq, ids::REQ_PQ_MULTI) => self.req_pq(&mut reader, rng).map(Some),
            (State::WaitingReqDh, ids::REQ_DH_PARAMS) => self.req_dh_params(&mut reader, rng).map(Some),
            (State::WaitingSetClientDh, ids::SET_CLIENT_DH_PARAMS) => self.set_client_dh_params(&mut reader).map(Some),
            _ => Err(HandshakeError::UnexpectedConstructor(constructor)),
        }
    }

    fn reply(&mut self, body: Vec<u8>) -> Vec<u8> {
        let msg_id = self.msg_ids.next(now_seconds()) | 1;
        encode_plain_message(msg_id, &body)
    }

    fn req_pq(&mut self, reader: &mut Reader<'_>, rng: &mut impl SecureRandom) -> Result<Vec<u8>, HandshakeError> {
        self.nonce = reader.read_int128().map_err(|_| HandshakeError::Tl)?;
        rng.fill(&mut self.server_nonce);
        let (p, q) = generate_pq(rng)?;
        self.pq = (&p * &q).to_bytes_be();
        self.p = p.to_bytes_be();
        self.q = q.to_bytes_be();
        self.state = State::WaitingReqDh;
        let body = ResPq {
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            pq: self.pq.clone(),
            fingerprints: vec![self.key.fingerprint()],
        }
        .to_bytes();
        Ok(self.reply(body))
    }

    fn req_dh_params(
        &mut self,
        reader: &mut Reader<'_>,
        rng: &mut impl SecureRandom,
    ) -> Result<Vec<u8>, HandshakeError> {
        let nonce = reader.read_int128().map_err(|_| HandshakeError::Tl)?;
        let server_nonce = reader.read_int128().map_err(|_| HandshakeError::Tl)?;
        let p = reader.read_bytes().map_err(|_| HandshakeError::Tl)?.to_vec();
        let q = reader.read_bytes().map_err(|_| HandshakeError::Tl)?.to_vec();
        let fingerprint = reader.read_i64().map_err(|_| HandshakeError::Tl)?;
        let encrypted = reader.read_bytes().map_err(|_| HandshakeError::Tl)?.to_vec();

        if nonce != self.nonce || server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        if fingerprint != self.key.fingerprint() {
            return Err(HandshakeError::UnknownFingerprint);
        }
        if BigUint::from_bytes_be(&p) * BigUint::from_bytes_be(&q) != BigUint::from_bytes_be(&self.pq) {
            return Err(HandshakeError::BadPq);
        }

        let inner = decrypt_inner_data(&self.key, &encrypted)?;
        if inner.nonce != self.nonce || inner.server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }
        if BigUint::from_bytes_be(&inner.pq) != BigUint::from_bytes_be(&self.pq) {
            return Err(HandshakeError::BadPq);
        }
        let returned_p = BigUint::from_bytes_be(&inner.p);
        let returned_q = BigUint::from_bytes_be(&inner.q);
        if &returned_p * &returned_q != BigUint::from_bytes_be(&self.pq) {
            return Err(HandshakeError::BadPq);
        }
        self.new_nonce = inner.new_nonce;
        self.dc = inner.dc;
        self.expires_in = inner.expires_in;

        let prime = BigUint::from_bytes_be(&KNOWN_DH_PRIME);
        let mut b_bytes = [0u8; 256];
        rng.fill(&mut b_bytes);
        self.b = BigUint::from_bytes_be(&b_bytes);
        let g_b = BigUint::from(3u32).modpow(&self.b, &prime);

        let inner_dh = ServerDhInnerData {
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            g: 3,
            dh_prime: KNOWN_DH_PRIME.to_vec(),
            g_a: g_b.to_bytes_be(),
            server_time: now_seconds() as i32,
        };
        let inner_bytes = inner_dh.to_bytes();
        let mut answer = sha1(&inner_bytes).to_vec();
        answer.extend_from_slice(&inner_bytes);
        let unpadded = answer.len();
        answer.resize(unpadded.div_ceil(16) * 16, 0);
        rng.fill(&mut answer[unpadded..]);
        let tmp = handshake_tmp_aes(&self.new_nonce, &self.server_nonce);
        aes_ige_encrypt(&tmp.key, &tmp.iv, &mut answer).map_err(|_| HandshakeError::BadHash)?;

        self.state = State::WaitingSetClientDh;
        let body = ServerDhParams::Ok {
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            encrypted_answer: answer,
        }
        .to_bytes();
        Ok(self.reply(body))
    }

    fn set_client_dh_params(&mut self, reader: &mut Reader<'_>) -> Result<Vec<u8>, HandshakeError> {
        let nonce = reader.read_int128().map_err(|_| HandshakeError::Tl)?;
        let server_nonce = reader.read_int128().map_err(|_| HandshakeError::Tl)?;
        let mut data = reader.read_bytes().map_err(|_| HandshakeError::Tl)?.to_vec();
        if nonce != self.nonce || server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }

        let tmp = handshake_tmp_aes(&self.new_nonce, &self.server_nonce);
        aes_ige_decrypt(&tmp.key, &tmp.iv, &mut data).map_err(|_| HandshakeError::BadHash)?;
        if data.len() < 20 {
            return Err(HandshakeError::BadHash);
        }
        let hash = data[..20].to_vec();
        let encoded = &data[20..];
        let mut inner_reader = Reader::new(encoded);
        let inner = ClientDhInnerData::read_from(&mut inner_reader).map_err(|_| HandshakeError::Tl)?;
        let consumed = inner_reader.position();
        if sha1(&encoded[..consumed]) != hash[..] {
            return Err(HandshakeError::BadHash);
        }
        if inner.nonce != self.nonce || inner.server_nonce != self.server_nonce {
            return Err(HandshakeError::NonceMismatch);
        }

        let prime = BigUint::from_bytes_be(&KNOWN_DH_PRIME);
        let g_a = BigUint::from_bytes_be(&inner.g_b);
        check_g_a_or_b(&g_a, &prime).map_err(|_| HandshakeError::DhRange)?;
        let key = to_fixed_be::<256>(&g_a.modpow(&self.b, &prime)).ok_or(HandshakeError::BadAuthKey)?;
        let auth_key = AuthKey::new(key);

        let mut salt = [0u8; 8];
        for (byte, (a, b)) in salt.iter_mut().zip(self.nonce.iter().zip(self.server_nonce.iter())) {
            *byte = a ^ b;
        }
        let new_nonce_hash = sha1_parts(&[&self.new_nonce, &[1u8], &auth_key.aux_hash().to_le_bytes()]);
        self.outcome = Some(Outcome {
            auth_key,
            salt: i64::from_le_bytes(salt),
            dc: self.dc,
            expires_in: self.expires_in,
        });
        self.state = State::Done;

        let body = SetClientDhParamsAnswer {
            kind: DhGenKind::Ok,
            nonce: self.nonce,
            server_nonce: self.server_nonce,
            new_nonce_hash: new_nonce_hash[4..20].try_into().expect("16 bytes"),
        }
        .to_bytes();
        Ok(self.reply(body))
    }
}

fn decrypt_inner_data(key: &ServerKey, encrypted: &[u8]) -> Result<PqInnerData, HandshakeError> {
    let block = key.decrypt_block(encrypted).ok_or(HandshakeError::RsaDecrypt)?;
    let aes_hash = sha256(&block[32..]);
    let mut temp_key = [0u8; 32];
    for index in 0..32 {
        temp_key[index] = block[index] ^ aes_hash[index];
    }
    let mut data_with_hash = block[32..].to_vec();
    aes_ige_decrypt(&temp_key, &[0u8; 32], &mut data_with_hash).map_err(|_| HandshakeError::BadHash)?;
    if data_with_hash.len() != 224 {
        return Err(HandshakeError::BadHash);
    }
    let mut data_with_padding = data_with_hash[..192].to_vec();
    data_with_padding.reverse();
    if sha256_parts(&[&temp_key, &data_with_padding]) != data_with_hash[192..] {
        return Err(HandshakeError::BadHash);
    }
    let mut reader = Reader::new(&data_with_padding);
    PqInnerData::read_from(&mut reader).map_err(|_| HandshakeError::Tl)
}

fn generate_pq(rng: &mut impl SecureRandom) -> Result<(BigUint, BigUint), HandshakeError> {
    let p = random_small_prime(rng);
    loop {
        let q = random_small_prime(rng);
        if q != p {
            return Ok((p, q));
        }
    }
}

fn random_small_prime(rng: &mut impl SecureRandom) -> BigUint {
    loop {
        let mut bytes = [0u8; 4];
        rng.fill(&mut bytes);
        let value = u32::from_be_bytes(bytes) | (1 << 30) | 1;
        let candidate = BigUint::from(value);
        if is_probable_prime(&candidate, 16, rng) {
            return candidate;
        }
    }
}

fn now_seconds() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

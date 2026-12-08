use mtproto_core::auth_key::AuthKey;
use mtproto_core::crypto::{SecureRandom, Side};
use mtproto_core::message::{MessageHeader, PaddingPolicy, decrypt_message, encrypt_message};
use mtproto_core::msg_id::MsgIdGenerator;
use mtproto_core::tl::mtproto::{ContainerMessage, ServiceMessage, write_container};
use mtproto_core::tl::Writer;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("packet does not decrypt")]
    Decrypt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingMessage {
    pub msg_id: i64,
    pub seq_no: i32,
    pub body: Vec<u8>,
}

impl IncomingMessage {
    pub fn constructor(&self) -> Option<u32> {
        self.body.get(..4).map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }
}

pub enum Outgoing {
    Content(Vec<u8>),
    Service(Vec<u8>),
}

pub struct ServerSession {
    auth_key: AuthKey,
    salt: i64,
    session_id: i64,
    msg_ids: MsgIdGenerator,
    seq_no: i32,
}

impl ServerSession {
    pub fn new(auth_key: AuthKey, salt: i64) -> Self {
        Self { auth_key, salt, session_id: 0, msg_ids: MsgIdGenerator::new(), seq_no: 0 }
    }

    pub fn decode(&mut self, packet: &[u8]) -> Result<Vec<IncomingMessage>, SessionError> {
        let decrypted = decrypt_message(&self.auth_key, packet, Side::Client).map_err(|_| SessionError::Decrypt)?;
        let header = decrypted.header;
        self.session_id = header.session_id;
        let body = decrypted.body();
        match ServiceMessage::parse(body) {
            Ok(ServiceMessage::Container(children)) => Ok(children
                .into_iter()
                .map(|child| IncomingMessage {
                    msg_id: child.msg_id,
                    seq_no: child.seqno,
                    body: child.body.to_vec(),
                })
                .collect()),
            _ => Ok(vec![IncomingMessage { msg_id: header.msg_id, seq_no: header.seq_no, body: body.to_vec() }]),
        }
    }

    pub fn seal(&mut self, items: Vec<Outgoing>, now: f64, rng: &mut impl SecureRandom) -> Vec<u8> {
        let mut messages: Vec<(i64, i32, Vec<u8>)> = Vec::new();
        for item in items {
            let content_related = matches!(item, Outgoing::Content(_));
            let body = match item {
                Outgoing::Content(body) | Outgoing::Service(body) => body,
            };
            let msg_id = self.msg_ids.next(now) | 1;
            let seq_no = if content_related {
                let seq_no = self.seq_no;
                self.seq_no += 2;
                seq_no | 1
            } else {
                self.seq_no
            };
            messages.push((msg_id, seq_no, body));
        }
        let (msg_id, seq_no, body) = if messages.len() == 1 {
            messages.pop().expect("one message")
        } else {
            let children: Vec<ContainerMessage<'_>> = messages
                .iter()
                .map(|(msg_id, seq_no, body)| ContainerMessage { msg_id: *msg_id, seqno: *seq_no, body })
                .collect();
            let mut writer = Writer::new();
            write_container(&mut writer, &children);
            let container_id = self.msg_ids.next(now) | 1;
            let seq_no = self.seq_no;
            (container_id, seq_no, writer.into_inner())
        };
        let header = MessageHeader { salt: self.salt, session_id: self.session_id, msg_id, seq_no };
        encrypt_message(&self.auth_key, &header, &body, Side::Server, PaddingPolicy::default(), rng).data
    }
}

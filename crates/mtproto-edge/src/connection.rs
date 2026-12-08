use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mtproto_core::crypto::OsRandom;
use mtproto_core::tl::{Writer, ids};
use mtproto_core::transport::{FrameDecoder, Framing, Incoming, InputBuffer, encode_frame};

use crate::auth_directory::{AuthDirectory, AuthKeyRecord};
use crate::handshake::{HandshakeError, ServerHandshake};
use crate::key::ServerKey;
use crate::session::{Outgoing, ServerSession};
use crate::transport::detect_framing;

const READ_CHUNK: usize = 8192;

fn now_seconds() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

pub fn serve(mut stream: TcpStream, key: Arc<ServerKey>, directory: Arc<dyn AuthDirectory>) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut buffer = InputBuffer::new();
    let mut chunk = [0u8; READ_CHUNK];
    let mut rng = OsRandom::default();

    let framing = loop {
        if let Some(framing) = detect_framing(buffer.as_slice()) {
            break framing;
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend(&chunk[..read]);
    };
    buffer.consume(match framing {
        Framing::Abridged => 1,
        _ => 4,
    });
    let decoder = FrameDecoder::new(framing);
    let mut handshake = ServerHandshake::new(key);
    let mut session: Option<ServerSession> = None;

    loop {
        let frame = match decoder.decode(&mut buffer) {
            Ok(frame) => frame,
            Err(err) => return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string())),
        };
        let reply = match frame {
            Some(Incoming::Packet(payload)) => match session.take() {
                Some(mut active) => {
                    let reply = handle_encrypted(&mut active, &payload, now_seconds(), &mut rng)?;
                    session = Some(active);
                    reply
                }
                None => {
                    let reply = handshake
                        .handle(&payload, &mut rng)
                        .map_err(|err: HandshakeError| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
                    if let Some(outcome) = handshake.take_outcome() {
                        let now = now_seconds();
                        let record = AuthKeyRecord {
                            auth_key_id: outcome.auth_key.id() as i64,
                            key: *outcome.auth_key.bytes(),
                            user_id: None,
                            expires_at: outcome.expires_in.map(|seconds| now as i64 + i64::from(seconds)),
                        };
                        if let Err(err) = directory.put_auth_key(&record) {
                            eprintln!("auth directory: {err}");
                        }
                        session = Some(ServerSession::new(outcome.auth_key, outcome.salt));
                    }
                    reply
                }
            },
            Some(_) => None,
            None => {
                let read = stream.read(&mut chunk)?;
                if read == 0 {
                    return Ok(());
                }
                buffer.extend(&chunk[..read]);
                continue;
            }
        };
        if let Some(reply) = reply {
            let mut out = Vec::with_capacity(reply.len() + 8);
            encode_frame(framing, &reply, false, &mut rng, &mut out);
            stream.write_all(&out)?;
        }
    }
}

fn handle_encrypted(
    session: &mut ServerSession,
    packet: &[u8],
    now: f64,
    rng: &mut impl mtproto_core::crypto::SecureRandom,
) -> io::Result<Option<Vec<u8>>> {
    let messages = session
        .decode(packet)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let mut replies = Vec::new();
    let mut acknowledged = Vec::new();
    for message in &messages {
        if message.seq_no & 1 == 1 {
            acknowledged.push(message.msg_id);
        }
        match message.constructor() {
            Some(ids::PING) | Some(ids::PING_DELAY_DISCONNECT) => {
                let Some(ping_id) = message.body.get(4..12) else { continue };
                let mut writer = Writer::new();
                writer.write_u32(ids::PONG);
                writer.write_i64(message.msg_id);
                writer.write_i64(i64::from_le_bytes(ping_id.try_into().expect("8 bytes")));
                replies.push(Outgoing::Content(writer.into_inner()));
            }
            _ => {}
        }
    }
    if !acknowledged.is_empty() {
        let mut writer = Writer::new();
        writer.write_u32(ids::MSGS_ACK);
        writer.write_i64_vector(&acknowledged);
        replies.push(Outgoing::Service(writer.into_inner()));
    }
    if replies.is_empty() {
        return Ok(None);
    }
    Ok(Some(session.seal(replies, now, rng)))
}

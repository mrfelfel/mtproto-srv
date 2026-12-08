use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

use mtproto_core::crypto::{SecureRandom, Side};
use mtproto_core::message::decrypt_message;
use mtproto_core::test_support::server_peer::{Outgoing, ServerPeer};
use mtproto_core::test_support::{ServerHandshake, ServerHandshakeBehavior};
use mtproto_core::tl::mtproto::ServiceMessage;
use mtproto_core::tl::{Writer, ids};
use mtproto_core::transport::{FrameDecoder, Incoming, InputBuffer, encode_frame};

use crate::transport::detect_framing;

const READ_CHUNK: usize = 8192;

struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&mut self, buffer: &mut [u8]) {
        getrandom::fill(buffer).expect("os randomness");
    }
}

fn now_seconds() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

pub fn serve(mut stream: TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut buffer = InputBuffer::new();
    let mut chunk = [0u8; READ_CHUNK];
    let mut rng = OsRandom;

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
        mtproto_core::transport::Framing::Abridged => 1,
        _ => 4,
    });
    let decoder = FrameDecoder::new(framing);
    let mut handshake = ServerHandshake::new(ServerHandshakeBehavior { live_time: true, ..Default::default() });
    let mut peer: Option<ServerPeer> = None;

    loop {
        let frame = match decoder.decode(&mut buffer) {
            Ok(frame) => frame,
            Err(err) => return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string())),
        };
        let reply = match frame {
            Some(Incoming::Packet(payload)) => {
                if peer.is_some() {
                    handle_encrypted(peer.as_mut().expect("checked above"), &payload)
                } else {
                    let reply = handshake.handle(&payload, &mut rng);
                    if let Some(outcome) = handshake.outcome.take() {
                        let mut established = ServerPeer::new(outcome.auth_key, now_seconds());
                        established.salt = outcome.server_salt;
                        peer = Some(established);
                    }
                    reply
                }
            }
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

fn handle_encrypted(peer: &mut ServerPeer, packet: &[u8]) -> Option<Vec<u8>> {
    let decrypted = decrypt_message(&peer.auth_key, packet, Side::Client).ok()?;
    let header = decrypted.header;
    peer.session_id = header.session_id;
    let body = decrypted.body();

    let messages: Vec<(i64, Vec<u8>)> = match ServiceMessage::parse(body) {
        Ok(ServiceMessage::Container(children)) => {
            children.into_iter().map(|child| (child.msg_id, child.body.to_vec())).collect()
        }
        _ => vec![(header.msg_id, body.to_vec())],
    };

    let mut replies = Vec::new();
    for (msg_id, body) in messages {
        let Some(constructor) = body.get(..4) else { continue };
        let constructor = u32::from_le_bytes(constructor.try_into().expect("4 bytes"));
        match constructor {
            ids::PING | ids::PING_DELAY_DISCONNECT => {
                let Some(ping_id) = body.get(4..12) else { continue };
                let mut writer = Writer::new();
                writer.write_u32(ids::PONG);
                writer.write_i64(msg_id);
                writer.write_i64(i64::from_le_bytes(ping_id.try_into().expect("8 bytes")));
                replies.push(Outgoing::Content(writer.into_inner()));
            }
            _ => {}
        }
    }

    if replies.is_empty() { None } else { Some(peer.encode(replies)) }
}

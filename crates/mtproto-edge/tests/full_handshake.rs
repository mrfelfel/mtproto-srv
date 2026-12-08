use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mtproto_core::crypto::{OsRandom, Side};
use mtproto_core::handshake::{Handshake, HandshakeConfig, HandshakeStep};
use mtproto_core::message::{MessageHeader, PaddingPolicy, decrypt_message, encrypt_message};
use mtproto_core::tl::mtproto::ServiceMessage;
use mtproto_core::tl::{Writer, ids};
use mtproto_edge::Server;
use mtproto_edge::key::ServerKey;

fn test_key() -> Arc<ServerKey> {
    static KEY: OnceLock<Arc<ServerKey>> = OnceLock::new();
    KEY.get_or_init(|| {
        Arc::new(ServerKey::from_private_pem(include_str!("fixtures/test_key.pem")).expect("fixture key"))
    })
    .clone()
}

#[test]
#[ignore = "generates a 2048-bit key in-process and takes several seconds"]
fn generates_a_loadable_key() {
    let key = ServerKey::generate(&mut OsRandom::default());
    let loaded = ServerKey::from_private_pem(&key.to_private_pem()).expect("parse generated key");
    assert_eq!(key.fingerprint(), loaded.fingerprint());
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

fn write_abridged(stream: &mut TcpStream, payload: &[u8]) {
    assert_eq!(payload.len() % 4, 0, "payload must be 4-byte aligned");
    let quarter = payload.len() / 4;
    assert!(quarter < 0x7f, "frame too large for abridged transport");
    let mut framed = vec![quarter as u8];
    framed.extend_from_slice(payload);
    stream.write_all(&framed).expect("write frame");
}

fn read_abridged(stream: &mut TcpStream) -> Vec<u8> {
    stream.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    let mut marker = [0u8; 1];
    stream.read_exact(&mut marker).expect("frame marker");
    let quarter = if marker[0] & 0x7f == 0x7f {
        let mut rest = [0u8; 3];
        stream.read_exact(&mut rest).expect("frame length");
        u32::from_le_bytes([rest[0], rest[1], rest[2], 0]) as usize
    } else {
        (marker[0] & 0x7f) as usize
    };
    let mut payload = vec![0u8; quarter * 4];
    stream.read_exact(&mut payload).expect("frame payload");
    payload
}

#[test]
fn private_key_pem_roundtrips() {
    let key = test_key();
    let pem = key.to_private_pem();
    let loaded = ServerKey::from_private_pem(&pem).expect("parse generated key");
    assert_eq!(key.fingerprint(), loaded.fingerprint());
    assert_eq!(key.to_public_pem(), loaded.to_public_pem());
}

#[test]
fn completes_handshake_and_answers_ping() {
    let key = test_key();
    let server = Server::bind("127.0.0.1:0", Arc::clone(&key)).expect("bind ephemeral");
    let addr = server.local_addr().expect("local addr").to_string();
    std::thread::spawn(move || {
        let _ = server.serve_forever();
    });

    let mut stream = TcpStream::connect(&addr).expect("connect");
    stream.write_all(&[0xef]).expect("abridged tag");
    let mut rng = OsRandom::default();
    let config = HandshakeConfig {
        dc_id: 2,
        temp_key_expires_in: None,
        public_keys: vec![key.public().clone()],
    };
    let (mut handshake, first) = Handshake::start(config, now(), &mut rng);
    write_abridged(&mut stream, &first);

    let mut result = None;
    for _ in 0..8 {
        let payload = read_abridged(&mut stream);
        match handshake.on_packet(&payload, now(), None, &mut rng).expect("handshake step") {
            HandshakeStep::Send(packet) => write_abridged(&mut stream, &packet),
            HandshakeStep::Done(done) => {
                result = Some(done);
                break;
            }
        }
    }
    let result = result.expect("handshake completes");

    let seconds = now().floor() as i64;
    let msg_id = (seconds << 32) | 2;
    let header = MessageHeader { salt: result.server_salt, session_id: 0x0102_0304_0506_0708u64 as i64, msg_id, seq_no: 1 };
    let mut body = Writer::new();
    body.write_u32(ids::PING);
    body.write_i64(0x1234);
    let packet = encrypt_message(
        &result.auth_key,
        &header,
        &body.into_inner(),
        Side::Client,
        PaddingPolicy::default(),
        &mut rng,
    );
    write_abridged(&mut stream, &packet.data);

    let reply = read_abridged(&mut stream);
    let decrypted = decrypt_message(&result.auth_key, &reply, Side::Server).expect("decrypt reply");
    let parts: Vec<&[u8]> = match ServiceMessage::parse(decrypted.body()).expect("parse reply") {
        ServiceMessage::Container(children) => children.into_iter().map(|child| child.body).collect(),
        _ => vec![decrypted.body()],
    };

    let mut pong = None;
    let mut acknowledged = Vec::new();
    for part in parts {
        match ServiceMessage::parse(part).expect("parse part") {
            ServiceMessage::Pong { msg_id: pong_msg_id, ping_id } => pong = Some((pong_msg_id, ping_id)),
            ServiceMessage::MsgsAck(ids) => acknowledged = ids,
            other => panic!("unexpected service message {other:?}"),
        }
    }
    assert_eq!(pong, Some((msg_id, 0x1234)));
    assert_eq!(acknowledged, vec![msg_id]);
}

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use mtproto_core::message::{decode_plain_message, encode_plain_message};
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

fn start_server() -> String {
    let server = Server::bind("127.0.0.1:0", test_key()).expect("bind ephemeral");
    let addr = server.local_addr().expect("local addr").to_string();
    std::thread::spawn(move || {
        let _ = server.serve_forever();
    });
    addr
}

fn req_pq_multi() -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32(ids::REQ_PQ_MULTI);
    writer.write_int128(&[9u8; 16]);
    encode_plain_message(12345678, &writer.into_inner())
}

fn abridged_frame(payload: &[u8]) -> Vec<u8> {
    assert_eq!(payload.len() % 4, 0, "payload must be 4-byte aligned");
    let quarter = payload.len() / 4;
    let mut framed = vec![0xef, quarter as u8];
    framed.extend_from_slice(payload);
    framed
}

fn intermediate_frame(payload: &[u8]) -> Vec<u8> {
    let mut framed = 0xeeee_eeeeu32.to_le_bytes().to_vec();
    framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    framed.extend_from_slice(payload);
    framed
}

fn read_abridged(stream: &mut TcpStream) -> Vec<u8> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut marker = [0u8; 1];
    stream.read_exact(&mut marker).expect("frame marker");
    let mut payload = vec![0u8; marker[0] as usize * 4];
    stream.read_exact(&mut payload).expect("frame payload");
    payload
}

fn read_intermediate(stream: &mut TcpStream) -> Vec<u8> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).expect("frame length");
    let mut payload = vec![0u8; u32::from_le_bytes(header) as usize];
    stream.read_exact(&mut payload).expect("frame payload");
    payload
}

fn assert_is_res_pq(payload: &[u8]) {
    let message = decode_plain_message(payload).expect("plain message");
    assert_eq!(&message.body[..4], &ids::RES_PQ.to_le_bytes(), "expected resPQ");
}

#[test]
fn answers_req_pq_multi_over_abridged() {
    let addr = start_server();
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.write_all(&abridged_frame(&req_pq_multi())).expect("write");
    assert_is_res_pq(&read_abridged(&mut stream));
}

#[test]
fn answers_req_pq_multi_over_intermediate() {
    let addr = start_server();
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.write_all(&intermediate_frame(&req_pq_multi())).expect("write");
    assert_is_res_pq(&read_intermediate(&mut stream));
}

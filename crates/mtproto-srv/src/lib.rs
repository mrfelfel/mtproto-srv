#![forbid(unsafe_code)]

pub mod connection;
pub mod handshake;
pub mod key;
pub mod session;
pub mod transport;

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;

use key::ServerKey;

pub struct Server {
    listener: TcpListener,
    key: Arc<ServerKey>,
}

impl Server {
    pub fn bind(addr: &str, key: Arc<ServerKey>) -> std::io::Result<Self> {
        Ok(Self { listener: TcpListener::bind(addr)?, key })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn fingerprint(&self) -> i64 {
        self.key.fingerprint()
    }

    pub fn serve_forever(self) -> std::io::Result<()> {
        for stream in self.listener.incoming() {
            match stream {
                Ok(stream) => {
                    let key = Arc::clone(&self.key);
                    thread::spawn(move || {
                        if let Err(err) = connection::serve(stream, key) {
                            eprintln!("connection error: {err}");
                        }
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

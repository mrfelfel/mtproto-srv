#![forbid(unsafe_code)]

pub mod connection;
pub mod transport;

use std::net::{SocketAddr, TcpListener};
use std::thread;

pub struct Server {
    listener: TcpListener,
}

impl Server {
    pub fn bind(addr: &str) -> std::io::Result<Self> {
        Ok(Self { listener: TcpListener::bind(addr)? })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn serve_forever(self) -> std::io::Result<()> {
        for stream in self.listener.incoming() {
            match stream {
                Ok(stream) => {
                    thread::spawn(move || {
                        if let Err(err) = connection::serve(stream) {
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

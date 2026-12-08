use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use mtproto_core::crypto::OsRandom;

use mtproto_edge::Server;
use mtproto_edge::auth_directory::{AuthDirectory, GrpcDirectory, MemoryDirectory};
use mtproto_edge::key::ServerKey;

fn main() -> ExitCode {
    let mut addr = "127.0.0.1:2443".to_owned();
    let mut key_path = PathBuf::from("server.key");
    let mut auth_url: Option<String> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--key" => match args.next() {
                Some(path) => key_path = PathBuf::from(path),
                None => {
                    eprintln!("--key requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--auth" => match args.next() {
                Some(url) => auth_url = Some(url),
                None => {
                    eprintln!("--auth requires a url");
                    return ExitCode::FAILURE;
                }
            },
            other => addr = other.to_owned(),
        }
    }

    let key = match load_or_generate(&key_path) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("failed to load key {}: {err}", key_path.display());
            return ExitCode::FAILURE;
        }
    };
    let public_path = key_path.with_extension("pub.pem");
    println!("server fingerprint: {:#018x}", key.fingerprint() as u64);
    println!("public key: {}", public_path.display());

    let directory: Arc<dyn AuthDirectory> = match auth_url {
        Some(url) => match GrpcDirectory::connect(&url) {
            Ok(directory) => directory,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
        },
        None => Arc::new(MemoryDirectory::default()),
    };

    let server = match Server::bind_with(&addr, Arc::new(key), directory) {
        Ok(server) => server,
        Err(err) => {
            eprintln!("failed to bind {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };
    let local = server.local_addr().expect("bound socket has an address");
    println!("mtproto-srv listening on {local}");
    match server.serve_forever() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("server error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn load_or_generate(path: &Path) -> io::Result<ServerKey> {
    if path.exists() {
        let pem = fs::read_to_string(path)?;
        return ServerKey::from_private_pem(&pem).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
    }
    let key = ServerKey::generate(&mut OsRandom::default());
    fs::write(path, key.to_private_pem())?;
    let public_path = path.with_extension("pub.pem");
    fs::write(&public_path, key.to_public_pem())?;
    println!("generated a new RSA key at {} (public key: {})", path.display(), public_path.display());
    Ok(key)
}

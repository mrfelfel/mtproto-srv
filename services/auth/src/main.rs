mod service;
mod storage;

use std::env;
use std::process::ExitCode;
use std::sync::Arc;

use tonic::transport::Server as GrpcServer;

use mtproto_proto::auth::auth_service_server::AuthServiceServer;
use service::AuthApi;
use storage::AuthStore;

#[tokio::main]
async fn main() -> ExitCode {
    let mut listen = "127.0.0.1:50051".to_owned();
    let mut database = "auth.db".to_owned();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => match args.next() {
                Some(value) => listen = value,
                None => return fail("--listen requires an address"),
            },
            "--db" => match args.next() {
                Some(value) => database = value,
                None => return fail("--db requires a path"),
            },
            other => listen = other.to_owned(),
        }
    }

    let address = match listen.parse() {
        Ok(address) => address,
        Err(err) => return fail(&format!("invalid address {listen}: {err}")),
    };
    let store = match AuthStore::open(&database) {
        Ok(store) => Arc::new(store),
        Err(err) => return fail(&format!("failed to open {database}: {err}")),
    };

    println!("auth-service listening on {address}, database {database}");
    let result = GrpcServer::builder()
        .add_service(AuthServiceServer::new(AuthApi::new(store)))
        .serve(address)
        .await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("server error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::FAILURE
}

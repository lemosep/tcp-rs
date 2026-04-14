use clap::Parser;
use std::net::SocketAddr;
use std::process::exit;
use tracing_subscriber;

use crate::server::Server;

mod server;

#[derive(Parser, Debug)]
#[command(name = "server")]
struct Args {
    // Server address
    #[arg(short = 'a', long = "address")]
    addr: SocketAddr,
}
fn main() {
    tracing_subscriber::fmt().init();

    let args = Args::parse();

    let mut server = Server::new(args.addr).unwrap();
    server.listen().unwrap();
    server.receive_segments().unwrap();

    exit(0);
}

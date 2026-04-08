use std::net::SocketAddr;

use clap::Parser;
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
fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt().init();

    let args = Args::parse();

    let mut server = Server::new(args.addr)?;
    server.accept()?;

    Ok(())
}

// @Copyright Eduardo Lemos Paschoalini.
// Licensed by the MIT license.

use clap::Parser;
use std::net::SocketAddr;
use tracing_subscriber;

use crate::client::Client;

pub mod client;

#[derive(Parser, Debug)]
#[command(name = "client")]
struct Args {
    //Client Address
    #[arg(short = 'c', long = "client")]
    client: SocketAddr,

    // Server Address
    #[arg(short = 's', long = "server")]
    server: SocketAddr,
}

fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    let mut client = Client::new(args.client, args.server)?;
    client.attempt_twh()?;

    let data = [0u8; 12288];
    client.send_data(&data)?;

    Ok(())
}

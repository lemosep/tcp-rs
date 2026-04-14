use clap::Parser;
use std::{net::SocketAddr, process::exit};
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

fn main() {
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    let mut client = Client::new(args.client, args.server).unwrap();
    client.attempt_twh().unwrap();

    let data = [0u8; 12288];
    client.send_data(&data).unwrap();
    exit(1);
}

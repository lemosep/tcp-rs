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

    // Change this for more visibility
    // 100 segments - 102400
    // 50 segments - 51200
    let data = [0u8; 20480];
    client.send_data(&data).unwrap();
    exit(1);
}

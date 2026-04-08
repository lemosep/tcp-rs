use std::io::{self};
use std::net::{SocketAddr, UdpSocket};

use rand::RngExt;
use tcp_header::TcpHeader;
use tracing::{debug, info, instrument};

pub struct Server {
    pub state: ServerState,
    pub addr: SocketAddr,
    pub peer_addr: Option<SocketAddr>,
    pub soc: UdpSocket,
    pub seq_num: u16,
    pub ack_num: u16,
}

impl Server {
    pub fn new(a: SocketAddr) -> io::Result<Self> {
        let soc = UdpSocket::bind(a)?;

        let isn = rand::rng().random::<u16>();

        Ok(Server {
            state: ServerState::Listening,
            addr: a,
            peer_addr: None,
            soc,
            seq_num: isn,
            ack_num: 0,
        })
    }

    /// ## Description
    /// Accepts the incoming connection from
    /// three-way handshake. It blocks until
    /// a connection is established.
    pub fn accept(&mut self) -> io::Result<()> {
        info!("listening for incoming connection");

        self.wait_syn()?;
        self.send_syn_ack()?;
        self.wait_ack()?;

        self.state = ServerState::Established;

        Ok(())
    }

    #[instrument(skip(self))]
    fn wait_syn(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];
        let (n, peer) = self.soc.recv_from(&mut buf)?;

        let hdr = TcpHeader::parse_slice(&buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

        debug!(?hdr, "received packet!");

        if !hdr.syn {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected SYN"));
        }

        info!(seq = hdr.seq_num, from = %peer, "received SYN");

        self.ack_num = hdr.seq_num.wrapping_add(1);
        self.peer_addr = Some(peer);
        self.state = ServerState::SynReceived;

        Ok(())
    }

    #[instrument(skip(self))]
    fn send_syn_ack(&mut self) -> io::Result<()> {
        let peer = self
            .peer_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no peer address"))?;

        let syn_ack = TcpHeader::syn_ack(self.seq_num, self.ack_num);

        info!(seq = self.seq_num, ack = self.ack_num, "sending SYN + ACK");

        let bytes = syn_ack
            .to_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

        self.soc.send_to(&bytes, peer)?;

        Ok(())
    }

    #[instrument(skip(self))]
    fn wait_ack(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];

        let (n, _) = self.soc.recv_from(&mut buf)?;

        let hdr = TcpHeader::parse_slice(&buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

        debug!(?hdr, "received packet");

        if !hdr.ack {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected ACK"));
        }

        if hdr.ack_num != self.seq_num.wrapping_add(1) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid acknowledgement nuber in ACK",
            ));
        }

        info!(seq = hdr.seq_num, ack = hdr.ack_num, "received valid ACK");

        self.seq_num = self.seq_num.wrapping_add(1);

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    Listening,
    SynReceived,
    Established,
}

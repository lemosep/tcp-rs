use rand::RngExt;
use std::{
    io::{self},
    net::{SocketAddr, UdpSocket},
};
use tcp_header::TcpHeader;
use tracing::{debug, info, instrument};

pub struct Client {
    pub state: ClientState,
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub soc: UdpSocket,
    pub seq_num: u16,
    pub ack_num: u16,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub mss: u32,
    pub last_byte_sent: u32,
    pub last_byte_acked: u32,
}

impl Client {
    pub fn new(c: SocketAddr, s: SocketAddr) -> std::io::Result<Self> {
        let soc = UdpSocket::bind(c)?;
        soc.connect(s)?;

        let isn = rand::rng().random::<u16>();

        Ok(Client {
            state: ClientState::Closed,
            client_addr: c,
            server_addr: s,
            soc,
            seq_num: isn,
            ack_num: 0,
            cwnd: todo!(),
            ssthresh: todo!(),
            mss: todo!(),
            last_byte_sent: todo!(),
            last_byte_acked: todo!(),
        })
    }

    /// ## Description
    /// Attempts the three way handshake with the server.
    pub fn attempt_twh(&mut self) -> io::Result<()> {
        info!("starting three-way handshake");

        self.send_syn()?;
        self.wait_syn_ack()?;
        self.send_ack()?;
        self.state = ClientState::Established;

        info!("connection established");

        Ok(())
    }

    /// ## Description
    /// The client will send the first segment from the TWH
    /// containing a SYN segment
    #[instrument(skip(self))]
    fn send_syn(&mut self) -> io::Result<()> {
        let syn = TcpHeader::syn(self.seq_num);

        info!(seq = self.seq_num, "sending SYN");

        let bytes = syn
            .to_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

        self.soc.send(&bytes)?;
        self.state = ClientState::SynSent;
        Ok(())
    }

    fn wait_syn_ack(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];
        let n = self.soc.recv(&mut buf)?;

        let hdr = TcpHeader::parse_slice(&buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

        debug!(?hdr, "received packet");

        if !(hdr.syn && hdr.ack) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Expected SYN + ACK",
            ));
        }

        if hdr.ack_num != self.seq_num.wrapping_add(1) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid acknowledgement number in SYN + ACK",
            ));
        }

        info!(
            seq = hdr.seq_num,
            ack = hdr.ack_num,
            "received valid SYN+ACK"
        );

        self.ack_num = hdr.seq_num.wrapping_add(1);
        self.seq_num = self.seq_num.wrapping_add(1);

        Ok(())
    }

    fn send_ack(&mut self) -> io::Result<()> {
        let ack = TcpHeader::ack(self.seq_num, self.ack_num);

        info!(seq = self.seq_num, ack = self.ack_num, "sending ACK");

        let bytes = ack
            .to_bytes()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;

        self.soc.send(&bytes)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Closed,
    SynSent,
    Established,
}

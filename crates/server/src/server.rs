use std::io::{self};
use std::net::{SocketAddr, UdpSocket};
use tcp_header::TcpHeader;
use tracing::{debug, info, instrument};
use utils::*;

pub struct Server {
    pub state: ServerState,
    pub peer_addr: Option<SocketAddr>,
    pub soc: UdpSocket,
    pub seq_num: u16,
    pub ack_num: u16,
    pub expected_seq: u16,
}

impl Server {
    pub fn new(a: SocketAddr) -> io::Result<Self> {
        let soc = UdpSocket::bind(a)?;

        let isn = generate_isn();

        Ok(Server {
            state: ServerState::Listening,
            peer_addr: None,
            soc,
            seq_num: isn,
            ack_num: 0,
            expected_seq: 0,
        })
    }

    /// ## Description
    /// Accepts the incoming connection from
    /// three-way handshake. It blocks until
    /// a connection is established.
    #[instrument(skip(self))]
    pub fn listen(&mut self) -> io::Result<()> {
        info!("listening for incoming connection");

        self.wait_syn()?;
        self.send_syn_ack()?;
        self.wait_ack()?;

        self.state = ServerState::Established;
        Ok(())
    }

    #[instrument(skip(self))]
    pub fn close_transfer(&mut self) -> io::Result<()> {
        info!("terminating transfer...");

        self.send_fin_ack()?;
        self.wait_ack()?;

        self.state = ServerState::Listening;
        Ok(())
    }

    #[instrument(skip(self))]
    fn wait_syn(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];
        let (n, peer) = self.soc.recv_from(&mut buf)?;

        let hdr = parse_tcp_header(&buf[..n])?;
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

        let bytes = header_to_bytes(&syn_ack)?;

        self.soc.send_to(&bytes, peer)?;
        Ok(())
    }

    #[instrument(skip(self))]
    fn send_fin_ack(&mut self) -> io::Result<()> {
        let fin_ack = TcpHeader::fin_ack(self.seq_num, self.ack_num);

        info!(seq = self.seq_num, ack = self.ack_num, "sending FIN + ACK");

        let peer = self
            .peer_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no peer"))?;

        let bytes = header_to_bytes(&fin_ack)?;
        self.soc.send_to(&bytes, peer)?;
        Ok(())
    }

    #[instrument(skip(self))]
    fn wait_ack(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];
        let (n, _) = self.soc.recv_from(&mut buf)?;

        let hdr = parse_tcp_header(&buf[..n])?;
        debug!(?hdr, "received packet");
        if !hdr.ack {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected ACK"));
        }
        validate_ack_num(hdr.ack_num, self.seq_num.wrapping_add(1))?;
        info!(seq = hdr.seq_num, ack = hdr.ack_num, "received valid ACK");

        self.seq_num = self.seq_num.wrapping_add(1);
        Ok(())
    }

    #[instrument(skip(self))]
    fn send_ack(&mut self, peer: SocketAddr) -> io::Result<()> {
        let ack = TcpHeader::ack(self.seq_num, self.expected_seq);
        let bytes = header_to_bytes(&ack)?;

        self.soc.send_to(&bytes, peer)?;

        Ok(())
    }

    #[instrument(skip(self))]
    pub fn receive_segments(&mut self) -> io::Result<()> {
        let mut recv_buf: Vec<u8> = Vec::new();
        self.expected_seq = self.ack_num;

        let peer = self
            .peer_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no peer"))?;

        loop {
            let mut buf = [0u8; 1500];
            let (n, _) = self.soc.recv_from(&mut buf)?;

            let hdr = parse_tcp_header(&buf[..n])?;
            if hdr.fin {
                self.ack_num = hdr.seq_num.wrapping_add(1);
                break;
            }

            // Everything after the 8-byte header is the payload
            let payload = &buf[8..n];

            if hdr.seq_num == self.expected_seq {
                // In order! Append and advance
                recv_buf.extend_from_slice(payload);
                self.expected_seq = self.expected_seq.wrapping_add(payload.len() as u16);

                self.send_ack(peer)?;
                info!(
                    ack = self.expected_seq,
                    received = recv_buf.len(),
                    "in-order segment, sent ACK"
                );
            } else {
                // Out of order duplicate - re-ACK with
                // what is expected
                self.send_ack(peer)?;
                info!(
                    got_seq = hdr.seq_num,
                    expected = self.expected_seq,
                    "out-of-order or duplicate, sent duplicate ACK"
                );
            }
        }
        info!(total_bytes = recv_buf.len(), "transfer complete");
        self.close_transfer()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    Listening,
    SynReceived,
    Established,
}

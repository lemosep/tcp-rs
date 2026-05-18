use rand::RngExt;
use std::collections::BTreeMap;
use std::io::{self};
use std::net::{SocketAddr, UdpSocket};
use tcp_header::TcpHeader;
use tracing::{debug, info, instrument, warn};
use utils::*;

const SIM_ACK_LOSS_RATE: f64 = 0.03;

pub struct Server {
    pub state: ServerState,
    pub peer_addr: Option<SocketAddr>,
    pub soc: UdpSocket,
    pub seq_num: u16,
    pub ack_num: u16,
    pub expected_seq: u16,
    pub out_of_order: BTreeMap<u16, Vec<u8>>,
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
            out_of_order: BTreeMap::new(),
        })
    }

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
        info!("terminating transfer");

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
        debug!(?hdr, "received packet");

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
        let peer = self.require_peer()?;
        let syn_ack = TcpHeader::syn_ack(self.seq_num, self.ack_num);
        info!(seq = self.seq_num, ack = self.ack_num, "sending SYN+ACK");
        self.soc.send_to(&header_to_bytes(&syn_ack)?, peer)?;
        Ok(())
    }

    #[instrument(skip(self))]
    fn send_fin_ack(&mut self) -> io::Result<()> {
        let peer = self.require_peer()?;
        let fin_ack = TcpHeader::fin_ack(self.seq_num, self.ack_num);
        info!(seq = self.seq_num, ack = self.ack_num, "sending FIN+ACK");
        self.soc.send_to(&header_to_bytes(&fin_ack)?, peer)?;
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
    pub fn receive_segments(&mut self) -> io::Result<()> {
        let mut recv_buf: Vec<u8> = Vec::new();
        self.expected_seq = self.ack_num;

        let peer = self.require_peer()?;

        loop {
            let mut buf = [0u8; 1500];
            let (n, _) = self.soc.recv_from(&mut buf)?;

            let hdr = parse_tcp_header(&buf[..n])?;

            if hdr.fin {
                // Sanity check: FIN with non-empty buffer, means
                // non treated losses
                if !self.out_of_order.is_empty() {
                    warn!(
                        pending = self.out_of_order.len(),
                        "FIN received with out-of-order buffer non-empty — undelivered gaps"
                    );
                }
                self.ack_num = hdr.seq_num.wrapping_add(1);
                break;
            }

            let payload = &buf[8..n];

            if hdr.seq_num == self.expected_seq {
                // IN ORDER PATH
                recv_buf.extend_from_slice(payload);
                self.expected_seq = self.expected_seq.wrapping_add(payload.len() as u16);

                let mut drained = 0u32;
                while let Some((&min_seq, _)) = self.out_of_order.iter().next() {
                    if min_seq != self.expected_seq {
                        break;
                    }
                    let (_, data) = self.out_of_order.pop_first().unwrap();
                    let len = data.len() as u16;
                    recv_buf.extend_from_slice(&data);
                    self.expected_seq = self.expected_seq.wrapping_add(len);
                    drained += 1;
                }

                if drained > 0 {
                    info!(
                        drained,
                        new_expected = self.expected_seq,
                        buffered_remaining = self.out_of_order.len(),
                        received_total = recv_buf.len(),
                        "in-order segment closed gap — drained buffered segments"
                    );
                } else {
                    info!(
                        ack = self.expected_seq,
                        received_total = recv_buf.len(),
                        "in-order segment — sending ACK"
                    );
                }

                self.send_ack(peer)?;
            } else {
                // OUT OF ORDER PATH
                if self.out_of_order.contains_key(&hdr.seq_num) {
                    warn!(
                        got_seq = hdr.seq_num,
                        expected = self.expected_seq,
                        "out-of-order segment (already buffered) — sending duplicate ACK"
                    );
                } else {
                    self.out_of_order.insert(hdr.seq_num, payload.to_vec());
                    warn!(
                        got_seq = hdr.seq_num,
                        expected = self.expected_seq,
                        buffered = self.out_of_order.len(),
                        "out-of-order segment — buffered, sending duplicate ACK"
                    );
                }
                self.send_ack(peer)?;
            }
        }

        info!(total_bytes = recv_buf.len(), "transfer complete");
        self.close_transfer()?;
        Ok(())
    }

    #[instrument(skip(self))]
    fn send_ack(&mut self, peer: SocketAddr) -> io::Result<()> {
        if SIM_ACK_LOSS_RATE > 0.0 && rand::rng().random_bool(SIM_ACK_LOSS_RATE) {
            warn!(
                ack = self.expected_seq,
                loss_rate = SIM_ACK_LOSS_RATE,
                "simulated ACK loss — ACK dropped"
            );
            return Ok(());
        }

        let ack = TcpHeader::ack(self.seq_num, self.expected_seq);
        self.soc.send_to(&header_to_bytes(&ack)?, peer)?;

        debug!(ack = self.expected_seq, "sent ACK");
        Ok(())
    }

    fn require_peer(&self) -> io::Result<SocketAddr> {
        self.peer_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no peer address"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    Listening,
    SynReceived,
    Established,
}

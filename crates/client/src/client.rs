use std::{
    collections::VecDeque,
    io::{self},
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
use tcp_header::TcpHeader;
use tracing::{debug, info, instrument};
use utils::*;

const MSS: usize = 1024;

pub struct Client {
    pub state: ClientState,
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub soc: UdpSocket,
    pub seq_num: u16,
    pub ack_num: u16,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub last_byte_sent: u32,
    pub last_byte_acked: u32,
}

impl Client {
    pub fn new(c: SocketAddr, s: SocketAddr) -> std::io::Result<Self> {
        let soc = UdpSocket::bind(c)?;
        soc.connect(s)?;

        let isn = generate_isn();

        Ok(Client {
            state: ClientState::Closed,
            client_addr: c,
            server_addr: s,
            soc,
            seq_num: isn,
            ack_num: 0,
            cwnd: 1024,
            ssthresh: 15360,
            last_byte_sent: 0,
            last_byte_acked: 0,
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
    /// Finishes established connection.
    fn close_connection(&mut self) -> io::Result<()> {
        info!("closing connection");

        self.send_fin()?;
        self.wait_fin_ack()?;
        self.send_ack()?;

        self.state = ClientState::Closed;

        info!("Connection closed, terminating process...");

        Ok(())
    }

    /// ## Description
    /// The client will send the first segment from the TWH
    /// containing a SYN segment
    #[instrument(skip(self))]
    fn send_syn(&mut self) -> io::Result<()> {
        let syn = TcpHeader::syn(self.seq_num);

        info!(seq = self.seq_num, ack = self.ack_num, "sending SYN");

        let bytes = header_to_bytes(&syn)?;

        self.soc.send(&bytes)?;

        self.state = ClientState::SynSent;
        Ok(())
    }

    #[instrument(skip(self))]
    fn wait_syn_ack(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];
        let n = self.soc.recv(&mut buf)?;

        let hdr = parse_tcp_header(&buf[..n])?;
        debug!(?hdr, "received packet");
        if !(hdr.syn && hdr.ack) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Expected SYN + ACK",
            ));
        }
        validate_ack_num(hdr.ack_num, self.seq_num.wrapping_add(1))?;

        info!(
            seq = hdr.seq_num,
            ack = hdr.ack_num,
            "received valid SYN+ACK"
        );

        self.ack_num = hdr.seq_num.wrapping_add(1);
        self.seq_num = self.seq_num.wrapping_add(1);

        Ok(())
    }

    #[instrument(skip(self))]
    fn send_fin(&mut self) -> io::Result<()> {
        let fin = TcpHeader::fin(self.seq_num, self.ack_num);
        let bytes = header_to_bytes(&fin)?;

        info!(seq = self.seq_num, ack = self.ack_num, "sending FIN");

        self.soc.send(&bytes)?;
        self.state = ClientState::FinSent;
        Ok(())
    }

    #[instrument(skip(self))]
    fn wait_fin_ack(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 1500];
        let n = self.soc.recv(&mut buf)?;

        let hdr = parse_tcp_header(&buf[..n])?;

        debug!(?hdr, "received packet");

        if !(hdr.fin && hdr.ack) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Expected FIN + ACK",
            ));
        }

        validate_ack_num(hdr.ack_num, self.seq_num.wrapping_add(1))?;

        info!(
            seq = hdr.seq_num,
            ack = hdr.ack_num,
            "received valid FIN+ACK"
        );

        self.ack_num = hdr.seq_num.wrapping_add(1);
        self.seq_num = self.seq_num.wrapping_add(1);
        Ok(())
    }

    #[instrument(skip(self))]
    fn send_ack(&mut self) -> io::Result<()> {
        let ack = TcpHeader::ack(self.seq_num, self.ack_num);

        info!(seq = self.seq_num, ack = self.ack_num, "sending ACK");

        let bytes = header_to_bytes(&ack)?;
        self.soc.send(&bytes)?;
        Ok(())
    }

    #[instrument(skip(self, data))]
    pub fn send_data(&mut self, data: &[u8]) -> io::Result<()> {
        let sgmts = segment_data(data, MSS);
        let mut in_flight: VecDeque<InFlightSegment> = VecDeque::new();
        let mut current_segment = 0;

        loop {
            // Send data as long as CWND isn't full and there's no more data to send.
            while (in_flight.len()) * MSS <= self.cwnd as usize && current_segment < sgmts.len() {
                let pl = &sgmts[current_segment];
                let seq_before = self.seq_num;

                self.send_data_segment(seq_before, pl)?;

                in_flight.push_back(InFlightSegment {
                    seq_num: seq_before,
                    data: pl.clone(),
                    sent_at: Instant::now(),
                });

                self.seq_num = self.seq_num.wrapping_add(pl.len() as u16);
                current_segment += 1;
            }

            // 500ms timeout
            self.soc
                .set_read_timeout(Some(Duration::from_millis(500)))?;

            // Two events can happen, either we receive an ack
            // or the given timeout expires, then retransmission.
            let mut buf = [0u8; 1500];
            match self.soc.recv_from(&mut buf) {
                Ok(n) => {
                    let hdr = parse_tcp_header(&buf[..n.0])?;

                    if !hdr.ack {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected ACK segment",
                        ));
                    }

                    while let Some(front) = in_flight.front() {
                        if front.seq_num.wrapping_add(front.data.len() as u16) <= hdr.ack_num {
                            in_flight.pop_front();
                        } else {
                            break;
                        }
                    }

                    if current_segment >= sgmts.len() && in_flight.is_empty() {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if let Some(oldest) = in_flight.front() {
                        info!(seq = oldest.seq_num, "timeout, retransmitting");
                        self.send_data_segment(oldest.seq_num, &oldest.data.clone())?;
                        // update sent_at so the next timeout is fresh
                        in_flight.front_mut().unwrap().sent_at = Instant::now();
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // No more packets to send nor to receive, close connection
        self.soc.set_read_timeout(None)?;
        self.close_connection()?;
        Ok(())
    }

    #[instrument(skip(self, payload))]
    fn send_data_segment(&self, seq: u16, payload: &[u8]) -> io::Result<()> {
        let mut sgmt: Vec<u8> = Vec::new();

        let data = TcpHeader::data(seq, self.ack_num, payload.len() as u16)
            .map_err(|e| header_error_to_io(e))?;

        let bytes = header_to_bytes(&data)?;

        sgmt.extend_from_slice(&bytes);
        sgmt.extend_from_slice(payload);

        self.soc.send(&sgmt)?;

        let len = payload.len();
        info!(seq, ack = self.ack_num, data_len = len, "sent data segment");

        Ok(())
    }
}

fn segment_data(data: &[u8], mss: usize) -> Vec<Vec<u8>> {
    data.chunks(mss).map(|c| c.to_vec()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Closed,
    SynSent,
    Established,
    FinSent,
}

pub struct InFlightSegment {
    pub seq_num: u16,
    pub data: Vec<u8>,
    pub sent_at: Instant,
}

use rand::RngExt;
use std::{
    collections::VecDeque,
    io::{self},
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
use tcp_header::TcpHeader;
use tracing::{debug, info, instrument, warn};
use utils::*;

const MSS: usize = 1024;

/// Simulated packet loss rate for initial sends (not retransmissions).
/// Set to 0.0 to disable loss simulation.
const SIM_LOSS_RATE: f64 = 0.1;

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
            cwnd: MSS as u32, // start at 1 MSS
            ssthresh: 15360,
            last_byte_sent: 0,
            last_byte_acked: 0,
        })
    }

    /// Returns whether we are currently in slow start or congestion avoidance.
    fn congestion_mode(&self) -> CongestionMode {
        if self.cwnd < self.ssthresh {
            CongestionMode::SlowStart
        } else {
            CongestionMode::CongestionAvoidance
        }
    }

    /// Grows CWND on each ACK according to the current congestion mode:
    /// - Slow start:           CWND += 1 MSS
    /// - Congestion avoidance: CWND += MSS² / CWND
    fn grow_cwnd(&mut self) {
        let old_cwnd = self.cwnd;
        let mode = self.congestion_mode();

        match mode {
            CongestionMode::SlowStart => {
                self.cwnd += MSS as u32;
                let new_mode = self.congestion_mode();
                if new_mode == CongestionMode::CongestionAvoidance {
                    info!(
                        old_cwnd = old_cwnd,
                        cwnd = self.cwnd,
                        ssthresh = self.ssthresh,
                        "CWND crossed ssthresh — switching to congestion avoidance"
                    );
                } else {
                    info!(
                        old_cwnd = old_cwnd,
                        cwnd = self.cwnd,
                        ssthresh = self.ssthresh,
                        mode = "slow_start",
                        "CWND grew by 1 MSS"
                    );
                }
            }
            CongestionMode::CongestionAvoidance => {
                // Increment = MSS² / CWND  (fractional increase per ACK)
                let increment = ((MSS * MSS) as u32).max(1) / self.cwnd.max(1);
                self.cwnd += increment;
                info!(
                    old_cwnd = old_cwnd,
                    cwnd = self.cwnd,
                    ssthresh = self.ssthresh,
                    increment,
                    mode = "congestion_avoidance",
                    "CWND grew"
                );
            }
        }
    }

    /// Reacts to a timeout: TCP Tahoe behaviour — halve ssthresh, reset CWND to 1 MSS.
    fn on_timeout(&mut self) {
        let old_cwnd = self.cwnd;
        let old_ssthresh = self.ssthresh;

        self.ssthresh = (self.cwnd / 2).max(2 * MSS as u32);
        self.cwnd = MSS as u32;

        warn!(
            old_cwnd,
            old_ssthresh,
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            "timeout: CWND reset to 1 MSS, ssthresh halved"
        );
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

        info!(
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            total_segments = sgmts.len(),
            "starting data transfer"
        );

        loop {
            // Send as many segments as CWND allows.
            while in_flight.len() * MSS <= self.cwnd as usize && current_segment < sgmts.len() {
                let pl = &sgmts[current_segment];
                let seq_before = self.seq_num;

                // simulate_loss=true only for the initial send; retransmissions always go through.
                self.send_data_segment(seq_before, pl, true)?;

                in_flight.push_back(InFlightSegment {
                    seq_num: seq_before,
                    data: pl.clone(),
                    sent_at: Instant::now(),
                });

                self.seq_num = self.seq_num.wrapping_add(pl.len() as u16);
                current_segment += 1;
            }

            // 500 ms receive timeout.
            self.soc
                .set_read_timeout(Some(Duration::from_millis(500)))?;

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

                    // Remove all segments acknowledged by this ACK.
                    let mut acked_count: u32 = 0;
                    while let Some(front) = in_flight.front() {
                        if front.seq_num.wrapping_add(front.data.len() as u16) <= hdr.ack_num {
                            in_flight.pop_front();
                            acked_count += 1;
                        } else {
                            break;
                        }
                    }

                    if acked_count > 0 {
                        info!(
                            ack_num = hdr.ack_num,
                            acked_segments = acked_count,
                            in_flight = in_flight.len(),
                            cwnd = self.cwnd,
                            ssthresh = self.ssthresh,
                            "ACK received"
                        );
                        self.grow_cwnd();
                    } else {
                        debug!(ack_num = hdr.ack_num, "duplicate or stale ACK, ignoring");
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
                        warn!(
                            seq = oldest.seq_num,
                            cwnd = self.cwnd,
                            ssthresh = self.ssthresh,
                            "timeout — retransmitting oldest in-flight segment"
                        );

                        // Adjust congestion window before retransmitting.
                        self.on_timeout();

                        let retransmit_seq = oldest.seq_num;
                        let retransmit_data = oldest.data.clone();

                        // Retransmissions bypass loss simulation.
                        self.send_data_segment(retransmit_seq, &retransmit_data, false)?;

                        // Reset the timer for this segment.
                        in_flight.front_mut().unwrap().sent_at = Instant::now();
                    }
                }

                Err(e) => return Err(e),
            }
        }

        info!(
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            "data transfer complete"
        );

        self.soc.set_read_timeout(None)?;
        self.close_connection()?;
        Ok(())
    }

    /// ## Description
    /// Sends a single data segment.
    ///
    /// When `simulate_loss` is `true` and `SIM_LOSS_RATE > 0.0`, the packet
    /// may be silently dropped to simulate network loss, triggering a timeout
    /// and retransmission on the next iteration.
    #[instrument(skip(self, payload))]
    fn send_data_segment(&self, seq: u16, payload: &[u8], simulate_loss: bool) -> io::Result<()> {
        if simulate_loss && SIM_LOSS_RATE > 0.0 {
            if rand::rng().random_bool(SIM_LOSS_RATE) {
                warn!(
                    seq,
                    loss_rate = SIM_LOSS_RATE,
                    "simulated packet loss — segment dropped"
                );
                return Ok(());
            }
        }

        let mut sgmt: Vec<u8> = Vec::new();

        let data = TcpHeader::data(seq, self.ack_num, payload.len() as u16)
            .map_err(|e| header_error_to_io(e))?;

        let bytes = header_to_bytes(&data)?;

        sgmt.extend_from_slice(&bytes);
        sgmt.extend_from_slice(payload);

        self.soc.send(&sgmt)?;

        info!(
            seq,
            ack = self.ack_num,
            data_len = payload.len(),
            "sent data segment"
        );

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionMode {
    SlowStart,
    CongestionAvoidance,
}

pub struct InFlightSegment {
    pub seq_num: u16,
    pub data: Vec<u8>,
    pub sent_at: Instant,
}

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
const RTO: Duration = Duration::from_millis(500);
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
    pub retransmit_count: u32,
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
            cwnd: MSS as u32,
            ssthresh: 15360,
            retransmit_count: 0,
            last_byte_sent: 0,
            last_byte_acked: 0,
        })
    }

    fn congestion_mode(&self) -> CongestionMode {
        if self.cwnd < self.ssthresh {
            CongestionMode::SlowStart
        } else {
            CongestionMode::CongestionAvoidance
        }
    }

    fn grow_cwnd(&mut self) {
        let old_cwnd = self.cwnd;
        let mode = self.congestion_mode();

        match mode {
            CongestionMode::SlowStart => {
                self.cwnd += MSS as u32;
                if self.congestion_mode() == CongestionMode::CongestionAvoidance {
                    info!(
                        old_cwnd,
                        cwnd = self.cwnd,
                        ssthresh = self.ssthresh,
                        "CWND crossed ssthresh — switching to congestion avoidance"
                    );
                } else {
                    info!(
                        old_cwnd,
                        cwnd = self.cwnd,
                        ssthresh = self.ssthresh,
                        mode = "slow_start",
                        "CWND grew by 1 MSS"
                    );
                }
            }
            CongestionMode::CongestionAvoidance => {
                let increment = ((MSS * MSS) as u32).max(1) / self.cwnd.max(1);
                self.cwnd += increment;
                info!(
                    old_cwnd,
                    cwnd = self.cwnd,
                    ssthresh = self.ssthresh,
                    increment,
                    mode = "congestion_avoidance",
                    "CWND grew"
                );
            }
        }
    }

    fn on_timeout(&mut self) {
        let old_cwnd = self.cwnd;
        let old_ssthresh = self.ssthresh;

        self.ssthresh = (self.cwnd / 2).max(2 * MSS as u32);
        self.cwnd = MSS as u32;
        self.retransmit_count += 1;

        warn!(
            old_cwnd,
            old_ssthresh,
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            retransmit_count = self.retransmit_count,
            "timeout: CWND reset to 1 MSS, ssthresh halved (TCP Tahoe)"
        );
    }

    pub fn attempt_twh(&mut self) -> io::Result<()> {
        info!("starting three-way handshake");

        self.send_syn()?;
        self.wait_syn_ack()?;
        self.send_ack()?;
        self.state = ClientState::Established;

        info!("connection established");

        Ok(())
    }

    fn close_connection(&mut self) -> io::Result<()> {
        info!("closing connection");

        self.send_fin()?;
        self.wait_fin_ack()?;
        self.send_ack()?;

        self.state = ClientState::Closed;

        info!("connection closed, terminating process");

        Ok(())
    }

    #[instrument(skip(self))]
    fn send_syn(&mut self) -> io::Result<()> {
        let syn = TcpHeader::syn(self.seq_num);
        info!(seq = self.seq_num, ack = self.ack_num, "sending SYN");
        self.soc.send(&header_to_bytes(&syn)?)?;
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
                "expected SYN+ACK",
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
        info!(seq = self.seq_num, ack = self.ack_num, "sending FIN");
        self.soc.send(&header_to_bytes(&fin)?)?;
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
                "expected FIN+ACK",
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
        self.soc.send(&header_to_bytes(&ack)?)?;
        Ok(())
    }

    #[instrument(skip(self, data))]
    pub fn send_data(&mut self, data: &[u8]) -> io::Result<()> {
        let sgmts = segment_data(data, MSS);
        let mut in_flight: VecDeque<InFlightSegment> = VecDeque::new();
        let mut current_segment = 0;
        let transfer_start = Instant::now();
        let mut total_bytes_acked: usize = 0;

        info!(
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            total_segments = sgmts.len(),
            total_bytes = data.len(),
            "starting data transfer"
        );

        loop {
            while in_flight.len() * MSS <= self.cwnd as usize && current_segment < sgmts.len() {
                let pl = &sgmts[current_segment];
                let seq_before = self.seq_num;

                self.send_data_segment(seq_before, pl, true)?;

                in_flight.push_back(InFlightSegment {
                    seq_num: seq_before,
                    data: pl.clone(),
                    sent_at: Instant::now(),
                });

                self.seq_num = self.seq_num.wrapping_add(pl.len() as u16);
                current_segment += 1;
            }

            self.soc.set_read_timeout(Some(RTO))?;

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

                    let rtt_ms = in_flight
                        .front()
                        .filter(|f| f.seq_num.wrapping_add(f.data.len() as u16) <= hdr.ack_num)
                        .map(|f| f.sent_at.elapsed().as_secs_f64() * 1000.0);

                    let mut acked_bytes: usize = 0;
                    while let Some(front) = in_flight.front() {
                        if front.seq_num.wrapping_add(front.data.len() as u16) <= hdr.ack_num {
                            acked_bytes += front.data.len();
                            in_flight.pop_front();
                        } else {
                            break;
                        }
                    }

                    if acked_bytes > 0 {
                        total_bytes_acked += acked_bytes;
                        let throughput_kbps = total_bytes_acked as f64
                            / transfer_start.elapsed().as_secs_f64()
                            / 1024.0;

                        info!(
                            ack_num = hdr.ack_num,
                            acked_bytes,
                            in_flight = in_flight.len(),
                            cwnd = self.cwnd,
                            ssthresh = self.ssthresh,
                            rtt_ms = rtt_ms.map(|r| format!("{:.2}", r)).unwrap_or_default(),
                            throughput_kbps = format!("{:.2}", throughput_kbps),
                            "ACK received"
                        );
                        self.grow_cwnd();
                    } else {
                        debug!(ack_num = hdr.ack_num, "duplicate or stale ACK — ignoring");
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
                            "RTO expired — retransmitting oldest in-flight segment"
                        );

                        self.on_timeout();

                        let retransmit_seq = oldest.seq_num;
                        let retransmit_data = oldest.data.clone();

                        self.send_data_segment(retransmit_seq, &retransmit_data, false)?;

                        in_flight.front_mut().unwrap().sent_at = Instant::now();
                    }
                }

                Err(e) => return Err(e),
            }
        }

        let elapsed = transfer_start.elapsed();
        let throughput_kbps = data.len() as f64 / elapsed.as_secs_f64() / 1024.0;

        info!(
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            retransmissions = self.retransmit_count,
            elapsed_ms = format!("{:.2}", elapsed.as_secs_f64() * 1000.0),
            throughput_kbps = format!("{:.2}", throughput_kbps),
            "data transfer complete"
        );

        self.soc.set_read_timeout(None)?;
        self.close_connection()?;
        Ok(())
    }

    #[instrument(skip(self, payload))]
    fn send_data_segment(&self, seq: u16, payload: &[u8], simulate_loss: bool) -> io::Result<()> {
        if simulate_loss && SIM_LOSS_RATE > 0.0 && rand::rng().random_bool(SIM_LOSS_RATE) {
            warn!(
                seq,
                loss_rate = SIM_LOSS_RATE,
                "simulated packet loss — segment dropped"
            );
            return Ok(());
        }

        let mut sgmt: Vec<u8> = Vec::new();
        let hdr =
            TcpHeader::data(seq, self.ack_num, payload.len() as u16).map_err(header_error_to_io)?;
        sgmt.extend_from_slice(&header_to_bytes(&hdr)?);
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

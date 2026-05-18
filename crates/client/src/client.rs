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
const DUP_ACK_THRESHOLD: u32 = 3;

const SEGMENTS_TO_DROP_ON_FIRST_SEND: &[u32] = &[4, 11, 13];

fn covers(ack_num: u16, point: u16) -> bool {
    ack_num.wrapping_sub(point) < (u16::MAX / 2)
}

pub struct Client {
    pub state: ClientState,
    pub congestion_mode: CongestionMode,
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
    pub soc: UdpSocket,
    pub seq_num: u16,
    pub ack_num: u16,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub retransmit_count: u32,
    pub dup_ack_count: u32,
    pub recovery_point: u16,
    pub first_send_count: u32,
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
            congestion_mode: CongestionMode::SlowStart,
            client_addr: c,
            server_addr: s,
            soc,
            seq_num: isn,
            ack_num: 0,
            cwnd: MSS as u32,
            ssthresh: 15360,
            retransmit_count: 0,
            dup_ack_count: 0,
            recovery_point: 0,
            first_send_count: 0,
            last_byte_sent: 0,
            last_byte_acked: 0,
        })
    }

    fn grow_cwnd(&mut self) {
        let old_cwnd = self.cwnd;
        match self.congestion_mode {
            CongestionMode::SlowStart => {
                self.cwnd += MSS as u32;
                if self.cwnd >= self.ssthresh {
                    self.congestion_mode = CongestionMode::CongestionAvoidance;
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
            CongestionMode::FastRecovery => {
                // No-op aqui. Inflação de cwnd em FR acontece inline,
                // por dup ACK, no laço de send_data.
            }
        }
    }

    fn on_timeout(&mut self) {
        let old_cwnd = self.cwnd;
        let old_ssthresh = self.ssthresh;
        let old_mode = self.congestion_mode;

        self.ssthresh = (self.cwnd / 2).max(2 * MSS as u32);
        self.cwnd = MSS as u32;
        self.retransmit_count += 1;
        self.dup_ack_count = 0;
        // Timeout SOBRESCREVE qualquer FR em curso: a evidência de pipe
        // funcionando não vale mais — voltamos pra slow start.
        self.congestion_mode = CongestionMode::SlowStart;

        warn!(
            old_cwnd,
            old_ssthresh,
            ?old_mode,
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            retransmit_count = self.retransmit_count,
            "timeout: CWND reset to 1 MSS, ssthresh halved, mode → slow_start"
        );
    }

    /// Entra em Fast Recovery após 3 dup ACKs:
    /// - Marca recovery_point (último byte enviado até agora)
    /// - Corta ssthresh pela metade da cwnd atual
    /// - Infla cwnd pra ssthresh + 3*MSS (os 3 dup ACKs = 3 segmentos que
    ///   saíram da rede, então "tem espaço" pra mandar mais)
    /// - Faz fast retransmit do segmento mais antigo não-ACK'd
    fn enter_fast_recovery(&mut self, in_flight: &VecDeque<InFlightSegment>) -> io::Result<()> {
        let old_cwnd = self.cwnd;
        let old_ssthresh = self.ssthresh;

        self.ssthresh = (self.cwnd / 2).max(2 * MSS as u32);
        self.cwnd = self.ssthresh + 3 * (MSS as u32);
        self.recovery_point = self.seq_num;
        self.congestion_mode = CongestionMode::FastRecovery;
        self.retransmit_count += 1;

        warn!(
            old_cwnd,
            old_ssthresh,
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            recovery_point = self.recovery_point,
            "3 dup ACKs — entering FAST RECOVERY"
        );

        if let Some(oldest) = in_flight.front() {
            let seq = oldest.seq_num;
            let data = oldest.data.clone();
            warn!(seq, "fast retransmit (no RTO wait)");
            self.send_data_segment(seq, &data, false)?;
        }
        Ok(())
    }

    /// Saída do FR após "full ACK" (ack_num cobre recovery_point):
    /// desinfla cwnd pra ssthresh e volta pra congestion avoidance.
    fn exit_fast_recovery(&mut self) {
        let old_cwnd = self.cwnd;
        self.cwnd = self.ssthresh;
        self.congestion_mode = CongestionMode::CongestionAvoidance;
        self.dup_ack_count = 0;
        info!(
            old_cwnd,
            cwnd = self.cwnd,
            ssthresh = self.ssthresh,
            "full ACK covers recovery_point — exiting FR → congestion_avoidance"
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
            // Enche o pipe enquanto cwnd permitir e ainda houver segmentos novos.
            while in_flight.len() * MSS <= self.cwnd as usize && current_segment < sgmts.len() {
                let pl = sgmts[current_segment].clone();
                let seq_before = self.seq_num;

                self.send_data_segment(seq_before, &pl, true)?;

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

                    // Calcula RTT do segmento mais antigo se ele estiver coberto.
                    let rtt_ms = in_flight
                        .front()
                        .filter(|f| f.seq_num.wrapping_add(f.data.len() as u16) <= hdr.ack_num)
                        .map(|f| f.sent_at.elapsed().as_secs_f64() * 1000.0);

                    // Pop de tudo coberto pelo ack cumulativo.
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
                        // ===== ACK NOVO (avançou o ack_num) =====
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
                            mode = ?self.congestion_mode,
                            rtt_ms = rtt_ms.map(|r| format!("{:.2}", r)).unwrap_or_default(),
                            throughput_kbps = format!("{:.2}", throughput_kbps),
                            "ACK received"
                        );

                        match self.congestion_mode {
                            CongestionMode::FastRecovery => {
                                if covers(hdr.ack_num, self.recovery_point) {
                                    // FULL ACK: cobriu tudo que estava in-flight
                                    // quando entramos em FR. Recuperação completa.
                                    self.exit_fast_recovery();
                                } else {
                                    // PARTIAL ACK (NewReno): cobriu *uma* das perdas
                                    // mas ainda há mais buracos. Retransmite o próximo
                                    // não-ACK'd, fica em FR.
                                    warn!(
                                        ack_num = hdr.ack_num,
                                        recovery_point = self.recovery_point,
                                        "partial ACK in FR — retransmitting next unacked"
                                    );
                                    if let Some(oldest) = in_flight.front() {
                                        let seq = oldest.seq_num;
                                        let payload = oldest.data.clone();
                                        self.send_data_segment(seq, &payload, false)?;
                                    }
                                    // Não desinfla. cwnd continua alto enquanto
                                    // os próximos dup ACKs chegam.
                                }
                            }
                            _ => {
                                // SS ou CA: crescimento normal, reset do contador.
                                self.grow_cwnd();
                                self.dup_ack_count = 0;
                            }
                        }
                    } else {
                        // ===== DUP ACK (ack_num não avançou) =====
                        match self.congestion_mode {
                            CongestionMode::FastRecovery => {
                                // Cada dup ACK extra durante FR = mais 1 segmento
                                // que saiu da rede. Infla a janela.
                                self.cwnd += MSS as u32;
                                debug!(
                                    cwnd = self.cwnd,
                                    "additional dup ACK during FR — cwnd inflated by 1 MSS"
                                );
                            }
                            _ => {
                                self.dup_ack_count += 1;
                                debug!(
                                    ack_num = hdr.ack_num,
                                    dup_ack_count = self.dup_ack_count,
                                    "duplicate ACK"
                                );
                                if self.dup_ack_count == DUP_ACK_THRESHOLD {
                                    self.enter_fast_recovery(&in_flight)?;
                                }
                            }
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
                        warn!(
                            seq = oldest.seq_num,
                            cwnd = self.cwnd,
                            ssthresh = self.ssthresh,
                            mode = ?self.congestion_mode,
                            "RTO expired — retransmitting oldest in-flight segment"
                        );

                        let retransmit_seq = oldest.seq_num;
                        let retransmit_data = oldest.data.clone();

                        self.on_timeout();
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
    fn send_data_segment(
        &mut self,
        seq: u16,
        payload: &[u8],
        simulate_loss: bool,
    ) -> io::Result<()> {
        // Perda determinística: só na primeira tentativa.
        // Retransmissões (simulate_loss=false) sempre passam.
        if simulate_loss {
            let idx = self.first_send_count;
            self.first_send_count += 1;
            if SEGMENTS_TO_DROP_ON_FIRST_SEND.contains(&idx) {
                warn!(
                    seq,
                    segment_index = idx,
                    "deterministic drop — segment lost on first send"
                );
                return Ok(());
            }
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
    FastRecovery,
}

pub struct InFlightSegment {
    pub seq_num: u16,
    pub data: Vec<u8>,
    pub sent_at: Instant,
}

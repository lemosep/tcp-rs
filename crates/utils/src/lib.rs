use rand::RngExt;
use std::io;
use tcp_header::{HeaderError, TcpHeader};

/// Common utilities for TCP client and server implementations

/// Converts TCP header errors to io::Error
pub fn header_error_to_io(err: HeaderError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{err:?}"))
}

/// Converts TCP header to bytes with error handling
pub fn header_to_bytes(hdr: &TcpHeader) -> io::Result<Vec<u8>> {
    let bytes = hdr.to_bytes().map_err(header_error_to_io)?;
    Ok(bytes.to_vec())
}

/// Parses a TCP header from a byte buffer, handling errors gracefully
pub fn parse_tcp_header(buf: &[u8]) -> io::Result<tcp_header::TcpHeader> {
    tcp_header::TcpHeader::parse_slice(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))
}

/// Generates a random Initial Sequence Number (ISN)
pub fn generate_isn() -> u16 {
    rand::rng().random::<u16>()
}

/// Validates that an ACK number matches the expected sequence number
pub fn validate_ack_num(received_ack: u16, expected_seq: u16) -> io::Result<()> {
    if received_ack != expected_seq {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid acknowledgement number: expected {}, got {}",
                expected_seq, received_ack
            ),
        ));
    }
    Ok(())
}

/// Validates that a sender address matches the expected peer
pub fn validate_peer(
    from: std::net::SocketAddr,
    expected: Option<std::net::SocketAddr>,
) -> io::Result<()> {
    if Some(from) != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected sender",
        ));
    }
    Ok(())
}

// Constants
pub const HEADER_LEN: usize = 8;
const MAX_13_BIT_INTEGER: u16 = 0x1FFF;

/// ## Description
/// An 8-byte struct containing the necessary fields
/// for the TCP simulator's header.
///
/// `data_len` is represented as a `u16`, however
/// it's buffered representation is limited to
/// 13 bits, since to achieve 8-byte alignment
/// the three flags must be shifted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    pub seq_num: u16,
    pub ack_num: u16,
    pub window: u16,
    pub data_len: u16,
    pub ack: bool,
    pub syn: bool,
    pub fin: bool,
}

#[derive(Debug)]
pub enum HeaderError {
    DataLenTooLarge(u16),
    InvalidSliceLen(usize),
}

impl TcpHeader {
    pub fn to_bytes(&self) -> Result<[u8; HEADER_LEN], HeaderError> {
        if self.data_len > MAX_13_BIT_INTEGER {
            return Err(HeaderError::DataLenTooLarge(self.data_len));
        }

        let mut flags = 0u16;
        if self.ack {
            flags |= 1 << 2;
        }
        if self.syn {
            flags |= 1 << 1;
        }
        if self.fin {
            flags |= 1 << 0;
        }

        let packed = (self.data_len << 3) | flags;

        let mut out = [0u8; HEADER_LEN];
        out[0..2].copy_from_slice(&self.seq_num.to_be_bytes());
        out[2..4].copy_from_slice(&self.ack_num.to_be_bytes());
        out[4..6].copy_from_slice(&self.window.to_be_bytes());
        out[6..8].copy_from_slice(&packed.to_be_bytes());

        Ok(out)
    }

    pub fn from_bytes(bytes: [u8; HEADER_LEN]) -> Self {
        let seq_num = u16::from_be_bytes([bytes[0], bytes[1]]);
        let ack_num = u16::from_be_bytes([bytes[2], bytes[3]]);
        let window = u16::from_be_bytes([bytes[4], bytes[5]]);
        let packed = u16::from_be_bytes([bytes[6], bytes[7]]);

        let data_len = packed >> 3;
        let ack = (packed & (1 << 2)) != 0;
        let syn = (packed & (1 << 1)) != 0;
        let fin = (packed & (1 << 0)) != 0;

        Self {
            seq_num,
            ack_num,
            window,
            data_len,
            ack,
            syn,
            fin,
        }
    }

    pub fn parse_slice(buf: &[u8]) -> Result<Self, HeaderError> {
        if buf.len() < HEADER_LEN {
            return Err(HeaderError::InvalidSliceLen(buf.len()));
        }

        let mut bytes = [0u8; HEADER_LEN];
        bytes.copy_from_slice(&buf[..HEADER_LEN]);
        Ok(Self::from_bytes(bytes))
    }

    pub fn syn(seq_num: u16) -> Self {
        Self {
            seq_num,
            ack_num: 0,
            window: 0,
            data_len: 0,
            ack: false,
            syn: true,
            fin: false,
        }
    }

    pub fn syn_ack(seq_num: u16, ack_num: u16) -> Self {
        Self {
            seq_num,
            ack_num,
            window: 0,
            data_len: 0,
            ack: true,
            syn: true,
            fin: false,
        }
    }

    pub fn ack(seq_num: u16, ack_num: u16) -> Self {
        Self {
            seq_num,
            ack_num,
            window: 0,
            data_len: 0,
            ack: true,
            syn: false,
            fin: false,
        }
    }

    pub fn fin(seq_num: u16, ack_num: u16) -> Self {
        Self {
            seq_num,
            ack_num,
            window: 0,
            data_len: 0,
            ack: true,
            syn: false,
            fin: true,
        }
    }

    pub fn fin_ack(seq_num: u16, ack_num: u16) -> Self {
        Self {
            seq_num,
            ack_num,
            window: 0,
            data_len: 0,
            ack: true,
            syn: false,
            fin: true,
        }
    }

    pub fn data(seq_num: u16, ack_num: u16, data_len: u16) -> Result<Self, HeaderError> {
        if data_len > MAX_13_BIT_INTEGER {
            return Err(HeaderError::DataLenTooLarge(data_len));
        }

        Ok(Self {
            seq_num,
            ack_num,
            window: 0,
            data_len,
            ack: false,
            syn: false,
            fin: false,
        })
    }
}

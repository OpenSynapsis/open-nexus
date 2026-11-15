//! Transmission Control Protocol

use std::fmt;
use std::ops::BitOr;

use etherparse::{err::tcp::HeaderSliceError, TcpHeaderSlice};

use crate::protocols::{next::Next, HeaderKind, Span, Stop};

/// TCP header, options included in its span
///
/// Options are located but not parsed. The payload is not decoded (see
/// [`Udp`](crate::protocols::Udp)).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tcp {
    /// Source port
    pub source_port: u16,
    /// Destination port
    pub destination_port: u16,
    /// Sequence number
    pub sequence_number: u32,
    /// Acknowledgment number, significant when `flags` contains ACK
    pub acknowledgment_number: u32,
    /// Control flags
    pub flags: TcpFlags,
    /// Receive window, before any window scaling
    pub window_size: u16,
    /// Position of the header in the raw packet, options included
    pub span: Span,
}

impl Tcp {
    /// Decode a TCP header.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet. Decoding ends after TCP.
    pub(crate) fn decode(bytes: &[u8], offset: u32) -> Result<(Tcp, Next), Stop> {
        let header_slice = TcpHeaderSlice::from_slice(bytes).map_err(|error| match error {
            HeaderSliceError::Len(_) => Stop::Truncated(HeaderKind::Tcp),
            HeaderSliceError::Content(_) => Stop::Malformed(HeaderKind::Tcp),
        })?;
        
        // The flag byte (byte 13) maps directly to TcpFlags; NS, in byte 12,
        // is left out. The index is in bounds: from_slice checked >= 20 bytes.
        let flags = TcpFlags::from_bits(header_slice.slice()[13]);

        let tcp = Tcp {
            source_port: header_slice.source_port(),
            destination_port: header_slice.destination_port(),
            sequence_number: header_slice.sequence_number(),
            acknowledgment_number: header_slice.acknowledgment_number(),
            flags,
            window_size: header_slice.window_size(),
            // Data offset: header length in 32-bit words, options included
            span: Span::new(offset, u32::from(header_slice.data_offset()) * 4),
        };

        Ok((tcp, Next::End))
    }
}

/// TCP control flags: the 8 flag bits of the header (byte 13)
///
/// Every `u8` is a valid set of flags, so the conversion from bits is total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// No flag set
    pub const NONE: TcpFlags = TcpFlags(0);
    /// No more data from the sender
    pub const FIN: TcpFlags = TcpFlags(0x01);
    /// Synchronize sequence numbers (connection opening)
    pub const SYN: TcpFlags = TcpFlags(0x02);
    /// Reset the connection
    pub const RST: TcpFlags = TcpFlags(0x04);
    /// Push the data to the application
    pub const PSH: TcpFlags = TcpFlags(0x08);
    /// The acknowledgment number is significant
    pub const ACK: TcpFlags = TcpFlags(0x10);
    /// The urgent pointer is significant
    pub const URG: TcpFlags = TcpFlags(0x20);
    /// ECN echo (RFC 3168)
    pub const ECE: TcpFlags = TcpFlags(0x40);
    /// Congestion window reduced (RFC 3168)
    pub const CWR: TcpFlags = TcpFlags(0x80);

    /// Flags and their names, in header bit order
    const NAMES: [(TcpFlags, &'static str); 8] = [
        (TcpFlags::FIN, "FIN"),
        (TcpFlags::SYN, "SYN"),
        (TcpFlags::RST, "RST"),
        (TcpFlags::PSH, "PSH"),
        (TcpFlags::ACK, "ACK"),
        (TcpFlags::URG, "URG"),
        (TcpFlags::ECE, "ECE"),
        (TcpFlags::CWR, "CWR"),
    ];

    /// Flags from the raw flag byte
    pub const fn from_bits(bits: u8) -> TcpFlags {
        TcpFlags(bits)
    }

    /// The raw flag byte
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns true if every flag of `other` is set in `self`
    pub const fn contains(self, other: TcpFlags) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for TcpFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        TcpFlags(self.0 | rhs.0)
    }
}

impl fmt::Display for TcpFlags {
    /// Names of the set flags in header bit order, comma-separated
    /// (`SYN,ACK`); `none` when no flag is set.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == TcpFlags::NONE {
            return f.write_str("none");
        }

        let mut separator = "";
        for (flag, name) in TcpFlags::NAMES {
            if self.contains(flag) {
                f.write_str(separator)?;
                f.write_str(name)?;
                separator = ",";
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TCP header 49152 -> 445 (SMB), seq 1000, ack 2000, the given flag
    /// byte, window 64240, followed by `options` (a multiple of 4 bytes)
    fn tcp_header(flags: u8, options: &[u8]) -> Vec<u8> {
        let data_offset = u8::try_from(5 + options.len() / 4).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&49152u16.to_be_bytes());
        bytes.extend_from_slice(&445u16.to_be_bytes());
        bytes.extend_from_slice(&1000u32.to_be_bytes());
        bytes.extend_from_slice(&2000u32.to_be_bytes());
        bytes.extend_from_slice(&[data_offset << 4, flags]);
        bytes.extend_from_slice(&64240u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
        bytes.extend_from_slice(options);
        bytes
    }

    #[test]
    fn decode_fields() {
        let (tcp, next) = Tcp::decode(&tcp_header(0x10, &[]), 34).unwrap();

        assert_eq!(tcp.source_port, 49152);
        assert_eq!(tcp.destination_port, 445);
        assert_eq!(tcp.sequence_number, 1000);
        assert_eq!(tcp.acknowledgment_number, 2000);
        assert_eq!(tcp.window_size, 64240);
        assert_eq!(tcp.span, Span::new(34, 20));
        assert_eq!(next, Next::End);
    }

    #[test]
    fn decode_flags() {
        let (syn_ack, _) = Tcp::decode(&tcp_header(0x12, &[]), 0).unwrap();
        let (all, _) = Tcp::decode(&tcp_header(0xff, &[]), 0).unwrap();

        assert_eq!(syn_ack.flags, TcpFlags::SYN | TcpFlags::ACK);
        assert_eq!(all.flags, TcpFlags::from_bits(0xff));
    }

    #[test]
    fn span_includes_options() {
        // SYN with MSS 1460, NOP, NOP, SACK permitted
        let options = [2, 4, 0x05, 0xb4, 1, 1, 4, 2];
        let (tcp, _) = Tcp::decode(&tcp_header(0x02, &options), 34).unwrap();

        assert_eq!(tcp.span, Span::new(34, 28));
    }

    #[test]
    fn decode_truncated() {
        assert_eq!(
            Tcp::decode(&tcp_header(0x10, &[])[..19], 0),
            Err(Stop::Truncated(HeaderKind::Tcp))
        );
    }

    #[test]
    fn decode_truncated_options() {
        // Announces 28 bytes, only 24 present
        let options = [2, 4, 0x05, 0xb4, 1, 1, 4, 2];
        assert_eq!(
            Tcp::decode(&tcp_header(0x02, &options)[..24], 0),
            Err(Stop::Truncated(HeaderKind::Tcp))
        );
    }

    #[test]
    fn decode_malformed() {
        let mut bytes = tcp_header(0x10, &[]);
        bytes[12] = 4 << 4; // data offset 4: shorter than the fixed header

        assert_eq!(
            Tcp::decode(&bytes, 0),
            Err(Stop::Malformed(HeaderKind::Tcp))
        );
    }

    #[test]
    fn bits_round_trip() {
        assert_eq!(TcpFlags::from_bits(0x12).bits(), 0x12);
        assert_eq!(TcpFlags::from_bits(0x12), TcpFlags::SYN | TcpFlags::ACK);
    }

    #[test]
    fn contains_single_flag() {
        let syn_ack = TcpFlags::SYN | TcpFlags::ACK;

        assert!(syn_ack.contains(TcpFlags::SYN));
        assert!(syn_ack.contains(TcpFlags::ACK));
        assert!(!syn_ack.contains(TcpFlags::FIN));
    }

    #[test]
    fn contains_requires_every_flag() {
        let syn_ack = TcpFlags::SYN | TcpFlags::ACK;

        assert!(syn_ack.contains(syn_ack));
        assert!(!TcpFlags::SYN.contains(syn_ack));
    }

    #[test]
    fn everything_contains_none() {
        assert!(TcpFlags::NONE.contains(TcpFlags::NONE));
        assert!(TcpFlags::RST.contains(TcpFlags::NONE));
    }

    #[test]
    fn display() {
        assert_eq!(TcpFlags::SYN.to_string(), "SYN");
        assert_eq!((TcpFlags::ACK | TcpFlags::SYN).to_string(), "SYN,ACK");
        assert_eq!(
            (TcpFlags::FIN | TcpFlags::PSH | TcpFlags::ACK).to_string(),
            "FIN,PSH,ACK"
        );
        assert_eq!(
            TcpFlags::from_bits(0xff).to_string(),
            "FIN,SYN,RST,PSH,ACK,URG,ECE,CWR"
        );
        assert_eq!(TcpFlags::NONE.to_string(), "none");
    }
}

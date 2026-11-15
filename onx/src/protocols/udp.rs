//! User Datagram Protocol

use etherparse::UdpHeaderSlice;

use crate::protocols::{next::Next, HeaderKind, Span, Stop};

/// UDP header (8 bytes)
///
/// The payload is not decoded: a port says which application is
/// conventionally used, not what the payload contains.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Udp {
    /// Source port
    pub source_port: u16,
    /// Destination port
    pub destination_port: u16,
    /// Length of the header and payload, announced by the header
    pub length: u16,
    /// Position of the header in the raw packet
    pub span: Span,
}

impl Udp {
    /// Length of the UDP header, in bytes
    const LEN: u32 = 8;

    /// Decode a UDP header.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet. Decoding ends after UDP.
    pub(crate) fn decode(bytes: &[u8], offset: u32) -> Result<(Udp, Next), Stop> {
        let header_slice =
            UdpHeaderSlice::from_slice(bytes).map_err(|_| Stop::Truncated(HeaderKind::Udp))?;

        let udp = Udp {
            source_port: header_slice.source_port(),
            destination_port: header_slice.destination_port(),
            length: header_slice.length(),
            span: Span::new(offset, Udp::LEN),
        };

        Ok((udp, Next::End))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DNS query header: port 53000 -> 53, length 40
    fn header() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&53000u16.to_be_bytes());
        bytes.extend_from_slice(&53u16.to_be_bytes());
        bytes.extend_from_slice(&40u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0]); // checksum
        bytes
    }

    #[test]
    fn decode_fields() {
        let (udp, next) = Udp::decode(&header(), 34).unwrap();

        assert_eq!(udp.source_port, 53000);
        assert_eq!(udp.destination_port, 53);
        assert_eq!(udp.length, 40);
        assert_eq!(udp.span, Span::new(34, 8));
        assert_eq!(next, Next::End);
    }

    #[test]
    fn decode_truncated() {
        assert_eq!(
            Udp::decode(&header()[..7], 0),
            Err(Stop::Truncated(HeaderKind::Udp))
        );
    }
}

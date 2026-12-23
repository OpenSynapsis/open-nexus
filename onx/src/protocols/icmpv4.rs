//! Internet Control Message Protocol (version 4)

use std::fmt;

use etherparse::Icmpv4Slice;

use crate::protocols::{next::Next, HeaderKind, Span, Stop};

/// ICMPv4 message type (IANA "ICMP Type Numbers")
///
/// An open set, like [`IpProtocol`](crate::protocols::IpProtocol): every
/// value is representable, known values are constants. The ICMPv6 types are
/// a separate type: the same number means a different message there.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Icmpv4Type(u8);

impl Icmpv4Type {
    /// Echo Reply (ping response)
    pub const ECHO_REPLY: Icmpv4Type = Icmpv4Type(0);
    /// Destination Unreachable
    pub const DEST_UNREACHABLE: Icmpv4Type = Icmpv4Type(3);
    /// Redirect
    pub const REDIRECT: Icmpv4Type = Icmpv4Type(5);
    /// Echo Request (ping)
    pub const ECHO_REQUEST: Icmpv4Type = Icmpv4Type(8);
    /// Time Exceeded (TTL expired, as used by traceroute)
    pub const TIME_EXCEEDED: Icmpv4Type = Icmpv4Type(11);

    /// Returns the name of a known type
    fn name(self) -> Option<&'static str> {
        match self {
            Icmpv4Type::ECHO_REPLY => Some("Echo Reply"),
            Icmpv4Type::DEST_UNREACHABLE => Some("Destination Unreachable"),
            Icmpv4Type::REDIRECT => Some("Redirect"),
            Icmpv4Type::ECHO_REQUEST => Some("Echo Request"),
            Icmpv4Type::TIME_EXCEEDED => Some("Time Exceeded"),
            _ => None,
        }
    }
}

impl From<u8> for Icmpv4Type {
    fn from(value: u8) -> Self {
        Icmpv4Type(value)
    }
}

impl From<Icmpv4Type> for u8 {
    fn from(icmp_type: Icmpv4Type) -> Self {
        icmp_type.0
    }
}

impl fmt::Display for Icmpv4Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "{}", self.0),
        }
    }
}

impl fmt::Debug for Icmpv4Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Icmpv4Type({self} = {})", self.0)
    }
}

/// ICMPv4 header: type, code and checksum, then 4 bytes whose meaning
/// depends on the type
///
/// The span covers these 8 bytes; the message body is not decoded.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Icmpv4 {
    /// Message type
    pub icmp_type: Icmpv4Type,
    /// Message code, whose meaning depends on the type
    pub code: u8,
    /// Bytes 5 to 8 of the header, whose meaning depends on the type (e.g.
    /// identifier and sequence number for Echo)
    pub rest_of_header: [u8; 4],
    /// Position of the header in the raw packet
    pub span: Span,
}

impl Icmpv4 {
    /// Length of the ICMPv4 header, in bytes
    const LEN: u32 = 8;

    /// Decode an ICMPv4 header.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet. Decoding ends after ICMPv4.
    pub(crate) fn decode(bytes: &[u8], offset: u32) -> Result<(Icmpv4, Next), Stop> {
        let header_slice =
            Icmpv4Slice::from_slice(bytes).map_err(|_| Stop::Truncated(HeaderKind::Icmpv4))?;

        let icmpv4 = Icmpv4 {
            icmp_type: Icmpv4Type::from(header_slice.type_u8()),
            code: header_slice.code_u8(),
            rest_of_header: header_slice.bytes5to8(),
            span: Span::new(offset, Icmpv4::LEN),
        };

        Ok((icmpv4, Next::End))
    }

    /// Returns the identifier of an Echo Request or Echo Reply (bytes 5-6),
    /// shared by a request and its reply; `None` for any other type.
    pub fn echo_identifier(&self) -> Option<u16> {
        match self.icmp_type {
            Icmpv4Type::ECHO_REQUEST | Icmpv4Type::ECHO_REPLY => Some(u16::from_be_bytes([
                self.rest_of_header[0],
                self.rest_of_header[1],
            ])),
            _ => None,
        }
    }

    /// Describes the message from its type and code, e.g. "port
    /// unreachable"; `None` for an unknown type.
    ///
    /// A known type with an unknown code is described by its type alone.
    pub fn description(&self) -> Option<&'static str> {
        match (self.icmp_type, self.code) {
            (Icmpv4Type::ECHO_REQUEST, _) => Some("echo request"),
            (Icmpv4Type::ECHO_REPLY, _) => Some("echo reply"),
            (Icmpv4Type::DEST_UNREACHABLE, 0) => Some("net unreachable"),
            (Icmpv4Type::DEST_UNREACHABLE, 1) => Some("host unreachable"),
            (Icmpv4Type::DEST_UNREACHABLE, 3) => Some("port unreachable"),
            (Icmpv4Type::DEST_UNREACHABLE, 4) => Some("fragmentation needed"),
            (Icmpv4Type::DEST_UNREACHABLE, _) => Some("destination unreachable"),
            (Icmpv4Type::TIME_EXCEEDED, 0) => Some("TTL exceeded in transit"),
            (Icmpv4Type::TIME_EXCEEDED, 1) => Some("fragment reassembly time exceeded"),
            (Icmpv4Type::TIME_EXCEEDED, _) => Some("time exceeded"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 8-byte ICMPv4 header with the given type and code
    fn header(icmp_type: u8, code: u8) -> Vec<u8> {
        vec![icmp_type, code, 0, 0, 0x12, 0x34, 0, 1]
    }

    fn icmpv4(icmp_type: u8, code: u8) -> Icmpv4 {
        Icmpv4::decode(&header(icmp_type, code), 0).unwrap().0
    }

    #[test]
    fn decode_fields() {
        let (icmpv4, next) = Icmpv4::decode(&header(8, 0), 34).unwrap();

        assert_eq!(icmpv4.icmp_type, Icmpv4Type::ECHO_REQUEST);
        assert_eq!(icmpv4.code, 0);
        assert_eq!(icmpv4.rest_of_header, [0x12, 0x34, 0, 1]);
        assert_eq!(icmpv4.span, Span::new(34, 8));
        assert_eq!(next, Next::End);
    }

    #[test]
    fn decode_truncated() {
        assert_eq!(
            Icmpv4::decode(&header(8, 0)[..7], 0),
            Err(Stop::Truncated(HeaderKind::Icmpv4))
        );
    }

    #[test]
    fn type_display() {
        assert_eq!(Icmpv4Type::ECHO_REQUEST.to_string(), "Echo Request");
        assert_eq!(Icmpv4Type::from(42).to_string(), "42");
    }

    #[test]
    fn type_round_trips_through_u8() {
        assert_eq!(u8::from(Icmpv4Type::from(42)), 42);
        assert_eq!(Icmpv4Type::from(11), Icmpv4Type::TIME_EXCEEDED);
    }

    #[test]
    fn describe_echo_whatever_the_code() {
        assert_eq!(icmpv4(8, 0).description(), Some("echo request"));
        assert_eq!(icmpv4(0, 0).description(), Some("echo reply"));
        assert_eq!(icmpv4(8, 7).description(), Some("echo request"));
    }

    #[test]
    fn describe_destination_unreachable_by_code() {
        assert_eq!(icmpv4(3, 0).description(), Some("net unreachable"));
        assert_eq!(icmpv4(3, 1).description(), Some("host unreachable"));
        assert_eq!(icmpv4(3, 3).description(), Some("port unreachable"));
        assert_eq!(icmpv4(3, 4).description(), Some("fragmentation needed"));
    }

    #[test]
    fn describe_known_type_with_unknown_code() {
        assert_eq!(icmpv4(3, 13).description(), Some("destination unreachable"));
        assert_eq!(icmpv4(11, 9).description(), Some("time exceeded"));
    }

    #[test]
    fn describe_time_exceeded() {
        assert_eq!(icmpv4(11, 0).description(), Some("TTL exceeded in transit"));
        assert_eq!(
            icmpv4(11, 1).description(),
            Some("fragment reassembly time exceeded")
        );
    }

    #[test]
    fn describe_unknown_type() {
        assert_eq!(icmpv4(42, 0).description(), None);
        // Redirect is a known type, but not described
        assert_eq!(icmpv4(5, 1).description(), None);
    }

    #[test]
    fn echo_identifier_of_request_and_reply() {
        // header(): identifier 0x1234, sequence 1
        assert_eq!(icmpv4(8, 0).echo_identifier(), Some(0x1234));
        assert_eq!(icmpv4(0, 0).echo_identifier(), Some(0x1234));
    }

    #[test]
    fn no_echo_identifier_for_other_types() {
        assert_eq!(icmpv4(3, 3).echo_identifier(), None);
        assert_eq!(icmpv4(11, 0).echo_identifier(), None);
    }
}

//! Internet Control Message Protocol for IPv6

use std::fmt;

use etherparse::Icmpv6Slice;

use crate::protocols::{next::Next, HeaderKind, Span, Stop};

/// ICMPv6 message type (IANA "ICMPv6 Type Numbers")
///
/// An open set, like [`Icmpv4Type`](crate::protocols::Icmpv4Type), but a
/// distinct type: Echo Request is 128 here, 8 in ICMPv4. ICMPv6 also
/// carries Neighbor Discovery (the IPv6 counterpart of ARP) and MLD.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Icmpv6Type(u8);

impl Icmpv6Type {
    /// Destination Unreachable
    pub const DEST_UNREACHABLE: Icmpv6Type = Icmpv6Type(1);
    /// Packet Too Big (path MTU discovery)
    pub const PACKET_TOO_BIG: Icmpv6Type = Icmpv6Type(2);
    /// Time Exceeded (hop limit expired, as used by traceroute)
    pub const TIME_EXCEEDED: Icmpv6Type = Icmpv6Type(3);
    /// Parameter Problem
    pub const PARAMETER_PROBLEM: Icmpv6Type = Icmpv6Type(4);
    /// Echo Request (ping)
    pub const ECHO_REQUEST: Icmpv6Type = Icmpv6Type(128);
    /// Echo Reply (ping response)
    pub const ECHO_REPLY: Icmpv6Type = Icmpv6Type(129);
    /// Multicast Listener Query (MLD)
    pub const MLD_QUERY: Icmpv6Type = Icmpv6Type(130);
    /// Multicast Listener Report (MLDv1)
    pub const MLD_REPORT: Icmpv6Type = Icmpv6Type(131);
    /// Multicast Listener Done (MLDv1)
    pub const MLD_DONE: Icmpv6Type = Icmpv6Type(132);
    /// Router Solicitation (Neighbor Discovery)
    pub const ROUTER_SOLICITATION: Icmpv6Type = Icmpv6Type(133);
    /// Router Advertisement (Neighbor Discovery)
    pub const ROUTER_ADVERTISEMENT: Icmpv6Type = Icmpv6Type(134);
    /// Neighbor Solicitation (Neighbor Discovery)
    pub const NEIGHBOR_SOLICITATION: Icmpv6Type = Icmpv6Type(135);
    /// Neighbor Advertisement (Neighbor Discovery)
    pub const NEIGHBOR_ADVERTISEMENT: Icmpv6Type = Icmpv6Type(136);
    /// Redirect (Neighbor Discovery)
    pub const REDIRECT: Icmpv6Type = Icmpv6Type(137);
    /// Multicast Listener Report (MLDv2)
    pub const MLDV2_REPORT: Icmpv6Type = Icmpv6Type(143);

    /// Returns true for an error message (types 0 to 127), false for an
    /// informational message (128 to 255), as split by RFC 4443.
    pub const fn is_error(self) -> bool {
        self.0 < 128
    }

    /// Returns the name of a known type
    fn name(self) -> Option<&'static str> {
        match self {
            Icmpv6Type::DEST_UNREACHABLE => Some("Destination Unreachable"),
            Icmpv6Type::PACKET_TOO_BIG => Some("Packet Too Big"),
            Icmpv6Type::TIME_EXCEEDED => Some("Time Exceeded"),
            Icmpv6Type::PARAMETER_PROBLEM => Some("Parameter Problem"),
            Icmpv6Type::ECHO_REQUEST => Some("Echo Request"),
            Icmpv6Type::ECHO_REPLY => Some("Echo Reply"),
            Icmpv6Type::MLD_QUERY => Some("Multicast Listener Query"),
            Icmpv6Type::MLD_REPORT => Some("Multicast Listener Report"),
            Icmpv6Type::MLD_DONE => Some("Multicast Listener Done"),
            Icmpv6Type::ROUTER_SOLICITATION => Some("Router Solicitation"),
            Icmpv6Type::ROUTER_ADVERTISEMENT => Some("Router Advertisement"),
            Icmpv6Type::NEIGHBOR_SOLICITATION => Some("Neighbor Solicitation"),
            Icmpv6Type::NEIGHBOR_ADVERTISEMENT => Some("Neighbor Advertisement"),
            Icmpv6Type::REDIRECT => Some("Redirect"),
            Icmpv6Type::MLDV2_REPORT => Some("Multicast Listener Report v2"),
            _ => None,
        }
    }
}

impl From<u8> for Icmpv6Type {
    fn from(value: u8) -> Self {
        Icmpv6Type(value)
    }
}

impl From<Icmpv6Type> for u8 {
    fn from(icmp_type: Icmpv6Type) -> Self {
        icmp_type.0
    }
}

impl fmt::Display for Icmpv6Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "{}", self.0),
        }
    }
}

impl fmt::Debug for Icmpv6Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Icmpv6Type({self} = {})", self.0)
    }
}

/// ICMPv6 header: type, code and checksum, then 4 bytes whose meaning
/// depends on the type
///
/// The span covers these 8 bytes; the message body (e.g. the target
/// address of a Neighbor Solicitation) is not decoded.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Icmpv6 {
    /// Message type
    pub icmp_type: Icmpv6Type,
    /// Message code, whose meaning depends on the type
    pub code: u8,
    /// Bytes 5 to 8 of the header, whose meaning depends on the type (e.g.
    /// identifier and sequence number for Echo)
    pub rest_of_header: [u8; 4],
    /// Position of the header in the raw packet
    pub span: Span,
}

impl Icmpv6 {
    /// Length of the ICMPv6 header, in bytes
    const LEN: u32 = 8;

    /// Decode an ICMPv6 header.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet. Decoding ends after ICMPv6.
    pub(crate) fn decode(bytes: &[u8], offset: u32) -> Result<(Icmpv6, Next), Stop> {
        let header_slice =
            Icmpv6Slice::from_slice(bytes).map_err(|_| Stop::Truncated(HeaderKind::Icmpv6))?;

        let icmpv6 = Icmpv6 {
            icmp_type: Icmpv6Type::from(header_slice.type_u8()),
            code: header_slice.code_u8(),
            rest_of_header: header_slice.bytes5to8(),
            span: Span::new(offset, Icmpv6::LEN),
        };

        Ok((icmpv6, Next::End))
    }

    /// Returns the identifier of an Echo Request or Echo Reply (bytes 5-6),
    /// shared by a request and its reply; `None` for any other type.
    pub fn echo_identifier(&self) -> Option<u16> {
        match self.icmp_type {
            Icmpv6Type::ECHO_REQUEST | Icmpv6Type::ECHO_REPLY => Some(u16::from_be_bytes([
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
            (Icmpv6Type::DEST_UNREACHABLE, 0) => Some("no route to destination"),
            (Icmpv6Type::DEST_UNREACHABLE, 1) => Some("administratively prohibited"),
            (Icmpv6Type::DEST_UNREACHABLE, 3) => Some("address unreachable"),
            (Icmpv6Type::DEST_UNREACHABLE, 4) => Some("port unreachable"),
            (Icmpv6Type::DEST_UNREACHABLE, _) => Some("destination unreachable"),
            (Icmpv6Type::PACKET_TOO_BIG, _) => Some("packet too big"),
            (Icmpv6Type::TIME_EXCEEDED, 0) => Some("hop limit exceeded in transit"),
            (Icmpv6Type::TIME_EXCEEDED, 1) => Some("fragment reassembly time exceeded"),
            (Icmpv6Type::TIME_EXCEEDED, _) => Some("time exceeded"),
            (Icmpv6Type::PARAMETER_PROBLEM, _) => Some("parameter problem"),
            (Icmpv6Type::ECHO_REQUEST, _) => Some("echo request"),
            (Icmpv6Type::ECHO_REPLY, _) => Some("echo reply"),
            (Icmpv6Type::NEIGHBOR_SOLICITATION, _) => Some("neighbor solicitation"),
            (Icmpv6Type::NEIGHBOR_ADVERTISEMENT, _) => Some("neighbor advertisement"),
            (Icmpv6Type::ROUTER_SOLICITATION, _) => Some("router solicitation"),
            (Icmpv6Type::ROUTER_ADVERTISEMENT, _) => Some("router advertisement"),
            (Icmpv6Type::MLD_QUERY, _) => Some("multicast listener query"),
            (Icmpv6Type::MLD_REPORT | Icmpv6Type::MLDV2_REPORT, _) => {
                Some("multicast listener report")
            }
            (Icmpv6Type::MLD_DONE, _) => Some("multicast listener done"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 8-byte ICMPv6 header with the given type and code; bytes 5-8 hold
    /// identifier 0xbeef and sequence 7, as for Echo
    fn header(icmp_type: u8, code: u8) -> Vec<u8> {
        vec![icmp_type, code, 0, 0, 0xbe, 0xef, 0, 7]
    }

    fn icmpv6(icmp_type: u8, code: u8) -> Icmpv6 {
        Icmpv6::decode(&header(icmp_type, code), 0).unwrap().0
    }

    #[test]
    fn decode_fields() {
        let (icmpv6, next) = Icmpv6::decode(&header(143, 0), 62).unwrap();

        assert_eq!(icmpv6.icmp_type, Icmpv6Type::MLDV2_REPORT);
        assert_eq!(icmpv6.code, 0);
        assert_eq!(icmpv6.rest_of_header, [0xbe, 0xef, 0, 7]);
        assert_eq!(icmpv6.span, Span::new(62, 8));
        assert_eq!(next, Next::End);
    }

    #[test]
    fn decode_truncated() {
        assert_eq!(
            Icmpv6::decode(&header(128, 0)[..7], 0),
            Err(Stop::Truncated(HeaderKind::Icmpv6))
        );
    }

    #[test]
    fn type_display() {
        assert_eq!(
            Icmpv6Type::NEIGHBOR_SOLICITATION.to_string(),
            "Neighbor Solicitation"
        );
        assert_eq!(Icmpv6Type::from(200).to_string(), "200");
    }

    #[test]
    fn same_number_different_meaning_than_icmpv4() {
        // 8 is Echo Request in ICMPv4, unassigned in ICMPv6
        assert_eq!(Icmpv6Type::from(8).to_string(), "8");
        assert_eq!(Icmpv6Type::from(128), Icmpv6Type::ECHO_REQUEST);
    }

    #[test]
    fn error_and_informational_messages() {
        assert!(Icmpv6Type::DEST_UNREACHABLE.is_error());
        assert!(Icmpv6Type::from(127).is_error());
        assert!(!Icmpv6Type::ECHO_REQUEST.is_error());
        assert!(!Icmpv6Type::NEIGHBOR_SOLICITATION.is_error());
    }

    #[test]
    fn describe_by_type_and_code() {
        assert_eq!(icmpv6(1, 4).description(), Some("port unreachable"));
        assert_eq!(icmpv6(1, 9).description(), Some("destination unreachable"));
        assert_eq!(
            icmpv6(3, 0).description(),
            Some("hop limit exceeded in transit")
        );
        assert_eq!(icmpv6(128, 0).description(), Some("echo request"));
        assert_eq!(
            icmpv6(131, 0).description(),
            Some("multicast listener report")
        );
        assert_eq!(
            icmpv6(143, 0).description(),
            Some("multicast listener report")
        );
        assert_eq!(icmpv6(200, 0).description(), None);
    }

    #[test]
    fn echo_identifier_of_request_and_reply() {
        assert_eq!(icmpv6(128, 0).echo_identifier(), Some(0xbeef));
        assert_eq!(icmpv6(129, 0).echo_identifier(), Some(0xbeef));
    }

    #[test]
    fn no_echo_identifier_for_other_types() {
        // Same bytes, but an MLDv2 Report does not carry an Echo identifier
        assert_eq!(icmpv6(143, 0).echo_identifier(), None);
        // ICMPv4 Echo Request number, unassigned in ICMPv6
        assert_eq!(icmpv6(8, 0).echo_identifier(), None);
    }
}

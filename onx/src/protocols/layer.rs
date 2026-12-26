//! Views of a packet by layer: its IP headers and transport headers

use std::net::IpAddr;

use crate::protocols::{Header, Icmpv4, Icmpv6, IpProtocol, Ipv4, Ipv6, Span, Tcp, Udp};

/// An IP header, IPv4 or IPv6, copied out of its [`Header`]
///
/// Not `#[non_exhaustive]`: there are two IP versions, and a `match` on
/// this enum can rely on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpHeader {
    /// An IPv4 header
    V4(Ipv4),
    /// An IPv6 fixed header
    V6(Ipv6),
}

impl IpHeader {
    /// Returns the source address
    pub fn source(&self) -> IpAddr {
        match self {
            IpHeader::V4(ipv4) => IpAddr::V4(ipv4.source),
            IpHeader::V6(ipv6) => IpAddr::V6(ipv6.source),
        }
    }

    /// Returns the destination address
    pub fn destination(&self) -> IpAddr {
        match self {
            IpHeader::V4(ipv4) => IpAddr::V4(ipv4.destination),
            IpHeader::V6(ipv6) => IpAddr::V6(ipv6.destination),
        }
    }

    /// Returns the position of the header in the raw packet
    ///
    /// For IPv6, the fixed header only: extension headers have their own.
    pub fn span(&self) -> Span {
        match self {
            IpHeader::V4(ipv4) => ipv4.span,
            IpHeader::V6(ipv6) => ipv6.span,
        }
    }

    /// Returns the protocol this header announces: the IPv4 protocol field,
    /// the IPv6 next header (possibly an extension header)
    pub fn announced_protocol(&self) -> IpProtocol {
        match self {
            IpHeader::V4(ipv4) => ipv4.protocol,
            IpHeader::V6(ipv6) => ipv6.next_header,
        }
    }

    /// Returns the length of the IP packet announced by the header, in
    /// bytes, from the start of this header: the IPv4 total length, or the
    /// IPv6 fixed header plus its payload length (extension headers
    /// included).
    ///
    /// Bytes of the frame past this length are not part of the packet
    /// (e.g. Ethernet padding). The frame may also be shorter, if the
    /// capture cut it. IPv6 jumbograms (payload length 0, real length in a
    /// Hop-by-Hop option) are not supported: they cannot be carried by
    /// Ethernet.
    pub fn packet_len(&self) -> u32 {
        match self {
            IpHeader::V4(ipv4) => u32::from(ipv4.total_len),
            IpHeader::V6(ipv6) => u32::from(ipv6.payload_len) + 40,
        }
    }
}

/// One IP layer of a packet: an IP header, the upper-layer protocol it
/// carries, and its transport header if decoded
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpLayer {
    /// The IP header (for IPv6, the fixed header)
    pub ip: IpHeader,
    /// The upper-layer protocol, IPv6 extension headers resolved: known even
    /// when the transport header is not decoded (e.g. a non-first fragment)
    pub protocol: IpProtocol,
    /// The transport header directly after the IP header, IPv6 extension
    /// headers aside
    pub transport: Option<TransportHeader>,
}

/// A transport header, copied out of its [`Header`]
///
/// `#[non_exhaustive]`: more transport protocols (e.g. SCTP) may be added.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportHeader {
    /// A TCP header
    Tcp(Tcp),
    /// A UDP header
    Udp(Udp),
    /// An ICMPv4 header
    Icmpv4(Icmpv4),
    /// An ICMPv6 header
    Icmpv6(Icmpv6),
}

impl TransportHeader {
    /// Returns the position of the header in the raw packet
    pub fn span(&self) -> Span {
        match self {
            TransportHeader::Tcp(tcp) => tcp.span,
            TransportHeader::Udp(udp) => udp.span,
            TransportHeader::Icmpv4(icmpv4) => icmpv4.span,
            TransportHeader::Icmpv6(icmpv6) => icmpv6.span,
        }
    }
}

/// Iterator over the IP layers of a packet (see [`Packet::ip_layers`]).
///
/// [`Packet::ip_layers`]: crate::protocols::Packet::ip_layers
pub(crate) struct IpLayers<'a> {
    /// Headers not examined yet, starting right after the last IP header
    /// returned
    rest: &'a [Header],
}

impl<'a> IpLayers<'a> {
    pub(crate) fn new(headers: &'a [Header]) -> Self {
        IpLayers { rest: headers }
    }
}

impl Iterator for IpLayers<'_> {
    type Item = IpLayer;

    fn next(&mut self) -> Option<Self::Item> {
        // Advance past the IP header only, not its transport header: a tunneled
        // IP header may follow the transport (e.g. UDP carrying VXLAN).
        let (i, ip) = self
            .rest
            .iter()
            .enumerate()
            .find_map(|(i, h)| h.as_ip().map(|ip| (i, ip)))?;

        self.rest = &self.rest[i + 1..];

        let transport = self
            .rest
            .iter()
            .find(|h| !h.is_ipv6_extension())
            .and_then(Header::as_transport);

        // The next header of the last IPv6 extension, else what the IP header announces
        let protocol = self
            .rest
            .iter()
            .take_while(|h| h.is_ipv6_extension())
            .last()
            .and_then(Header::ipv6_extension_next_header)
            .unwrap_or(ip.announced_protocol());

        Some(IpLayer {
            ip,
            protocol,
            transport,
        })
    }
}

impl Header {
    /// Returns true for an IPv6 extension header (Fragment included): the
    /// headers that may sit between IPv6 and its transport header
    pub(crate) fn is_ipv6_extension(&self) -> bool {
        matches!(self, Header::Ipv6Fragment(_) | Header::Ipv6Extension(_))
    }

    /// Returns the next header announced by an IPv6 extension header
    /// (Fragment included), or `None` for any other header
    pub(crate) fn ipv6_extension_next_header(&self) -> Option<IpProtocol> {
        match self {
            Header::Ipv6Fragment(fragment) => Some(fragment.next_header),
            Header::Ipv6Extension(extension) => Some(extension.next_header),
            _ => None,
        }
    }

    /// Returns this header as an IP header, if it is one
    pub fn as_ip(&self) -> Option<IpHeader> {
        match *self {
            Header::Ipv4(ipv4) => Some(IpHeader::V4(ipv4)),
            Header::Ipv6(ipv6) => Some(IpHeader::V6(ipv6)),
            _ => None,
        }
    }

    /// Returns this header as a transport header, if it is one
    pub fn as_transport(&self) -> Option<TransportHeader> {
        match *self {
            Header::Tcp(tcp) => Some(TransportHeader::Tcp(tcp)),
            Header::Udp(udp) => Some(TransportHeader::Udp(udp)),
            Header::Icmpv4(icmpv4) => Some(TransportHeader::Icmpv4(icmpv4)),
            Header::Icmpv6(icmpv6) => Some(TransportHeader::Icmpv6(icmpv6)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::protocols::{
        ethernet::MacAddr, EtherType, Ethernet, Fragment, IpProtocol, TcpFlags,
    };

    fn ipv4() -> Ipv4 {
        Ipv4 {
            source: Ipv4Addr::new(10, 0, 0, 1),
            destination: Ipv4Addr::new(10, 0, 0, 2),
            protocol: IpProtocol::TCP,
            identification: 1,
            total_len: 40,
            fragment: Fragment::NONE,
            span: Span::new(14, 20),
        }
    }

    fn ipv6() -> Ipv6 {
        Ipv6 {
            source: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            destination: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
            next_header: IpProtocol::UDP,
            payload_len: 8,
            flow_label: 0,
            span: Span::new(14, 40),
        }
    }

    fn tcp() -> Tcp {
        Tcp {
            source_port: 49152,
            destination_port: 445,
            sequence_number: 1,
            acknowledgment_number: 0,
            flags: TcpFlags::SYN,
            window_size: 64240,
            span: Span::new(34, 20),
        }
    }

    #[test]
    fn ip_header_addresses_and_span() {
        let v4 = IpHeader::V4(ipv4());
        let v6 = IpHeader::V6(ipv6());

        assert_eq!(v4.source(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(v4.destination(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(v4.span(), Span::new(14, 20));
        assert_eq!(
            v6.source(),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
        );
        assert_eq!(v6.span(), Span::new(14, 40));
    }

    #[test]
    fn ipv4_packet_len_is_the_total_length() {
        // Header and payload: 20 + 20
        assert_eq!(IpHeader::V4(ipv4()).packet_len(), 40);
    }

    #[test]
    fn ipv6_packet_len_adds_the_fixed_header() {
        // 40-byte fixed header + 8-byte payload
        assert_eq!(IpHeader::V6(ipv6()).packet_len(), 48);
    }

    #[test]
    fn ipv6_packet_len_does_not_overflow() {
        let largest = Ipv6 {
            payload_len: u16::MAX,
            ..ipv6()
        };

        assert_eq!(IpHeader::V6(largest).packet_len(), 40 + 65535);
    }

    #[test]
    fn as_ip() {
        assert_eq!(Header::Ipv4(ipv4()).as_ip(), Some(IpHeader::V4(ipv4())));
        assert_eq!(Header::Ipv6(ipv6()).as_ip(), Some(IpHeader::V6(ipv6())));
        assert_eq!(Header::Tcp(tcp()).as_ip(), None);
    }

    #[test]
    fn as_transport() {
        assert_eq!(
            Header::Tcp(tcp()).as_transport(),
            Some(TransportHeader::Tcp(tcp()))
        );
        assert_eq!(Header::Ipv4(ipv4()).as_transport(), None);

        let ethernet = Header::Ethernet(Ethernet {
            destination: MacAddr::new([0xff; 6]),
            source: MacAddr::new([0x02, 0, 0, 0, 0, 0x01]),
            ether_type: EtherType::IPV4,
            span: Span::new(0, 14),
        });
        assert_eq!(ethernet.as_ip(), None);
        assert_eq!(ethernet.as_transport(), None);
    }

    #[test]
    fn transport_header_span() {
        assert_eq!(TransportHeader::Tcp(tcp()).span(), Span::new(34, 20));
    }
}

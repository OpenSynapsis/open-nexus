//! Decoded headers: one variant per protocol decoded by onx

use std::fmt;

use crate::protocols::{
    ethernet::Ethernet,
    icmpv4::Icmpv4,
    icmpv6::Icmpv6,
    ipv4::Ipv4,
    ipv6::{Ipv6, Ipv6Extension, Ipv6ExtensionKind, Ipv6Fragment},
    tcp::Tcp,
    udp::Udp,
    Span,
};

/// A decoded header.
///
/// A packet is an ordered stack of headers, outermost first. Each variant
/// wraps the struct of its protocol, defined in the protocol's own file.
///
/// `#[non_exhaustive]`: adding a protocol is not a breaking change.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Header {
    /// Ethernet II
    Ethernet(Ethernet),
    /// IPv4, options included
    Ipv4(Ipv4),
    /// IPv6 fixed header; extension headers are separate headers
    Ipv6(Ipv6),
    /// IPv6 Fragment extension header
    Ipv6Fragment(Ipv6Fragment),
    /// IPv6 Hop-by-Hop, Routing or Destination Options extension header
    Ipv6Extension(Ipv6Extension),
    /// UDP
    Udp(Udp),
    /// TCP, options included
    Tcp(Tcp),
    /// ICMP for IPv4
    Icmpv4(Icmpv4),
    /// ICMP for IPv6
    Icmpv6(Icmpv6),
}

impl Header {
    /// Returns the kind of this header, without its fields
    pub fn kind(&self) -> HeaderKind {
        match self {
            Header::Ethernet(_) => HeaderKind::Ethernet,
            Header::Ipv4(_) => HeaderKind::Ipv4,
            Header::Ipv6(_) => HeaderKind::Ipv6,
            Header::Ipv6Fragment(_) => HeaderKind::Ipv6Fragment,
            Header::Ipv6Extension(ipv6_extension) => HeaderKind::Ipv6Extension(ipv6_extension.kind),
            Header::Udp(_) => HeaderKind::Udp,
            Header::Tcp(_) => HeaderKind::Tcp,
            Header::Icmpv4(_) => HeaderKind::Icmpv4,
            Header::Icmpv6(_) => HeaderKind::Icmpv6,
        }
    }

    /// Returns the position of this header in the raw packet
    pub fn span(&self) -> Span {
        match self {
            Header::Ethernet(ethernet) => ethernet.span,
            Header::Ipv4(ipv4) => ipv4.span,
            Header::Ipv6(ipv6) => ipv6.span,
            Header::Ipv6Fragment(ipv6_fragment) => ipv6_fragment.span,
            Header::Ipv6Extension(ipv6_extension) => ipv6_extension.span,
            Header::Udp(udp) => udp.span,
            Header::Tcp(tcp) => tcp.span,
            Header::Icmpv4(icmpv4) => icmpv4.span,
            Header::Icmpv6(icmpv6) => icmpv6.span,
        }
    }
}

/// Kind of a header decoded by onx, without its fields.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HeaderKind {
    /// Ethernet II
    Ethernet,
    /// IPv4
    Ipv4,
    /// IPv6 fixed header
    Ipv6,
    /// IPv6 Fragment extension header
    Ipv6Fragment,
    /// IPv6 extension header of the given kind
    Ipv6Extension(Ipv6ExtensionKind),
    /// TCP
    Tcp,
    /// UDP
    Udp,
    /// ICMP for IPv4
    Icmpv4,
    /// ICMP for IPv6
    Icmpv6,
}

impl fmt::Display for HeaderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            HeaderKind::Ethernet => "Ethernet",
            HeaderKind::Ipv4 => "IPv4",
            HeaderKind::Ipv6 => "IPv6",
            HeaderKind::Tcp => "TCP",
            HeaderKind::Udp => "UDP",
            HeaderKind::Icmpv4 => "ICMPv4",
            HeaderKind::Icmpv6 => "ICMPv6",
            HeaderKind::Ipv6Fragment => "IPv6 Fragment",
            HeaderKind::Ipv6Extension(ipv6_extension_kind) => ipv6_extension_kind.name(),
        };
        f.write_str(name)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::protocols::{
        ethernet::MacAddr, EtherType, Fragment, Icmpv4Type, Icmpv6Type, IpProtocol, TcpFlags,
    };

    #[test]
    fn kind_and_span_of_ethernet() {
        let header = Header::Ethernet(Ethernet {
            destination: MacAddr::new([0xff; 6]),
            source: MacAddr::new([0x02, 0, 0, 0, 0, 0x01]),
            ether_type: EtherType::IPV4,
            span: Span::new(0, 14),
        });

        assert_eq!(header.kind(), HeaderKind::Ethernet);
        assert_eq!(header.span(), Span::new(0, 14));
    }

    #[test]
    fn kind_and_span_of_ipv4() {
        let header = Header::Ipv4(Ipv4 {
            destination: Ipv4Addr::new(10, 0, 48, 1),
            source: Ipv4Addr::new(10, 0, 48, 2),
            protocol: IpProtocol::TCP,
            identification: 48300,
            total_len: 100,
            fragment: Fragment::NONE,
            span: Span::new(14, 20),
        });

        assert_eq!(header.kind(), HeaderKind::Ipv4);
        assert_eq!(header.span(), Span::new(14, 20));
    }

    #[test]
    fn kind_and_span_of_ipv6() {
        let header = Header::Ipv6(Ipv6 {
            destination: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x4801),
            source: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x4802),
            next_header: IpProtocol::TCP,
            payload_len: 100,
            flow_label: 120,
            span: Span::new(14, 40),
        });

        assert_eq!(header.kind(), HeaderKind::Ipv6);
        assert_eq!(header.span(), Span::new(14, 40));
    }

    #[test]
    fn kind_and_span_of_ipv6_fragment() {
        let header = Header::Ipv6Fragment(Ipv6Fragment {
            next_header: IpProtocol::TCP,
            fragment: Fragment::new(0, true),
            identification: 1200,
            span: Span::new(54, 8),
        });

        assert_eq!(header.kind(), HeaderKind::Ipv6Fragment);
        assert_eq!(header.span(), Span::new(54, 8));
    }

    #[test]
    fn kind_and_span_of_ipv6_extension() {
        // Hop-by-Hop with a Router Alert option, as carried by MLD
        let header = Header::Ipv6Extension(Ipv6Extension {
            kind: Ipv6ExtensionKind::HopByHop,
            next_header: IpProtocol::ICMPV6,
            span: Span::new(54, 8),
        });

        assert_eq!(
            header.kind(),
            HeaderKind::Ipv6Extension(Ipv6ExtensionKind::HopByHop)
        );
        assert_eq!(header.span(), Span::new(54, 8));
        assert_eq!(header.kind().to_string(), "IPv6 Hop-by-Hop");
    }

    #[test]
    fn kind_and_span_of_udp() {
        let header = Header::Udp(Udp {
            source_port: 53000,
            destination_port: 53,
            length: 40,
            span: Span::new(34, 8),
        });

        assert_eq!(header.kind(), HeaderKind::Udp);
        assert_eq!(header.span(), Span::new(34, 8));
    }

    #[test]
    fn kind_and_span_of_tcp() {
        let header = Header::Tcp(Tcp {
            source_port: 49152,
            destination_port: 445,
            sequence_number: 1000,
            acknowledgment_number: 2000,
            flags: TcpFlags::ACK,
            window_size: 64240,
            span: Span::new(34, 20),
        });

        assert_eq!(header.kind(), HeaderKind::Tcp);
        assert_eq!(header.span(), Span::new(34, 20));
    }

    #[test]
    fn kind_and_span_of_icmpv4() {
        let header = Header::Icmpv4(Icmpv4 {
            icmp_type: Icmpv4Type::ECHO_REQUEST,
            code: 0,
            rest_of_header: [0, 1, 0, 1],
            span: Span::new(34, 8),
        });

        assert_eq!(header.kind(), HeaderKind::Icmpv4);
        assert_eq!(header.span(), Span::new(34, 8));
    }

    #[test]
    fn kind_and_span_of_icmpv6() {
        let header = Header::Icmpv6(Icmpv6 {
            icmp_type: Icmpv6Type::NEIGHBOR_SOLICITATION,
            code: 0,
            rest_of_header: [0; 4],
            span: Span::new(54, 8),
        });

        assert_eq!(header.kind(), HeaderKind::Icmpv6);
        assert_eq!(header.span(), Span::new(54, 8));
    }
}

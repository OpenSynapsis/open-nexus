//! Decoded packet: metadata and the stack of decoded headers

use arrayvec::ArrayVec;
use time::OffsetDateTime;

use crate::core::packet::PacketId;
use crate::protocols::{layer::IpLayers, Header, IpHeader, IpLayer, Stop};

/// Maximum number of headers decoded in one packet.
///
/// A bound against crafted packets nesting headers without end: decoding
/// stops with [`Stop::TooDeep`] instead of doing unbounded work. A real
/// VXLAN stack (Ethernet, 2 VLAN tags, IPv4, UDP, VXLAN, Ethernet, IPv4, TCP)
/// already has 9 headers.
pub const MAX_DEPTH: usize = 16;

/// A decoded packet: its metadata and its headers, outermost first.
///
/// Built by [`RawPacket::decode`](crate::core::packet::RawPacket::decode).
/// Owns its data (no reference to the raw bytes), so it can outlive them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    id: PacketId,
    timestamp: OffsetDateTime,
    original_len: usize,
    headers: ArrayVec<Header, MAX_DEPTH>,
    stopped: Option<Stop>,
}

impl Packet {
    pub(crate) fn new(
        id: PacketId,
        timestamp: OffsetDateTime,
        original_len: usize,
        headers: ArrayVec<Header, MAX_DEPTH>,
        stopped: Option<Stop>,
    ) -> Self {
        Self {
            id,
            timestamp,
            original_len,
            headers,
            stopped,
        }
    }

    /// Returns the identity of this packet (its position in the capture)
    pub fn id(&self) -> PacketId {
        self.id
    }

    /// Returns the timestamp when this packet was captured
    pub fn timestamp(&self) -> OffsetDateTime {
        self.timestamp
    }

    /// Returns the length of the packet as it was on the wire
    pub fn original_len(&self) -> usize {
        self.original_len
    }

    /// Returns the decoded headers, outermost first
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    /// Returns why decoding ended early, or `None` if it reached its normal end
    pub fn stopped(&self) -> Option<Stop> {
        self.stopped
    }

    /// Returns the IP headers of this packet, outermost first: one per IP
    /// layer, several for a tunnel.
    pub fn ip_headers(&self) -> impl Iterator<Item = IpHeader> + use<'_> {
        self.headers().iter().filter_map(Header::as_ip)
    }

    /// Returns the outermost IP header (the tunnel endpoints, if tunneled)
    pub fn outermost_ip(&self) -> Option<IpHeader> {
        self.ip_headers().next()
    }

    /// Returns the innermost IP header (the end hosts, if tunneled)
    pub fn innermost_ip(&self) -> Option<IpHeader> {
        self.ip_headers().last()
    }

    /// Returns the IP layers of this packet, outermost first: each IP
    /// header with the protocol it carries and its transport header.
    ///
    /// The transport header of an IP layer is the one directly after its IP
    /// header, IPv6 extension headers aside; `None` if there is none (e.g. a
    /// non-first fragment, or an IP header carrying another IP header).
    pub fn ip_layers(&self) -> impl Iterator<Item = IpLayer> + use<'_> {
        IpLayers::new(&self.headers)
    }

    /// Returns the innermost IP layer.
    ///
    /// For a tunneled packet, the end hosts and their transport: never the
    /// inner addresses with the tunnel's ports.
    pub fn innermost_ip_layer(&self) -> Option<IpLayer> {
        self.ip_layers().last()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::protocols::{
        ethernet::MacAddr, EtherType, Ethernet, Fragment, IpProtocol, Ipv4, Ipv6, Ipv6Extension,
        Ipv6ExtensionKind, Ipv6Fragment, Span, Tcp, TcpFlags, Udp,
    };

    fn ethernet() -> Header {
        Header::Ethernet(Ethernet {
            destination: MacAddr::new([0xff; 6]),
            source: MacAddr::new([0x02, 0, 0, 0, 0, 0x01]),
            ether_type: EtherType::IPV4,
            span: Span::new(0, 14),
        })
    }

    /// IPv4 header from 10.0.0.`from` to 10.0.0.`to` at `start`
    fn ipv4(from: u8, to: u8, protocol: IpProtocol, start: u32) -> Header {
        Header::Ipv4(Ipv4 {
            source: Ipv4Addr::new(10, 0, 0, from),
            destination: Ipv4Addr::new(10, 0, 0, to),
            protocol,
            identification: 1,
            total_len: 100,
            fragment: Fragment::NONE,
            span: Span::new(start, 20),
        })
    }

    fn ipv6(start: u32) -> Header {
        Header::Ipv6(Ipv6 {
            source: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            destination: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
            next_header: IpProtocol::TCP,
            payload_len: 20,
            flow_label: 0,
            span: Span::new(start, 40),
        })
    }

    fn tcp(start: u32) -> Header {
        Header::Tcp(Tcp {
            source_port: 49152,
            destination_port: 445,
            sequence_number: 1,
            acknowledgment_number: 0,
            flags: TcpFlags::SYN,
            window_size: 64240,
            span: Span::new(start, 20),
        })
    }

    fn udp(start: u32) -> Header {
        Header::Udp(Udp {
            source_port: 49152,
            destination_port: 4789,
            length: 58,
            span: Span::new(start, 8),
        })
    }

    fn hop_by_hop(start: u32) -> Header {
        Header::Ipv6Extension(Ipv6Extension {
            kind: Ipv6ExtensionKind::HopByHop,
            next_header: IpProtocol::IPV6_FRAG,
            span: Span::new(start, 8),
        })
    }

    fn ipv6_fragment(offset: u16, start: u32) -> Header {
        Header::Ipv6Fragment(Ipv6Fragment {
            next_header: IpProtocol::TCP,
            fragment: Fragment::new(offset, true),
            identification: 7,
            span: Span::new(start, 8),
        })
    }

    /// The upper-layer protocol of each IP layer
    fn protocols(packet: &Packet) -> Vec<IpProtocol> {
        packet.ip_layers().map(|layer| layer.protocol).collect()
    }

    /// The transport header of each IP layer, as spans (None: no transport)
    fn transport_spans(packet: &Packet) -> Vec<Option<Span>> {
        packet
            .ip_layers()
            .map(|layer| layer.transport.map(|t| t.span()))
            .collect()
    }

    fn packet(headers: &[Header]) -> Packet {
        Packet::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            100,
            headers.iter().copied().collect(),
            None,
        )
    }

    /// Three IP layers, as the decoder will produce once tunnels are
    /// supported: IPv4 in IPv4 (protocol 4), carrying IPv6 (6in4,
    /// protocol 41), carrying TCP
    fn three_ip_layers() -> Packet {
        packet(&[
            ethernet(),
            ipv4(1, 2, IpProtocol::from(4), 14),
            ipv4(3, 4, IpProtocol::from(41), 34),
            ipv6(54),
            tcp(94),
        ])
    }

    #[test]
    fn no_ip_header() {
        let packet = packet(&[ethernet()]);

        assert_eq!(packet.ip_headers().count(), 0);
        assert_eq!(packet.outermost_ip(), None);
        assert_eq!(packet.innermost_ip(), None);
    }

    #[test]
    fn one_ip_layer_is_outermost_and_innermost() {
        let packet = packet(&[ethernet(), ipv4(1, 2, IpProtocol::TCP, 14), tcp(34)]);

        assert_eq!(packet.ip_headers().count(), 1);
        assert_eq!(packet.outermost_ip(), packet.innermost_ip());
        assert_eq!(
            packet.innermost_ip().map(|ip| ip.source()),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn ip_headers_outermost_first() {
        let spans: Vec<Span> = three_ip_layers().ip_headers().map(|ip| ip.span()).collect();

        assert_eq!(
            spans,
            vec![Span::new(14, 20), Span::new(34, 20), Span::new(54, 40)]
        );
    }

    #[test]
    fn outermost_and_innermost_of_a_tunnel() {
        let packet = three_ip_layers();

        assert_eq!(
            packet.outermost_ip().map(|ip| ip.destination()),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        assert_eq!(
            packet.innermost_ip().map(|ip| ip.destination()),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)))
        );
    }

    #[test]
    fn packet_size_stays_reasonable() {
        // Headers are stored inline: this bound makes growth a conscious
        // decision (e.g. when adding IPv6 or raising MAX_DEPTH).
        let size = std::mem::size_of::<Packet>();
        assert!(size <= 1024, "Packet is {size} bytes");
    }

    #[test]
    fn ip_layer_with_its_transport() {
        let packet = packet(&[ethernet(), ipv4(1, 2, IpProtocol::TCP, 14), tcp(34)]);

        assert_eq!(transport_spans(&packet), vec![Some(Span::new(34, 20))]);
    }

    #[test]
    fn ipv6_extensions_are_skipped() {
        let packet = packet(&[
            ethernet(),
            ipv6(14),
            hop_by_hop(54),
            ipv6_fragment(0, 62),
            tcp(70),
        ]);

        assert_eq!(transport_spans(&packet), vec![Some(Span::new(70, 20))]);
    }

    #[test]
    fn non_first_fragment_has_no_transport() {
        let packet = packet(&[ethernet(), ipv6(14), ipv6_fragment(185, 54)]);

        assert_eq!(transport_spans(&packet), vec![None]);
    }

    #[test]
    fn ip_carrying_ip_has_no_transport() {
        assert_eq!(
            transport_spans(&three_ip_layers()),
            vec![None, None, Some(Span::new(94, 20))]
        );
    }

    #[test]
    fn tunnel_over_udp_pairs_each_layer_with_its_own_transport() {
        // VXLAN-like: outer IPv4 and UDP, then an inner frame with its own
        // IPv4 and TCP
        let packet = packet(&[
            ethernet(),
            ipv4(1, 2, IpProtocol::UDP, 14),
            udp(34),
            ethernet(),
            ipv4(3, 4, IpProtocol::TCP, 56),
            tcp(76),
        ]);

        assert_eq!(
            transport_spans(&packet),
            vec![Some(Span::new(34, 8)), Some(Span::new(76, 20))]
        );

        let layer = packet.innermost_ip_layer().unwrap();
        assert_eq!(layer.ip.source(), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
        assert_eq!(layer.transport.map(|t| t.span()), Some(Span::new(76, 20)));
    }

    #[test]
    fn no_ip_layer() {
        let packet = packet(&[ethernet()]);

        assert_eq!(packet.ip_layers().count(), 0);
        assert_eq!(packet.innermost_ip_layer(), None);
    }

    #[test]
    fn protocol_of_an_ipv4_layer() {
        let packet = packet(&[ethernet(), ipv4(1, 2, IpProtocol::TCP, 14), tcp(34)]);

        assert_eq!(protocols(&packet), vec![IpProtocol::TCP]);
    }

    #[test]
    fn protocol_is_known_without_a_transport_header() {
        // IGMP is not decoded: the stack ends with the IPv4 header
        let packet = packet(&[ethernet(), ipv4(1, 2, IpProtocol::IGMP, 14)]);

        assert_eq!(protocols(&packet), vec![IpProtocol::IGMP]);
    }

    #[test]
    fn protocol_resolves_ipv6_extensions() {
        // IPv6 announces Hop-by-Hop, which announces Fragment, which
        // announces TCP
        let mut fixed = ipv6(14);
        if let Header::Ipv6(ipv6) = &mut fixed {
            ipv6.next_header = IpProtocol::IPV6_HOPOPT;
        }
        let packet = packet(&[
            ethernet(),
            fixed,
            hop_by_hop(54),
            ipv6_fragment(0, 62),
            tcp(70),
        ]);

        assert_eq!(protocols(&packet), vec![IpProtocol::TCP]);
    }

    #[test]
    fn protocol_of_a_non_first_ipv6_fragment() {
        let packet = packet(&[ethernet(), ipv6(14), ipv6_fragment(185, 54)]);

        assert_eq!(protocols(&packet), vec![IpProtocol::TCP]);
    }

    #[test]
    fn protocol_of_each_tunnel_layer() {
        assert_eq!(
            protocols(&three_ip_layers()),
            vec![IpProtocol::from(4), IpProtocol::from(41), IpProtocol::TCP]
        );
    }
}

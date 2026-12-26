//! The 5-tuple flow key: addresses, transport protocol and ports

use std::net::{IpAddr, SocketAddr};

use crate::flow::{Direction, FlowKeyExtractor};
use crate::protocols::{IpProtocol, Packet, TransportHeader};

/// A normalized 5-tuple: both directions of a conversation give the same
/// key.
///
/// Endpoints are ordered lowest first. Fields are private, so a key can
/// only be built normalized: through the constructors, which also return
/// the [`Direction`] of the packet the key was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    a: IpAddr,
    b: IpAddr,
    transport: TransportKey,
}

/// The transport part of a [`FiveTuple`]: ports only where the protocol has
/// them.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKey {
    /// TCP: the port of each endpoint
    Tcp {
        /// Port of endpoint `a`
        a_port: u16,
        /// Port of endpoint `b`
        b_port: u16,
    },
    /// UDP: the port of each endpoint
    Udp {
        /// Port of endpoint `a`
        a_port: u16,
        /// Port of endpoint `b`
        b_port: u16,
    },
    /// ICMP Echo (v4 or v6): the identifier, shared by requests and replies
    IcmpEcho {
        /// Echo identifier, chosen by the sender of the request
        identifier: u16,
    },
    /// Any other protocol, or a packet without a transport header (e.g. a
    /// non-first fragment): addresses and protocol only
    Other(IpProtocol),
}

impl FiveTuple {
    /// The key of a TCP packet from `source` to `destination`
    pub fn tcp(source: SocketAddr, destination: SocketAddr) -> (FiveTuple, Direction) {
        let (a, b, direction) = ordered(source, destination);
        let transport = TransportKey::Tcp {
            a_port: a.port(),
            b_port: b.port(),
        };
        (FiveTuple::new(a.ip(), b.ip(), transport), direction)
    }

    /// The key of a UDP packet from `source` to `destination`
    pub fn udp(source: SocketAddr, destination: SocketAddr) -> (FiveTuple, Direction) {
        let (a, b, direction) = ordered(source, destination);
        let transport = TransportKey::Udp {
            a_port: a.port(),
            b_port: b.port(),
        };
        (FiveTuple::new(a.ip(), b.ip(), transport), direction)
    }

    /// The key of an ICMP Echo Request or Reply with the given identifier
    pub fn icmp_echo(
        source: IpAddr,
        destination: IpAddr,
        identifier: u16,
    ) -> (FiveTuple, Direction) {
        let (a, b, direction) = ordered(source, destination);
        let transport = TransportKey::IcmpEcho { identifier };
        (FiveTuple::new(a, b, transport), direction)
    }

    /// The key of a packet of any other protocol, or without ports
    pub fn other(
        source: IpAddr,
        destination: IpAddr,
        protocol: IpProtocol,
    ) -> (FiveTuple, Direction) {
        let (a, b, direction) = ordered(source, destination);
        (
            FiveTuple::new(a, b, TransportKey::Other(protocol)),
            direction,
        )
    }

    /// Private: callers go through the constructors above, which order the
    /// endpoints first
    fn new(a: IpAddr, b: IpAddr, transport: TransportKey) -> FiveTuple {
        FiveTuple { a, b, transport }
    }

    /// Returns the address of the lowest endpoint
    pub fn a(&self) -> IpAddr {
        self.a
    }

    /// Returns the address of the highest endpoint
    pub fn b(&self) -> IpAddr {
        self.b
    }

    /// Returns the transport part of the key
    pub fn transport(&self) -> TransportKey {
        self.transport
    }
}

/// Orders two endpoints lowest first. `Forward` if `source` stays first
/// (equal endpoints included), `Reverse` if they were swapped. For TCP/UDP
/// the endpoints are `SocketAddr`: address and port move together.
fn ordered<T: Ord>(source: T, destination: T) -> (T, T, Direction) {
    if source <= destination {
        (source, destination, Direction::Forward)
    } else {
        (destination, source, Direction::Reverse)
    }
}

/// The built-in flow key: the 5-tuple of the innermost IP layer.
///
/// For a tunneled packet, the end hosts and their ports. TCP and UDP are
/// keyed by ports, ICMP Echo (v4 or v6) by its identifier; anything else,
/// including a non-first fragment, by addresses and protocol. A packet
/// without an IP layer (e.g. ARP) has no key.
#[derive(Debug, Clone, Copy, Default)]
pub struct InnermostFiveTuple;

impl FlowKeyExtractor for InnermostFiveTuple {
    type Key = FiveTuple;

    fn extract(&self, packet: &Packet) -> Option<(FiveTuple, Direction)> {
        let layer = packet.innermost_ip_layer()?;
        let (source, destination) = (layer.ip.source(), layer.ip.destination());

        let echo_or_other = |identifier: Option<u16>| match identifier {
            Some(id) => FiveTuple::icmp_echo(source, destination, id),
            None => FiveTuple::other(source, destination, layer.protocol),
        };

        let tuple = match layer.transport {
            Some(TransportHeader::Tcp(tcp)) => FiveTuple::tcp(
                SocketAddr::new(source, tcp.source_port),
                SocketAddr::new(destination, tcp.destination_port),
            ),
            Some(TransportHeader::Udp(udp)) => FiveTuple::udp(
                SocketAddr::new(source, udp.source_port),
                SocketAddr::new(destination, udp.destination_port),
            ),
            Some(TransportHeader::Icmpv4(icmpv4)) => echo_or_other(icmpv4.echo_identifier()),
            Some(TransportHeader::Icmpv6(icmpv6)) => echo_or_other(icmpv6.echo_identifier()),
            _ => FiveTuple::other(source, destination, layer.protocol),
        };
        Some(tuple)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use time::OffsetDateTime;

    use super::*;
    use crate::core::packet::{LinkType, PacketId, RawPacket};

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn endpoint(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(ip(last), port)
    }

    #[test]
    fn both_directions_give_the_same_key() {
        let (request, forward) = FiveTuple::tcp(endpoint(1, 49152), endpoint(2, 445));
        let (reply, reverse) = FiveTuple::tcp(endpoint(2, 445), endpoint(1, 49152));

        assert_eq!(request, reply);
        assert_eq!(forward, Direction::Forward);
        assert_eq!(reverse, Direction::Reverse);
    }

    #[test]
    fn each_address_keeps_its_own_port() {
        // From 10.0.0.2:80 to 10.0.0.1:5000. Sorting addresses and ports
        // independently would give 10.0.0.1:80 - 10.0.0.2:5000, endpoints
        // that do not exist.
        let (key, direction) = FiveTuple::tcp(endpoint(2, 80), endpoint(1, 5000));

        assert_eq!(key.a(), ip(1));
        assert_eq!(key.b(), ip(2));
        assert_eq!(
            key.transport(),
            TransportKey::Tcp {
                a_port: 5000,
                b_port: 80
            }
        );
        assert_eq!(direction, Direction::Reverse);
    }

    #[test]
    fn same_address_is_ordered_by_port() {
        // Two processes on one host talking over loopback
        let (key, direction) = FiveTuple::udp(endpoint(1, 5353), endpoint(1, 53));

        assert_eq!(
            key.transport(),
            TransportKey::Udp {
                a_port: 53,
                b_port: 5353
            }
        );
        assert_eq!(direction, Direction::Reverse);
    }

    #[test]
    fn packet_to_itself_is_forward() {
        let (_, direction) = FiveTuple::udp(endpoint(1, 53), endpoint(1, 53));

        assert_eq!(direction, Direction::Forward);
    }

    #[test]
    fn tcp_and_udp_with_the_same_endpoints_differ() {
        let (tcp, _) = FiveTuple::tcp(endpoint(1, 53), endpoint(2, 53));
        let (udp, _) = FiveTuple::udp(endpoint(1, 53), endpoint(2, 53));

        assert_ne!(tcp, udp);
    }

    #[test]
    fn echo_request_and_reply_share_a_key() {
        let (request, forward) = FiveTuple::icmp_echo(ip(1), ip(2), 0x1234);
        let (reply, reverse) = FiveTuple::icmp_echo(ip(2), ip(1), 0x1234);

        assert_eq!(request, reply);
        assert_eq!(
            request.transport(),
            TransportKey::IcmpEcho { identifier: 0x1234 }
        );
        assert_eq!((forward, reverse), (Direction::Forward, Direction::Reverse));
    }

    #[test]
    fn concurrent_pings_are_separate_flows() {
        let (first, _) = FiveTuple::icmp_echo(ip(1), ip(2), 0x1234);
        let (second, _) = FiveTuple::icmp_echo(ip(1), ip(2), 0x5678);

        assert_ne!(first, second);
    }

    #[test]
    fn other_protocol_orders_addresses() {
        let (key, direction) = FiveTuple::other(ip(9), ip(3), IpProtocol::IGMP);

        assert_eq!((key.a(), key.b()), (ip(3), ip(9)));
        assert_eq!(key.transport(), TransportKey::Other(IpProtocol::IGMP));
        assert_eq!(direction, Direction::Reverse);
    }

    // End-to-end fixtures: raw Ethernet frames, decoded by RawPacket

    /// Ethernet + IPv4 (10.0.0.`from` -> 10.0.0.`to`) carrying `payload`,
    /// with the given protocol and fragment offset (8-byte units)
    fn frame(from: u8, to: u8, protocol: u8, fragment_offset: u16, payload: &[u8]) -> Packet {
        let total_len = u16::try_from(20 + payload.len()).unwrap();
        let mut bytes = vec![0xff; 6];
        bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00]);
        bytes.extend_from_slice(&[0x45, 0]);
        bytes.extend_from_slice(&total_len.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes.extend_from_slice(&fragment_offset.to_be_bytes());
        bytes.extend_from_slice(&[64, protocol, 0, 0, 10, 0, 0, from, 10, 0, 0, to]);
        bytes.extend_from_slice(payload);
        let original_len = bytes.len();
        RawPacket::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            bytes,
            original_len,
            LinkType::Ethernet,
        )
        .decode()
    }

    /// 20-byte TCP header (ACK, no options)
    fn tcp(source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&source_port.to_be_bytes());
        bytes.extend_from_slice(&destination_port.to_be_bytes());
        bytes.extend_from_slice(&[0; 8]); // sequence, acknowledgment
        bytes.extend_from_slice(&[5 << 4, 0x10, 0xfa, 0xf0, 0, 0, 0, 0]);
        bytes
    }

    /// 8-byte UDP header, no payload
    fn udp(source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&source_port.to_be_bytes());
        bytes.extend_from_slice(&destination_port.to_be_bytes());
        bytes.extend_from_slice(&[0, 8, 0, 0]);
        bytes
    }

    /// 8-byte ICMPv4 header: type, code, identifier 0x1234, sequence 1
    fn icmp(icmp_type: u8, code: u8) -> Vec<u8> {
        vec![icmp_type, code, 0, 0, 0x12, 0x34, 0, 1]
    }

    #[test]
    fn extract_tcp_in_both_directions() {
        let request = frame(1, 2, 6, 0, &tcp(49152, 445));
        let reply = frame(2, 1, 6, 0, &tcp(445, 49152));

        let (request_key, forward) = InnermostFiveTuple.extract(&request).unwrap();
        let (reply_key, reverse) = InnermostFiveTuple.extract(&reply).unwrap();

        assert_eq!(request_key, reply_key);
        assert_eq!(
            request_key.transport(),
            TransportKey::Tcp {
                a_port: 49152,
                b_port: 445
            }
        );
        assert_eq!((forward, reverse), (Direction::Forward, Direction::Reverse));
    }

    #[test]
    fn extract_udp() {
        let packet = frame(2, 1, 17, 0, &udp(53, 53000));

        let (key, direction) = InnermostFiveTuple.extract(&packet).unwrap();

        assert_eq!((key.a(), key.b()), (ip(1), ip(2)));
        assert_eq!(
            key.transport(),
            TransportKey::Udp {
                a_port: 53000,
                b_port: 53
            }
        );
        assert_eq!(direction, Direction::Reverse);
    }

    #[test]
    fn extract_echo_request_and_reply_as_one_flow() {
        let request = frame(1, 2, 1, 0, &icmp(8, 0));
        let reply = frame(2, 1, 1, 0, &icmp(0, 0));

        let (request_key, _) = InnermostFiveTuple.extract(&request).unwrap();
        let (reply_key, _) = InnermostFiveTuple.extract(&reply).unwrap();

        assert_eq!(request_key, reply_key);
        assert_eq!(
            request_key.transport(),
            TransportKey::IcmpEcho { identifier: 0x1234 }
        );
    }

    /// Ethernet + IPv6 (2001:db8::`from` -> 2001:db8::`to`) carrying an
    /// 8-byte ICMPv6 header: type, code, identifier 0xbeef, sequence 1
    fn icmpv6_frame(from: u16, to: u16, icmp_type: u8) -> Packet {
        let mut bytes = vec![0xff; 6];
        bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01, 0x86, 0xdd]);
        bytes.extend_from_slice(&[0x60, 0, 0, 0, 0, 8, 58, 64]);
        bytes.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, from).octets());
        bytes.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, to).octets());
        bytes.extend_from_slice(&[icmp_type, 0, 0, 0, 0xbe, 0xef, 0, 1]);
        let original_len = bytes.len();
        RawPacket::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            bytes,
            original_len,
            LinkType::Ethernet,
        )
        .decode()
    }

    #[test]
    fn extract_icmpv6_echo_request_and_reply_as_one_flow() {
        let request = icmpv6_frame(1, 2, 128);
        let reply = icmpv6_frame(2, 1, 129);

        let (request_key, _) = InnermostFiveTuple.extract(&request).unwrap();
        let (reply_key, _) = InnermostFiveTuple.extract(&reply).unwrap();

        assert_eq!(request_key, reply_key);
        assert_eq!(
            request_key.transport(),
            TransportKey::IcmpEcho { identifier: 0xbeef }
        );
    }

    #[test]
    fn extract_other_icmpv6_by_protocol() {
        // Neighbor Solicitation: no Echo identifier
        let packet = icmpv6_frame(1, 2, 135);

        let (key, _) = InnermostFiveTuple.extract(&packet).unwrap();

        assert_eq!(key.transport(), TransportKey::Other(IpProtocol::ICMPV6));
    }

    #[test]
    fn extract_other_icmp_by_protocol() {
        // Destination Unreachable (port unreachable): no Echo identifier
        let packet = frame(1, 2, 1, 0, &icmp(3, 3));

        let (key, _) = InnermostFiveTuple.extract(&packet).unwrap();

        assert_eq!(key.transport(), TransportKey::Other(IpProtocol::ICMP));
    }

    #[test]
    fn extract_undecoded_protocol_by_protocol() {
        // IGMP is not decoded: the packet stops after IPv4, still has a key
        let packet = frame(1, 2, 2, 0, &[0x16, 0, 0, 0, 239, 1, 1, 1]);

        let (key, _) = InnermostFiveTuple.extract(&packet).unwrap();

        assert_eq!(key.transport(), TransportKey::Other(IpProtocol::IGMP));
    }

    #[test]
    fn extract_non_first_fragment_by_protocol() {
        // Fragment offset 185: no UDP header in this packet
        let packet = frame(1, 2, 17, 185, &[0; 8]);

        let (key, _) = InnermostFiveTuple.extract(&packet).unwrap();

        assert_eq!(key.transport(), TransportKey::Other(IpProtocol::UDP));
    }

    /// 20-byte IPv4 header (192.168.0.`from` -> 192.168.0.`to`) carrying
    /// `payload`, to be tunneled inside [`frame`]
    fn inner_ipv4(from: u8, to: u8, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = u16::try_from(20 + payload.len()).unwrap();
        let mut bytes = vec![0x45, 0];
        bytes.extend_from_slice(&total_len.to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0, 64, protocol, 0, 0]);
        bytes.extend_from_slice(&[192, 168, 0, from, 192, 168, 0, to]);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn extract_innermost_tcp_through_ip_in_ip() {
        // Outer 10.0.0.1 -> 10.0.0.2 (protocol 4), inner 192.168.0.2 -> .1
        let inner = inner_ipv4(2, 1, 6, &tcp(445, 49152));
        let packet = frame(1, 2, 4, 0, &inner);

        let (key, direction) = InnermostFiveTuple.extract(&packet).unwrap();

        assert_eq!(
            (key.a(), key.b()),
            (
                IpAddr::from([192, 168, 0, 1]),
                IpAddr::from([192, 168, 0, 2])
            )
        );
        assert_eq!(
            key.transport(),
            TransportKey::Tcp {
                a_port: 49152,
                b_port: 445
            }
        );
        // The direction follows the inner packet, not the tunnel
        assert_eq!(direction, Direction::Reverse);
    }

    #[test]
    fn tunnel_layers_carry_the_inner_protocol() {
        let inner = inner_ipv4(1, 2, 17, &udp(53000, 53));
        let packet = frame(1, 2, 4, 0, &inner);

        let layers: Vec<_> = packet.ip_layers().collect();

        assert_eq!(layers.len(), 2);
        // The outer layer announces IPv4 and has no transport header of its own
        assert_eq!(layers[0].protocol, IpProtocol::IPV4);
        assert!(layers[0].transport.is_none());
        assert_eq!(layers[1].protocol, IpProtocol::UDP);
        assert!(layers[1].transport.is_some());
    }

    #[test]
    fn no_key_without_ip() {
        let packet = RawPacket::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            vec![0xff; 14],
            14,
            LinkType::Ethernet,
        )
        .decode();

        assert_eq!(InnermostFiveTuple.extract(&packet), None);
    }
}

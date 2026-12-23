//! The 5-tuple flow key: addresses, transport protocol and ports

use std::net::{IpAddr, SocketAddr};

use crate::flow::Direction;
use crate::protocols::IpProtocol;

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
    Tcp { a_port: u16, b_port: u16 },
    /// UDP: the port of each endpoint
    Udp { a_port: u16, b_port: u16 },
    /// ICMP Echo (v4 or v6): the identifier, shared by requests and replies
    IcmpEcho { identifier: u16 },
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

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
}

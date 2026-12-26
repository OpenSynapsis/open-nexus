//! Flow identification: how packets are grouped into flows
//!
//! A flow key is computed from one decoded packet by a [`FlowKeyExtractor`].
//! Packets with the same key belong to the same flow.

pub mod five_tuple;

use std::hash::Hash;

pub use five_tuple::{FiveTuple, InnermostFiveTuple, TransportKey};

use crate::protocols::Packet;

/// Direction of a packet relative to its flow key.
///
/// A bidirectional key is normalized: both directions of a conversation give
/// the same key, ordered as the extractor chooses (e.g. lowest endpoint
/// first). The direction keeps what normalization drops: which side sent
/// the packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the first endpoint of the key to the second
    Forward,
    /// From the second endpoint of the key to the first
    Reverse,
}

/// Computes the flow key of a packet.
///
/// An extractor is **stateless**: the key is a function of the packet alone
/// (its headers and metadata) and of the extractor's configuration. The
/// same packet always gets the same key, whatever the packets seen before
/// it, so packets can be processed in any order or in parallel. Do not hide
/// state behind `&self` (`RefCell`, `Mutex`): identification that needs
/// earlier packets, such as TCP sessions, is a layer over an extractor.
///
/// Any closure `Fn(&Packet) -> Option<(K, Direction)>` is an extractor.
///
/// # Examples
///
/// A named struct, reusable and configurable: built-in extractors such as
/// [`InnermostFiveTuple`] are written this way. This one keys a packet by
/// its pair of hosts, whatever the ports, on the outermost or the innermost
/// IP layer:
///
/// ```
/// use std::net::IpAddr;
///
/// use onx::flow::{Direction, FlowKeyExtractor};
/// use onx::protocols::Packet;
///
/// struct HostPair {
///     /// Use the outermost IP layer (a tunnel's endpoints) instead of the
///     /// innermost one
///     outermost: bool,
/// }
///
/// impl FlowKeyExtractor for HostPair {
///     type Key = (IpAddr, IpAddr);
///
///     fn extract(&self, packet: &Packet) -> Option<(Self::Key, Direction)> {
///         let ip = if self.outermost {
///             packet.outermost_ip()?
///         } else {
///             packet.innermost_ip()?
///         };
///         let (source, destination) = (ip.source(), ip.destination());
///         // Normalized: both directions of a conversation get the same key
///         if source <= destination {
///             Some(((source, destination), Direction::Forward))
///         } else {
///             Some(((destination, source), Direction::Reverse))
///         }
///     }
/// }
///
/// # use onx::core::packet::{LinkType, PacketId, RawPacket};
/// # use time::OffsetDateTime;
/// # // Ethernet + IPv4 (10.0.0.2 -> 10.0.0.1) + UDP (53 -> 53000)
/// # let frame = [
/// #     &[0xff; 6][..], &[0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00],
/// #     &[0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1],
/// #     &[0, 53, 0xcf, 0x08, 0, 8, 0, 0],
/// # ].concat();
/// # let len = frame.len();
/// # let packet =
/// #     RawPacket::new(PacketId::FIRST, OffsetDateTime::UNIX_EPOCH, frame, len, LinkType::Ethernet)
/// #         .decode();
/// let (key, direction) = HostPair { outermost: false }.extract(&packet).unwrap();
///
/// assert_eq!(key, ("10.0.0.1".parse()?, "10.0.0.2".parse()?));
/// assert_eq!(direction, Direction::Reverse);
/// # Ok::<(), std::net::AddrParseError>(())
/// ```
///
/// A closure, for a one-off key. This one keys a packet by the protocol
/// carried by its innermost IP layer only, without direction:
///
/// ```
/// use onx::flow::{Direction, FlowKeyExtractor};
/// use onx::protocols::{IpProtocol, Packet};
///
/// // The parameter is annotated: the closure is stored in a variable
/// // before being used as an extractor, so nothing else gives its type
/// let by_protocol = |packet: &Packet| {
///     let layer = packet.innermost_ip_layer()?;
///     Some((layer.protocol, Direction::Forward))
/// };
///
/// # use onx::core::packet::{LinkType, PacketId, RawPacket};
/// # use time::OffsetDateTime;
/// # // Ethernet + IPv4 (10.0.0.2 -> 10.0.0.1) + UDP (53 -> 53000)
/// # let frame = [
/// #     &[0xff; 6][..], &[0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00],
/// #     &[0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1],
/// #     &[0, 53, 0xcf, 0x08, 0, 8, 0, 0],
/// # ].concat();
/// # let len = frame.len();
/// # let packet =
/// #     RawPacket::new(PacketId::FIRST, OffsetDateTime::UNIX_EPOCH, frame, len, LinkType::Ethernet)
/// #         .decode();
/// // The closure is a `FlowKeyExtractor`, through the blanket impl
/// assert_eq!(
///     by_protocol.extract(&packet),
///     Some((IpProtocol::UDP, Direction::Forward))
/// );
/// ```
pub trait FlowKeyExtractor {
    /// The flow key: owned, so it can be stored in an index
    type Key: Eq + Hash;

    /// Returns the flow key of `packet` and its direction, or `None` if the
    /// packet is not part of a flow for this extractor (e.g. no IP layer).
    fn extract(&self, packet: &Packet) -> Option<(Self::Key, Direction)>;
}

/// Any closure `Fn(&Packet) -> Option<(K, Direction)>` is an extractor.
///
/// Annotate the closure's parameter (`|packet: &Packet| ...`) when the
/// closure is not passed directly to a function expecting an extractor:
/// otherwise the compiler infers one specific lifetime for the borrow
/// instead of any lifetime, and this impl does not apply.
impl<F, K> FlowKeyExtractor for F
where
    F: Fn(&Packet) -> Option<(K, Direction)>,
    K: Eq + Hash,
{
    type Key = K;

    fn extract(&self, packet: &Packet) -> Option<(K, Direction)> {
        self(packet)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use arrayvec::ArrayVec;
    use time::OffsetDateTime;

    use super::*;
    use crate::core::packet::PacketId;
    use crate::protocols::{Fragment, Header, IpProtocol, Ipv4, Span};

    /// A packet with one IPv4 header from 10.0.0.`from` to 10.0.0.`to`
    fn ipv4_packet(from: u8, to: u8) -> Packet {
        let mut headers = ArrayVec::new();
        headers.push(Header::Ipv4(Ipv4 {
            source: Ipv4Addr::new(10, 0, 0, from),
            destination: Ipv4Addr::new(10, 0, 0, to),
            protocol: IpProtocol::UDP,
            identification: 1,
            total_len: 28,
            fragment: Fragment::NONE,
            span: Span::new(14, 20),
        }));
        Packet::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            42,
            headers,
            None,
        )
    }

    fn no_ip_packet() -> Packet {
        Packet::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            42,
            ArrayVec::new(),
            None,
        )
    }

    fn addr(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    /// A consumer generic over the extractor, as a flow index will be
    fn keys<E: FlowKeyExtractor>(extractor: &E, packets: &[Packet]) -> Vec<Option<E::Key>> {
        packets
            .iter()
            .map(|packet| extractor.extract(packet).map(|(key, _)| key))
            .collect()
    }

    /// A named extractor: the innermost source address, one direction only
    struct InnermostSource;

    impl FlowKeyExtractor for InnermostSource {
        type Key = IpAddr;

        fn extract(&self, packet: &Packet) -> Option<(IpAddr, Direction)> {
            let ip = packet.innermost_ip()?;
            Some((ip.source(), Direction::Forward))
        }
    }

    #[test]
    fn named_extractor() {
        let packets = [ipv4_packet(1, 2), ipv4_packet(2, 1), no_ip_packet()];

        assert_eq!(
            keys(&InnermostSource, &packets),
            vec![Some(addr(1)), Some(addr(2)), None]
        );
    }

    #[test]
    fn closure_extractor_with_normalized_direction() {
        // Host pair, lowest address first: both directions share one key
        let host_pair = |packet: &Packet| {
            let ip = packet.innermost_ip()?;
            let (source, destination) = (ip.source(), ip.destination());
            if source <= destination {
                Some(((source, destination), Direction::Forward))
            } else {
                Some(((destination, source), Direction::Reverse))
            }
        };

        assert_eq!(
            host_pair.extract(&ipv4_packet(1, 2)),
            Some(((addr(1), addr(2)), Direction::Forward))
        );
        assert_eq!(
            host_pair.extract(&ipv4_packet(2, 1)),
            Some(((addr(1), addr(2)), Direction::Reverse))
        );
        assert_eq!(host_pair.extract(&no_ip_packet()), None);
    }

    #[test]
    fn closure_extractor_in_a_generic_consumer() {
        let packets = [ipv4_packet(1, 2), no_ip_packet()];
        let destination = |packet: &Packet| {
            let ip = packet.innermost_ip()?;
            Some((ip.destination(), Direction::Forward))
        };

        assert_eq!(keys(&destination, &packets), vec![Some(addr(2)), None]);
    }
}

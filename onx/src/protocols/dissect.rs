//! The dissection loop: from raw bytes to a stack of decoded headers

use std::cmp::min;

use arrayvec::ArrayVec;

use crate::core::packet::{LinkType, RawPacket};
use crate::protocols::{
    next::Next,
    packet::{Packet, MAX_DEPTH},
    EtherType, Ethernet, Header, Icmpv4, Icmpv6, IpProtocol, Ipv4, Ipv6, Ipv6Extension,
    Ipv6ExtensionKind, Ipv6Fragment, Stop, Tcp, Udp,
};

impl RawPacket {
    /// Decode the protocol headers of this packet.
    ///
    /// Never fails: decoding keeps the headers decoded so far and records
    /// why it stopped early, if it did ([`Packet::stopped`]).
    pub fn decode(&self) -> Packet {
        let (headers, stopped) = dissect(self.data(), self.link_type());
        Packet::new(
            self.id(),
            self.timestamp(),
            self.original_len(),
            headers,
            stopped,
        )
    }
}

/// Decode headers from `data`, starting with the link layer
fn dissect(data: &[u8], link_type: LinkType) -> (ArrayVec<Header, MAX_DEPTH>, Option<Stop>) {
    let mut headers: ArrayVec<Header, MAX_DEPTH> = ArrayVec::new();
    let mut next = Next::Link(link_type);
    let mut offset: u32 = 0;
    let mut end: usize = data.len();

    loop {
        let bytes = data.get(offset as usize..end).unwrap_or_default();
        let decoded = match next {
            Next::Link(LinkType::Ethernet) => {
                as_header(Ethernet::decode(bytes, offset), Header::Ethernet)
            }
            Next::EtherType(EtherType::IPV4) => {
                as_header(Ipv4::decode(bytes, offset), Header::Ipv4)
            }
            Next::EtherType(EtherType::IPV6) => {
                as_header(Ipv6::decode(bytes, offset), Header::Ipv6)
            }
            Next::Ipv6Extension(IpProtocol::IPV6_FRAG) => {
                as_header(Ipv6Fragment::decode(bytes, offset), Header::Ipv6Fragment)
            }
            Next::Ipv6Extension(IpProtocol::IPV6_HOPOPT) => as_header(
                Ipv6Extension::decode(bytes, offset, Ipv6ExtensionKind::HopByHop),
                Header::Ipv6Extension,
            ),
            Next::Ipv6Extension(IpProtocol::IPV6_ROUTE) => as_header(
                Ipv6Extension::decode(bytes, offset, Ipv6ExtensionKind::Routing),
                Header::Ipv6Extension,
            ),
            Next::Ipv6Extension(IpProtocol::IPV6_OPTS) => as_header(
                Ipv6Extension::decode(bytes, offset, Ipv6ExtensionKind::DestinationOptions),
                Header::Ipv6Extension,
            ),
            // IP tunnels: the protocol field announces another IP header
            Next::IpProtocol(IpProtocol::IPV4) => {
                as_header(Ipv4::decode(bytes, offset), Header::Ipv4)
            }
            Next::IpProtocol(IpProtocol::IPV6) => {
                as_header(Ipv6::decode(bytes, offset), Header::Ipv6)
            }
            Next::IpProtocol(IpProtocol::UDP) => as_header(Udp::decode(bytes, offset), Header::Udp),
            Next::IpProtocol(IpProtocol::TCP) => as_header(Tcp::decode(bytes, offset), Header::Tcp),
            Next::IpProtocol(IpProtocol::ICMP) => {
                as_header(Icmpv4::decode(bytes, offset), Header::Icmpv4)
            }
            Next::IpProtocol(IpProtocol::ICMPV6) => {
                as_header(Icmpv6::decode(bytes, offset), Header::Icmpv6)
            }
            // Fallbacks
            Next::Link(other_linktype) => {
                return (headers, Some(Stop::UnsupportedLinkType(other_linktype)))
            }
            Next::EtherType(other_ethertype) => {
                return (headers, Some(Stop::UnsupportedEtherType(other_ethertype)))
            }
            Next::IpProtocol(other_ipprotocol) => {
                return (headers, Some(Stop::UnsupportedIpProtocol(other_ipprotocol)))
            }
            Next::Ipv6Extension(other_ipv6ext) => {
                return (headers, Some(Stop::UnsupportedIpProtocol(other_ipv6ext)))
            }
            Next::End => return (headers, None),
        };
        match decoded {
            Ok((header, following)) => {
                let len = header.span().len();

                if let Some(ip) = header.as_ip() {
                    end = min((ip.span().offset() + ip.packet_len()) as usize, end);
                }

                if headers.try_push(header).is_err() {
                    return (headers, Some(Stop::TooDeep));
                };
                next = following;
                offset += len;
            }
            Err(stop) => return (headers, Some(stop)),
        };
    }
}

/// Wrap the result of a protocol decoder into a [`Header`].
///
/// `to_header` is the `Header` variant of the protocol: a tuple variant is
/// also a function from its field to the enum (`Header::Ipv4` is a
/// `fn(Ipv4) -> Header`).
fn as_header<T>(
    decoded: Result<(T, Next), Stop>,
    to_header: fn(T) -> Header,
) -> Result<(Header, Next), Stop> {
    decoded.map(|(inner, next)| (to_header(inner), next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::packet::PacketId;
    use crate::protocols::{HeaderKind, IpProtocol, Span};
    use time::OffsetDateTime;

    /// Ethernet header, 20-byte IPv4 header (10.0.0.1 -> 10.0.0.2, not
    /// fragmented), then a UDP header with no payload
    fn ethernet_ipv4() -> Vec<u8> {
        let mut bytes = vec![0xff; 6];
        bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        bytes.extend_from_slice(&[0x08, 0x00]);
        bytes.extend_from_slice(&[
            0x45, 0x00, 0x00, 28, 0x12, 0x34, 0x00, 0x00, 64, 17, 0, 0, //
            10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        // UDP: port 53000 -> 53, length 8, no checksum
        bytes.extend_from_slice(&[0xcf, 0x08, 0, 53, 0, 8, 0, 0]);
        bytes
    }

    fn kinds(headers: &[Header]) -> Vec<HeaderKind> {
        headers.iter().map(Header::kind).collect()
    }

    /// Ethernet header, IPv6 header (next header: Fragment), then an IPv6
    /// Fragment header carrying UDP at the given fragment offset; the
    /// payload of the first fragment starts with a UDP header
    fn ethernet_ipv6_fragment(offset: u16) -> Vec<u8> {
        let mut bytes = vec![0xff; 6];
        bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        bytes.extend_from_slice(&[0x86, 0xdd]);
        // IPv6: version 6, payload length 16, next header 44 (Fragment)
        bytes.extend_from_slice(&[0x60, 0, 0, 0, 0, 16, 44, 64]);
        bytes.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        bytes.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        // Fragment: next header 17 (UDP), offset, More Fragments set
        bytes.extend_from_slice(&[17, 0]);
        bytes.extend_from_slice(&((offset << 3) | 1).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 1]);
        // 8 bytes of payload
        bytes.extend_from_slice(&[0; 8]);
        bytes
    }

    #[test]
    fn first_ipv6_fragment_continues_to_the_transport() {
        let (headers, stopped) = dissect(&ethernet_ipv6_fragment(0), LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![
                HeaderKind::Ethernet,
                HeaderKind::Ipv6,
                HeaderKind::Ipv6Fragment,
                HeaderKind::Udp
            ]
        );
        assert_eq!(stopped, None);
    }

    #[test]
    fn non_first_ipv6_fragment_ends_normally() {
        let (headers, stopped) = dissect(&ethernet_ipv6_fragment(1), LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![
                HeaderKind::Ethernet,
                HeaderKind::Ipv6,
                HeaderKind::Ipv6Fragment
            ]
        );
        assert_eq!(stopped, None);
    }

    /// Ethernet header, IPv6 header (next header: Hop-by-Hop), then an
    /// 8-byte Hop-by-Hop header with a Router Alert option, then an MLDv2
    /// Report header (ICMPv6), as sent by every IPv6 host joining a group
    fn ethernet_ipv6_hop_by_hop() -> Vec<u8> {
        let mut bytes = vec![0x33, 0x33, 0, 0, 0, 0x16];
        bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        bytes.extend_from_slice(&[0x86, 0xdd]);
        // IPv6: version 6, payload length 16, next header 0 (Hop-by-Hop)
        bytes.extend_from_slice(&[0x60, 0, 0, 0, 0, 16, 0, 1]);
        bytes.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        bytes.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16]);
        // Hop-by-Hop: next header 58 (ICMPv6), length 0, Router Alert, PadN
        bytes.extend_from_slice(&[58, 0, 0x05, 0x02, 0, 0, 0x01, 0x00]);
        // ICMPv6: type 143 (MLDv2 Report), code 0, no group record
        bytes.extend_from_slice(&[143, 0, 0, 0, 0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn ipv6_extension_continues_to_the_transport() {
        let (headers, stopped) = dissect(&ethernet_ipv6_hop_by_hop(), LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![
                HeaderKind::Ethernet,
                HeaderKind::Ipv6,
                HeaderKind::Ipv6Extension(Ipv6ExtensionKind::HopByHop),
                HeaderKind::Icmpv6
            ]
        );
        assert_eq!(headers[2].span(), Span::new(54, 8));
        assert_eq!(headers[3].span(), Span::new(62, 8));
        assert_eq!(stopped, None);
    }

    #[test]
    fn ipv4_udp_ends_normally() {
        let (headers, stopped) = dissect(&ethernet_ipv4(), LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4, HeaderKind::Udp]
        );
        assert_eq!(headers[2].span(), Span::new(34, 8));
        assert_eq!(stopped, None);
    }

    /// Ethernet header, 20-byte IPv4 header carrying TCP, then a 20-byte
    /// TCP header (ACK, no options, no payload)
    fn ethernet_ipv4_tcp() -> Vec<u8> {
        let mut bytes = ethernet_ipv4();
        bytes.truncate(34); // drop the UDP header
        bytes[17] = 40; // IPv4 total length: 20 + 20
        bytes[23] = 6; // IPv4 protocol: TCP
        bytes.extend_from_slice(&[0xc0, 0x00, 0x01, 0xbd]); // 49152 -> 445
        bytes.extend_from_slice(&[0, 0, 0x03, 0xe8, 0, 0, 0x07, 0xd0]); // seq, ack
        bytes.extend_from_slice(&[5 << 4, 0x10, 0xfa, 0xf0]); // data offset, ACK, window
        bytes.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
        bytes
    }

    #[test]
    fn ipv4_tcp_ends_normally() {
        let (headers, stopped) = dissect(&ethernet_ipv4_tcp(), LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4, HeaderKind::Tcp]
        );
        assert_eq!(headers[2].span(), Span::new(34, 20));
        assert_eq!(stopped, None);
    }

    #[test]
    fn ipv4_icmp_ends_normally() {
        let mut bytes = ethernet_ipv4();
        bytes[23] = 1; // IPv4 protocol: ICMP
        bytes[34..38].copy_from_slice(&[8, 0, 0, 0]); // Echo Request
        let (headers, stopped) = dissect(&bytes, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4, HeaderKind::Icmpv4]
        );
        assert_eq!(stopped, None);
    }

    #[test]
    fn stops_on_unsupported_ip_protocol() {
        let mut bytes = ethernet_ipv4();
        bytes[23] = 47; // IPv4 protocol field: GRE

        let (headers, stopped) = dissect(&bytes, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4]
        );
        assert_eq!(
            stopped,
            Some(Stop::UnsupportedIpProtocol(IpProtocol::from(47)))
        );
    }

    #[test]
    fn truncated_ethernet() {
        let (headers, stopped) = dissect(&ethernet_ipv4()[..10], LinkType::Ethernet);

        assert!(headers.is_empty());
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Ethernet)));
    }

    #[test]
    fn empty_packet() {
        let (headers, stopped) = dissect(&[], LinkType::Ethernet);

        assert!(headers.is_empty());
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Ethernet)));
    }

    #[test]
    fn unsupported_link_type() {
        let (headers, stopped) = dissect(&ethernet_ipv4(), LinkType::Other(147));

        assert!(headers.is_empty());
        assert_eq!(
            stopped,
            Some(Stop::UnsupportedLinkType(LinkType::Other(147)))
        );
    }

    // Tunnels: an IP header whose protocol field announces another IP header

    /// 20-byte IPv4 header (`source` -> `destination`, not fragmented)
    /// carrying `payload` with the given protocol
    fn ipv4(source: [u8; 4], destination: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = u16::try_from(20 + payload.len()).unwrap();
        let mut bytes = vec![0x45, 0];
        bytes.extend_from_slice(&total_len.to_be_bytes());
        bytes.extend_from_slice(&[0, 1, 0, 0, 64, protocol, 0, 0]);
        bytes.extend_from_slice(&source);
        bytes.extend_from_slice(&destination);
        bytes.extend_from_slice(payload);
        bytes
    }

    /// 40-byte IPv6 header (2001:db8::1 -> 2001:db8::2) carrying `payload`
    /// with the given next header
    fn ipv6(next_header: u8, payload: &[u8]) -> Vec<u8> {
        let payload_len = u16::try_from(payload.len()).unwrap();
        let mut bytes = vec![0x60, 0, 0, 0];
        bytes.extend_from_slice(&payload_len.to_be_bytes());
        bytes.extend_from_slice(&[next_header, 64]);
        bytes.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        bytes.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        bytes.extend_from_slice(payload);
        bytes
    }

    /// Ethernet header with the given EtherType, followed by `payload`
    fn ethernet(ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xff; 6];
        bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        bytes.extend_from_slice(&ether_type.to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    /// 8-byte UDP header, port 53000 -> 53, no payload
    const UDP: [u8; 8] = [0xcf, 0x08, 0, 53, 0, 8, 0, 0];

    #[test]
    fn ip_in_ip() {
        let inner = ipv4([192, 168, 0, 1], [192, 168, 0, 2], 17, &UDP);
        let outer = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 4, &inner);

        let (headers, stopped) = dissect(&ethernet(0x0800, &outer), LinkType::Ethernet);

        assert_eq!(stopped, None);
        assert_eq!(
            kinds(&headers),
            vec![
                HeaderKind::Ethernet,
                HeaderKind::Ipv4,
                HeaderKind::Ipv4,
                HeaderKind::Udp
            ]
        );
        // The inner IPv4 header starts right after the outer one
        assert_eq!(headers[2].span(), Span::new(34, 20));
    }

    #[test]
    fn ipv6_in_ipv4() {
        let inner = ipv6(17, &UDP);
        let outer = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 41, &inner);

        let (headers, stopped) = dissect(&ethernet(0x0800, &outer), LinkType::Ethernet);

        assert_eq!(stopped, None);
        assert_eq!(
            kinds(&headers),
            vec![
                HeaderKind::Ethernet,
                HeaderKind::Ipv4,
                HeaderKind::Ipv6,
                HeaderKind::Udp
            ]
        );
    }

    #[test]
    fn ipv4_in_ipv6() {
        // Same protocol number (4) behind an IPv6 header: the dispatch does
        // not depend on the version of the outer header
        let inner = ipv4([192, 168, 0, 1], [192, 168, 0, 2], 17, &UDP);
        let outer = ipv6(4, &inner);

        let (headers, stopped) = dissect(&ethernet(0x86dd, &outer), LinkType::Ethernet);

        assert_eq!(stopped, None);
        assert_eq!(
            kinds(&headers),
            vec![
                HeaderKind::Ethernet,
                HeaderKind::Ipv6,
                HeaderKind::Ipv4,
                HeaderKind::Udp
            ]
        );
    }

    #[test]
    fn ip_in_ip_with_a_truncated_inner_header() {
        // The outer header is kept, the inner one is reported as truncated
        let inner = ipv4([192, 168, 0, 1], [192, 168, 0, 2], 17, &UDP);
        let outer = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 4, &inner[..10]);

        let (headers, stopped) = dissect(&ethernet(0x0800, &outer), LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4]
        );
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Ipv4)));
    }

    // End bound: bytes past the IP packet (Ethernet padding) are not headers

    #[test]
    fn padded_frame_decodes_as_before() {
        let frame = ethernet(0x0800, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &UDP));
        let padded = [frame, vec![0; 18]].concat();

        let (headers, stopped) = dissect(&padded, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4, HeaderKind::Udp]
        );
        assert_eq!(stopped, None);
    }

    #[test]
    fn padding_after_an_empty_ipv4_payload_is_not_a_header() {
        // The IPv4 header announces UDP but no payload (total length 20):
        // the zeros after it are padding, not a UDP header
        let frame = ethernet(0x0800, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &[]));
        let padded = [frame, vec![0; 26]].concat();

        let (headers, stopped) = dissect(&padded, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4]
        );
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Udp)));
    }

    #[test]
    fn padding_after_an_empty_ipv6_payload_is_not_a_header() {
        let frame = ethernet(0x86dd, &ipv6(17, &[]));
        let padded = [frame, vec![0; 8]].concat();

        let (headers, stopped) = dissect(&padded, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv6]
        );
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Udp)));
    }

    #[test]
    fn padding_after_an_empty_tunnel_is_truncated_not_malformed() {
        // Zeros decoded as an inner IPv4 header would be malformed (version
        // 0); they are outside the outer packet, so the inner header is
        // missing: truncated
        let frame = ethernet(0x0800, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 4, &[]));
        let padded = [frame, vec![0; 26]].concat();

        let (headers, stopped) = dissect(&padded, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4]
        );
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Ipv4)));
    }

    #[test]
    fn inner_packet_cannot_extend_past_the_outer_packet() {
        // The inner header announces 28 bytes (with UDP), but the outer
        // packet only holds its 20-byte header: the UDP bytes that follow
        // are outside the outer packet
        let inner = ipv4([192, 168, 0, 1], [192, 168, 0, 2], 17, &UDP);
        let outer = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 4, &inner[..20]);
        let frame = [ethernet(0x0800, &outer), UDP.to_vec()].concat();

        let (headers, stopped) = dissect(&frame, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4, HeaderKind::Ipv4]
        );
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Udp)));
    }

    #[test]
    fn frame_cut_by_the_capture_is_still_truncated() {
        // The IPv4 header announces more bytes than the frame holds: the
        // frame end wins, and the cut UDP header is reported as truncated
        let mut frame = ethernet(0x0800, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &UDP));
        frame.truncate(frame.len() - 4);

        let (headers, stopped) = dissect(&frame, LinkType::Ethernet);

        assert_eq!(
            kinds(&headers),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4]
        );
        assert_eq!(stopped, Some(Stop::Truncated(HeaderKind::Udp)));
    }

    // MAX_DEPTH: the header stack is bounded, whatever the packet claims

    /// Ethernet frame carrying `depth` nested IPv4 headers (IP-in-IP), the
    /// innermost one carrying [`UDP`]: `depth + 2` headers in total
    fn nested_ipv4(depth: usize) -> Vec<u8> {
        assert!(depth >= 1);
        let mut packet = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &UDP);
        for _ in 1..depth {
            packet = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 4, &packet);
        }
        ethernet(0x0800, &packet)
    }

    #[test]
    fn nested_packet_that_fills_the_stack_decodes_fully() {
        // Exactly MAX_DEPTH headers: not too deep
        let frame = nested_ipv4(MAX_DEPTH - 2);

        let (headers, stopped) = dissect(&frame, LinkType::Ethernet);

        assert_eq!(headers.len(), MAX_DEPTH);
        assert_eq!(headers.last().map(Header::kind), Some(HeaderKind::Udp));
        assert_eq!(stopped, None);
    }

    #[test]
    fn nested_packet_deeper_than_the_stack_stops() {
        // One header more than fits: the first MAX_DEPTH headers are kept
        let frame = nested_ipv4(MAX_DEPTH - 1);

        let (headers, stopped) = dissect(&frame, LinkType::Ethernet);

        assert_eq!(headers.len(), MAX_DEPTH);
        assert_eq!(headers.last().map(Header::kind), Some(HeaderKind::Ipv4));
        assert_eq!(stopped, Some(Stop::TooDeep));
    }

    #[test]
    fn raw_packet_decode_keeps_metadata() {
        let raw = RawPacket::new(
            PacketId::FIRST,
            OffsetDateTime::UNIX_EPOCH,
            ethernet_ipv4(),
            1500,
            LinkType::Ethernet,
        );
        let packet = raw.decode();

        assert_eq!(packet.id(), PacketId::FIRST);
        assert_eq!(packet.timestamp(), OffsetDateTime::UNIX_EPOCH);
        assert_eq!(packet.original_len(), 1500);
        assert_eq!(
            kinds(packet.headers()),
            vec![HeaderKind::Ethernet, HeaderKind::Ipv4, HeaderKind::Udp]
        );
    }

    // Properties: whatever the bytes, decoding never panics and its result
    // stays consistent with the frame

    mod properties {
        use proptest::collection::vec;
        use proptest::prelude::*;

        use super::*;
        use crate::flow::{FlowKeyExtractor, InnermostFiveTuple};

        /// Decode `data` as an Ethernet frame and check the invariants of
        /// the result. A panic anywhere in decoding fails the property too.
        fn check_decoding(data: Vec<u8>) -> Result<(), TestCaseError> {
            let len = data.len();
            let packet = RawPacket::new(
                PacketId::FIRST,
                OffsetDateTime::UNIX_EPOCH,
                data,
                len,
                LinkType::Ethernet,
            )
            .decode();
            let headers = packet.headers();

            prop_assert!(headers.len() <= MAX_DEPTH);
            // Headers are contiguous from the start of the frame, and inside it
            let mut expected_offset = 0;
            for header in headers {
                let span = header.span();
                prop_assert_eq!(span.offset(), expected_offset);
                prop_assert!(span.range().end <= len);
                expected_offset += span.len();
            }
            // Flow key extraction works on any decoded packet
            let _ = InnermostFiveTuple.extract(&packet);
            Ok(())
        }

        /// Any bytes: mostly stops at the Ethernet header or its EtherType
        fn any_bytes() -> impl Strategy<Value = Vec<u8>> {
            vec(any::<u8>(), 0..256)
        }

        /// An Ethernet header announcing IPv4 or IPv6, then random bytes:
        /// reaches the IP decoders
        fn ethernet_with_ip_ether_type() -> impl Strategy<Value = Vec<u8>> {
            let ether_type = prop_oneof![Just(0x0800u16), Just(0x86dd)];
            (ether_type, vec(any::<u8>(), 0..256))
                .prop_map(|(ether_type, payload)| ethernet(ether_type, &payload))
        }

        /// A valid Ethernet + IPv4 frame whose protocol is one the decoder
        /// dispatches (TCP, UDP, ICMP, ICMPv6, IP-in-IP, 6in4), then random
        /// bytes: reaches the transport and tunnel decoders
        fn ipv4_with_supported_protocol() -> impl Strategy<Value = Vec<u8>> {
            let protocol = prop_oneof![Just(6u8), Just(17), Just(1), Just(58), Just(4), Just(41)];
            (protocol, vec(any::<u8>(), 0..256)).prop_map(|(protocol, payload)| {
                ethernet(
                    0x0800,
                    &ipv4([10, 0, 0, 1], [10, 0, 0, 2], protocol, &payload),
                )
            })
        }

        proptest! {
            #[test]
            fn decoding_any_bytes_is_consistent(data in any_bytes()) {
                check_decoding(data)?;
            }

            #[test]
            fn decoding_ip_frames_is_consistent(data in ethernet_with_ip_ether_type()) {
                check_decoding(data)?;
            }

            #[test]
            fn decoding_ipv4_payloads_is_consistent(data in ipv4_with_supported_protocol()) {
                check_decoding(data)?;
            }
        }
    }
}

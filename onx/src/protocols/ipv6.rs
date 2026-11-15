//! Internet Protocol version 6

use std::net::Ipv6Addr;

use etherparse::{
    err::ipv6::HeaderSliceError, Ipv6FragmentHeaderSlice, Ipv6HeaderSlice, Ipv6RawExtHeaderSlice,
};

use crate::protocols::{fragment::Fragment, next::Next, HeaderKind, IpProtocol, Span, Stop};

/// IPv6 fixed header (40 bytes)
///
/// Extension headers (Hop-by-Hop, Routing, Fragment, Destination Options)
/// are separate headers in the packet's stack, each with its own span.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6 {
    /// Source address
    pub source: Ipv6Addr,
    /// Destination address
    pub destination: Ipv6Addr,
    /// Header that follows: an extension header or the upper-layer protocol
    pub next_header: IpProtocol,
    /// Length of everything after the fixed header (extensions included),
    /// announced by the header
    pub payload_len: u16,
    /// Flow label (20 bits)
    pub flow_label: u32,
    /// Position of the header in the raw packet
    pub span: Span,
}

/// IPv6 Fragment extension header (8 bytes)
///
/// Carries the same information as the fragmentation fields of IPv4, with a
/// 32-bit identification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Fragment {
    /// Header that follows in the first fragment
    pub next_header: IpProtocol,
    /// Position of the packet in the fragmented datagram
    pub fragment: Fragment,
    /// Identification of the datagram, shared by its fragments
    pub identification: u32,
    /// Position of the header in the raw packet
    pub span: Span,
}

/// IPv6 extension headers decoded generically: onx records their position
/// and next header, not their content.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ipv6ExtensionKind {
    /// Hop-by-Hop Options, examined by every node on the path
    HopByHop,
    /// Routing, lists intermediate nodes to visit
    Routing,
    /// Destination Options, examined by the destination
    DestinationOptions,
}

impl Ipv6ExtensionKind {
    /// Returns the name of this extension header, for display
    pub const fn name(self) -> &'static str {
        match self {
            Ipv6ExtensionKind::HopByHop => "IPv6 Hop-by-Hop",
            Ipv6ExtensionKind::Routing => "IPv6 Routing",
            Ipv6ExtensionKind::DestinationOptions => "IPv6 Destination Options",
        }
    }
}

/// An IPv6 extension header decoded generically (see [`Ipv6ExtensionKind`])
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Extension {
    /// Which extension header this is
    pub kind: Ipv6ExtensionKind,
    /// Header that follows
    pub next_header: IpProtocol,
    /// Position of the header in the raw packet
    pub span: Span,
}

impl Ipv6 {
    /// Length of the IPv6 fixed header, in bytes
    const LEN: u32 = 40;

    /// Decode an IPv6 fixed header.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet.
    pub(crate) fn decode(bytes: &[u8], offset: u32) -> Result<(Ipv6, Next), Stop> {
        let header_slice = Ipv6HeaderSlice::from_slice(bytes).map_err(|error| match error {
            HeaderSliceError::Len(_) => Stop::Truncated(HeaderKind::Ipv6),
            HeaderSliceError::Content(_) => Stop::Malformed(HeaderKind::Ipv6),
        })?;

        let next_header = IpProtocol::from(header_slice.next_header().0);

        let ipv6 = Ipv6 {
            destination: header_slice.destination_addr(),
            source: header_slice.source_addr(),
            next_header,
            payload_len: header_slice.payload_length(),
            flow_label: header_slice.flow_label().value(),
            span: Span::new(offset, Ipv6::LEN),
        };

        Ok((ipv6, next_after(next_header)))
    }
}

impl Ipv6Fragment {
    /// Length of the Fragment extension header, in bytes
    const LEN: u32 = 8;

    /// Decode an IPv6 Fragment extension header.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet. A non-first fragment ends decoding, as for IPv4.
    pub(crate) fn decode(bytes: &[u8], offset: u32) -> Result<(Ipv6Fragment, Next), Stop> {
        let header_slice = Ipv6FragmentHeaderSlice::from_slice(bytes)
            .map_err(|_| Stop::Truncated(HeaderKind::Ipv6Fragment))?;

        let next_header = IpProtocol::from(header_slice.next_header().0);

        let fragment = Fragment::new(
            header_slice.fragment_offset().value(),
            header_slice.more_fragments(),
        );

        let ipv6_fragment = Ipv6Fragment {
            next_header,
            fragment,
            identification: header_slice.identification(),
            span: Span::new(offset, Ipv6Fragment::LEN),
        };

        let next_proto = if fragment.is_first() {
            next_after(next_header)
        } else {
            Next::End
        };

        Ok((ipv6_fragment, next_proto))
    }
}

impl Ipv6Extension {
    /// Decode an IPv6 extension header of the given kind, without parsing
    /// its content.
    ///
    /// `bytes` starts at the header; `offset` is its position in the raw
    /// packet.
    pub(crate) fn decode(
        bytes: &[u8],
        offset: u32,
        kind: Ipv6ExtensionKind,
    ) -> Result<(Ipv6Extension, Next), Stop> {
        // Checks that `bytes` holds the whole header, as announced by its
        // length field; `slice()` is then exactly the header
        let header_slice = Ipv6RawExtHeaderSlice::from_slice(bytes)
            .map_err(|_| Stop::Truncated(HeaderKind::Ipv6Extension(kind)))?;

        let next_header = IpProtocol::from(header_slice.next_header().0);

        // Hdr Ext Len (byte 1) counts 8-byte units after the first 8.
        // Widened before `+ 1`: in u8, 255 + 1 overflows. The index is in
        // bounds because `from_slice` checked at least 8 bytes.
        let len: u32 = (u32::from(header_slice.slice()[1]) + 1) * 8;

        let extension = Ipv6Extension {
            kind,
            next_header,
            span: Span::new(offset, len),
        };

        Ok((extension, next_after(next_header)))
    }
}

/// What follows an IPv6 header or extension header whose next header field
/// is `next_header`.
///
/// Shared by the fixed header and every extension header: they all end with
/// the same kind of next header field.
pub(crate) fn next_after(next_header: IpProtocol) -> Next {
    match next_header {
        IpProtocol::IPV6_HOPOPT
        | IpProtocol::IPV6_ROUTE
        | IpProtocol::IPV6_FRAG
        | IpProtocol::IPV6_OPTS => Next::Ipv6Extension(next_header),
        IpProtocol::IPV6_NONXT => Next::End,
        other => Next::IpProtocol(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 40-byte IPv6 header: flow label 0xabcde, payload length 20, TCP,
    /// fe80::1 -> fe80::2
    fn header() -> Vec<u8> {
        let mut bytes = vec![0x60, 0x0a, 0xbc, 0xde, 0x00, 20, 6, 64];
        bytes.extend_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets());
        bytes.extend_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).octets());
        bytes
    }

    #[test]
    fn decode_fields() {
        let (ipv6, next) = Ipv6::decode(&header(), 14).unwrap();

        assert_eq!(ipv6.source, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        assert_eq!(ipv6.destination, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
        assert_eq!(ipv6.next_header, IpProtocol::TCP);
        assert_eq!(ipv6.payload_len, 20);
        assert_eq!(ipv6.flow_label, 0xabcde);
        assert_eq!(ipv6.span, Span::new(14, 40));
        assert_eq!(next, Next::IpProtocol(IpProtocol::TCP));
    }

    #[test]
    fn decode_truncated() {
        assert_eq!(
            Ipv6::decode(&header()[..39], 0),
            Err(Stop::Truncated(HeaderKind::Ipv6))
        );
    }

    #[test]
    fn decode_malformed() {
        let mut bytes = header();
        bytes[0] = 0x40; // version 4 in an IPv6 header

        assert_eq!(
            Ipv6::decode(&bytes, 0),
            Err(Stop::Malformed(HeaderKind::Ipv6))
        );
    }

    #[test]
    fn extension_headers_are_followed_as_extensions() {
        for extension in [
            IpProtocol::IPV6_HOPOPT,
            IpProtocol::IPV6_ROUTE,
            IpProtocol::IPV6_FRAG,
            IpProtocol::IPV6_OPTS,
        ] {
            assert_eq!(next_after(extension), Next::Ipv6Extension(extension));
        }
    }

    #[test]
    fn no_next_header_ends_decoding() {
        assert_eq!(next_after(IpProtocol::IPV6_NONXT), Next::End);
    }

    #[test]
    fn upper_layer_protocols_are_followed_as_protocols() {
        assert_eq!(
            next_after(IpProtocol::UDP),
            Next::IpProtocol(IpProtocol::UDP)
        );
        assert_eq!(
            next_after(IpProtocol::from(47)),
            Next::IpProtocol(IpProtocol::from(47))
        );
    }

    /// 8-byte Fragment header with the given fragment offset (8-byte units)
    /// and More Fragments flag, identification 0x12345678
    fn fragment_header(next_header: u8, offset: u16, more_fragments: bool) -> Vec<u8> {
        let offset_and_flag = (offset << 3) | u16::from(more_fragments);
        let mut bytes = vec![next_header, 0];
        bytes.extend_from_slice(&offset_and_flag.to_be_bytes());
        bytes.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        bytes
    }

    #[test]
    fn decode_first_fragment() {
        let (header, next) = Ipv6Fragment::decode(&fragment_header(17, 0, true), 54).unwrap();

        assert_eq!(header.next_header, IpProtocol::UDP);
        assert_eq!(header.fragment, Fragment::new(0, true));
        assert_eq!(header.identification, 0x1234_5678);
        assert_eq!(header.span, Span::new(54, 8));
        assert_eq!(next, Next::IpProtocol(IpProtocol::UDP));
    }

    #[test]
    fn first_fragment_can_be_followed_by_an_extension() {
        // Destination Options may follow the Fragment header (RFC 8200 4.1)
        let (_, next) = Ipv6Fragment::decode(&fragment_header(60, 0, true), 0).unwrap();

        assert_eq!(next, Next::Ipv6Extension(IpProtocol::IPV6_OPTS));
    }

    #[test]
    fn non_first_fragment_ends_decoding() {
        let (header, next) = Ipv6Fragment::decode(&fragment_header(17, 185, false), 0).unwrap();

        assert_eq!(header.fragment, Fragment::new(185, false));
        assert_eq!(next, Next::End);
    }

    #[test]
    fn decode_truncated_fragment() {
        assert_eq!(
            Ipv6Fragment::decode(&fragment_header(17, 0, true)[..7], 0),
            Err(Stop::Truncated(HeaderKind::Ipv6Fragment))
        );
    }

    #[test]
    fn name_consistency() {
        for (kind, protocol) in [
            (Ipv6ExtensionKind::HopByHop, IpProtocol::IPV6_HOPOPT),
            (Ipv6ExtensionKind::Routing, IpProtocol::IPV6_ROUTE),
            (Ipv6ExtensionKind::DestinationOptions, IpProtocol::IPV6_OPTS),
        ] {
            assert_eq!(kind.name(), protocol.to_string())
        }
    }

    /// Extension header with the given next header and Hdr Ext Len, padded
    /// to its announced length: (hdr_ext_len + 1) * 8 bytes
    fn extension_header(next_header: u8, hdr_ext_len: u8) -> Vec<u8> {
        let mut bytes = vec![next_header, hdr_ext_len];
        bytes.resize((usize::from(hdr_ext_len) + 1) * 8, 0);
        bytes
    }

    #[test]
    fn decode_extension() {
        // Hop-by-Hop carrying ICMPv6, as for MLD
        let (header, next) =
            Ipv6Extension::decode(&extension_header(58, 0), 54, Ipv6ExtensionKind::HopByHop)
                .unwrap();

        assert_eq!(header.kind, Ipv6ExtensionKind::HopByHop);
        assert_eq!(header.next_header, IpProtocol::ICMPV6);
        assert_eq!(header.span, Span::new(54, 8));
        assert_eq!(next, Next::IpProtocol(IpProtocol::ICMPV6));
    }

    #[test]
    fn decode_extension_longer_than_8_bytes() {
        let (header, _) = Ipv6Extension::decode(
            &extension_header(6, 2),
            0,
            Ipv6ExtensionKind::DestinationOptions,
        )
        .unwrap();

        assert_eq!(header.span, Span::new(0, 24));
    }

    #[test]
    fn decode_longest_extension() {
        let (header, _) =
            Ipv6Extension::decode(&extension_header(6, 255), 0, Ipv6ExtensionKind::Routing)
                .unwrap();

        assert_eq!(header.span, Span::new(0, 2048));
    }

    #[test]
    fn extension_can_be_followed_by_an_extension() {
        let (_, next) =
            Ipv6Extension::decode(&extension_header(43, 0), 0, Ipv6ExtensionKind::HopByHop)
                .unwrap();

        assert_eq!(next, Next::Ipv6Extension(IpProtocol::IPV6_ROUTE));
    }

    #[test]
    fn decode_truncated_extension() {
        // Announces 16 bytes, only 8 present
        let bytes = &extension_header(6, 1)[..8];

        assert_eq!(
            Ipv6Extension::decode(bytes, 0, Ipv6ExtensionKind::Routing),
            Err(Stop::Truncated(HeaderKind::Ipv6Extension(
                Ipv6ExtensionKind::Routing
            )))
        );
    }
}

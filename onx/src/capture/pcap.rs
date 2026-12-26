//! Packet capture file (PCAP) handling

use crate::{
    capture::source::PacketSource,
    core::packet::{LinkType, PacketId, RawPacket},
};

use pcap_file::{
    pcap::PcapReader,
    pcapng::{Block, PcapNgReader},
};

use time::OffsetDateTime;

use std::{
    fs::File,
    io::{self, BufReader, Read, Seek},
    iter::FusedIterator,
    path::Path,
};

// ============================================================================
// READING Pcap files (PCAP)
// ============================================================================

/// PCAP file packet source
pub struct PcapSource<R: Read> {
    reader: PcapReader<R>,
}

impl PcapSource<BufReader<File>> {
    /// Create a PcapSource from a file path
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, PcapError> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        Self::new(reader)
    }
}

impl<R: Read> PcapSource<R> {
    /// Create a PcapSource from a reader
    pub fn new(reader: R) -> Result<Self, PcapError> {
        let pcap_reader = PcapReader::new(reader)?;

        Ok(Self {
            reader: pcap_reader,
        })
    }
}

impl<R: Read> PacketSource for PcapSource<R> {
    type Error = PcapError;
    type PacketIter = PcapPacketIter<R>;

    fn packets(self) -> Self::PacketIter {
        let link_type = LinkType::from_pcap(self.reader.header().datalink);
        PcapPacketIter {
            reader: self.reader,
            link_type,
            next_id: PacketId::FIRST,
            failed: false,
        }
    }
}

/// Iterator over packets from a PCAP file
///
/// Ends after the first error (see [`PacketSource::packets`]).
pub struct PcapPacketIter<R: Read> {
    reader: PcapReader<R>,
    link_type: LinkType,
    /// Identity given to the next packet read
    next_id: PacketId,
    /// An error was returned: the reader cannot go on
    failed: bool,
}

impl<R: Read> Iterator for PcapPacketIter<R> {
    type Item = Result<RawPacket, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.reader.next_packet() {
            Some(Ok(pkt)) => {
                let id = self.next_id;
                self.next_id = id.next();

                let timestamp = OffsetDateTime::from_unix_timestamp_nanos(
                    i128::try_from(pkt.timestamp.as_nanos()).unwrap_or(0),
                )
                .unwrap_or(OffsetDateTime::UNIX_EPOCH);

                let packet = RawPacket::new(
                    id,
                    timestamp,
                    pkt.data.to_vec(),
                    pkt.orig_len as usize,
                    self.link_type,
                );

                Some(Ok(packet))
            }
            Some(Err(e)) => {
                self.failed = true;
                Some(Err(PcapError::from_reader(e)))
            }
            None => None,
        }
    }
}

impl<R: Read> FusedIterator for PcapPacketIter<R> {}

/// Error type for PCAP operations
///
/// `#[non_exhaustive]`: new error cases can be added without a breaking change.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum PcapError {
    /// The file could not be opened or read
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// The capture reader rejected the content of the file
    #[error("PCAP read error: {0}")]
    ReadError(#[from] pcap_file::PcapError),

    /// The file is neither PCAP nor PCAPNG (unknown magic number)
    #[error("Unsupported file format")]
    UnsupportedFormat,

    /// A PCAPNG packet refers to an interface that no Interface
    /// Description Block describes
    #[error("Missing interface block for interface id {0}")]
    MissingInterface(u32),

    /// The file ends in the middle of a packet
    #[error("File is truncated: it ends in the middle of a packet")]
    Truncated,
}

impl PcapError {
    /// Convert an error from the `pcap-file` reader, recognizing truncated
    /// files and packets on an undescribed interface
    fn from_reader(e: pcap_file::PcapError) -> Self {
        match e {
            pcap_file::PcapError::IncompleteBuffer => PcapError::Truncated,
            pcap_file::PcapError::IoError(ref io_error)
                if io_error.kind() == io::ErrorKind::UnexpectedEof =>
            {
                PcapError::Truncated
            }
            // The parser rejects a packet block whose interface was never
            // described, before the block reaches us
            pcap_file::PcapError::InvalidInterfaceId(id) => PcapError::MissingInterface(id),
            other => PcapError::ReadError(other),
        }
    }
}

// ============================================================================
// READING Pcapng files (PCAP Next Generation)
// ============================================================================

/// PCAPNG file packet source
pub struct PcapNgSource<R: Read> {
    reader: PcapNgReader<R>,
}

impl PcapNgSource<BufReader<File>> {
    /// Open a PCAPNG file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, PcapError> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        Self::new(reader)
    }
}

impl<R: Read> PcapNgSource<R> {
    /// Create a PCAPNG source from a reader
    pub fn new(reader: R) -> Result<Self, PcapError> {
        let pcapng_reader = PcapNgReader::new(reader)?;
        Ok(Self {
            reader: pcapng_reader,
        })
    }
}

impl<R: Read> PacketSource for PcapNgSource<R> {
    type Error = PcapError;
    type PacketIter = PcapNgPacketIter<R>;

    fn packets(self) -> Self::PacketIter {
        PcapNgPacketIter {
            reader: self.reader,
            next_id: PacketId::FIRST,
            failed: false,
        }
    }
}

/// Iterator over packets from a PCAPNG file
///
/// Ends after the first error (see [`PacketSource::packets`]).
pub struct PcapNgPacketIter<R: Read> {
    reader: PcapNgReader<R>,
    /// Identity given to the next packet read
    next_id: PacketId,
    /// An error was returned: the reader cannot go on
    failed: bool,
}

impl<R: Read> Iterator for PcapNgPacketIter<R> {
    type Item = Result<RawPacket, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let item = self.read_packet()?;
        self.failed = item.is_err();
        Some(item)
    }
}

impl<R: Read> FusedIterator for PcapNgPacketIter<R> {}

impl<R: Read> PcapNgPacketIter<R> {
    /// Read blocks until the next packet, the end of the file or an error
    fn read_packet(&mut self) -> Option<Result<RawPacket, PcapError>> {
        loop {
            let block = self.reader.next_block()?;
            match block {
                Ok(Block::EnhancedPacket(epb)) => {
                    let id = self.next_id;
                    self.next_id = id.next();

                    let epb = epb.into_owned();
                    let interface = match self.reader.packet_interface(&epb) {
                        Some(iface) => iface,
                        None => return Some(Err(PcapError::MissingInterface(epb.interface_id))),
                    };
                    let timestamp = OffsetDateTime::from_unix_timestamp_nanos(
                        i128::try_from(epb.timestamp.as_nanos()).unwrap_or(0),
                    )
                    .unwrap_or(OffsetDateTime::UNIX_EPOCH);
                    let packet = RawPacket::new(
                        id,
                        timestamp,
                        epb.data.to_vec(),
                        epb.original_len as usize,
                        LinkType::from_pcap(interface.linktype),
                    );
                    return Some(Ok(packet));
                }
                Ok(_) => continue, // Skip non-packet blocks
                Err(e) => return Some(Err(PcapError::from_reader(e))),
            }
        }
    }
}

// ============================================================================
// READING Abstract capture files (auto-detecting PCAP vs PCAPNG)
// ============================================================================

/// Unified iterator over packets from any source
pub enum AnyPacketIter<R: Read> {
    /// Packets of a PCAP file
    Pcap(PcapPacketIter<R>),
    /// Packets of a PCAPNG file
    PcapNg(PcapNgPacketIter<R>),
}

impl<R: Read> Iterator for AnyPacketIter<R> {
    type Item = Result<RawPacket, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            AnyPacketIter::Pcap(iter) => iter.next(),
            AnyPacketIter::PcapNg(iter) => iter.next(),
        }
    }
}

impl<R: Read> FusedIterator for AnyPacketIter<R> {}

/// A capture file of either format, as detected by [`read_capture_file`]
pub enum AnyPacketSource<R: Read> {
    /// A PCAP file
    Pcap(PcapSource<R>),
    /// A PCAPNG file
    PcapNg(PcapNgSource<R>),
}

impl<R: Read> PacketSource for AnyPacketSource<R> {
    type Error = PcapError;
    type PacketIter = AnyPacketIter<R>;

    fn packets(self) -> Self::PacketIter {
        match self {
            AnyPacketSource::Pcap(s) => AnyPacketIter::Pcap(s.packets()),
            AnyPacketSource::PcapNg(s) => AnyPacketIter::PcapNg(s.packets()),
        }
    }
}

/// Capture file formats recognized by their magic number
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureFormat {
    Pcap,
    PcapNg,
}

impl CaptureFormat {
    /// Recognize a format from the first 4 bytes of a file
    fn detect(magic: [u8; 4]) -> Option<CaptureFormat> {
        match magic {
            // Little-endian, big-endian, then their nanosecond variants
            [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d] => Some(CaptureFormat::Pcap),
            // Section Header Block type, the same in both byte orders
            [0x0a, 0x0d, 0x0d, 0x0a] => Some(CaptureFormat::PcapNg),
            _ => None,
        }
    }
}

/// Auto-detect and open PCAP or PCAPNG file
///
/// # Errors
///
/// `PcapError::Io` if the file cannot be opened or read,
/// `PcapError::UnsupportedFormat` if it is neither PCAP nor PCAPNG.
pub fn read_capture_file<P: AsRef<Path>>(
    path: P,
) -> Result<AnyPacketSource<BufReader<File>>, PcapError> {
    // Open once: checking then reopening would report a missing file as an
    // unsupported format, and the file could change between the two opens.
    let mut file = File::open(path)?;

    let mut magic = [0u8; 4];
    if let Err(error) = file.read_exact(&mut magic) {
        return Err(match error.kind() {
            // Shorter than any magic number: not a capture
            io::ErrorKind::UnexpectedEof => PcapError::UnsupportedFormat,
            _ => PcapError::Io(error),
        });
    }
    file.rewind()?;

    let reader = BufReader::new(file);
    match CaptureFormat::detect(magic) {
        Some(CaptureFormat::Pcap) => PcapSource::new(reader).map(AnyPacketSource::Pcap),
        Some(CaptureFormat::PcapNg) => PcapNgSource::new(reader).map(AnyPacketSource::PcapNg),
        None => Err(PcapError::UnsupportedFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a small little-endian PCAP file holding `packet_count` packets of 4 bytes each
    fn pcap_bytes(packet_count: usize) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Global header: magic, version 2.4, timezone, sigfigs, snaplen, link type (Ethernet)
        bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        for field in [0u32, 0, 65535, 1] {
            bytes.extend_from_slice(&field.to_le_bytes());
        }

        for _ in 0..packet_count {
            // Packet header: seconds, microseconds, captured length, original length
            for field in [0u32, 0, 4, 4] {
                bytes.extend_from_slice(&field.to_le_bytes());
            }
            bytes.extend_from_slice(&[0xaa; 4]);
        }

        bytes
    }

    #[test]
    fn reads_complete_file() {
        let bytes = pcap_bytes(3);
        let packets: Vec<_> = PcapSource::new(&bytes[..]).unwrap().packets().collect();

        assert_eq!(packets.len(), 3);
        assert!(packets.iter().all(|p| p.is_ok()));
    }

    #[test]
    fn packets_are_numbered_from_one() {
        let bytes = pcap_bytes(3);
        let numbers: Vec<u64> = PcapSource::new(&bytes[..])
            .unwrap()
            .packets()
            .map(|p| p.unwrap().id().number())
            .collect();

        assert_eq!(numbers, vec![1, 2, 3]);
    }

    #[test]
    fn truncated_in_packet_data() {
        let bytes = pcap_bytes(3);
        let truncated = &bytes[..bytes.len() - 2]; // cut the last packet's data in half
        let mut packets = PcapSource::new(truncated).unwrap().packets();

        assert!(packets.next().unwrap().is_ok());
        assert!(packets.next().unwrap().is_ok());
        assert!(matches!(packets.next(), Some(Err(PcapError::Truncated))));
    }

    #[test]
    fn truncated_in_packet_header() {
        let bytes = pcap_bytes(3);
        let truncated = &bytes[..bytes.len() - 10]; // cut inside the last packet's header
        let mut packets = PcapSource::new(truncated).unwrap().packets();

        assert!(packets.next().unwrap().is_ok());
        assert!(packets.next().unwrap().is_ok());
        assert!(matches!(packets.next(), Some(Err(PcapError::Truncated))));
    }

    #[test]
    fn reading_ends_after_an_error() {
        let bytes = pcap_bytes(3);
        let truncated = &bytes[..bytes.len() - 2];
        let mut packets = PcapSource::new(truncated).unwrap().packets();

        assert!(matches!(packets.nth(2), Some(Err(PcapError::Truncated))));
        assert!(packets.next().is_none());
        assert!(packets.next().is_none());
    }

    #[test]
    fn missing_file_is_an_io_error() {
        let result = read_capture_file("does/not/exist.pcap");

        assert!(
            matches!(result, Err(PcapError::Io(ref e)) if e.kind() == io::ErrorKind::NotFound),
            "expected a NotFound I/O error"
        );
    }

    #[test]
    fn detect_formats() {
        assert_eq!(
            CaptureFormat::detect([0xd4, 0xc3, 0xb2, 0xa1]),
            Some(CaptureFormat::Pcap)
        );
        assert_eq!(
            CaptureFormat::detect([0xa1, 0xb2, 0x3c, 0x4d]),
            Some(CaptureFormat::Pcap)
        );
        assert_eq!(
            CaptureFormat::detect([0x0a, 0x0d, 0x0d, 0x0a]),
            Some(CaptureFormat::PcapNg)
        );
        assert_eq!(CaptureFormat::detect(*b"GIF8"), None);
    }

    // PCAPNG fixtures, little-endian. A block is: type, total length, body,
    // total length again.

    /// One PCAPNG block with the given type and body (a multiple of 4 bytes)
    fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
        let total_len = u32::try_from(12 + body.len()).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&block_type.to_le_bytes());
        bytes.extend_from_slice(&total_len.to_le_bytes());
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(&total_len.to_le_bytes());
        bytes
    }

    /// Section Header Block: byte-order magic, version 1.0, unknown section length
    fn section_header() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(-1i64).to_le_bytes());
        pcapng_block(0x0a0d0d0a, &body)
    }

    /// Interface Description Block: Ethernet, no snaplen limit
    fn ethernet_interface() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_le_bytes()); // link type
        body.extend_from_slice(&0u16.to_le_bytes()); // reserved
        body.extend_from_slice(&0u32.to_le_bytes()); // snaplen
        pcapng_block(1, &body)
    }

    /// Enhanced Packet Block on interface `interface_id`, 4 bytes of data
    fn enhanced_packet(interface_id: u32) -> Vec<u8> {
        let mut body = Vec::new();
        // Interface id, timestamp (high, low), captured length, original length
        for field in [interface_id, 0, 0, 4, 4] {
            body.extend_from_slice(&field.to_le_bytes());
        }
        body.extend_from_slice(&[0xaa; 4]);
        pcapng_block(6, &body)
    }

    #[test]
    fn pcapng_packets_are_numbered_from_one() {
        let bytes = [
            section_header(),
            ethernet_interface(),
            enhanced_packet(0),
            enhanced_packet(0),
        ]
        .concat();
        let numbers: Vec<u64> = PcapNgSource::new(&bytes[..])
            .unwrap()
            .packets()
            .map(|p| p.unwrap().id().number())
            .collect();

        assert_eq!(numbers, vec![1, 2]);
    }

    #[test]
    fn packet_on_a_missing_interface_ends_reading() {
        // Only interface 0 is described: the second packet cannot be read.
        // The reader cannot skip it, so reading ends with an error, as in
        // Wireshark; the third packet is never returned
        let bytes = [
            section_header(),
            ethernet_interface(),
            enhanced_packet(0),
            enhanced_packet(1),
            enhanced_packet(0),
        ]
        .concat();
        // Bounded with `take`: if the iterator did not end after an error,
        // `collect` would never return
        let packets: Vec<Result<RawPacket, PcapError>> = PcapNgSource::new(&bytes[..])
            .unwrap()
            .packets()
            .take(10)
            .collect();

        assert_eq!(packets.len(), 2);
        assert!(matches!(&packets[0], Ok(packet) if packet.id().number() == 1));
        assert!(matches!(packets[1], Err(PcapError::MissingInterface(1))));
    }

    #[test]
    fn file_shorter_than_a_magic_number_is_unsupported() {
        let path = std::env::temp_dir().join(format!("onx-short-{}.pcap", std::process::id()));
        std::fs::write(&path, [0xd4, 0xc3]).unwrap();

        let result = read_capture_file(&path);
        std::fs::remove_file(&path).unwrap();

        assert!(matches!(result, Err(PcapError::UnsupportedFormat)));
    }

    // Properties: whatever follows a valid file header, reading never
    // panics, ends, and an error is the last item

    mod properties {
        use proptest::collection::vec;
        use proptest::prelude::*;

        use super::*;

        /// Upper bound on the items a file of `len` bytes can yield: every
        /// packet record or block takes at least 12 bytes. Iterating past it
        /// means the iterator does not end.
        fn max_items(len: usize) -> usize {
            len / 12 + 2
        }

        /// Read every item of `packets` (bounded) and check that iteration
        /// ends and stops after the first error
        fn check_reading<I>(packets: I, file_len: usize) -> Result<(), TestCaseError>
        where
            I: Iterator<Item = Result<RawPacket, PcapError>>,
        {
            let bound = max_items(file_len);
            let items: Vec<_> = packets.take(bound + 1).collect();

            prop_assert!(items.len() <= bound, "iteration did not end");
            if let Some(first_error) = items.iter().position(Result::is_err) {
                prop_assert_eq!(first_error, items.len() - 1, "items after an error");
            }
            Ok(())
        }

        /// Random bytes, up to 512
        fn tail() -> impl Strategy<Value = Vec<u8>> {
            vec(any::<u8>(), 0..512)
        }

        /// Up to 8 valid PCAP packet records of 0 to 64 bytes
        fn pcap_records() -> impl Strategy<Value = Vec<u8>> {
            vec(vec(any::<u8>(), 0..64), 0..8).prop_map(|packets| {
                let mut bytes = Vec::new();
                for data in packets {
                    let len = u32::try_from(data.len()).unwrap();
                    // Seconds, microseconds, captured length, original length
                    for field in [0, 0, len, len] {
                        bytes.extend_from_slice(&field.to_le_bytes());
                    }
                    bytes.extend_from_slice(&data);
                }
                bytes
            })
        }

        /// Up to 8 Enhanced Packet Blocks, each on interface 0 (described)
        /// or 1 (not described)
        fn pcapng_packets() -> impl Strategy<Value = Vec<u8>> {
            vec(prop_oneof![Just(0u32), Just(1)], 0..8)
                .prop_map(|interfaces| interfaces.into_iter().flat_map(enhanced_packet).collect())
        }

        proptest! {
            #[test]
            fn reading_pcap_never_panics_and_ends(records in pcap_records(), tail in tail()) {
                // Global header, valid records, then random bytes
                let bytes = [pcap_bytes(0), records, tail].concat();
                let source = PcapSource::new(&bytes[..]).unwrap();

                check_reading(source.packets(), bytes.len())?;
            }

            #[test]
            fn reading_pcapng_never_panics_and_ends(packets in pcapng_packets(), tail in tail()) {
                // Section header, one interface, packet blocks, then random bytes
                let bytes = [section_header(), ethernet_interface(), packets, tail].concat();
                let source = PcapNgSource::new(&bytes[..]).unwrap();

                check_reading(source.packets(), bytes.len())?;
            }
        }
    }
}

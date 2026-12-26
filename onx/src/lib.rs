//! Open Nexus (onx): flow-based network packet capture and analysis
//!
//! ⚠️ **Early development** (v0.0.x): the API changes between releases
//! until v0.1.0.
//!
//! Traditional packet capture tools give you a list of packets. Open Nexus
//! groups packets into **flows**, so that a capture can be filtered and
//! analysed conversation by conversation.
//!
//! # From a capture file to flow keys
//!
//! A capture is read packet by packet, each packet is decoded into a stack
//! of headers, and a flow key is computed from the decoded headers:
//!
//! ```no_run
//! use onx::capture::{read_capture_file, PacketSource};
//! use onx::flow::{FlowKeyExtractor, InnermostFiveTuple};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let source = read_capture_file("capture.pcapng")?;
//!     for raw in source.packets() {
//!         let packet = raw?.decode();
//!         if let Some((key, direction)) = InnermostFiveTuple.extract(&packet) {
//!             println!("{} {:?} {:?}", packet.id(), key, direction);
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # Modules
//!
//! - [`capture`]: read PCAP and PCAPNG files as [`RawPacket`](core::RawPacket)s
//! - [`protocols`]: decode a packet into its headers
//!   ([`RawPacket::decode`](core::RawPacket::decode)), from Ethernet to
//!   TCP, UDP and ICMP, tunnels included
//! - [`flow`]: compute the flow key of a decoded packet
//!   ([`FlowKeyExtractor`](flow::FlowKeyExtractor))
//! - [`core`]: packets as captured, and capture statistics

#![warn(missing_docs)]

pub mod core;

pub mod capture;

pub mod protocols;

pub mod flow;

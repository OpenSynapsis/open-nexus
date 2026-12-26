# Open Nexus (onx)

[![CI](https://github.com/OpenSynapsis/open-nexus/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/OpenSynapsis/open-nexus/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/badge/crates.io-open--nexus-yellow)](https://crates.io/crates/open-nexus)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/OpenSynapsis/open-nexus#license)

> Flow-based network packet capture and analysis

⚠️ **Status**: Early development (v0.0.3) - PCAP/PCAPNG reading, packet decoding
and flow keys. The API and the CLI change between releases until v0.1.0.

## What is Open Nexus?

Traditional packet capture tools (tcpdump, Wireshark) give you raw packet lists.
Open Nexus indexes packets by **flows**, making filtering and analysis orders of 
magnitude faster.

### Key Concepts

Available now:

- **Packet decoding**: each packet becomes an ordered stack of typed headers,
  outermost first, so tunnels decode like any other packet
- **Flow keys**: a bidirectional 5-tuple computed from the innermost IP layer;
  define your own key with a closure or a struct

Planned:

- **Flow-based indexing**: Group packets by connection (5-tuple or protocol definition)
- **Fast search**: Query flows instantly instead of scanning packets
- **Real-time analysis**: TUI interface for live traffic monitoring
- **Multiple formats**: Works with PCAP, export flow-formatted logs or metrics (NetFlow, IPFIX, etc.)

### Supported Protocols

| Layer | Protocols |
|---|---|
| Capture files | PCAP, PCAPNG |
| Link | Ethernet II |
| Network | IPv4, IPv6 with extension headers (Hop-by-Hop, Routing, Destination Options, Fragment) |
| Transport | TCP (ports, flags), UDP, ICMPv4 and ICMPv6 (type, code, Echo identifier) |
| Tunnels | IP-in-IP and 4in6 (IP protocol 4), 6in4 and 6in6 (IP protocol 41) |

IPv4 and TCP options are located but not parsed. Decoding stops at the end of
the IP packet announced by its header: Ethernet padding is never decoded.

Decoding stops at the first header that is not supported (e.g. ARP, IGMP,
802.1Q VLAN tags) and records why. The packet keeps the headers decoded before
it, and `onx packets stats` reports the reason. A non-first IP fragment ends
decoding: its payload is the middle of a datagram, not a header.

### Roadmap

This is an early development release. Expected milestones:

- **v0.0.x** - Experimental development
- **v0.1.0** - First usable release (2027)
- **v1.0.0** - Stable API (TBD)

## Installation
```bash
cargo install open-nexus
```

## Usage

Commands are grouped by object: `onx <group> <command>`. Each group and command
has a short alias.

```bash
# Summary of a PCAP/PCAPNG file (alias: onx c i)
onx capture info path/to/capture.pcap

# Decode every packet: headers by protocol, packets not fully decoded and why
# (alias: onx p s)
onx packets stats path/to/capture.pcap

# Show help
onx --help
onx capture --help
```

Example output of `onx packets stats`:

```
Decoded 1000 packets

Headers:
  Ethernet                          1000
  IPv4                               714
  UDP                                682
  IPv6                               196
  TCP                                125
  ...

Not fully decoded:
  unsupported EtherType: ARP          90
  unsupported IP protocol: IGMP       31
```

### As a library

Read a capture, decode each packet and compute its flow key: see the
[crate documentation](https://docs.rs/open-nexus) for a complete example,
and `FlowKeyExtractor` to define your own flow keys.

⚠️ The command-line interface is unstable during 0.0.x: commands may be renamed
or reorganized between releases.

## Development

The Rust toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml):
`rustup` installs it on the first build. The tasks are in a
[`justfile`](justfile) (install [`just`](https://github.com/casey/just)):

```bash
just check      # what every commit must pass: formatting, clippy, tests, docs
just release    # build the optimized binary: target/release/onx
just run packets stats capture.pcap   # build and run onx with arguments
just doc-open   # build the API documentation and open it
just            # list every task
```

The integration tests read sample captures from the Wireshark wiki, listed in
[`tests/data/manifest.json`](tests/data/manifest.json). They are downloaded and
checked (SHA-256) on the first `cargo test`, so the first run needs network
access.

## License

Licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

## Links

- **Crates.io**: https://crates.io/crates/open-nexus
- **Repository**: https://github.com/OpenSynapsis/open-nexus
- **Issues**: https://github.com/OpenSynapsis/open-nexus/issues
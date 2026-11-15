//! Transmission Control Protocol

use std::fmt;
use std::ops::BitOr;

/// TCP control flags: the 8 flag bits of the header (byte 13)
///
/// Every `u8` is a valid set of flags, so the conversion from bits is total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// No flag set
    pub const NONE: TcpFlags = TcpFlags(0);
    /// No more data from the sender
    pub const FIN: TcpFlags = TcpFlags(0x01);
    /// Synchronize sequence numbers (connection opening)
    pub const SYN: TcpFlags = TcpFlags(0x02);
    /// Reset the connection
    pub const RST: TcpFlags = TcpFlags(0x04);
    /// Push the data to the application
    pub const PSH: TcpFlags = TcpFlags(0x08);
    /// The acknowledgment number is significant
    pub const ACK: TcpFlags = TcpFlags(0x10);
    /// The urgent pointer is significant
    pub const URG: TcpFlags = TcpFlags(0x20);
    /// ECN echo (RFC 3168)
    pub const ECE: TcpFlags = TcpFlags(0x40);
    /// Congestion window reduced (RFC 3168)
    pub const CWR: TcpFlags = TcpFlags(0x80);

    /// Flags and their names, in header bit order
    const NAMES: [(TcpFlags, &'static str); 8] = [
        (TcpFlags::FIN, "FIN"),
        (TcpFlags::SYN, "SYN"),
        (TcpFlags::RST, "RST"),
        (TcpFlags::PSH, "PSH"),
        (TcpFlags::ACK, "ACK"),
        (TcpFlags::URG, "URG"),
        (TcpFlags::ECE, "ECE"),
        (TcpFlags::CWR, "CWR"),
    ];

    /// Flags from the raw flag byte
    pub const fn from_bits(bits: u8) -> TcpFlags {
        TcpFlags(bits)
    }

    /// The raw flag byte
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns true if every flag of `other` is set in `self`
    pub const fn contains(self, other: TcpFlags) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for TcpFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        TcpFlags(self.0 | rhs.0)
    }
}

impl fmt::Display for TcpFlags {
    /// Names of the set flags in header bit order, comma-separated
    /// (`SYN,ACK`); `none` when no flag is set.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == TcpFlags::NONE {
            return f.write_str("none");
        }

        let mut separator = "";
        for (flag, name) in TcpFlags::NAMES {
            if self.contains(flag) {
                f.write_str(separator)?;
                f.write_str(name)?;
                separator = ",";
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_round_trip() {
        assert_eq!(TcpFlags::from_bits(0x12).bits(), 0x12);
        assert_eq!(TcpFlags::from_bits(0x12), TcpFlags::SYN | TcpFlags::ACK);
    }

    #[test]
    fn contains_single_flag() {
        let syn_ack = TcpFlags::SYN | TcpFlags::ACK;

        assert!(syn_ack.contains(TcpFlags::SYN));
        assert!(syn_ack.contains(TcpFlags::ACK));
        assert!(!syn_ack.contains(TcpFlags::FIN));
    }

    #[test]
    fn contains_requires_every_flag() {
        let syn_ack = TcpFlags::SYN | TcpFlags::ACK;

        assert!(syn_ack.contains(syn_ack));
        assert!(!TcpFlags::SYN.contains(syn_ack));
    }

    #[test]
    fn everything_contains_none() {
        assert!(TcpFlags::NONE.contains(TcpFlags::NONE));
        assert!(TcpFlags::RST.contains(TcpFlags::NONE));
    }

    #[test]
    fn display() {
        assert_eq!(TcpFlags::SYN.to_string(), "SYN");
        assert_eq!((TcpFlags::ACK | TcpFlags::SYN).to_string(), "SYN,ACK");
        assert_eq!(
            (TcpFlags::FIN | TcpFlags::PSH | TcpFlags::ACK).to_string(),
            "FIN,PSH,ACK"
        );
        assert_eq!(
            TcpFlags::from_bits(0xff).to_string(),
            "FIN,SYN,RST,PSH,ACK,URG,ECE,CWR"
        );
        assert_eq!(TcpFlags::NONE.to_string(), "none");
    }
}

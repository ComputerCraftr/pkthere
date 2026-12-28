pub const MAX_WIRE_PAYLOAD: usize = 65535;
pub const USABLE_ICMP_SEQUENCE_CARDINALITY_V1: UsableSequenceCardinalityV1 =
    UsableSequenceCardinalityV1(u16::MAX as u32 + 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportedProtocol {
    UDP,
    ICMP,
}

impl SupportedProtocol {
    pub const fn from_str(s: &str) -> Option<Self> {
        match s {
            s if s.eq_ignore_ascii_case("udp") => Some(Self::UDP),
            s if s.eq_ignore_ascii_case("icmp") => Some(Self::ICMP),
            _ => None,
        }
    }

    pub const fn to_str(&self) -> &'static str {
        match self {
            Self::UDP => "UDP",
            Self::ICMP => "ICMP",
        }
    }
}

impl std::fmt::Display for SupportedProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.to_str())
    }
}

#[inline(always)]
pub const fn be16_16(b0: u8, b1: u8) -> u16 {
    (b1 as u16) | ((b0 as u16) << 8)
}
/// The nonwrapping cardinality of one ICMP sequence namespace.
///
/// This is a protocol fact, not a performance tuning constant. Runtime
/// profiles consume this typed value instead of repeating the numeric width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct UsableSequenceCardinalityV1(u32);

impl UsableSequenceCardinalityV1 {
    pub const fn get(self) -> u32 {
        self.0
    }
}

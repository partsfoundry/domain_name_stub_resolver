//! The numbers a message carries: a record's type and class, the header's flags and its response
//! code. Each is a newtype over the number on the wire, so a code this crate has no name for passes
//! through unchanged, and a caller cannot pass a class where a type belongs.

use core::fmt;
use core::ops::{
    BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not, Sub, SubAssign,
};

/// A record type, the sixteen-bit `TYPE` or `QTYPE` field (`RFC 1035` section 3.2.2). The
/// associated constants name the types this crate reads; any other value converts in and out
/// unchanged.
///
/// `Debug` prints a named type by its constant and any other by its number. A minor release may
/// name more types, and `Debug` then prints those by their new constants.
///
/// ```
/// use domain_name_stub_resolver::RecordType;
///
/// assert_eq!(RecordType::from(1), RecordType::IPV4_ADDRESS);
/// assert_eq!(u16::from(RecordType::from(16)), 16); // a text record, unnamed here, kept as it came
/// assert_eq!(format!("{:?}", RecordType::CANONICAL_NAME), "RecordType::CANONICAL_NAME");
/// assert_eq!(format!("{:?}", RecordType::from(16)), "RecordType(16)");
/// ```
///
/// Name: ratified 2026-11-29 (UTC).
#[doc(alias = "TYPE")]
#[doc(alias = "QTYPE")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordType(u16);

impl RecordType {
    /// An address record, whose data is one IPv4 address.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "A")]
    #[doc(alias = "address record")]
    pub const IPV4_ADDRESS: RecordType = RecordType(1);
    /// A canonical name record: the owner is an alias, and the record's data is the canonical name.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "canonical name record")]
    #[doc(alias = "CNAME")]
    pub const CANONICAL_NAME: RecordType = RecordType(5);
    /// An IPv6 address record, whose data is one IPv6 address (`RFC 3596`).
    ///
    /// Name: ratified 2026-12-01 (UTC).
    #[doc(alias = "AAAA")]
    pub const IPV6_ADDRESS: RecordType = RecordType(28);
}

impl From<u16> for RecordType {
    fn from(number: u16) -> RecordType {
        RecordType(number)
    }
}

impl From<RecordType> for u16 {
    fn from(record_type: RecordType) -> u16 {
        record_type.0
    }
}

impl fmt::Debug for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            RecordType::IPV4_ADDRESS => f.write_str("RecordType::IPV4_ADDRESS"),
            RecordType::CANONICAL_NAME => f.write_str("RecordType::CANONICAL_NAME"),
            RecordType::IPV6_ADDRESS => f.write_str("RecordType::IPV6_ADDRESS"),
            RecordType(number) => write!(f, "RecordType({number})"),
        }
    }
}

/// A record class, the sixteen-bit `CLASS` or `QCLASS` field (`RFC 1035` section 3.2.4). A host
/// name lookup uses only [`Class::INTERNET`]; any other value converts in and out unchanged.
///
/// `Debug` prints a named class by its constant and any other by its number.
///
/// ```
/// use domain_name_stub_resolver::Class;
///
/// assert_eq!(Class::from(1), Class::INTERNET);
/// assert_eq!(u16::from(Class::from(3)), 3); // the Chaos class, unnamed here, kept as it came
/// assert_eq!(format!("{:?}", Class::INTERNET), "Class::INTERNET");
/// assert_eq!(format!("{:?}", Class::from(3)), "Class(3)");
/// ```
///
/// Name: ratified 2026-11-29 (UTC).
#[doc(alias = "CLASS")]
#[doc(alias = "QCLASS")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Class(u16);

impl Class {
    /// The Internet class, the only one a host-name lookup uses.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "IN")]
    #[doc(alias = "Internet class")]
    pub const INTERNET: Class = Class(1);
}

impl From<u16> for Class {
    fn from(number: u16) -> Class {
        Class(number)
    }
}

impl From<Class> for u16 {
    fn from(class: Class) -> u16 {
        class.0
    }
}

impl fmt::Debug for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Class::INTERNET => f.write_str("Class::INTERNET"),
            Class(number) => write!(f, "Class({number})"),
        }
    }
}

/// A header's response code, the low four bits of its flags (`RFC 1035` section 4.1.1), as
/// [`Header::response_code`](crate::Header::response_code) reads it. Any value converts in and out
/// unchanged.
///
/// `Debug` prints a named code by its constant and any other by its number.
///
/// ```
/// use domain_name_stub_resolver::ResponseCode;
///
/// assert_eq!(ResponseCode::from(3), ResponseCode::NAME_ERROR);
/// assert_eq!(u8::from(ResponseCode::from(2)), 2); // a server failure, unnamed here
/// assert_eq!(format!("{:?}", ResponseCode::NO_ERROR), "ResponseCode::NO_ERROR");
/// assert_eq!(format!("{:?}", ResponseCode::from(5)), "ResponseCode(5)");
/// ```
///
/// Name: ratified 2026-11-29 (UTC).
#[doc(alias = "RCODE")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseCode(u8);

impl ResponseCode {
    /// No error: the server answered the question.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "NOERROR")]
    pub const NO_ERROR: ResponseCode = ResponseCode(0);
    /// The name asked about does not exist (`RFC 1035`'s "Name Error").
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "NXDOMAIN")]
    pub const NAME_ERROR: ResponseCode = ResponseCode(3);
}

impl From<u8> for ResponseCode {
    fn from(number: u8) -> ResponseCode {
        ResponseCode(number)
    }
}

impl From<ResponseCode> for u8 {
    fn from(response_code: ResponseCode) -> u8 {
        response_code.0
    }
}

impl fmt::Debug for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            ResponseCode::NO_ERROR => f.write_str("ResponseCode::NO_ERROR"),
            ResponseCode::NAME_ERROR => f.write_str("ResponseCode::NAME_ERROR"),
            ResponseCode(number) => write!(f, "ResponseCode({number})"),
        }
    }
}

/// A header's sixteen flag bits, packed as the wire packs them (`RFC 1035` section 4.1.1): the
/// Query/Response (QR) bit, the operation code, AA, `TC`, recursion desired (RD), recursion
/// available (RA), the reserved Z bits and the response code. These are the message header's flags
/// only; an extension record carries a flags word of its own, which this type does not describe.
///
/// A set of bits in the shape the API Guidelines' `C-BITFLAG` asks for, written here rather than
/// taken from a crate: the associated constants are single bits or fields, the operators combine
/// and mask them, and [`HeaderFlags::contains`] and [`HeaderFlags::intersects`] test them. Bits
/// this crate has no name for, and the values of the two fields, pass through unchanged.
///
/// `Debug` prints each named bit that is set by its constant, then any other bits as one
/// hexadecimal number.
///
/// ```
/// use domain_name_stub_resolver::HeaderFlags;
///
/// let mut flags = HeaderFlags::RESPONSE | HeaderFlags::RECURSION_DESIRED;
/// assert!(flags.contains(HeaderFlags::RESPONSE));
/// assert!(!flags.intersects(HeaderFlags::TRUNCATED | HeaderFlags::OPERATION_CODE_MASK));
/// flags.insert(HeaderFlags::from(0x0083)); // RA and response code 3, which have no constant
/// assert_eq!(u16::from(flags), 0x8183);
/// assert_eq!(format!("{flags:?}"), "HeaderFlags(RESPONSE | RECURSION_DESIRED | 0x0083)");
/// flags.remove(HeaderFlags::RESPONSE);
/// assert_eq!(flags & HeaderFlags::RESPONSE_CODE_MASK, HeaderFlags::from(3));
/// ```
///
/// Name: ratified 2026-11-29 (UTC).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HeaderFlags(u16);

impl HeaderFlags {
    /// The response bit: set in a reply.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "QR")]
    pub const RESPONSE: HeaderFlags = HeaderFlags(0x8000);
    /// The operation code field. A standard query has operation code 0.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "OPCODE")]
    pub const OPERATION_CODE_MASK: HeaderFlags = HeaderFlags(0x7800);
    /// Truncated: the server had more to say than the transport carried.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "TC")]
    pub const TRUNCATED: HeaderFlags = HeaderFlags(0x0200);
    /// Recursion desired. A stub resolver always sets it, because it asks a recursive server to do
    /// the walk from the root that a stub does not.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "RD")]
    pub const RECURSION_DESIRED: HeaderFlags = HeaderFlags(0x0100);
    /// The response code field, the low four bits.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[doc(alias = "RCODE")]
    pub const RESPONSE_CODE_MASK: HeaderFlags = HeaderFlags(0x000f);

    /// No bit set.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    pub const fn empty() -> HeaderFlags {
        HeaderFlags(0)
    }

    /// Whether no bit is set.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every bit set in `other` is set here.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    pub const fn contains(self, other: HeaderFlags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any bit set in `other` is set here.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    pub const fn intersects(self, other: HeaderFlags) -> bool {
        self.0 & other.0 != 0
    }

    /// Set every bit set in `other`.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    pub fn insert(&mut self, other: HeaderFlags) {
        self.0 |= other.0;
    }

    /// Clear every bit set in `other`.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    pub fn remove(&mut self, other: HeaderFlags) {
        self.0 &= !other.0;
    }
}

impl From<u16> for HeaderFlags {
    fn from(bits: u16) -> HeaderFlags {
        HeaderFlags(bits)
    }
}

impl From<HeaderFlags> for u16 {
    fn from(flags: HeaderFlags) -> u16 {
        flags.0
    }
}

/// The single bits `Debug` prints by name, in wire order. The two fields are numbers, not bits,
/// so their values print with the rest.
const NAMED_BITS: [(HeaderFlags, &str); 3] = [
    (HeaderFlags::RESPONSE, "RESPONSE"),
    (HeaderFlags::TRUNCATED, "TRUNCATED"),
    (HeaderFlags::RECURSION_DESIRED, "RECURSION_DESIRED"),
];

impl fmt::Debug for HeaderFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeaderFlags(")?;
        let mut rest = *self;
        let mut first = true;
        for (bit, name) in NAMED_BITS {
            if rest.contains(bit) {
                if !first {
                    f.write_str(" | ")?;
                }
                f.write_str(name)?;
                rest.remove(bit);
                first = false;
            }
        }
        if !rest.is_empty() || first {
            if !first {
                f.write_str(" | ")?;
            }
            write!(f, "{:#06x}", rest.0)?;
        }
        f.write_str(")")
    }
}

impl BitOr for HeaderFlags {
    type Output = HeaderFlags;
    fn bitor(self, other: HeaderFlags) -> HeaderFlags {
        HeaderFlags(self.0 | other.0)
    }
}

impl BitOrAssign for HeaderFlags {
    fn bitor_assign(&mut self, other: HeaderFlags) {
        self.0 |= other.0;
    }
}

impl BitAnd for HeaderFlags {
    type Output = HeaderFlags;
    fn bitand(self, other: HeaderFlags) -> HeaderFlags {
        HeaderFlags(self.0 & other.0)
    }
}

impl BitAndAssign for HeaderFlags {
    fn bitand_assign(&mut self, other: HeaderFlags) {
        self.0 &= other.0;
    }
}

impl BitXor for HeaderFlags {
    type Output = HeaderFlags;
    fn bitxor(self, other: HeaderFlags) -> HeaderFlags {
        HeaderFlags(self.0 ^ other.0)
    }
}

impl BitXorAssign for HeaderFlags {
    fn bitxor_assign(&mut self, other: HeaderFlags) {
        self.0 ^= other.0;
    }
}

/// The bits set here and not in `other`.
impl Sub for HeaderFlags {
    type Output = HeaderFlags;
    fn sub(self, other: HeaderFlags) -> HeaderFlags {
        HeaderFlags(self.0 & !other.0)
    }
}

impl SubAssign for HeaderFlags {
    fn sub_assign(&mut self, other: HeaderFlags) {
        self.0 &= !other.0;
    }
}

/// Every one of the sixteen bits flipped, the two fields' included.
impl Not for HeaderFlags {
    type Output = HeaderFlags;
    fn not(self) -> HeaderFlags {
        HeaderFlags(!self.0)
    }
}

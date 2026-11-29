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
/// `Debug` prints a named type by its constant and any other by its number.
///
/// ```
/// use domain_name_system::RecordType;
///
/// assert_eq!(RecordType::from(1), RecordType::IPV4_ADDRESS);
/// assert_eq!(u16::from(RecordType::from(16)), 16); // a text record, unnamed here, kept as it came
/// assert_eq!(format!("{:?}", RecordType::CANONICAL_NAME), "RecordType::CANONICAL_NAME");
/// assert_eq!(format!("{:?}", RecordType::from(16)), "RecordType(16)");
/// ```
#[doc(alias = "TYPE")]
#[doc(alias = "QTYPE")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordType(u16);

impl RecordType {
    /// An address record, whose data is one IPv4 address.
    #[doc(alias = "A")]
    #[doc(alias = "address record")]
    pub const IPV4_ADDRESS: RecordType = RecordType(1);
    /// A canonical name record: the owner is an alias, and the record's data is the canonical name.
    #[doc(alias = "canonical name record")]
    #[doc(alias = "CNAME")]
    pub const CANONICAL_NAME: RecordType = RecordType(5);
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
            RecordType(number) => write!(f, "RecordType({number})"),
        }
    }
}

/// A record class, the sixteen-bit `CLASS` or `QCLASS` field (`RFC 1035` section 3.2.4). A host
/// name lookup uses only [`Class::IN`]; any other value converts in and out unchanged.
///
/// `Debug` prints a named class by its constant and any other by its number.
///
/// ```
/// use domain_name_system::Class;
///
/// assert_eq!(Class::from(1), Class::IN);
/// assert_eq!(u16::from(Class::from(3)), 3); // the Chaos class, unnamed here, kept as it came
/// assert_eq!(format!("{:?}", Class::IN), "Class::IN");
/// assert_eq!(format!("{:?}", Class::from(3)), "Class(3)");
/// ```
#[doc(alias = "CLASS")]
#[doc(alias = "QCLASS")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Class(u16);

impl Class {
    /// The Internet class, the only one a host-name lookup uses.
    #[doc(alias = "Internet class")]
    pub const IN: Class = Class(1);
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
            Class::IN => f.write_str("Class::IN"),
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
/// use domain_name_system::ResponseCode;
///
/// assert_eq!(ResponseCode::from(3), ResponseCode::NAME_ERROR);
/// assert_eq!(u8::from(ResponseCode::from(2)), 2); // a server failure, unnamed here
/// assert_eq!(format!("{:?}", ResponseCode::NO_ERROR), "ResponseCode::NO_ERROR");
/// assert_eq!(format!("{:?}", ResponseCode::from(5)), "ResponseCode(5)");
/// ```
#[doc(alias = "RCODE")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResponseCode(u8);

impl ResponseCode {
    /// No error: the server answered the question.
    #[doc(alias = "NOERROR")]
    pub const NO_ERROR: ResponseCode = ResponseCode(0);
    /// The name asked about does not exist (`RFC 1035`'s "Name Error").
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
/// available (RA), the reserved Z bits and the response code.
///
/// A set of bits in the shape the API Guidelines' `C-BITFLAG` asks for, written here rather than
/// taken from a crate: the associated constants are single bits or fields, the operators combine
/// and mask them, and [`Flags::contains`] and [`Flags::intersects`] test them. Bits this crate has
/// no name for, and the values of the two fields, pass through unchanged.
///
/// `Debug` prints each named bit that is set by its constant, then any other bits as one
/// hexadecimal number.
///
/// ```
/// use domain_name_system::Flags;
///
/// let mut flags = Flags::RESPONSE | Flags::RECURSION_DESIRED;
/// assert!(flags.contains(Flags::RESPONSE));
/// assert!(!flags.intersects(Flags::TRUNCATED | Flags::OPERATION_CODE_MASK));
/// flags.insert(Flags::from(0x0083)); // RA and response code 3, which have no constant
/// assert_eq!(u16::from(flags), 0x8183);
/// assert_eq!(format!("{flags:?}"), "Flags(RESPONSE | RECURSION_DESIRED | 0x0083)");
/// flags.remove(Flags::RESPONSE);
/// assert_eq!(flags & Flags::RESPONSE_CODE_MASK, Flags::from(3));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags(u16);

impl Flags {
    /// The response bit: set in a reply.
    #[doc(alias = "QR")]
    pub const RESPONSE: Flags = Flags(0x8000);
    /// The operation code field. A standard query has operation code 0.
    #[doc(alias = "OPCODE")]
    pub const OPERATION_CODE_MASK: Flags = Flags(0x7800);
    /// Truncated: the server had more to say than the transport carried.
    #[doc(alias = "TC")]
    pub const TRUNCATED: Flags = Flags(0x0200);
    /// Recursion desired. A stub resolver always sets it, because it asks a recursive server to do
    /// the walk from the root that a stub does not.
    #[doc(alias = "RD")]
    pub const RECURSION_DESIRED: Flags = Flags(0x0100);
    /// The response code field, the low four bits.
    #[doc(alias = "RCODE")]
    pub const RESPONSE_CODE_MASK: Flags = Flags(0x000f);

    /// No bit set.
    pub const fn empty() -> Flags {
        Flags(0)
    }

    /// Whether no bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every bit set in `other` is set here.
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any bit set in `other` is set here.
    pub const fn intersects(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }

    /// Set every bit set in `other`.
    pub fn insert(&mut self, other: Flags) {
        self.0 |= other.0;
    }

    /// Clear every bit set in `other`.
    pub fn remove(&mut self, other: Flags) {
        self.0 &= !other.0;
    }
}

impl From<u16> for Flags {
    fn from(bits: u16) -> Flags {
        Flags(bits)
    }
}

impl From<Flags> for u16 {
    fn from(flags: Flags) -> u16 {
        flags.0
    }
}

/// The single bits `Debug` prints by name, in wire order. The two fields are numbers, not bits,
/// so their values print with the rest.
const NAMED_BITS: [(Flags, &str); 3] = [
    (Flags::RESPONSE, "RESPONSE"),
    (Flags::TRUNCATED, "TRUNCATED"),
    (Flags::RECURSION_DESIRED, "RECURSION_DESIRED"),
];

impl fmt::Debug for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Flags(")?;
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

impl BitOr for Flags {
    type Output = Flags;
    fn bitor(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }
}

impl BitOrAssign for Flags {
    fn bitor_assign(&mut self, other: Flags) {
        self.0 |= other.0;
    }
}

impl BitAnd for Flags {
    type Output = Flags;
    fn bitand(self, other: Flags) -> Flags {
        Flags(self.0 & other.0)
    }
}

impl BitAndAssign for Flags {
    fn bitand_assign(&mut self, other: Flags) {
        self.0 &= other.0;
    }
}

impl BitXor for Flags {
    type Output = Flags;
    fn bitxor(self, other: Flags) -> Flags {
        Flags(self.0 ^ other.0)
    }
}

impl BitXorAssign for Flags {
    fn bitxor_assign(&mut self, other: Flags) {
        self.0 ^= other.0;
    }
}

/// The bits set here and not in `other`.
impl Sub for Flags {
    type Output = Flags;
    fn sub(self, other: Flags) -> Flags {
        Flags(self.0 & !other.0)
    }
}

impl SubAssign for Flags {
    fn sub_assign(&mut self, other: Flags) {
        self.0 &= !other.0;
    }
}

/// Every one of the sixteen bits flipped, the two fields' included.
impl Not for Flags {
    type Output = Flags;
    fn not(self) -> Flags {
        Flags(!self.0)
    }
}

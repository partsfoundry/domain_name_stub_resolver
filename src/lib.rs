//! **The logic of a Domain Name System (DNS) stub resolver** (`RFC 1123` section 6.1.3.1), without
//! sockets: build one question for any record type, check one reply against it, and get back the
//! verified records. `RFC 1035` defines the wire format, and `RFC 7766` its use over the Transmission
//! Control Protocol (TCP). Records come back with their data raw, and decoders read the Internet
//! Protocol version 4 (IPv4) and version 6 (IPv6) addresses of A and AAAA records. No socket, timer,
//! retry, transaction id of its own, `EDNS` or cache: sending, waiting, asking again, checking that
//! a reply comes from the server asked, choosing the id, and which names a client may ask about are
//! the caller's work.
//!
//! Every byte parsed here came from a server the client may not trust, so the parser never panics:
//! the tests and the `fuzz/` target exercise it on arbitrary input, and Kani proves seven properties
//! within bounded inputs (the name decoder for 5-byte messages, start offsets up to 5 and a 32-byte
//! output; TCP reassembly for two pieces of up to 4 bytes into a 6-byte buffer and a buffer shorter
//! than the two-byte length; the dotted parse for texts of up to 5 bytes; the typed decoders for
//! data of up to 17 bytes; the header over every field value; the record-type check over every type
//! number and id; and the question-echo rule over every id, flags, question count, type and class
//! of a root reply with no records). [`ReplyError`] lists its nine refusals, in check order, and no
//! code or truncation counts before the question echo. Only records of the type asked for, owned by
//! the end of the canonical name chain from our name, are taken, so a reply about `example.com`
//! cannot plant an address for `bank.test`; authority and additional never count as answers.
//!

//! # Examples
//!
//! A query, the reply a recursive server would send to it, and the address it gives:
//!
//! ```
//! use core::net::Ipv4Addr;
//!
//! use domain_name_stub_resolver::Query;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let query = Query::new(0x4e1f, "packages.example.test")?;
//! let mut reply = [0u8; 512];
//! let n = query.request(&mut reply)?;
//! let mut reply = reply[..n].to_vec();
//! reply[2] |= 0x80; // QR: a response
//! reply[7] = 1; // ANCOUNT = 1
//! // One A record, its owner a pointer to the question's name, TTL 300, then the address.
//! reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 10, 0, 2, 9]);
//!
//! let answer = query.accept(&reply)?;
//! assert!(answer.ipv4_addresses().eq([Ipv4Addr::new(10, 0, 2, 9)]));
//! # Ok(())
//! # }
//! ```

//! # BUGS
//!
//! - No Extension Mechanisms for DNS (`EDNS`) version 0, so UDP (the User Datagram Protocol) replies stop at [`MAXIMUM_UDP_MESSAGE_BYTES`] and a larger answer costs a TCP
//!   retry.
//! - No DNS Security Extensions (DNSSEC): an on-path attacker can forge the reply, id and all. No "0x20" case randomization.
//! - Labels hold only ASCII letters, digits, `-` and `_` ([`Name::from_dotted`]): an
//!   internationalized name needs its punycode form first, and there is no escape syntax.
//!
//! # Sizes
//!
//! [`Name`] is 256 bytes and `Copy`, and [`Reader::record`] returns a [`Record`] by value, so
//! [`Query::accept`] copies a name once per record on each pass over the answer section. It makes
//! one pass to validate every record, up to [`MAXIMUM_CHAIN`] + 1 passes (nine) to follow the chain,
//! and one to count the matching records, so a reply can cost up to eleven passes.
//! [`Answer::records`] copies once per record on its own. On a 64-bit target [`Answer`] is 288
//! bytes, and so is `Result<Answer, ReplyError>`; on a 32-bit target both are 276 bytes. A caller on
//! a small stack should count them beside its 514-byte buffer. These are this release's sizes, not a
//! promise: a minor release may change them.
//!
//! Name: ratified 2026-12-01 (UTC).

#![no_std]
#![forbid(unsafe_code)]

use core::net::{Ipv4Addr, Ipv6Addr};

#[cfg(kani)]
mod proofs;
mod wire_numbers;

pub use wire_numbers::{Class, HeaderFlags, RecordType, ResponseCode};

/// The README's examples, run by `cargo test` so that the text a reader meets first still compiles.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// The port a name server listens on, over UDP and TCP alike (`RFC 1035` section 4.2).
///
/// Name: ratified 2026-11-16 (UTC).
pub const PORT: u16 = 53;

/// The largest message `RFC 1035` lets travel over the User Datagram Protocol (UDP) without `EDNS`
/// (section 4.2.1). A reply that would be larger arrives truncated, with
/// [`HeaderFlags::TRUNCATED`] set.
///
/// Name: ratified 2026-11-16 (UTC).
pub const MAXIMUM_UDP_MESSAGE_BYTES: usize = 512;

/// The largest message `RFC 7766` lets travel over TCP: its two-byte length prefix counts up to
/// 65,535 bytes, and the prefix itself comes on top.
///
/// Name: ratified 2026-11-16 (UTC).
pub const MAXIMUM_TCP_MESSAGE_BYTES: usize = 65_535;

/// A name in wire form is at most 255 bytes, length bytes and the root label included (section 2.3.4).
///
/// Name: ratified 2026-11-16 (UTC).
pub const MAXIMUM_NAME_BYTES: usize = 255;
/// A label is at most 63 bytes; the two top bits of a longer count are the compression-pointer tag.
///
/// Name: ratified 2026-11-16 (UTC).
pub const MAXIMUM_LABEL_BYTES: usize = 63;

/// The header every DNS message starts with.
///
/// Name: ratified 2026-11-16 (UTC).
pub const HEADER_BYTES: usize = 12;

/// How many canonical name links [`Query::accept`] follows before giving up. Real chains are one or two
/// links (a content delivery network (CDN) alias, sometimes a second); eight leaves room for that and stops a reply that chains
/// a name through itself from costing more than nine scans of its own answer section in the chain loop.
///
/// Name: ratified 2026-11-16 (UTC).
pub const MAXIMUM_CHAIN: usize = 8;

/// How many compression pointers [`decode_name`] follows within one name before refusing it with
/// [`Error::TooManyCompressionPointers`]. A name has at most 127 labels, and an encoder points at an
/// earlier name that holds at least one label of its own, so a correctly encoded name never needs
/// more than 127 hops. The bound keeps the work to read one name proportional to the name rather
/// than to the message, which matters because [`Query::accept`] reads every name in the answer
/// section more than once.
///
/// Name: ratified 2026-11-29 (UTC).
pub const MAXIMUM_COMPRESSION_POINTERS: usize = 127;

/// What is wrong with some bytes, as a parser sees them.
///
/// Decoding errors mean a message is not valid DNS and the right response is to drop it; building
/// errors are a caller's mistake (a buffer too small, a name that cannot be one) and are reported
/// rather than panicking, because a resolver must not be crashable by its own client's input.
///
/// One enum serves the builders, the parsers and the TCP reassembly, because their refusals
/// overlap: a name too long is refused both in dotted text and on the wire, and a buffer too small
/// both when writing a query and when collecting a reply.
///
/// Each refusal that has a position carries it as `offset`, a byte offset. It counts from the start
/// of the message for a refusal while decoding one, including [`Error::Trailing`] from
/// [`Query::accept`], from the start of the text for a refusal of a dotted name, and from the start
/// of the TCP stream, its two-byte length included, for [`Error::Trailing`] from [`TcpReply::feed`].
/// [`Error::Overflow`] has no position: the whole buffer is too small.
///
/// Non-exhaustive: longer addresses or `EDNS` version 0 would add variants, so a caller matches with
/// a wildcard arm. Each variant with fields is non-exhaustive too, so a later release may add a
/// field: match one with `{ .. }`.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the structure it promised.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    Truncated {
        /// Where the structure that runs past the end begins: the header, a label's length byte, a
        /// compression pointer, a fixed field or a record's data.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A label length byte uses the reserved `0x40` or `0x80` tag bits.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    BadLabel {
        /// Where the length byte sits.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A dotted name has an empty label: two dots in a row, or a dot first.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[non_exhaustive]
    EmptyLabel {
        /// Where the empty label sits in the text: the dot that ends it.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A label in a dotted name exceeds 63 bytes.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    LabelTooLong {
        /// Where the label begins in the text.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A name exceeds 255 bytes in wire form.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    NameTooLong {
        /// Where the label that takes the name past 255 bytes begins: its length byte in a
        /// message, or its first byte in dotted text. When the closing root label is the byte too
        /// many, the root label's own position in a message, or the end of the text.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A dotted name holds a byte outside ASCII letters, digits, `-` and `_`.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    BadCharacter {
        /// Where the first such byte sits in the text.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A compression pointer that does not point strictly backwards. Every message a correct encoder
    /// produces satisfies that (a pointer names an earlier name), and enforcing it is also what makes
    /// the decoder terminate on a pointer loop.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    PointerForward {
        /// Where the pointer sits.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A name that follows more than [`MAXIMUM_COMPRESSION_POINTERS`] compression pointers. Every
    /// correctly encoded name follows at most that many; the bound stops a chain of pointers from
    /// costing a full walk every time a name that ends in it is read.
    ///
    /// Name: ratified 2026-11-29 (UTC).
    #[non_exhaustive]
    TooManyCompressionPointers {
        /// Where the first pointer past the bound sits.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// A record's data is the wrong shape for its type: an A record that is not four bytes, an
    /// AAAA record that is not sixteen, or a canonical name whose name runs past its own record.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    BadRecordData {
        /// Where the record's data begins.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
    /// The buffer is too small for the message: an output buffer for a query, or the buffer a TCP
    /// reply collects into, when the reply's length announces more than it holds.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    Overflow,
    /// A message carried bytes after its last record, or a TCP reply carried bytes after the
    /// message its length announced.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    Trailing {
        /// Where the first such byte falls: in the message, counting from its start, for
        /// [`Query::accept`], or in the TCP stream, counting the two-byte length, for
        /// [`TcpReply::feed`].
        ///
        /// Name: ratified 2026-11-29 (UTC).
        offset: usize,
    },
}

/// One lowercase phrase per variant, with no trailing period, as the standard library's errors
/// print, so a caller can embed it in a sentence of its own. A refusal with a position names it.
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Error::Truncated { offset } => write!(
                f,
                "the message ends before the structure at offset {offset}"
            ),
            Error::BadLabel { offset } => write!(
                f,
                "the label length byte at offset {offset} uses a reserved tag"
            ),
            Error::EmptyLabel { offset } => {
                write!(f, "the name has an empty label at offset {offset}")
            }
            Error::LabelTooLong { offset } => {
                write!(f, "the label at offset {offset} is longer than 63 bytes")
            }
            Error::NameTooLong { offset } => write!(
                f,
                "the name passes 255 bytes in wire form at offset {offset}"
            ),
            Error::BadCharacter { offset } => write!(
                f,
                "the byte at offset {offset} is not a letter, a digit, `-` or `_`"
            ),
            Error::PointerForward { offset } => write!(
                f,
                "the compression pointer at offset {offset} does not point strictly backwards"
            ),
            Error::TooManyCompressionPointers { offset } => write!(
                f,
                "the compression pointer at offset {offset} is one more than a name may follow"
            ),
            Error::BadRecordData { offset } => write!(
                f,
                "the record data at offset {offset} is the wrong shape for its type"
            ),
            Error::Overflow => f.write_str("the buffer is too small for the message"),
            Error::Trailing { offset } => {
                write!(f, "bytes follow the message, from offset {offset}")
            }
        }
    }
}

impl core::error::Error for Error {}

/// This crate's results: `core::result::Result` with [`Error`] fixed as the error type.
///
/// A glob import (`use domain_name_stub_resolver::*;`) brings this one-parameter alias into scope
/// and hides the standard two-parameter `Result`, so `Result<T, E>` then fails to compile with "type
/// alias takes 1 generic argument but 2 generic arguments were supplied". Import the names you use, or write `core::result::Result<T, E>`
/// where you need the standard type.
///
/// Name: ratified 2026-11-16 (UTC).
pub type Result<T> = core::result::Result<T, Error>;

// =================================================================================================
// The header.
// =================================================================================================

/// The 12-byte header, decoded. Judging the flags is the caller's business, so decoding it is
/// total on any input long enough.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// The transaction id a reply must echo.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub id: u16,
    /// The Query/Response (QR) bit, the opcode, AA, `TC`, recursion desired (RD), recursion
    /// available (RA) and the response code, packed.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub flags: HeaderFlags,
    /// How many questions follow.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "QDCOUNT")]
    pub question_count: u16,
    /// How many answer records follow the questions.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "ANCOUNT")]
    pub answer_count: u16,
    /// How many authority records follow the answers.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "NSCOUNT")]
    pub authority_count: u16,
    /// How many additional records follow the authority records.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "ARCOUNT")]
    pub additional_count: u16,
}

impl Header {
    /// Decode the first 12 bytes of `message`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] at offset 0 when `message` is shorter than [`HEADER_BYTES`].
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn parse(message: &[u8]) -> Result<Header> {
        let b = message
            .get(..HEADER_BYTES)
            .ok_or(Error::Truncated { offset: 0 })?;
        let f = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        Ok(Header {
            id: f(0),
            flags: HeaderFlags::from(f(2)),
            question_count: f(4),
            answer_count: f(6),
            authority_count: f(8),
            additional_count: f(10),
        })
    }

    /// Encode into the first 12 bytes of `out`.
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] when `out` is shorter than [`HEADER_BYTES`].
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn write(&self, out: &mut [u8]) -> Result<()> {
        let out = out.get_mut(..HEADER_BYTES).ok_or(Error::Overflow)?;
        let words = [
            self.id,
            u16::from(self.flags),
            self.question_count,
            self.answer_count,
            self.authority_count,
            self.additional_count,
        ];
        for (pair, w) in out.as_chunks_mut::<2>().0.iter_mut().zip(words) {
            *pair = w.to_be_bytes();
        }
        Ok(())
    }

    /// The response code, the flags' low four bits.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "RCODE")]
    pub fn response_code(&self) -> ResponseCode {
        // The mask leaves four bits, so the narrowing keeps them all.
        ResponseCode::from(u16::from(self.flags & HeaderFlags::RESPONSE_CODE_MASK) as u8)
    }
}

// =================================================================================================
// Names.
// =================================================================================================

/// A name in uncompressed wire form (length-prefixed labels, ending in the empty root label), in a
/// fixed buffer. 255 bytes is the protocol's own maximum, so this type holds every valid name.
///
/// **Equality is DNS equality**: ASCII letters compare without regard to case (`RFC 4343`), because a
/// server may answer `Packages.Example.Test` to a question about `packages.example.test` and mean the
/// same name. `Debug` and `Display` print the dotted form, and [`FromStr`](core::str::FromStr)
/// reads it ([`Name::from_dotted`]).
///
/// `Hash` folds case the same way, so equal names hash equally and a `Name` can key a cache.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Clone, Copy)]
pub struct Name {
    bytes: [u8; MAXIMUM_NAME_BYTES],
    length_bytes: u8,
}

impl Name {
    /// The root, the name every other name ends in: one empty label.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub const fn root() -> Name {
        Name {
            bytes: [0; MAXIMUM_NAME_BYTES],
            length_bytes: 1,
        }
    }

    /// The wire bytes, root label included.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length_bytes as usize]
    }

    /// Encode a dotted host name (`"packages.example.test"`, a trailing dot optional) into wire form.
    ///
    /// Each label is 1 to 63 bytes of ASCII letters, digits, `-` and `_` (see the crate's BUGS), and
    /// the whole is at most 255 bytes in wire form. `""` and `"."` are the root.
    ///
    /// This is the DNS label alphabet the crate chose, not `RFC 1123` host-name syntax: `-a.test`,
    /// `a-.test` and `_acme-challenge.test` all pass. A caller that wants host-name rules checks
    /// them itself.
    ///
    /// ```
    /// use domain_name_stub_resolver::{Error, Name};
    ///
    /// let name = Name::from_dotted("example.test.").unwrap();
    /// assert_eq!(name.as_bytes(), b"\x07example\x04test\x00");
    /// assert!(matches!(
    ///     Name::from_dotted("example..test"),
    ///     Err(Error::EmptyLabel { offset: 8, .. }),
    /// ));
    /// assert!(matches!(
    ///     Name::from_dotted("example test"),
    ///     Err(Error::BadCharacter { offset: 7, .. }),
    /// ));
    /// ```
    ///
    /// # Errors
    ///
    /// Each carries its offset in `text`.
    ///
    /// - [`Error::EmptyLabel`] for two dots in a row, or a dot first (other than `"."` itself).
    /// - [`Error::LabelTooLong`] for a label over [`MAXIMUM_LABEL_BYTES`].
    /// - [`Error::BadCharacter`] for a byte outside the label alphabet.
    /// - [`Error::NameTooLong`] when the wire form would pass [`MAXIMUM_NAME_BYTES`].
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn from_dotted(text: &str) -> Result<Name> {
        Name::from_dotted_bytes(text.as_bytes())
    }

    /// [`Name::from_dotted`] over the text's bytes, by index rather than with `str::split`, so
    /// that the parse a resolver's checks rest on is one Kani can prove (`proofs`): the search
    /// behind `split` and `strip_suffix` did not finish on two free bytes in five minutes. A dot is
    /// one byte in UTF-8 and never part of another character, so the bytes split where the text
    /// does, and any byte outside the label alphabet is refused as the text's was.
    fn from_dotted_bytes(text: &[u8]) -> Result<Name> {
        let mut out = Name {
            bytes: [0; MAXIMUM_NAME_BYTES],
            length_bytes: 0,
        };
        let body = match text {
            [rest @ .., b'.'] => rest,
            _ => text,
        };
        if !body.is_empty() {
            let mut start = 0;
            loop {
                let mut end = start;
                while end < body.len() && body[end] != b'.' {
                    end += 1;
                }
                let label = &body[start..end];
                if label.is_empty() {
                    return Err(Error::EmptyLabel { offset: start });
                }
                if label.len() > MAXIMUM_LABEL_BYTES {
                    return Err(Error::LabelTooLong { offset: start });
                }
                if let Some(at) = label
                    .iter()
                    .position(|&b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
                {
                    return Err(Error::BadCharacter { offset: start + at });
                }
                out.push(label.len() as u8, start)?;
                for &b in label {
                    out.push(b, start)?;
                }
                if end == body.len() {
                    break;
                }
                start = end + 1;
            }
        }
        out.push(0, text.len())?;
        Ok(out)
    }

    /// **Is this name `zone` or a name under it**, label by label? `a.example.test` is within
    /// `example.test` and so is `example.test` itself; `evilexample.test` is not, though its text ends the
    /// same way, because the comparison only ever starts at a label boundary. Every name is within
    /// the root.
    ///
    /// A resolver that limits a client to a zone uses it: a client limited to `example.test` may
    /// ask about `example.test` and every name under it, and about nothing else.
    ///
    /// ```
    /// use domain_name_stub_resolver::Name;
    ///
    /// let zone = Name::from_dotted("example.test").unwrap();
    /// assert!(Name::from_dotted("packages.EXAMPLE.test").unwrap().is_within(&zone));
    /// assert!(!Name::from_dotted("evilexample.test").unwrap().is_within(&zone));
    /// ```
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn is_within(&self, zone: &Name) -> bool {
        let name = self.as_bytes();
        let zone = zone.as_bytes();
        let mut at = 0usize;
        loop {
            let rest = &name[at..];
            if rest.len() == zone.len() {
                return bytes_equal_ignoring_case(rest, zone);
            }
            if rest.len() < zone.len() {
                return false;
            }
            // `rest` starts at a label boundary and is longer than the zone, so it is not the root
            // and its first byte is a label length that stays inside it.
            at += 1 + rest[0] as usize;
        }
    }

    /// Append one wire byte, refusing with [`Error::NameTooLong`] at `offset` in the text when the
    /// name is full.
    fn push(&mut self, b: u8, offset: usize) -> Result<()> {
        let slot = self
            .bytes
            .get_mut(self.length_bytes as usize)
            .ok_or(Error::NameTooLong { offset })?;
        *slot = b;
        self.length_bytes += 1;
        Ok(())
    }
}

/// ASCII case-insensitive equality over wire bytes. Length bytes are below 64 and so are never
/// letters, which is why folding them along with the labels is harmless.
fn bytes_equal_ignoring_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        bytes_equal_ignoring_case(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for Name {}

/// Each wire byte lowercased as it goes to the hasher, so names that are equal hash equally. The
/// root label ends every name, so no name's bytes are a prefix of another's.
impl core::hash::Hash for Name {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        for b in self.as_bytes() {
            state.write_u8(b.to_ascii_lowercase());
        }
    }
}

impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

impl core::str::FromStr for Name {
    type Err = Error;

    fn from_str(text: &str) -> Result<Name> {
        Name::from_dotted(text)
    }
}

/// The dotted form, with master-file escapes: a byte that is not printable ASCII, a dot or a
/// backslash inside a label prints as a backslash and three decimal digits.
impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut rest = self.as_bytes();
        let mut first = true;
        while let Some((&n, tail)) = rest.split_first() {
            if n == 0 {
                break;
            }
            if !first {
                f.write_str(".")?;
            }
            first = false;
            let (label, after) = tail.split_at(usize::min(n as usize, tail.len()));
            for &b in label {
                if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                    write!(f, "{}", b as char)?;
                } else {
                    write!(f, "\\{b:03}")?;
                }
            }
            rest = after;
        }
        if first {
            f.write_str(".")?;
        }
        Ok(())
    }
}

/// Decode one possibly compressed name starting at `off` in the whole message `message`.
///
/// Returns the name and the offset just past it in the original stream (past the first pointer if
/// there was one, else past the root label), which is where the caller keeps reading.
///
/// Compression pointers must point **strictly backwards**, each target earlier than the last, as a
/// correct encoder always writes them. So a pointer loop is an [`Error::PointerForward`], never a
/// hang, and `src/proofs.rs` checks with Kani that decoding ends.
///
/// # Examples
///
/// A name written out at offset 0, and a second one at offset 14 that is one label and then a
/// pointer back to the first:
///
/// ```
/// use domain_name_stub_resolver::{Error, Name, decode_name};
///
/// # fn main() -> Result<(), Error> {
/// let message = b"\x07example\x04test\x00\x03www\xc0\x00";
/// let (name, resume) = decode_name(message, 0)?;
/// assert_eq!(name, Name::from_dotted("example.test")?);
/// assert_eq!(resume, 14);
///
/// let (name, resume) = decode_name(message, 14)?;
/// assert_eq!(name, Name::from_dotted("www.example.test")?);
/// assert_eq!(resume, message.len()); // past the pointer, not past the name it points to
///
/// // A pointer to itself is not strictly backwards.
/// assert!(matches!(decode_name(b"\xc0\x00", 0), Err(Error::PointerForward { offset: 0, .. })));
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// [`Error::Truncated`], [`Error::BadLabel`], [`Error::PointerForward`],
/// [`Error::TooManyCompressionPointers`] past [`MAXIMUM_COMPRESSION_POINTERS`] pointers, or
/// [`Error::NameTooLong`] past [`MAXIMUM_NAME_BYTES`], each at its offset in `message`.
///
/// Name: ratified 2026-11-16 (UTC).
pub fn decode_name(message: &[u8], off: usize) -> Result<(Name, usize)> {
    let mut out = Name {
        bytes: [0; MAXIMUM_NAME_BYTES],
        length_bytes: 0,
    };
    let (len, resume) = decode_name_into(message, off, &mut out.bytes)?;
    // The engine wrote at most the array's 255 bytes, so the length fits its `u8`.
    out.length_bytes = len as u8;
    Ok((out, resume))
}

/// The decoder's engine, over a caller-supplied output. [`decode_name`] runs it at the protocol's
/// 255-byte maximum, and the capacity decides nothing except where [`Error::NameTooLong`] fires. It
/// is separate so the Kani harness can prove the same loop against a small output, where the solver
/// is fast (the proof at the full 255 bytes measured twenty-plus minutes). It is both proved with
/// Kani and fuzzed.
pub(crate) fn decode_name_into(
    message: &[u8],
    off: usize,
    out: &mut [u8],
) -> Result<(usize, usize)> {
    let mut len = 0usize;
    let mut position = off;
    let mut resume: Option<usize> = None;
    // Every pointer must target an offset strictly below this.
    let mut fence = off;
    let mut pointers = 0usize;
    loop {
        let truncated = Error::Truncated { offset: position };
        let b = *message.get(position).ok_or(truncated)?;
        match b & 0xc0 {
            0xc0 => {
                let b2 = *message.get(position + 1).ok_or(truncated)?;
                let target = ((b as usize & 0x3f) << 8) | b2 as usize;
                if resume.is_none() {
                    resume = Some(position + 2);
                }
                if target >= fence {
                    return Err(Error::PointerForward { offset: position });
                }
                if pointers == MAXIMUM_COMPRESSION_POINTERS {
                    return Err(Error::TooManyCompressionPointers { offset: position });
                }
                pointers += 1;
                fence = target;
                position = target;
            }
            0x00 => {
                if b == 0 {
                    if len >= out.len() {
                        return Err(Error::NameTooLong { offset: position });
                    }
                    out[len] = 0;
                    return Ok((len + 1, resume.unwrap_or(position + 1)));
                }
                let l = b as usize;
                let label = message
                    .get(position + 1..position + 1 + l)
                    .ok_or(truncated)?;
                let end = len + 1 + l;
                if end > out.len() {
                    return Err(Error::NameTooLong { offset: position });
                }
                out[len] = b;
                out[len + 1..end].copy_from_slice(label);
                len = end;
                position += 1 + l;
            }
            // 0x40 and 0x80 are reserved (`RFC 1035` section 4.1.4); nothing valid emits them.
            _ => return Err(Error::BadLabel { offset: position }),
        }
    }
}

// =================================================================================================
// Reading a message.
// =================================================================================================

/// A decoded question. Equal when every field is, the name compared as [`Name`] compares.
///
/// Non-exhaustive: [`Reader::question`] builds one and a caller reads its fields, so a later
/// release may add a field without breaking a caller. Another crate cannot build one with a struct
/// literal, nor match it without `..`.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Question {
    /// The name asked about.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub name: Name,
    /// The record type asked for.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "QTYPE")]
    pub record_type: RecordType,
    /// The class asked in.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "QCLASS")]
    pub class: Class,
}

/// A decoded resource record: its fixed fields and its raw data. [`Record::ipv4_address`] and
/// [`Record::ipv6_address`] decode the two address types; any other type's data is the caller's to
/// read. Data that holds a name may be compressed against the whole message (a canonical name's is;
/// an A record's is four plain bytes), so [`canonical_name_target`] takes the message too, and
/// `data_offset` says where the data sits in it.
/// Equal when every field is, `data_offset` included, so two records equal in content but read
/// from different places are not.
///
/// Non-exhaustive: [`Reader::record`] builds one and a caller reads its fields. `data_offset` is a
/// position in the message, which no protocol standard fixes, so a later release may add a field beside it
/// without breaking a caller. Another crate cannot build one with a struct literal, nor match it
/// without `..`.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record<'a> {
    /// The record's owner.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub name: Name,
    /// The record type.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "TYPE")]
    pub record_type: RecordType,
    /// The class.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "CLASS")]
    pub class: Class,
    /// The time to live: seconds a cache may keep the record.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "TTL")]
    #[doc(alias = "time to live")]
    pub ttl_seconds: u32,
    /// The record data, raw.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "RDATA")]
    pub data: &'a [u8],
    /// Where `data` starts in the message.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub data_offset: usize,
}

/// Walks one message in wire order: the header, then [`Reader::question`] `question_count` times, then
/// [`Reader::record`] for each record. The reader does not count for you. It is `Clone`, so a caller
/// can rescan a section from a saved position.
///
/// `Debug` prints the header, the read position and the message's length, not the message.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Clone)]
pub struct Reader<'a> {
    /// The message's header, decoded on construction.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub header: Header,
    message: &'a [u8],
    off: usize,
}

impl core::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("header", &self.header)
            .field("position", &self.off)
            .field("message_length", &self.message.len())
            .finish()
    }
}

impl<'a> Reader<'a> {
    /// Start reading `message`, decoding its header.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] at offset 0 when `message` is shorter than its header.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn new(message: &'a [u8]) -> Result<Reader<'a>> {
        Ok(Reader {
            header: Header::parse(message)?,
            message,
            off: HEADER_BYTES,
        })
    }

    fn u16_at(&self, off: usize) -> Result<u16> {
        let b = self
            .message
            .get(off..off + 2)
            .ok_or(Error::Truncated { offset: off })?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Read the next question.
    ///
    /// # Errors
    ///
    /// Any error of [`decode_name`] for the question's name, or [`Error::Truncated`] when its type
    /// or class runs past the end, each at its offset in the message.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn question(&mut self) -> Result<Question> {
        let (name, off) = decode_name(self.message, self.off)?;
        let record_type = RecordType::from(self.u16_at(off)?);
        let class = Class::from(self.u16_at(off + 2)?);
        self.off = off + 4;
        Ok(Question {
            name,
            record_type,
            class,
        })
    }

    /// Read the next resource record.
    ///
    /// # Errors
    ///
    /// Any error of [`decode_name`] for the owner, or [`Error::Truncated`] when a fixed field or the
    /// data runs past the end, each at its offset in the message.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn record(&mut self) -> Result<Record<'a>> {
        let (name, off) = decode_name(self.message, self.off)?;
        let record_type = RecordType::from(self.u16_at(off)?);
        let class = Class::from(self.u16_at(off + 2)?);
        let ttl_hi = self.u16_at(off + 4)? as u32;
        let ttl_lo = self.u16_at(off + 6)? as u32;
        let rdlen = self.u16_at(off + 8)? as usize;
        let data_offset = off + 10;
        let data = self
            .message
            .get(data_offset..data_offset + rdlen)
            .ok_or(Error::Truncated {
                offset: data_offset,
            })?;
        self.off = data_offset + rdlen;
        Ok(Record {
            name,
            record_type,
            class,
            ttl_seconds: (ttl_hi << 16) | ttl_lo,
            data,
            data_offset,
        })
    }
}

impl Record<'_> {
    /// The address an A record carries: `Some` exactly when the record is class `IN`, type
    /// [`RecordType::IPV4_ADDRESS`] and four bytes of data.
    ///
    /// ```
    /// use core::net::Ipv4Addr;
    /// use domain_name_stub_resolver::{Query, RecordType};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let query = Query::new(7, "example.test")?;
    /// let mut reply = [0u8; 512];
    /// let n = query.request(&mut reply)?;
    /// let mut reply = reply[..n].to_vec();
    /// reply[2] |= 0x80; // QR: a response
    /// reply[7] = 1; // ANCOUNT = 1
    /// reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    ///
    /// let answer = query.accept(&reply)?;
    /// let record = answer.records().next().unwrap();
    /// assert_eq!(record.record_type, RecordType::IPV4_ADDRESS);
    /// assert_eq!(record.data, &[192, 0, 2, 1]);
    /// assert_eq!(record.ipv4_address(), Some(Ipv4Addr::new(192, 0, 2, 1)));
    /// assert_eq!(record.ipv6_address(), None);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn ipv4_address(&self) -> Option<Ipv4Addr> {
        if self.class != Class::INTERNET || self.record_type != RecordType::IPV4_ADDRESS {
            return None;
        }
        <[u8; 4]>::try_from(self.data).ok().map(Ipv4Addr::from)
    }

    /// The address an AAAA record carries: `Some` exactly when the record is class `IN`, type
    /// [`RecordType::IPV6_ADDRESS`] and sixteen bytes of data.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn ipv6_address(&self) -> Option<Ipv6Addr> {
        if self.class != Class::INTERNET || self.record_type != RecordType::IPV6_ADDRESS {
            return None;
        }
        <[u8; 16]>::try_from(self.data).ok().map(Ipv6Addr::from)
    }
}

/// Is the record's data the length its type fixes? Only class `IN` A and AAAA records fix one,
/// four and sixteen bytes; any other record passes whatever its length. [`Query::accept`] refuses
/// a reply holding a record that fails, so each decoder of [`Record`] gives `Some` for every record
/// of its type an [`Answer`] yields.
fn record_data_has_its_length(record: &Record<'_>) -> bool {
    if record.class != Class::INTERNET {
        return true;
    }
    match record.record_type {
        RecordType::IPV4_ADDRESS => record.data.len() == 4,
        RecordType::IPV6_ADDRESS => record.data.len() == 16,
        _ => true,
    }
}

/// A canonical name record's canonical name, decompressed against the whole message. The name must end
/// inside the record's own data, though its pointers may reach back anywhere earlier.
///
/// # Errors
///
/// Any error of [`decode_name`], or [`Error::BadRecordData`] at the record's `data_offset` when the
/// name does not end exactly where the record's data does.
///
/// Name: ratified 2026-11-16 (UTC).
#[doc(alias = "canonical name")]
#[doc(alias = "CNAME")]
pub fn canonical_name_target(message: &[u8], record: &Record<'_>) -> Result<Name> {
    let (name, end) = decode_name(message, record.data_offset)?;
    if end != record.data_offset + record.data.len() {
        return Err(Error::BadRecordData {
            offset: record.data_offset,
        });
    }
    Ok(name)
}

// =================================================================================================
// One query and its answer.
// =================================================================================================

/// One question in flight: a name, the record type asked for, and the transaction id its reply
/// must carry. The class is always `IN`.
///
/// The id is the caller's to choose, and over UDP it should be unguessable: it is the only thing an
/// off-path forger has to guess. This crate has no randomness of its own, deliberately: the
/// caller chooses the source, and a test can choose the id.
///
/// Name: ratified 2026-11-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    id: u16,
    name: Name,
    record_type: RecordType,
}

/// Why a reply was not believed. Each variant is one check in [`Query::accept`], declared in the
/// order the checks run, so a log or a test can say which check refused it.
///
/// The enum is exhaustive on purpose: a caller can match every refusal, and a new check is a major
/// release. [`ReplyError::ServerError`] is non-exhaustive, so a later release may add a field to it:
/// match it with `{ .. }`.
///
/// Name: ratified 2026-11-29 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// Not a DNS message, or a record in it is not.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    Malformed(Error),
    /// A query rather than a response, or a response to some other opcode.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    NotAResponse,
    /// Not our transaction id: over UDP, the sixteen bits an off-path forger must guess, so the
    /// caller draws it from a source nobody else can predict.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    IdMismatch,
    /// It does not echo exactly our question: one question, our name (ASCII case aside), the record
    /// type asked for, class `IN`. A reply with no question is refused here whatever its response
    /// code, a format error (`FORMERR`) included.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    QuestionMismatch,
    /// The server truncated it. Over UDP, ask again over TCP.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    Truncated,
    /// The name does not exist (`NXDOMAIN`).
    ///
    /// Name: ratified 2026-11-16 (UTC).
    NoSuchName,
    /// Any other nonzero response code, carried so a caller can report it.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[non_exhaustive]
    ServerError {
        /// The code the server answered with.
        ///
        /// Name: ratified 2026-11-29 (UTC).
        response_code: ResponseCode,
    },
    /// The canonical name chain, followed only from our name, is longer than [`MAXIMUM_CHAIN`] links, or
    /// loops.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    ChainTooLong,
    /// The name exists and has no record of the type asked for, or the answer holds such records
    /// only for other names. `RFC 2308` calls this answer `NODATA`.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    #[doc(alias = "NODATA")]
    NoRecord,
}

/// The check that refused the reply, as one lowercase phrase. [`ReplyError::Malformed`] names no detail
/// itself: its [`Error`] is the [`source`](core::error::Error::source), so a caller that prints
/// the chain sees both without either repeating the other.
impl core::fmt::Display for ReplyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReplyError::Malformed(_) => f.write_str("the reply is not a well-formed DNS message"),
            ReplyError::NotAResponse => {
                f.write_str("the message is not a response to a standard query")
            }
            ReplyError::IdMismatch => f.write_str("the reply carries another transaction id"),
            ReplyError::QuestionMismatch => {
                f.write_str("the reply does not echo the question asked")
            }
            ReplyError::Truncated => f.write_str("the server truncated the reply"),
            ReplyError::NoSuchName => f.write_str("the name does not exist"),
            ReplyError::ServerError { response_code } => write!(
                f,
                "the server answered with response code {}",
                u8::from(*response_code)
            ),
            ReplyError::ChainTooLong => {
                f.write_str("the canonical name chain is too long or loops")
            }
            ReplyError::NoRecord => {
                f.write_str("the reply gives the name no record of the type asked for")
            }
        }
    }
}

impl core::error::Error for ReplyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            ReplyError::Malformed(error) => Some(error),
            _ => None,
        }
    }
}

/// A time to live (`TTL`) as a receiver believes it: `RFC 2181` section 8 says one with its most significant bit set
/// is treated as zero.
fn believable_time_to_live(time_to_live: u32) -> u32 {
    if time_to_live & 0x8000_0000 != 0 {
        0
    } else {
        time_to_live
    }
}

/// The records a reply gave for our name, of the type asked for, after every check passed.
///
/// **It borrows the reply rather than copying from it.** It holds where the answer section starts,
/// how many of its records match, and the name the records belong to; [`Answer::records`] walks the
/// section again and yields the records that match. So an answer has a fixed size, whatever the
/// reply holds, and keeps every matching record whole: no bound on how many, nor on how long one's
/// data is. The caller keeps the reply's bytes alive while it reads the answer.
///
/// [`Query::accept`] reads only the header, the question and the answer section to build one, and
/// checks the authority and additional records for shape to find the reply's end; none of them
/// counts as an answer, and a count that runs past the reply gives [`ReplyError::Malformed`]. Bytes
/// after the last record give [`ReplyError::Malformed`] of [`Error::Trailing`] at their offset.
/// Unless the query asks for the canonical name record itself, the first canonical name record at
/// an owner, in section order, wins over any later one and over a record of the type asked for at
/// that owner. A query for the canonical name record returns every one at the name asked for.
///
/// `Debug` prints the type, the name, the time to live and how many records match, not the reply.
///
/// Name: ratified 2026-12-01 (UTC).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Answer<'a> {
    message: &'a [u8],
    answers_offset: usize,
    count: u16,
    record_type: RecordType,
    ttl_seconds: u32,
    canonical: Name,
}

impl core::fmt::Debug for Answer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Answer")
            .field("record_type", &self.record_type)
            .field("canonical", &self.canonical)
            .field("ttl_seconds", &self.ttl_seconds)
            .field("records", &self.count)
            .finish()
    }
}

impl<'a> Answer<'a> {
    /// **The records**: every class-`IN` record of the type asked for, owned by
    /// [`Answer::canonical`], in the order the server gave them. Never empty.
    ///
    /// Each carries its raw data in [`Record::data`], and [`Record::ipv4_address`] and
    /// [`Record::ipv6_address`] decode the two address types. The data of an A or AAAA record was
    /// checked for its length before the answer was returned, so those decoders give `Some` for
    /// every record of their type here.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn records(&self) -> Records<'a> {
        Records {
            reader: Reader {
                header: Header::default(),
                message: self.message,
                off: self.answers_offset,
            },
            left: self.count,
            record_type: self.record_type,
            owner: self.canonical,
        }
    }

    /// The IPv4 addresses, in the order the server gave them: [`Answer::records`] through
    /// [`Record::ipv4_address`]. Never empty for an answer to a query for type A, and always empty
    /// for an answer to any other.
    ///
    /// They are the standard library's [`Ipv4Addr`], the type a socket takes, so a caller connects
    /// to one as it stands; [`Ipv4Addr::octets`] gives the four bytes back.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn ipv4_addresses(&self) -> impl Iterator<Item = Ipv4Addr> + use<'a> {
        self.records().filter_map(|record| record.ipv4_address())
    }

    /// The IPv6 addresses, in the order the server gave them: [`Answer::records`] through
    /// [`Record::ipv6_address`]. Never empty for an answer to a query for type AAAA, and always empty
    /// for an answer to any other.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn ipv6_addresses(&self) -> impl Iterator<Item = Ipv6Addr> + use<'a> {
        self.records().filter_map(|record| record.ipv6_address())
    }

    /// The record type the records are: the one the query asked for.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn record_type(&self) -> RecordType {
        self.record_type
    }

    /// The smallest `TTL` along the chain and among the records: how long the whole answer may be
    /// believed, in seconds. A record whose `TTL` has its most significant bit set counts as zero,
    /// as `RFC 2181` section 8 directs, so an answer carrying one is good for no time.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    #[doc(alias = "TTL")]
    #[doc(alias = "time to live")]
    pub fn ttl_seconds(&self) -> u32 {
        self.ttl_seconds
    }

    /// The name the records belong to: ours, or the end of the canonical name chain from it.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn canonical(&self) -> &Name {
        &self.canonical
    }
}

/// The records of an [`Answer`], from [`Answer::records`]. It rescans the answer section, which
/// every check already read once, and yields the records that match; it knows how many are left.
///
/// `Debug` prints the type, the name and how many records are left, not the reply.
///
/// Name: ratified 2026-12-01 (UTC).
#[derive(Clone)]
pub struct Records<'a> {
    reader: Reader<'a>,
    left: u16,
    record_type: RecordType,
    owner: Name,
}

impl core::fmt::Debug for Records<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Records")
            .field("record_type", &self.record_type)
            .field("owner", &self.owner)
            .field("left", &self.left)
            .finish()
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Record<'a>> {
        // `Query::accept` counted the matching records of this section, so the walk finds all of
        // them before it leaves the section. It also read every record, so the rescan cannot fail;
        // a failure would end the walk rather than panic.
        while self.left > 0 {
            let Ok(record) = self.reader.record() else {
                break;
            };
            if is_answer_record(&record, self.record_type, &self.owner) {
                self.left -= 1;
                return Some(record);
            }
        }
        self.left = 0;
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left as usize, Some(self.left as usize))
    }
}

impl ExactSizeIterator for Records<'_> {}

impl core::iter::FusedIterator for Records<'_> {}

/// Why [`Query::with_record_type`] refused a record type: it names no record a reply could hold, so
/// no answer to a question for it could pass [`Query::accept`]. The refusal comes before anything is
/// built or sent. The type numbers are those `RFC 6895` section 3.1 sets aside.
///
/// Non-exhaustive: a later release may refuse another range, so a caller matches with a wildcard
/// arm.
///
/// Name: ratified 2026-12-03 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordTypeError {
    /// Type 0 or 65535, which are reserved.
    ///
    /// Name: ratified 2026-12-03 (UTC).
    Reserved,
    /// Type 41 (`OPT`, the `EDNS` pseudo-record of `RFC 6891`) or a type from 128 to 255: a type
    /// that is only a question or only a meta type, such as `ANY` (255), `AXFR` (252) or `TSIG`
    /// (250). `RFC 6895` section 3.1 counts `OPT` among the Meta-TYPEs, `ANY`, `AXFR`, `IXFR`,
    /// `MAILA` and `MAILB` as `QTYPE`s, and assigns 128 to 255 to Q and Meta-TYPEs together. None of
    /// them is the type of a record an answer holds.
    ///
    /// Name: ratified 2026-12-03 (UTC).
    #[doc(alias = "OPT")]
    #[doc(alias = "QTYPE")]
    #[doc(alias = "ANY")]
    #[doc(alias = "Meta-TYPE")]
    QuestionOrMetaType,
}

/// One lowercase phrase per variant, with no trailing period.
impl core::fmt::Display for RecordTypeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            RecordTypeError::Reserved => "the record type is reserved",
            RecordTypeError::QuestionOrMetaType => {
                "the record type is only a question or a meta type, which no record has"
            }
        })
    }
}

impl core::error::Error for RecordTypeError {}

/// Is `record` one an answer about `owner` and `record_type` yields? Class `IN`, the type asked for,
/// owned by the end of the chain. [`Query::accept`] counts with it and [`Records`] yields with it, so
/// the two cannot disagree.
fn is_answer_record(record: &Record<'_>, record_type: RecordType, owner: &Name) -> bool {
    record.class == Class::INTERNET && record.record_type == record_type && record.name == *owner
}

impl Query {
    /// A query for `host`'s IPv4 addresses (type A) under transaction id `id`. Fails only when
    /// `host` is not a host name [`Name::from_dotted`] accepts. [`Query::with_record_type`] asks for
    /// any other type.
    ///
    /// # Examples
    ///
    /// ```
    /// use domain_name_stub_resolver::{Error, Name, Query, RecordType};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let query = Query::new(0x4e1f, "packages.example.test")?;
    /// assert_eq!(query.id(), 0x4e1f);
    /// assert_eq!(query.name(), &Name::from_dotted("packages.example.test")?);
    /// assert_eq!(query.record_type(), RecordType::IPV4_ADDRESS);
    ///
    /// assert!(matches!(
    ///     Query::new(1, "two words.test"),
    ///     Err(Error::BadCharacter { offset: 3, .. }),
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Any error of [`Name::from_dotted`], at its offset in `host`.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn new(id: u16, host: &str) -> Result<Query> {
        Ok(Query::for_name(id, Name::from_dotted(host)?))
    }

    /// A query for the IPv4 addresses (type A) of a name already in wire form. A resolver parses
    /// a client's text once, checks that the client may ask, and asks about exactly the name
    /// it checked, rather than parsing the text a second time and trusting the two parses to agree.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn for_name(id: u16, name: Name) -> Query {
        Query {
            id,
            name,
            record_type: RecordType::IPV4_ADDRESS,
        }
    }

    /// A query for `name`'s records of `record_type`, in class `IN`. [`Query::accept`] checks a
    /// reply the same way whatever the type, and returns the records of exactly that type.
    ///
    /// A query for [`RecordType::CANONICAL_NAME`] gets our name's own canonical name record, with no
    /// chain followed. A type that no record has, such as `ANY` (255), is refused here, before
    /// anything is built or sent.
    ///
    /// # Examples
    ///
    /// ```
    /// use domain_name_stub_resolver::{Name, Query, RecordType, RecordTypeError};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let name = Name::from_dotted("packages.example.test")?;
    /// let query = Query::with_record_type(0x4e1f, name, RecordType::IPV6_ADDRESS)?;
    /// let mut datagram = [0u8; 512];
    /// let n = query.request(&mut datagram)?;
    /// assert_eq!(datagram[n - 4..n], [0, 28, 0, 1]); // type AAAA, class IN
    ///
    /// // Mail exchanges (type 15), which this crate has no name or decoder for: their data comes raw.
    /// let mail = Query::with_record_type(0x4e20, name, RecordType::from(15))?;
    /// assert_eq!(u16::from(mail.record_type()), 15);
    ///
    /// // `ANY` (255) names no record an answer could hold.
    /// assert_eq!(
    ///     Query::with_record_type(0x4e21, name, RecordType::from(255)),
    ///     Err(RecordTypeError::QuestionOrMetaType),
    /// );
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`RecordTypeError::Reserved`] for type 0 or 65535.
    /// - [`RecordTypeError::QuestionOrMetaType`] for type 41 (`OPT`) or a type from 128 to 255.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn with_record_type(
        id: u16,
        name: Name,
        record_type: RecordType,
    ) -> core::result::Result<Query, RecordTypeError> {
        match u16::from(record_type) {
            0 | 0xffff => Err(RecordTypeError::Reserved),
            41 | 128..=255 => Err(RecordTypeError::QuestionOrMetaType),
            _ => Ok(Query {
                id,
                name,
                record_type,
            }),
        }
    }

    /// The transaction id.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The name asked about.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The record type asked for.
    ///
    /// Name: ratified 2026-12-01 (UTC).
    pub fn record_type(&self) -> RecordType {
        self.record_type
    }

    /// Write the query message (header with RD set, one question: the name, the record type asked
    /// for, class `IN`) into `out`, and return its length. At most [`HEADER_BYTES`] +
    /// [`MAXIMUM_NAME_BYTES`] + 4 = 271 bytes, so it always fits a UDP datagram.
    ///
    /// # Examples
    ///
    /// ```
    /// use domain_name_stub_resolver::{Error, MAXIMUM_UDP_MESSAGE_BYTES, Query};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let query = Query::new(0x4e1f, "example.test")?;
    /// let mut datagram = [0u8; MAXIMUM_UDP_MESSAGE_BYTES];
    /// let n = query.request(&mut datagram)?;
    /// assert_eq!(
    ///     &datagram[..n],
    ///     b"\x4e\x1f\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01",
    /// );
    ///
    /// // A buffer too small is refused rather than written past.
    /// assert_eq!(query.request(&mut datagram[..n - 1]), Err(Error::Overflow));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] when `out` is shorter than the message, and nothing is written.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn request(&self, out: &mut [u8]) -> Result<usize> {
        let name = self.name.as_bytes();
        let len = HEADER_BYTES + name.len() + 4;
        let out = out.get_mut(..len).ok_or(Error::Overflow)?;
        Header {
            id: self.id,
            flags: HeaderFlags::RECURSION_DESIRED,
            question_count: 1,
            ..Header::default()
        }
        .write(out)?;
        let (q, tail) = out[HEADER_BYTES..].split_at_mut(name.len());
        q.copy_from_slice(name);
        tail[..2].copy_from_slice(&u16::from(self.record_type).to_be_bytes());
        tail[2..].copy_from_slice(&u16::from(Class::INTERNET).to_be_bytes());
        Ok(len)
    }

    /// The same query framed for TCP (`RFC 7766`): a two-byte big-endian length, then the message.
    /// Returns the framed length.
    ///
    /// # Examples
    ///
    /// ```
    /// use domain_name_stub_resolver::{Error, Query};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let query = Query::new(0x4e1f, "example.test")?;
    /// let mut framed = [0u8; 514];
    /// let n = query.request_tcp(&mut framed)?;
    ///
    /// // The length, then the very bytes `request` writes.
    /// let mut message = [0u8; 512];
    /// let m = query.request(&mut message)?;
    /// assert_eq!(n, m + 2);
    /// assert_eq!(framed[..2], (m as u16).to_be_bytes());
    /// assert_eq!(framed[2..n], message[..m]);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] when `out` is shorter than the framed message.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn request_tcp(&self, out: &mut [u8]) -> Result<usize> {
        let body = out.get_mut(2..).ok_or(Error::Overflow)?;
        let n = self.request(body)?;
        out[..2].copy_from_slice(&(n as u16).to_be_bytes());
        Ok(n + 2)
    }

    /// **Judge a reply**, and return the records of the type asked for that it gives for our name,
    /// only if every check [`ReplyError`] lists passes; the checks are the same for every type.
    /// Every record in the answer section is read before any is believed, and an A or AAAA record
    /// of class `IN` with data of the wrong length refuses the whole reply. Fuzzed: never panics.
    ///
    /// # Examples
    ///
    /// ```
    /// use core::net::Ipv4Addr;
    /// use domain_name_stub_resolver::{Query, ReplyError};
    ///
    /// let query = Query::new(0x4e1f, "packages.example.test")?;
    /// let mut request = [0u8; 512];
    /// let n = query.request(&mut request)?;
    ///
    /// // A recursive server's reply: our header with QR and RA set, our question, one A record.
    /// let mut reply = request[..n].to_vec();
    /// reply[2] |= 0x80; // QR: a response
    /// reply[3] |= 0x80; // RA
    /// reply[7] = 1; // ANCOUNT = 1
    /// reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // owner (a pointer), type A, class IN
    /// reply.extend_from_slice(&300u32.to_be_bytes()); // TTL
    /// reply.extend_from_slice(&[0, 4, 10, 0, 2, 9]); // RDLENGTH 4, then the address
    ///
    /// let answer = query.accept(&reply)?;
    /// assert!(answer.ipv4_addresses().eq([Ipv4Addr::new(10, 0, 2, 9)]));
    /// assert_eq!(answer.records().len(), 1);
    /// assert_eq!(answer.ttl_seconds(), 300);
    ///
    /// // The same bytes under somebody else's transaction id are not an answer to us.
    /// reply[1] ^= 1;
    /// assert_eq!(query.accept(&reply), Err(ReplyError::IdMismatch));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Any [`ReplyError`]: the first check, in the order its variants are declared, that refuses.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn accept<'a>(&self, reply: &'a [u8]) -> core::result::Result<Answer<'a>, ReplyError> {
        let mut reader = Reader::new(reply).map_err(ReplyError::Malformed)?;
        let h = reader.header;
        if !h.flags.contains(HeaderFlags::RESPONSE)
            || h.flags.intersects(HeaderFlags::OPERATION_CODE_MASK)
        {
            return Err(ReplyError::NotAResponse);
        }
        if h.id != self.id {
            return Err(ReplyError::IdMismatch);
        }
        // Nothing else the reply says counts until it echoes our question (RFC 5452 section 9.1): a
        // truncation flag or a response code ends the query, so a forger who guessed only the id
        // must not reach either. A format error (`FORMERR`) sent with no question is refused here
        // too.
        if h.question_count != 1 {
            return Err(ReplyError::QuestionMismatch);
        }
        let question = reader.question().map_err(ReplyError::Malformed)?;
        if question.name != self.name
            || question.record_type != self.record_type
            || question.class != Class::INTERNET
        {
            return Err(ReplyError::QuestionMismatch);
        }
        if h.flags.contains(HeaderFlags::TRUNCATED) {
            return Err(ReplyError::Truncated);
        }
        if h.response_code() != ResponseCode::NO_ERROR {
            return Err(response_code_reject(h.response_code()));
        }

        // Read every answer once before believing any of them: one malformed record and the whole
        // reply is refused, rather than half of it being used.
        let answers = reader;
        let mut scan = answers.clone();
        for _ in 0..h.answer_count {
            let record = scan.record().map_err(ReplyError::Malformed)?;
            if !record_data_has_its_length(&record) {
                return Err(ReplyError::Malformed(Error::BadRecordData {
                    offset: record.data_offset,
                }));
            }
            if record.class == Class::INTERNET && record.record_type == RecordType::CANONICAL_NAME {
                canonical_name_target(reply, &record).map_err(ReplyError::Malformed)?;
            }
        }

        // Read the authority and additional records too, so a count that runs past the reply is
        // malformed and the end of the last record is known.
        for _ in 0..h.authority_count {
            scan.record().map_err(ReplyError::Malformed)?;
        }
        for _ in 0..h.additional_count {
            scan.record().map_err(ReplyError::Malformed)?;
        }
        if scan.off < reply.len() {
            return Err(ReplyError::Malformed(Error::Trailing { offset: scan.off }));
        }

        // Follow the chain from our name, unless the question is for the canonical name record
        // itself. Every record was read above, so these rescans cannot fail.
        let mut owner = self.name;
        let mut ttl_seconds = u32::MAX;
        if self.record_type != RecordType::CANONICAL_NAME {
            // A bounded loop rather than a counter beside an endless one: `links` is how many
            // links were followed before this pass, and no pass after the last can start, so a
            // reply that chains in a circle ends here however the count is kept.
            'chain: for links in 0..=MAXIMUM_CHAIN {
                let mut scan = answers.clone();
                for _ in 0..h.answer_count {
                    let Ok(record) = scan.record() else { break };
                    if is_answer_record(&record, RecordType::CANONICAL_NAME, &owner) {
                        if links == MAXIMUM_CHAIN {
                            return Err(ReplyError::ChainTooLong);
                        }
                        ttl_seconds = ttl_seconds.min(believable_time_to_live(record.ttl_seconds));
                        owner =
                            canonical_name_target(reply, &record).map_err(ReplyError::Malformed)?;
                        continue 'chain;
                    }
                }
                break;
            }
        }

        let mut count = 0u16;
        let mut scan = answers.clone();
        for _ in 0..h.answer_count {
            let Ok(record) = scan.record() else { break };
            if is_answer_record(&record, self.record_type, &owner) {
                ttl_seconds = ttl_seconds.min(believable_time_to_live(record.ttl_seconds));
                count += 1;
            }
        }
        if count == 0 {
            return Err(ReplyError::NoRecord);
        }
        Ok(Answer {
            message: reply,
            answers_offset: answers.off,
            count,
            record_type: self.record_type,
            ttl_seconds,
            canonical: owner,
        })
    }
}

fn response_code_reject(code: ResponseCode) -> ReplyError {
    if code == ResponseCode::NAME_ERROR {
        ReplyError::NoSuchName
    } else {
        ReplyError::ServerError {
            response_code: code,
        }
    }
}

// =================================================================================================
// TCP framing.
// =================================================================================================

/// Reassembles one reply that arrives over TCP in pieces: a two-byte length, then that many bytes
/// (`RFC 7766` section 8). One reply per connection, which is all a stub resolver sends for; bytes past the
/// announced length are [`Error::Trailing`], not the start of a second message.
///
/// After [`TcpReply::feed`] returns [`Error::Trailing`], [`TcpReply::message`] still returns the
/// announced bytes when they have all arrived; the reply is refused, so discard it rather than pass
/// the message to [`Query::accept`]. After [`Error::Overflow`], [`TcpReply::message`] returns
/// `None`. A buffer shorter than two bytes cannot hold the length, so every [`TcpReply::feed`]
/// call returns [`Error::Overflow`].
///
/// # Examples
///
/// ```
/// use domain_name_stub_resolver::{Query, TcpReply};
///
/// let query = Query::new(7, "example.test").unwrap();
/// let mut out = [0u8; 514];
/// let n = query.request_tcp(&mut out).unwrap();
/// assert_eq!(u16::from_be_bytes([out[0], out[1]]) as usize, n - 2);
///
/// let mut buffer = [0u8; 600];
/// let mut reply = TcpReply::new(&mut buffer);
/// assert_eq!(reply.feed(&[0, 3, 1]), Ok(false)); // a length, and one byte of three
/// assert_eq!(reply.feed(&[2, 3]), Ok(true));
/// assert_eq!(reply.message(), Some(&[1u8, 2, 3][..]));
/// ```
///
/// `Debug` prints how many bytes have arrived, how many the frame holds once its length has arrived,
/// both counting the two-byte length, and the buffer's capacity; it prints none of the bytes.
///
/// Name: ratified 2026-11-16 (UTC).
pub struct TcpReply<'a> {
    buffer: &'a mut [u8],
    have: usize,
}

impl core::fmt::Debug for TcpReply<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpReply")
            .field("received", &self.have)
            .field("expected", &self.wanted())
            .field("capacity", &self.buffer.len())
            .finish()
    }
}

impl<'a> TcpReply<'a> {
    /// Collect into `buffer`, which bounds the reply: one announcing more than `buffer.len() - 2` bytes is
    /// refused when its length arrives, before any of its body is read.
    ///
    /// A buffer no larger than [`MAXIMUM_UDP_MESSAGE_BYTES`] cannot hold the TCP reply that a
    /// truncated UDP reply asks for, which defeats the retry. Size it for the largest reply the
    /// caller accepts, up to [`MAXIMUM_TCP_MESSAGE_BYTES`] + 2.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn new(buffer: &'a mut [u8]) -> TcpReply<'a> {
        TcpReply { buffer, have: 0 }
    }

    fn wanted(&self) -> Option<usize> {
        if self.have < 2 {
            return None;
        }
        Some(2 + u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize)
    }

    /// Take the next piece. `Ok(true)` once the message is whole.
    ///
    /// # Examples
    ///
    /// A reply split across reads wherever the network split it, even inside its length, and the
    /// refusals of a reply too long for its buffer and of bytes past the end:
    ///
    /// ```
    /// use domain_name_stub_resolver::{Error, TcpReply};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let mut buffer = [0u8; 8];
    /// let mut reply = TcpReply::new(&mut buffer);
    /// assert!(!reply.feed(&[0])?); // half the length
    /// assert!(!reply.feed(&[4, 0xaa])?);
    /// assert!(reply.feed(&[0xbb, 0xcc, 0xdd])?);
    /// assert_eq!(reply.message(), Some(&[0xaa, 0xbb, 0xcc, 0xdd][..]));
    /// // The length and four bytes are six; a seventh is one too many.
    /// assert!(matches!(
    ///     reply.feed(&[0xee]),
    ///     Err(Error::Trailing { offset: 6, .. }),
    /// ));
    ///
    /// let mut small = [0u8; 8];
    /// let mut too_long = TcpReply::new(&mut small);
    /// assert_eq!(too_long.feed(&[0, 7]), Err(Error::Overflow)); // 2 + 7 bytes will not fit in 8
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::Trailing`] for a byte past the announced message, at its offset in the stream.
    /// - [`Error::Overflow`] when the announced message does not fit the buffer, or the buffer
    ///   cannot hold the two-byte length. With a buffer shorter than two bytes, the first call
    ///   returns `Error::Overflow`.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn feed(&mut self, mut bytes: &[u8]) -> Result<bool> {
        if self.buffer.len() < 2 {
            return Err(Error::Overflow);
        }
        while !bytes.is_empty() {
            let limit = match self.wanted() {
                Some(w) if self.have == w => return Err(Error::Trailing { offset: w }),
                Some(w) if w > self.buffer.len() => return Err(Error::Overflow),
                Some(w) => w,
                None => 2.min(self.buffer.len()),
            };
            if self.have >= limit {
                return Err(Error::Overflow);
            }
            let take = (limit - self.have).min(bytes.len());
            self.buffer[self.have..self.have + take].copy_from_slice(&bytes[..take]);
            self.have += take;
            bytes = &bytes[take..];
        }
        match self.wanted() {
            Some(w) if w > self.buffer.len() => Err(Error::Overflow),
            Some(w) => Ok(self.have == w),
            None => Ok(false),
        }
    }

    /// The message, without its length, once [`TcpReply::feed`] has said it is whole.
    ///
    /// Name: ratified 2026-11-16 (UTC).
    pub fn message(&self) -> Option<&[u8]> {
        match self.wanted() {
            Some(w) if self.have == w => Some(&self.buffer[2..w]),
            _ => None,
        }
    }
}

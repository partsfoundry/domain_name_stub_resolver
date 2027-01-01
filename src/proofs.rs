//! Machine-checked proofs (Kani), run by `cargo kani`. A name server, or anyone who can forge
//! its replies, feeds the name decoder, and it must terminate and stay in bounds on **every** byte
//! string, which a fuzzer can only sample. The compression pointer loop is the classic DNS parser
//! hang; the decoder's strictly-backwards fence makes it an error, and the first harness quantifies
//! that over every message of the proved size.
//!
//! The bounds are small because what is proved is structure (termination, bounds, round trips),
//! which grows no new behavior with length; tests and the fuzz target cover realistic lengths.
//! Measured: the decoder against its full 255-byte output ran past twenty solver minutes, and
//! against a 32-byte one it takes seconds, with the loop identical.

use super::*;

/// Every compression behavior the decoder has (a pointer, a chain of them, a pointer into a label,
/// each malformed variant) is expressible in five bytes.
const MESSAGE: usize = 5;
const OUT: usize = 32;

/// Falsification: replayable `falsifications/proofs.the_name_decoder_is_total_and_in_bounds.patch`
/// **The name decoder never panics and never hangs, on any input.** For every 5-byte message and
/// every starting offset, the engine returns (a pointer loop becomes `Error::PointerForward`). On
/// success the resume offset lies inside the message and past where it started, and the written
/// length lies inside the output. On refusal the error is one the decoder documents, and its offset
/// lies inside the message or at its end.
///
/// The unwind bound is the termination argument made concrete: each iteration consumes a label
/// (advancing within at most `MESSAGE` bytes) or follows a pointer (and the fence strictly decreases, so
/// at most `MESSAGE` follows). 32 covers that with room, and Kani fails loudly if it does not.
#[kani::proof]
#[kani::unwind(32)]
fn the_name_decoder_is_total_and_in_bounds() {
    let message: [u8; MESSAGE] = kani::any();
    let off: usize = kani::any();
    kani::assume(off <= MESSAGE);

    let mut out = [0u8; OUT];
    match decode_name_into(&message, off, &mut out) {
        Ok((len, resume)) => {
            assert!(resume <= MESSAGE, "resume offset escaped the message");
            assert!(resume > off, "the decoder consumed nothing");
            assert!(len > 0 && len <= OUT, "written length escaped the output");
        }
        Err(error) => {
            let (Error::Truncated { offset }
            | Error::BadLabel { offset }
            | Error::NameTooLong { offset }
            | Error::PointerForward { offset }
            | Error::TooManyCompressionPointers { offset }) = error
            else {
                panic!("the decoder refused with an error it never returns")
            };
            // A refusal points into the message, or at its end when the message stops short.
            assert!(
                offset <= MESSAGE,
                "the refusal's offset escaped the message"
            );
        }
    }
}

/// Falsification: replayable `falsifications/proofs.the_header_round_trips_on_every_value.patch`
/// **The header codec round-trips on every field value.** Six sixteen-bit fields in, the same six
/// out, the flags among them as any `u16` the wire can carry. Every
/// decision `Query::accept` makes hangs off these fields, the transaction id first.
#[kani::proof]
#[kani::unwind(8)]
fn the_header_round_trips_on_every_value() {
    let h = Header {
        id: kani::any(),
        flags: HeaderFlags::from(kani::any::<u16>()),
        question_count: kani::any(),
        answer_count: kani::any(),
        authority_count: kani::any(),
        additional_count: kani::any(),
    };
    let mut buffer = [0u8; HEADER_BYTES];
    h.write(&mut buffer).unwrap();
    assert_eq!(Header::parse(&buffer).unwrap(), h);
}

/// Falsification: replayable `falsifications/proofs.tcp_reassembly_is_total_and_honest.patch`
/// **TCP reassembly never writes past its buffer and never calls a message whole that is not.**
/// Any two pieces of up to four bytes, into a six-byte buffer: whatever lengths they announce, `feed`
/// returns rather than panicking, **including when it is fed again after refusing**, and when it says
/// the message is whole, the message is exactly the bytes its two-byte prefix announced. A buffer
/// shorter than the two-byte length refuses the first `feed` with `Error::Overflow`.
///
/// The second piece is fed whatever the first returned. The first version stopped at the first
/// error, and deleting `feed`'s overflow guard left it green: the defect only panics on the call
/// after the one that should have refused, which is a call a careless client makes.
#[kani::proof]
#[kani::unwind(12)]
fn tcp_reassembly_is_total_and_honest() {
    let first: [u8; 4] = kani::any();
    let second: [u8; 4] = kani::any();
    let split_a: usize = kani::any();
    let split_b: usize = kani::any();
    kani::assume(split_a <= 4 && split_b <= 4);

    let mut none = [0u8; 0];
    let mut empty = TcpReply::new(&mut none);
    assert_eq!(empty.feed(&first[..split_a]), Err(Error::Overflow));
    let mut one = [0u8; 1];
    let mut tiny = TcpReply::new(&mut one);
    assert_eq!(tiny.feed(&first[..split_a]), Err(Error::Overflow));

    let mut buffer = [0u8; 6];
    let mut reply = TcpReply::new(&mut buffer);
    let _ = reply.feed(&first[..split_a]);
    let whole = reply.feed(&second[..split_b]);
    if let Ok(true) = whole {
        let mut stream = [0u8; 8];
        stream[..split_a].copy_from_slice(&first[..split_a]);
        stream[split_a..split_a + split_b].copy_from_slice(&second[..split_b]);
        let announced = u16::from_be_bytes([stream[0], stream[1]]) as usize;
        let message = reply.message().expect("whole, so a message");
        assert_eq!(message.len(), announced);
        assert_eq!(message, &stream[2..2 + announced]);
    }
}

/// How long a dotted text the parse proof takes. Five bytes reach every shape the parse tells
/// apart: a trailing dot, an empty label at the start, middle or end, two labels, and a byte
/// outside the alphabet in either. A label too long or a name too long needs 64 or 254 bytes,
/// past what the proof can carry, and the host tests cover both.
const DOTTED: usize = 5;

/// Falsification: replayable `falsifications/proofs.the_dotted_parse_accepts_exactly_names.patch`
/// **The dotted parse never panics, accepts exactly the texts that are names, and spells them.**
/// For every byte string of up to [`DOTTED`] bytes (UTF-8 or not), [`Name::from_dotted_bytes`]
/// returns, and it answers `Ok` exactly when the text, less one trailing dot, is empty or is labels
/// of letters, digits, `-` and `_` joined by single dots. On `Ok` the wire form is those labels in
/// order, each after its length byte, then the root's zero. A resolver's grant table runs this
/// parse on every zone it is given, so a proof of the table may stub it and lean on this one.
#[kani::proof]
#[kani::unwind(8)]
fn the_dotted_parse_accepts_exactly_names() {
    let bytes: [u8; DOTTED] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= DOTTED);
    let text = &bytes[..length];

    let body = match text {
        [rest @ .., b'.'] => rest,
        _ => text,
    };
    // The specification, written apart from the parse: no byte outside the alphabet and the dot, no
    // dot at either end, and no two dots together.
    let mut is_name = true;
    for (i, &b) in body.iter().enumerate() {
        if b == b'.' {
            if i == 0 || i + 1 == body.len() || body[i - 1] == b'.' {
                is_name = false;
            }
        } else if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            is_name = false;
        }
    }

    match Name::from_dotted_bytes(text) {
        Ok(name) => {
            assert!(is_name, "a text that is no name was accepted");
            // Walk the wire form label by label against the body.
            let wire = name.as_bytes();
            let mut at = 0;
            let mut read = 0;
            loop {
                let n = wire[at] as usize;
                at += 1;
                if n == 0 {
                    break;
                }
                if read > 0 {
                    assert_eq!(body[read], b'.', "labels not split at a dot");
                    read += 1;
                }
                assert_eq!(
                    &wire[at..at + n],
                    &body[read..read + n],
                    "a label misspelled"
                );
                at += n;
                read += n;
            }
            assert_eq!(at, wire.len(), "bytes after the root's zero");
            assert_eq!(read, body.len(), "text left unspelled");
        }
        Err(_) => assert!(!is_name, "a name was refused"),
    }
}

/// One byte past the longest data a decoder takes, so every length a decoder must refuse on
/// either side of its own is reachable.
const DATA: usize = 17;

/// Falsification: replayable `falsifications/proofs.the_typed_decoders_take_exactly_their_records.patch`
/// **Each address decoder answers `Some` for exactly the records of its type, and agrees with the
/// length check `Query::accept` runs.** For every type, class and data of up to [`DATA`] bytes,
/// [`Record::ipv4_address`] gives the data's four bytes exactly when the record is class `IN`, type A
/// and four bytes long, and [`Record::ipv6_address`] the sixteen of a class-`IN` AAAA record of
/// sixteen bytes. A class-`IN` record of either type passes the length check exactly when its decoder
/// gives `Some`, so no record an answer yields fails to decode, and no record of another type or
/// class is ever read as an address.
#[kani::proof]
#[kani::unwind(18)]
fn the_typed_decoders_take_exactly_their_records() {
    let bytes: [u8; DATA] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= DATA);
    let record = Record {
        name: Name::root(),
        record_type: RecordType::from(kani::any::<u16>()),
        class: Class::from(kani::any::<u16>()),
        ttl_seconds: kani::any(),
        data: &bytes[..length],
        data_offset: kani::any(),
    };
    let internet = u16::from(record.class) == 1;
    let type_number = u16::from(record.record_type);

    match record.ipv4_address() {
        Some(address) => {
            assert!(internet && type_number == 1 && length == 4);
            assert_eq!(address.octets()[..], bytes[..4]);
        }
        None => assert!(!(internet && type_number == 1 && length == 4)),
    }
    match record.ipv6_address() {
        Some(address) => {
            assert!(internet && type_number == 28 && length == 16);
            assert_eq!(address.octets()[..], bytes[..16]);
        }
        None => assert!(!(internet && type_number == 28 && length == 16)),
    }
    if internet && type_number == 1 {
        assert_eq!(
            record_data_has_its_length(&record),
            record.ipv4_address().is_some()
        );
    } else if internet && type_number == 28 {
        assert_eq!(
            record_data_has_its_length(&record),
            record.ipv6_address().is_some()
        );
    } else {
        assert!(record_data_has_its_length(&record));
    }
}

/// Falsification: replayable `falsifications/proofs.a_query_asks_only_for_types_a_record_has.patch`
/// **`Query::with_record_type` refuses exactly the types no record has, and keeps every other.**
/// For every one of the 65536 type numbers, it refuses 0 and 65535 as reserved, 41 (`OPT`)
/// and 128 to 255 as a question or meta type, and builds a query for any other
/// type that carries the id and type it was given. The name moves through untouched, and the tests
/// check it; comparing two 256-byte names here would cost the solver minutes and prove nothing more.
#[kani::proof]
fn a_query_asks_only_for_types_a_record_has() {
    let number: u16 = kani::any();
    let id: u16 = kani::any();
    let expected = match number {
        0 | 0xffff => Some(RecordTypeError::Reserved),
        41 | 128..=255 => Some(RecordTypeError::QuestionOrMetaType),
        _ => None,
    };
    match Query::with_record_type(id, Name::root(), RecordType::from(number)) {
        Ok(query) => {
            assert!(expected.is_none(), "a type no record has was asked");
            assert_eq!(query.id, id);
            assert_eq!(u16::from(query.record_type), number);
        }
        Err(error) => assert_eq!(Some(error), expected, "the refusal named the wrong cause"),
    }
}

/// A header, then one question about the root: its one name byte, its type and its class.
const ROOT_REPLY: usize = HEADER_BYTES + 5;

/// Falsification: replayable `falsifications/proofs.a_verdict_needs_our_question_echoed.patch`
/// **A reply's truncation flag, response code and records count only once it echoes our question.**
/// For every id, flags and question count, and every type and class of one question about the root,
/// `accept` of a type A query for the root or for `a` returns [`ReplyError::Truncated`],
/// [`ReplyError::NoSuchName`], [`ReplyError::ServerError`] or [`ReplyError::NoRecord`] only when the
/// reply carries our id and exactly one question, ours; and when it does, the truncation flag decides
/// before the code. The same holds of every bare header, which echoes nothing. The name byte is fixed
/// and the answer section empty because the decoder has its own proof, and a symbolic name here
/// would cost the solver minutes.
#[kani::proof]
#[kani::unwind(6)]
fn a_verdict_needs_our_question_echoed() {
    let [id, flags, count, kind, class]: [[u8; 2]; 5] = kani::any();
    let reply: [u8; ROOT_REPLY] = [
        id[0], id[1], flags[0], flags[1], count[0], count[1], 0, 0, 0, 0, 0, 0, // the header
        0, // the root's name
        kind[0], kind[1], class[0], class[1],
    ];
    let root = Query::for_name(kani::any(), Name::root());
    let mut other = root;
    other.name.bytes[..2].copy_from_slice(&[1, b'a']);
    other.name.length_bytes = 3;

    kani::assert(
        !is_verdict(&root, &reply[..HEADER_BYTES]),
        "a verdict from a reply that echoes no question",
    );
    kani::assert(
        !is_verdict(&other, &reply),
        "a verdict from a reply that echoes another name",
    );
    // Read apart from the parser, from the bytes.
    let ours = id == root.id.to_be_bytes()
        && count == [0, 1]
        && kind == [0, 1]
        && class == [0, 1]
        && flags[0] & 0xf8 == 0x80;
    kani::assert(
        is_verdict(&root, &reply) == ours,
        "a verdict and our question echoed do not agree",
    );
    if ours && flags[0] & 0x02 != 0 {
        kani::assert(
            matches!(root.accept(&reply), Err(ReplyError::Truncated)),
            "truncation of our answer went unreported",
        );
    }
}

/// Whether `accept` reported what the server said, rather than refusing the reply as not ours.
fn is_verdict(query: &Query, reply: &[u8]) -> bool {
    match query.accept(reply) {
        Ok(_) | Err(ReplyError::ChainTooLong) => panic!("a reply with no record gave one"),
        Err(
            ReplyError::Truncated
            | ReplyError::NoSuchName
            | ReplyError::ServerError { .. }
            | ReplyError::NoRecord,
        ) => true,
        Err(
            ReplyError::Malformed(_)
            | ReplyError::NotAResponse
            | ReplyError::IdMismatch
            | ReplyError::QuestionMismatch,
        ) => false,
    }
}

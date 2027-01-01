//! Fuzz a stub resolver's reply checks with arbitrary bytes as the reply.
//!
//! A forged reply that panics the crate takes name resolution down, and one that slips a record
//! past `Query::accept` sends a client to the wrong host. Kani proves the name decoder, the header
//! codec, the TCP reassembly and the address decoders on small inputs; `accept` is too large for
//! the solver. The input is the raw reply, so the captures in `tests/fixtures` seed it unmodified,
//! and the query is built from the reply's own id, name and record type so a mutation reaches the
//! answer section whatever type it asks for.

//! # What is asserted, beyond "it returned"
//!
//! 1. **An accepted record is really there.** Each record `accept` returns is a class-`IN` record
//!    of the type asked for in the answer section, at the same place and with the same data, owned
//!    by the canonical name `accept` reports, which is ours or reached from ours by a canonical name
//!    there (never followed for a question about the canonical name record itself); a second,
//!    independent walk checks it. The answer is never empty, says truly how many records it holds,
//!    and each A or AAAA record in it decodes. Falsified on 2026-10-04: with `accept`'s owner check
//!    deleted, it fired within two minutes of the captures.
//! 2. **TCP framing does not change the bytes.** Framed and fed in pieces of one, three and all
//!    bytes, the reply comes back whole, a buffer one byte too small refuses it, and a buffer
//!    shorter than the two-byte length refuses the first `feed` with `Error::Overflow`.
//! 3. **The name decoder is total at every offset**, with its resume offset inside the message.
//! 4. **No verdict without our question.** `accept` gives an answer, or a refusal that reports what
//!    the server said (truncation, a response code, no record, a chain too long), only when the
//!    reply carries one question equal to ours. It holds for the query the reply echoes and for one
//!    with the same id and another name.
//! 5. **An accepted reply ends at its last record.** One more byte on an accepted reply gives
//!    `ReplyError::Malformed(Error::Trailing)` at that byte's offset.

#![no_main]

use domain_name_stub_resolver::{
    Class, Error, Header, Name, Query, Reader, Record, RecordType, ReplyError, TcpReply,
    canonical_name_target, decode_name,
};
use libfuzzer_sys::fuzz_target;

/// Every class-`IN` record of `record_type` in the answer section.
fn answers(reply: &[u8], record_type: RecordType) -> Vec<Record<'_>> {
    let mut found = Vec::new();
    let Ok(mut reader) = Reader::new(reply) else {
        return found;
    };
    let header = reader.header;
    for _ in 0..header.question_count {
        if reader.question().is_err() {
            return found;
        }
    }
    for _ in 0..header.answer_count {
        let Ok(r) = reader.record() else {
            return found;
        };
        if r.class == Class::INTERNET && r.record_type == record_type {
            found.push(r);
        }
    }
    found
}

/// Property 4, for one query.
fn no_verdict_without_our_question(query: &Query, reply: &[u8]) {
    match query.accept(reply) {
        Ok(_)
        | Err(
            ReplyError::Truncated
            | ReplyError::NoSuchName
            | ReplyError::ServerError { .. }
            | ReplyError::ChainTooLong
            | ReplyError::NoRecord,
        ) => {}
        Err(_) => return,
    }
    // Read from the bytes: one question, and after its name, the type and class asked for.
    assert_eq!(reply[4..6], [0, 1], "a verdict without one question");
    let (name, end) = decode_name(reply, 12).expect("a verdict without a question's name");
    assert!(name == *query.name(), "a verdict on another name");
    let mut asked = u16::from(query.record_type()).to_be_bytes().to_vec();
    asked.extend([0, 1]);
    assert_eq!(reply[end..end + 4], asked, "a verdict on another question");
}

fuzz_target!(|reply: &[u8]| {
    // Property 3, first, because everything else rests on it.
    for off in 0..=reply.len() {
        if let Ok((_, resume)) = decode_name(reply, off) {
            assert!(resume > off && resume <= reply.len());
        }
    }

    // The query this reply would answer if it were honest.
    let id = Header::parse(reply).map(|h| h.id).unwrap_or(0);
    let asked = Reader::new(reply)
        .and_then(|mut r| r.question())
        .ok()
        .and_then(|q| Query::with_record_type(id, q.name, q.record_type).ok())
        .unwrap_or_else(|| Query::new(id, "packages.zone.test").unwrap());

    no_verdict_without_our_question(&asked, reply);
    let unrelated = Query::new(id, "unrelated.zone.test").unwrap();
    no_verdict_without_our_question(&unrelated, reply);

    if let Ok(answer) = asked.accept(reply) {
        // Property 5. An accepted reply ends at its last record.
        let mut extended = reply.to_vec();
        extended.push(0);
        assert!(matches!(
            asked.accept(&extended),
            Err(ReplyError::Malformed(Error::Trailing { offset, .. })) if offset == reply.len()
        ));

        // Property 1.
        let record_type = asked.record_type();
        assert_eq!(answer.record_type(), record_type);
        let canonical = *answer.canonical();
        let present = answers(reply, record_type);
        let records = answer.records();
        let count = records.len();
        assert!(count > 0, "an empty answer");
        let mut yielded = 0;
        for record in records {
            yielded += 1;
            assert!(
                present.iter().any(|r| r.name == canonical
                    && r.data_offset == record.data_offset
                    && r.data == record.data),
                "a record that the answer section does not hold for the canonical name"
            );
            if record_type == RecordType::IPV4_ADDRESS {
                assert!(
                    record.ipv4_address().is_some(),
                    "an A record that does not decode"
                );
            }
            if record_type == RecordType::IPV6_ADDRESS {
                assert!(
                    record.ipv6_address().is_some(),
                    "an AAAA record that does not decode"
                );
            }
        }
        assert_eq!(yielded, count, "the answer miscounted its records");
        if record_type == RecordType::CANONICAL_NAME {
            assert!(
                canonical == *asked.name(),
                "a chain followed for a canonical name question"
            );
        } else if canonical != *asked.name() {
            let reached = answers(reply, RecordType::CANONICAL_NAME)
                .iter()
                .any(|r| r.name == *asked.name() && canonical_name_target(reply, r).is_ok());
            assert!(
                reached,
                "a canonical name our name has no canonical name record to"
            );
        }
        assert!(canonical.is_within(&Name::root()));
    }

    // Property 2. A reply longer than a TCP length can say is not a TCP reply at all.
    if reply.len() <= usize::from(u16::MAX) {
        let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(reply);
        for step in [1, 3, framed.len()] {
            let mut buffer = vec![0u8; framed.len()];
            let mut tcp = TcpReply::new(&mut buffer);
            let mut whole = false;
            for piece in framed.chunks(step) {
                whole = tcp.feed(piece).expect("a well-framed reply was refused");
            }
            assert!(whole);
            assert_eq!(tcp.message(), Some(reply));
        }
        let mut short = vec![0u8; framed.len() - 1];
        let mut tcp = TcpReply::new(&mut short);
        assert!(framed.chunks(3).any(|piece| tcp.feed(piece).is_err()));
        let mut one = [0u8; 1];
        let mut tcp = TcpReply::new(&mut one);
        assert!(matches!(tcp.feed(&[0]), Err(Error::Overflow)));
    }
});

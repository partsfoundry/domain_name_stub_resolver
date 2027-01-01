# Changelog

Dates are UTC. One section per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- Breaking: `Query::accept` refuses bytes after the last record with
  `ReplyError::Malformed(Error::Trailing)` at their offset. It reads the authority and additional
  records to find that end, so a record count that runs past the reply gives `ReplyError::Malformed`
  too.
- Breaking: `TcpReply::feed` returns `Error::Overflow` at the first call when its buffer cannot
  hold the two-byte length. A one-byte buffer gave `Ok(false)` first.

## 0.1.0

- First release. The logic of a Domain Name System (DNS) stub resolver, without sockets: build one
  question for any record type, check one reply against it, and get back the verified records. It
  is `no_std`, has no dependencies and no `unsafe`, and judges one reply at a time, with no socket,
  no retry, no timeout, no source of transaction ids, no Extension Mechanisms for DNS (`EDNS`) and
  no cache.
- `Query::new` and `Query::for_name` ask for type A; `Query::with_record_type` asks for any record
  type a record has and refuses 0, 41, 128 to 255 and 65535 with `RecordTypeError`.
  `Query::request` writes the question on the wire, and `Query::request_tcp` writes the same
  question after its two-byte length prefix.
- `Query::accept` checks a reply's transaction id, echoed question, canonical name chain, owner and
  response code. A reply must echo the question asked before its truncation flag or response code
  counts, and a format error or a truncated reply with no question gives
  `ReplyError::QuestionMismatch`. It reads only the header, the question and the answer section,
  and takes only class-`IN` records of the type asked for, owned by the end of the canonical name
  chain from the name asked for.
- `Answer` borrows the reply. `Answer::records` yields every matching record whole, `Record::data`
  is a record's raw data, and `Record::ipv4_address`, `Record::ipv6_address`,
  `Answer::ipv4_addresses` and `Answer::ipv6_addresses` decode and iterate A and AAAA addresses. A
  query for the canonical name record returns every one at the name asked for.
- `Name`, `Name::from_dotted` and `Name::root` parse and write names. `Reader`, `Record`, `Header`,
  `Question`, `HeaderFlags`, `RecordType`, `Class` and `ResponseCode` cover the wire format; the
  wire numbers are newtypes over their integers, with `From`, and `HeaderFlags` combines with `|`,
  `&`, `^`, `-` and `!`.
- `TcpReply` reassembles a reply from however many reads it arrives in, and the name decoder follows
  at most 127 compression pointers within one name. `Error` and `ReplyError` implement `Display` and
  `core::error::Error`, and each refusal with a position carries it as `offset`.
- Seven Kani harnesses prove the name decoder, header round trip, Transmission Control Protocol
  (TCP) reassembly, typed record decoders, dotted parse, record-type check and question-echo rule
  within named input bounds; each has a falsification patch. Tests read three captured replies, and
  a `fuzz/` target feeds `Query::accept` arbitrary bytes.
- `Name` is 256 bytes and `Copy`. `Answer` and `Result<Answer, ReplyError>` are 288 bytes on a
  64-bit target and 276 on a 32-bit one. These are this release's sizes, not a promise.

## BUGS

- The shared workflows fail a call pinned to an older template release, which guards the CI pin rather than this file; a change that matters to a user of the crate belongs in a release line here.

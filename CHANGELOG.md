# Changelog

Dates are UTC. One section per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.1.0-pre.5

- `Query::accept` requires a reply to echo the question asked before anything else it says counts.
  A reply with our id and no question gave `ReplyError::NoSuchName` or `ReplyError::ServerError` for
  its response code. A truncated reply gave `ReplyError::Truncated` before the check of its question.
  A caller ends the query on the first and asks again over the Transmission Control Protocol (TCP) on
  the second, so a forger who guessed only the id could cause either. Both now give
  `ReplyError::QuestionMismatch`, or `ReplyError::Malformed` for a question that does not parse. Over
  the User Datagram Protocol (UDP) a caller ignores either and keeps listening (`RFC 5452` section 9.1).
- `accept` refuses a format error (`FORMERR`) or a truncated reply with no question the same way. Some
  servers send one. Over UDP a caller that meets one waits until its own timeout. Over TCP no other
  reply follows, so a caller ends the query. `RFC 7766` section 7 matches the question only if the
  reply contains one, so the refusal over TCP is stricter than that text, on purpose.
- `ReplyError::Truncated` follows `ReplyError::QuestionMismatch` in the declaration, because the
  variants are in check order. No name changes. A seventh Kani harness,
  `a_verdict_needs_our_question_echoed`, and a fourth fuzz property check the order.
- The README, the crate documentation and the package description say that the crate judges one
  reply, and has no retries, timeouts, transaction ids, `EDNS` or cache.
- The README and the crate documentation give the size of `Answer` and of `Result<Answer, ReplyError>`
  on a 32-bit target, 276 bytes, beside the 288 of a 64-bit one. No size changes.

## 0.1.0-pre.4

- Breaking: `RecordTypeError::PseudoRecord` and `RecordTypeError::MetaType` are one variant,
  `RecordTypeError::QuestionOrMetaType`, for type 41 and for 128 to 255. `RFC 6895` section 3.1
  counts `OPT` among the Meta-TYPEs and `ANY`, `AXFR`, `IXFR`, `MAILA` and `MAILB` as `QTYPE`s. It
  assigns 128 to 255 to `Q` and Meta-TYPEs together. So `RFC 6895` draws no line between a pseudo-record
  and a meta type. The documentation finds the variant under `OPT`, `QTYPE`, `ANY` and
  `Meta-TYPE`. A caller that matched the old two names matches the one.

## 0.1.0-pre.3

- Breaking: a query may ask for any record type, and `Query::accept` returns the verified records of
  that type. `Query::with_record_type` builds one for a `RecordType`, and
  `Query::record_type` reads it back; `Query::new` and `Query::for_name` still ask for
  type A. The reply passes the same checks whatever the type: the question echo must carry the type
  asked for, and `accept` takes only class-`IN` records of exactly that type, owned by the end of the
  canonical name chain from our name. A query for the canonical name type itself follows no chain.
- Breaking: `Answer` borrows the reply, as `Answer<'a>`, rather than copying addresses out of it.
  `Answer::records` walks the answer section again and yields every matching record
  whole through `Records`, an exact-size iterator. An answer then has a fixed size
  and no bound on how many records it holds or how long their data is, where a copy would need a
  cap on both. `Answer::record_type` names the type.
- Breaking: `MAXIMUM_IPV4_ADDRESSES` is gone, since `accept` drops no record. `Answer::ipv4_addresses`
  returns an iterator rather than a slice, beside the new `Answer::ipv6_addresses`.
- `Record::ipv4_address` and `Record::ipv6_address` decode an A or AAAA record;
  each is `Some` exactly for a class-`IN` record of its type and length. A fifth Kani harness
  proves it. A minor release can add later decoders. `Query::accept` refuses a reply whose
  answer section holds a class-`IN` AAAA record of other than sixteen bytes, as it did an A record
  of other than four.
- `Query::with_record_type` returns `Result<Query, RecordTypeError>` and refuses a type that no
  record has, before anything is built or sent: 0 and 65535 (`RecordTypeError::Reserved`), 41, the
  `OPT` pseudo-record (`RecordTypeError::PseudoRecord`), and 128 to 255, the question-only and meta
  types such as `ANY` (`RecordTypeError::MetaType`). A query for one of them could never pass
  `Query::accept`, so the refusal replaces the bug that said so. A sixth Kani harness proves the
  check over every type number.
- `RecordType::IPV6_ADDRESS` names type 28, AAAA, and `Debug` prints it by name.
- Breaking: `ReplyError::NoIpv4Address` becomes `ReplyError::NoRecord`: the reply
  gives the name no record of the type asked for, the answer `RFC 2308` calls `NODATA`, and the
  documentation finds it under that alias.
- `Answer` shrinks from 296 bytes to 288, and `Result<Answer, ReplyError>` from 304 to 288. These are this
  release's sizes, not a promise.
- The package and repository now go by `domain_name_stub_resolver`, not `domain_name_system`, since the
  crate is the logic of a stub resolver and not the whole Domain Name System. This is a rename. A dependent changes the name
  in its manifest and in its `use` paths; the crate's items are otherwise as listed above.

## 0.1.0-pre.2

- Breaking: the error types follow the shared error convention for the library crates. Each `Error` refusal that has a position carries
  it as `offset`, a byte offset into the message, the dotted text or the Transmission Control
  Protocol (TCP) stream; `Overflow` alone has none. Each variant with a field is `#[non_exhaustive]`, so a caller matches it with
  `{ .. }`. `BadLabel` keeps its one cause, a reserved tag on the wire, and the new `EmptyLabel`
  takes the other, an empty label in dotted text. `ReplyError::ServerError` names its field
  `response_code`, and it too is `#[non_exhaustive]`. `Display` names the offset. Every fallible
  public function has an `# Errors` section listing what it returns. `Error` grows from one byte
  to sixteen, and `Result<Answer, ReplyError>` from 300 bytes to 304.

- Breaking: `Reject` takes the name `ReplyError`, approved by the maintainer, so that the error types' names end
  in `Error` as that convention asks. It stays exhaustive.

- `MAXIMUM_IPV4_ADDRESSES` stays public at 8, and its documentation now calls it a floor that a
  minor release may raise, so no caller may treat it as exact.

- Breaking: the wire numbers are newtypes over the number, as point 4 of this crate's pre-release review ruled.
  `RecordType` and `Class` wrap a `u16`, `HeaderFlags` the header's sixteen flag bits, and
  `ResponseCode` a `u8`. `record_type::IPV4_ADDRESS` and `record_type::CANONICAL_NAME` become
  `RecordType::IPV4_ADDRESS` and `RecordType::CANONICAL_NAME`, `CLASS_IN` becomes
  `Class::INTERNET`, the `FLAG_` constants and the two masks become `HeaderFlags::RESPONSE`,
  `HeaderFlags::TRUNCATED`, `HeaderFlags::RECURSION_DESIRED`, `HeaderFlags::OPERATION_CODE_MASK`
  and `HeaderFlags::RESPONSE_CODE_MASK`, and `RESPONSE_CODE_NAME_ERROR` becomes
  `ResponseCode::NAME_ERROR` beside a new `ResponseCode::NO_ERROR`. Each converts to and from its
  integer with `From`, so a code this crate has no name for passes through unchanged, and `Debug`
  prints a known code by its name. `HeaderFlags` combines with `|`, `&`, `^`, `-` and `!` and
  tests with `contains` and `intersects`, the shape of the API Guidelines' `C-BITFLAG`, without a
  dependency. `Header::flags`, `Question` and `Record`'s `record_type` and `class`,
  `Header::response_code` and `ReplyError::ServerError` carry them.

- Breaking: `Question` and `Record` are `#[non_exhaustive]`. Their fields stay public to read, and
  another crate no longer builds one with a struct literal or matches one without `..`, so a later
  release can add a field. `Header` stays fully public, because a caller builds one to write.

- `decode_name` follows at most `MAXIMUM_COMPRESSION_POINTERS` (127) compression pointers within
  one name and refuses a longer chain with the new `Error::TooManyCompressionPointers`. The maintainer approved both names. Before, a reply of the largest size
  a Transmission Control Protocol (TCP) frame can carry could make `Query::accept` spend about a
  second of processor time. That reply held a long chain of pointers and thousands of records that
  point into it. Now the first such name ends the read.

- Breaking: `Answer::ipv4_addresses` returns `&[core::net::Ipv4Addr]` rather than `&[[u8; 4]]`, so
  an address goes to a socket, or compares with one from another crate, as it stands.
  `Ipv4Addr::octets` gives the four bytes back.
- `Error` and `ReplyError` implement `Display` and `core::error::Error`, and `ReplyError::Malformed` gives
  its `Error` as the source, so a refusal prints for a log and `?` carries it into a boxed error.
- `Name` implements `Hash`, folding ASCII case as its equality does, so a name can key a cache.
- `Reader` and `TcpReply` implement `Debug`, printing positions and lengths rather than bytes, and
  `Question`, `Record` and `Query` implement `PartialEq` and `Eq`.
- The README's example compiles (it called a `ttl` method that does not exist) and runs as a
  doctest, the crate page carries an example of its own, and six more functions carry one.
- The package carries the source, the tests, the falsification patches, the README, this file and
  the licenses, and no longer the repository's workflows, hooks and settings. The manifest names
  its documentation.

## 0.1.0-pre.1

- First version.

## BUGS

- The shared workflows fail a call pinned to an older template release, which guards the CI pin rather than this file; a change that matters to a user of the crate belongs in a release line here.

# Changelog

Dates are UTC. One section per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.1.0-pre.3

- Breaking: `ReplyError::NoIpv4Address` takes the ratified name `ReplyError::NoAddress`, and its
  documentation and `Display` text name an address of the type asked for rather than an IPv4
  address. A later minor release can then add a query for Internet Protocol version 6 (IPv6)
  addresses without a new refusal or a rename.
- The documentation promises only what stays true once a query of another record type exists:
  `Answer::ipv4_addresses` is never empty for an answer to a query for IPv4 addresses,
  `ReplyError::QuestionMismatch` and `Query::request` name the record type asked for rather than
  type A, `RecordType`'s `Debug` may print a newly named type by its constant, and the sizes the
  crate page and the README give for `Answer` are this release's, not a promise.

## 0.1.0-pre.2

- Breaking: the error types follow decision 0329. Each `Error` refusal that has a position carries
  it as `offset`, a byte offset into the message, the dotted text or the Transmission Control
  Protocol (TCP) stream; `Overflow` alone has none. Each variant with a field is `#[non_exhaustive]`, so a caller matches it with
  `{ .. }`. `BadLabel` keeps its one cause, a reserved tag on the wire, and the new `EmptyLabel`
  takes the other, an empty label in dotted text. `ReplyError::ServerError` names its field
  `response_code`, and it too is `#[non_exhaustive]`. `Display` names the offset. Every fallible
  public function has an `# Errors` section listing what it returns. `Error` grows from one byte
  to sixteen, and `Result<Answer, ReplyError>` from 300 bytes to 304.

- Breaking: `Reject` takes the ratified name `ReplyError`, so that the error types' names end
  in `Error` as decision 0329 asks. It stays exhaustive.

- `MAXIMUM_IPV4_ADDRESSES` stays public at 8, and its documentation now calls it a floor that a
  minor release may raise, so no caller may treat it as exact.

- Breaking: the wire numbers are newtypes over the number, as door 4 of the release review ruled.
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
  one name and refuses a longer chain with the new `Error::TooManyCompressionPointers`. Both names
  are ratified. Before, a reply of the largest size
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

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.

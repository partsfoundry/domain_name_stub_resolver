# domain_name_stub_resolver

[![check](https://github.com/partsfoundry/domain_name_stub_resolver/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/domain_name_stub_resolver/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/domain_name_stub_resolver/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/domain_name_stub_resolver/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/domain_name_stub_resolver#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](https://github.com/partsfoundry/domain_name_stub_resolver/blob/main/Cargo.toml)

The logic of a Domain Name System (DNS) stub resolver (`RFC 1123` section 6.1.3.1), without sockets: build one question for any
record type, check one reply against it, and get back the verified records. `RFC 1035` defines the wire format, and `RFC 7766`
defines its use over the Transmission Control Protocol (TCP). Each record's data comes raw, and two decoders read the Internet
Protocol version 4 (IPv4) and version 6 (IPv6) addresses of A and AAAA records. `no_std`, no dependencies, no `unsafe`. It judges
one reply at a time. It has no socket, no retry, no timeout, no source of transaction ids, no Extension Mechanisms for DNS
(`EDNS`) and no cache. Sending the bytes, waiting, asking again, choosing an unguessable id, and which names a client may ask
about are the caller's business.

Every byte parsed here came from a server the caller may not trust, so the parser is total on any
input. `Query::accept` believes as little as it can. It takes only the records of the type asked for, owned by the end of
the canonical name (CNAME) chain that starts at the name asked for, so a reply about `example.com` cannot plant an
address for another name. It reads nothing from the authority and additional sections. `ReplyError`
lists its nine refusals in the order the checks run. A reply must echo the question asked (one question, its name, type and
class) before its truncation flag or its response code counts (`RFC 5452` section 9.1). Some servers answer a query they cannot
parse with a format error (`FORMERR`) and no question. `accept` refuses that as `ReplyError::QuestionMismatch` too, and a truncated reply with no question, because
nothing in either but the id ties it to the query. Over the User Datagram Protocol (UDP) a caller ignores the refusal and
listens until its own timeout. Over TCP it ends the query. `RFC 7766` section 7 asks a client to match the question only if the
reply contains one, so `accept` is stricter than that text over TCP, on purpose.

## EXAMPLES

`cargo test` runs this example, because the crate includes this file as a doctest.

```rust
use core::net::Ipv4Addr;

use domain_name_stub_resolver::{Query, ReplyError};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let query = Query::new(0x4e1f, "packages.example.test")?;
    let mut request = [0u8; 512];
    let n = query.request(&mut request)?;
    assert_eq!(&request[..2], &[0x4e, 0x1f]); // our transaction id

    // The reply: our header with QR and RA set, our question back, then one A record.
    let mut reply = request[..n].to_vec();
    reply[2] |= 0x80; // QR: a response
    reply[3] |= 0x80; // RA
    reply[7] = 1; // ANCOUNT = 1
    reply.extend_from_slice(&[0xc0, 0x0c]); // owner: a pointer to the question's name
    reply.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
    reply.extend_from_slice(&300u32.to_be_bytes()); // TTL
    reply.extend_from_slice(&[0, 4, 10, 0, 2, 9]); // RDLENGTH 4, then the address

    let answer = query.accept(&reply)?;
    assert!(answer.ipv4_addresses().eq([Ipv4Addr::new(10, 0, 2, 9)]));
    assert_eq!(answer.ttl_seconds(), 300);

    // The same bytes under somebody else's transaction id are not an answer to us.
    reply[1] ^= 1;
    assert_eq!(query.accept(&reply), Err(ReplyError::IdMismatch));
    Ok(())
}
```

`Query::new` asks for type A. `Query::with_record_type` asks for another type, such as
`RecordType::IPV6_ADDRESS` (AAAA), and `Query::accept` checks its reply the same way. It refuses,
with a `RecordTypeError`, a type that no record has: 0 and 65535 (`Reserved`), and 41 (`OPT`) and 128
to 255, such as `ANY` (`QuestionOrMetaType`). The answer
borrows the reply rather than copying from it: `Answer::records` walks the reply's answer section
again and yields every matching record whole, so an answer has a fixed size and no bound on how many
records it holds. `Record::data` is a record's raw data, `Record::ipv4_address` and
`Record::ipv6_address` decode the two address types, and `Answer::ipv4_addresses` and
`Answer::ipv6_addresses` run them over every record.

`Name::from_dotted` takes `""` and `"."` as the root, the name with no labels, and `Name::root()` returns the same.

The crate's `Result<T>` is `core::result::Result<T, Error>`. A glob import (`use domain_name_stub_resolver::*;`) brings it in
and hides the standard `Result<T, E>`, so write `core::result::Result<T, E>` there, or import the names you use.

A program that builds a reply by hand writes a compression pointer as two bytes: `0xc0 | (offset >> 8)`, then
`offset & 0xff`. The offset counts from the first byte of the message (over TCP, the message without its two-byte length), and
must be below 0x4000. A pointer must point before the start of the name that holds it, and each further pointer in that name must point before the last one. The crate refuses a pointer that does not. The question's name starts at
`HEADER_BYTES`, 12, so a pointer to it is `0xc0, 0x0c`, as in the example above. The crate has no helper that computes an
offset for you: a name you write after the question starts at 12 plus the bytes already written, and `Name::as_bytes().len()` gives the
bytes a name takes in wire form. For a reply you received, `Record::data_offset` is where a record's data starts.

Over TCP, `Query::request_tcp` writes the two-byte length prefix and `TcpReply` collects a reply from
however many reads it arrives in. Size its buffer for the largest reply you accept, up to
`MAXIMUM_TCP_MESSAGE_BYTES` plus 2. A buffer no larger than `MAXIMUM_UDP_MESSAGE_BYTES` (the UDP limit) cannot hold
the reply that a truncated UDP reply asks for.

## What is proven

Seven Kani harnesses in `src/proofs.rs` prove seven things:

- `the_name_decoder_is_total_and_in_bounds`: on any bytes and any start offset, the name decoder
  stays inside the message and terminates.
- `the_header_round_trips_on_every_value`: a header written and parsed again is the header.
- `tcp_reassembly_is_total_and_honest`: `TcpReply` is total on any split of its input and refuses a
  reply longer than it announced.
- `the_typed_decoders_take_exactly_their_records`: `Record::ipv4_address` and
  `Record::ipv6_address` give `Some` for exactly the class-`IN` records of their type and length, and
  agree with the length check `Query::accept` runs.
- `the_dotted_parse_accepts_exactly_names`: `Name::from_dotted_bytes` never panics and accepts exactly
  the texts that are names.
- `a_query_asks_only_for_types_a_record_has`: `Query::with_record_type` refuses exactly types 0,
  41, 128 to 255 and 65535, and keeps the id and type of every other.
- `a_verdict_needs_our_question_echoed`: it takes every reply about the root with no records, whatever its
  id, flags, question count, type and class, and every bare header. `Query::accept` reports truncation, a response code
  or a missing record exactly when the reply echoes the question asked.

Run them with `cargo kani`, or one with `--harness <name>`. The seven take about ten minutes together on a desktop, most of it in the dotted parse, which alone takes about seven minutes (401 seconds in one run, 445 in
another). The name
decoder takes about a minute and a half, and the others take under a minute each. Each harness has a
falsification patch, `falsifications/proofs.<harness>.patch`, that applies a defect the harness is there to catch. Apply
one in a git checkout with no changes of its own and the harness must fail:

```sh
git apply falsifications/proofs.the_header_round_trips_on_every_value.patch
cargo kani --harness the_header_round_trips_on_every_value    # prints VERIFICATION:- FAILED
git checkout -- src
```

## Building and testing

```sh
cargo test
rustup target add x86_64-unknown-none aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none   # also aarch64-unknown-none-softfloat, riscv64imac-unknown-none-elf
```

The proofs need Kani, which `rustup` does not install. Run `cargo install --locked
kani-verifier --version 0.68.0`, then `cargo kani setup`. The setup step downloads a model checker, so it needs
network access and fetches a pinned nightly toolchain. A passing run still prints two warnings, an unstable feature and
unsupported constructs, and many `Description:` lines, some of them `UNREACHABLE`. The line that matters is `VERIFICATION:- SUCCESSFUL`. CI uses version 0.68.0, and another version may verify differently.

The tests in `tests/replies.rs` read three real replies captured from a recursive server. Their
capture command is in `tests/fixtures/README.md`. The crate's own `fuzz/` directory holds a target
that feeds `Query::accept` arbitrary bytes. It needs `cargo-fuzz` and a nightly toolchain. The scratch directory comes first, so that what a run
finds does not land among the committed inputs. It lives under `target/`, which git ignores, so it stays inside the clone and leaves the
tree clean:

```sh
cargo install --locked cargo-fuzz
rustup toolchain install nightly
work=target/fuzz-work
mkdir -p "$work"
cargo +nightly fuzz run domain_name_stub_resolver_reply "$work" fuzz/corpus/domain_name_stub_resolver_reply -- -max_total_time=60
```

## Sizes

`Name` is 256 bytes and `Copy`, and `Reader::record` returns a `Record` by value. So `Query::accept` copies
a name once per record on each of its three passes over the answer section, and `Answer::records`
once per record on its own. On a 64-bit target `Answer` is 288 bytes, and so is
`Result<Answer, ReplyError>`; on a 32-bit target both are 276 bytes. A caller on a small stack should
count them beside its 514-byte buffer. These are this release's sizes, not a promise: a minor release
may change them.

## BUGS

- No `EDNS` version 0, so UDP replies stop at `MAXIMUM_UDP_MESSAGE_BYTES` and a larger answer costs a TCP
  retry.
- No DNS Security Extensions (DNSSEC): an on-path attacker can forge the reply, transaction id and all. No "0x20" case
  randomization.
- Labels hold only letters, digits, `-` and `_` (`Name::from_dotted`): no escape syntax.

## Minimum Rust version

Rust 1.88, the floor that `as_chunks_mut` sets. To check it, run `rustup toolchain install 1.88` and
`cargo +1.88 build --lib`, which succeeds, and `cargo +1.87 build --lib` refuses with a message naming 1.88.

## License

Licensed under either of MIT (LICENSE-MIT) or Apache-2.0 (LICENSE-APACHE), at your option.

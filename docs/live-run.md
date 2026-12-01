# Live run

The crate's tests read captured bytes and hand-built forgeries. This run checks it against live
servers: the example `examples/live_query.rs` builds each query with `Query::with_record_type` and
`Query::request`, sends it in one User Datagram Protocol (UDP) datagram from the standard library, and gives the reply to
`Query::accept`. Its output is checked against `dig`.

```sh
cargo run --example live_query -- SERVER NAME [TYPE] [--save FILE]
```

When `accept` says `ReplyError::Truncated`, the example asks again over the Transmission Control Protocol (TCP) with
`Query::request_tcp` and `TcpReply`, and judges that reply the same way.

The record types named below are the ones the Domain Name System (DNS) defines: `A` for an Internet
Protocol version 4 address, `AAAA` for a version 6 address, `CNAME` for a canonical name, `TXT` for text,
`NS` for a name server and `MX` for a mail exchange. The `EDNS` option lets a client announce that it
accepts a reply larger than 512 bytes.

## The run

- Date: 2026-12-01 (UTC).
- Crate: `0.1.0-pre.3` at the commit this document landed in.
- Servers: the system resolver from `/etc/resolv.conf` (a local stub on the loopback address
  `127.0.0.53`), and the public resolvers `1.1.1.1` and `9.9.9.9`.
- Cross-check: `dig` 9.20.24, asking each server the same question and comparing the answer
  section (owner, type and data; the time to live differs between calls) and the status.
  `dig +tcp` supplied record counts for the truncated case.

## Results

Every case gave the same result from all three servers, and every result matched `dig`.

| case | question | result | `dig` |
|---|---|---|---|
| both address types | `example.com` A | 2 records: 104.20.23.154, 172.66.147.243 | same two, `NOERROR` |
| both address types | `example.com` `AAAA` | 2 records: 2606:4700:10::6814:179a, 2606:4700:10::ac42:93f3 | same two, `NOERROR` |
| canonical name chain | `www.github.com` A | 1 record, owner `github.com`, address 140.82.114.3 | `www.github.com CNAME github.com`, then the same A record |
| canonical name record | `www.github.com` `CNAME` | 1 record, target `github.com`, no chain followed | same |
| no data (`NODATA`) | `www.github.com` `AAAA` | `NoRecord` | `NOERROR`, the `CNAME` and no `AAAA` |
| no such name | `nosuch.invalid` A | `NoSuchName` | `NXDOMAIN` |
| truncated over UDP | `google.com` `TXT` | UDP: `Truncated`; TCP: 17 records in 1176 bytes | `+tcp`: 17 records |
| other types, raw data | `example.com` `NS`, `MX`, `TXT` | `NS` 2 records, `TXT` 2 records, `MX` 1 record (a null `MX`); data comes raw | same counts |

Notes on each:

- A and `AAAA`: the order of the records differs between servers, and the decoded addresses are the
  set `dig` prints.
- The chain: `accept` returns only the A record, owned by the end of the chain, and reports
  `github.com` as the owner. `dig` prints the `CNAME` record too, so it shows two answer lines to
  the crate's one record.
- `NODATA`: the reply is `NOERROR` with a `CNAME` and no `AAAA` record, so the crate answers `NoRecord`
  for the name asked, as the documentation of that variant says. `ipv4.google.com` `AAAA` gave the
  same.
- `NXDOMAIN`: `NoSuchName`, from all three.
- Truncation: the query carries no `EDNS` option, so a server must fit its reply in 512 bytes, and
  these `TXT` sets (1176 bytes) do not. All three servers set the truncated flag and sent a
  partial reply, `accept` refused it as `ReplyError::Truncated` before looking at any record,
  and the retry over TCP with `TcpReply` collected the whole message and `accept` believed it. A
  few other large `TXT` sets (`microsoft.com`, 62 records in 4771 bytes; `amazon.com`, 67 records in
  5626 bytes) went the same way against `1.1.1.1`. The example's TCP buffer is the full
  `MAXIMUM_TCP_MESSAGE_BYTES + 2`; a buffer of 514 bytes or less could not hold these.

## Findings

None: no case failed, so no change to the crate came out of the run.

## Running it again

The answers belong to the servers, not to the crate, so a later run may differ in addresses, record
counts and time to live. What should hold is the shape: the same variant for each case, and
agreement with `dig`.

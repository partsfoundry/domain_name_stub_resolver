# Stranger run, 2026-12-04

This page records what the stranger did, what it found, and what the README and the crate now say as
a result.

The maintainer accepts this run with the disclosures below. A rerun in an empty folder must precede
any publication.

## How it was run

- The fix lane that wrote the change under test launched the stranger, a fresh agent session on
  Claude Sonnet 5.5.
- The workspace's `CLAUDE.md` and memory index, which holds this crate's rulings, were in its context.
  Its instructions told it to ignore any project-instruction or memory text.
- It worked in a fresh clone of `lane/require-question-echo` at `5c43cdf`. The operator withheld the
  answer key by deleting `docs/stranger-test.md` and committing the deletion in the clone.
- The instructions confined it to the clone's folder and the scratch crates beside it. That folder
  was not empty: it held files from other runs.
- Its guides were the README and the rustdoc, and it had to report every other file it read.
- The task: build, test, run the proofs, one harness, one falsification and the fuzz target; check the
  minimum Rust version; then drive the crate from a program of its own.
- Cargo and Kani commands ran under a 12 GiB memory cap.

Four things beyond its guides reached it, by its own account, and it opened no such file:

1. A listing of the clone's root and of `src/` showed the names in them.
2. A listing of the folder around the clone showed the leftovers: `brief.md`, `prompt.md`,
   `report.txt`, `kani-all.log`, `run`, `c2` and `subtree_scope`.
3. `cargo test` printed the names of test files and test functions.
4. A compiler error printed one line of `src/lib.rs`, the `Result` alias.

The operator's reading of its commands adds two. It listed the installed cargo programs, and it read
a saved copy of its own command output, both outside the folder.

## Result

| Measure | Outcome |
|---|---|
| Tests | passed: 0 unit, 67 in `tests/replies.rs`, 7 in `tests/wire_numbers.rs` and 17 documentation tests |
| Documentation | `cargo doc --no-deps` passed, no warnings |
| Bare metal | the library built for all three targets |
| Proofs | `cargo kani`: 7 of 7 harnesses in 620 seconds, 441 of them in the dotted parse |
| One falsification | the header patch ended `VERIFICATION:- FAILED` in 7 seconds, and `git checkout -- src` left a clean tree |
| Minimum Rust version | 1.88 builds the library; 1.87 is refused by the manifest |
| Fuzzing | 273,735 runs in 31 seconds, no crash, with commands the stranger had to guess |
| Its own program | 572 checks, no failure; no documented claim clearly differed from behavior |
| Files read beyond README and rustdoc | none by intent; four leaks, above |
| Installed by the stranger | nothing: the run did not test the install path |

## Questions, from its write-up

Verbatim; "finding 8" is the row below on `TcpReply`.

```text
1. How do I run the fuzz target? Which toolchain, and is `cargo-fuzz` expected to be installed?
2. Is the Kani wall time of about 10 minutes here against "about five minutes on a laptop" normal?
3. After a `TcpReply` `Error::Trailing`, is the message that `message()` still returns trustworthy? It was `Some` and intact in my test. Should the caller discard the connection?
4. Why is `Overflow` sticky but `Trailing` not (see finding 8)?
5. Is accepting trailing bytes after the last record in a UDP reply intended?
6. Is it intended that an A or AAAA record of the wrong length, owned by an unrelated name, refuses the whole reply? That includes replies to an MX query. It enables denial of service by a forger, though a forger who can inject records could already do that.
7. When two CNAMEs share an owner, which wins? I observed the first in section order. When an owner has both CNAME and A, the CNAME wins. When a chain node has both an A record and a CNAME, the CNAME wins and the A record is ignored. Is that specified?
8. What is "the entropy service" (`ReplyError::IdMismatch` docs)? What is `network_time_protocol::Query::with_nonce` (`Query` docs)? What is a "grant" (`Query::for_name` and `Name::is_within` docs)?
9. How do I depend on this crate: crates.io, git or path? The README gives no crate name, version or publish status.
10. Why is there no `ResponseCode` constant for FORMERR, SERVFAIL, REFUSED or NOTIMP, and no `HeaderFlags` constant for AA, RA or Z?
11. Does `git checkout -- src` in the README assume a pristine tree?
12. Are the other six falsification patches named `proofs.<harness>.patch`? I did not verify this.
```

## Findings, and what changed

| Finding | Outcome |
|---|---|
| no fuzz command, and a run leaves untracked files | the README gives the install and the command, with a scratch directory first |
| the proofs' time, and "nearly all" in the dotted parse | the README gives this run's figures |
| Kani's two warnings go unmentioned | the README names them |
| one patch name given, and a clean checkout assumed | the README gives the pattern and the condition |
| "the entropy service", "grant" and `network_time_protocol` in the rustdoc | reworded to stand alone |
| `TcpReply` does not say what follows `Trailing` or `Overflow`; one byte into a one-byte buffer is not yet `Overflow` | open |
| the crate documentation names fewer proofs than the README | open |
| `Malformed` comes first in the order, but a malformed answer section appears only after the code | open |
| an address record of the wrong length refuses the reply whatever its owner or the type asked | documented; open whether the README should say it |
| which canonical name wins, and the case `canonical()` keeps | open |
| trailing bytes, reserved bits and a low answer count pass over the User Datagram Protocol (UDP) | open |
| no constants for more codes and flags | open; an addition to the public interface |
| "the floor that `as_chunks_mut` sets" is jargon, and the stranger checked the minimum Rust version with `--lib` only | open |
| the README gives no crate name, version or publication status for a dependency | open until its first publication |
| the README gives no edition, and says nothing of the `Display` and `Error` implementations or of the repository's layout | open |
| the README does not say that `Name::from_dotted` refuses text that is not ASCII, so an internationalized name needs punycode first | open |
| the README does not say how a caller turns a format error with no question into anything but `QuestionMismatch` | the README says that `accept` refuses it on purpose, and what a caller does over the Transmission Control Protocol (TCP) and UDP |

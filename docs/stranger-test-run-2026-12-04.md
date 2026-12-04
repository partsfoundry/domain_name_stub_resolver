# Stranger run, 2026-12-04

This page records what the stranger did, what it found, and what the README and the crate now say as
a result.

## How it was run

- A fresh agent session. Its instructions told it to ignore any project-instruction or memory text in
  its context.
- It worked in a fresh clone of `lane/require-question-echo` at `5c43cdf`. The operator withheld the
  answer key by deleting `docs/stranger-test.md` and committing the deletion in the clone.
- The instructions confined it to the clone's folder and the scratch crates beside it. That folder
  held files from other runs; the stranger saw their names and reports that it opened none.
- Its guides were the README and the rustdoc, and it had to report every other file it read.
- The task: build, test, run the proofs, one harness, one falsification and the fuzz target; check the
  minimum Rust version; then drive the crate from a program of its own.
- Cargo and Kani commands ran under a 12 GiB memory cap.

## Result

| Measure | Outcome |
|---|---|
| Tests | passed: 67 unit, 7 integration and 17 documentation tests |
| Documentation | `cargo doc --no-deps` passed, no warnings |
| Bare metal | the library built for all three targets |
| Proofs | `cargo kani`: 7 of 7 harnesses in 620 seconds, 441 of them in the dotted parse |
| One falsification | the header patch ended `VERIFICATION:- FAILED` in 7 seconds, and `git checkout -- src` left a clean tree |
| Minimum Rust version | 1.88 builds the library; 1.87 is refused by the manifest |
| Fuzzing | 273,735 runs in 31 seconds, no crash, with commands the stranger had to guess |
| Its own program | 572 checks, no failure; no documented claim clearly differed from behavior |
| Files read beyond README and rustdoc | none by intent; a compiler error showed one line of `src/lib.rs` |
| Installed by the stranger | nothing: the run did not test the install path |

## Questions, from its write-up

1. How is the fuzz target run, and on which toolchain?
2. Is ten minutes of Kani normal against the README's five?
3. After `Error::Trailing`, may a caller trust `TcpReply::message`, and why does `Overflow` persist?
4. Does `accept` intend to take bytes after the last record of a User Datagram Protocol (UDP) reply?
5. Should an address record of the wrong length under another name refuse the whole reply?
6. Which wins, of two canonical names with one owner, or a canonical name beside an address?
7. What are "the entropy service", a "grant" and `network_time_protocol`?
8. How does a program depend on the crate: crates.io, git or path?
9. Why are there no constants for `FORMERR`, `SERVFAIL`, `REFUSED` and the remaining header flags?
10. Are the other patches named `proofs.<harness>.patch`?

## Findings, and what changed

| Finding | Outcome |
|---|---|
| no fuzz command, and a run leaves untracked files | the README gives the command; `fuzz/.gitignore` covers the corpus |
| the proofs' time, and "nearly all" in the dotted parse | the README gives this run's figures |
| Kani's two warnings go unmentioned | the README names them |
| one patch name given, and a clean checkout assumed | the README gives the pattern and the condition |
| "the entropy service", "grant" and `network_time_protocol` in the rustdoc | reworded to stand alone |
| `TcpReply` does not say what follows `Trailing` or `Overflow`; one byte into a one-byte buffer is not yet `Overflow` | open |
| the crate documentation names fewer proofs than the README | open |
| `Malformed` comes first in the order, but a malformed answer section appears only after the code | open |
| an address record of the wrong length refuses the reply whatever its owner or the type asked | documented; open whether the README should say it |
| which canonical name wins, and the case `canonical()` keeps | open |
| trailing bytes, reserved bits and a low answer count pass over UDP | open |
| no constants for more codes and flags | open; an addition to the public interface |
| no line on how to depend on the crate | open until its first publication |

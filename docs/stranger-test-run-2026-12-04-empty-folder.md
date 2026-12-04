# Stranger run on main, 2026-12-04

This page records a second run of the stranger test on 2026-12-04, made on `main` at `703d33e` in a
folder that held nothing but one clone. It follows the earlier run of the same day, which was made in
a folder that held leftovers, and answers that page's call for a rerun in an empty folder.

## How it was run

- The stranger was a fresh agent session on Claude Sonnet 5.5, launched by the operator. Its
  instructions told it to ignore any project-instruction or memory text its environment gave it.
- Its working folder held one fresh clone of `main` and nothing else. The operator withheld the
  answer key by deleting `docs/stranger-test.md` and the earlier run's page in the clone and
  committing the deletion, which is why the clone reported itself one commit ahead of `origin/main`.
- Its guides were the README and the rustdoc. It had to report every other file it read and
  everything else that reached it.
- Cargo and Kani commands ran under a 12 GiB memory cap.
- The task, in order: build and test; build the documentation; build for the bare-metal targets;
  run the proofs and one harness; run and revert one falsification patch; check the minimum Rust
  version; run the fuzz target; then drive the crate from a program of its own.

Five things beyond its guides reached it, by its own account, and it opened no such file:

1. A listing of `falsifications/` showed the seven patch names.
2. A compiler error printed one line of `src/lib.rs`, the `Result` alias.
3. `rustup toolchain list` printed every toolchain on the machine.
4. `git status` printed the one-commit-ahead line, the operator's deletion.
5. `cargo test` printed the names of test files and test functions.

## Result

| Measure | Outcome |
|---|---|
| Tests | passed: 67 and 7 integration tests and 17 documentation tests |
| Documentation | `cargo doc --no-deps` passed |
| Bare metal | the library built for all three targets the README names |
| Proofs | `cargo kani`: 7 of 7 harnesses in 10 minutes 6 seconds, 444.6 seconds of it in the dotted parse |
| One harness | `the_header_round_trips_on_every_value` passed in 7 seconds |
| One falsification | the patch ended FAILED, and `git checkout -- src` left a clean tree |
| Minimum Rust version | 1.88 builds the library; 1.87 is refused by the manifest |
| Fuzzing | 575,448 runs in 60 seconds, no crash, tree clean afterwards |
| Its own program | no documented claim differed from behavior |
| Files read beyond README and rustdoc | none |
| Installed by the stranger | nothing: every tool and target was already present, so the install path was not tested |

## Questions, from its write-up

Verbatim in substance; each is a defect against the README or the rustdoc.

```text
1. The README says the proofs take "about ten minutes together on a desktop, seven of them in the dotted parse". What does "seven of them in the dotted parse" mean? I measured the dotted parse at about 7.4 minutes. Is it seven minutes?
2. The rustdoc front page says Kani proves the name decoder, the header codec, the TCP reassembly and the address decoders. The README lists seven harnesses, including the dotted-name parse, the record-type refusal and the verdict. Which list is current?
3. cargo test showed its binaries under target/debug/build/<crate>/<hash>/out/..., not under target/debug/deps. Why does a plain library crate build its tests there?
4. After a fresh clone, git status says the branch is ahead of origin/main by 1 commit. What is that commit?
5. Name::from_dotted("") and Name::from_dotted(".") both return the root. The README says labels hold only letters, digits, - and _. Is the empty string meant to give the root?
6. The README says to run cargo kani setup. Kani was already present, so I could not test that step. Does cargo kani work without setup?
7. Do I need to know the offsets to build a CNAME target by hand? I worked out 0x1d myself from the 12-byte header and the question's labels. Is there a documented helper?
```

## Findings

| Finding | Outcome |
|---|---|
| "seven of them in the dotted parse" does not parse | open |
| the rustdoc front page names four proofs and the README seven | open |
| the README's `mktemp -d` puts the fuzz scratch directory outside the clone | open |
| a glob import of the crate hides `core::result::Result` behind the one-parameter alias, and the README does not say so | open |
| the README does not say that the empty name and `.` give the root | open |
| no documented helper for the offset of a compression pointer when a program builds a reply by hand | open |
| `cargo kani setup`, the `rustup target add` lines and the `cargo install` lines were not exercised | open: needs a machine without the tools |

Nothing about the proofs, tests, falsification, minimum Rust version or fuzz target differed from
what the README says, apart from the first row.

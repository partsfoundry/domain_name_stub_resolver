# Fuzz targets of `domain_name_stub_resolver`

The targets use cargo-fuzz and need a nightly toolchain. From the repository root:

```sh
cargo install --locked cargo-fuzz
cargo +nightly fuzz list
cargo +nightly fuzz build
```

The weekly workflow runs every target for five minutes. To run one by hand, give libFuzzer a scratch directory first, so that what it finds does not land among the committed inputs. The directory sits under `target/`, which git ignores, so it stays inside the clone:

```sh
mkdir -p target/fuzz-work
cargo +nightly fuzz run <target> target/fuzz-work fuzz/corpus/<target>
```

Each `corpus/<target>` directory holds the inputs a run starts from. A crash input is not committed: it becomes a regression test in the crate, beside the code it broke.

## `domain_name_stub_resolver_reply`

The command passes `fuzz/corpus/<target>` as its seed directory; the copies of the captures in `tests/fixtures` in `corpus/domain_name_stub_resolver_reply` seed the target unmodified.

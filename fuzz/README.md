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

`corpus/domain_name_stub_resolver_reply` also holds copies of the inputs in `tests/fixtures`.

## `domain_name_stub_resolver_reply`

The real captures in `tests/fixtures` seed the target unmodified, and the fuzz run passes that
directory read-only, as it passes every seed directory.

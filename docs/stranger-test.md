# The stranger cadence

The release's whole claim is that a stranger, given this repository and nothing else, can build
the crate and run its proofs from the README alone. A real agent runs that check on a
cadence, and the weekly `stranger cadence` job fails when the
last run is past 28 days.

What a run is:

1. Clone the repository fresh.
2. Follow the README and nothing else: build, test, and run the proofs.
   The README must name the build and test commands (with any feature a test target needs), the
   bare-metal build with `rustup target add`, the Kani install before the first `cargo kani`, how
   long the proofs take and how to run one harness, what a passing run prints that looks alarming,
   how to run and revert one falsification patch, and how to check the minimum Rust version.
   Each one it lacks is a finding.
3. Note every place the README lied, omitted, or assumed. Those are findings against the README,
   not against the stranger.
4. Record the date on the line below.

Last run: 2026-12-28

Result of that run: the crate built, passed its tests, proved all seven harnesses, failed each
harness under its falsification patch and ran its fuzz target in an empty folder after installing a
Rust toolchain and a C toolchain, while several statements in the `README.md`, `SECURITY.md` and the
crate documentation proved stronger than the code supports; the report is at
[stranger-test-runs/2026-12-28.md](stranger-test-runs/2026-12-28.md). The
[Cleanup: small findings #53](https://github.com/partsfoundry/domain_name_stub_resolver/issues/53)
issue tracks its findings. The escaped defect
[#54](https://github.com/partsfoundry/domain_name_stub_resolver/issues/54) records the Transmission
Control Protocol (TCP) proof gap.

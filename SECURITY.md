# Security policy

A security report here is about shipped code: a way to make the crate corrupt memory (it contains no `unsafe` and forbids it),
spend unbounded resources, or make a property it claims false. Report through GitHub's
private vulnerability reporting, which this repository has enabled. What you get back is a real
person reading the report, not a triage queue.

Two facts about how this code is written are worth knowing before you read it. Most of it was
written by AI agents working in parallel, with one human reviewing the design and the
outcomes. Kani proves seven properties, each within the input bounds the README's `What is proven` section names; the rule that `Query::accept` takes only records owned by the end of the canonical name chain is checked by the fuzz target, and the remaining behavior by the tests. Each Kani harness has a falsification patch that shows what turns it red; a report that contradicts a harness is also a bug in the
harness, and both halves are interesting.

## Supported versions

One line: the newest release. The shared workflows fail a call whose template pin is older than the newest release, and
 Dependabot keeps the crate's own dependencies weekly, so a fix lands as a version bump you can
take.

## What and why



## What was run

There is no CI, so please say what you ran and what it printed.

- [ ] `bazel build //...` on x86-64 Linux, with exit status 0, or: not run
- [ ] `bazel run //tests/vector_test`, with test cases that the Rust crate wrote
- [ ] A test covers the change, and fails without it

## If it touches a contract or a proof

- [ ] No contract promises less than before, and none asks more of its caller
- [ ] No axiom, `unproved` or `proved = False`

## If it adds code or test cases from elsewhere

- [ ] `THIRD_PARTY.md` names the source and its license

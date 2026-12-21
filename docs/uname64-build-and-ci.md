# Building and checking the native uname component

The uname stable-snapshot HIA source and its native evidence are described in
`native-uname64.md` and `validation/native-uname64-20261221/PUBLICATION.md`.
The additive `tools/uname64.mk` provides three explicit entry points.

```sh
make test-uname64-contract

make test-native-uname64 \
  UNAME64_CORE_COMPILER=/qualified/core/native-compiler \
  UNAME64_DISJOINT_COMPILER=/qualified/disjoint/compiler-rebuilt-2 \
  UNAME64_NATIVE_OUTPUT=/evidence/uname64-new

make verify-native-uname64 \
  UNAME64_NATIVE_REPORT=/evidence/uname64-new/report.json
```

The contract target checks deterministic source composition, the thirteen
contract/parser tests and the independent pure model. The author checks by
default; `--write` is its explicit source regeneration operation. Contract
checking runs no HIA compiler, native subject or guest.

The native target requires both explicit compiler paths and a new output
directory. It runs the original standalone native campaign, including the
qualified disjoint loader, original admission gate, the raw Linux reference,
complete native observations and protected-root checks. The separate saved
target invokes the original identity-sensitive verifier on its completed
report. These targets retain the component's original bounds and claims.

`uname64-contract.yml` runs the contract target on pushes and pull requests.
It separately reassembles and verifies all bytes of the retained historical
native archive. That archive check binds the original captured source and
execution; it does not claim a new native campaign for a changed revision.
The current102 offline workflow also runs the positional-I/O structural
suite and verifies its CLI interface. Its real guest campaign remains an
explicit current-image operation.

The default Make goal remains `all`, with `disk-init-runtime` as its dependency.
The component is not installed as the default syscall-63 route by these entries.
Full Linux acceptance remains `HOLD`.

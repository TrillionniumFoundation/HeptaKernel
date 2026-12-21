# Runtime98: native HIA GS/SYSCALL startup

**Qualification: PASS for the fixed disk-init scope.** The fresh default image
contains 98 native objects and 25 assembly CALL sites. Seven binding/stack
campaigns passed 468 rejection checks. The normal-media and read-only-media
campaigns passed 24 PC/Q35 boots, 616 actual syscalls and 616 completed returns.

- `summary.json` binds the actual image identities, four stack bounds, selected
  campaigns and their source/tool custody.
- `source-files.json` pins the 41 implementation/configuration files by both
  SHA-256 and Git blob identity.
- `binding-execution.json` and `guest-executions.json` retain the actual
  command outcomes and report identities.
- `build-evidence-receipt.json` records the complete build archive's
  19,268 member comparisons and 1,058,550,776 uncompressed bytes.

## Binary artifact publication

The complete build archive has been produced and reopened successfully.
Its size is 38,561,572 bytes and its SHA-256 is
`055b103fdebf33511b0dcc7fb4401ad3357e7b0fe3bae1857ecb2978d93c6244`.

Binary part publication is currently pending and is explicitly recorded as
`PENDING_BINARY_PARTS` in the summary. Source and qualification summaries are
published first; the ordered binary parts and reconstruction manifest are the
next delivery increment. The complete raw records remain in the dedicated
qualification workspace while that transfer completes.

The [integration contract](../../docs/native-disk-init-syscall-start-runtime.md)
describes transport, predecessor custody, exact verification scope and
remaining kernel work. Existing qualified compiler toolchains and the pinned
QEMU runtime are separately identified; the build archive does not package
those external installations. The 82-target matrix and whole-Linux ledger
remain separate from these completed campaigns.

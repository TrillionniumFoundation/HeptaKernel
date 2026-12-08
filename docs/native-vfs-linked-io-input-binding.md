# Native linked I/O admission input binding draft

Status: **NOT_EXECUTED**. This branch is a prepared correction to the build
evidence chain in main commit `c75d1f1b415c3686303dfa72361b34baf41538ed`.
It was written after the execution filesystem became offline. Static review
is not a native host test result. The earlier r2 PASS belongs to the exact
source hashes in the original recovery summary and does not qualify these
changed builder/test files.

## Concrete gap

The original builder constructed the native prelink input from object files,
then reread those paths for ABI checks and the linked-text observer. It did
not explicitly bind those later reads to the exact bytes passed to the gate.
The linked-text observer already compared its own object bytes to the final
ELF, but that did not by itself prove they were the admitted bytes.

## Prepared change

The builder captures the three complete object byte strings and checks their
hashes against the native compiler receipts in explicit router, sequential,
positional order. It saves separate read-only snapshots. The gate bundle is
constructed from those strings; ABI checks and the real linker use those
snapshots. Original files, snapshots and the saved bundle are reread before
the gate, after the gate, before linking and after linking. The observer's
per-object hashes must equal the gate input object hashes.

The existing `object_paths` and `bundle.bin` locations are preserved for
callers. New receipt fields identify the snapshots, source object hashes and
bundle path. The checks detect input changes at the observed boundaries.
File permissions and hash readback are not an atomic guarantee against a
hostile process with the same operating-system user identity.

Five prepared regression controls exercise a mismatch against the compiler
receipt and a changed original or snapshot after the actual native gate or
after the actual linked-text observer. Each must raise the precise input
binding refusal. Gate and observer call counts enforce the expected stopping
point. These are evidence-chain controls, not extra file-semantics cases.
Changed object bytes are never executed; the after-link cases change files
only after the unmodified object has been linked and observed.

## Required execution

Run in a fresh output directory with the locked Core and borrowed-view
compilers:

```sh
make test-vfs-linked-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  NATIVE_VFS_LINKED_IO_HOST_OUTPUT=build/native-vfs-linked-io-input-binding
```

The existing native linked-I/O workflow also matches this development branch.
A queued workflow does not establish success. Preserve the entire report,
control reports, sources, compiler outputs, admitted object copies, gate
inputs and outputs, linked ELF and host subprocess logs before promoting
this correction to main.

No guest execution, Linux ABI expansion, source-family acceptance or
whole-kernel completion is claimed. Full Linux acceptance remains **HOLD**.

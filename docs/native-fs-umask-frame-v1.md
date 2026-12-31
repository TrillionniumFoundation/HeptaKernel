# Owned umask through the canonical x86 frame

`native_fs_umask_frame_v1` joins the existing private fs-context owner to the
canonical 160-byte x86 syscall frame. Its HIA implementation reads the raw
mask from RDI, checks the selected owner identity and revision, and publishes
the previous mask in RAX after a successful exchange. The owner implementation
and original frame helpers remain byte-identical to their retained sources.

The source generator, independent value campaign and actual compiled execution
pass 197 boundary and register-preservation cases, followed by seven operations
on one retained owner/context: 204 correct native calls. Three separately
compiled incorrect adapters are detected in 55 additional calls. All four
two-object modules pass native link admission and the unchanged stack policy;
their maximum required standalone stack is 24,688 / 65,536 bytes.

## Interface and ownership

| Root | Bytes | Meaning |
| --- | ---: | --- |
| `raw: mutbuf` | 160 | Canonical captured x86 frame; only RAX changes on success |
| `owner: mutbuf` | 64 | Existing versioned fs-context mask owner |
| `context: mutbuf` | 112 | Trusted selected-owner binding followed by private request and reply |

The interface occupies six machine argument words. All three full-width lengths
are checked before any payload access. Roots must be stable, resident and
pairwise disjoint throughout the call. The caller coordinates every access to
the shared owner and supplies the selected task's actual fs-context binding.

The first 32 context bytes contain version 1, context identity, incarnation and
expected revision. Bytes 32..95 hold the owner's original 64-byte request;
bytes 96..111 hold its original 16-byte reply. Those two sibling subviews are
statically disjoint. Both loans end before the parent context is reused.

The adapter checks the same CS/SS, user RIP/RSP range, permitted/required flags,
RCX/RIP and R11/flags bindings as the canonical frame source. It dispatches the
low 32 bits of the syscall number to 95. The existing owner performs the mask's
int32 conversion and low-nine-bit normalization. Context identity, incarnation
and revision retain all 64 bits.

## Publication and refusals

Successful calls refresh the context's expected revision from the actual owner
reply, then put the old mask in raw RAX. All remaining raw frame bytes and the
owner's opaque bytes are preserved. Repeating the current normalized mask
preserves the existing revision, including a maximum revision. Changing a mask
at the maximum revision preserves the owner and returns its private refusal.

Wrong shapes, invalid context version, invalid frame and an unhandled syscall
leave every root unchanged. Once request preparation starts, a provider refusal
preserves the entire raw frame, the owner, the context binding header and the
previous reply. Only the declared request scratch has been rewritten. Private
protocol failures are returned to the trusted caller; they are never written
to user RAX as Linux errno values.

This composition makes repeated exchanges and stale-binding detection available
to a runtime caller. Current-task selection, fs-context lifetime and concurrent
serialization remain that caller's responsibilities. The default runtime
dispatch, VFS creation-mode consumer and actual CPL3 campaign remain separate
integration steps.

## Reproducible native checks

The build uses the locked disjoint compiler twice per object with an empty
`PATH`. It compiles the adapter and unchanged owner separately, admits their
two-object graph with the existing native Core gate, and verifies three ABI
records and the single external rel32 call. The saved build binds every loaded
RX byte to the original object text plus its exact call relocation. Both
exports receive transitive stack analysis under the original 65,536-byte
policy. This is the complete ordinary call graph, not a whole-runtime stack
measurement.

The execution driver requires the bound build report, rechecks source and
compiler identities, and compares complete roots and outer canaries. Seven
consecutive exchanges retain actual native buffers. Three separate compiled
incorrect adapters change syscall selection, code selector admission and
required flags; each must produce a concrete disagreement. Coherent RFLAGS/R11
and RIP/RCX cases ensure the flags and address predicates are exercised without
an unrelated binding refusal masking a defect.

```sh
make -f tools/fs_umask_frame_v1.mk test-fs-umask-frame-v1-model \
  FS_UMASK_FRAME_V1_OUTPUT=build/fs-umask-frame-model

make -f tools/fs_umask_frame_v1.mk test-native-fs-umask-frame-v1 \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler-rebuilt-2 \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint \
  FS_UMASK_FRAME_V1_OUTPUT=build/fs-umask-frame-native
```

Use a fresh native output directory. Model-only reports record zero native
calls. A passing ordinary build or host campaign does not change the repository's
full-Linux acceptance status.

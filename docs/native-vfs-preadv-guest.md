# Native positional vectors after actual file exec

The common native HIA router now has actual PC and Q35 execution evidence for
x86-64 `preadv`295 and `pwritev`296. The workload enters through the existing
native raw syscall capture, copies the saved frame into request224, stages a
real user page into private arena33272, and calls the common HIA router. It
performs a real file-backed exec before the positional-vector workload.

Both production boards pass. A compiled wrong-result adapter and a compiled
half-scatter adapter each return normally, then are detected by the actual
CPL3 caller on both boards. The six runs retain complete raw frames, selected
returns, all four native call-stage observations, traces and serial output.
Full Linux acceptance remains **HOLD**.

## Concrete results

| Variant | PC | Q35 | Captures per board | Common routes per board |
| --- | --- | --- | ---: | ---: |
| Production | PASS | PASS | 73 | 66 |
| Wrong positional-vector result | DETECTED | DETECTED | 46 | 40 |
| Half positional-vector scatter | DETECTED | DETECTED | 46 | 40 |

The production pair contains146 raw captures,132 common routes,46 positional
vector calls and4 original sequential vector calls. Across all six runs there
are330 raw captures,292 common routes,78 positional vector calls and4 original
vector calls, with six actual exec publications. Each common route has one
native packet construction, native stage-in, native router call and native
stage-out, all with complete before/after bytes and immediate outer guards.

The exact3821-byte ELF also executes successfully on actual Linux6.18.64.
Its SHA-256 is
`eb4b7dadb6ff401b1c4f864d9ef350d583039b083570d168685e6ea1c004ef81`.
The final beta file is13 bytes:
`55565859474f21000000585947`. Linux observes the final whole file and unchanged
alpha ELF; the actual program checks all35 post-exec syscall results, selected
scatter bytes, preserved registers and shared/independent cursor queries.
This is host Linux execution, not a pinned Linux7.3.4 boot claim.

## Workload and ABI

The [named program fixture](../tests/fixtures/vfs_native_preadv_program.inc.S)
is separate from production implementation. Its35 post-exec calls exercise:

- Negative full64 R10 offsets before invalid-FD and access-mode errors.
- Invalid FD/access before vector-count/pointer work, zero vector count at
  signed maximum, and full logical-total offset overflow.
- Multi-vector reads and writes, overlapping destinations, and a read that
  overwrites a later descriptor in its own already-imported vector table.
- Positive read and write prefixes followed by an inaccessible segment.
- Duplicate descriptors sharing an OFD, separate descriptions of the same
  file, and a read from the active executable inode.
- `O_APPEND` positional publication with no shared-cursor movement and an
  overflowing supplied offset rejected before append transfer.
- A positive R10 offset above32 bits, ignored high32 vector-count bits, and
  a fixed nonzero preserved R8 value `0x3031323334353637`.
- A bounded gap-extending write, subsequent reads across its zero-filled gap,
  old `readv`/`writev` on the same dirty enlarged arena, then another `preadv`.

The raw syscall number retains nonzero high32 bits through actual entry and
is normalized by the existing HIA entry. R10 remains the complete64-bit
explicit position through capture, request packing and dispatch. R8 remains
an observed preserved register and does not contribute offset bits. The
[standalone qualification](native-vfs-preadv-composition.md) separately varies
R8 over134 raw Linux cases and retains the exact locked source ABI reference.

The deliberately inaccessible segment is `0x700000`, outside both ELF
`PT_LOAD` mappings. The stack at`0x601000` is mapped by this identical ELF and
is not used as an invalid-address witness. Both the independent program
preparation and actual Linux execution enforce this distinction.

## Complete independent observations

Before QEMU starts, the [driver](../tests/test_guest_native_vfs_preadv.py)
computes every user4096 and canonical9024 byte with a pure Python object,
vector and positional model. Every positional step asserts that all first768
FD/OFD bytes remain unchanged. Every `preadv` step asserts that the complete
canonical state remains unchanged. The final model includes both inode
payloads, all generations, alias identities, independent OFDs and the
execution pin.

Private arena bytes are additionally predicted by Python orchestration of
separately Core-compiled unchanged providers. Positional and sequential
vector calls use their respective original RAM providers. This oracle is
independent of the native HIA adapter's control flow and subview placement;
it reuses the provider algorithms. The visible-state model does not depend
on native replies or observed guest output.

Each actual common route compares all224 request bytes,4096 user bytes,
33272 arena bytes and9024 state bytes with those expectations. The96-byte
ordinary reply,32-byte execution pin, neighboring user-stack bytes and outer
guards are observed separately. Requests and pins are never used as scratch.

The new common arena allows the positional request's additional8 bytes.
The original sequential vector adapter receives an exact33264-byte child
view; the two ordinary staging functions still receive exactly4192 bytes.
The mixed workload verifies every scratch byte across these transitions,
including preservation of the final8 arena bytes during old vector calls.
The [named observer](../tests/fixtures/vfs_native_preadv_observer.S) only moves
and records bytes and calls the selected native functions. It does not
choose syscall results, change canonical state or implement vector I/O.

## Compiled controls and exact endpoint

Both controls are separately compiled HIA sources and are selected only
after a real exec publication. Each control adds its adapter and common
router to the admitted production objects. The ordinary guest admits22 HIA
objects; each control guest admits24. The separately locked24-object gate
qualifies and seals the exact objects consumed by the static link. Core and
assembly transport inputs also have their own sealed identities.

At phase45, the first positive `preadv` reads four bytes through two vectors.
The wrong-result adapter publishes the correct user/state bytes but returns3
instead of4. The half-scatter adapter returns4 and preserves the correct
canonical state but omits user offsets2048,2049,2560 and2561. Both operations
return through the real selected syscall frame before the user program
detects the error.

All four control runs reach the exact `exec_bad` instruction at`0x400e10`:
vector6, error0, CPL3, CS`0x43`, SS`0x3b`, RSP`0x602000`. The actual raw frame,
saved frame, selected return, syscall result and scatter differences explain
the failure. No production run has an unexpected CPL3 fault. The controls
grant no production-success credit.

## Source binding and reproduction

All258 original frozen inputs are retained and reread unchanged. Derivations
change only the isolated copied fixtures, retaining the before/after bytes
and reasons. In particular, compact zero-argument instruction encodings keep
the identical ELF within the existing3840-byte initial file bound; they
preserve the same full register values and restore the exact syscall flags.
Production assembly and old profile locks remain unchanged.

The qualified common router source SHA-256 is
`9906ae97af697569087437344581d03a678b6869b435e3ea06b0eb7c13280cba`;
the builder is
`51c67d967855436f501c306d8e84d9f08a08d60442d815f2b8395284ff4ce0d4`.
The positional adapter is the exact standalone-qualified
`f6c89ca6c97c218635421f793c92c9c232dea4a99123b1053b30c56799902fe8`.
The complete outer guest report SHA-256 is
`bf6fa28d1c7d7624956988cd94c50d9a8171b9c09845fc2ad3362731b15a7d2a`.

Run the new Make target with the independently qualified locked compiler
directories and QEMU paths:

```sh
make test-guest-native-vfs-preadv \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-capture-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/absolute/path/to/link-subviews-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler \
  QEMU=/absolute/path/to/qemu-wrapper \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_VFS_PREADV_GUEST_OUTPUT=/absolute/path/to/new-output
```

The [campaign archive](../validation/native-vfs-preadv-guest-20261209/README.md)
retains all generated artifacts and all258 original frozen inputs. This
qualification remains an exclusive8-FD/8-OFD/two-dense-inode, stable-page
profile. General process ownership, concurrency, arbitrary mappings,
faultable CPL0 copying, other file types, x32/compat and positional-v2 flags
remain outside it. Existing bootstrap/observation assembly also remains;
this increment does not claim that the whole kernel is HIA.

## Main integration qualification

The [actual main Make campaign](../validation/native-vfs-preadv-main-guest-20261209/README.md)
passes all six PC/Q35 cases with 258 current frozen source inputs. It retains
the complete workspace and run originals, invocation inputs and compiler
executables. The earlier ENOSPC attempt is retained separately and has no
guest execution credit. The original guest source review records its two
one-line input differences; the new main execution covers the current files.

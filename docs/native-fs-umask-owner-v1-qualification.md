# Native qualification of the private fs-context mask owner

This entry executes the ordinary private-owner protocol implemented by
`src/fs_umask_owner_v1.hepta`. The original source, ABI, source audit and
literal model vectors retain their original bytes. Separate reports record
execution; historical `UNEXECUTED` vector fields remain unchanged.

## Retained execution on 2026-12-31

The second native run completed the build and host campaign successfully on
an x86-64 Linux host. Independent immutable-file readback matched the build
report SHA256 `055fc6bb4af34e627a42ba4e7e74cc1f6b1d6f7b07585f1497af16d095141795`
and host report SHA256 `3f10492532fb5552b1e90f4d0fc84ccbd833f685becc192313cdf6df1f3c8c42`.

| Observation | Actual result |
| --- | --- |
| Frozen literal model cases | 107: 101 private returns and six model-domain errors |
| Native literal calls | 96, including 22 raw descriptor-shape probes |
| Retained owner calls | 13 across two caller-initialized lifetimes |
| Protected calls | 118 allocated boundary calls and four raw null shape probes |
| Paired HIA and Linux comparisons | 65,550 calls on each side |
| Complete correct HIA campaign | 65,781 calls |
| Incorrect compiled implementations | Six detected by 196 actual calls |
| Native admitted objects | Seven: the correct source and six controls |
| Per-export stack | 4,680 bytes; 18,160 bytes including the existing margin, within 65,536 |

The host comparison used Linux `7.0.0-38-generic`; two further nr95 calls saved
and restored the process umask. The 175 retained source inputs bind the
unchanged owner source SHA256
`83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c`
to the actual native library SHA256
`277804e658f8546ee47996a38861a9730a03bff638e0ed4370da6a74c663c8fe`.
Runtime adoption and guest execution retain their separate gates.

## Reproduction

The standalone model command requires Python only:

```sh
python3 -I -S -B tests/test_fs_umask_owner_v1.py --output build/fs-umask-model
```

It decodes all 107 hand-prepared cases without using the implementation or
reference function to construct their expected outcomes. Exactly 101 describe
private protocol returns; six require a `ModelDomainError` for an incomplete
mathematical input. Every decoded input and observed result is retained.

The optional native target requires the previously qualified core and
constant-disjoint compiler profiles:

```sh
make -f tools/fs_umask_owner_v1.mk test-native-fs-umask-owner-v1 \
  FS_UMASK_OWNER_V1_CORE_COMPILER=/absolute/path/to/native-compiler-rebuilt-2 \
  FS_UMASK_OWNER_V1_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-profile \
  FS_UMASK_OWNER_V1_OUTPUT=build/fs-umask-native
```

Output directories must be new. A repeated run uses a new path so that an
earlier failure and its command streams remain inspectable.

## Build binding

The build reuses the existing HIA compiler qualification, paired empty-PATH
compilation, native prelink admission, ELF parser and stack analyzer. The
correct object and six independently compiled semantic changes each retain:

- Both exact compiler inputs and outputs, source and executable identities.
- One export with parameters `[readbuf, mutbuf, mutbuf]`, six machine argument
  words, a u64 result, effects 14 and contract 1.
- A native prelink result for one object, one ABI record and zero external
  relocations, including the complete admitted bytes and workspace.
- Whole-object text equality in the loaded library and unchanged ABI metadata.
- A reachable-call stack analysis against the existing 65,536-byte standalone
  limit, with its factor-of-three margin and 4,096-byte reserve.

The compiled semantic controls change the permission mask, context binding,
revision binding, revision increment, old-mask output or same-mask handling.
Each must be detected by a concrete frozen literal case against its own
compiled library. The first differing call retains all input and output bytes.

## Behavioral execution

Native qualification compares the complete request, owner and output bytes,
including opaque bytes and outer canaries. Ordinary inputs are unaligned.
Cases with omitted mathematical snapshots remain in the model report. Invalid
full-width declared lengths are marked as raw ABI shape probes.

Protected-memory children place every allocated input at the beginning and
end of a writable page between inaccessible neighbors. Request pages become
read-only before the call. Owner pages are read-only on refusals and unchanged
successes; output pages are inaccessible during refusals. Four isolated
null-pointer shape probes exercise the documented pre-payload length refusal.
The parent retains each child's exit status.

Two retained owner lifetimes exercise stale callers, shared revisions,
high-bit context identity, incarnation `UINT64_MAX`, transition to the maximum
revision, unchanged-mask success there and changed-mask refusal. Every call
uses the actual preceding native owner; the independent supplied-value
reference computes the expected transition.

The host comparison makes 65,550 paired HIA and actual Linux nr95 calls: every
low16 raw mask plus 14 full-width boundaries. Both sides retain their own
preceding state. The observed old-mask return must agree; every owner and
output byte is checked against the independent model. Two additional Linux
calls save and restore the test process's umask. The report identifies the
running host kernel version. The compressed trace retains every paired call.

## Independent saved-evidence replay

`tools/replay_fs_umask_owner_v1_saved.py` reads the complete retained native
campaign without importing project modules, loading shared libraries, starting
child processes, invoking the compiler or calling the target. Its input is the
original build/host evidence, not a new model-generated trace. The reader is
outside the 175 frozen native build inputs.

The retained source/build/host/toolchain capsule is
`umask-native-evidence-r2.tar.xz`, 991,268 bytes, SHA256
`51e59032cdc7225e785661c099111fe1153b86c5f7ae998356036f4e14eb01e5`.
After extracting it to a new directory, replay with:

```sh
python3 -I -S -B tools/replay_fs_umask_owner_v1_saved.py \
  --build-report /absolute/path/to/evidence/run/build/report.json \
  --host-report /absolute/path/to/evidence/run/host/report.json \
  --toolchain-root /absolute/path/to/evidence/toolchain \
  --output /absolute/path/to/new-replay-report.json
```

The replay passed on the transferred complete capsule on 2026-12-31. It
checked 256 file identities, all 175 frozen source snapshots, eleven explicit
immutable source pins, both original report identities, the actual compiler
bytes and disjoint qualification report. For all seven objects it independently
decoded ELF sections and export ABI fields, compared complete object text and
ABI bytes with the linked library, and verified paired compile outputs,
control-source edits and prelink artifact identities.

The reader SHA256 is
`e74ac79fcc1231dbeede1638d23c6f0547ec1649590db278c87c03553caf5e51`.
The saved replay report has 70,989 bytes and SHA256
`4efb0efa2ab17bfba35dc61611b8761f37f4fd158911b9d33317e7ef78e0c932`.

The reader independently computes the ordinary-value equations for all 107
literal model cases, 96 saved native literal calls, thirteen retained calls and
all 65,550 decompressed Linux comparison rows. It checks every before/after
byte, preserves the two explicit caller initializations, and requires every
remaining retained state to come from the preceding row. It reconstructs the
full raw-mask inventory and the first distinguishing observation for each of
the six incorrect compiled variants. The recomputed totals remain 65,781
correct HIA calls, 196 incorrect HIA calls and 65,552 actual Linux calls,
including setup and restoration.

Sixteen corruption controls were rejected. They include byte writes on
refusal, replacement of private status with the Linux return value, a locally
consistent forged predecessor, a double revision step, a changed Linux return,
missing/reordered indices, incorrect totals, child signal status, changed
negative-control observations, model-domain errors misreported as returns,
modified source bytes, compressed trace damage and changed linked text.

Replay introduces zero native target or Linux subject calls. Protected-memory
records are checked as ordered child-exit metadata. Stack checks bind the saved
measurement to the exact library and recompute the existing policy arithmetic;
they do not rerun the instruction decoder. The original native campaign remains
the source of execution observations.

## Integration boundary

This gate checks ordinary-buffer behavior for a caller-serialized private
record. Resolving a real `current->fs`, synchronization across all readers,
syscall 95 installation and file-creation permission semantics require their
own integration. The host comparison is not described as re-execution of the
repository's pinned Linux source edition. A caller wrapper and runtime
adoption require exact linked-object and execution records. Whole-Linux
acceptance remains the independent `full-acceptance` gate.

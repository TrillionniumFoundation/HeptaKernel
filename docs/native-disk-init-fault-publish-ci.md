# Fault publication in the 97-object runtime: CI contract

## Status and exact source boundary

This is the CI candidate for the 97-object runtime. It is **UNQUALIFIED** until
the exact candidate completes its full workflow and publishes the resulting
receipts. Authoring, syntax checks, a successful standalone ordinary component,
and a static assembly check do not substitute for the complete runtime build,
the three mandatory stack proofs, or the retained runtime matrix.

The core implementation is
`e6178493a31a5a517865ef6dd15cbdf6ace02900`, based on the exact 96-object
candidate `81d776f5e438f331ee8d8b8044b1625d9f1ff72e`. This follow-up changes
only `.github/workflows/native-ext2-vfs-syscall.yml` and this document. It
does not change any source, compiler, lock, original provider, core binding,
stack checker, source qualification, or test implementation from that core.
The five ordinary publisher component files retain their original reviewed
blobs from `c776f23d88373be175cdbe663cd79b9ac6ba2dc9`.

The fault publisher owns the complete diagnostic publication formerly performed
by the assembly copy and stores. It borrows capture 208, record 256, and runtime
512 bytes. Assembly still owns the architectural entry, saved registers,
control-register reads, call transport, temporary-stack release and fail-stop
envelope. The source and physical contracts are described in
[native-disk-init-fault-publish-runtime.md](native-disk-init-fault-publish-runtime.md).

## Build order and retained qualification

After all 13 released compiler profiles are reproduced, a new preflight step
runs `runtime_make disk-init-runtime`. Its `runtime_make` body is byte-for-byte
the same as the later matrix body: all 27 assignments, including the 13 compiler
paths, the exact QEMU paths and `build/disk-init-runtime` output are retained.
No candidate lock is invented or substituted.

The preflight produces the ordinary build receipt and complete final-image
boot, fault and syscall stack proofs early. It records their actual values in
`build/disk-init-runtime-preflight/report.json`, including both image
identities, the build-report identity, the final-image publisher bound P and
stop-start bound S. Its status is `BUILT_AND_STATICALLY_BOUND`, with
`runtime_qualified=false`. Compiler and metadata-gate execution is not
architectural runtime execution; the preflight launches no runtime image,
guest or deliberate hardware fault.

This is an earlier invocation of the same required build. Every existing
independent qualification step remains in place. The matrix still first runs
`test-disk-init-runtime-cache` serially and only then runs its remaining
targets with `--output-sync=target -j2`. The cache test checks the existing
image/report identities, recomputes all mandatory proofs, and retains its full
previous qualification. The final receipt must match the exact preflight
build report and both images, so a later different build cannot silently
inherit the preflight values.

| Matrix inventory | Previous 96-object workflow | This candidate |
| --- | ---: | ---: |
| Serial cache target | 1 | 1 |
| Remaining parallel targets | 92 | 94 |
| Total runtime targets | 93 | 95 |
| Parallel jobs | 2 | 2 |
| Runtime make assignments | 27 | 27 |
| Compiler assignments / released profiles | 13 | 13 |
| Job time limit, minutes | 180 | 180 |

The two added targets are:

- `test-native-disk-init-fault-publish`
- `test-disk-init-fault-publish-binding`

All 93 predecessor targets remain, with the predecessor parallel target order
unchanged. The existing positional-provider qualification after the matrix,
Linux reference, standalone provider and bridge gates, protected observer
campaigns, ordinary metadata capacities, and all earlier workflow steps are
retained. No new fault-triggering guest, invalid-memory probe, protected-memory
experiment, or executable machine-code mutation is introduced.

All compiler/profile/lock inputs are inherited from the exact 81 predecessor.
In particular, the released bootcall and compact profiles and the narrowly
scoped objdump metadata-header check remain unchanged. The original three
forbidden-instruction regular expressions and relocation checks are preserved.

## Complete-image stack obligations

Let P be the complete final-image
`native_disk_init_fault_publish` export bound, including all reachable private
helpers and excluding only the outer CALL return slot. Let S be the analogous
bound of the current `native_disk_init_stop_start` export, including its
unchanged terminal provider.

The architectural frame, normalized vector/error words and 15 saved general
registers contribute 176 bytes. Four saved control words add 32 bytes, making a
208-byte capture. The ordinary publisher CALL adds 8 bytes. After it returns,
assembly releases exactly those 32 temporary bytes before entering the
unchanged fatal-status envelope. The fatal-status save/alignment debt is 16
bytes and its CALL adds another 8.

```text
publisher peak       = 208 + 8 + P = 216 + P
restored stop peak   = 176 + 16 + 8 + S = 200 + S
maximum fault usage  = max(216 + P, 200 + S)
required fault bytes = 3 * maximum fault usage + 4096 <= 16384
```

The sequential peaks are combined by maximum. They are not added. The implied
limits remain P <= 3880 and S <= 3896. A previous standalone P measurement is
not accepted in place of complete-image analysis.

The old boot reservation remains 65,536 bytes, the fault reservation remains
16,384 bytes, and the syscall reservation remains 262,144 bytes, each retaining
the existing 3-times-bound plus 4,096-byte reserve requirement. The 262,144-byte
IRQ reservation is unchanged; this migration grants no new IRQ, NMI, nested
fault, SMP or architectural user-return qualification.

The publisher returns a full-width diagnostic:
`((vector << 32) modulo 2^64) | error`. Both 0 and the bit pattern for -22 can
be legitimate diagnostics. There is **no zero/nonzero status guard** between
the publisher and the original fatal-status path. The complete RAX diagnostic
reaches the existing full-width stop-start input; terminal return status is
kept separate from the diagnostic publication.

## Strict final receipt

The existing final receipt is emitted only after every retained and added
target, plus the following positional-provider gate, succeeds. It continues
to use `full_linux_acceptance=HOLD` and `full_hia_rewrite_complete=false`.

| Receipt obligation | Required value |
| --- | --- |
| Complete runtime native objects | 97 |
| Exact predecessor objects preserved | 96 |
| Static native call sites | 26 |
| Bootcall composition runtime / validation objects | 97 / 98 |
| Validation bootcall objects / rejection controls | 4 / 56 |
| Ordinary added graph objects / records / relocations / capacity | 1 / 1 / 0 / 24 |
| Publisher runtime binding rejection controls | 49 |
| Fault proof schema / publication kind | `fault-stack-proof.v2` / `hia-fault-publish-v1` |
| Fault static rejection controls | 59 |
| Shared / HIA / legacy-prefix controls credited in HIA mode | 19 / 40 / 0 |
| Mandatory cache proof controls | 19 |
| Syscall proof schema / existing stack controls | `syscall-exit-stack-proof.v3` / 58 |

The 13 old assembly-prefix fault controls remain an explicit legacy-mode
inventory. They receive no credit toward the 59 HIA-mode controls. The latter
include separate actual reachable publisher and stop-start capacity/margin
witnesses. Changed copies are parsed only as static data; altered object and
image execution counts remain zero. Both original images and every original
native object are reread.

The receipt independently checks `max(216 + P, 200 + S)`, the 176/208/32/8
debt split, the 16 KiB budget and both native bounds. It ties the publisher's
whole original object to both final images and to the exact component report.
It also checks the capture's existing stack parent, resident output roots,
temporary capture lifetime, complete diagnostic transport and unchanged
stop-start envelope through the mandatory runtime binding and proof reports.

Historical layer counts are preserved. For example, the retained NONBLOCK
layer still preserves 95 objects; callback observation still preserves 94;
exit publication still preserves 93; activation, paging activation and
stop-start still preserve 90, 91 and 92 respectively. The NONBLOCK component
binding continues to describe its own 96-object layer, while its guest's
complete-image receipt now binds 97 objects and 26 call sites. These are
different claims and are not incremented uniformly.

The existing NONBLOCK gates retain their exact requirements: 36,486 owner
entries (36,459 original plus 27 source controls), 16,396 unchanged-router
calls, 1,208 fresh Linux tested syscalls, 87,424 complete readbacks and the
24-object / 55-record / 36-relocation / capacity-24 ordinary graph. Its
prepare-only report still represents 73 legal normal-call model inputs and
zero native or guest execution. Its full guest report still requires four
boots, 146 completed returns, 640 sidecar bytes and 163,840 tail bytes compared,
with no development filter and no deliberate guest fault. Host controlled
exec fixtures remain distinct from privileged execution; final sidecar reads
do not claim per-call intermediate sidecar observation.

## Ordinary publisher host evidence

The host target runs the original ordinary publisher on fully allocated legal
buffers, then independently replays the complete saved roots and guards.
Required counts are 414 campaign calls plus 32 original source-control
witnesses, giving 446 original entries: 421 admitted shapes and 25 shape
refusals. Another 32 compiled source variants return normally, for 478 total
native coordinator entries. The graph remains one object, one record, zero
relocations and capacity 24.

Each admitted call accounts for all 976 logical root bytes and 384 guard bytes;
the complete 208-byte capture, 48-byte record tail and 504 unaffected runtime
bytes are preserved as required. The archived independent replay must cover
all original and control entries without adding a native call. It explicitly
includes legal diagnostics equal to 0 or the shape-refusal bit pattern.

These are terminal-state host observations. Actual fault entries, real
control-register reads, intermediate publication order, hardware stack
switching and physical provenance are not observed by this host campaign.
The host's runtime, fault-stack and architectural-entry qualification flags
remain false. Provider calls, privileged host execution, guest execution,
deliberate memory faults, invalid-memory probes and machine-code mutations
are all zero.

The separate 49-control runtime binding checks source/object/image custody,
physical roots, exact transport and the recomputed fault proof. Its native,
provider, guest and changed-image execution counts are zero. It does not
convert static proof into an observed hardware fault.

## Artifacts

The full existing artifact inventory is preserved. Three whole directories
are added:

- `build/disk-init-runtime-preflight/`
- `build/disk-init-fault-publish-host/`
- `build/disk-init-fault-publish-binding/`

The complete component lives under the already uploaded
`build/disk-init-runtime/` revision tree. The existing
`build/disk-init-fault-stack-controls/` directory retains the original
proof, control claims, copied static inputs and complete manifests.
Host root archives, source variants, compiler outputs, loaded-text bindings
and readback receipts are uploaded as complete directories, not just JSON
summaries. Preflight, cache qualification and parallel tests run in sequence;
the two new targets have separate output directories.

## Checks actually completed before publication

On exact core `e6178493a31a5a517865ef6dd15cbdf6ace02900`, all 26 changed
Python files were read back against their Git blob identities and passed
`ast.parse`. This imports or executes no project module.

The unchanged candidate assembly was assembled with:

```sh
cc -m64 -c -nostdlib -fno-pie arch/x86_64/disk_init_boot.S -o disk-init-boot-static.o
objdump -drw -Mintel disk-init-boot-static.o
```

The observed tools were GCC 14.2.0, GNU binutils 2.44 and Python 3.12.16. An
independent ELF64 relocatable-object inspection checked the exact 90-byte
fault prefix, segment lengths 24/24/33/5/4, all three prefix relocations and
their original record/runtime/publisher targets, REX.B encodings for CR reads
into R8-R11, reverse pushes, the six-word ABI, immediate release of 32 bytes,
and unchanged CLI/saved-R12 alignment plus full RAX-to-R8 diagnostic transfer.
No object or image was executed.

| Static artifact | Observed identity |
| --- | --- |
| Assembly source SHA-256 | `caa42c844968f417961ab16c996e56093861fe019399862b32ab84f34a9f540a` |
| Assembly object bytes | 164656 |
| Assembly object SHA-256 | `0e6aa7c503aa84006801871946d858712e8a1a47771a4c8e3c463dd50df4d1cf` |

The candidate workflow was parsed as YAML. Its 25 shell blocks passed
`bash -n`; both Python heredocs passed AST parsing. A static comparison
confirmed all 93 old targets, all earlier qualification steps, all old
artifact paths, the identical 27-assignment preflight/matrix configuration,
13 compiler assignments, cache-first ordering, two parallel jobs and the
180-minute limit.

These checks do not claim that the complete 97-object native build, the
49/59/19 static campaigns, the 95-target matrix, or any new fault-entry path
has executed successfully. Those results remain pending until the exact
published candidate produces its complete CI evidence.

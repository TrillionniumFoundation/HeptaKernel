# Pure HIA private FD, ELF and startup-stack execution plan

## Boundary

`native_disk_init_production_exec_plan_v1` composes the existing ordinary
`disk_init_exec_image_plan` and `disk_init_production_exec_vectors_v1`
without changing either provider. Its private result binds a CLOEXEC descriptor
transaction, all five default-layout ELF pages and a complete initial stack to
one immutable input snapshot. A second export checks freshness and recomputes
every private byte.

The default syscall 59 route is unchanged. No mutable live canonical root,
page table, PMM allocator, active stack, return frame or NONBLOCK sidecar enters
this component. Caller-supplied input does not prove qualified pathname
selection or actual user-memory capture.

The vector capture still represents `[0x600000,0x601000)`. Actual default
pointers in `0x4000...` or anonymous mappings need an owned capture and
pointer-provenance bridge before adoption.

## Exact layouts

The immutable input has 13184 bytes:

| Offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 9072 | Unchanged image request and complete canonical state |
| 9072 | 8 | Full-width captured argv pointer |
| 9080 | 8 | Full-width captured envp pointer |
| 9088 | 4096 | Complete immutable captured user window |

The image request retains version 1, exact full syscall 59, current execution
epoch, candidate inode 1 or 2, candidate inode epoch and reserved zero. Its
9024-byte canonical root retains the original FD/OFD, inode and executable-pin
contract. The candidate remains an exactly 4096-byte canonical ELF. Entry and
PHDR come from admitted ELF output; the caller supplies no separate entry.

The mutable output has 65440 bytes with no unaccounted tail:

| Offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 128 | Composite header, full diagnostics and stage |
| 128 | 13184 | Exact complete input snapshot |
| 13312 | 43752 | Entire original FD/image plan |
| 57064 | 4152 | Derived vector request and captured page |
| 61216 | 4224 | Entire vector plan and initial stack |

Five ELF pages occupy output `[36096,56576)`: code at `0x40000000`
and four BSS pages at `0x40004000..0x40008000`. Stack bytes occupy output
`[61344,65440)`, describing `0x40002000..0x40003000`. No physical frame
is claimed or written.

The sixteen header words are READY, version, input size, output size, candidate
inode, candidate epoch, execution epoch, entry, PHDR, RSP, argc, envc, string
bytes, full image u64 status, full vector u64 status and stage. READY is
`0x314e4c5058454b48`. Stage 1 means image preparation was entered, stage 2
means vector preparation was entered and stage 3 means both private results
were checked. Zero vector status at stage 1 does not mean vectors ran.

## Ordering and failures

Exact shapes are checked before payload access. Wrong shapes return EINVAL and
preserve all bytes, including any old READY. Shape-valid preparation clears
the full private output, snapshots all input bytes and calls the image owner
on disjoint private regions.

The retained image owner checks canonical state, executable pin, epochs,
ETXTBSY and generation headroom before staging CLOEXEC closures and admitting
and materializing ELF. An original writable OFD still causes ETXTBSY even if
CLOEXEC would close it. No private descriptor write can change the immutable
input.

Every nonzero image status is forwarded without truncation. Zero additionally
requires the expected fixed header, candidate/epoch bindings, entry interval,
PHDR, stack base and zero diagnostics. An inconsistent result returns EIO
before vectors. The vector request receives saved argv/envp and the complete
captured page together with admitted entry and PHDR.

Every nonzero vector status is forwarded in full. Zero additionally requires
the expected header, image-bound entry/PHDR, counts, budget, encoded plan and
exact aligned RSP. Only that checked result permits the complete outer header,
stage 3 and the final READY store.

| Condition | Return | Private effect |
| --- | --- | --- |
| Wrong shape | EINVAL | Every root preserved |
| FD/image refusal | Original full u64 | Stage 1, exact partial image result and diagnostic |
| Zero-status bad image header | EIO | Stage 1; vector request/result remain zero |
| Vector refusal | Original full u64 | Complete FD/image result may be READY; outer READY remains zero |
| Zero-status bad vector header | EIO | Stage 2 and exact private vector result; outer READY remains zero |
| Complete success | 0 | All FD/image/stack bytes bound; stage 3 and outer READY |

Shape-valid failures invalidate old outer READY. Earlier private results are
retained and are not rolled back. They do not authorize partial live
publication. The campaign exercises valid CLOEXEC and ELF preparation followed
by vector EFAULT/E2BIG, including reuse of the same output allocation.

## Freshness and validation

`native_disk_init_production_exec_plan_v1_validate(input,plan,workspace)`
uses exact sizes 13184, 65440 and 65440 and six ordinary machine argument
words. Input and supplied plan are read-only.

After shape and outer-header checks, all 13184 input bytes are compared with
the saved input. A changed request, canonical byte, pointer, captured string,
vector or unused capture byte returns EAGAIN before workspace writes.
Preparation then runs again into an independent workspace and all 65440
result bytes are compared: FD/OFD generations, release packet, metadata,
candidate bytes, all five ELF pages, scratch, vector request, initial stack,
auxiliary entries, strings, padding and unused bytes.

Recompute refusal or mismatch returns EIO. Successful recomputation may leave
a READY workspace when the supplied plan is rejected. This is not a lock or
commit. A future runtime owner must hold exclusive ownership through real
capture, fresh validation and final publication. NONBLOCK remains outside this
canonical snapshot and needs its existing complete lifecycle interval.

## Native qualification and observation

Nine whole objects expose 21 ordinary ABI records and 12 external call
relocations under the unchanged capacity-24 gate. The original seven-object
image graph and vector object remain unchanged. The new caller adds two
exports and two imports. There are no privileged imports or raw-address
operations.

The builder preserves original toolchain hash locks and released compiler
checks, duplicate identical compilation under empty PATH, sealed immutable
link inputs, whole linked text and metadata binding and transitive stack
analysis for both exports. The standalone stack policy remains three times
measured demand plus 4096 within 65536 bytes. This is not an actual runtime
callback-stack proof.

The host campaign calls actual native HIA. Independent Python FD/ELF and vector
models predict the complete combined result. All inputs, plans, workspaces and
surrounding guards are compared. Cases vary candidate, masks, aliases, epochs,
ELF extents and vectors; they check refusal precedence, capacity, freshness,
plan mutations and allocation reuse.

Four separately compiled provider outcomes cover high-word nonzero image and
vector statuses and malformed zero-status headers. Two separately compiled bad
callers publish after a vector refusal or bind the outer entry incorrectly.
They return normally and must be detected by the complete observer. Saved
replay derives all expected bytes again without executing native calls.

## Reproduction

From the repository root, set TASK to the isolated task directory and use fresh
outputs. Original qualification checks remain active.

```sh
python3 -I -S -B tests/disk_init_production_exec_plan_v1_build_support.py \
  --core-compiler "$TASK/toolchains/core/native-compiler-rebuilt-2" \
  --views-compiler-dir "$TASK/toolchains/views" \
  --disjoint-compiler-dir "$TASK/toolchains/disjoint" \
  --vectors-report "$TASK/production-exec-vectors-native-r4/report.json" \
  --output "$TASK/production-exec-plan-native-r1"
python3 -I -S -B tests/test_disk_init_production_exec_plan_v1.py \
  --native-report "$TASK/production-exec-plan-native-r1/report.json" \
  --output "$TASK/production-exec-plan-host-r1"
python3 -I -S -B tests/test_disk_init_production_exec_plan_v1.py \
  --replay-report "$TASK/production-exec-plan-host-r1/report.json" \
  --output "$TASK/production-exec-plan-replay-r1"
python3 -I -S -B tools/package_disk_init_production_exec_plan_v1.py \
  --build "$TASK/production-exec-plan-native-r1" \
  --observations "$TASK/production-exec-plan-host-r1" \
  --replay "$TASK/production-exec-plan-replay-r1" \
  --output validation/disk-init-production-exec-plan-v1-20261228
```

Exact identities and observations are in the archived reports. The capsule
includes new build files, duplicate compiler outputs and guarded observations.
Qualified toolchains and the retained original vector-build report remain
explicit external dependencies at recorded absolute paths. The capsule is not
declared independently relocatable.

Default adoption remains false. Actual user capture, pathname resolution, PMM
ownership, shadow mappings, coordinated FD/OFD and executable-pin commit,
NONBLOCK lifecycle, return-frame selection and actual syscall-59 routing remain
separate work. Guest executions and live replacements are zero. Full Linux
acceptance remains HOLD.

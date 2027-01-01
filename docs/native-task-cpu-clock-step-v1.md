# Native ordinary HPET-to-CPU interval transaction v1

`native_task_cpu_clock_step_v1` connects the existing immutable HPET clock
domain to the existing CPU interval owner. It validates a complete sample,
converts its elapsed cycles into absolute integer nanoseconds, stages one
CPU update, and publishes the complete CPU owner only after both provider
calls return a full-width zero status. This closes the ordinary data path
between those previously separate HIA components.

## ABI and memory ownership

The export takes `domain64: readbuf`, `packet112: readbuf`, and
`workspace448: mutbuf`, returning `u64`. The three roots use the six SysV
AMD64 argument words. All roots require resident backing allocations and
mutual disjointness; the caller serializes the entire transaction.

| Root or range | Contents |
| --- | --- |
| domain64 | Complete immutable `hpet_clock_domain_v1` record |
| packet [0,64) | Complete existing HPET sample64 |
| packet [64,112) | Six u64 words: version 1, tid, task incarnation, expected CPU revision, target phase, reserved zero |
| workspace [0,128) | Public CPU interval owner |
| workspace [128,256) | Private complete clock-domain workspace128 |
| workspace [256,320) | Private original CPU update request64 |
| workspace [320,448) | Private complete staged CPU owner128 |

Every value is little-endian and every transported scalar is a full u64.
The entire 448-byte mutable allocation must exist; changing a declared
length does not enlarge an older allocation. The clock scratch tail
[232,256) remains unchanged on success and refusal.

## State transition

First, all three exact lengths are checked before payload access. The bridge
then passes the sample64 and the complete domain to the unchanged clock
provider with a private workspace. That provider validates the domain,
sample fields, all owner/period/epoch/capability/configuration bindings,
and nanosecond conversion before producing its clock value32.

Only a full u64 zero permits the next stage. The bridge copies the public
CPU owner to the private staged owner and constructs this exact original
CPU update request:

| Word | Source |
| --- | --- |
| 0: version | packet word 8 |
| 1: tid | packet word 9 |
| 2: task incarnation | packet word 10 |
| 3: expected CPU revision | packet word 11 |
| 4: clock incarnation | accepted clock result word 0 |
| 5: absolute nanoseconds | accepted clock result word 1 |
| 6: target phase | packet word 12 |
| 7: reserved zero | packet word 13 |

The original CPU updater checks its complete owner, request version,
reserved value, identity, clock incarnation, revision, active phase,
nondecreasing nanoseconds, revision headroom and allowed phase transition.
It updates only the staged copy. A full u64 zero authorizes copying all
128 staged bytes back to the public owner. Every loan ends before a status
branch or publication.

All nonzero returns preserve public CPU128 byte for byte. A local shape
refusal preserves all workspace bytes. Later failures may change private
scratch, including after a controlled provider performs its normal stores
and then returns a high-word nonzero value. Both read-only roots always
remain unchanged. This is a serialized staged transaction: the final copy
is bytewise and does not promise concurrent atomic visibility or rollback
after an arbitrary machine fault.

## Status and validation order

Shape failure returns 1. Otherwise the first failing provider's complete
u64 status is forwarded unchanged. The clock and CPU providers have
overlapping status numbers; the numeric return alone does not identify
which stage refused, and it is not a new Linux errno interface.

Validation order is shapes, complete clock conversion, staged CPU request,
complete CPU update, then public commit. Thus an invalid packet version or
reserved word can still change the private clock scratch before the CPU
provider refuses it. A nonzero clock result, including `2^32`, prevents CPU
staging and update; a nonzero CPU result prevents public commit. Neither
status is narrowed to 32 bits.

## Numeric behavior and retained sequences

Clock conversion uses an absolute floor from the same immutable HPET epoch.
Repeatedly flooring short elapsed intervals is avoided. The CPU owner
conserves the total elapsed integer nanoseconds across user, system, IRQ
and off-CPU buckets, including zero-duration phase changes.

The CPU provider rejects a decreasing **nanosecond timestamp**. It does not
track raw cycles or sample numbers. Consequently the same sample with a
fresh expected revision may succeed, while the identical packet retaining
an older expected revision refuses. A lower cycle or sample count that
still maps to the same floored nanosecond may also succeed. Live sampling,
sequence freshness and trusted phase/identity provenance remain upstream
transport obligations. This component does not infer them from numerical
record equality.

The oracle records those behaviors in a retained fractional-period history,
through USER, IRQ_USER, KERNEL, OFF_CPU and EXITED. A separate upper-bound
history starts with explicitly supplied near-exhaustion state and exercises
the last successful CPU revision, full-u64 time, and subsequent refusal.
It does not represent billions of executed preceding transitions.

## Native qualification

The build keeps four complete original objects: this bridge, clock domain,
nanosecond converter and CPU intervals. Their seven exports, ten ABI records
and three external call relocations are checked together. Each source is
compiled twice using an empty PATH, admitted by the unchanged native
prelink gate, and linked into one complete shared image. All exported call
graphs receive the existing stack policy: three times the entry-inclusive
bound plus 4096 bytes, within 65536 bytes. Standalone component bounds do
not substitute for that combined measurement.

The host runner checks 434 ordinary inputs and two retained histories. Every
call is recorded with its full status, addresses, declared extents, complete
before/after allocations and guard bytes before the independent mathematical
check. The oracle imports only the independent provider integer models.

Four controlled graphs change only a selected provider's success-return
constant **after its original successful stores**, retaining all original
functions, checks, exports and helpers:

| Provider | Forced status |
| --- | --- |
| Clock-domain sample | 4294967296 |
| Clock-domain sample | 4294967303 |
| CPU update | 4294967296 |
| CPU update | 4294967304 |

These check that private mutation cannot be mistaken for authorized public
publication. The original object/source bytes, complete loaded text,
relocations, ABI records, compiler identities and admission receipts are
retained. Saved replay checks those originals and the captured observations
without loading the target shared library or executing new target calls.

```sh
python3 -I -S -B tests/test_task_cpu_clock_step_v1.py \
  --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/new/cpu-clock-step

python3 -I -S -B tests/test_task_cpu_clock_step_v1.py \
  --verify-only /absolute/cpu-clock-step/report.json

python3 -I -S -B tests/test_task_cpu_clock_step_v1.py \
  --saved-checks /absolute/cpu-clock-step/report.json \
  --output /absolute/new/cpu-clock-step-saved-checks
```

A source or model check has zero native calls. Actual native counts and stack
measurements belong to the completed execution report for its exact sources
and tools. Source ABI qualification flags remain source-candidate metadata.

## Production integration

The bridge consumes ordinary supplied values. Production still needs the
successful privileged HPET sample transport, boot-owned clock incarnation,
physical ownership and mappings, trusted current identity, actual phase
hooks, combined image stack proof, accounting-owner publication and guest
observations. The default runtime and existing syscall routes are unchanged.

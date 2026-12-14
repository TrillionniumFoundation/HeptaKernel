# Anonymous-init startup coordinator: controlled host qualification

The new HIA caller transports the original anonymous initializer's three views
and owns its wrapping call counter and complete 64-bit status publication.
The original provider remains the privileged VM-frame owner. Its success path
cannot be executed in this ordinary host test.

This document describes the authored qualification campaign. A source commit
alone is not a PASS receipt. The component requires the separately released
Anon-call compiler lock before it can compile or run.

## Accepted controlled-host run

[Run 49198924672](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49198924672)
passed at source commit 03675025c4623514e685f0c97743c4db0f242c59.
It reproduced the frozen compiler in released mode, then completed all
107 coordinator calls and 16 separately counted compiled controls described
below. There were 96 observed C import calls, 11 outer-shape refusals,
zero original privileged-provider calls and zero guests.
The [CI receipt](../validation/native-disk-init-anon-start-host-20261213.json)
records the exact compiler lock, log hash and retained artifact.

## Exact observations

The public roots are the existing 65,600-byte system prefix and the existing
16-byte anonymous-init observation. The prefix contains the 40,960-byte anonymous
context, 12,288-byte PMM view, 64-byte paging-request gap and 12,288-byte claim
view. The provider receives read-only PMM and claim views and a mutable context.
The HIA caller checks both root lengths before any read or write.

The host fixture implements only a controlled import observer. It verifies
all six argument words, records the already-incremented counter and previous
status at provider entry, and writes selected context words before returning
a chosen full-width status. It performs no privileged operation, ownership
validation, anonymous allocation, publication or real VM transition.

The independent Python oracle compares every byte of both roots and all
128 surrounding guard bytes. It requires the PMM view, complete paging gap
and claim view to stay unchanged, including on nonzero provider results.

| Campaign | Authored cases | Evidence purpose |
| --- | ---: | --- |
| Exact-shape coordinator calls | 96 | Twelve full-width statuses, four counter boundaries and two previous-status values |
| Outer-shape refusals | 11 | No writes and no observed import call for zero, adjacent and maximum lengths |
| Compiled wrong coordinators | 16 | Each must return normally and disagree with the independent oracle |

The twelve statuses include bits 31, 32 and 63, negative errno bit patterns
and the full unsigned maximum. Counter inputs cover zero, one, maximum-minus-one
and maximum, including modulo-2^64 wrap. The observer preserves its configured
effects for success and refusal results. The production coordinator total is
107; compiled controls are counted separately. Exactly 96 controlled import
calls are expected, with zero original privileged-provider calls and zero
guest executions.

The compiled controls change one behavior at a time: either accepted root
length, increment/reset, each provider subview, discarded or truncated status,
missing status publication, wrong returned status, eager context clearing,
missing count publication or premature status publication. No control depends
on a deliberate process crash or hardware trap. Each retains the single
declared privileged import and is compiled twice by the locked native compiler
with an empty PATH.

## Reproducible artifacts

The host command accepts the verified single-caller component report:

~~~sh
python3 -I -S -B tests/test_disk_init_anon_start.py \
  --native-report build/disk-init-anon-start/report.json \
  --output build/disk-init-anon-start-host
~~~

The report retains source and tool identities, original native object identity,
complete relocated caller-text binding, loaded-text readback, both outputs of
every native control compilation, commands and their exact standard streams.
The C observer is linked through sealed copies of the two verified input files;
the actual privileged provider is absent from this host shared object.

The compressed trace retains full before/after guarded roots for all 107
production calls and all 16 controls. A separate saved-record pass recomputes
every oracle result and every expected discrepancy without executing native
code or adding call credit. The attempt journal is written before each call.

Actual privileged success, the complete unchanged VM dependency layer,
physical ownership, exact-image stack usage and PC/Q35 boot behavior belong
to the separate runtime campaign. These host tests cannot satisfy them.
Full Linux acceptance remains HOLD.

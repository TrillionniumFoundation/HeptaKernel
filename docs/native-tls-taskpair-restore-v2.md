# Typed retained-pair TLS restore v2

This separately versioned HIA caller connects the frozen v2 transfer guards to
the original typed TLS snapshot and SET providers. It restores incoming cached
FS and user-GS values in order while keeping both complete original owner roots
read-only. It deliberately stops in TLS_READY_AWAITING_CR3: a zero wrapper return
does not authorize a CR3 change, task activation or architectural user return.

The original TLS owner, typed provider sources, compiler locks, zero-TLS task
authorities, mixed-object gate and fixed stack policy are unchanged. The default
production 101-object image is unchanged. Whole Linux remains **HOLD**.

## Actual component qualification

| Observed item | Result |
| --- | --- |
| Native graph | 8 complete objects, 37 ABI records, 17 calls |
| Existing gate capacities | 24 objects; 1,024 ABI records |
| New wrapper compilation | Two complete byte-identical objects with empty PATH |
| Fixed component stack requirement | 49,168 / 65,536 bytes |
| Explicit ordinary host graph | 4 objects, 16 ABI records, 7 calls |
| Ordinary outer calls | 332 |
| Calls by entry | 49 initialize, 98 observe, 169 restore, 16 activate |
| Accepted / refused synthetic-data controls | 134 / 198 |
| Same-allocation calls | 163 |
| FAILED-state reentry refusals | 67 |
| Controls ending FAILED with possible partial writes | 99 |
| Complete backing / guard bytes compared | 2,177,920 / 212,480 |
| Saved complete records replayed | 332 |
| Synthetic activations | 16 |
| Privileged host calls / actual task switches / guest boots | 0 / 0 / 0 |

The native graph keeps the six original TLS frame/owner/provider objects intact,
adds the previously published transfer guard object and this one new wrapper.
The host graph uses the exact wrapper and transfer objects with two separately
identified data-only provider objects. No original privileged provider is loaded
on the host. These ordinary fixtures provide controlled snapshots, receipts and
full returns; they do not perform MSR writes or authenticate protected origins.

Source, full native and host reports, every call record, complete objects and
linked/shared ELF bytes, commands, producer identities, independent saved checks
and member-by-member archive reread are in
[the restore capsule](../validation/tls-taskpair-restore-v2-20261221/README.md).

The earlier published transfer qualification remains a separate batch:
[transfer v2](native-tls-taskpair-transfer-v2.md).
The newer TLS-aware default authority and actual dual-CR3 fixture are separate
increments. Their compilation, ordinary controls and guest outcomes are not
counted in this component's totals.

## ABI and sequencing

The export is native_tls_taskpair_restore_v2. It accepts three disjoint roots:
outgoing original owner/frame work read-only (1,280 bytes), incoming original
owner/frame work read-only (1,280 bytes), and mutable transfer state (3,584 bytes).
Its authored source has no x86 operation, arbitrary address conversion or pointer
fallback. The exact imports, call counts, effects and root lengths appear in
[the ABI](../compatibility/tls-taskpair-restore-v2-abi.json).

The caller executes:

1. The original v2 prepare guard validates both settled owners and the observed
   outgoing hardware, freezes both complete 1,280-byte roots, and clears old
   receipt storage.
2. The original typed snapshot provider fills the fresh 32-byte snapshot. The
   caller retains the complete u64 return; snapshot_ready compares it and every
   snapshot word against the outgoing cache.
3. The original typed SET_FS provider receives the prepared expected snapshot,
   incoming cached FS base, and dedicated 128-byte receipt. fs_finish binds the
   complete current return and all 16 receipt words.
4. The original typed SET_GS provider receives the updated expected snapshot,
   incoming cached user-GS base, and its own 128-byte receipt. gs_finish binds
   the complete current return and every receipt word.
5. Success leaves phase 6, TLS_READY_AWAITING_CR3. A separately protected caller
   must install the destination CR3 and present an actual activation witness to
   the existing activate guard before any selected-frame return is possible.

Incoming and outgoing task identity, incarnation, epoch, generation, cache and
frame-tail bytes are not writable through this wrapper. Restoring cached TLS is
not another Linux SET request and does not increment either task's SET generation.

## Refusal and partial writes

Preparation rejects pending, failed, malformed or stale owners. Shape and phase
refusals grant no permission. A fresh-snapshot mismatch enters FAILED with no
SET write yet attempted. After either SET attempt, uncertain current returns,
receipt mismatch, or frozen-owner drift enter FAILED with
partial_write_possible set.

The two MSR writes are not an atomic transaction. The wrapper supplies no
rollback, reset, reinitialization or recovery operation. FAILED refuses further
restore and activation; a future recovery path needs a separate proof of actual
hardware state. The guard cannot make an already attempted architectural write
disappear by altering the owner cache.

The ordinary matrix includes selected bases 42 and 43 producing distinct full
returns (-ESTALE and 1 shifted left by 32), base 44 producing a wrong receipt
version, fresh snapshot drift, stale old APPLIED receipt bytes, pending/failed
owners, shape errors and repeated calls on the same allocation. This explicitly
tests that low 32 zero bits cannot hide a nonzero full return.

Ordinary records alone authenticate no task or hardware. Protected use still
requires immutable configuration, genuine entry capture, exact CR3/GS/stack
origin, complete root ownership, and exclusion during the two writes, CR3
installation and activation. SMP, migration, NMI/nested entry, asynchronous
preemption and postwrite recovery remain outside this component's qualification.

## Reproduction

Supply freshly verified native reports from the same frozen source checkout and
the existing exact qualified compilers. The native builder fully verifies the
original frame graph and the transfer graph before adding the wrapper.

~~~sh
python3 -I -S -B tools/author_tls_taskpair_restore_v2.py --check
python3 -I -S -B tests/tls_taskpair_restore_v2_build_support.py \
  --frame-native-report /absolute/frame-native/report.json \
  --transfer-native-report /absolute/transfer-native/report.json \
  --output /absolute/new/restore-native
python3 -I -S -B tests/test_tls_taskpair_restore_v2_host.py \
  --native-report /absolute/new/restore-native/report.json \
  --output /absolute/new/restore-host
python3 -I -S -B tests/tls_taskpair_restore_v2_build_support.py \
  --verify /absolute/new/restore-native/report.json
python3 -I -S -B tests/test_tls_taskpair_restore_v2_host.py \
  --verify /absolute/new/restore-host/report.json
~~~

The last two commands verify saved qualification and replay complete records
without additional subject calls. Decoder identity is part of the original stack
report. To replay a recorded report, use its recorded executable and private
library environment; replacing it with another system decoder is a provenance
failure even if the numerical stack result happens to agree.

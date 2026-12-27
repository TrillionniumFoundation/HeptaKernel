# Native owner registration retirement v6 — retained r5 evidence

This bundle records metadata retirement after the actual v5 IRQ/IRET teardown.
It does not free the old task stacks or qualify allocator placement, production
integration, general concurrent reclamation, or full Linux acceptance.

## Accepted measurements

| Measurement | Accepted r5 result |
| --- | ---: |
| Native compiler executions | 14 |
| PC/Q35 guest boots | 6 |
| Genuine original hardware IRQs | 48 |
| Checked registration-phase public native calls | 114 |
| Actual native retirement (`f38`) invocations | 38 |
| Successful registration retirements | 2 |
| Native admission refusals | 34 |
| Injected partial-clear quarantines | 2 |
| Retained-data test methods | 18, zero skips |
| Newly executed HIA compilers or guests in saved replay | 0 |
| Assembly/link/conversion operations in saved replay | 3 / 3 / 3 |

The native positive case makes 45 public calls on each machine, including all
18 public exports. Ordinary raw-frame and quiet predicates are explicitly
allowed to succeed; they do not grant a lease. Both negative cases make six
calls on each machine and stop with their required refusal/quarantine state.

The canonical registration receives a nonzero tombstone and nine zero words;
both saved-frame slots become zero. The shared lease cell moves from the exact
released value 4 to its existing exhausted value `2^64 - 2`; owner generation
remains 8. Retained valid registration copies cannot reacquire that cell. All
32784 old task-allocation bytes, including the native restore's old return
records, remain permanently allocated and unchanged by this operation.

## Files and integrity

`native-owner-registration-retire-v6-evidence.zip` is 6282280 bytes with SHA-256:

```text
3266e8bb2314c5290a08414020750d36ebdac6d88433d5326b62e0515b2893a8
```

Its 867 unique members comprise the exact final 44-file source closure, all 190
final run artifacts and the full final report, native compiler input/output,
whole native objects and ELF images, raw QMP wire and parsed journals, CPU traces,
physical dumps, unit/replay logs, qualification receipts, and complete retained
r1–r4 diagnostic trees. `MANIFEST.json` binds every other member by length and
SHA-256. The original failed r1 and r2 runs receive no accepted execution credit.

The final full report is `run/report.json` inside the archive: 3862578 bytes,
SHA-256 `be0a1a593142cc0898ca6b11651059d233a8f3d5ec6b52dc80215eded1590008`.
The small `report.json` beside this README is a summary and archive receipt.

Executable compiler/QEMU environments are not bundled. Their exact identities,
qualification reports, locks, and captured QEMU manifest are retained. The RF
compiler was freshly bootstrapped from the clean pinned upstream source and
matched its existing lock. This is retained experimental evidence, not signed
attestation.

## Verify

From the repository root, the following verifies the archive/source closure and
runs all 18 controls, including semantic corruption of freshly rehashed actual
guest measurements:

```sh
python3 -I -S -B tests/test_x86_owner_registration_retire_v6.py
```

A saved full replay in the retained ai395 environment is:

```sh
python3 -I -S -B \
  /home/qq/hkdc873-owner-registration-v6-campaign-r5/repo/tests/test_x86_owner_registration_retire_qemu_v6.py \
  --verify-report /home/qq/hkdc873-owner-registration-v6-campaign-r5/run/report.json
```

The saved verifier reassembles, relinks, and converts all three images using
retained absolute tool paths, then compares complete output bytes and replays
all six measurements. It starts no new HIA compiler or guest.

The exact API, one-BSP/IF0/no DMA-NMI premises, native operation ordering,
negative controls, failed rounds, reproduction, and remaining allocator/SMP
boundaries are documented in
`docs/native-x86-owner-registration-retire-v6.md`.

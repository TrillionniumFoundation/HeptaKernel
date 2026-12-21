# Native callback-dispatch runtime101 checkpoint

Date: 2026-12-21.

This checkpoint records the first finalized **101-object** default runtime.
Its native build used `095082562a9c4fc67e17f529573f89a807e31a37`; finalization
and independent saved verification used
`da1cecae9398b35a11d873db47bac05c249797a9`. No guest result from the
100-object predecessor is transferred to this image.

## Executed results

| Scope | Observed result |
| --- | --- |
| Native dispatch host campaign | PASS: 885 ordinary-buffer, 232 protected-dispatch and 8 compiled-control calls; 1,125 total |
| Original finish provider | Reused object at index 90; 261 provider calls, including 203 admitted calls |
| Runtime image finalization | BUILT: two complete production readbacks; no recompilation or guest execution |
| Independent saved verification and inventory | PASS: 101 native objects, 25 assembly CALL sites, 548 captured inputs |
| Boot-stack controls against this runtime | PASS: 48 actual rejections; maximum 20,320 bytes, required 65,056, capacity 65,536 |
| Eight offline regression suites | PASS: 260 cases; no native or guest execution credit |
| Repeat-decoder controls | PASS: 12 positive and 32 negative controls; separate from the 260 cases |
| Native runtime101 guest campaigns | Pending at this checkpoint; zero successful boots or syscalls credited |

The original build failed during its first complete readback with
`OSError(122, 'Disk quota exceeded')` after all native objects, both ELF images
and four stack proofs had been produced. The original FAIL report remains
unchanged. The reviewed finalizer used a private writable temporary directory,
repeated complete production verification, retained the full artifact
manifest and published a separate create-only BUILT report.

Both ELF images are bound in [checkpoint.json](checkpoint.json), together with
the original FAIL report, finalizer, native-host report and process identities.
The complete 38,067,381-byte finalized report, 21,936 build artifacts and
full process logs remain on the named operator host; this directory is a
compact identity checkpoint, not a complete public reproduction archive.

## Scope and remaining work

The default assembly now transports the complete bridge result from RAX into
the sixth HIA dispatch argument. The original finish provider, predecessor
object ordering, stack capacities and proof margins are preserved. The
[implementation contract](../../docs/native-disk-init-callback-dispatch-runtime.md)
and [finalization contract](../../docs/disk-init-runtime-finalization.md)
describe the exact checks and recovery boundary.

Actual image-binding, stack and full normal/read-only guest campaigns are
running separately. Timer, loader-refusal, remaining binding campaigns and
the full target matrix are not credited by this checkpoint.
`runtime_qualified=false` and `full_linux_acceptance=HOLD` remain unchanged.

The current whole-Linux ledger still has 17 gates (12 in progress, 5 not
implemented), 422 syscall rows (40 in progress, 382 not implemented) and
347 families (3 in progress, 344 not implemented). Its inventory and full
rewrite flags remain false.

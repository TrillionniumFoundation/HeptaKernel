# Shared user-copy planner at the public service entry

The HIA service exports `native_disk_init_usercopy_plan` with the existing
six-word ABI: a 64-byte readonly request, a 65,600-byte readonly owner root,
and a 192-byte mutable plan. It produces `HKUCP002` plans spanning the initial
claim, anonymous mappings and heap pages. The common mapping epoch comes from
owner offset 360. Heap-only mapping changes therefore invalidate prior plans;
byte-only break changes preserve their identity.

The public entry is derived from `disk_init_shared_usercopy_plan.hepta` by
changing its two exported-name occurrences. Function bodies, ownership
admission, complete `u64` results and refusal preservation remain byte-for-byte
identical. This introduces no adapter call or extra native frame. The builder
checks exact native text equality with the shared planner object.

The ordinary graph contains this service and the existing combined ownership
provider: two objects, three ABI records and one external call. The existing
24-object native prelink gate admits it without changing its limits.

## Matching physical consumer

The service must replace the old planner together with
`disk_init_shared_usercopy_transfer.hepta`. Both use plan version 2, the same
initial/anonymous/heap owner kinds, and the common epoch at offset 360. The
transfer rechecks actual page-table leaves and the common epoch before its
first physical store. The old anonymous-only transfer accepts a different
protocol and is not a substitute.

The build support seals the exact three objects into a separate analysis ELF
to bind their text and measure each public export's complete reachable stack.
The privileged transfer is independently inspected under its existing kernel
profile; it is not passed to the ordinary gate and the analysis ELF is never
loaded by the host campaign. Its stack results retain the original fixed
65,536-byte policy and exclude the future outer runtime caller's stack debt.

## Native qualification

The host campaign executes the admitted public service against the independent
shared ownership and interval oracle. It compares every byte of all three
roots, including every refusal's unchanged plan. The corpus covers heap and
anonymous ownership, missing pages, readonly mappings, invalid roots, invalid
requests, partial prefixes, global-epoch exhaustion and byte-only heap changes.

Eleven additional calls keep the same three native allocations alive across
heap growth, byte-only changes, shrink, replacement, stale epoch refusal,
request refusal and successful reuse. Caller edits are retained as explicit
byte assignments and every previous result remains the next plan buffer's
input. These fixtures supply serialized owner snapshots; they execute no
physical allocator or mapping publication.

Six independent child processes place exact active root ends at inaccessible
guard pages and protect both input roots against writes. Nine further calls
provide entirely inaccessible pointers with invalid root lengths and require
the complete `-EINVAL` result before any load. Three separately compiled wrong
HIA modules exercise owner-refusal suppression, truncated error results and
selection of the old anonymous epoch. Their actual differing results are
saved independently of correct-module call credit.

The saved reader reconstructs every expected plan from retained input bytes,
checks allocation continuation, all protected receipts, all incorrect-module
observations, object/text/compiler/source bindings and counts. Its corruption
controls must reject altered custody, errors, text identity or execution credit.

```sh
python3 -I -S -B tools/author_disk_init_shared_usercopy_plan_service_v1.py --check
python3 -I -S -B tests/disk_init_shared_usercopy_plan_service_v1_build_support.py \
  --plan-build-report /qualified/shared-plan/report.json \
  --transfer-build-report /qualified/shared-transfer/report.json \
  --output /fresh/public-service-build
python3 -I -S -B tests/test_disk_init_shared_usercopy_plan_service_v1.py \
  --build-report /fresh/public-service-build/report.json \
  --output /fresh/public-service-host
python3 -I -S -B tests/test_disk_init_shared_usercopy_plan_service_v1_saved.py \
  --report /fresh/public-service-host/report.json --controls
```

The corresponding Make targets are `build-native-disk-init-shared-usercopy-service`,
`test-native-disk-init-shared-usercopy-service` and
`verify-native-disk-init-shared-usercopy-service`. Their report/output variables
are declared in `tools/shared_usercopy.mk`.

The ordinary service and matching physical transfer still need to be composed
with the prepared VM frame, shared configuration, cold caller, final image,
actual owner allocation and runtime stack. Host calls do not establish physical
copying, fault recovery, interrupt safety, SMP lifetime or default-runtime
adoption. Full Linux acceptance remains **HOLD**.

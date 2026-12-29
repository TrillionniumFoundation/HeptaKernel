# Pure HIA private FD/image/startup-stack evidence

This component joins the retained FD and ELF owners to the ordinary vector
owner in one private plan. It does not route default syscall 59, capture
actual default-layout user pointers, or publish a live image.

The strict native graph has nine objects, 21 ordinary ABI records and 12
external relocations. Eight provider objects remain complete and unchanged.
Both new exports include all provider calls in the measured standalone stack
policy; the maximum requires 56128 of
65536 bytes. No actual runtime callback stack is claimed.

Actual original native calls: 305. Four separately compiled
provider outcomes verify full-width failures and malformed zero-status output.
Two separately compiled bad callers return normally and are detected.
Saved replay checks all 311 complete guarded records
without executing additional native calls.

The capsule contains native-build/, native-observations/ and saved-replay/.
All 1783 regular members, totaling 97932528
uncompressed bytes, were compared in full after compression. The manifest
records every member's size and SHA-256.

External qualified toolchains and the retained vector-build report keep their
recorded absolute paths and are not bundled. The complete retained vector
object, its duplicate compiler outputs and its source are copied into this
new build. The capsule is not declared independently relocatable.

See docs/disk-init-production-exec-plan-v1.md and the ABI JSON for ownership,
ordering, failure semantics and reproduction commands.

default_runtime_adopted=false, actual_capture_implemented=false,
guest_executions=0, actual_image_replacements=0; Linux acceptance remains HOLD.

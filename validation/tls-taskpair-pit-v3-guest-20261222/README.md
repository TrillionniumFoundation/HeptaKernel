# Nonzero-TLS PIT guest evidence — 2026-12-22

The authoritative full matrix is **PASS**: eight positive PC/Q35 boots execute
68 actual PIT task transfers and 76 hardware IRQs after 128 warmup syscall
captures. Both retained tasks complete all eight user observations per positive
boot. Six separate deliberately defective boots execute ten hardware IRQs and
receive zero positive transfer credit. Default runtime connection is false;
whole-Linux acceptance remains **HOLD**.

See [the implementation and reproduction procedure](../../docs/native-tls-taskpair-pit-v3-guest-20261222.md)
for exact ordering, interfaces, controls, stack bounds and the five qualified
input reports. The seven images bind 21 complete HIA subject objects, 336,446
native text bytes, eleven typed objects, 57 ABI records and 21 typed calls.
All fourteen captures total 21,277,112 bytes. The frozen source inventory has
337 files. Saved replay passes all fourteen runs with zero new subject calls,
compiler invocations or guest executions.

## Exact retained payload

`native-guest-raw.tar.xz` retains **5,352 complete files** with **138,126,707
uncompressed payload bytes**. It occupies **4,150,412 bytes**. Its SHA-256 is:

```
68337a5603445ec5b1670af75e36847e49090632f03568f3ef09b4d3c8fff2a5
```

The archive contains the entire formal guest R1 run, seven ELF64/ELF32 image
pairs, native admission gate artifacts, fourteen complete raw publications and
CPU traces, exact commands, 337 frozen source copies, all five prerequisite
report run directories and their recursively referenced bounded TLS producer
runs. Both independent reviews and the full matrix review's working directory
are retained, along with Make source/dry-run/saved-verification outputs. Seven
publication source files are copied separately. Delivery additions do not
retroactively change any native or guest input inventory.

The original preflight R1/R2 directories remain diagnostic history. R1's linked
ELF lacks the required absolute subject-size symbol. R2's linked ELF is refused
by the unchanged stack analyzer on signed `jl`. Neither executed a guest.
`delivery/make-and-history/history-readback.json` independently rereads those
two linked-image blockers. The complete successful PC preflight R3 capture is
also retained: its one boot, two transfers and three IRQs stay outside the
formal R1 matrix counts. Review of that saved capture rejects 82 snapshot and
14 CPU-trace mutations with no new execution.

The full-matrix independent review verifies every current/frozen input and
294 complete native object bindings: 21 objects across seven images and two
ELF forms. It rechecks all fourteen complete captures and CPU traces. Its
initial reviewer-only generic-parser diagnostic and corrected review script
are preserved; no subject code changed and no extra guest was executed.

## Additional qualified-producer gate

The publication saved target invokes
`tests/tls_taskpair_pit_producer_binding.py`. This additive checker first runs
the unchanged original verifier. It then derives eleven typed roles and ten
raw terminals from the five qualified producer reports and requires exact
equality with every image's original role order and complete gate-ordered
object array. The checker passes all seven images and 147 object selections.
Its source and full PASS receipt are retained separately from the frozen guest
report, and it performs zero new guest or native subject executions.

The original combined producer-composition control receipt is retained without
editing. This publication uses only its V3 report entry: three saved mutations
of typed-role order, raw-terminal order and object identity are all refused.
No result belonging to the separate V4 report is counted in this V3 evidence.

Compiler installations, system build tools and the QEMU runtime remain external
qualified prerequisites. This is a bounded evidence archive, not a backup of
every tool installation. All original report paths and hashes remain unchanged.
Extraction does not silently relocate saved reports or transfer earlier
source/image qualification to a new image.

## Readback and reproduction

`archive-members.json` records every member's archive path, original path,
length, mode and SHA-256. `archive-readback.json` records full decompression and
member-by-member verification, with no omissions or unexpected entries.
`source-manifest.json` separates the authoritative 337-file guest inventory
and original source-copy identities from delivery sources.
`summary.json` records exact positive/control counts, all stack reports,
prerequisite identities, producer-binding receipt and independent reviews.

Verify the archive without executing the subject:

```sh
sha256sum validation/tls-taskpair-pit-v3-guest-20261222/native-guest-raw.tar.xz
xz -t validation/tls-taskpair-pit-v3-guest-20261222/native-guest-raw.tar.xz
tar -tJf validation/tls-taskpair-pit-v3-guest-20261222/native-guest-raw.tar.xz
```

For complete saved replay, retain/recreate the qualified report/tool paths or
build fresh prerequisites using the linked procedure. The full Make target
runs all seven cases on both boards and forwards no subset flags. The saved
target performs the original and additive producer checks in one invocation:

```sh
make -f tools/tls_taskpair_pit_v3_guest.mk verify-tls-taskpair-pit-v3-guest-saved \
  TLS_PIT_GUEST_REPORT=/absolute/completed/tls-taskpair-pit-v3-guest/report.json \
  TLS_PIT_GUEST_BINDING_RECEIPT=/absolute/new/tls-pit-producer-binding.json
```

Default runtime task leases, complete syscall dispatch, wait/exit resource
reclamation and default image adoption remain separate integration work.
Earlier native/host and zero-TLS PIT evidence retains its original identity.

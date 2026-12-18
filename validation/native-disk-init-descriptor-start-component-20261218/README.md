# Native HIA descriptor-start component — 2026-12-18

This checkpoint adds the six completed standalone component files on top of runtime94 source `78e406b69b839ae5133cd40a5f8eed0489d45afe` and preserves the qualified runtime93/runtime91 publication from main `bd4060f29d072f6f406da60d04550220a3ee96d5`. The integrated runtime95 backend is developed separately and is not included in this component checkpoint.

## Implemented behavior

`native_disk_init_descriptor_start` accepts three pairwise disjoint views: a 2,128-byte read-only request, a 4,216-byte mutable IDT/TSS plus observation aggregate, and a 72-byte mutable GDT. HIA validates all three exact lengths before touching any root, wraps the invocation counter at offset 4,200, borrows the original 4,200-byte table region for the unchanged descriptor-table provider, releases that loan, and publishes the provider's u32 result as a zero-extended u64 at offset 4,208. The provider body and compiler profile locks are unchanged.

## Completed checks

- The two-object closed graph has three ABI records and one rel32 call. The existing 24-object admission capacity is unchanged.
- Standalone stack analysis measures 5,496 bytes, or 5,504 including one external call return, with 20,608 bytes required by the existing 3× plus 4,096-byte policy. This is a component measurement; the complete image still needs its own stack proof.
- The host campaign passed 892 actual coordinator calls and 10 separately compiled incorrect-coordinator checks, for 902 native calls in total. It checks all 256 target positions independently, counter wrapping, previous-status visibility, exact buffer preservation, provider effects on refusal, and the valid u32-return ABI when upper RAX bits are nonzero.
- The bounded layout preflight passed in ELF64 and ELF32 with nine rejected layout controls. It uses explicitly unexecuted stubs and provides no full-kernel or guest execution credit.

## Evidence and limits

`component-validation.json` is the exact original summary receipt. `component-evidence.json` contains the exact receipt and the complete component, host and layout reports as deterministic gzip plus base64; each record carries compressed and uncompressed SHA256 and Git blob identities. A separate root readback independently decompressed all three reports and matched those identities before publication. Raw compiler trees and execution outputs remain at the original ai395 paths recorded in `reports.json`; this checkpoint is a compact report publication, not a complete portable build archive.

Full runtime95 linking, production transport, complete image binding, stack checks and guest campaigns remain pending at this checkpoint. Privileged host executions and guest executions are zero. Full Linux acceptance remains HOLD.

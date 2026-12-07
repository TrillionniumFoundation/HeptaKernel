# Native CPL3 page-fault evidence custody — 2026-12-07

**PFE01 dev2 completed 46 qualified checks and retained 2 explicit architectural
FAIL results. The archived PFE02 diagnostic has only one executed PC read/write
result. It has not completed the two-board campaign.** This directory preserves
those different evidence states without giving incomplete or failed work
qualification credit. Full Linux acceptance remains **HOLD**. The publication
uses the fully executed PFE01 fixture/checker; PFE02 remains an archived
development version. References to `current_pfe02` or `current-source-snapshot`
in the immutable archive describe the source state at archival time, before
the root integration restored the release test files from dev2 original bytes.

This archival pass ran no guest, compiler, fixture or implementation test. It
performed file reads, compression, hashes, source comparisons and archive
readback. Entry, callback, overlay, lock and checker implementation bytes were
not changed by archival. The documentation was updated to state the existing
evidence limits.

## Recorded campaigns

| Original directory | Diagnostic | Existing results | Credit and status |
| --- | --- | --- | --- |
| `pf-user-work/campaign-dev2` | PFE01 | 30 normal/refusal PASS; 16 compiled-defect DETECTED; 2 reserved-PTE FAIL; 48 actual guest processes | 46 qualified checks; the 2 FAIL records have `qualified_credit: false` |
| `pf-user-work/campaign-dev1` | PFE01 | 30 PASS and 2 reserved-PTE FAIL; 32 actual guest processes; no compiler-control campaign | Original overall FAIL retained unchanged; no additional final credit |
| `pf-user-work/walk-dev1` | PFE02 | One `read-write` PC PASS; one actual guest process | Single development result; PFE02 two-board qualification INCOMPLETE |

The workspace prefix for these original directories was
`/workspace/scratch/b311cb19d327/`. Their complete file trees, frozen source
snapshots, build bindings, images, raw frames, traces, process receipts and
stdout/stderr are retained in the archive. All 81 campaign process receipts
record exit 33 without timeout. Exit status alone is not the qualification:
the original checker results and raw observation bindings remain available.
Earlier development pilots are separately retained and receive no extra credit.

The 30 dev2 normal/refusal checks are 15 cases on PC and Q35. They cover two
actual nonpresent read/write faults, unaligned user stack and arithmetic flags,
selected-return and GS probes, third-page exhaustion, present write protection,
unexpected page ownership, selected/capture alias refusal, live IF refusal,
descriptor/callback absence, and invalid selected frame pointer/CS/IOPL.
The 16 controls are eight compiled defects on the same two boards: wrong CR2
register, swapped capture GPRs, swapped restore GPRs, missing CLD, missing IRET,
raw-RF rejection, wrong error offset and missing return SWAPGS.

## Explicit failure and unexecuted work

Both PFE01 campaigns retain a reserved-PTE experiment whose observed error is
12 (`U|RSVD`, P clear), while the stated Intel SDM expectation is 13
(`P|U|RSVD`). Dev1 remains an overall FAIL. Dev2 keeps the same experiment as
two explicitly unqualified FAIL records and correlates the actual refusal and
hardware observations separately. The native error mask was not relaxed.

Those PFE01 records include raw CR2/error, actual CR3, retained leaf tables,
trace, linked-image bindings and the locked QEMU identity. **No reserved-PTE
case has executed the PFE02 additions that record the complete four-level walk,
fault instruction bytes and CPUID physical-address width.** The single PFE02
read/write result does not supply that missing reserved-PTE evidence. Root-cause
attribution remains unresolved; these records do not establish a QEMU defect.

The following remain unexecuted in this evidence set:

- The full PFE02 PC/Q35 normal/refusal campaign.
- The PFE02 eight compiler controls on both boards.
- Reserved-PTE observations with the PFE02 walk/code/CPUID additions.
- A campaign through the newly integrated main Make/CI PF entry point.

Main Make and CI integration are managed separately and are not a claim made
by this archive.

## Source versions and exact differences

`source-versions.json` records every SHA-256 and archive member. The HIA entry,
HIA callback, authoring source, compiler overlay, bootstrap, profile lock and
compiled-control builder have identical bytes in dev1, dev2, the single PFE02
run and the current source snapshot. In particular:

| Production source | SHA-256 |
| --- | --- |
| `src/x86_native_pf_user.hepta` | `f6e69b371ce3777dd6190c09761ed6c6c36c09630e0ed8aa3d678ce1bb0130e7` |
| `src/x86_pf_demand_zero.hepta` | `6e944b185b5d111cef69d00b537c7fd51666afcfe62712fd679c135c6e68bcfc` |
| `tools/hia_pf_user_overlay.py` | `dfc8e673cc954d73b7a48acd5683b063db12cb641f83f33700540923d9dc6d4c` |
| `tools/bootstrap_hia_pf_user.py` | `c6329cf3d68da649370ec204313f5a15d90993657ad29960a0a6ff41ce78a8fa` |
| `compatibility/hia-pf-user-toolchain-lock.json` | `76ea037ad9702070b6bd0c35db7f07a084811c0007be85872ed77af08d10d4a2` |

| Diagnostic source | Dev1 | Dev2 PFE01 | Current PFE02 / single PC |
| --- | --- | --- | --- |
| `tests/fixtures/x86_pf_user.S` | `e0a4bc4a69238a4900fbc57221a486aaa2d4697b8b1784218c3be781264843c1` | Same as dev1 | `27ab7182a367230852c4c54b303c69b60a393b04695c8588e550886bca03902f` |
| `tests/test_x86_pf_user.py` | `149bd74009153e053fbcd55f7431393ca30ab82789fe8692c7aebfd32a0db520` | `1cbca974f7871fe136ed63bb48805b5084a573cf887bfca5c31f357f5db38dc8` | `bb444a9b2b7fde826e42f27c14f795c58964387080bd08938b74c9bf5bf723b3` |

Dev1 to dev2 changes the checker classification: the reserved-PTE experiment
moves into explicit `exploratory_failures`, retains FAIL and zero credit, and
correlates its observed error 12 separately. Observation labels distinguish
callback records, copied selected RF evidence, and actual native IRET retries.
The complete text difference is `checker-dev1-to-dev2.diff`.

Dev2 to PFE02 changes only the observer/checker instrumentation and dependency
binding. The record grows from 66,277 to 66,349 bytes by adding nine qwords:
linear address, CR3, PML4E, PDPTE, PDE, PTE, PTE address, instruction first qword
and CPUID maximum physical-address width. The checker verifies these fields,
retains observer disassembly and user-code bytes, pins the QEMU ELF, adds main
Makefile to the snapshot, requires exact correlation of all exploratory FAIL
records and removes an unused callback mutation helper. Exact text differences
are `fixture-pfe01-to-pfe02.diff` and `checker-dev2-to-pfe02.diff`. Both complete
fixture versions and all three checker versions remain in the archive.

## Release bootstrap

The complete existing `toolchains/pf-user-compiler-final` release bootstrap is
retained, together with the earlier development bootstrap. The release reports
record three native generations, two rebuilds with empty PATH, 48 profile
refusals and eight byte-identical original-profile objects. The archival pass
compared the candidate, all three compiler executables and all three B images
against the profile lock without executing them.

- Compiler SHA-256: `f4fc8dabd1784a05e67cddfaddfba6b15a56a48d2329120a41112937f7a507e7`.
- Candidate source SHA-256: `8b5e554b12b64b36dd48efd8742fe6e4e5085270a61001619e7e170fd574912d`.
- B1/B2/B3 SHA-256: `56a995accabdec63350c9db283e3373e98843e852b0565e2b6021692bb81d387`.

## Custody and reading the archive

`originals.tar.xz` has 6,388 regular-file payloads, totaling 116,044,240
uncompressed bytes. The archive is 2,257,820 bytes, SHA-256
`13efe7e6e15a0f9fd2044c6f2461f95a5e051ab9209da599c7f3387025430d46`.
`manifest.json.gz` records each member's path, size, mode, SHA-256, origin and
evidence role. Archival readback checked every member and compared it directly
with its original file. `readback.py` provides a second, portable readback using
only this directory; it never imports or executes the campaign code.

```sh
python -B validation/native-pf-user-20261207/readback.py
```

The main archive prefixes are `qualified-pfe01-dev2`, `failed-pfe01-dev1`,
`single-pc-pfe02-walk-dev1`, `release-bootstrap`, `development-bootstrap`,
`development-pilot`, `diagnostic-versions`, `current-source-snapshot` and
`custody`. Compressed report companions contain the unchanged original report
bytes. `artifacts.json` inventories this directory's companion files and their
hashes; `summary.json` states qualification counts and pending work.

This slice assumes an exclusive mapped capture stack selected by TSS RSP0 and
excludes nested faults, NMI and SMP. It qualifies a bounded two-page demand-zero
callback, not general VM. Hardware #PF raw RF, copied selected-frame RF and
bound native IRET are distinct evidence layers. User PUSHFQ does not directly
observe return-instant RF. No physical-hardware or full-Linux qualification is
claimed.

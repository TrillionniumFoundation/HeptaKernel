# Native disk-init activation and initial context evidence — 2026-12-11

This capsule retains the third batch's completed source-bound qualification of
native HIA IDTR/TR activation and initial GS descriptor/user-frame publication.
The selected campaign is PASS. **Full Linux acceptance remains HOLD.**

## Selected results

| Evidence | Verified result |
| --- | --- |
| Context host main trace | 1,031 calls: 259 accepted, 772 refused; 337,843 complete root bytes compared |
| Protected context calls | 5 additional calls, including read-only refusal roots and exact-end guards |
| Compiled incorrect publishers | 2 controls rejected; original control objects and reports retained |
| Normal-media guests | 12 PC/Q35 boots; 308 SYSCALLs and 308 completed returns |
| Read-only-media guests | 12 PC/Q35 boots; 308 SYSCALLs and 308 completed returns |
| Process guests | 6 PC/Q35 boots; 150 SYSCALLs, 144 completed returns, 54 fstat calls |
| Combined final guests | 30 boots, 766 SYSCALLs, 760 completed returns |
| Actual activation | Every guest retains call/status words `[1, 0, 1, 0]` and raw IDTR/GDTR/TR state |
| Initial context | 14 complete publications; 16 earlier-refusal paths suppress publication |
| Parser regression | 3 raw QMP examples, 15 accepted formats, 90 malformed controls, 24 wrong hardware states |
| Cache reuse | Exact selected report/image preserved; no new revision or guest boot |

The native image contains 47 objects: a 32-object ordinary graph (70 ABI records,
46 relocations; capacity 32), an eight-object boot graph (11 records, three
relocations; capacity 24), and seven independently bound standalone objects.
The runtime contains 17 external assembly call sites. The ordinary gates are
unchanged in capacity; this is not a unified 47-object or mixed-profile gate.
Assembly still owns the architecture entry adapter and early CPU transitions.

Selected revision: `20261212T040556Z-223466fd5c63`.
The ELF32 boot image SHA256 is
`4ea3eac6e2ee920a8a78c08978fb5be941c6ca993d1659fbdd619fdc52da8101`; the exact report SHA256 is
`ad9e64e6b869534b0944b084ab3ea5bd04506ebc838bd15b96cf103fc901dc40`.

## What the independent replay checks

The replay imports no original kernel/test implementation and starts no native
function or emulator. It reads raw QMP JSONL responses by matching request IDs,
preserves the actual response line endings, and joins the chosen response to
the retained register snapshot and kernel-memory dump. It checks actual IDTR,
GDTR and TR fields separately from the bytes of the descriptor operands and
the GDT busy bit; cached TR flags are not interchangeable with GDT memory.

Expected runtime symbols come from retained ELF bytes. Expected program entry
and program-table geometry come from actual retained executable headers.
The replay compares the complete 64-byte context request, 88-byte startup root,
176-byte GS/frame context and 16-byte call state, including the earlier refusal
paths where generic metadata can exist before fixed-layout admission fails.
It also checks descriptor tables, ELF coordination and page-table publication
in the corrected guests. Exact replay coverage and counts are recorded in
`independent-readback.json`; diagnostic/protected/control readback is kept
distinct from new native execution.

An additional independent ELF projection checks all 47 retained object hashes
and every relocated native text byte in both linked ELF forms: 1,306,774 native
text bytes and 49 reconstructed relocations per image. Export addresses and
executable load-segment coverage are checked from the actual symbol and
program tables. Neither image is treated as an oracle for source correctness.

The standalone capsule verifier reruns both projections using only verified
archive member bytes. It does not fall back to the original absolute paths.
`replay-inputs.json` maps those original provenance paths to retained members.

## Original CRLF failure and corrected selection

The first runtime revision `20261212T040223Z-fe123cbfd43a`, initial 1,031-call
host campaign and three initial guest trees remain intact under `history-*`.
All three initial guest reports retain FAIL, their original task-register
parser error and zero qualified result records. Their QMP response strings
contain raw CRLF, which the old parser mishandled although a normalized text
file could make that same parser appear to work. The original helper and
observer source snapshots are retained separately from corrected final inputs.

The corrected runtime revision has the same image bytes and a different
source-bound report. Only the corrected `*-v2` cohorts contribute to the final
30-boot total. The initial historical host calls and failed guest attempts are
listed separately and are not added to final acceptance totals. The parser
failure-retention control mocks QEMU launch and adds zero guest executions.

## Retention and verification

The archive contains **10,077 artifacts**, totaling
**603,223,670 uncompressed bytes**. Its
**21,407,384 compressed bytes** are split into
**11 parts**, each at most 2 MiB.
Combined archive SHA256:
`3ae4cd966cfbcb41055f8fdc6a1097ba3512106efe9f8758b4f71e90e5ee2c26`.

Final source binding covers 212 source identities: 211 verified Git index
blobs and one hash-bound generated parser-control script. Frozen source bytes,
all available original `inputs/` snapshots, both runtime revisions, native
objects, compiler executables/qualification records, complete final guest
trees, initial failure trees, cache verification and raw logs are retained.
Original large reports occur inside the archive; sidecars provide concise
path/size/hash references. Host/emulator tool identities are verified, but
the entire host environment and emulator installation are not archived.

Run from any checkout containing this capsule:

```sh
python3 -B validation/native-disk-init-activation-context-20261211/verify_evidence.py
```

The verifier checks every sidecar, part offset/size/SHA256/Git blob SHA1, the
combined archive hash, every member's canonical name/mode/size/SHA256, exact
membership, XZ checksum, and archive-only independent replay. It neither
extracts nor executes archived programs. `readback.json` also records complete
rereading of original artifacts, source snapshots, manifests and tool files
after packaging. The archive and source snapshots are reproducible evidence;
their qualification remains limited to the recorded campaign.

## Scope limits

This is fixed, exclusive boot-time publication for one BSP and one init
process. The caller supplies authenticated physical provenance and excludes
aliases or concurrent observers. Publication is bytewise, without a claim
of atomic live context replacement. Captured descriptor activation does not
qualify interrupt delivery. Generic VM/process ownership, scheduling, SMP,
arbitrary execve and complete Linux syscall behavior remain outside this
campaign. Full Linux acceptance is HOLD.

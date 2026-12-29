# Owned exec argv/envp capture, version 1

The new HIA entry captures argument and environment vectors from the existing owned user address space into a private 4,096-byte window. It imports the retained ownership planner and privileged transfer entry. It does not select an executable, capture its pathname, change live mappings, publish a return frame, or replace the default runtime.

The source is `src/disk_init_production_exec_capture_v1.hepta`. Its author, machine-readable ABI, native build support, independent capture specification, native campaign and saved reader are retained with this package. Existing providers, default 101/102 sources and their frozen gates remain unchanged.

## Public interface

`native_disk_init_production_exec_capture_v1(raw: readbuf, owners: readbuf, work: mutbuf) -> u64`

| Root | Exact bytes | Access and purpose |
|---|---:|---|
| raw | 160 | Readonly complete syscall frame |
| owners | 65,600 | Readonly existing anonymous/PMM/paging/user-memory ownership prefix |
| work | 8,768 | Private capture header, frame snapshot, captured window, request, plan and staging area |

The HIA profile is `hepta.hia.program.userviews.v1`. The entry declares privilege, read, write and trap effects. It imports `native_disk_init_usercopy_plan` and `native_disk_init_usercopy` once each in the static call graph; the capture loops can call them repeatedly.

The real linked graph has four HIA objects: this entry, the existing usercopy planner, anonymous ownership provider and privileged transfer provider. The native build compares all four object text regions, all three external rel32 calls and both HIA metadata sections with the linked library. There is no claim that the ordinary prelink gate admits this mixed-profile graph: explicit metadata/import binding and full linked-byte verification are retained instead.

## Syscall classification and pointers

Classification uses the low 32 bits of raw RAX at offset 112. Low-word 59 selects exec capture; nonzero high bits do not change that choice. The complete original 160-byte frame is copied unchanged into the private result. The result's internal syscall field is the canonical number 59.

argv and envp are read from raw offsets 80 and 88 as full 64-bit pointers. Vector elements are also full 64-bit pointers. Neither those values nor string addresses are truncated. The planner validates the actual owned addresses and accessible prefixes before a transfer.

A successful capture rewrites pointers to addresses within the private consumer window at 0x600000–0x601000. These addresses describe already-captured private bytes. They are not substituted for original user addresses during ownership admission. The legacy input window itself is not an admitted source range of the retained owned-memory planner.

## Capture algorithm and publication

The entry checks exact root extents and the syscall number before touching output. Accepted calls clear the private workspace, preserve the complete raw frame, and save the current ownership generation. A zero-length ownership/transfer admission occurs even when both vectors are null.

argv is captured before envp. Pointer tables grow upward from the start of the private window; strings grow downward from its end. Every vector slot requires a complete eight-byte read. Each nonnull string is copied into the staging area through the real planner and then scanned only within the admitted copied prefix.

A NUL before an inaccessible boundary succeeds. A short copied prefix without a NUL returns EFAULT. Exhausting the available capture budget without a NUL returns E2BIG. Null vectors, empty vectors, repeated pointers, overlapping strings and a shared argv/envp vector preserve their input meaning. Empty argv is retained as empty; the downstream vector planner owns its later Linux stack normalization.

The entry checks the planner header, direction, original address, count, prefix, segment count and generation. The transfer result must equal the admitted prefix exactly. The readonly ownership generation is checked again after transfer. A positive nonzero planner status is malformed and maps to EIO; negative statuses propagate. A provider cannot report a positive status that gets mistaken for copied bytes.

The ready magic is written last. Every error after initial admission can leave private scratch changed, but never publishes the ready magic. The raw frame, ownership root and source user pages remain readonly throughout.

| Status | Meaning |
|---|---|
| 0 | Private capture is ready |
| -22, EINVAL | Wrong root shape or different low-word syscall |
| -14, EFAULT | Invalid pointer or incomplete vector/string input |
| -7, E2BIG | Private capture capacity exhausted |
| -5, EIO | Malformed provider result or changed generation |
| Other negative value | Retained provider refusal propagated |

## Private layout

| Region | Offset | Bytes |
|---|---:|---:|
| Header | 0 | 128 |
| Complete raw-frame snapshot | 128 | 160 |
| Zero padding | 288 | 32 |
| Captured vector/string window | 320 | 4,096 |
| Usercopy request | 4,416 | 64 |
| Owned usercopy plan | 4,480 | 192 |
| Copy staging area | 4,672 | 4,096 |

The header has u64 fields at offsets 0 (magic HKXAC001), 8 (version 1), 16 (raw bytes), 24 (work bytes), 32 (argv), 40 (envp), 48 (argc), 56 (envc), 64 (string bytes), 72 (table bytes), 80 (strings beginning), 88 (canonical syscall), 96 (window offset), 104 (transfer calls), 112 (generation), and 120 (ready flags 3).

The related private exec-plan input is 13,184 bytes. A future owner can copy the captured argv/envp values to offsets 9,072 and 9,080 and the 4,096-byte private window to offset 9,088 after checking the ready header. This package does not perform that owner transaction.

Real privileged use also requires valid kernel-resident roots, disjoint private scratch and the existing planner/transfer alignment and kernel-range contracts. The default owners prefix starts at the system-context root; work must be a separate aligned kernel allocation. Host buffer success with a transport double does not establish those guest-side requirements.

## Native qualification and its boundaries

The final source was compiled twice with the qualified user-views compiler and produced identical objects. The real four-HIA-object library was linked from sealed object inputs and fully byte-bound.

The final host campaign made 191 public HIA entry calls:

| Class | Calls | What was actually exercised |
|---|---:|---|
| Main capture corpus | 138 | New HIA capture, real HIA planner/ownership and an explicit C transport double |
| Downstream vector consumer | 34 | Existing real HIA vector planner receives every successful captured window |
| Real four-HIA graph | 5 | Four early EINVAL refusals and one real terminal host-IF EBUSY refusal |
| Protected child calls | 4 | Two full-root positive C-transport cases and two inaccessible-root early refusals |
| Altered HIA implementations | 2 | Actual pointer-truncation and missing-NUL wrong implementations are rejected |
| Malformed planner status controls | 8 | C planner controls prove four positive statuses map to EIO and four negatives propagate |

Main outcomes are 34 successes, 36 EFAULT, 9 EBUSY, 18 EINVAL, 38 EIO and 3 E2BIG. The main corpus records 2,537 controlled transport invocations and compares 14,203,139 complete root and source-page bytes. These are C transport observations, not successful executions of the privileged physical-copy terminal.

The corpus covers high syscall-number words, full-width pointers, cross-page vector words, partial prefixes, code/stack/anonymous ownership, readonly pages, holes, duplicate strings, table/string capacity, missing NULs, malformed ownership state and provider failures. It saves every main input, complete output, source-page before/after bytes, transport plan/event bytes, allocated root geometry and complete resident guards. All 225 loaded source dependencies were snapshotted before subject calls.

Two protected calls save full roots, traces, source pages and resident padding. The other two save only child completion and early-refusal status. PROT_NONE byte values were not observed. Saved replay checks the available receipts and bytes; it does not recreate memory protection.

## Saved verification

The saved reader blocks native payload loading, subprocess execution, exec/spawn/fork and mmap. It reconstructs all 138 cases in original order, compares complete saved roots and import traces, replays all 34 consumers, checks actual altered HIA/compiler/link bindings, verifies the eight malformed-status controls and checks the original PTY command observations.

Capture traversal/layout has a separately authored Python specification. Ownership semantics intentionally reuse the original planner oracle. The consumer uses its original independent stack model. The original vector stack-disassembly certificate is retained and byte-bound; saved replay does not rerun objdump or claim a new runtime callback stack proof.

Use fresh output paths:

~~~sh
python3 -I -S -B tests/replay_disk_init_production_exec_capture_v1.py --host-report /absolute/production-exec-capture-host-r3/report.json --acquisition /absolute/production-exec-capture-acquisition-r1.json --output /absolute/new-capture-replay.json
~~~

The content-addressed evidence capsule retains original sources, objects, compile/link streams, full observations, dependency reports, compiler qualifications, PTY records and saved-replay results. Superseded real runs are retained with their original source snapshots and distinct status; they are not counted as additional current-source qualification.

The current result is a qualified private capture component with positive host transport observations. Privileged physical-copy successes, guest executions and default runtime adoption are all zero. Syscall 59 and full Linux acceptance remain open until the pathname/image selection, owned private-plan integration, live commit, return-frame owner and actual guest path are separately completed.

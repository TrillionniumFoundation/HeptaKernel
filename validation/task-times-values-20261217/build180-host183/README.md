# Times values: original build180 and owned host183 evidence

This increment preserves the completed single-object Times values build and its separate ordinary-buffer host campaign. It adds validation evidence only. It does not change production sources, compiler policy, main coverage, prior UNKNOWN runs, or any original report.

## Original observed result

| Evidence | Recorded result |
|---|---|
| Build180 | 1 HIA object, 1 ABI record, 0 external relocations, 1 export, 352 metadata bytes |
| Complete object/shared text | 3,718 identical bytes; export native_task_times_snapshot_values |
| Original standalone stack bound | 11,584 bytes within 65,536; factor 3 plus 4,096 reserve |
| Input binding | 221-file isolated source snapshot; 71 active current/saved inputs, 24 active tool sources; 8 compiler originals and 27 compiler-report source inputs |
| Host183 | 50 returned/raw/verified calls: 32 successful conversions and 18 numeric header refusals |
| Original observations | 200 journal records and 100 per-entry source checks; all full buffers retained |
| Continuous histories | 2 histories, 18 calls, 16 uses of the same retained output, 16 input refreshes |
| Ordinary roots | 68 retained allocations, 100 root uses, 32 reused-root uses; recorded allocation spans are disjoint |
| Wide numeric observations | 11 successes with an unsigned input at least 2^63; 13 successes with an output at least 2^32 |
| Saved verification | Original host report unchanged; 0 subject library loads and 0 subject calls |
| Additional compilation for host/saved | 0 component compiles and 0 new prelink gates |

The original host phase records one subject-library load and two read-only decoder processes. Its saved phase records no subject-library load and two read-only decoder processes. These are separate original tool activities.

The build records one completed component source pair with two identical object emissions. A separate prelink gate compilation and result are retained. Two component compiles are not an all-attempt compiler invocation total; that total remains unknown.

## Independent passive audit

The reviewer read the frozen host collection source and the complete evidence archives, without importing project code, calling the model programs, loading libraries, invoking a compiler, running a decoder, or rerunning the saved validator.

The audit checks exact source/tool identities, current and saved input copies, three critical ASTs, ELF sections and ABI records, complete object/shared text, gate bytes and the original stack report bindings. The stack analyzer is not rerun. Eight original UD2 sites and four exact div-rcx instruction sites are rebound to recorded text. Divide-exception freedom and full-runtime stack proof are not claimed.

All 50 recorded conversions are independently checked from their raw six-word unsigned inputs. Valid headers are exactly version=1 and USER_HZ=100. Each signed64 output is the corresponding unsigned nanosecond total divided by 10,000,000 with truncation toward zero, equivalently floor for these nonnegative values. Invalid headers preserve every output byte. Full input bytes and both 64-byte canaries remain unchanged. Across the three recorded snapshots per call, 12,000 payload bytes and 38,400 canary bytes are compared; final roots and retained-output histories also match.

All four journal stages are joined to the exact original raw-record hashes. Final counters, host report, controller report, handoff and saved stdout agree. Both original phase groups have terminal zero exits without cleanup signals or evidence errors.

The first host audit attempt stopped at an overly broad identity-dictionary equality: the controller identity additionally includes git_blob. Its original script and failure output remain in the support archive. Revision 2 compares the exact shared fields and verifies the additional Git blob identity from original report bytes. The original subject/source/report bytes were never changed.

## Retention

The two original evidence archives remain byte-for-byte unchanged:

- build180-original-evidence.tar.xz: 964,604 B; 345 members, 10,692,908 uncompressed bytes.
- host183-original-evidence.tar.xz: 335,500 B; 136 members, 1,877,626 uncompressed bytes.

Build phases retain two identical 87-member archives. Host and saved phases retain two identical 81-member archives. All members have been fully read, hashed and compared. The support archive retains the audit source, raw audit stdout/stderr/exit/tool replies, complete audit reports, final closure metadata, original terminal replies, and immutable Git source provenance.

bundle-index.json identifies every support member and all original archives. The original report paths remain unchanged. The separate host-report copy is an exact report.json member from the original after-saved archive.

## Qualification boundary

The component operates on caller-supplied ordinary numeric buffers at the fixed native x86-64 USER_HZ=100 contract. Genuine task/group CPU acquisition, waited-child accumulation, ownership and locking, the times elapsed-clock return, syscall dispatch/copy-out, compat32, concurrent publication and full Linux behavior remain open.

The original source ABI and build report retain their historical native/host pending fields. Later host183 evidence is recorded separately for the same original native bytes. No coverage status is promoted by this package. Full Linux acceptance remains HOLD.


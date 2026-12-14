# Qualified 85-object native boot coordination checkpoint

The exact candidate `72b5abe84fb1146e94ab1254c685dbbe947612ed` completed the full ext2/VFS runtime workflow on 2026-12-14 UTC (2026-12-13 in America/New_York). All three associated workflows succeeded. The completed [runtime job](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49194976079/job/151338664672), [structured observation](../validation/native-boot-coordination-20261213/85-object-runtime.json) and [retained complete job log](../validation/native-boot-coordination-20261213/85-object-job.log) identify the executed source and its evidence.

## What changed

Three ordinary HIA callers now own the initial user-stack, initial user-context and ELF-page startup coordination. They retain the original complete provider objects and move the relevant phase, count, status and summary publication out of the bootstrap assembly. Exact source, native object, relocation, final ELF64/ELF32 text and physical root bindings remain mandatory.

The page caller borrows the existing variable-length ELF envelope and private work views, publishes the complete status and preserves the original summary behavior on refusals. The five-page loader alias remains a contiguous virtual view over independently allocated physical pages. Existing refusal campaigns use their narrow transport proofs; normal runtime construction still requires the strict paging, CR3 and loader-alias lifetime proofs.

## Observed new host and binding results

| Coordinator | Production host calls | Compiled normal-return controls | Runtime binding rejection controls |
| --- | ---: | ---: | ---: |
| Initial stack | 127 | 6 | 39 |
| Initial context | 341 | 8 | 44 |
| ELF pages | 178 | 14 | 62 |

The page campaign contains 66 admitted original-provider calls and 64 directly observed C import calls; its other entries exercise shapes and oversized envelopes. The context campaign contains 263 admitted original-provider calls and 56 observed C import calls. Controlled-provider observations and host calls do not add guest-execution credit.

## Complete runtime regression

The workflow completed all **67 named Make targets** and then the separate positional-provider test. The full target list and all 126 machine-readable log observations are retained in the structured observation. The positional-provider gate passed **9,762 calls**, comparing **129,334,438 bytes**.

Selected actual guest observations are shown separately:

| Campaign | Boots | Actual syscalls | Additional observation |
| --- | ---: | ---: | --- |
| Default writable disk | 12 | 308 | Native layout refusals retained |
| Read-only disk | 12 | 308 | Original read-only scenario retained |
| Process lifecycle | 6 | 150 | 144 completed returns; 54 fstat calls |
| Continuous timer | 4 | 308 | 1,088 CPL3 IRQs and 36 additional idle IRQs |
| Physical-memory admission and allocation | 10 | 616 | Eight native PMM initializations |
| Anonymous memory | 4 | 132 | 808 allocations and 808 frees |
| mprotect transitions | 4 | 140 | 426 allocations and 426 frees |
| Hardware permission-fault observations | 4 | 8 | Four delivered page faults; recovery remains unqualified |
| Owned CLOEXEC ioctl | 8 | 344 | 64 CLOEXEC commands and 48 successful changes |

The retained matrix also passes CR3 and loader-alias refusals, init-file refusals, arena placement, path/stat/open, usercopy, sequential and positional vector I/O, FIONREAD, predecessor receipts and complete-source/build-cache checks. These results are separate campaigns, not an assertion that every syscall or Linux behavior is implemented.

The runtime cache test reported the exact 2,418,392-byte loader image with SHA256 `d209ca4c969c2cfc7745f602db0e910ef169ff7eb0e80ebf3f0a6151375a6d56`. The synchronous stack bound remains **20,320 bytes**. The unchanged policy requires **65,056 = 3 × 20,320 + 4,096 bytes**, within the reserved 65,536 bytes, leaving **480 bytes**. All 48 stack rejection controls pass. This checkpoint neither expands the stack nor reduces the safety multiple.

## Replay artifacts

The [complete runtime artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49194976079/artifacts/16713067707) contains 705,498,675 bytes and has GitHub-reported SHA256 `b7290d114518d35964d4aec531fd9ed667270037a0a8aa96987bf794dfa1d539`. The [qualified QEMU artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49194976079/artifacts/16709769321) contains 24,526,403 bytes with SHA256 `856aec74e84cf6ab2a0067b313485d5765a559c59a135990fca6c47cccda6784`.

Both artifacts record an expiry on 2026-12-21 UTC. Their complete raw contents are not duplicated in this checkpoint. The committed log and JSON preserve the observed CI result and exact archive identities; they cannot substitute for native files, fresh fixture bytes or loaded-text records if the archives later expire.

## Scope still open

Full Linux acceptance remains **HOLD**, with no promotion of any whole-system gate. This checkpoint advances the native HIA boot path; it does not implement the entire Linux 7.3.4 source or ABI surface. The 17 whole-system gates, 422 x86 syscall-table obligations and 347 source-family obligations remain in scope. The x86 assembly bootstrap, trap/callback portions, general process scheduling, SMP/concurrency and broad drivers/filesystem/platform behavior remain incomplete. Later 86–88-object candidates and newly authored components require their own exact-candidate results.

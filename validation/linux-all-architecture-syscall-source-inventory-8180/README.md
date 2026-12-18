# Pinned Linux syscall source inventory

This package closes the table-source and declared numbering-profile data gap for Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It contains every syscall table leaf from the previously qualified complete path ledger, the original table-link bytes, complete selected ABI/build sources, and a reusable parser with an independent saved-data oracle. It does not qualify active kernel ABIs, syscall implementations or runtime behavior.

## Evidence reused and the gap addressed

The existing inventory already qualified 96,081 tracked leaves and 6,285 Git trees including the root. Its 1,938 unique Kconfig sources had separate lexical inventory evidence. This task reads the exact saved `tracked-tree.ls-tree.z.xz`; it performs no new Git tree enumeration/reconstruction and does not run Kconfig again. Complete existing evidence identities are in `referenced-evidence.json` at HeptaKernel checkpoint `e6618ff0f99c3102bdedbb25ce98fbff52ae7cc2`.

The older table predicate selected `scripts/syscall.tbl` and paths containing `/syscalls/`. That predicate missed `arch/arm/tools/syscall.tbl`, `arch/arm64/tools/syscall_32.tbl`, and the `arch/arm64/tools/syscall_64.tbl` link. Existing x86 projectors already distinguished common rows from x32-specific rows, but there was no complete all-architecture profile projection with the architecture Make/Kbuild selectors and numbering offsets. This package adds those data products without changing the old reports or coverage gates.

The complete selection has **252 source paths / 228 distinct Git blobs / 958,548 unique source bytes**, covering all 21 architecture directories. There are **32 table or table-link paths**: 18 kernel numbering paths (17 architecture paths plus `scripts/syscall.tbl`) and 14 tools mirrors. Both original ARM64 links resolve inside the fixed Git tree. Their raw link strings and hop/target identities remain in `table-resolutions.jsonl`.

## Numbering profiles

The table ledger retains **14,053 source rows**, including mirrored copies and table-link routes. The **34 declared source profiles** retain **13,453 selected rows**, including common rows repeated for the profiles that inherit them. These totals are source records, not counts of distinct implemented syscalls. Every actual kernel table row is represented by at least one profile.

| Source profile | Selected tags | Addend | Flag | Rows |
| --- | --- | ---: | ---: | ---: |
| `alpha/32` | all original tags | 0 | 0 | 500 |
| `arc/32` | common, 32, arc, time32, renameat, stat64, rlimit | 0 | 0 | 352 |
| `arm/eabi` | common, eabi | 0 | 0 | 425 |
| `arm/oabi` | common, oabi | 9437184 | 0 | 437 |
| `arm64/32` | common, 32 | 0 | 0 | 425 |
| `arm64/64` | common, 64, renameat, rlimit, memfd_secret | 0 | 0 | 328 |
| `csky/32` | common, 32, csky, time32, stat64, rlimit | 0 | 0 | 348 |
| `hexagon/32` | common, 32, hexagon, time32, stat64, rlimit, renameat | 0 | 0 | 347 |
| `loongarch/32` | common, 32, memfd_secret | 0 | 0 | 317 |
| `loongarch/64` | common, 64, memfd_secret | 0 | 0 | 325 |
| `m68k/32` | all original tags | 0 | 0 | 444 |
| `microblaze/32` | all original tags | 0 | 0 | 465 |
| `mips/n32` | all original tags | 6000 | 0 | 400 |
| `mips/n64` | all original tags | 5000 | 0 | 376 |
| `mips/o32` | all original tags | 4000 | 0 | 446 |
| `nios2/32` | common, 32, nios2, time32, stat64, renameat, rlimit | 0 | 0 | 348 |
| `openrisc/32` | common, 32, or1k, time32, stat64, rlimit, renameat | 0 | 0 | 348 |
| `parisc/32` | common, 32 | 0 | 0 | 408 |
| `parisc/64` | common, 64 | 0 | 0 | 387 |
| `powerpc/32` | common, nospu, 32 | 0 | 0 | 453 |
| `powerpc/64` | common, nospu, 64 | 0 | 0 | 425 |
| `powerpc/spu` | common, spu | 0 | 0 | 337 |
| `riscv/32` | common, 32, riscv, memfd_secret | 0 | 0 | 319 |
| `riscv/64` | common, 64, riscv, rlimit, memfd_secret | 0 | 0 | 329 |
| `s390/64` | common, 64 | 0 | 0 | 391 |
| `sh/32` | all original tags | 0 | 0 | 437 |
| `sparc/32` | common, 32 | 0 | 0 | 442 |
| `sparc/64` | common, 64 | 0 | 0 | 405 |
| `um/x86_32` | i386 | 0 | 0 | 462 |
| `um/x86_64` | common, 64 | 0 | 0 | 386 |
| `x86/32` | i386 | 0 | 0 | 462 |
| `x86/64` | common, 64 | 0 | 0 | 386 |
| `x86/x32` | common, x32 | 0 | 0x40000000 | 375 |
| `xtensa/32` | all original tags | 0 | 0 | 418 |

Each profile carries complete original rule witnesses with source hash, raw bytes and line/byte positions. Each effective row retains its original native and compat columns, absence of a declared handler, `noreturn` annotation, source number and encoded number. Gaps are recorded separately rather than turned into invented original table rows.

The x32 profile is **339 common + 36 specific = 375 rows** with flag `0x40000000`. MIPS o32/n64/n32 add 4000/5000/6000. ARM EABI and OABI select common plus their personality, with the latter adding `0x900000`. PowerPC's SPU projection selects common plus spu and excludes the nospu set. Generic-table architecture additions are taken from each original `Makefile.syscalls`.

Profile labels follow original generated-header names. In particular, `alpha/32` names `unistd_32.h`; the original Alpha `__BITS_PER_LONG` is 64. LoongArch's declared 32/64 header-generation routes do not prove that every route is an active kernel ABI. UML delegates numbering to x86 native 32/64 headers, while its raw support sources override several hardware-only handlers to `sys_ni_syscall`. The row ledger does not claim that the unexpanded table handler is the final UML dispatch target.

## Mirrors and conditional ABI sources

The Alpha, ARM64 32-bit and PA-RISC perf copies differ from their kernel sources. Alpha and ARM64 32-bit each omit ten later rows. PA-RISC also carries `_llseek` under `common` where the kernel table uses `32`; its complete asymmetric row differences are retained. All fourteen tools mirrors have full comparisons in `mirror-comparisons.json`. They are never substituted for kernel numbering sources.

The complete source bundle retains generator scripts, architecture and syscall Makefiles, Kbuild declarations, unistd/syscall/compat/bitsperlong headers and selected dispatch support. The output contains **2,299 header declarations** and **245 relevant Make/Kbuild rules** with original byte slices. Conditional stacks and include references are preserved as unevaluated source text. Private ARM numbers, header aliases and macro-generated constants are visible in that ledger, not silently folded into generated table rows.

This is not a transitive C include closure or a C preprocessor. Generated aliases/prefixes, complete wrapper expansions, structure layouts, register conventions, actual configuration activation and syscall semantic behavior remain separate obligations. `inventory_complete` and `full_rewrite_complete` stay false; the original 17 Linux gates are unchanged.

## Actual data checks and preserved failures

The parser's successful third data run exited 0 in 3.420716196 seconds. The first run rejected a locally materialized resolver with one extra trailing LF before it processed source data. That exact faulty copy is retained; the runtime dependency now equals the original resolver byte for byte. A target-specific Make assignment colon was admitted in one complete-function correction. The second run rejected the generic table because the initial parser incorrectly required all ABI tags to be globally ordered together. Original source groups have their own ordered architecture-specific entries. The correction checks order per tag, and then enforces strict number order and collision checks after selecting one profile. Complete forward/inverse function contexts and both failure streams are preserved in `source-relation.json` and `history/`.

The independent oracle exited 0 in 1.689816034 seconds. It reconstructed every original row and complete effective row from raw source bytes plus an authored 34-profile reference table, without calling the candidate parsing/projection functions for its positive comparison. It also checked every selector witness, all declaration byte slices, both links, all mirror differences and complete kernel-row coverage. Its **46 finite controls (34 rejected mutations and 12 admitted edge cases) passed**. Controls include x32 common-row omission, selected number/name collisions, cross-tag number reuse, malformed/truncated declarations, source/mode/full-byte changes and repository-link escape/cycle cases. The rejection controls call ordinary data functions only.

No HIA compiler, native kernel/provider, guest, Linux generator script or Kconfig evaluator ran. `oracle-01.tool-response.json` is the actual complete executor response. The three parser execution records were produced by their data-run supervisors; they are not presented as raw GitHub Actions logs or kernel execution receipts.

## Reuse the parser

The repo entry point is `tools/linux_syscall_abi_inventory.py`; its only local imported helper is unchanged `tools/linux_inventory_symlinks.py` (`bed9c50ca41692958aafe12b395affdd3e455e97`). Decode the one-line canonical `sources.json.gz.b64` into a task-local gzip file, keeping the original transport as evidence. The full input JSON contains every original selected source byte and is checked against the old saved path ledger.

```sh
python3 -I -S -B tools/linux_syscall_abi_inventory.py \
  --sources /tmp/syscall-source-data/sources.json.gz \
  --tree validation/linux-source-inventory-20261207/tracked-tree.ls-tree.z.xz \
  --out /tmp/syscall-source-data/fresh-results
```

The output path must be fresh. The parser rejects any missing/extra selected source path, changed original blob or altered fixed tree. It retains exact provenance and fails on unsupported selector forms. The saved run used Python 3.13.5; no host compiler or Linux build environment is required. The standalone oracle's `--root` accepts the documented data-run layout; its finite invocation method and all source inputs are preserved for review.

`complete-data.tar.gz.b64` contains all ten original output files, including the large full `table-rows.jsonl` and `effective-rows.jsonl`. `complete-data-custody.json` records every member identity and mode. The whole gzip was read through EOF and its complete expanded TAR was independently matched against all ten originals. `sources-transport.json` similarly binds the full 252-path original-source bundle. Existing large path/tree archives are referenced in place rather than republished or re-enumerated.

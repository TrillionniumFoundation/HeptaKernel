# Shared VM accounting: boot caller and guest prefix fixture

Status: SOURCE_ONLY. The assembly and fixture are implemented, with immutable original-source bindings and explicit expected states. This package does not contain a new boot image, guest run, external-caller stack result, or runtime activation.

## Concrete change

The current boot assembly initializes the original shared context as HKVMC001/version1. The new accounting coordinator accepts the retained shared-v2 configuration. The missing call is the existing native_disk_init_shared_vm_seed. The new assembly calls that function after successful loader-alias retirement and before the unchanged anon_start initializer. It passes five SysV words: elf_file, the actual file length from runtime_state+160, system_context, 65600, and the fixed address ceiling 0x40048000. A nonzero u32 return follows the existing fatal_status path.

The patch changes one complete text context in arch/x86_64/disk_init_boot.S. Reversing that context restores the complete original22101-byte file. The original25 calls remain in order and one seed call is added. The13766-byte tail beginning at anon_init_arguments_site, and the7386-byte static rodata/data/BSS suffix, are unchanged. No context size, stack extent, compiler, HIA source, linker script, or Analyzer algorithm is changed.

The new99 native-object graph contains the replacement VM and account adapter but not the seed. The planned boot link therefore contains the99 original preserved native objects, the existing seed object, and one new boot assembly object:101 input objects. The native typed union is expected to contain112 exports,96 imports and136 external CALL relocations. Assembly symbols and relocations are outside those typed counts. These are source-derived input requirements, not a completed runtime link.

## Exact ELF prefix and seed admission

The45-file catalog binds the original fetch, prepare and page-construction sources, including their existing binding tests. The tests are reference material; they were not run here.

1. exec_fetch stores the actual stat size in runtime160 and280, rejects a size above65536, and succeeds only if the read result equals that size. exec_start supplies the65536-byte destination at late+1256 and ends its mutable loan before preparation.
2. exec_start_prepare gives the original exec_prepare exactly that many read-only bytes. exec_prepare checks that its view length equals runtime160, performs the original load/layout admission, and preserves both the image and that length.
3. pages_start uses an envelope beginning at late+1216. Its40-byte header precedes elf_file at late+1256. It passes the actual file length plus40. Each of the five plan functions reads the payload; each fill function changes only envelope[0,40), then supplies a read-only envelope to the original fill routine. The actual ELF payload is preserved.
4. The original paging and alias-retirement success gates precede the new seed. Those calls do not receive the file or runtime length as writable inputs. The seed consequently receives the admitted prefix on this source path. The eventual runtime image and guest dump must still confirm the linked addresses and complete bytes.

The unchanged seed admits the exact shared-v1 state and checks that [256,4096) and [8192,40960) are zero. It changes15 u64 words,120 bytes in total: [184,248), [1168,1208), and finally the version and magic words at8 and0. All refusal branches precede these stores. It does not write global epoch360, the official accounting64 bytes at1280, owner books, PTEs, or the publication state.

The seed's historical compilation receipt records two original compiler calls and the existing39536-byte object. Its352-byte metadata specifies readbuf/mutbuf/u64, u32 result, effects14 and five machine words. That receipt is a compilation observation. Calling the function during this new boot has not yet occurred.

## First publication and ownership

After seed success, the original anon_start borrows the read-only PMM pool and claim plus the mutable40960-byte coordinator view. Its retained anon_init export reaches the shared initializer. Initial preparation stages PMM ownership, both books and BRK state, while the official accounting64 and global epoch remain zero.

The account stage runs before the original privileged publisher. For initial kind0 it prepares source epoch0 and target1. Only publisher success reaches the initial commit, which publishes the admitted ownership and global epoch1. The account commit then verifies the ready flag, kind, source/target/current epochs and zero initial official record before writing [8,1,1,6,HKMMAC03,1,0,3]. Ready is consumed and the outer runtime magic is written last.

A refused seed, owner admission, accounting stage or publisher cannot publish the official accounting record. Private staging may have changed. An unexpected failure after hardware publication is a fail-stop condition, not evidence that hardware state rolled back. Direct commit before a successful publisher, stale commit and repeated commit are not authorized publication paths.

The caller contract is one BSP and one fixed MM domain with resident, disjoint roots. Public wrappers do not authenticate these raw addresses or add alias checks. No scheduler, second task, live task credential, general Linux MM pointer or SMP authority is claimed.

## Mapping domain and expected states

| Initial mapping | Virtual addresses | Accounting class | Pages |
| --- | --- | --- | ---: |
| Code | 0x40000000 | exec | 1 |
| User stack | 0x40002000 | stack | 1 |
| Private data | 0x40004000 through0x40007000 | data | 4 |
| Fixed copy mappings | 0x600000 and0x601000 | data | 2 |

The baseline is total8, exec1, stack1 and data6. The original initial PMM claim owns six code/stack/data frames; the fixed copy pages are two additional virtual mappings, not two newly allocated PMM frames. Stack/private classifications come from the fixed role protocol, not from PTE bits alone.

Dynamic heap membership starts at0x40008000 and ends at the fixed ceiling0x40048000. Anonymous membership uses0x40200000 through0x40240000. A PROT_NONE anonymous page remains owned and contributes to total_vm. Only writable private pages in this fixed NX domain contribute to data_vm. Both copy mappings stay counted and outside the supported anonymous mprotect/munmap range.

guest-prefix-plan.json contains26 fixed syscall rows and27 handwritten complete expectations. Every prefix has explicit owner membership sets, global/anonymous/heap/byte epochs, break value, active anonymous table, return value, complete64-byte official accounting bytes and their hashes. The table was not generated by running the HIA or a model.

| Prefix group | Required behavior |
| --- | --- |
| 0 | Seed and initial publisher establish8/1/1/6 with global epoch1. |
| 1–4 | Query, first heap growth, byte-only break change, and second-page growth. Byte-only change preserves every official accounting byte. |
| 5–8 | Map two RW pages, change both to PROT_NONE, restore one, then repeat the same permissions. Same-permission mprotect still publishes a new epoch. |
| 9–13 | Unmap the second page; mprotect the first before a hole returns-ENOMEM after committing a positive prefix; hole-only refusal commits nothing; RO and write-only normalization preserve membership while changing data count. |
| 14–18 | Reject executable protection, accept empty protection as a no-op, shrink/free heap, and free the final anonymous page. |
| 19–26 | Empty unmap, unchanged/query brk, rejected copy0/copy1 operations, above-ceiling brk, rejected mmap(PROT_NONE), and rejected anonymous protection of the heap. |

The last group ends at total8/exec1/stack1/data6, global14, anonymous book10, heap book5 and byte-break epoch6. An errno alone does not distinguish a no-op from a committed positive prefix; the expected raw state does.

## Ordinary guest fixture

tests/fixtures/guest_vm_account_prefix.S.in is an ordinary /bin/init program. Assembly requires an explicit STOP_AFTER in0..26 and a fresh nonzero RUN_TOKEN chosen after runtime-image freeze. Each prefix is a separate fresh boot. Prefix0 reaches completion without a syscall.

The fixture copies the exact1189-byte register-seed/return-capture block from the existing mprotect runtime test. Each160-byte record contains all15 GPRs plus returned RSP, RFLAGS, CS, SS and GS. Actual assembled user_return supplies the expected RCX; R11 and returned flags must preserve0x202. Request-number high32 bits are exercised on mmap, mprotect and munmap.

All observations use the original four private data pages. The fixture never dereferences dynamic PROT_NONE pages or fixed copy pages, never supplies a kernel completion hook, and never injects epochs. It leaves a fresh token and prefix count for read-only QMP observation. The conservative code bound is2751 bytes against3840 available after the original0x100 entry. Records occupy4160 bytes and end at data offset4672, before scratch14976; the counter and completion word are at15200 and15208.

The original two-PT_LOAD input geometry remains:4352 file bytes, entry0x40000100, one RX code page, and RW data with filesz256/memsz16384. The complete actual assembled file and metadata remain future results.

## IRQ and stack boundary

Boot retains CLI/CLD and all original setup ordering. Seed and initial accounting publication complete before user entry. Legacy SYSCALL uses the unchanged IA32_FMASK0x47700, clearing live IF and DF. Its early SWAPGS/XCHG requires the original resident, exclusive GS descriptor and stack before ordinary HIA guards. Saved user IF is not permission for concurrent kernel publication.

IRQ0 remains a user-CPL3 path on the separate IRQ stack. Its timer callback writes IRQ/PIT/PIC state, not the VM owner. The source contract excludes nested callbacks, NMI/SMI, machine checks, SMP, FRED and CET shadow-stack transitions. Actual whole-image instruction/state validation is still required.

Original stack extents stay boot65536, fault16384, syscall262144 and IRQ262144. The unchanged policy remains3*incoming+4096. Historical seed incoming12880/required42736 excluded external callers. The new13-root component result also does not by itself establish this assembly caller.

For normal syscall return, the explicit assembly prefix before a child CALL is224 bytes:40 synthetic frame +120 saved GPRs +8 callback return address +48 saved callee GPRs +8 alignment. The child incoming bound already contains its own return address. The final image needs boot/seed/initializer, complete ordinary-return callback, fault and IRQ checks against their real stack owners. The older syscall-exit proof covers its terminal path only.

## Smallest executable continuation

The old runtime builder fixes an old90-object/v1 graph and physical call-order gates. It must not silently consume this new analysis image. A separate inactive entry should consume the99 preserved native objects and original seed object, assemble this boot candidate, and use the unchanged measured tools/linker script. It must retain typed metadata, full object text, relocation and terminal-byte checks, resolve all physical roots, and enforce __kernel_end<=0x5df000.

After independent complete runtime-image and external-caller stack acceptance, the existing pinned QEMU path can execute the27 prefixes, each within its original180-second bound and with no QMP writes. Preserve input files, commands, stdout/stderr, QMP transcripts, full122880-byte owner dumps, PMM/claim bytes, original copy PTEs and each failure. Compare raw membership and every return-record byte to the fixed plan. These are finite runtime observations, not general Linux or SMP acceptance.

All future actual image, external-stack and guest-result bindings in this package remain null. Source hashing, text inverse checks and literal-table arithmetic are the only new checks performed.

# Owner-v2 loader-alias retirement for the 327-page workspace

This separate privileged transition removes the five original loader aliases
from one actually active, qualified domain root. Its four-argument Kernel
entry is f0(root, protected_before, protected_candidate, resident_end) -> u64.
The source uses the original hepta.hia.program.kernel-tlb.v1 profile and
original locked Kernel compiler. It does not construct an HKUSR001 legacy
claim or treat an old 256-page receipt as owner-v2 authority.

The caller must already hold the complete HKDDOM01 domain-owner-v2, paired
claim and initial paging qualification. The protected before image must be
the exact admitted table for this root and domain slot. The candidate must
change only table words 1552 through 1556 to zero. Numeric pointers alone are
not provenance; this entry does not parse or revalidate the owner record.
The ordinary eight-object claim-retirement graph supplies a separate source
of qualification, and the actual guest must bind its returned records and
protected storage to this privileged call.

## Admission and mutation

Each of the three ranges is exactly 24,576 bytes and page aligned, lies
between 0x400000 and the supplied page-aligned resident end (at most
0x5de000), and is disjoint from the other two. They must also be real owned
resident storage, identity mapped throughout the call and disjoint from all
executable text, live stacks and other protected state. Numeric extent
checks do not themselves prove those physical ownership conditions.

The entry preserves the original interrupt and mode checks: IF is clear,
four-level PAE/NX long mode is active, and PCID/global-page modes are excluded.
It requires actual CR3 to equal the supplied root, checks all six original
parent links, and reads all 3,072 words of the actual, before and candidate
tables. Actual words may only gain the original permitted accessed/dirty
bits. A loader reference is a supervisor read/write, NX, present 4 KiB leaf
within the original 0xc01000..0x4000000 task-frame pool, allowing A/D bits.
Every other candidate word equals the protected before word. Both guards
and all 327 workspace leaves (the complete range 1567..1895) remain absent.
CR3 is read again immediately before entering the mutation phase.

The five CAS operations use the actual word loaded just before each CAS,
after rechecking its monotone relation to the protected reference. They do
not use the older reference word as an exact CAS expectation: legal hardware
A/D additions would make that expectation stale. Each successful CAS changes
that actual value to zero.

After all five removals, the entry fences and reloads the bound CR3, then
compares all 3,072 actual words against the complete candidate under the same
monotone A/D rule and checks actual CR3 again. It returns success only when
that complete postcondition holds. It never installs workspace mappings or
writes the directory payload, its 3,200-byte tail, owner records or claim
records.

## Failure protocol

| Status | Meaning and write scope |
| --- | --- |
| 0 | All five aliases absent; complete candidate and active-root postcheck passed |
| 6 | Invalid numeric geometry or mode; no mutation phase entered |
| 9 | Wrong active root or stale actual table during preflight; no mutation phase entered |
| 10 | Protected candidate/reference mismatch; no mutation phase entered |
| 16 | Interrupts enabled; no mutation phase entered |
| 13 | Mutation-phase failure; a successful prefix may already be retired |

Status 13 is a poisoned candidate. The caller must stop using this candidate
and must not advance its ordinary phase, activate the workspace or issue a
lease. The transition flushes the bound root on a partial-commit failure and
does not reinstall any removed alias. Restoring the old reference value would
lose hardware A/D state and would use different assumptions from the original
activation rollback, which only removes mappings that activation installed
from zero.

Exclusive BSP authority must prevent SMP, NMI and any other mutation of the
references, actual tables and CR3. IF clear alone does not establish this.
Successful retirement is performed independently with root 0 and root 1
actually active, before the ordinary phase-1 proposal and the two subsequent
327-page activations are adopted. The separate two-root lease then protects
the retained payload; it must not reinitialize or clear that payload on later
checks.

## Provenance and reproducible compilation

The author pins eight complete original source/ABI inputs. Ten complete
activation helper bodies are copied with an exact symbol-rename inverse.
The entry and the full-table preflight each have an exact complete inverse
after their explicitly enumerated changes. Four new helpers implement the
loader-word predicate, whole workspace/guard absence range, final complete
table check, and five-word commit/poison protocol. The closed source has
16 functions and no external imports.

The compile helper also pins the original Kernel loader, original Kernel
toolchain lock and original ELF byte reader. It snapshots all declared source
inputs and all eight original compiler qualification artifacts. The official
Kernel loader checks the unchanged release lock before and after compilation.
Two real compiler invocations use an empty PATH, preserve exact stdin,
stdout, stderr, return codes and timing, and must produce identical ELF64
objects. The helper checks the complete object identity, .text, export and
all section identities. It neither links nor loads the privileged subject.

    python3 -I -S -B tests/test_directory_workspace327_owner_v2_alias_retire_source.py -v
    python3 -I -S -B tests/directory_workspace327_owner_v2_alias_retire_build_support.py \
      --kernel-compiler-dir /qualified/kernel \
      --output build/directory327-owner-v2-alias-retire
    python3 -I -S -B tests/directory_workspace327_owner_v2_alias_retire_build_support.py \
      --verify-report build/directory327-owner-v2-alias-retire/report.json

The final command executes no new HIA compiler or privileged entry. It
rebinds the complete original reports, sources, toolchain artifacts, raw
compiler outputs and object bytes. Reported historical compile counts and
new invocation counts remain distinct.

The initial candidate was rejected by the unchanged Kernel compiler with
exit 2 and empty streams: the complete table function defined `is_absent`
twice. Three separately recorded diagnostic compilations checked the
unchanged activation source, reproduced that rejection, and accepted a
candidate changing only the retained branch result and its sole use to
`retained_absent`. The final author records that name change in the complete
inverse, and a source control checks unique instruction result names in each
function. The failed first build and diagnostic outputs remain separate from
the final two-compilation qualification; no diagnostic object was executed.

These source controls and unlinked compilation do not qualify an actual
hardware transition. Actual PC/Q35 execution, reference ownership,
protected storage, poison-path observations and a new complete caller stack
proof belong to the next guest cohort. The old 63,808-byte and 65,200-byte
standalone bounds are not transferred to that new caller. Default runtime,
system/image lifetimes and full Linux acceptance remain unqualified here.

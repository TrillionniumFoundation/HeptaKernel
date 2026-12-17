# Linux vm_stat_account: explicit x86 snapshot profiles

The two inactive HIA components in this delivery compute the numeric counter
transition of pinned Linux `vm_stat_account` for a caller-supplied, stable
ordinary-buffer snapshot. They select different explicit x86 shadow-stack
configurations. They do not choose a runtime configuration, mutate a live MM,
or connect to a mapping provider.

The source-only delivery includes complete input identities and conditional
source relations. No Python author, Python AST parser, source interpreter,
original compiler, linker, provider, native entry, library or guest has run
for these new components. Any later qualification must retain its own exact
source and tool evidence.

## Separate configurations

Both profiles require x86-64 LP64, little-endian words, and
`CONFIG_STACK_GROWSUP=n`. Thus VM_STACK is VM_GROWSDOWN, bit 8. The ARM64 and
RISC-V shadow-stack alternatives are outside these x86 profiles.

| Source / export suffix | CONFIG_X86_USER_SHADOW_STACK | VM_SHADOW_STACK |
| --- | --- | ---: |
| `shadow_disabled` | disabled | 0 |
| `shadow_enabled` | enabled | 137438953472 (bit 37) |

The exports are `native_linux_vm_stat_account_shadow_disabled` and
`native_linux_vm_stat_account_shadow_enabled`. The two HIA files differ only
in their public symbol and the single shadow-mask constant. Their ABIs remain
separate. Neither is an unspecified default.

The pinned [x86 configuration](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/Kconfig)
ties the enabled option to X86_64 and high VMA flags.
[mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h)
defines HIGH_ARCH_5 as bit 37, uses it for the enabled x86 shadow flag, and
uses zero for the disabled shadow flag. These are conditional source
profiles, not an authenticated runtime `.config`.

## Private snapshot ABI

Each public entry accepts `observation:readbuf[48]` and
`output:mutbuf[32]` and returns a private `u32` status. These two borrowed
roots consume four public machine words under the unchanged link-views
profile. The output must be disjoint from the input and active stack.
The caller must keep the input stable and the output exclusively writable
for the entire synchronous operation; the original profile does not add a
runtime alias check.

| Input offset | Meaning |
| ---: | --- |
| 0 | old total_vm, unsigned page count |
| 8 | old exec_vm, unsigned page count |
| 16 | old stack_vm, unsigned page count |
| 24 | old data_vm, unsigned page count |
| 32 | vm_flags_t bits |
| 40 | signed-long npages converted to its modulo-2^64 bit pattern |

All six words are little-endian u64 values. Output offsets 0, 8, 16 and 24
contain the new total, exec, stack and data counts in that order. This
serialization is not the layout of Linux `mm_struct`.

Status 0 means the complete output record was written. Status 1 means one of
the two lengths was wrong. The refusal path performs no input-content load
and no explicit buffer store, preserving every output byte. This
source-level buffer statement does not claim that an eventual native
wrapper or function performs no implementation-stack writes.

There are no counter-consistency checks, nonnegative-delta checks, unknown
flag refusals, saturation, or overflow/underflow errors. Every combination
of the six u64 words has a numeric result after the exact shape check.

## Ordered numeric relation

The original
[vm_stat_account](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c)
updates total_vm unconditionally, then chooses exec, otherwise stack,
otherwise data. Its predicates are fixed in
[mm/vma.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/vma.h).

For M = 2^64 and the transported delta N:

1. New total is `(old_total + N) mod M`.
2. If `(flags & 262) == 4`, only exec adds N.
3. Otherwise, if `(flags & 256) == 256` or
   `(flags & SHADOW_MASK) != 0`, only stack adds N.
4. Otherwise, if `(flags & 266) == 2`, only data adds N.
5. Otherwise, all three category counters remain unchanged.

Each selected addition is modulo M. The Linux fields are unsigned long,
while npages is signed long. The usual C arithmetic conversions in the
scoped LP64 ABI convert the signed operand to unsigned long before addition.
The supplied u64 bit pattern is exactly that converted value. A delta of
minus one is therefore transported as 18446744073709551615; adding it to zero
produces that value, with no new refusal. The INT64_MIN bit pattern is also
admitted.

Priority is observable in the enabled profile: EXEC|SHADOW updates exec,
while WRITE|SHADOW updates stack. In the disabled profile, bit 37 is ignored:
EXEC|SHADOW still updates exec, and WRITE|SHADOW updates data. These ordinary
numeric cases do not certify that every such flag combination describes a
valid live Linux VMA.

## Exact source composition and write boundary

Each source contains five functions and 23 blocks. The new public function
has nine blocks. It first checks both lengths, reads all six input words,
computes total and the ordered category decision, then enters the sole
publication block.

Four private function bodies are retained without renaming or byte changes:

- `data_rlimit_read_word` and `data_rlimit_write_word` from the original
  `disk_init_data_rlimit_snapshot.hepta`.
- `native_linux_is_exec_mapping` and `native_linux_is_data_mapping` from the
  separately frozen source-only classifiers.

The classifiers are local private functions in these files; only the
snapshot entry appears in the export list. There are no imports. Retaining
the classifier source does not inherit any unperformed classifier native
qualification.

The source inventory is 85 typed value instructions, one explicit store
statement inside the retained writer, and 23 terminators: 109 instructions
in total. There are 12 local call sites. A successful path performs six
word reads, then four word writes; its source-derived byte ranges are input
0..47 and output 0..31. Each retained word helper uses eight bounded
iterations and shifts no larger than 56. All input-content reads finish
before the first output store. Success writes all four output words even
when the delta is zero or no category matched.

The expected original object profile is `hepta.hia.program.link-views.v1`:
one HIALVW01 export record, 352-byte metadata section, parameters 6/7
(readbuf/mutbuf), result 3 (u32), effects mask 14 (read/write/trap), contract
1, and no imported call sites. The unchanged compiler lock names SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
These are expectations; no new object or stack bound is reported.

## Remaining live-MM obligations

This transformation produces a separate complete output record. The
original C code writes total and at most one category field in a live MM.
The resulting values agree under the stated snapshot premise; the output
does not emulate READ_ONCE/WRITE_ONCE atomicity, barriers, or intermediate
concurrent observations.

The components do not obtain authentic old counters, VMA flags, page-count
events, task/MM identity, lifetime, locks or credentials. They do not
establish initialization or commit/rollback around mmap, munmap, mprotect
or brk. Existing payload records, active routes, compiler locks, allowlists,
and validators remain unchanged.

The input manifest retains 22 fixed inputs, including 13 exact files
already preserved by the mapping-classification batch and nine additional
snapshots. The shared source author only describes deterministic
reproduction; it has not run in this delivery. Conditional proof JSON
files and a separate static receipt distinguish mathematical/source checks
from future source-model or native evidence.

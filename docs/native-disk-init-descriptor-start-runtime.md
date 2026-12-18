# Native disk-init descriptor-start runtime

The runtime appends one ordinary HIA caller to its authenticated 94-object
paging-activation predecessor. It has 95 native objects and retains 24 assembly
call sites. The existing descriptor provider is shared without source or
object changes.

## Authority and result contract

The released hepta.hia.program.disjoint.v1 caller takes readbuf2128,
mutbuf4216, and mutbuf72 and returns u64 with read/write/trap effects.
The second root contains the original 4096-byte IDT, 104-byte TSS, invocation
count at offset4200, and status at offset4208. The last root is the original GDT.

Wrong root lengths return u64(-22) before any read, write, or import.
The caller wraps the u64 count immediately before borrowing the exact
4200-byte table prefix and calling native_disk_init_descriptor_tables once.
It releases the loan, zero-extends the original u32 result, stores it, and
returns it. The previous status survives until the provider returns.
The owner performs no outer zeroing, rollback, or privileged activation.

Assembly reloads all six ABI words, calls native_disk_init_descriptor_start,
and tests the complete 64-bit result. Only zero reaches activation-start.
The former assembly count increment, u32 conversion, and status store are gone.

## Resident layout

The 4216-byte authority is formed from exactly the existing IDT/TSS4200 root
and adjacent descriptor_state16 root. No overlapping aggregate resident root
is added. descriptor_state occupies former alignment padding after the TSS.
Its former location at user_context+1200 remains descriptor_state_reserved,
an initially zero16-byte gap.

The GDT, IDT, TSS, page tables, four stacks, and every other writable resident
address retain their positions. Readonly roots are rebound to their final ELF
symbols because their section follows the growing native text. The table
authority excludes live page tables, stacks, and the readonly request. The observation and reserved slot are bound to the
zero-filled writable PT_LOAD tail in both ELF encodings.

Context-start retains the old gap, outside its provider views and counter
writes. The new observation lies at startup offset155672 in the memory/paging
preserved region, beyond the paging provider's mutable page tables.
Containment proofs explicitly record both addresses and the changed
containment sets. Unchanged-inventory fields refer to root names and declared
sizes, not to the relocated address.

The shared guest observer reads the relocated count/status and separately
compares all16 bytes of the reserved former slot with zero. Its source is
included in runtime input custody; static layout checks alone do not establish
these live observations.

## Native custody and linking

The new closed ordinary graph has two objects, three ABI records, and one
rel32 call, admitted by the unchanged capacity24 gate. Independently compiling
the provider must reproduce the single existing runtime provider object.
Only the caller is appended; ordinary_graph_sizes gains [2].

The predecessor is retained as an exact-path, SHA-256-bound JSON report.
Verification authenticates all predecessor sources, compilers, objects, and
captured inputs. Both final ELF encodings bind the complete caller, its declared
relocation, and the original provider text, with no overlap with older text.

Bootcall metadata retains three contributors at indices91/92/93, 2656 bytes,
eight records, and five calls. Its complete object inventory now contains95
objects. Historical paging-, activation-, and stop-start binders authenticate
that extended inventory and bind the entire metadata section. The ordinary
descriptor caller contributes no .hia.babi block.

## Evidence and acceptance

Component tests exercise the original provider and controlled result values.
Transport tests execute the actual production argument/call/guard fragment;
reports distinguish actual HIA entries from controlled assembly-only checks.
Runtime binding tests alter copied receipts, symbols, physical views, native
text, metadata, and relocations and require rejection.

Full acceptance requires the actual95-object build and all four stack proofs
with unchanged capacities, predecessor bindings, CR3-refusal and stop paths,
normal/process execution, readonly boots, and timer boots. Source-layout
preflight and host-only evidence grant no guest execution credit. Every report
retains its actual finite counts and exact source/object/image identities.

This fixed single-process disk-init change does not qualify general scheduling,
SMP, execve, a full driver set, or complete Linux syscall semantics.
Full-Linux acceptance remains HOLD.

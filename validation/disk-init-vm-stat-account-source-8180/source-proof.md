# VM accounting and allocation outline: source relation

This package keeps the old HKVMC002/HKVMR002 outer version2, original seed, fixed compiler, metadata reader and stack limits. It adds the separate HKMMAC03/version3 extension and real stage/publish/commit edges. No new HIA AST, model, compiler, linker, Analyzer or native entry was executed during authoring.

## Exact Linux source

The source repository is gregkh/linux, commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Complete original function bodies, including declaration and closing brace, follow; no empty placeholder slice is used.

Input linux_mmap: 4bf26b0f1e6e36dc089cfa8abd90b015a943fd77. Exact byte interval[36831,37143), 312 bytes, SHA256afc65eb1eafab3c13270e6b01be4156a5a4c5eb8c7a5b4551cbe78f8c612567e, Gitfeb0ead97a365a6838f7b0b9f6953a897190f7a6.

```c
void vm_stat_account(struct mm_struct *mm, vm_flags_t flags, long npages)
{
	WRITE_ONCE(mm->total_vm, READ_ONCE(mm->total_vm)+npages);

	if (is_exec_mapping(flags))
		mm->exec_vm += npages;
	else if (is_stack_mapping(flags))
		mm->stack_vm += npages;
	else if (is_data_mapping(flags))
		mm->data_vm += npages;
}
```

Input linux_vma: 36973abaa015a8747001e7b55930f444019c4d3b. Exact byte interval[20837,20956), 119 bytes, SHA2565538b40f90b38ab57ff06c3000dd637a606c91e319ebe9e9983d0dd1284782cb, Git182a0fc7381b8a8fcc0abb3ea7225666496c7cbd.

```c
static inline bool is_exec_mapping(vm_flags_t flags)
{
	return (flags & (VM_EXEC | VM_WRITE | VM_STACK)) == VM_EXEC;
}
```

Input linux_vma: 36973abaa015a8747001e7b55930f444019c4d3b. Exact byte interval[21116,21245), 129 bytes, SHA256596badca888b821ec9736dd188bddf740d8a5498f06514c9f08fb59d81b2feda, Git62fc327079abaa0ce48547d1e0b63181fc3ede55.

```c
static inline bool is_stack_mapping(vm_flags_t flags)
{
	return ((flags & VM_STACK) == VM_STACK) || (flags & VM_SHADOW_STACK);
}
```

Input linux_vma: 36973abaa015a8747001e7b55930f444019c4d3b. Exact byte interval[21297,21419), 122 bytes, SHA256bbdbcb46b548d731bbe4cb627d619eb979d80e60cae12ff008c5d86a5760b83a, Gitcaaf6663e724f8576972b00e37c47befe077163a.

```c
static inline bool is_data_mapping(vm_flags_t flags)
{
	return (flags & (VM_WRITE | VM_SHARED | VM_STACK)) == VM_WRITE;
}
```

The existing account provider and ABI implement the shadow-stack-disabled profile. Flags5 select exec;259 select stack;3 select private writable data;1 selects none of those classes. Total changes unconditionally, with at most one classified counter changed. This does not authenticate a live MM, a lock, or a real kernel configuration.

## Initial map and page set

Original paging installs one RX code page at0x40000000, one RW/NX stack page at0x40002000, four RW/NX private data pages at0x40004000..0x40007000, and both RW/NX private copy pages0x600000/0x601000. They give T8/E1/S1/D6. The copy mappings are outside the bounded anon0x40200000..0x40240000 and heap0x40008000..0x40048000 mutation ranges. Supervisor identity huge mappings, supervisor loader aliases and guard are not counted.

The frozen semantic roles determine VM flags; raw PTE flags do not encode the private/stack classification. For the original accepted private nonexecuting anon prot0..3 contract, every nonzero owner-book frame is one occupied VMA page, including PROT_NONE. PTE WRITE determines its data classification, not its membership. Heap members remain private writable.

Let A,H,W be occupied anon, occupied heap, writable occupied anon. Then T=8+A+H, E=S=1, D=6+W+H and O=A-W. Both books have64 slots and0<=W<=A<=64,0<=H<=64. Consequently T<=136,D<=134,O<=64. The two fixed copy pages are genuinely included; heap_live alone never determines data_vm.

Kind0 uses zero old projection and initial8/1/1/6. Kind1 uses live books/active table for old, staged books/completed inactive anon table for prospective. Its original shadow/receipt checks precede the new stage. Kind2 deliberately uses live anon8192+active table and staged heap16928, because heap shadow's inactive buffer is not a new anonymous projection.

## Delta proof and access separation

Private staged32 begins with old counters. Four unchanged-provider calls apply newC-oldC for exec,stack,data,other. Category updates yield newC modulo2^64; the total telescopes to newT because both old and new satisfy T=E+S+D+O. For live transactions E,S do not change and after the data update private total=2+newD+oldO, nonnegative and at most200; the final other update gives newT<=136. Initialization increases the counters to8/1/1/6. Signed differences use their modulo2^64 representations; no unbounded C signed-overflow claim is added.

Input snapshot[1408,1456) and output[1456,1488) are disjoint. The unchanged provider reads all six words before its four output stores. Both view loans end before any root reuse. A final staged32/prospective32 byte comparison precedes ready1. Original vmviews/profile9 supports the range borrows and effects14 ordinary import; original ordinary profile3 is not substituted.

## State and publication

Original layout leaves[1280,2048) between staged brk state ending1280 and heap request beginning2048. The old1280/1536 constants in shadow/publish are lengths for views starting2048. Original seed's pre-admission[256,4096) zero check covers the new extension and remains unchanged. There is no new outer-version mismatch with old imported callees.

Stage shape refusal has no payload access. Otherwise it clears ready before admission and may modify private shadow on refusal, while official64[1280,1344) remains unchanged. Commit has no write before ready1,source<MAX,target=source+1,global==target,kind0..2 and the corresponding initial/live header and payload guards. Before or after failed publication global remains source; direct commit refuses2. Success consumes ready0, so repeat commit refuses2 unchanged. New stage replaces an earlier proposal. Fixed exclusive-context access is still required; stored guards are not a hardware authority proof.

Empty/query/byte-only brk bypasses account stage/commit. A genuine positive-prefix mprotect publication commits despite its final-ENOMEM; same-permission nonempty mprotect may advance epoch with unchanged counters. Defensive postpublication guard failures propagate instead of silently returning success; arbitrary concurrent corruption is not promised physical rollback.

## Source-preserving outlines

Full16-patch relation restores original33cff exactly. The previous7a955 and2378 sources and their complete relations remain history. Adapter377169 is unchanged. VM124functions and13imports remain within independent128/64 caps;105 original definitions remain byte-identical. All external signatures and CALL24 remain the same as7a955; expected6432-byte VM metadata is unchanged.

The new preparation before-phase retains original policy through admission/bounds and caches original result into private1552. The thin phase immediately reloads1552/472/464, retains ac_count/allocate/release at its own frame, and retains the0/-ENOMEM mprotect check. The after-phase receives context,count,first,free,operation (six machine words), performs original transition validation, and stores expected free1560. Error paths overwrite1552 exactly as before; five early error blocks share the existing return_value store/false tail. No borrowed view crosses these helper returns. Internal handoff timing changes only reserved extension bytes.

Known preparation source-frame estimates are thin2136,before2440,after1352. The before chain adds2136+8+2440=4584, equal to old prepare own4584; the after chain is3496. The additional frame-route outline moves only original shape and raw syscall-number operations to a read-only three-view/six-word helper. It returns0ordinary,1shape-refusal,2VM; the public root accepts0/2 and otherwise refuses. No payload is read before original shape admission. Its eight remaining blocks are byte-identical. Frame own falls1960->1640; the route helper own1160 has returned before deep dispatch. Known frame->anon PMM is19680 and frame->anon publication19776. Known frame->raw-brk PMM is20336, requiring65104 and leaving432 of65536 bytes. These are predictions from the unchanged compiler frame formula and original measured provider; they are not actual results or a full thirteen-root upper bound. Unmeasured branches still require the original Analyzer on a newly qualified graph.

## Actual validation remains pending

New graph authored expectation:99objects/111exports/96imports/136CALL. The two hex metadata files are predictions only. Module compilation can observe real typed signatures, ELF and relocation counts without waiting for full graph assembly. The subsequent original ld/ELF/Analyzer chain must use actual new objects, preserve every unrelated original object, and cover all thirteen roots. Original98/five-root results do not qualify the changed graph. Independent page-set and ordinary adapter/provider tests must not execute privileged VM publishers.

## Original compiler refusal and narrow SSA repair

The preserved original e8f attempt on adapter 37716969b18a58e700b2010f4892d743160d0707 returned exit 2 on its first call; both original streams were empty and its second call did not start. The complete raw receipt is db29edc515c8982d98aae81a4060578a27fb0191. This failed attempt remains history.

A complete text read of the original compiler shows that value names are interned within a function, and define rejects a type slot already defined. account_count_book declared zero in both begin and slot. The revised adapter e6850b0382555fde44ed9669895bf5b385f4fdbf changes only the slot declaration and its comparison operand to slot_zero. All 18 other complete functions and every operation, literal value, call target, branch, memory range, effect and public signature are unchanged. The whole source is recovered by one inverse context replacement. The combined five complete patches also recover the original initial adapter.

The linked ABI and transaction contract change only the adapter's byte count, SHA256 and Git blob identity. The independent extension layout and guards, initial eight-page membership, original disabled provider, final VM source b10942238a89053b0f0e9d1beb08f600d7f0525f and both expected metadata files stay unchanged. The renamed declaration adds one distinct source-name slot, so a textual frame estimate that counted the invalid duplicate once grows by 16 bytes in account_count_book. It is not a measured new machine frame or a 13-root bound.

The new source has not been compiled, interpreted or run in this repair step. Original compiler limits, graph readers, linker and stack policy remain fixed. A successful original recompile and the complete new graph/13-root Analyzer evidence are still required. The internal fail-38 source path is a static diagnosis; the original process emitted no diagnostic code beyond exit 2.

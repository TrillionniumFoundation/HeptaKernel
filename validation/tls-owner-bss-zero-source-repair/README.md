# TLS owner BSS initial-zero source repair

Status: **source-authored and text-reconstructed; no new checker or subject execution**.

This candidate is based on e78209c921a60287c8f4548c0891d72ca0a34123. It repairs
the third full static run's concrete section-provenance error without
modifying either image or an original binding module. The original failing
run remains FAIL. The parent agent retains its original API/log evidence in
validation/tls-owner-static-e78209c9-failure/; that separate archive is not
recreated by this source checkpoint.

## Exact change

The existing descriptor-plus-frame root is 192 bytes and the IRQ-state root
is 256 bytes. Both are declared in the fixed original boot source's writable
NOBITS section. The original 1,024-byte TLS owner at system-context offset
119,200 remains file-backed .data.

The new owner-syscall observer contains a 3,922-byte complete
`bss_initial_zero` function, SHA-256
`f0f2f653a42f6281199fe5f7edd2848cf11b44dfe87e897fceb85edbd34842ed`.
It proves only that the entire admitted .bss and target occupy the unique
identity-mapped RW, non-executable PT_LOAD memory suffix after its file
prefix. It rejects incompatible types/flags, unbounded or wrapping extents,
and competing loaded or allocated file-backed overlaps. It returns no
fabricated byte string and reads no runtime memory.

The [gABI PT_LOAD definition](https://gabi.xinuos.com/v42/elf/07-pheader.html)
supplies the initial-zero inference. Actual loader compliance, actual
permissions and mappings, and absence of later writes are external
preconditions. ELF flags are not an observation of hardware NX.

The exact original timer physical_views body is reconstructed with its three
previous unique substitutions and one new substitution covering the two
adjacent zero checks. No other expression or result field changes.

| Complete function | Original bytes | New bytes | Exact substitutions |
| --- | ---: | ---: | ---: |
| prove | 15925 | 18722 | Existing 13, unchanged |
| bind_physical | 3516 | 3514 | Existing 2, unchanged |
| callback physical_views | 4401 | 4432 | Existing 4, unchanged |
| timer physical_views | 4161 | 4104 | Existing 3 plus 1 bounded BSS substitution |

The policy binds the complete helper, original source and linker, full
original modules, exact body transformations and limited meaning. The
syscall observer's complete old file is reproduced by reversing only the
enumerated authoring edits. Its ordinary source_paths, physical, callback,
input-digest, prove and qualify functions are unchanged. Both IRQ files
change only the mirrored syscall-source bytes/hash pin; all five IRQ function
bodies remain exact. The old documentation remains an exact prefix.

The two ELF images, complete 103-object inventory, preserved 98/102 rules,
31-entry native mixed gate, all four fixed stack capacities and multiplier
3 plus reserve 4096 remain mandatory. This candidate changes no workflow,
producer, HIA object, assembler source, linker script or original binding.

## Review files

- authoring-review.json contains the complete identities of 17 fetched review
  inputs, authored output identities, complete function hashes, all exact
  reconstruction edits and the full-file inverse check.
- metadata-cases.json contains 61 designed ordinary parsed-metadata cases:
  15 expected acceptances and 46 expected refusals. They cover both ELF
  widths, target/whole-section bounds, full BSS beyond the file prefix,
  unique load ownership and overlap/refusal boundaries. They have not run.

The metadata file is a data specification, not an executed test report or a
full ELF fixture. A future reviewed pure Python checker can apply its exact
patch records and evaluate the real helper; integer_decimal wrappers retain
large integers without JSON number rounding. No native load is necessary.

## Preserved failures and outstanding evidence

The c738 run 49439467862, corrected ccd1 run 49451344882 and e782 run
49461498574 remain separate failures. The latter's step 18 failed at
`bound bytes outside .data`; steps 19 and 20 were skipped. This authoring
review independently confirms the fixed source declarations and wrong old
section read; run status comes from the parent agent's preserved original
evidence.

This checkpoint performed hosted text/hashing work and Git object writes
only. Python, AST, compiler, decoder, gate, provider and guest counts are
zero. No refs are moved. Independent peer review, reviewed metadata checks
and a fresh complete static workflow remain outstanding. It grants no
runtime, current-task, default158 or full Linux qualification.

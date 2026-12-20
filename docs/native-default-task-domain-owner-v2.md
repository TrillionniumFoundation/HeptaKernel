# Domain owner v2: sequential metadata and scan frames

This additive provider keeps `src/default_task_domain_owner.hepta` and its v1
ABI, builders, models, cases, locks, and consumers unchanged. It retains the
same three exported ABI signatures. Selection of v2 belongs to an explicitly
versioned composition; v1 receipts never qualify this different object.

Only `do_claimed_ok` and `do_pristine_ok` are split. Their metadata calls return
before an unconditional call to a new scan helper. Each helper contains the
old suffix after a fixed, reversible alpha rename of its captured SSA parameters,
including every layout, zero, bitmap, count, and refusal check in its original order. The pristine prefix keeps both loans, their
`loan.end` operations, and its original early refusal. The captured parameters
and the prefix false-result variable have explicitly listed reversible alpha
names. These spellings do not reduce the frame: the compiler interns variable
identifiers in first-appearance order. Separate functions reduce the number of
simultaneously live frame slots. Helper boundaries use one LF because the
unchanged native top-level parser does not accept empty source lines. A metadata failure does
not skip any operation that the original function would have executed.
`do_metadata_valid` and the other 29 unchanged original functions are exact.
The old full source is recovered by reversing precisely these two splits and
the explicitly listed alpha renames; no original operation is deleted.

The v2 ABI records both full source identities, 30 unchanged original function
bodies, the two helper boundaries, and the unchanged policy. Its builder first
reruns the original v1 source binding. The `build`, `verify`, and CLI functions
are byte-for-byte copies of v1, checked at every binding. Original whole-object
inspection, sealed admission, link checks, and complete-export stack analysis
remain in the unchanged v1 support module. A v2 schema and explicit source path
prevent a v1 receipt from being mistaken for this new source.

The policy remains `3 * (C + 8) + 4096 <= 65536`, for every complete export.
This source definition alone makes no compilation, stack-fit, host-behavior,
boot, physical ownership, scheduling, or Linux-acceptance claim. Qualification
requires fresh native reports and the complete original owner behavior campaign.

# Adjusted resource snapshot composition

This HIA component combines the existing CPU-time adjustment, resource sample
normalization and native resource snapshot providers. Its caller supplies coherent
ordinary records through 40-byte and 96-byte read roots and an exclusive 536-byte
work root. CPU values from the adjustment replace the sample CPU fields.

The previous-time record, adjusted nanoseconds, normalized resource values and
final snapshot are staged in private work ranges. After all three provider statuses
are zero, the component publishes the full 144-byte rusage followed by the 24-byte
previous-time record. A normal provider refusal preserves the 168-byte public
prefix; a shape refusal preserves the entire work root. Successful publication
requires the documented exclusive ownership and is not a concurrent atomic store.

Five new production source files define the HIA implementation, its ABI, author,
pure data oracle and documentation. The provider sources remain pinned unchanged.
Source qualification includes eight actual recorded author/oracle/static/CLI
checks, 43 data cases, 128 mixed-history transitions and independent full-source
review. Both original source-check attempts, complete command outputs, the copied
reference helper and all peer inputs are retained in the byte-checked archive.

HIA compilation and native calls are separate pending gates. The expected three
objects, eight import/export ABI records (five exports) and three external relocations are planned dimensions.
Real scheduler sampling, task/group serialization, resource-source selection and
syscall integration remain required for the full Linux rewrite. Acceptance is HOLD.

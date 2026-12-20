# Import-start runtime integration

The candidate runtime builder adds the compact `native_disk_init_import_start`
object to the complete 100-object boot-observe predecessor. The existing
`native_disk_init_import_prepare` and `ext2_vfs_import` objects occupy their
original inventory positions. Their full object bytes, source snapshots and
compiler identities must match the independently admitted three-object
component. Only the new caller is appended, producing 101 objects.

The 100-object predecessor retains the original 38-object disk-exec report in
`baseline_report`; its ordinary provider rows are not copied to the predecessor's
top level. Importer selection rereads that exact report, verifies its path,
complete bytes, SHA-256, schema, completed state and 38-object inventory, and
requires the importer to retain its unique position and digest in both
inventories. The preparation row remains the predecessor's original
`import_prepare.caller`. The unchanged predecessor verifier still checks the
complete disk-exec build before either provider is selected, and the existing
coordinator checks still compare both providers' complete bytes, source and
compiler identities against the independently built component.

The original runtime101 R3 failure at source `0dd3fbc2` was a `KeyError` from
reading `original['ordinary']`. The saved schema regression retains a small
projection of that actual observation, including both original provider rows;
it does not represent reconstructed complete native reports. It checks three
accepted saved-report variants and 24 refused variants, including changed
report bytes, incorrect identities, missing reports, changed inventories and a
forbidden top-level fallback. These checks execute no HIA or guest code:

```sh
python3 -I -S -B tests/test_disk_init_import_start_provider_custody.py \
  --output build/import-start-provider-custody
```

## Compilation and graph admission

`tests/disk_init_import_start_runtime_build_support.py` implements the same
`build`, `verify_build`, `bootcall_inputs`, `linked_binding` and `link_native`
interfaces as the predecessor. The argument namespace additionally supplies
`compact_compiler_dir`. The released compact compiler is used only for the new
caller; both provider profiles and all predecessor profiles remain explicit.
The component retains its ten subject compilations, three native admissions,
five ordinary ABI records, two external relocations and three exported stack
checks. Its original 65,536-byte bound and `3 * (call_stack + 8) + 4096` reserve
rule remain required. The complete runtime also requires the four original
boot, fault, syscall-exit and callback stack proofs.

The predecessor report is retained as a complete byte-hashed JSON file rather
than reconstructed from selected fields. Every source input, producer and
object is reread. The top-level compiler inventory gains one compact role;
IRQ qualification keeps its existing separate owner.

`tools/build_disk_init_import_start_native.py` exposes a fresh build with the
original twelve producer arguments plus `--compact-compiler-dir` and
`--output`. Its `--verify-only REPORT` mode rereads the original report without
compilation or subject entry. This native-only CLI leaves production image
construction and guest acceptance with their existing owners.

## Final-image binding

Both ELF64 and ELF32 images must contain the complete original 100 native
texts and the relocated new caller text. The two provider rows must match the
predecessor's linked bindings exactly. The caller's two external relocations
are checked in their actual object order, import then prepare, while the HIA
control flow and component qualification retain prepare-then-import execution.

The new ordinary metadata binder authenticates the full `.hia.abi` section
against the ordered object inventory, including only required alignment
padding. The caller adds exactly 992 bytes. The boot-observe binder accepts an
explicit prefix-preserving inventory extension and binds all of its ordinary
metadata; its default 100-object path still requires the observer metadata to
end the section. This retains the old terminal-position check while allowing
an authenticated appended object. Other profile metadata keeps its own
sections and bindings.

The three original bootcall contributors remain at object positions 91–93,
with 2,656 bytes, eight records and five external calls. The new caller adds no
bootcall metadata. Component admission and final-image binding are distinct
from a general mixed-profile prelink gate.

## Production handoff

The separately qualified object-layout proposal replaces two assembly calls
with one coordinator call, reducing the boot assembly inventory from 34 to 33
calls. Its 619-byte control root consists of the existing 512-byte runtime and
an explicit 107-byte request copy in immediately following alignment space.
The object layout preserves every original storage symbol's section-relative
offset. The final-image proof must separately require unchanged absolute
addresses for the original data and BSS roots, including all four active stacks.
The linker places readonly data after all native text, so a new caller can move
the readonly roots' absolute addresses. Those actual addresses, segment rights,
canonical bytes and pointer targets must be bound in each final ELF encoding.
ABI version 2 distinguishes these requirements instead of claiming that every
resident address is fixed. The physical proof also authenticates the new
authority, all pairwise root separations, and the original readonly disk.

This module is an integration candidate. The default production assembly,
runtime CLI, Make targets and guest campaign remain on the existing runtime
until the new source receives its complete native, transport, physical-layout,
stack and guest qualification. Source checks or object-only metadata checks
carry zero runtime or guest acceptance credit. The ABI records those pending
requirements explicitly and full Linux acceptance remains HOLD.

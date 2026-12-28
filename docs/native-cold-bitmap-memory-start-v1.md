# HIA cold boot and bitmap memory-start owner

The `native_disk_boot_bitmap_memory_start` entry composes loader-memory
admission and the bitmap PMM startup graph in HIA. It accepts the existing
low-memory and extra loader views together with one contiguous mutable state
root. The caller supplies the original boot request; the HIA owner performs
the stage transition and returns the complete provider status.

## State layout

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Boot request, admission work and receipt | 0 | 16384 |
| PMM metadata, pool construction and six-page claim work | 16384 | 61504 |
| Existing memory-start counters and last results | 77888 | 32 |
| Complete mutable state | 0 | 77920 |

The internal admission helper first checks the one-MiB low-memory extent and
exact state extent. An invalid shape returns the unsigned representation of
`-EINVAL` before any borrow, external provider call or write. The extra view's
geometry and physical provenance remain part of the original boot-memory
provider's contract.

The helper borrows only the boot region mutably and invokes
`native_disk_boot_memory`. It ends that loan and returns. Every nonzero result
returns immediately from the owner, preserving all 64 bits and leaving the
PMM memory and counters unchanged.

On success, the owner borrows the boot region read-only and the two remaining
regions mutably. Their half-open ranges are disjoint and exactly cover the
state root. It calls `native_disk_init_memory_start` once, ends all three loans
and returns that result unchanged. The existing memory-start owner retains
responsibility for PMM failure propagation, six-page claims and its counters.

Separating admission into its own function releases that function's stack
before the deepest PMM call. The final linked image must still satisfy the
existing 65536-byte stack policy, including the assembly entry.

The source is `src/disk_boot_bitmap_memory_start_v1.hepta`; its exact ABI and
source identity are recorded in
`compatibility/disk-boot-bitmap-memory-start-v1.json`. The integration graph adds this owner to the four-object cold-boot graph and
six-object bitmap PMM memory-start graph, for eleven HIA objects. It selects
`src/disk_init_memory_start_compact_v1.hepta` as the memory-start implementation
with the same public ABI.

## Native contract checks

The host test compiles the actual owner with the pinned native HIA compiler
and binds it to two explicitly labelled HIA test providers. These providers
expose call order, view geometry and complete return values. The test checks
shape rejection, short-circuiting, full-width statuses, complete root contents,
both guard-page orientations and four compiled incorrect callers.

The separate guest campaign exercises the actual production providers and
physical pages. The host test's model-derived provider counts are labelled
as modeled; its native owner calls are actual executions.

Run the source contract with a fresh output directory:

```sh
make -f tools/disk_boot_bitmap_memory_start_v1.mk check-boot-bitmap-memory-owner-source HIA_BOOT_BITMAP_SOURCE_OUTPUT=/tmp/boot-bitmap-owner-source
```

Run the complete host campaign with fresh output directories:

```sh
make -f tools/disk_boot_bitmap_memory_start_v1.mk test-boot-bitmap-memory-owner HIA_BOOT_BITMAP_SOURCE_OUTPUT=/tmp/boot-bitmap-owner-source HIA_BOOT_BITMAP_TOOLS=/tmp/boot-bitmap-owner-tools HIA_BOOT_BITMAP_OUTPUT=/tmp/boot-bitmap-owner-host
```

The matching GitHub workflow retains the restored tool identities, compiler
outputs and native execution report.

## Integration acceptance

The guest campaign binds every relocated HIA object to the loaded image,
executes cold-boot admission against real Multiboot data, and checks each
claimed physical page by writing and reading its complete contents. Its
complete call graph must fit the existing stack multiplier and reserve.

Default runtime replacement also requires integration with the anonymous VM
caller and the complete default image's resource and stack checks.

## Compact memory-start implementation

The compact source moves the original eleven shape expressions into a
read-only helper that returns before PMM execution. It reuses two same-block
constants for the PMM metadata offset and the claim-work extent. The complete
inverse transformation must reconstruct every byte of the reference source.
`compatibility/disk-init-memory-start-compact-v1.json` binds both source
identities and the observable equivalence requirements.

The equivalence test links the reference and compact callers to the same
five real HIA provider objects. It uses the existing memory-start cases,
protects both guard-page orientations, checks full-width statuses and counters
against the independent model, and compares all root bytes between the two
native executions, including private scratch. Its data-only replay rechecks
the saved complete states without new native calls.

The complete eleven-object integration probe measured a body bound of 20472
bytes. The existing policy gives `3 * (20472 + 8) + 4096 = 65536` bytes,
matching the physical stack allocation. Full physical-guest execution and
default runtime adoption retain their separate acceptance gates.

The frozen two-function owner passed 144 actual native calls and detected
all four compiled incorrect callers. Its 184 provider-double entries are
model-derived counts. The actual production providers and physical pages are
checked separately by the compact host and physical-guest campaigns.

Run compact checks with the same restored tools and fresh output directories:

```sh
make -f tools/disk_boot_bitmap_memory_start_v1.mk check-compact-memory-start-source HIA_BOOT_BITMAP_COMPACT_SOURCE_OUTPUT=/tmp/compact-memory-source
make -f tools/disk_boot_bitmap_memory_start_v1.mk test-native-compact-memory-start HIA_BOOT_BITMAP_TOOLS=/tmp/boot-bitmap-owner-tools HIA_BOOT_BITMAP_COMPACT_OUTPUT=/tmp/compact-memory-host
make -f tools/disk_boot_bitmap_memory_start_v1.mk replay-native-compact-memory-start HIA_BOOT_BITMAP_COMPACT_OUTPUT=/tmp/compact-memory-host
```

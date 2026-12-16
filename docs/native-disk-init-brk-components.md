# Heap initialization and one shared ownership set

The first three heap prerequisites are native HIA components with reproducible
ordinary-buffer qualification. The initializer derives the current fixed
ELF profile's initial break. The combined owner checks that the official PMM
bitmap is exactly the union of six retained initial frames, mmap frames, and
heap frames. The default disk runtime and syscall routing are unchanged.

## Component boundaries

| Component | Native interface | Result |
| --- | --- | --- |
| Initial state | 32-byte accepted-range record, 64-byte mutable state, byte ceiling | Initial break 0x40008000; candidate arena ends at 0x40048000 |
| Original plan and finish | Existing 64-byte state and 128-byte plan | Byte-granular requests and exact page spans; unchanged protocol |
| Exact heap shadow | 1280-byte transition record, 32-byte reply, 4096-byte private candidate | Validate all plan words and both heap books, then stage only heap entries |
| Shared ownership | Original 12288-byte pool, original 12288-byte claim, 5184-byte combined state | Exactly one physical pool accounted for by both 64-slot books |

The initializer requires the same immutable accepted ELF as the loader. Its
numeric range checks do not authenticate executable provenance. Its resource
argument is an absolute byte ceiling supplied by a trusted owner, not a
calculation of Linux RLIMIT_DATA. See the [initializer contract](native-disk-init-brk-init.md).

Both ownership books fit the original PMM capacity. A 128-page pool admits at
most 122 dynamic owners after the initial six; 128 logical slots add no
physical pages. After every native call, the host campaign compares all supplied
readonly root bytes and their surrounding canaries. See the [combined owner contract](native-disk-init-combined-ownership.md).

## Qualification counts

Each complete campaign records the following native entries and controls:

| Entry | Calls and normal returns | Attribution |
| --- | ---: | --- |
| Initializer | 535 | 202 successful initializations, 14 shape refusals, 319 profile or ceiling refusals |
| Original plan | 60 | Query, same-page change, grow, shrink and refusal |
| Original finish | 240 | Four full-width outcome values per plan |
| Combined owner | 1365 | 713 accepted, 652 refused |
| Original heap shadow | 3308 | 3300 campaign calls and 8 original witnesses |
| Separate numeric shadow controls | 8 | All detected by comparison with the independent model |

The combined-owner total includes 924 prior fixture cases executed through
the **new** export: 280 contract cases and 644 authored lifetime snapshots.
Another 183 combined contract cases and 258 joint lifetime snapshots complete
the campaign. There are zero calls to the old native ownership export and
zero side-by-side old-native comparisons. The comparison is against an
independent set-union metadata model. Authored lifetime snapshots represent
ordinary data; they do not allocate or release physical pages.

The initializer campaign compares 108980 complete payload bytes and 213760
guard bytes. Shared ownership compares 40553060 complete readonly payload
bytes and 262080 guard bytes. The CI recorder independently rereads the saved
roots and canaries and re-evaluates the reference models without adding
native calls. It retains the exact source commit and requires a clean tracked
tree for a CI receipt. The shadow campaign compares 17932958 payload bytes
and 1273344 guard bytes across 3316 normal returns. It covers all 16 plan
words, all 8 state words, all 64 first-slot positions and every span length
from 1 through 64 pages. Its 8 controls change ordinary numeric logic in
separate objects and perform no page-table publication. The complete suite
therefore has 5516 normal returns: 5508 original calls and 8 numeric controls.

The recorder also requires the complete expected ownership source inventory,
including the retained fixture/model dependencies. An additional readback can
use `--receipt-dir /path/to/new/receipt` to preserve an earlier receipt without
rerunning either native campaign.

## Stack obligations

The qualified combined-owner object has 89305 text bytes and no external
providers. The unchanged stack analyzer finds a transitive function bound of
14888 bytes, including nested CALL return addresses. An external CALL adds
eight bytes: its caller-before-CALL peak is 14896 bytes. Applying the original
`3 * peak + 4096` policy gives a standalone requirement of 48784 bytes.

The shadow component has a 10024-byte export bound, or 10032 bytes including
its external CALL. Its standalone requirement is 34192 bytes under the same
unchanged policy.

A later coordinator at stack debt D must account for `D + 8 + 14888` and then
analyze its entire actual call graph. This component measurement grants no
runtime or syscall-stack qualification. The fixed stack policy is unchanged.

## Reproduction

Use fresh output directories. The Make entry builds the ordinary components and
the unchanged plan/finish object, executes the three host campaigns, and performs
the read-only combined-owner stack analysis:

```sh
make test-native-brk-components \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/views-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/path/to/disjoint-compiler
python3 -B tests/record_brk_components_ci.py --local-only
```

The checked-in workflow rebuilds the original pinned compiler profiles and
runs the same Make entry. Its recorder omits `--local-only`, verifies the
actual GitHub source commit and clean tree, and uploads the complete native
objects, source snapshots, traces and receipts.

## Remaining heap integration

Actual syscall 12 still requires an exact-span backend, shared physical
allocation and zeroing, coherent page-table publication, and process binding.
All PMM consumers and owned-usercopy must use the same two-book occupancy
contract. A logical finish outcome of zero remains a trusted input; it cannot
substitute for an actual backend commit. These components perform no
privileged operations, syscall entry, or guest execution. Whole Linux
acceptance remains **HOLD**.

# Native 327-page retirement proposal

This independent component derives the original complete retirement-aware
page-table proposal for the 327-page directory workspace. It does not replace
the 256-page source, original receipt, task authority, or default runtime.

The source has 30 functions. The author retains every original function body
under exact token renaming and eight specified literal edits in four functions.
The complete inverse restores the pinned 31,363-byte original, including its
control flow, range checks, error propagation, and original masked table
comparison. The new source is 31,621 bytes. A source check is not native or
privileged execution.

## Interface and ranges

The three ordinary exports are:

| Export suffix | Root sizes in bytes | Writable roots |
|---|---|---|
| check | 320320, 24576 | RAM work |
| prepare | 320320, 369728, 24576 | output record, RAM work |
| validate | 320320, 369728, 24576 | RAM work |

All exports use the prefix `native_directory_workspace327_retirement_`.
Their only imported function is the actual 327-page mapping checker. The caller
supplies a 64-byte phase header, the complete 271,104-byte mapping record, and
both complete 24,576-byte current page-table images. The prepared record contains
a 256-byte header, the complete 320,320-byte input snapshot, and both complete
candidate page-table images.

| Item | Range or value |
|---|---|
| Workspace physical interval | [0x620000, 0x767000) |
| Rounded size | 1,339,392 bytes, 327 pages |
| Logical directory-owner prefix | 1,336,192 bytes |
| Remaining tail | 3,200 bytes |
| Workspace PTE indices in the six-table image | [1568, 1895) |
| Guard PTE indices | 1567 and 1895 |
| Old loader-alias PTE indices | [1552, 1557) |
| Current table images | 2 × 3072 words |

The 256-byte record header and snapshot offset remain 256. The derivation never
globally replaces that integer with 327. Input and record magics are separate
327-specific formats; a previous 256-page record is not reissued as a new one.

## Admission and effects

The inherited algorithm validates the exact view lengths and phase header,
invokes the complete 327-page mapping check, and compares every current word of
both domains. An absent expected word requires exact zero. Present entries
retain the original allowed accessed/dirty-bit relation.

The check operation accepts the declared initial, retired-unmapped, and
retired-mapped phases when all supplied bytes match the corresponding relation.
Prepare and validate additionally require both phases to be retired-unmapped.
Preparation copies the complete input and changes only the 327 workspace words
in each candidate. Every other word, including retained accessed/dirty bits,
is preserved. All five retired loader aliases remain absent. Validation checks
the complete header, input snapshot, and candidate tables.

A failed prepare leaves its output record unchanged. The RAM-work root retains
the actual effects of the imported checker, including its effects on a rejected
input. The ordinary module has no workspace-payload argument: it neither clears
nor writes the directory owner, transaction state, or rounded tail. The initial
successful 327-page claim remains the only operation here that zeroes that whole
physical payload. Later checks and leases must preserve state over the full
rounded range.

## Actual runtime integration boundary

These ordinary phase numbers and table images are data. They do not prove
hardware provenance, ownership, CR3 selection, actual retirement, or a lease.

The original privileged loader-alias retirement entry expects the initial
complete page-table relation before workspace installation. The intended new
sequence therefore retires each actual domain first, binds fresh complete
retired snapshots, prepares and validates the 327-page candidates, then invokes
the 327-page privileged activation entry separately for each active root.
Activation rechecks the actual CR3, complete before/candidate tables, empty
guards and aliases, installs only the admitted workspace interval, and reloads
CR3. Real exclusive authority and a new complete guest/caller stack proof remain
required. The earlier standalone 65,200-byte bound is not a whole-image proof.

The latest reviewed main checkpoint was
`a9bbcf325d12063f93578f0ddac56241d04ce3ef`, including the new PIT/TLS
authority. This module changes no authority entry or scheduler behavior and
does not adopt a default syscall. A later lease must bind the actual running
domain and keep the entire 1,339,392-byte payload intact between calls.

## Source controls

Run:

```sh
python3 -I -S -B tools/author_directory_workspace327_retirement.py --check
python3 -I -S -B tests/test_author_directory_workspace327_retirement.py -v
```

The controls check the whole inverse and every function, scoped literal edits,
preserved 256-byte offsets, predecessor mutation, wrong imports and geometry,
duplicate functions, false ABI qualification claims, and optimized-execution
refusal. They run no HIA compiler, native subject, gate, or guest. Native and
privileged claims require separate fresh build and execution evidence.

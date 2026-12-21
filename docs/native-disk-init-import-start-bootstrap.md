# Import-start bootstrap transport preparation

The candidate `arch/x86_64/disk_init_import_start_boot.S` derives from the
runtime101 callback-dispatch bootstrap with SHA-256
`076c2314491aad50d10b2520c5e8b36fbda248d0985c703c334e30f69932f577`.
The deterministic author retains the predecessor author chain and requires an
exact inverse transformation back to that source.

After the existing snapshot provider succeeds, one six-word call passes the
4,194,304-byte disk, 619-byte control root and 9,024-byte VFS state to
`native_disk_init_import_start`. The existing compact HIA coordinator owns the
prepare-then-import sequence. The bootstrap retains full 64-bit snapshot and
coordinator result checks. Its external assembly CALL count decreases from
25 to 24. This candidate is separate from the selected runtime101 bootstrap.

## Storage and actual assembly verification

The control root begins at the original runtime-state address. Its first 512
bytes retain their original layout; the next 107 bytes hold an exact copy of
the canonical import request. The original canonical request stays in
`.rodata`. The new copy occupies existing `.data` alignment padding and has
read/write section permissions. The coordinator exposes a logically read-only
borrow of those bytes to the importer; the copy has no hardware read-only claim.

An actual `as --64` assembly of both sources establishes the following
section-relative properties:

| Observed property | Result |
| --- | ---: |
| Retained original resident symbols | 120, with unchanged section and offset |
| `.data` bytes | 126,976 in both objects |
| `.rodata` bytes | 2,352 in both objects |
| `.bss` bytes | 730,808 in both objects |
| Original runtime root offset in `.data` | 112 |
| Request-copy interval in `.data` | [624, 731), exactly 107 bytes |
| Nonzero replacement bytes in that formerly zero padding | 33 |
| Additional subject or guest executions | 0 |

The observer compares complete `.rodata` contents, every original resident
symbol, and normalized `.data` and `.rodata` relocation semantics. It checks
the assembled six argument words, their exact relocation targets, both full
64-bit result guards and the complete external CALL sequence. Seven unexecuted
decoded controls cover request-copy corruption, an unrelated data change,
canonical-request corruption, a moved state symbol, a changed control length,
a changed result guard and a changed copy boundary.

All source bytes are frozen before assembly. The exact pinned predecessor and
derived candidate bytes feed the assembler. The report retains source copies,
both objects, command outcomes and standard streams. It rechecks their bytes
and all live source identities before recording success.

```sh
python3 -I -S -B tools/author_disk_init_import_start_boot.py --check
python3 -I -S -B tests/test_disk_init_import_start_boot.py \
  --output build/import-start-bootstrap-qualification
```

## Complete runtime integration

These are relocatable-object checks. The final link must separately bind the
PT_LOAD permissions and physical intervals for all three public roots, exclude
the four stacks, and prove the 619-byte control view is complete. Link-time
pointer values may change when code and sections move, so this evidence does
not assert that the final loaded `.data` differs only in the 107 copy bytes.

The native runtime layer must retain the exact ordered 101-object predecessor,
reuse its original preparation and importer providers, and append only the new
compact caller. A separate three-object ordinary gate must bind the original
providers and both external relocations. The complete boot stack proof must
retain the existing capacity and margin. The independently measured standalone
graph requires 65,440 of 65,536 bytes; that leaves 96 bytes under the existing
policy and makes the actual integrated caller debt material.

The final 102-object inventory, complete linked-image bindings, all four stack
proofs and guest campaigns remain separate from this preparation. The current
default runtime and its source closure are unchanged. Full Linux acceptance
remains `HOLD`.

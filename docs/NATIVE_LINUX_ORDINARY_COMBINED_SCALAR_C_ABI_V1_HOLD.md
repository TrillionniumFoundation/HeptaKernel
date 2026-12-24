# Combined scalar-only C ABI: 16KiB gate HOLD

The fixed ordinary #434 extension and #442 math v15 DSO pair exposes a
unified 290-name scalar-only C header. Exactly 22 borrowed-buffer
math exports are deliberately excluded. The new caller actually compiles
and links all 290 native symbols with 290 JUMP_SLOT relocations. Its corpus
reindexes the unchanged 4,991 old rows and the **previously observed**
247 math scalar rows for all 199 math scalar entries, not new invented
inputs. Of the math rows, 186 are historical v15 smoke and 61 are later
joint-pack smoke; these are not claimed as fresh per-entry original C
differential tests.

The unchanged primary 16KiB host-thread stack with 4KiB caller reserve
**fails in both link orders**: real SIGSEGV (-11) with no completed result.
The same exact caller binaries pass the old 4,991/124 rows at that
16KiB/4KiB boundary. Do not adopt this 290-wide profile or relabel the
original gate. The diagnostic entry intentionally exits 2 with HOLD.

A separate explicitly non-acceptance 32KiB host stack build with the same
4KiB reserve actually passes all 5,238 calls and 290 distinct exports in
both link orders, with zero differences and two guard faults. This is
diagnostic numeric evidence only; it is not a change to the original
16KiB standard. The same-ABI bad math provider is tested only against the
earlier known-safe old 124 corpus (three wrong outputs). A modified math
expectation fails exactly one in the distinct 32KiB diagnostic, and a
bad C arity is rejected at compile time.

The separate reproducible HOLD probe preserves the exact original
16KiB caller and finds 5,132 prefix rows pass, 5,133 first fail on a repeat,
and isolated per-math-row observations show 241/247 pass and six real
SIGSEGVs across three scalar symbols. The failing three symbols are
log2 typed kernel value (three rows), log2 typed flags (two rows), and
intlog10 (one row). A distinct fault diagnostic with an additional signal
altstack and the **same 16KiB/4KiB primary stack** captures signal 11,
code 2 and access to the lower guard in each of three representative
isolated rows (relative to own stack base, no raw process addresses).
Existing fixed math internal call-stack estimates are respectively
9,488 / 8,080 / 7,936 bytes; applying the original ordinary stack policy
would require 32,584 / 28,360 / 27,928 bytes from those estimates.
They cannot be interpreted as prior 16KiB acceptance.

Run the primary runner with `--diagnose` to explicitly reproduce the
actual HOLD and the distinct diagnostic profile, then the separate
`linux_ordinary_combined_scalar_16k_hold_probe_v1.py --help` entry to
reproduce exact per-row failure bounds. The fixed old math DSO, extension,
prior 124-call proof, source locks and production remain unchanged, and
no kernel caller or new typed gate admission is claimed.

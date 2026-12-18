# Dedicated PMM bitmap find-bit build and test

Run `make pmm-bitmap-find-bit` to double-compile all four HIA sources, verify their complete qualified object identities, resolve 10 exports/four typed CALLs, and link the native comparison executable. Run `make test-pmm-bitmap-find-bit` for a fresh build plus the original 608-case fixture: three placements, 1,824 baseline and 1,824 candidate entries.

The original link-views compiler defaults to `$(HEPTA_LINK_VIEWS_COMPILER_DIR)/compiler-rebuilt-2`; GCC defaults to `gcc-14`; Python uses the repository `$(PYTHON)` with `-I -S -B`. Linux x86-64 and actual GCC 14 are required. Outputs default to `build/<target-name>` and must be fresh. Choose a new directory with `PMM_FIND_BIT_OUTPUT`; preserve previous failures and results.

The coordinator loads the entire hash-pinned e0a8 helper under a non-main name. It does not call the old main/session or re-execute the original 43-file bootstrap. The baseline is derived from the full unchanged old PMM source by the sole recorded declaration transformation. Eight original compiler calls, one read-only GCC version query, one GCC build and at most one native test are planned.

Original 128 MiB physical, 64 MiB member, 600-second overall, 120-second compiler/build and 60-second native limits remain. Actual Make inputs and Make/shell/Python/GCC/cc1/collect2/as/ld files are charged and reread. Complete system-library custody is not claimed. Sources, streams, command records, objects, typed/physical reports and available final reports are retained on failure. Unknown partial native entry counts remain null.

Existing PMM/COW rules, the old f0 rename, allocator and boot101 sources are unchanged. The main Makefile appends only one include. No live allocator or COW hardware qualification follows from this component test.

Formal make acceptance is pending. The frozen minimal staged plan invokes `make -f tools/pmm_bitmap_find_bit.mk test-pmm-bitmap-find-bit`; it does not claim parsing all 126 historical includes. The entire original main Makefile prefix is separately verified. Syntax and corrected inert dry-run checks passed. Initial AST-checker and direct-MAKE dry-run failures are retained; that dry run stopped before loading e0a8 or starting any compiler/native code. The indirect PMM_FIND_BIT_MAKE reference now preserves `make -n` behavior. Previous native session 99328 is closed and is never replayed.

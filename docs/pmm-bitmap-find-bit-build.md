# Dedicated PMM bitmap find-bit build and test

Run `make pmm-bitmap-find-bit` to double-compile all four HIA sources, verify their complete qualified object identities, resolve 10 exports/four typed CALLs, and link the native comparison executable. Run `make test-pmm-bitmap-find-bit` for a fresh build plus the original 608-case fixture: three placements, 1,824 baseline and 1,824 candidate entries.

The original link-views compiler defaults to `$(HEPTA_LINK_VIEWS_COMPILER_DIR)/compiler-rebuilt-2`; GCC defaults to `gcc-14`; Python uses the repository `$(PYTHON)` with `-I -S -B`. Linux x86-64 and actual GCC 14 are required. Outputs default to `build/<target-name>` and must be fresh. Choose a new directory with `PMM_FIND_BIT_OUTPUT`; preserve previous failures and results.

The coordinator loads the entire hash-pinned e0a8 helper under a non-main name. It does not call the old main/session or re-execute the original 43-file bootstrap. The baseline is derived from the full unchanged old PMM source by the sole recorded declaration transformation. Eight original compiler calls, one read-only GCC version query, one GCC build and at most one native test are planned.

Original 128 MiB physical, 64 MiB member, 600-second overall, 120-second compiler/build and 60-second native limits remain. Actual Make inputs and Make/shell/Python/GCC/cc1/collect2/as/ld files are charged and reread. Complete system-library custody is not claimed. Sources, streams, command records, objects, typed/physical reports and available final reports are retained on failure. Unknown partial native entry counts remain null.

Existing PMM/COW rules, the old f0 rename, allocator and boot101 sources are unchanged. The main Makefile appends only one include. No live allocator or COW hardware qualification follows from this component test.

## Actual dedicated target acceptance

The frozen dedicated target was executed once through `make -f tools/pmm_bitmap_find_bit.mk test-pmm-bitmap-find-bit`. Make exited 0 in 7.707003 seconds. Eight original HIA compilations, one read-only GCC version query, one GCC build/link, and one native fixture run all exited 0 with empty stderr.

Each newly compiled object is byte-identical to its previously qualified baseline, candidate, packed helper or provider object. Typed and physical linking passed. All 608 cases in three placements produced the exact 1,824 output rows, accounting for 1,824 baseline and 1,824 candidate entries. The native run took 2.596900 seconds. GCC reported 14.2.0; this host used Python 3.13.5 and UID/GID 1000, as observations rather than build requirements.

The complete 100-member original archive contains 4,350,637 raw payload bytes. The gzip is 656,428 bytes. All members, original modes, full gzip/TAR bytes, all eight compiler output streams, and the full native transcript were checked again directly from saved bytes by the author. Final physical scope is 50,666,210 bytes in 110 files including the eight actual host-tool files, original gzip and custody receipt, below 134,217,728 bytes.

Actual report: `validation/pmm-bitmap-find-bit-build-local-8180/original/output/report.json`, Git blob `fe4a1fec9a093681c02dcb869031bcea163fb6d1`. Complete recoverable archive: `validation/pmm-bitmap-find-bit-build-local-8180/originals.tar.gz.b64`.

This executed the dedicated fragment target, without parsing all 126 historical Makefile includes. The main Makefile's entire old prefix plus one include was separately checked. The standalone build-only target was not additionally run. Session 68795 is terminal; session 99328 was not replayed. No CI, COW, boot101 or allocator activation is claimed.

The earlier static-checker error and the GNU Make direct-MAKE dry-run failure remain in the source packet. That dry run stopped before loading the original helper or starting a compiler/native process; the indirect PMM_FIND_BIT_MAKE reference fixed it. The corrected inert dry run and this genuine target acceptance both passed.

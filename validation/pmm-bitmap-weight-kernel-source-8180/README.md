# PMM bitmap-weight kernel/COW integration

This opt-in source package connects the measured bitmap-weight PMM consumer to the existing real kernel COW gate. The boot assembly calls `pmm_bitmap_integrity_f0`, while `kernel.o` already owns `f0` for allocator operations. The new HIA file changes only the consumer export and function identifier. It adds no wrapper and preserves every instruction, block and loan.

`make build-pmm-bitmap-weight-kernel` double-compiles only this named consumer with the original qualified58c views compiler. Four measured provider objects are reused. Whole new consumer text must equal the prior40bc object. Original canonical ELF and mixed metadata functions check the five-object closure:11 exports,6 imports,7 external CALLs and5600 metadata bytes. Original compiler streams and the staged compiler are retained. The final Make target appears only after all checks and the complete report succeed. A failed output directory is preserved and never automatically replayed.

The exact first request is in `named-compile-request.json`. Twenty input files were actually materialized and read back, and all43 original compiler qualification files were reread unchanged. AST/data checks and an inert Make dry-run passed. No new compiler, linker, native or guest has run.

After separate environment/command review, `make test-pmm-bitmap-weight-hw` uses the unchanged boot objects and15 original support objects plus this five-object closure. The old dishonest no-op PMM control remains. The derived QEMU oracle changes only two paths and keeps all ten original tests, exact status/error precedence, complete-state immutability and real COW/PTE assertions.

This leaves the old PMM object and empty `nm -u` gate intact. It does not change the default disk-init build or the frozen101-object runtime. The original262144-byte boot stack reservation is unchanged; a new whole-kernel stack proof and actual hardware results remain pending. Existing12136-return native evidence is reused, never rerun. No general IRQ ownership, SMP or host-kernel qualification is claimed.

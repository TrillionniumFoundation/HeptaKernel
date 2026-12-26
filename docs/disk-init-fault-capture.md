# Combined HIA fault capture and publication

Use `--fault-compiler "$KERNEL_TLB"` on the disk init boot builder
or `fault_compiler` in the Python API. This option has no additional
compiler profile dependency. The original two calls remain selected
when the option is absent.

```sh
python3 -I -S -B tests/test_disk_init_fault_capture.py \
  --fault-compiler "$KERNEL_TLB"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL_TLB" --fault-compiler "$KERNEL_TLB" \
  --output build/fault-capture
```

The exception stubs and the 15 GPR saves remain in assembly. After
reserving 32 bytes below the normalized frame, the caller passes RSP
and the two IST1 bounds to a single HIA entry. It returns the complete
status or diagnostic in RAX and the caller restores the reservation.
The fatal status path still enters the original stop envelope.

The compiler reproduces object 101 before building the combined
entry. The entry validates the fixed stack roots, then calls the
original controls body under a private name. Only success reaches
the 176-byte frame copy, 32-byte control copy and phase 15 write.
The stack checker binds the runtime, record and IST1 addresses, all
256 stubs, the complete caller and the pinned HIA bytes in both
loaded images. The two archived providers remain linked for ABI
coverage and are absent from the reachable fault call graph.

## Checks

The Linux x86-64 host test uses an isolated position-independent
executable with non-replacing memory mappings. It substitutes four
constant CR reads in a separate host-only build. Each of 384 invalid
argument cases must leave all three mapped pages intact. For 96 valid
cases the test compares the diagnostic and every byte of those pages
against the archived fault publisher, including high error bits.

With the combined launch and boot block-size options, the image
contains 112 objects, 150 external calls and 14 direct calls from
assembly. The combined exception path needs 3,376 bytes including
the hardware and saved frame. The full fault stack peak is still
4,000 bytes because the later stop path determines the maximum.
All four stack proofs pass without changing the stack policy.

On PC and Q35 the combined image passes 18 fresh boots and replay
of 424 calls. A real CPL3 UD2 checks both copies, the CR values and
the full-width result. While the CPU is stopped, QMP independently
reads the 22 saved words from the exception stack and compares
them to the published frame. The 587 negative controls include
changes to every published record word, entry and return omissions,
changed register values and altered linked code. These tests cover
first entry on the existing IST1 stack. Nested fault recovery and
full Linux acceptance remain unqualified.

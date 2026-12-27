# Direct HIA copies on disjoint edges

Pass `--direct-edges` together with `--short-views-compiler`. This enables
the existing shortedge HIA profile on the 25 VFS providers. When
`--short-io` or `--short-vm` is enabled, their providers receive the same
optimization. The earlier forms remain selectable by omitting the flag.

```sh
python3 -I -S -B tests/test_disk_init_direct_edges.py \
  --compiler "$OUT/short/compiler-rebuilt-2" --core-compiler "$CORE" \
  --edge-compiler "$EDGE"
```

The original frame layout reserves 576 bytes of scratch space. Each
block has at most 16 input arguments. A scalar argument takes one word
and a view takes two words. On a disjoint edge the compiler can copy
each argument to its destination without first writing and reading it
in scratch. An edge that could overwrite a later input retains its
staged copies.

The verifier disassembles the staged and direct objects. It checks every
removed scratch store and load, requires disjoint local sources and
destinations, and checks the bytes of each retained load and store in
order. Both sequences must end at the same mapped jump. No branch,
external relocation or symbol may enter the middle of an altered copy.
Both objects preserve every ABI record and the complete stack frame.

The selected short directories retain the staged programs and objects
under `staged/`. The verifier compares those artifacts against the
original pinned providers, checks all admitted objects and rebinds
the active code and resolved calls to the two kernel images.

With zero prior direct VFS providers the three groups save another
224,644 raw bytes. Starting with fourteen direct providers the remaining
savings are 91,700 raw bytes. All four VFS configurations produce the
same loaded text and pass their 4,336 directed, 282 persistent and 81
guarded checks. The host test also runs 48,526 I/O calls, 1,763 VM
cases and 102 negative controls.
For the combined select, VM and I/O image, ordinary PC and Q35 cases
use shift zero, except for socket-pair exit and getpid-exit (shift six).
Other rates can make the PC
timer expire between logging and executing an E820 or exception block.
The register campaign retains its own fixed rate. Every trace row and
the command arguments are checked on replay. Full Linux acceptance
remains HOLD.

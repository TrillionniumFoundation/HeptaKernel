# Preserve released stack-checker identities while retaining unsigned arithmetic

The integration based on `c4d6d3fade2e486c114baa0bd77312785d0d3aa4`
placed the unsigned Core arithmetic extension in the canonical boot-stack
checker. That changed one of the released compact compiler's 53 frozen sources,
so its source-map identity no longer reproduced the published toolchain lock.
The same canonical checker is pinned by the typed-buffer and TLS toolchains.

This change restores `tools/check_disk_init_boot_stack.py` byte for byte to
published blob `21dc285a6edaff200e0207a59ad6c95a097646c6` (32,251 bytes,
SHA-256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`).
The complete former extended checker is retained, byte for byte, as
`tools/check_stack_unsigned_core_arithmetic.py` (SHA-256
`a970feef82e987e6609af29762c49e18b08ceae23c2cbbdcfa4427b3f16d6af5`).
The rusage-values, adjusted-snapshot and cputime builders explicitly import this
extension and pin its new path to the same original digest. The original
arithmetic-control test imports that same extension. No HIA subject, provider,
stack policy or released compiler lock changes.

## Actual checks on this source change

- The original 27 arithmetic controls pass: five accepted encodings/contexts and
  22 rejected controls. These are static stack-analysis controls; no fixture
  machine code or kernel subject is executed.
- All three original consumer `source_binding()` functions pass and resolve the
  unchanged extended analyzer at its explicit new path.
- The original compact `identities()` function finds exactly 53 sources and
  reproduces the released map digest
  `7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`.
- Reversing the four import/path substitutions recovers every original consumer
  and control-test file exactly. The extension itself has no byte changes.

`prior-compact-source-mismatch.json` retains the actual failed pre-fix comparison
against the canonical files at `58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`.
The other JSON files retain the complete source and control results.

No earlier runtime, wait or accounting execution is reassigned to this new
source commit. Running qualification trees remain frozen. This repair adds
zero native subject calls and zero guest boots; it restores compatibility with
existing released compiler sources. Whole-kernel acceptance remains `HOLD`.

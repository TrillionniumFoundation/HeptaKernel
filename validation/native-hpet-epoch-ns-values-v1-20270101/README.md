# Fixed-epoch HPET nanosecond values — actual native validation

The ordinary-buffer HIA adapter passed 436 actual native calls: 384 independent
cases and 52 calls in five retained-allocation histories. This is a numerical
conversion qualification. Hardware sampling, protected current identity,
clock-incarnation publication, real process CPU time, production runtime
integration and guest execution are not claimed.

## Exact interface and preserved contracts

The read-only request40 is [1, cycles, epoch_cycles, period_fs, 0].
Output32 is [ns, remainder_fs, delta_cycles, period_fs]. Accepted results satisfy
delta*period = ns*1000000 + remainder with 0 <= remainder < 1000000.
Both cycle values are full u64. Invalid shape/version/reserved/period,
cycles below epoch, and a mathematical ns result above UINT64_MAX preserve
the entire mutable output. Every request and all 64-byte guards are checked.

The existing Linux cyc2ns and elapsed source/ABI contracts remain pinned and
unchanged. Those contracts retain multiplication wrap and parameter/delta
normalization; this adapter adds a distinct exact conversion contract.

## Actual command receipts

The exact native argv, cwd, stdout, stderr and exit receipt are under commands/.
The native command exited 0 in 5.430671886 seconds, with empty stderr.
The original preflight compiler attempt failed with exit 2 (empty compiler
stderr); the generated source lacked its terminal linefeed. The first
reference attempt also found duplicate labels for equal boundary values.
Both original failures, sources and durable process receipts are retained.
Only the terminal linefeed and duplicate identical fixture values changed.

Two empty-PATH component compiles were byte-identical. The complete HIA object
has one ABI record, one export, no imports/external relocations and 4827 text
bytes. The full admission gate, object, ELF shared library, loaded text before
and after, and 78-file source closure are present.

The unchanged unsigned-DIV analyzer and original 3x plus 4096 stack policy
produce a standalone requirement of 13168 bytes within 65536. Possible divide
exception sites remain recorded. No runtime stack proof or general
divide-exception-freedom proof is claimed.

## Saved replay

Strict complete-build/observation replay exited 0 in 1.02605789 seconds.
The eight inconsistent saved-copy checks exited 0 in 1.023595016 seconds:
full-width status, mutable payload, readonly request, guard, retained address,
missing history step, missing ordinary case and an unsupported hardware claim.
Saved modes disable target-library loading and made zero new target calls.

The original absolute-path receipt must not be rewritten to make relocated
files appear equivalent. On this recorded desktop, replay is:

    /usr/bin/python3.12 -I -S -B /home/qian-qi/heptakernel-fdf862-hpet-ns-source/tests/test_hpet_epoch_ns_values_v1.py --verify-only /home/qian-qi/heptakernel-fdf862-hpet-ns-native-r1/report.json

## Complete evidence

The archive stores the seven delivered sources, all four original campaign
directories, exact native command logs, and durable terminal/stdout/stderr
receipts. members.json binds each original path, byte count, mode and SHA-256.
Every archive member was read back and compared against the original bytes,
mode and digest. The original directories and frozen source files were not
modified by packaging. Tool binaries and original locked compiler paths are
identity references, not silently relocated replacements.

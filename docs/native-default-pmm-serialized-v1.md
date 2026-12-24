# Opt-in native serialized default PMM owner v1

The existing six-word allocator ABI and every accepted operation are unchanged.
The qualified original Core v8 object is linked under a private symbol without
changing any of its 52,610 instruction bytes. The assembly bridge preserves the
six argument registers, obtains the 8-bit initial APIC ID, calls the separate
scalar native kernel-tlb HIA owner, calls the original allocator, and releases
the exact generation token with the same state pointer and extent. The actual
three relative calls and both native text images are checked in every linked
candidate. The bridge does not implement allocator semantics. Mixed raw/borrowed
or address-extraction probes in the restored qualified compiler were refused;
this is not a claim about future compiler versions.

A global 24-byte descriptor serializes all legacy arena calls, not merely the
bounded dual-zone fixture. The transport high-bit error space is separate from
the legacy u32 allocator status. BUSY occurs before touching the original
request/reply/state; retry uses the same request. A failed release is fail-stop,
not automatic rollback. Generation exhaustion refuses reuse. The token is not
a cryptographic credential or a lifetime capability for individual frames.
The bridge is not linked by the default Makefile; native machine code and
original production source remain unchanged.

## Reproduce

Run the assertion-enabled harness with the qualified compiler and QEMU capsule
paths (new output directory outside the checkout):

```sh
python3 -I -S -B tests/default_pmm_serialized_v1_run.py \
  --core-compiler /path/to/native-compiler \
  --kernel-compiler-dir /path/to/qualified-kernel-compiler \
  --qemu /path/to/capsule/run-qemu \
  --qemu-binary /path/to/capsule/usr/bin/qemu-system-x86_64 \
  --output /path/to/new-output
```

The actual report is [here](evidence/default-pmm-serialized-owner-v1-actual.json).
The original standalone test retains its exact loaded-library text gate and
all 12 original groups, 10,331 counted commands. The separately composed
candidate ran 10,418 actual native calls on each arm with full state, guards
and returns equal, including the 65,536-page exact 8,256-byte state.
Thirteen owner controls and the wrapper BUSY retry passed. Two real pthread
runs (16 and 2 threads) observed 139,293 wrapper attempts, 3,608 accepted
original calls, 135,685 transport BUSY responses, 1,544 claims and releases
each, 516 legacy double-free refusals and zero duplicate live claims.

The original foundation boot source, original packed cases, support HIA objects
and linker script were unchanged. Original and opt-in guest each passed on
PC/32MiB and Q35/64MiB (exit 33, serial transcript byte-identical per machine).
Actual native no-store acquire and actual wrong release extent bridge each
failed through the unchanged original guest observer (exit 35) on both
machines. The native no-store host check also observed a dishonest token
without an installed owner lock and refused it.

## Pending

This is a single-BSP actual original foundation execution and host pthread
concurrency, not default physical SMP execution. The original foundation
stack allocation is 256KiB, not the 16KiB stack of the separate compact owner
fixture. The strict existing stack model refused the original core instruction
`not rax`; no kernel stack bound is certified here. The global lease does not
implement a TLB shootdown, physical frame lifetime credentials, crash recovery,
interrupt-lock policy, or Linux page allocator replacement. Actual default
SMP, interrupt call-chain, TLB coherence when applicable, whole Linux,
production adoption and existing release gates remain HOLD.

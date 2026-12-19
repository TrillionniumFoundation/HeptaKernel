# Native HIA timer activation coordinator

`src/disk_init_timer_activate.hepta` owns the ordinary observation sequence around
the existing timer-start terminal: increment the call counter, call the original
terminal once, publish its complete status and return that status. It uses the
separately released `hepta.hia.program.timercall.v1` compiler.

## Interface and behavior

```text
native_disk_init_timer_activate(
    observation: mutbuf, state: u64, descriptor: u64, irq_top: u64
) -> u64 effects(privilege, read, write, trap)
```

The public interface occupies five machine argument words. The observation view
must contain exactly 16 bytes: the call counter at offset 0 and the last status
at offset 8. Every other length returns the full 64-bit representation of `-22`
before any root access or imported call. Invalid lengths do not validate pointer
provenance; the caller still owns that separate obligation.

For the admitted shape, the counter wraps as `u64` and is stored immediately
before `native_disk_init_timer_start(state, descriptor, irq_top)`. The existing
status remains visible to the terminal at call time. The coordinator stores the
full returned status at offset 8 and returns the same value. Success and refusal
both follow that publication rule. All three scalar arguments retain all 64 bits.

The caller introduces no raw hardware operation, address extraction, counter
reset or phase publication. Its ABI describes the exact imported terminal and
caller under contract 10, magic `HIATMW01`, section `.hia.tabi`. The caller has two
ABI records and one external call relocation.

## Native construction and host qualification

The strict builder requires the released timer compiler and the unchanged
released kernel producer. It compiles the coordinator twice under an empty
`PATH`, compiles the original timer terminal twice, performs only the terminal's
public symbol rename, links sealed object snapshots, and rechecks the complete
caller and provider text. The linked privileged image is inspected as bytes and
is never loaded on the host.

| Native identity | SHA-256 |
| --- | --- |
| Coordinator source | `0241034faa5f9a48dff1015b865cf207ad8c8d67f254d2598fb51d38c72bf580` |
| Coordinator object | `210db95c1b08bd8906638c4cd20760285d68d0f5f392c0fbef8b612e21956cac` |
| Unchanged timer terminal source | `6644511e5499d117afea30927dc94c6213959ca489edaae7437a3c0dc96fe462` |
| Renamed original timer object | `59ceac9cdeb1c7e48ed3efff83c00f6e3fcef3891c25304e610b8b66bf28ba80` |

Host behavior uses only the coordinator and a separately compiled C observation
fixture. That fixture records all three scalars, the new counter and the old
status at import time, then returns the configured full-width value. Original
privileged terminal objects are absent from every loaded host image.

The completed local campaign contains:

| Calls | Count |
| --- | ---: |
| Valid ordinary cases across counters, prior statuses, scalars and results | 840 |
| Guarded invalid-length cases | 6 |
| Null/protected-root invalid-length cases | 12 |
| Signature-preserving compiled wrong implementations | 24 |
| Total coordinator entries, including controls | 882 |

All 846 guarded original calls retain complete before/after payloads and both
32-byte guards. Their journal is replayed independently. The 12 null/protected
checks return without importing the C fixture or accessing the protected root.
The 24 compiled controls return normally and are detected by result, complete
root or import-time observation differences. Controls cover misplaced writes,
incorrect count sequencing, narrowed lengths/scalars/status/returns, swapped
arguments and incorrect refusal/success results.

The ordinary cases invoke the C fixture 840 times; the compiled controls invoke
it 22 times. These observed fixture calls are separate from the real timer
terminal's execution count, which remains zero on the host. Complete loaded
text, compiler/tool identities, retained source inputs and saved roots are
reread before a successful final receipt.

## Standalone stack proof

`tools/check_disk_init_timer_activate_stack.py` analyzes the complete statically
linked coordinator and unchanged real timer terminal. The original boot-stack
analyzer follows every reachable direct call across both fully bound object
spans. It observes 10 native functions and 1,481 reachable instructions.

The coordinator's transitive function stack is 5,576 bytes. With the external
CALL return address, the existing factor of three and 4,096-byte reserve require
20,848 bytes, within the fixed 65,536-byte boot allocation. This calculation
does not include a future assembly caller's existing debt and does not establish
the complete runtime stack. No subject, privileged terminal or guest is executed
by this static analysis.

## Reproduce

After reproducing the dependencies and timer compiler documented in
`docs/native-hia-timercall.md`, run:

```sh
make test-native-disk-init-timer-activate \
  HEPTA_KERNEL_COMPILER_DIR=build/kernel-compiler \
  HEPTA_TIMERCALL_COMPILER_DIR=build/timercall-compiler \
  DISK_INIT_TIMER_ACTIVATE_OUTPUT=build/timer-activate-native \
  DISK_INIT_TIMER_ACTIVATE_TEST_OUTPUT=build/timer-activate-host \
  DISK_INIT_TIMER_ACTIVATE_STACK_OUTPUT=build/timer-activate-stack
```

All output directories must be fresh. The focused workflow
`.github/workflows/native-hia-timer-activate.yml` reproduces the original compiler
dependencies and new release lock, then runs the same construction, host
behavior, raw-journal replay and standalone stack gates.

## Runtime integration

This component is not yet selected by the default disk-init boot assembly.
Integration must bind its observation window to the actual physical layout,
prove separation from timer state256, descriptor32 and the existing stacks,
share the exact original timer object, retain the new metadata, and requalify
the final ELF32/ELF64 image, synchronous boot stack, timer/IRQ paths and guest
refusals. The original timer's ownership and machine-state preconditions remain
in `compatibility/disk-init-timer-abi.json`.

Local native/host/standalone-stack qualification is complete for this component.
Actual privileged executions and guest executions credited here are zero.
`runtime_qualified` remains false and full Linux acceptance remains **HOLD**.

# Initial task and owner contexts in HIA

The [discovery guest](x86-owner-boot-memory-v1.md) previously used a
caller-written continuation, two task records and guard words. The
initial-context guest delegates these stores and initial lease publication
to two native HIA exports. It preserves the old registration and restore
providers, the RF IRQ path and the default runtime.

## Before the first IRET

The caller passes the address of the task0 slot, the actual control stack
pointer, both loop labels, the terminal continuation and the IRQ callback.
HIA checks the low-memory geometry, label ordering, callback descriptor and
the zero state of all destination ranges. It constructs three raw 160-byte
records. The continuation uses IF clear. Each task receives all 15 GPR
canaries, CS 24, SS 16, flags 0x202 and its own stack top. The running
task0 slot remains zero and the task1 slot receives its initialized frame.
HIA installs the schedule, task stack, registration and epoch guards.

After the original lease initializer returns, HIA requires result 2. It
checks all ten registration words, both cells, active generation, guards,
free epoch and the initial diagnostic and lease fields. It then commits
the last result, the expected free token and phase 1 in order. The first
restore uses the exact returned task0 frame address. A late fault can
leave a partially initialized record and the caller quarantines failures.

The checks depend on fixed linked addresses, stable writable normal RAM,
one BSP and no nested interrupt or concurrent mutator. The task
labels come from the caller. Numeric geometry alone cannot establish
mapping lifetime or safe entry into arbitrary code.

## Verification

Use the [locked compiler profiles](x86-owner-pmm-job-v1.md) and one
fresh output folder per build.

~~~sh
python3 tests/test_x86_owner_boot_context.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/context-host
python3 tests/test_x86_owner_boot_context_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/context-irq --icount
python3 tests/test_x86_owner_boot_context_qemu.py \
  --verify --qemu "$QEMU" --output build/context-irq --icount
python3 tests/test_x86_owner_boot_context_controls.py --output build/context-irq
python3 tests/test_x86_owner_composed_stack.py build/context-irq
~~~

The guarded host test compares the complete 77,824-byte original owner and
PMM prefix, including every frame byte. It accepts both data gates and
rejects 589 mutations. The host supplies a simulated registration record.
The guest executes the original initializer before HIA publication.

QEMU uses its default TCG clock when the clock option is absent. The
optional instruction-count mode uses shift 4, alignment off and sleep off.
The saved command and receipt distinguish the two modes. Both use the
same guest and timing thresholds. Eight default-clock attempts refused
before setup during development. Separate PC and Q35 default-clock runs
later passed. The two-board instruction-count campaign and saved replay
passed on the same ELF32 image with SHA-256
`66d996cea0e674bde377b73d2973f1fa6ee402d7a4602592d8257a8e91f6cad8`.

| Board | Boot records | Real IRQs | Lease closures | Fresh jobs | Map records |
| --- | ---: | ---: | ---: | ---: | ---: |
| PC | 7 | 9 | 3 | 2 | 7 |
| Q35 | 7 | 9 | 3 | 2 | 9 |

The reader checks all seven ordered boot boundaries before projecting the
three original registration and restore records for the frozen RF reader.
The hardware IRQ suffix remains byte-identical. It rejects missing or
repeated calls and checks full arguments, registers, return values and
stack positions. All 53 changed copies per board were rejected.
[Linked stack analysis](x86-owner-composed-stack.md) binds 15 providers.
The initial calls fit the boot stack and leave 672 bytes at peak.

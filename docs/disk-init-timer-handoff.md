# Publish phase 11 after starting the disk-init timer

The opt-in Timer-call entry `native_disk_init_timer_handoff` owns both
timer activation and the successful user-entry observation. On the first
nonzero timer status it returns the full u64 to the original fatal guard.
It does not update the phase or entry count on that path.

The entry checks the 512-byte runtime root before calling the original
activation body privately. That body checks its 16-byte observation,
increments the timer attempt count with wraparound, calls
`native_disk_init_timer_start` and records its status. After success HIA
writes phase 11 to runtime +16 and increments the u64 at +104 with
wraparound. Assembly still loads the initial frame and calls the
architectural user-entry terminal.

The original IRQ stack ends at the GS descriptor address 0x4c1000. The
caller passes this address once. The HIA coordinator supplies it to both
terminal arguments. The builder checks this equality, the state and
observation boundaries, the machine argument bytes, call destination,
fatal branch and initial frame load in both ELF images. This handoff
requires the observed single-CPU layout.

## Reproduction

Follow [compiler rebuild](disk-init-compiler-rebuild.md) with
`--with-timer`. KERNEL, CORE, BOOTCALL and QEMU have the same meanings
as in [boot resources](disk-init-boot-resources.md).

```sh
TIMER=build/profiles/timercall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_timer_handoff.py --timer-compiler "$TIMER"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --output build/timer-handoff
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/timer-handoff --output build/timer-guests --qemu "$QEMU" \
  --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/timer-handoff --output build/timer-guests --qemu "$QEMU" \
  --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/timer-handoff --output build/timer-guests
```

The timer switch is independent of resource startup and can be used alone
for the linked-image checks. The guest tests require the boot observer.
The low-memory guest cases also require resource startup.

## Verification scope

The timer compiler must reproduce archived object 098 exactly. The builder
checks the two Timer-call contributors, four records and two relocations
against the actual objects and both linked images. It pins the original
timer provider at index 043. Only the new coordinator reaches that provider
from the boot graph. The timer path uses 6,608 bytes including its return
address.

With the options above and the original frame, the build contains 105
native objects, 136 external native calls and 26 direct assembly calls.
The boot peak remains 20,272 bytes. The policy requires 64,912 bytes of
the 65,536-byte boot stack.

The 135 guarded host cases use a recording terminal. They cover 25
successes, 100 nonzero results and ten length refusals. PC and Q35 runs
exercise the real timer on normal exit and UD2. Both ELF refusals and both
low-memory refusals must leave the timer observation zero. The 12 guests
produce 88 checked calls, with saved replay and 62 negative controls.
These tests do not establish general IRQ scheduling, multicore behavior
or full Linux compatibility. The default image remains unchanged.

## Fixed IRQ addresses

With `--timer-compiler "$TIMER" --timer-roots`, the HIA caller takes
only the observation and runtime views. It supplies 0x4c1500 for IRQ
state and 0x4c1000 for both the GS descriptor and the IRQ stack top.
The linked image must still have these exact addresses. The two x86
address loads disappear, reducing the timer path by 64 stack bytes
to 6,544. Both ABI records and the machine argument sequence are
checked against the selected profile. Omitting the option keeps the
four-argument entry.

Run the host test with `--timer-roots` as well. Its 257 cases cover all
single-bit length changes for each view, counter wraparound and
full-width terminal errors. Adding the flag to the combined build in
[loader context](disk-init-loader-context.md) leaves the counts at
110 native objects, 145 external native calls and 19 direct assembly
calls. The PC and Q35 suite checks 318 calls across 16 boots and saved
replay. The 286 rejection checks include changes to the fixed profile
marker and the actual IRQ state and GS arguments at the terminal.

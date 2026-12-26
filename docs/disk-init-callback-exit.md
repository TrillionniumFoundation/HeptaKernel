# HIA callback dispatch and exit publication

Enable `--callback-compiler` with the pinned disjoint compiler and
`--core-compiler` with the native gate compiler. The Python builder
accepts `callback_compiler` and `core_compiler`. This option is
independent of the launch and fault profiles. The original callback
transport remains available when the option is omitted.

```sh
python3 -I -S -B tests/test_disk_init_callback_exit.py \
  --callback-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --output build/callback-exit --compiler "$KERNEL_TLB" \
  --callback-compiler "$DISJOINT" --core-compiler "$CORE"
```

The callback saves the bridge status before loading the same captured
frame. A new HIA entry checks the 160-byte frame and 83,296-byte work
area. It passes a 512-byte runtime view and both scalar values to the
original dispatcher. A normal call reaches the original finish provider
and returns the frame. The exact 64-bit action 16 selects the exit
publisher with a 32-byte read-only process view at offset 83,264 and
a separate writable runtime view. Only successful publication passes
action 16 to assembly. A publisher that unexpectedly returns 16 yields
EPROTO. Other nonzero results retain all 64 bits.

The native gate admits four objects, seven ordinary records and three
relocations. The stack proofs bind the original dispatcher, finish
provider and publisher bytes, both coordinator calls and the remaining
assembly compare, refusal guard and halt. The bounds include the live
caller frames across dispatch and publication. With launch and combined
fault capture enabled the image has 113 objects, 152 external calls and
13 direct assembly calls. The syscall and callback peaks stay at 56,192
bytes, with a conservative 4,944-byte bound for the new completion path.

## Test coverage

The 510 host checks compare complete frame and workspace contents across
normal, terminal and refused calls, malformed view sizes and synthetic
publisher responses. The host stand-in is isolated from kernel links.

On PC and Q35 the combined campaign adds a user program that calls
`getpid`, checks for PID 1 in the restored frame and exits with status 42.
The guest observes the callback coordinator, dispatcher and finish
provider during the ordinary return. It observes the original publisher
on the following exit, and checks the runtime against the process record
through QMP. The combined profile passes 20 fresh boots, replay of 514
calls and 692 negative checks. This exercises one real userspace return.
It does not qualify every syscall, nested callback or multiprocess case.

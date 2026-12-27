# HIA callback return and diagnostic continuation

On the terminal boot profile use `--direct-frame --frametail-compiler`
with the new compiler in place of `--haltframe-compiler`. This requires
both `--boottail-compiler` and `--haltstop-compiler`.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-haltstop --with-boottail --with-frametail
python3 -I -S -B tests/test_disk_init_frame_tail.py \
  --frametail-compiler "$OUTPUT/frametail/compiler-rebuilt-2"
```

## Return ownership

The native syscall capture has already saved the 160-byte frame,
cleared the direction flag and called its registered callback. The
entry shim places the five-word vector in RSI and jumps to the
HIA export. RDI still points to the live frame. The callback reuses
the return address at `syscall_top - 168`. No call or return instruction
remains in that shim.

Contract 32 in `.hia.7abi` accepts the declaration
`failto native_disk_init_stop_start`. The compiler checks the privilege
and exact zero-result signature and rejects an ordinary call to that
import. It copies the incoming frame pointer and records RBP immediately
after its push as the observed stack pointer at `syscall_top - 176`.
The private function has the same HIA body and the same observation,
bridge and completion providers as the terminal callback profile.
The export reserves 128 bytes and still CALLs the private body with
a real return address. Action 16 halts in that body. For action zero
the export uses LEAVE and RET directly to the original capture. For
a diagnostic it disables interrupts, clears the source tag, loads
the stop vector, unwinds, realigns and jumps to the HIA stop export.

## Evidence

The 120-object candidate has zero assembly CALLs in the disk-init
runtime source, 169 external native calls and two separate external
tail jumps. The three assembly jumps to HIA exports and the native
calls inside providers remain. The privileged entry path still needs
architecture-specific code. The default kernel profile is unchanged.

Boot and fault maxima remain 18,400 and 3,984 bytes. Both syscall and
callback bounds decrease from 56,944 to 56,912 bytes and require
174,832 of 262,144 bytes under the original policy. The checker
accounts for the inherited address, each private call, both edges
of the refusal branch, callee saves and the live exception frame.

The 35-stage compiler rebuild passed receipt replay and the host
test rejected 42 malformed programs. The PC and Q35 campaign passed
20 fresh boots and replay, including six callback transfers, two
observed returns to the high capture address and four native halts.
QMP sampled both the live return word and the saved stop pointer.
The callback-specific diagnostic edge was checked statically. The
guest workload exercised the stop export through boot and fault paths.
All 47 control groups passed 12,224 rejection checks. The preceding
boottail configuration passed replay and 12,142 rejection checks.
Full Linux acceptance remains on hold.

# Independent release review

The original seven-file evidence package, including `summary.json`, its archive,
compressed reports and README, remains byte for byte as frozen by the executing
campaign. The later independent review and readback are additional files beside
that package; they are not claimed to be members of its original manifest.

`independent-review.py` directly calls the same final shared object using
manually constructed buffers. It imports no campaign model or helper. Its
44 actual calls include 33 ordinary cases and eleven protected-memory checks.
They cover dynamic names/inode aliases, separate lowest FD/OFD allocation,
high-register narrowing, full-state O_TRUNC, preserved unowned tails and old
cursors, active/inactive pins, ETXTBSY, namespace/capacity/generation/error
order, physically inaccessible optional pins and a physically read-only pin.
Source and shared object are read again after the calls. No guest is rerun.

`root-readback.py` checks all 2630 archived payloads and the original manifest,
the production object/shared text, and 852 full object-to-ELF64-to-Multiboot
bindings across 22 builds. It parses all 44 raw streams itself, joins each of
562 openat observations to the actual raw capture and selected return, compares
entire packets/user pages/pin tails and checks unchanged state on errors. The
counts separate basic positives, compiled controls and actual exec/reexec.
It also checks real linked allocations for nonoverlap, absent retired exports,
15 unchanged canonical helper bodies after renaming, and complete CI coverage.

The reader uses only standard-library code and the `Elf` byte reader from the
already published IO root review. The result records that helper's exact hash.
It imports no campaign oracle and runs no compiler, target code or VM:

```sh
python3 validation/native-vfs-open-syscalls-20261207/root-readback.py \
  --output /tmp/open-root-readback.json
```

The published readback additionally uses `--check-live` to verify the frozen
25/139/160 host/basic/exec inputs and the actual main Make/CI/doc/mk bytes.
Those live checks require the recorded external compiler paths or an equivalent
reconstructed environment. The main Make targets already ran, concurrently,
before the original archive was frozen. The root readback adds no execution
credit to that campaign. Remote CI completion is not inferred.

The bridge still copies q224 and sign-extends the bounded u32 return in assembly.
The buffers are disjoint, already resident and exclusively owned. This is not
general Linux namespace, process lifetime, fault recovery, or full-gate closure.

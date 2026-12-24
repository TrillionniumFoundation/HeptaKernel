# Ordinary math v15 stack and independent C boundary

The two scripts are intentionally separate. The static script decodes the
exact already-built userspace ELF, not a kernel image. It checks the
entire executable text range, identifies fixed-frame prologues, direct
calls and in-frame branches, and rejects unclassified explicit stack
pointer/frame-pointer operations. Direct base-pointer offsets are within
their declared frames. The frame graph has no recursion. For each frame,
the per-entry conservative stack-pointer excursion includes the 8-byte
incoming return word, saved 8-byte frame pointer, allocated frame and
the maximum child-frame excursion. This accounts for the actual internal
calls that are not the cross-object typed relocation count. It is not
an arbitrary pointer provenance or full memory safety verification.

The actual user-space guard harness calls all 221 exported entries
through the generated C ABI header, plus two additional representative
inputs for the largest-frame routes. It allocates a caller-owned
32 KiB pthread stack between two local inaccessible pages and verifies
that the actual thread has the intended stack attributes. The two
isolated child guard-page fault controls, no-core limit, and ordinary C
bad-expectation control are separate from the positive numeric checks.
The compiler independently reports stack usage for the local C worker
and test consumer. A marker prefix after join is an empirical
observation only, not a proof of untouched memory or libc overhead.

The independent conservative engineering allocation is three times
the analyzed native frame excursion plus an ordinary C caller reserve;
it is not an original Linux kernel stack guarantee. No kernel stack,
interrupt, actual kernel ABI, device, physical memory or production
call-site replacement is exercised or claimed.

Use the exact v15 pack, source checkout and external FLS source described
in the pack README:

```sh
python3 analyze.py /path/to/ordinary-pack /path/to/v15-closure \
  /path/to/exact-source-checkout /path/to/exact-external-FLS.hepta \
  > static.json
python3 guard.py /path/to/ordinary-pack \
  /path/to/v15-all-export-receipt.json static.json
```

The guard harness pins the published static receipt and the exact
all-export fixture receipt.

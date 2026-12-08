# Correct the original replacement generation matrix

The production change in this batch is one Python test line:
`field.endswith('fd')` becomes `field.endswith('-fd')` in the existing
`tests/test_guest_open_replace_native.py:bounds_campaign`.

The old condition also matched `source-ofd` and `target-ofd`, so those labels
changed a descriptor generation instead of an OFD generation. Both the native
composition and the model received the same wrongly prepared graph; their
agreement did not prove the intended OFD boundary coverage. No HIA owner,
descriptor primitive, syscall adapter, compiler lock, or model behavior changed.

The original Make gate itself was rerun successfully:

```sh
make test-guest-open-replace-native \
  PYTHON=python3 \
  HEPTA_COMPILER=/tmp/heptakernel-tools/core/native-compiler
```

It executed 580 mixed cases, 1,270 bounds cases, 32 stale-transaction cases,
423 corruption cases, five protected-memory cases, and all six original
compiled error controls. Its original Linux campaign also passed all 331
operations, including 164 replacements. That older campaign keeps its original
private fd window 64–71 and soft limit 72; it is separate from the new adapter's
same-fd-number, limit-8 qualification.

An additional observer directly called the corrected, otherwise unchanged
`bounds_campaign` against the same eight native objects produced by this Make
run. It compared the complete initial canonical graph of each of the 60
generation cases with an independently constructed expected graph, then let
the original native/model check execute and compare the complete final state.
The corrected matrix actually changes an FD generation in 30 cases and an OFD
generation in 27 cases. Three vacant-target cases have no target OFD to modify.
FD generation changes include the matching sidecar word; OFD changes leave the
entire 384-byte descriptor/sidecar prefix untouched.

The three generations are `UINT64_MAX-2`, `UINT64_MAX-1`, and `UINT64_MAX` for
each source/target field across self, same-OFD alias, vacant target, another
OFD, and the final old alias. The raw before/after states for all 60 cases are
retained in `bounds-audit/corrected-bounds.json` inside the archive.

Reverting just the selector in an in-memory copy of the exact Python bounds
function is detected at zero-based call 1216: its first `source-ofd` case changes
FD generation words at offsets 0 and 256, while the intended OFD generation is
at offset 384. The observer rejects that wrong input before attributing it to
a native OFD test. The reverted function and both complete initial states are
retained as a control; this control is a Python fixture-input check, not a
claim of another compiled target error control.

`receipt.json` binds the original Make output, the direct bounds audit, the
one-line diff, current and previous test sources, native object identities,
and the compressed archive. All 66 archive members were reread and checked
against `artifact-index.json.gz`. A development mistake in the additional
observer—initially forgetting the duplicated FD generation sidecar word—was
rejected before native execution and is also retained with its source. The
earlier new-adapter r1 failure and r2/r3 successes remain untouched in
`../native-vfs-replace-syscalls-20261208/`.

# Short HIA usercopy frame

Use the UserViews bootstrap as input to the same rebuild tool. Use a
different directory for the regular short VFS compiler.

```sh
python3 -I -S -B tools/rebuild_disk_init_short_views.py \
  --root "$HEPTA" --userviews-compiler "$USER_VIEWS" --output "$OUT/short-user"
python3 -I -S -B tools/rebuild_disk_init_short_views.py \
  --root "$HEPTA" --userviews-compiler "$USER_VIEWS" --output "$OUT/short-user" --verify-only
python3 -I -S -B tests/test_disk_init_short_file_ops.py \
  --build "$PARENT" --compiler "$OUT/short/compiler-rebuilt-2" \
  --short-user-views-compiler "$OUT/short-user/compiler-rebuilt-2"
```

Use a compatibility build of the selected split profile as the parent
before shortening. Add `--short-user-views-compiler "$OUT/short-user/compiler-rebuilt-2"`
to the existing short file operations build to select the new frame.

The shortuser and shortuedge modes preserve the UserViews compiler’s exact
privileged import checks. The native compiler reproduces the active source
with its old header, then compiles the shorter form twice. Both variants
must match in their entire `.hia.uabi` sections. All control-flow targets
and external relocations are compared at instruction granularity. The
physical stack checks and the callback proof use the selected slot 75,
including its active digest. The frame and source in the parent group
remain available to recheck every original profile lock.

For `pipe_vmsplice`, the 26,899 instructions in the frame include 53
external calls. The frame shrinks from 169,765 to 155,055 text bytes.
The host test links all 125 objects with six shortened providers, checks
139,358 instructions, rejects 18 corruptions and exercises 818 vmsplice
frames. Boot, syscall, callback and fault stack limits remain unchanged.
The pipe profile without short select uses icount shift 5 for bad
ELF, missing init and getpid-exit. In the local socket-pair profile
with shortened user views and without shortened VM providers, exit
and getpid-exit use shift 6. The PC and Q35 fixtures use identical
rates for each case. Replay checks all trace rows and the launch
arguments. A stop at a translated block boundary can otherwise cause
the trace to include a second pre-execution record.
Full Linux acceptance remains HOLD.

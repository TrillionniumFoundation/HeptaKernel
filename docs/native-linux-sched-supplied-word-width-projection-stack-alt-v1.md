# One same-ABI direct numeric serialization alternative for cross-width projection

This isolated alternative preserves the original arithmetic, four profile-mode mapping, input/output shape checks and final tail clearing. Its deterministic author replaces only the five external typed serialization calls with equivalent private fixed four-/eight-byte load/store loops on the exact prevalidated caller-owned numerical views. No actual bitmap, resource/permission, hardware, address or system state is accessed. The original typed graph, original C results and original conservative stack HOLD remain unchanged.

All 3,452 previously qualified profile rows reproduce the exact historical original C transcript digests for both true machine widths and compare against two old and two alternative native graphs (6,904 old plus 6,904 alternative actual native calls). An additional 13,808 separate host-level reverse calls match the original low nbits and source extent; these are not internal typed composition or additional original C coverage. 534 alternate invalid no-write calls, 8 empty-null calls, two compiled byte-shift mutants and real same-ABI duplicate link refusal. The alternate graph has no external imports.

Both actual unchanged 16 KiB host guard runs complete 78 representative rows, with 4 KiB volatile caller reserve, read-only anonymous input, and two stack, two input, and one read-only-write fault control per link. Strict existing decoder establishes SP3936 and unchanged engineering formula15928<=16384 in both link orders. **Standalone alternative PASS.** Original typed graph remains historical SP5728/formula21304 HOLD. No threshold change, automatic provider switch, real Linux source replacement, kernel execution or production selection.

Replay:
```
python3 tests/test_linux_sched_supplied_word_width_projection_stack_alt_v1.py \
 --compiler /path/to/compiler --source-bundle /path/to/pinned-bundle \
 --build /path/to/empty-output
```

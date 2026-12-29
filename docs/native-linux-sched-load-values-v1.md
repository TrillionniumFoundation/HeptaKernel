# Native Linux LP64 load value primitives V1

Exact upstream Linux 7.3.4 CONFIG_64BIT `scale_load` / `scale_load_down` and fair.c load_weight `update_load_add`, `update_load_sub`, `update_load_set`. The original full source hashes are pinned by the existing fair delta source lock and the exact additional macro/function excerpts are independently verified against it. Original C reference uses the original load_weight struct; no live kernel objects exist in this harness.

Two separately exported pure ordinary userspace functions:
- `native_linux_sched_load_scale_lp64_v1`: input exactly 8 bytes unsigned LE weight; output exactly 16 LE bytes (scale_load(w), scale_load_down(w)). Left shift by 10 wraps as unsigned long; down shifts by 10 then clamps nonzero w to minimum 2, preserving zero. NICE_0_LOAD cross-check 1024→1048576, inverse scaling 1048576→1024.
- `native_linux_sched_load_update_values_lp64_v1`: input exactly 32 LE bytes (mode 0 add/1 sub/2 set, old unsigned weight, old inverse u32 zero-extended, operand). Output exactly 16 LE bytes (new wrapped weight, reset inverse=0). Old inverse wider than u32, invalid mode or malformed shape rejects with -EINVAL, with no output write. These are adapter rules; original C stores only the u32 field. The function produces scalar snapshot values; it never changes a task, runqueue, live scheduler or actual system state.

Replay:
```sh
python3 tests/test_linux_sched_load_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-load-values-replay
```
Optional `--original /path/to/fair/source/files` as in the fair delta test re-extracts from all full pinned original files. GCC -O0/-O2 and independent Python arithmetic versus independently compiled native HIA at wrap, zero/minimum/clamp and 54/63/64-bit boundaries, guard checks, compiled mutants for shift, minimum, add/sub and inverse invalidation. No kernel-level adoption, concurrency, lock state, production path, or 32-bit profile claimed.

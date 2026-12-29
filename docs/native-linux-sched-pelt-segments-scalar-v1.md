# Ordinary typed PELT segment scalar, canonical decay import
 
The pure copied original `__accumulate_pelt_segments` arithmetic at the
existing pinned Linux source lock now has a standalone typed export
`native_linux_sched_pelt_segments_scalar_v1(u64,u32,u32)->u32`.
The caller has two genuine R_X86_64_PLT32 references to the canonical
typed decay scalar and carries no duplicate decay coefficient table.
Original u32 argument/result widths and modulo arithmetic preserved.
No actual task, runqueue, PELT object, clock or scheduler access.
 
12,188 selected copied rows (historical overlap explicit) compare exact
original C O0/O2/O1+UBSan, independent integer model, previously qualified
native segments buffer and two newly linked typed native builds. Covers
every period 0–2019 plus extreme u64 periods, u32 boundaries and seeded
rows. Missing decay provider rejects link; wrong typed width rejects
compile; changed same-name provider fails identity and arithmetic check.
Four actual compiled native mutations. Cold object and shared images
match; fixture-only receipt agrees except provenance. Historical buffer
source and receipt unchanged. No original replacement or deployment.
 
```
python3 tests/test_linux_sched_pelt_segments_scalar_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/pelt
```

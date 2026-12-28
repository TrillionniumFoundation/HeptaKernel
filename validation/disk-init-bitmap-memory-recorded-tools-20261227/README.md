# Recorded host tools around bitmap memory guest v2

This independent receipt adds a reusable tool-identity boundary around the
unchanged accepted bitmap guest campaign. It closes the raw runner's missing
readback of the recorded disassembler binary. The original HIA, ABI, assembly
fixture, runner, source catalog, and 705-member raw capsule were not changed.

The implementation was checked in the isolated worktree based on
`4bfa2a4e690bde436515b65582f41806681c59ea`.
The integration parent is
`5e83c946f474a46afb478748cbc42e74d1a05fcc`, whose intervening change only
adds the separate owner CI receipt. The saved r2 build and execution report
identities are matched against the frozen capsule manifest before replay.
`summary.json` binds the implementation, checks and independent receipts.

## Observed results

| Check | Result |
| --- | --- |
| Fixed host tool inventory | cc, ld, nm, objcopy, objdump; all five present |
| Fixed compiler inventory | core, views, disjoint; all three present |
| Identity checks | Canonical path, byte count and SHA-256 before and after |
| Complete source closure | 230 entries, unchanged across both checkouts |
| Guard controls | 19 checks pass; external/native execution forbidden |
| Original semantic replay | PASS, all 17 named controls rejected |
| Saved original coverage | 26 boots, 52 call records, 72 written/verified pages |
| Saved physical fault controls | 8 detected, no successful-page credit |
| New subject compiles / native calls / guest boots | 0 / 0 / 0 |
| Final image stack | Eight images rechecked by the unchanged original runner |
| Stack policy | 65,536 physical bytes; 3 × (body + 8) + 4,096 |
| Full Linux acceptance | HOLD; default runtime installation remains false |

Fifteen guard controls reject malformed inventories, changed identity files,
changed reports or path bindings before the original runner is launched.
The other checks cover post-run decoder drift, failure-path readback,
an incomplete original control set, and exact large-integer JSON loading.
All 19 use isolated fixtures; their launcher is mocked and an audit hook
forbids external/native execution. They add no physical coverage.

The one actual saved semantic replay invokes the original producer runner
and its existing disassembler-only replay restriction. It rechecks real
recorded trace/page bytes and the complete final image/stack proof. Its
original 17 controls remain separate from the 19 new guard checks.

## Files and readback

- `guard-controls.json`, `guard-controls.stdout`, `guard-controls.stderr`:
  the independent controls and full test output.
- `guarded-replay.json`: before/after inventories, original report links,
  exact child command, output identities, fixed coverage and scope.
- `guarded-replay.json.stdout`, `guarded-replay.json.stderr`:
  unchanged original runner's captured output.
- `original-replay.json`: the original semantic replay result.
- `guard-readback.json`, `guard-launch.stderr`: wrapper result and diagnostics.
- `entrypoint-checks.json`, `make-parallel-dry-run.txt`:
  YAML, shell/Python syntax, sparse closure and parallel Make ordering.
- `capsule-integrity.stdout`, `capsule-integrity.stderr`:
  unchanged capsule verifier output.
- `summary.json`: hashes, precise scope, and reproducible commands.

The complete recorded absolute paths are intentional. Replaying these
historical bytes requires the original producer tree and recorded host tools.
A different host should produce a fresh campaign through the Make entry.
The guard also requires cataloged source bytes to match its current checkout.

```sh
python3 -I -S -B tools/guard_disk_init_bitmap_memory_guest_tools.py \
  --verify /home/qq/HeptaKernel-20261227-integration-guest-tools-guard/validation/disk-init-bitmap-memory-recorded-tools-20261227/guarded-replay.json
make -j8 -f tools/disk_init_bitmap_memory_guest_v2.mk
```

Use fresh output paths for a new campaign. The Makefile serializes restore,
build, execute and replay with file dependencies even when several public
targets are selected in parallel. Its public execute/replay targets read
back the guard receipts. The new workflow uses these same entries after
portable capsule integrity verification and retains complete raw outputs.

The workflow has been statically checked locally; this receipt does not
claim that the newly added workflow has run on GitHub. Its fresh campaign
must obtain its own successful CI result. The historical QEMU version is
10.2.1 with its original recorded binary hash; the workflow records the
actual installed version without asserting a fixed version.

The new checks bind file identities at their readback points. They do not
make files immutable or establish additional scheduler, SMP, exception,
default-installation or general Linux behavior. Original proof assumptions,
physical thresholds, exact stack policy and acceptance scope are unchanged.

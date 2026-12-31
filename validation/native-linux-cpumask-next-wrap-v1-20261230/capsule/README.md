# cpumask_next_wrap complete evidence capsule

The original LP64 FORCE_NR_CPUS=64/65 campaign completed before preservation. This capsule retains its files; packing and independent recovery did not rerun qualification.

## Actual original results

| Phase | Actual result |
| --- | --- |
| Original C r1 | Compile 1 failed: 1 compiler attempt, 6 driver processes, 0 target calls. Complete failure records remain retained. |
| Original C r2 | 2 complete compilations, 7 driver processes; both 13,656-byte libraries match. Between the two 70-file C closures, only the recorded 20-byte warning-flag insertion changed. |
| HIA build | 18 compiler processes and 6 original prelink calls. |
| Native run | 2,546 HIA and 2,169 original C calls, including actual independent carry sequences. |
| Protected child | 40 HIA / 22 C calls, included in the totals above; the original 300-second threshold and cleanup passed. |
| Saved replay | 6 static decoders and 44 saved rejection checks; 0 new compilers, targets or subject-library calls. |

## Complete retained bytes

- 792 regular files, 215 explicit directories and 70,624,689 file bytes.
- USTAR: 71,331,840 B; SHA256 `56c871af2de8f6bae88e56aba5bcfa01f6819f25f497a268038e0c863694d612`.
- Single gzip: 25,018,961 B; SHA256 `55cb03ab8d8151cfe7db0fe46548f4f7998b3785d5bac3b3277f4e1d072077a3`.
- Ordered parts: 8,388,480 / 8,388,480 / 8,242,001 B.
- Manifest SHA256: `6d28123b24f0a0cc4757a4e9c3fec707cda02caad6592b41084be66b46f2fc1e`.

`campaign/` contains the complete dedicated execution tree: both C attempts, both source trees, all HIA build files, full observations, protected-process files and saved replay. `transfer/` contains the complete dedicated transfer tree, original operator records, preparation, prior drafts and independent reviews. `tools/` retains the seven identified external C/Python/objdump tools; the campaign also retains 43 qualified HIA tool files.

`scope.json` binds the 70 / 70 / 119 original input maps and their saved snapshots, all nine required report/receipt roles and the exact reference correction. `members.json` records every path, kind, mode, length, SHA256 and Git blob. Original license text remains in the complete source files.

## Actual preservation and fresh recovery

The sole pack job `1a2ca5429aa-13a23-104a` and sole independent readback/restore job `1a2ca54cc00-13a23-1060` both finished with exit 0, complete durable output and no timeout. Packing found the full original trees unchanged. The independent reader checked every part/member and read back every restored file and mode.

These phases added 0 compilers, targets, decoders and guests. The historical pack receipt correctly records readback as pending at pack completion; the later independent receipt records PASS. Recovery uses an exclusive fresh-root claim and a final completion marker, not an atomic whole-tree rename. Original evidence paths were not overwritten.

## Independent file-only recovery

From the repository root, choose existing canonical parents for a new restore root and report:

```sh
capsule_dir="$PWD/validation/native-linux-cpumask-next-wrap-v1-20261230/capsule"
python3 -I -S -B "$capsule_dir/capsule_readback.py" \
  --directory "$capsule_dir" \
  --expected-manifest-sha256 6d28123b24f0a0cc4757a4e9c3fec707cda02caad6592b41084be66b46f2fc1e \
  --restore-root /absolute/new-cpumask-evidence \
  --report /absolute/new-cpumask-readback.json
```

Both destinations must be absent and outside the recorded original roots. Recovery requires exit 0, a PASS report, a completion marker and no failure marker. This command only parses and restores files. It does not invoke project verifiers, compilers, decoders, subject libraries, native entries or guests.

Reports retain their original absolute path identities. File recovery is not a new native campaign at the recovery path. The capsule is not a complete operating-system image or portable host installation.

## Component boundary

Qualification covers the two fixed local cpumask_next_wrap profiles and explicit HIA view refusals. It does not claim scheduler/SMP integration, CPU hotplug, live online-mask synchronization or full Linux acceptance. Full Linux acceptance remains HOLD.

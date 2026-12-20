# Packaging cached-observer evidence

`tools/pack_task_getrusage_cached_evidence_v1.py` is separate from the original
published packager. It accepts six completed directories named `mapped-native`,
`mapped-host`, `mapped-linux`, `frame-native`, `frame-host` and `frame-linux`.
All reports must use the explicit cached-observer schemas. Both complete host
campaigns must pass; partial runs cannot produce a qualified archive.

The packager first inventories the completed files, then executes the six
matching `--verify-only` commands. Its own `replay-receipts/` directory records
the exact command, observer/Python identities, exit status, stdout, stderr,
and unchanged report identity before and after each saved replay. No receipt
is added inside a completed evidence directory. Replay adds no native subject,
Linux syscall or guest execution.

Every archived file has an original absolute path, archive path, byte count,
mode and SHA256. The packager independently reads every compressed member back,
rejects missing/duplicate/extra members, and compares retained bytes with their
original files. It retains complete original core/disjoint producer custody,
requiring the same file set and bytes as the published reference archive.
Native reports must bind those compiler identities. Current input sources,
saved sources, original reports and package/replay sources are retained.

| Evidence category | Credited observations |
|---|---:|
| Fresh cached mapper host campaign | 409 |
| Fresh cached frame host campaign | 231 |
| Fresh cached mapper reference comparison | 54 native; 21 Linux |
| Fresh cached frame reference comparison | 72 native; 0 new Linux |
| Previously published reference archive | Separate 126 native; 21 Linux |
| Original r1/r2/r3 interrupted campaigns | Zero successful campaign credit |

The fresh totals are 640 host-campaign entries and 126 reference-comparison
native entries, or 766 fresh native entries. The frame comparison reuses its
matching mapper's 21 Linux observations, so that reuse earns no additional
Linux execution credit. The previous archive is retained under its own prefix;
its counts are never transferred to the fresh results.

Interruption JSON and surviving hash-bound files are retained separately.
Referenced files lost during an executor reset are explicitly listed as
unavailable. Their existence, contents and completed counts are not inferred.

Example, after all six fresh reports have passed:

```sh
python3 -I -S -B tools/pack_task_getrusage_cached_evidence_v1.py \
  --build-root /dev/shm/heptakernel-getrusage-cached-2d97 \
  --toolchain-root /workspace/scratch/b6936f99c499/kernel-native-toolchains \
  --history-root /workspace/scratch/2d97dcf93b90/kernel-continuation-evidence \
  --output validation/getrusage-cached-observers-v1-20261220/qualified \
  --evidence /dev/shm/heptakernel-getrusage-cached-2d97/independent-review \
  --evidence /dev/shm/heptakernel-getrusage-cached-2d97/native-byte-equivalence.json \
  --evidence validation/getrusage-cached-observers-v1-20261220/equivalence.json \
  --evidence tests/test_getrusage_cached_observers_v1.py

python3 -I -S -B tools/pack_task_getrusage_cached_evidence_v1.py \
  --verify-only validation/getrusage-cached-observers-v1-20261220/qualified
```

Archive-only verification does not extract files or execute native subjects.
Executing the strict saved observers requires the original declared paths,
repository inputs, tool identities and runtime. Python, binutils and runtime
shared libraries are identified but not bundled. This is an observation and
source-custody archive, not a portable runtime image. It does not qualify the
default kernel route, live accounting, faultable usercopy or guests. Full
Linux acceptance remains **HOLD**. Creating these tools makes no CI success
claim; such a claim requires a completed remote workflow receipt.

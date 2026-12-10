# Legacy common-entry host regression: retained originals

## Observed result and exact scope

**PASS** for the completed `native_linux_vfs_dispatch` legacy host regression in
`/tmp/heptakernel-9e091-legacy-host-r1`. This is the historical common bundle with
**22 native objects, 51 ABI records, and 35 relocations**, admitted by the separately
locked **24-object gate with its 256-byte output**. The later 32-object gate is
not part of this run. The common bundle already contains the two v2 objects;
this campaign qualifies the existing scalar and lifecycle routes and their
integration, while the separate v2 campaign qualifies the new vector routes.

The original test reported `PASS`, reread its frozen source and loaded text
inputs, and observed unchanged loaded text. Its actual Linux reference kernel
was **6.18.64**. This does not claim execution of pinned Linux 7.3.4, a guest boot,
or a full Linux rewrite: the original report explicitly keeps
`full_linux_acceptance: HOLD` and `guest_executions: 0`.

| Original campaign observation | Actual count | Meaning |
| --- | ---: | --- |
| Directed native common-entry comparisons | 4,336 | All root bytes, full 64-bit results, and six external canaries checked per call; 4,081 calls also use the independent object model. |
| Persistent mixed native sequence | 282 | The same three root addresses retain dirty arena bytes and shared state across calls. |
| Real Linux comparisons | 282 | The corresponding sequence runs through raw Linux syscalls with the same lowest descriptor numbers. |
| Linux verification syscalls | 4,512 | Observer operations inspect the two file images, live cursors, and flags; these are not additional native subject cases. |
| Protected child processes | 81 | 66 exact start/end probes, 12 inaccessible shape probes, and 3 unsupported-call probes with inaccessible arena/state. |
| Compiled native defect controls | 33 | Source-authored defects are compiled; every control returns normally and is detected by an actual difference. |
| Invalid HIA loan controls | 5 | Each is compiled twice and rejected with exit code 2 and empty standard output. |
| Host supervision controls | 2 | An injected parent error verifies reaping; an intentionally omitted cleanup is detected. These earn zero native HIA control credit. |

These rows describe different kinds of observations and must not be summed into
one undifferentiated test count. The Linux and persistent native rows exercise
corresponding operations. The host supervision controls are separate from the
33 compiled HIA controls.

The legacy root profile is request **224**, arena **4,192**, and canonical state
**9,024** bytes. The original directed report covers full-width seek results,
low-32-bit syscall and argument decoding, lifecycle routing, shared descriptions,
status flags, dense data/hole semantics, truncation, generation boundaries,
execution pins, and refusal order. It preserves the pin tail and compares the
complete accessible storage. These are bounded-profile claims, not unrestricted
Linux system-call coverage.

## What is retained

All **1,265 original campaign files**
(**110,931,721 bytes**) are retained byte for byte, including:

- The untouched `report.json` and directed, interleaved, Linux, and supervision histories.
- All 83 frozen source inputs, original Core providers and their receipts,
  compiled objects, linked native libraries, gate inputs/outputs/workspaces,
  compiler stdout/stderr, and source-authored defect and invalid-loan controls.
- Both host supervision cases and their original observations.

The archive additionally retains the **seven exact tool executables** identified
by the original build report: Core, Views, Subviews, Disjoint, linker, symbol
inspector, and Python. It retains the original combined make output log and an
explicitly reconstructed invocation metadata file. The latter is written after
execution: the expanded Python command is parsed from the original make log,
the make target is `test-linux-vfs-dispatch`, and exit 0 is reported by the root
runner's collected session 20158. The original shell argv was not independently
saved, and this metadata does not pretend otherwise.

The total is **1,274 retained files** and
**147,057,946 original bytes**. File contents and Unix
permission modes are preserved. Container timestamps and ownership metadata are
normalized; this is not a filesystem image. The executable files do not include
an entire copy of their dynamic system libraries or the Python standard library.

The original legacy suite stored complete-comparison results and per-call
histories with hashes. It did **not** write every full before/after root image as
the separate v2 suite did. This package retains all records the original suite
actually wrote, without inventing missing raw snapshots.

`artifact-index.json` maps every retained path to its original absolute path,
byte size, SHA-256, permission mode, and containing archive. `summary.json`
records the exact profile, counts, tool identities, all 83 frozen source hashes,
container identities, and independent restore outcome. These identities refer
to the completed historical run, not to later worktree edits.

Original report SHA-256:

`6c3dc2eb44028cd3dcbe8b8046b396495bccbe2a79a7cbead5ca95371c3cbcea`

Artifact-index SHA-256:

`5f238b067c6555af75c90ad40545ef8e10a19578cd35234eee0286b810a01ca8`

Summary SHA-256:

`920566cf9684079dbbe87e64345016a038698b8d79f014fd9dfa8073f6def583`

## Containers and readback verification

The complete tar stream is compressed as XZ and divided into exact byte pieces
of at most **4 MiB**. Individual pieces are parts of one stream; concatenate them
in numeric order to obtain `campaign-originals.tar.xz`. The restore script does
this in memory after checking every piece.

| Retained part | Bytes | SHA-256 |
| --- | ---: | --- |
| `campaign-originals.tar.xz.part-000` | 4,194,304 | `13d70f1308901b15101542bc3d9ac6be61903dbd6752e032209e5384786112a8` |
| `campaign-originals.tar.xz.part-001` | 4,194,304 | `a1bbceb097663fb20c3427e11fe71aec247a704cb9680f95676b1a3656768126` |
| `campaign-originals.tar.xz.part-002` | 1,939,692 | `921cc9fe3e78f478b9c5d6673186d0916def172b8becb5ecf787d321cffc1b81` |

Concatenated archive: **10,328,300 bytes**, SHA-256
`02a8f689c27d01b4dd6b717899c3685eba743f1f7006adcbeec1ed150a41c9bd`.

The packing operation actually performed all of these checks:

1. Rehashed all 83 retained source copies against the frozen original report,
   and verified the history and host-supervision report hashes.
2. Reopened the completed XZ/tar container and read every member to EOF,
   checking every member's SHA-256, byte size, and permission mode against the
   original file and the manifest. It rejects links and non-file members.
3. Read back every saved part and verified both its own hash and the exact
   concatenated container hash.
4. Ran `restore-evidence.py` as a separate process into a fresh directory. It
   checked the index, all parts, all members, and every restored file's complete
   contents and permission mode. It restored **1,274 files** successfully.
5. Independently compared every restored file with its still-existing original
   input a second time. `restore.stdout` and `restore.stderr` retain the actual
   outcome; stderr is empty.

No source campaign file was removed or changed by packing. Reproducible temporary
archive and restore copies may be removed after successful verification to save
disk space; the retained containers, index, receipts, and original run remain.

## Restore the complete retained evidence

From the repository root, with a Python installation providing `lzma`:

```sh
python -I -S -B validation/native-linux-vfs-dispatch-legacy-host-20261209/restore-evidence.py \
  --output /tmp/heptakernel-legacy-host-restored
```

The output directory must not already exist. The script writes the original
campaign under `campaign/`, exact tools under `toolchains/`, and launch records
under `launch/`. It checks safe relative paths, file types, all hashes, sizes,
and modes before reporting success. The observed verification printed:

```json
{"all_file_bytes_and_modes_match": true, "every_container_and_member_hash_checked": true, "restored_original_bytes": 147057946, "restored_original_files": 1274, "status": "PASS"}
```

`pack-evidence.py` is the retained packing procedure for this exact historical
report. It reads the existing run in place and streams it into XZ; it never
creates an uncompressed tar copy. Neither the archive nor its restoration
claims fresh test execution or remote CI success.

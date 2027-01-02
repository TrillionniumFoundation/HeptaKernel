# Owned pathname capture R4 actual execution

The completed durable ROG job `1a2d7507e0d-2493-29d7` returned exit code **0** with empty stderr. It executed the new twelve-object ordinary HIA composition, then read back all saved observations and checked 20 semantic corruptions.

The exact [driver.json](driver.json) and [controls.json](controls.json) are copied without edits from that completed run. [new-source-identities.json](new-source-identities.json) records the ten added source files as actually executed on ROG; their original mode is 0600. Git stores the delivered source files as ordinary 0644 files. The complete execution source union contains **404** files and remained unchanged through all four stages.

| Stage | Original report bytes | SHA256 |
|---|---:|---|
| build | 1323349 | `b118373110bd849531d90f12ec2f96dd259190478bb86d2627b42afe2d18593d` |
| native | 544360 | `402a31820ef709e31950a0699e1b8153d9dcf491f65e3d3a547ab409aaa700fa` |
| saved | 304100 | `a1de5f242b797b055f515a11bbb343d6cb060028e6b95d266d550c701adcae63` |
| controls | 3878 | `8dee0a762a4e270bc2f1f8894d6b950812a82414987087f092a652e553a91c6c` |

The complete originals remain under `/home/qian-qi/heptakernel-945ef59a0b3c/ext2-owned-path-{build,native,saved,controls}-r4/` on ROG. Each stage has its original stdout, stderr, return code, elapsed time and report identity in the driver. The full before-execution source snapshot is:

- Path: `/home/qian-qi/heptakernel-945ef59a0b3c/ext2-owned-path-freeze-r4/manifest.json`
- Bytes: **1206475**
- SHA256: `655e31c9979886b67508ff53861535ada116efd9b370e5ce9a8b1cd2872ceb8a`

The repository records above provide exact execution receipts. They are not substitutes for the complete local artifact trees. The complete local archive and its independent readback are recorded below. The independent hosted run is tracked separately.

## Observed counts

| Observation | Actual result |
|---|---|
| Fresh complete objects | 12 |
| HIA compiler processes | 25: each object twice, plus the original gate compiler |
| Ordinary admission gate calls | 1 |
| Declared exports / ABI records / external rel32 sites | 29 / 46 / 17 |
| Native calls attempted and returned | 279 / 279 |
| Native call split | 48 capture, 69 combined openat, 3 init, 159 dispatch |
| Saved observations checked | All 279 |
| Semantic corruptions rejected | 20 |
| Full source union unchanged | 404 files |
| Maximum strong-stack requirement | 65,104 bytes, within the unchanged 65,536-byte budget |
| Guest and physical-page operations | 0 / 0 |

The complete implementation and retained 231-call lifecycle are described in [the component documentation](../../docs/native-ext2-owned-path-capture-v1.md). Full Linux acceptance remains **HOLD**.

## Reproduction

Use a Linux x86-64 Python 3.12 environment and the unchanged qualified Core, views and disjoint compilers. Supply new output paths; the tools retain failed output instead of overwriting it.

```sh
python3.12 -I -S -B tests/test_ext2_owned_path_capture_v1.py
python3.12 -I -S -B tests/ext2_owned_path_capture_v1_build.py \
  --core-compiler /absolute/path/to/qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /absolute/path/to/qualified/profiles/views \
  --disjoint-compiler-dir /absolute/path/to/qualified/profiles/disjoint \
  --output /absolute/path/to/new-capture-build
python3.12 -I -S -B tests/run_ext2_owned_path_capture_v1_native.py \
  --graph-report /absolute/path/to/new-capture-build/report.json \
  --output /absolute/path/to/new-capture-native
python3.12 -I -S -B tests/run_ext2_owned_path_capture_v1_native.py \
  --verify-only /absolute/path/to/new-capture-native/report.json \
  --output /absolute/path/to/new-capture-saved
python3.12 -I -S -B tests/test_ext2_owned_path_capture_v1.py \
  --native-report /absolute/path/to/new-capture-native/report.json \
  --controls-output /absolute/path/to/new-capture-controls
```

The final two commands consume the complete saved originals and perform no new subject calls. The retained old host execution guard and ordinary compiler/gate contracts are unchanged.

## Complete archive and independent file readback

The original [final-receipt.json](final-receipt.json) records the complete 29-export strong-stack table, exact source and tool identities, all four execution phases and the retained earlier failures. The archive contains **2,491** members: **2,348** regular files and **143** directories.

| Retained artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Complete raw archive | 21653832 | `7de25ca62bcca25f806438af6f896d47200ebb1660bd2c6bae3752dd7dfe86f3` |
| Full member index | 593156 | `d272f84a9e69b204f74fbf3d7a86526d6cd2bc961bdb985e0c3ff6b0a5277df0` |
| Original final receipt | 25242 | `4be2fbd2382f2d8eda96062970b7b679dbb7f98aa8315ab7ee565fc50ffad0e6` |
| Independent readback | 2681 | `a2efe87462dfdf4557ef1bc510a0115195b14e7c1600c92833454496e0cb251c` |

All complete originals remain under `/home/qian-qi/heptakernel-945ef59a0b3c/ext2-owned-path-delivery-r4/` on ROG. The [independent readback](independent-archive-readback-r2.json) compared every archived member's bytes and mode to its index and original file, with every original unchanged. Its durable job `1a2d78144d3-2493-2c54` completed with exit code **0**; the [authoritative job record](independent-archive-readback-job.json) is retained.

The original archive subprocess exited zero, but its supervisor reported exit **125** and an incomplete output-drain terminal state. The first independent reader then timed out with exit **124** and produced no final receipt. Both facts remain in the successful readback record. The subsequent independent reader verified the existing archive without rewriting it or rerunning compilation, admission, native subjects, memory protection or guests.

The new combined pathname entry requires **64,336** bytes under the unchanged strong-stack policy, leaving **1,200** bytes. The whole graph maximum remains **65,104**, leaving **432** bytes within the 65,536-byte limit.

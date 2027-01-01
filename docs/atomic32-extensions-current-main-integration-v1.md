# Atomic32 extensions: current-source integration

The preserved derived-six and conditional-six native qualification is now
included with its original complete evidence. This integration binds the
current sources to the executed r2 sources and refreshes saved-data replay.
It adds no native subject calls or compiler invocations.

The source baseline reviewed was HeptaKernel
`8d58404d515089c04c31d808e884c336ef255573`. All twenty previously published
members of the r2 source closure match that baseline byte for byte. The four
new source files—the native runner, saved-data control runner, original-C
transport and qualification document—match the retained r2 bytes. The twelve
HIA interfaces and their frozen ABI manifests are unchanged.

## Retained results and fresh checks

| Observation | Derived | Conditional |
| --- | ---: | ---: |
| Correct HIA normal returns in each native revision | 15,702 | 8,532 |
| Deliberately incorrect HIA control returns in each revision | 2 | 3 |
| Original Linux C normal returns in each revision | 15,702 | 8,532 |
| Separate expected misalignment SIGILL observations per revision | 18 | 18 |
| Fresh independent r2 saved replay during integration | PASS | PASS |

The archive preserves both native revisions. Their combined recorded counts
are 48,478 HIA returns, including ten deliberate-control returns, 48,468
original-C returns and 72 separate SIGILL observations. These are retained
historical executions; the integration checks add zero to those totals.

The fresh archive check streamed all eight published parts, then verified all
24,003 regular files, totaling 2,150,894,269 uncompressed bytes, and every
recorded file mode. It checked both immutable source closures, preservation of
r1, the four original native/replay report pairs and all 23 r2 saved-data
mutation rejections. Both strict r2 replays independently rechecked the full
native journals and original provider/build/source identities at their
preserved execution paths.

## Reproduction from the current checkout

The current-source checker binds the manifest, compressed member index and
all 24 current source files to the retained r2 closure:

```sh
python3 -I -S -B tools/check_atomic32_extensions_current_source_v1.py
```

To also stream and verify every original capsule member:

```sh
python3 -I -S -B tools/check_atomic32_extensions_current_source_v1.py --verify-archive
```

Both modes reject disabled Python assertions. An optional `--output` names a
new report path. Neither mode compiles or loads a native subject, launches a
guest, or regenerates its observation inputs.

The archived pre-publication archive checker remains an original r2 source
member. The separately published checker adds split-part streaming; its exact
bytes are bound independently. It is not relabeled as the earlier checker.

The original [qualification document](native-linux-atomic32-extensions-v1.md)
describes the interfaces, coherent-memory contract, original-C binding,
concurrency checks and deliberate controls. The
[complete capsule](../validation/native-linux-atomic32-extensions-v1-20270101/README.md)
contains the original reports and reconstruction instructions. The
[integration review](../validation/atomic32-extensions-current-main-integration-v1/review.json)
retains current-source identities and fresh replay/archive results.

## Acceptance

The finite original-C host-native comparison for these twelve interfaces is
complete under its declared x86-64 coherent writable-memory and alignment
contracts. Default-runtime integration, IRQ/NMI use, general Linux memory
model equivalence, allocation lifetime and progress guarantees retain their
separate obligations. This integration performs no guest execution and keeps
whole-Linux acceptance at HOLD.

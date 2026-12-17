# per-CPU counter read snapshots

## Status and scope

This inactive source component projects an **already captured** signed64 counter value into an ordinary8-byte output. It implements no live counter read. Preparation performed only source construction, exact fixed-byte reads, hashing and plain text checks; no Python AST, HIA parser, model, compiler, linker, native entry, provider, library, guest or CI was run.

The source is `src/linux_percpu_counter_read.hepta`, Git blob `194197f3b1a5be924c018c2ea7ea2894670f3e2c` (5,192 bytes; SHA256 `c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7`). The ABI, explicit configuration map and conditional source relation are adjacent files under `compatibility/linux-percpu-counter-read-*.json`.

## Preserve the real configuration difference

The fixed Linux reference is `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its `include/linux/percpu_counter.h` is blob `3a44dd1e33d241589fce9fb8b629cd6fa32c6a12`.

| Original helper | CONFIG_SMP | Numeric projection | New export |
| --- | --- | --- | --- |
| `percpu_counter_read` | y | Return the captured count bits | `native_linux_percpu_counter_read_snapshot` |
| `percpu_counter_read` | n | Return the captured count bits | `native_linux_percpu_counter_read_snapshot` |
| `percpu_counter_read_positive` | y | Negative signed64 becomes zero; otherwise preserve the bits | `native_linux_percpu_counter_read_positive_smp_snapshot` |
| `percpu_counter_read_positive` | n | Return the captured count bits, including supplied negative patterns | `native_linux_percpu_counter_read_snapshot` |

The SMP positive helper first uses `READ_ONCE(fbc->count)`. That actual read remains a producer obligation. The UP helper directly returns count. Its comment says the value should not be negative, but it contains no clamp. The component therefore does not apply the SMP rule to UP or reject a negative UP snapshot.

The configuration is not supplied as a purported authorization token or inferred from a pointer. A future caller must choose the export matching its real configuration and original helper role.

## Ordinary ABI

Both exports take `(readbuf observation, mutbuf output) -> u32`, with declared `read,write,trap` effects. Both roots must have exactly8 bytes.

| Result | Behavior |
| --- | --- |
| Status0 | Read all8 input bytes, compute the selected numeric projection, then write all8 output bytes |
| Status1 | At least one length is wrong; no payload byte is read or written |

The input and output each contain one complete little-endian64-bit word. The input represents an already captured C `s64` count. The public `u32` is a private component status; the projected C return value is in output bytes. This is not the original C pointer/return-value ABI.

The identity export preserves every bit. The SMP-positive export tests the unsigned word against `2^63`: words at or above that value become zero. This is exactly the signed-negative test for a64-bit pattern, including `S64_MIN`, without adding or negating the count. There is no signed-overflow calculation in either new public projection.

Both views must be fully backed and stable for the synchronous call. Output remains disjoint from every other live view and active stack under the original views contract. Capturing the input before writing does not relax that alias contract or authenticate an allocation.

## Exact reuse and profile boundary

The full `data_rlimit_read_word` and `data_rlimit_write_word` suffix is copied byte for byte from frozen fold source `33a2d22c66ee75466e992dd2f8aa278023b9ebe7`. The suffix is2,403 bytes, Git blob `a76ee506fa20680abca61603ea6e494c3ba31e10`, SHA256 `5d8a12217b6594840e1c1aa91c4182c173fff3ceec5b58c41d67925671c59113`. The relation file preserves the full new public prefix and this exact suffix identity, providing a plain-byte construction recipe without a new author or validator.

Literal source counts are4 functions,16 blocks,54 typed body statements,one discarded store,16 terminators andfour local call sites; there are two exports and no imports. These are text counts, not parser admission.

The released `hepta.hia.program.link-views.v1` profile and lock `7e6827c207e0cb5755d9f49c5389c14a1163dc3e` are unchanged. Each public signature uses four machine words, within the original six-word gate. The two private functions use three andfour words. Declared effects retain mask14, including the original checked-shift and buffer trap effects.

The expected `HIALVW01` section has two320-byte records plus a32-byte header, totaling672 bytes. Each record describes parameter types[6,7],u32 result3,effects14,contract1 andzero external calls. No such native object has yet been produced for this component.

## What the snapshot does not establish

The eight bytewise reads operate on stable ordinary snapshot bytes. They do not establish a single atomic machine read or implement `READ_ONCE` on a live counter. An authentic producer, the count's lifetime, configuration, CPU/owner authority, memory ordering and the original architecture read semantics remain unqualified.

This component neither includes local per-CPU contributions nor synchronizes or folds them. Fixed `mm/util.c` blob `bf0513d1d3d0866759c84340ba892c338849c3c8` uses `percpu_counter_read_positive` in `__vm_enough_memory`, but `vm_memory_committed` uses the separate `percpu_counter_sum_positive` path. Fixed `lib/percpu_counter.c` blob `2891f94a11c654958fb52f8d965d06b62719500c` shows the lock and online/dying-CPU iteration for summation; none of it is implemented here.

No existing consumer is rewired, no counter is updated, and no lock, IRQ, migration or live publication operation occurs. A favorable source relation is separate from original-parser, compiler-object, machine and runtime qualification. Full Linux acceptance remains **HOLD**.

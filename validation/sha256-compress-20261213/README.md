# Original native SHA-256 compression: observed host pass

The workflow at source commit `6269aa2dd635d5a525b1f58d4f91dac57c6dcb44` completed successfully on 2026-12-14 UTC. The directory name follows the task's 2026-12-13 client date; the retained log timestamps are the actual UTC execution times.

- [Run 49215771467](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49215771467)
- [Job 151405728355](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49215771467/job/151405728355)
- [Complete artifact 16721415390](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49215771467/artifacts/16721415390)

## Observed result

| Measurement | Observed value |
| --- | ---: |
| Original caller invocations | 404 |
| Guarded original invocations | 389 |
| Protected malformed-shape invocations | 15 |
| Separately compiled normal-return controls | 28 |
| Total native invocations | 432 |
| Complete messages compared with hashlib | 26 |
| Native blocks for those complete messages | 166 |
| Original native objects / ABI records / external relocations | 1 / 1 / 0 |
| Original complete object text | 20,942 bytes |
| Standalone required stack under unchanged policy | 29,152 bytes |
| Fixed stack capacity | 65,536 bytes |

The host reported PASS only after the exact inventory, independent scalar arithmetic, all 352 bytes of each guarded call's roots and 192 guard bytes, all 28 normally returning controls, and saved trace replay passed. Constants in the scalar oracle are derived from integer roots of primes. Repeated message compression passes each actual returned native state into the next invocation. Complete-message padding and final digest conversion in this compression campaign are performed by the host.

The builder reproduced the released compilers, compiled the original compression source twice with empty PATH, passed the ordinary native gate at unchanged capacity 24, bound the entire original object text, and measured every reachable helper. The policy is three times the measured export stack including one external call return, plus 4,096 reserve bytes. These are standalone host qualifications.

## Exact retained evidence

The raw job log is stored without editing as `job-151405728355.log`. Its SHA-256 is `364f27fd979169bf4dfe83ecdc99dc179c789f8146b93579fd3a5389f2b5d15b` and its UTF-8 byte length is 155864. The emitted CI receipt and host summary are separately preserved as `ci-receipt.json` and `host-observation.json`; `printed-json-observations.json` preserves every complete JSON line with its original timestamp. `jobs.json` and `artifacts.json` preserve the connector's completed job and artifact response.

The complete uploaded ZIP has **16,214,515 bytes**, SHA-256 **855cd5e2c7ff2a27cf7269bb128ee2de171fa420925d5a3a90ef579385548f48**, and artifact ID **16721415390**. GitHub reports retention through 2026-12-21 UTC. This commit preserves the raw log and emitted summaries, not an extracted or reuploaded copy of the ZIP. The artifact contains the original compiler/build/host directories, original and changed control sources, compiler outputs, objects, libraries, seed, inventory, complete before/after roots, command journals, protected-child results and replay evidence. Its identity is retained here for unambiguous retrieval while it remains available.

| Receipt | SHA-256 |
| --- | --- |
| Production HIA source | `8a66298c99a8e9293c98e15997b8776af773a26dc7b2ffa4edb9794bc02fc929` |
| Compression ABI | `e46ff4e0253d23f9f3358eb6b347e20037b81ec45097eab9b18627e9027a13df` |
| Native report in artifact | `f72f588dc237185d9d9a2087a4441be7f6cf22a1d5dbc95b5325e47ee7d28ec4` |
| Host report in artifact | `ec8ae62fb5a34403cc81e77e4ebea0d5454507adf75434afe0c4127ca39b4990` |

## Scope

The observed object is the original one-block compression provider. It accepts arbitrary chaining state, reads one 64-byte block, and defines all 32 state and 256 schedule bytes. This evidence does not qualify the separate one-shot digest or streaming components, which have independent workflows and acceptance records.

`runtime_qualified=false`, `kernel_integration_qualified=false`, `guest_executions=0` and `full_linux_acceptance=HOLD` remain in force. This run contains no privileged or guest execution and does not demonstrate kernel Crypto API integration, FIPS certification, constant-time behavior or a complete Linux rewrite. The component contract and full campaign rationale are in [the native compression documentation](../../docs/native-sha256-compress.md).

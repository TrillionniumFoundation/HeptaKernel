# Pure recovery of the qualified CAS32 r2 provider

The portable restorer `tools/restore_hia_kernel_cas32_r2_v1.py` restores the exact published CAS32 r2 capsule and calls its original read-only `validate_compiler` gate. It does not perform another compiler bootstrap or native qualification.

## Accepted release and actual recovery

The accepted archive is 1,222,560 bytes, SHA256 `2130039eb9d0876d1e79fb5f41ddf7e50df97365c6dc3c30813b22839c805630`. Its index is 502,585 bytes, SHA256 `93ce2b75ba8e72a2974fa0441735ac064452358c183d074edb195eb8f5912124`. These are fixed release identities, not caller-supplied trust overrides.

The recorded recovery reconstructed 1,852 files and 90 directories, with 34,877,794 payload bytes. Every retained member's bytes and mode matched the original index. The original provider validator passed after relocation; historical source-root reads were forbidden. Admission attempted no subprocess, library load, executable mapping, memfd creation, or write.

The source archive was reassembled from the 25 published Git parts. The original `remote-parts-readback.json` records each-part and complete-archive identity checks. The full provider archive remains in its original publication; the smaller recovery-review archive contains the recovery records, test code, synthetic fixtures, raw streams, and independent review.

## Interface

Use a new output directory whose parent exists:

```sh
python3 -I -S -B tools/restore_hia_kernel_cas32_r2_v1.py restore \
  --archive /absolute/complete-attempt.tar.xz \
  --index /absolute/archive-index.json \
  --output /absolute/new-restored-provider

python3 -I -S -B tools/restore_hia_kernel_cas32_r2_v1.py validate \
  --restored /absolute/new-restored-provider
```

The restored provider is `OUTPUT/retained/provider`. Python callers may use `restore(archive, index_path, output)` and `validate_restored(output)`. The restored original validator remains the provider's admission authority.

The restorer checks the entire compressed extent, member namespace, member types, bytes, and modes before extracting any member. Traversal, absolute or noncanonical member paths, duplicate members, links, special members, unexpected members, missing members, and mismatched identities are rejected. Extraction uses new owned directories and exclusive no-follow file creation. The retained tree is then checked again.

The data-only admission guard blocks subprocess and execution entry points, library-loading audit events, executable mapping, and memfd creation. Admission also rejects writes and reads from the historical source/provider roots. These controls qualify this fixed data-restoration path; they are not a general sandbox for arbitrary Python programs.

## Observed evidence

The actual restore passed without a new HIA compiler, C compiler, observer, native-subject, or guest execution. The retained historical qualification still has 42 completed HIA invocations, 3 C compilations, and 3 observer processes.

| Retained native subject | Actual historical returns | Original outcome |
| --- | ---: | --- |
| Correct CAS32 | 8,528 | PASS |
| Missing zero extension | 6 | Observed FAIL, expected control rejection PASS |
| Missing alignment guard | 337 | Observed FAIL, expected control rejection PASS |

The independent data review recalculated these 8,871 returns from sequential records, misalignment child-return records, and 40-byte per-thread binary call records. It independently checked all six frozen source identities, C1/C2/C3 equality, the three raw-image identities, saved reader identities, and the complete linked subject text anchored by the ELF `f0` symbol. It did not execute any retained binary. The recorded parallel runs contain 8,192 successful CAS returns and zero failed CAS returns; this evidence does not claim that contention retries were observed.

The small synthetic recovery controls accepted one valid archive and rejected 19 malformed archive/index/release cases. Five guard controls also passed. Popen and memfd controls reach patched rejecting functions; the ctypes and mmap cases use explicitly synthetic audit events. They do not load a library, create a mapping, or launch a subject.

## Preserved failures and limits

An earlier source-write attempt failed when the executor was offline, before a recovery process was started. Its original receipt is retained. The independent recount's first attempt rejected its own mistaken `cc` category key; the actual recorded category is `c_compiler`. That attempt's source and stderr are retained alongside the corrected passing recount. Neither event changes the original qualification or its native counts.

This recovery provides a movable copy of the already qualified CAS32 primitive. It does not itself qualify atomic32 components, refcount, runtime integration, the Linux memory model, region ownership, or a full Linux kernel. Those acceptance fields remain outside this restoration result.


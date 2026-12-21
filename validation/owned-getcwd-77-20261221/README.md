# Owned-getcwd: 77-object native guest checkpoint

This checkpoint qualifies the separate HIA owned-getcwd path on four actual QEMU boots: PC and Q35, each with two ordinary ext2 user programs. All 102 raw system calls returned as expected, including 58 getcwd calls. The fixed default runtime still contains 101 objects; this checkpoint does not promote or replace it.

## Results

| Observation | Actual retained result |
| --- | ---: |
| Native objects in the linked candidate | 77 |
| Original VM objects whose complete proof is retained | 64 |
| Actual guest executions | 4 |
| Complete raw syscall returns | 102 |
| getcwd calls | 58 |
| Positive owned transfers | 22, exactly 44 bytes |
| Incomplete-plan refusals without a prefix write | 8 |
| Positive two-segment transfers | 4, including 2 physically noncontiguous |
| Error returns | 34 |
| Complete return-register bytes compared | 16,320 |
| Final complete guest disk snapshots | 4, each 4 MiB and unchanged |
| Offline regression tests | 235 |
| Saved semantic replay | PASS, with zero new guest or compiler executions |

The two workloads cover initial, stack and anonymous pages; readonly, inaccessible, absent and incomplete spans; full-width sizes and addresses; legacy descriptor routes; and physically noncontiguous user pages. The owner model derives allocation from loader records independently of native allocation replies. The observer compares full final kernel and user state and every 160-byte user return. Per-call intermediate kernel state is a model; it is not claimed as a complete per-call physical snapshot.

The linked proof binds the complete 77-object text, 46 added external relocations, all 37 owned-caller call sites and all ordered metadata. The original 64-object proof remains unchanged. The observer differs from the historical 77-object observer by one exact call-target substitution.

The boot-stack requirement is 64,192 bytes within 65,536. The owned syscall requirement is 184,048 bytes within 262,144, using the existing three-times bound plus 4,096-byte reserve. Fault and IRQ recovery are not requalified.

## Raw evidence and independent review

`owned-getcwd-evidence.tar.xz` contains all 3,587 evidence files plus the shared manifest: raw QMP conversations, all declared memory dumps, disk snapshots, complete reports, original and final attempts, object files, both linked images, source snapshots, all regression commands and streams, and the independent review. Its compressed size is 7,626,336 bytes and SHA-256 is:

`45ef96af84ec9fc22b19dd66ad88456df8c49a15e196047551d679f943b36bde`

The independent review reread 238 source inputs, 916 guest artifacts and 169 QEMU files. It bound 82 successful pmemsave replies and all 66 declared machine dumps to the exact address, length, path and response. It inspected the author's saved replay receipt; it did not claim a second independent semantic replay or additional guest executions.

`delivery-summary.json`, `source-manifest.json`, `regressions.json`, `saved-replay.json` and `independent-review.json` retain the compact results. `archive-capture.json` and `archive-transcode.json` retain the complete capture and lossless gzip-to-xz verification. Initial selection refusals and the initial ELF carrier-symbol preparation refusal remain inside the raw evidence.

## Portable byte verification

From the repository root:

```sh
python3 -I -S -B validation/owned-getcwd-77-20261221/verify_archive.py
```

This checks the compressed archive, exact manifest, complete member inventory, sizes and every file hash. It extracts no files and executes no compiler or guest. The local result is in `archive-readback.json`. Archive integrity is separate from semantic saved replay.

The companion `owned-getcwd-tools.tar.xz` is retained separately. It contains 1,402 pinned tool files plus the same manifest, including compiler qualification directories and the QEMU runtime. Its size is 23,392,144 bytes and SHA-256 is:

`261ce75e17dde96621f08f4438109129a1e91d3a6c0883c0c141eae77bb94d33`

To check both layers, add `--tools-archive /path/to/owned-getcwd-tools.tar.xz`. Full semantic saved replay also requires the recorded absolute layout, the retained tools, Linux, the applicable Python standard library, and the host loader/shared libraries for the system tools. Historical report paths are preserved. These archives are not advertised as a self-contained operating-system execution environment.

## Qualification boundary

The real report sets `bounded_owned_getcwd_qualified=true`. Default runtime integration, a unified mixed-profile prelink gate, mutable cwd/chdir/mount semantics, general Linux usercopy and whole-Linux completion remain separate obligations. `runtime_qualified=false`, `default_runtime_integrated=false` and `full_linux_acceptance=HOLD` are preserved.

# Current-production activation transport evidence

The original activation transport campaign completed successfully in a new
private checkout. Both HIA component reports were rebuilt there before the
transport ran. The complete native activation caller and boot observer were
linked with the unchanged host-only controlled IDT/TSS functions; the genuine
privileged terminal objects were not loaded or executed.

## Source identity and scope

The execution used base commit
`6ecc1e90e29ef065b6a0885526fdd034226fe293` plus the seven explicitly identified
candidate files in `static-review.json`. That source patch was subsequently
published in `4490005b400431e9360cf58e2dfd5c987ec856ef`. The execution report
correctly records `candidate_source_commit: null` and `candidate_patch_only:
true`; it does not relabel the draft checkout as a clean published commit.

`driver.py` is the exact orchestration script uploaded outside the repository.
`driver-report.json` records all preparation commands, the original and patched
source identities, both fresh component builds, the transport command and its
empty stderr, and the before/after producer checks. `launch.json` and
`root-terminal-status.json` bind the durable job
`1a2911d8c6d-774e-a808`, whose authoritative terminal state is succeeded with
exit code zero. The original runtime100 failed checkouts were unchanged.

`transport-report.json` is the complete 72,250-byte original transport report,
SHA256 `bb5bcb5464fd40999febd782e62932fbf3532e824ec597b9f9261825bb13237b`.
The 108,089-byte driver report has SHA256
`84000e7b2b167e264f444c8d10b826250e64a75f473fc4ce6b3da3ff93d7f4c9`.
Both reports were read back in version-pinned chunks and checked by chunk and
complete-file SHA256 before saving these copies.

## Preserved and additional entries

| Observation | Actual count | Meaning |
| --- | ---: | --- |
| Activation entries | 368 | Original public HIA coordinator invocations |
| Controlled terminal calls | 560 | 368 IDT plus 192 TSS calls into unchanged C observers |
| Successful RSP captures | 16 | Both controlled terminals returned full-width zero |
| Activation refusals | 352 | Original full-width refusal cases, before the observer |
| Repeated-root invocations | 184 | Original second invocation for each seeded case |
| Boot observer entries | 16 | Additional public HIA observer invocations, reported separately |
| Total public HIA entries | 384 | 368 coordinator plus 16 observer entries |
| Guest / privileged executions | 0 / 0 | This is a controlled host campaign |

The original `VALUES`, `COUNTS`, `PRIORS`, root guards and C fixture are
unchanged. The report compares 200,192 payload bytes and 47,104 guard bytes
across the original 368 calls. High-word nonzero terminal results still refuse
before the RSP observation. Complete loaded text, source snapshots, component
reports, original objects, compiler identities and host-tool identities are
reread before the PASS report is published.

## Complete current bridge binding

The assembly fixture copies the current production fragment verbatim from
`descriptor_activate_site` through the memory-admission boundary. The HIA
observer's full text and original 352-byte `.hia.abi` section are authenticated
independently from the activation caller's full text and original `.hia.babi`
section. The complete 34-byte event-2 RSP bridge is checked by the production
activation binder and the shared observation binder.

`exec_fetch_context` and `runtime_state` have the same address in the guarded
host allocation. `native_disk_init_memory_admit` is explicitly an alias of
the harness return boundary, solely to preserve that boundary's symbol
identity. No memory-admission provider is linked or executed; the report
records `memory_admission_provider_linked: false` and
`memory_admission_boundary_only: true`.

The separate saved-image evidence directory
`../native-disk-init-boot-observe-activation-fix-20261219/` retains the original
failed dual ELF images' identities and all 81 unchanged rejection categories.
This transport result adds no whole-runtime, whole-image stack, real hardware,
guest or full-Linux qualification. The complete 35-campaign and original
82-target workflows run separately against the clean published fix commit.

## Complete archive and offline readback

`complete-evidence.tar.gz` retains all 531 original members, including
10,743,753 bytes of original reports, commands, logs, native objects, linked
libraries, full saved traces, and component source snapshots. The gzip is
2,025,439 bytes, SHA256
`9021d5ea5b5ea63c2f4a62d97ff57110f874a0c734276f70b78d95b77f213c6c`.
`archive-manifest.json` is the original 95,764-byte member inventory, SHA256
`5006a6df65e778aa901bfa9c31993775107bb41870bfb78dc546932c142d748a`.

The lossless transfer package was decoded to the byte-identical original
gzip. All 531 member sizes and SHA256 values were verified locally. The
offline replay checked all 368 saved entries, including every byte of the
544-byte payload for each entry, totaling 200,192 bytes. It also checked the
76 activation-component, 167 observer-component, and 203 transport source
inputs against their retained identities. The original run's 47,104 guard
bytes remain attributed to that native run; the offline readback adds no
native entry, Linux syscall, or guest execution.

Run the retained standard-library-only replay with:

```sh
python3 -B validation/native-disk-init-boot-observe-activation-transport-20261219/replay_archive.py
```

The actual successful offline result is `archive-readback.json`.
`lossless-transfer-readback.json` records the compressed transfer, exact
original gzip, and raw tar identities. Neither readback executes archived
programs or changes the original draft-source identity.

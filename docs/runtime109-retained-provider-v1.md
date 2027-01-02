# Runtime109 guest preflight through the original runtime105 provider

## Observed failure and retained image

[Hosted run 53261834093](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53261834093)
successfully reproduces the original runtime105 24-guest campaign and saved
aggregation. Its runtime109 components, complete 109-object build and independent
build readback also pass. The subsequent guest consumer fails during preflight
before the runtime109 guest matrix starts.

The failing path is
`disk_init_umask_runtime109_provider_v1.unconnected()`. It calls the
current checkout's imported runtime105 provider, whose composition verifier
starts the current runtime104 reader. The retained runtime104 report belongs
to the original source root. Its recursive memory reader correctly rejects
the current checkout's absolute resource-layout paths.

The earlier [native-binding correction](runtime109-retained-native-binding-v1.md)
remains intact. This change fixes the additional provider call discovered
after that correction let the complete build and readback finish.

## Original-root provider boundary

`tools/disk_init_original_runtime_provider_v1.py` derives the unique original
source root from the runtime105 build receipt. Every relative source key must
be canonical and every absolute source identity must belong to that root.
The complete source bytes are checked before and after the read.

A separate isolated, no-site, no-bytecode Python process imports the original
provider and original runtime105 builder in that recorded root. It calls the
provider's complete existing verifier, including the recursive runtime104 and
earlier checks. It records every repository module actually imported and
requires it to be covered by the original source receipts or the explicitly
bound provider.

The boundary also checks:

- the complete original 105 and 104 report identities;
- both ELF images and the original interpreter identity;
- complete byte equality between the current and installed original 105 provider;
- the original 105-object inventory and returned provider view;
- unchanged historical image timestamps and qualification flags;
- the same source, provider, reports, interpreter and images after the child returns.

The original 105 provider was already admitted by the existing restoration
workflow. Its 6,674 bytes have SHA-256
`013ae621e9e20b685fff220f4e5f16a1e1ad7548a27cb55a9f0e0192bb6408cc`.
It is outside the original 617-file build-source closure and is bound
separately. This helper requires the current and installed provider to have
those same complete bytes through the existing source-admission contract.

`unconnected()` now uses that boundary and includes its deterministic
readback receipt in the returned 105 control view. The existing runtime109
execution-clock code hashes the complete view, so the new receipt is included
without changing the clock code or its inverse source derivation. Historical
timestamps, reports and ELF images remain original. Saved verification must
reproduce the same receipt and retain the existing clock admission.

## Retained build can be reused with a separately bound consumer

The actual failed-run artifact has been downloaded and checked against GitHub's
recorded uploaded ZIP digest. Its original build109 report is `BUILT`, records
109 objects and binds 971 source inputs.

| Original item | Bytes | SHA-256 |
| --- | ---: | --- |
| Artifact ZIP, ID 18457110826 | 232954794 | `e9503f1e5024ebd02e6d0b775513064be7b0ea95d00ba316de3fb9734adbb232` |
| Complete preserved tar.xz | 229426212 | `a5f5feb1fd5508dc57bf7247f0a3c6cb2c21fd901510a566410d90cf0cc4e36d` |
| Original build109 report | 11427865 | `50ac8150dc9700deb4ee0b49ad4a3b716e31161a458aa8105cc66bd9c92570a4` |
| Original guest-preflight stderr | 10789 | `be84a9808094eab38a31bc31cc9f21abe2a46fa3b3d78fdb24c4cf140300f156` |

The three files delivered here and the original 105 provider are absent from
that 971-file build closure. The original native binder is present and retains
SHA-256 `c7fc5fbf8a316936e1c1309489917c3405b2740414196df990a3a4525a46e299`.
The correction therefore does not require a new compiler or linker result for
those retained 109 images. A resumed campaign must restore the original
absolute roots and all bound bytes, bind its new consumer separately, and
establish its own execution-clock admission before starting guests.

## Verification

The 27 ordinary Python tests reproduce the wrong-root failure with two
byte-identical synthetic source trees and real isolated Python children.
They cover same-root and different-root reads; deterministic receipts;
changed or missing sources; mismatched providers and interpreter;
report and ELF damage; extra unbound imports; false runtime counts;
historical-clock changes; and report or input mutation during readback.

The tests also exercise the real `unconnected()` and retained clock functions.
They verify that the current predecessor is no longer used, the complete
readback is clock-bound, dynamic module aliases do not change saved receipts,
and saved verification cannot issue a new clock epoch.

```sh
python3 -I -S -B tests/test_disk_init_original_runtime_provider_v1.py -v
python3 -I -S -B tools/run_disk_init_umask_runtime109_v1.py --check-sources
python3 -I -S -B tests/test_disk_init_umask_runtime109_pipeline_v1.py
```

The original-root suite passes all 27 tests. The production source-only entry
returns `SOURCE_CHECK_PASS`, with zero HIA compiler invocations, native
subject calls and guest boots. Both existing runtime109 workflows now run
the new suite before their full campaigns and retain its output, exit code and
resource record. The prior eleven native-binding regressions remain in place. All 12 existing
pipeline tests pass after both workflow edits; both workflow documents parse
and the added shell steps pass Bash syntax checking.

The ROG review is retained under
`/home/qian-qi/heptakernel-945ef59a0b3c/read-only-audits-r1/runtime109-provider-boundary-r1`.
Its `review.json` is 2,882 bytes with SHA-256
`626d364f1a70e45e6268eb37030661e2348769718fadcd5df5b21fa9fbec0492`.
The original failed report, source admission, stderr and extracted 971-source
inventory remain separate evidence.

## Remaining qualification

Complete all 45 original runtime109 guest cases, including the separate
unconnected105 control, followed by saved semantic replay with the original
complete image and source gates. The new provider tests establish the
readback boundary; the guest qualification remains a separate observed result.
The default remains runtime105 and whole-Linux acceptance remains HOLD.

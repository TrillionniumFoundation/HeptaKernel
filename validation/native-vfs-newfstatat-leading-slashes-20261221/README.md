# Bounded newfstatat leading-slash normalization

Date: 2026-12-21.

The HIA component at `71cfc7941148670484f485d0b7373caf8d4b4065` normalizes
repeated leading slashes in already-captured bounded paths. Only
`nfat_path_resolve` changes; the other 25 component functions are byte-identical.
The original 64-byte capture bound and flag/error ordering remain in force.
Absolute paths ignore `dirfd`; slash-only, internal-slash and trailing-slash
paths retain the component's explicit unsupported result.

## Actual native execution

| Observation | Result |
| --- | ---: |
| Native ordinary-function calls | 10,864 |
| Successful publications | 5,868 |
| Refusals preserving every input root | 4,996 |
| Complete root bytes compared | 144,942,306 |
| Canary bytes compared | 2,085,888 |
| Published stat-structure bytes compared | 844,992 |

The source is compiled twice and the actual object, linked shared-library text
and loaded executable text are bound to the same bytes. A priori fixtures are
checked before native loading. Replaying 10,864 saved trace rows adds **zero**
new native calls. The process finished with exit code 0 and complete, durable
logs; the report and artifact identities are retained in
[checkpoint.json](checkpoint.json).

## Source-bound integration and actual guest execution

The integrated source snapshot is
`1a5da050a2de486888cf77b9a042c49cbe4182c7`. Its embedded frame bridge contains
the changed helper; the other 71 functions are byte-identical. Frame and
usercopy provider identities bind the component, while the 170,186-byte
usercopy HIA program is unchanged. Four deterministic author checks pass.
The later offline-only reference increment at `052e4a4614c6808925cf77951bdc5b00f33c8991`
passes 331 tests in eleven suites; those tests add no native or guest calls.

A fresh 101-object runtime build and a separate saved-image verification both
complete with exit code 0. They bind 548 captured inputs, both complete ELF
images and the retained artifact manifest. Build-report SHA-256:

`c74475890fb9d200383145e5d5c9b14164389d38dc541331e477bbd77c3048ea`.

The updated newfstatat campaign actually ran both variants on PC and Q35
using one frozen runtime image:

| Actual guest observation | Result |
| --- | ---: |
| Completed QEMU boots | 4 |
| System-call entries | 188 |
| Completed returns | 186 |
| Nonreturning terminal calls | 2 |
| newfstatat calls | 106 |
| All metadata calls | 132 |
| Successful complete stat records | 84 |
| Stat bytes compared | 12,096 |
| Full return-register bytes compared | 29,760 |

The report binds 569 source inputs, nine tools and four results. It confirms
complete source/tool/runtime/disk rereads. Guest-report SHA-256:

`d478ce8e80a6f3916af02fe5110998d3196fab0008bb46a24f5c3ec37aed4765`.

The exact-inventory import-prepare validator also passes on this actual
101-object image: 18 refusal controls and both ELF image-consistency checks.
Its older 100-versus-101 assertion failure remains historical evidence, with
no refusal-control credit.

## Scope and remaining work

The standalone component's 10,864 ordinary calls remain separate from the
188 actual guest entries. No counts from the earlier frozen `da1ceca`
runtime are transferred to this source revision. Other current-source static
and general guest campaigns are still in progress.

This guest campaign qualifies the existing fixed user window and single init
process. It does not establish arbitrary owned-usercopy transport, actual
directory objects, symlinks or mounted-filesystem metadata. It compares every
successful stat record and the final canonical state, not every intermediate
canonical state or every intermediate full user page. The narrow
`newfstatat_runtime_qualified` observation is true; aggregate
`runtime_qualified` stays false and `full_linux_acceptance` stays `HOLD`.

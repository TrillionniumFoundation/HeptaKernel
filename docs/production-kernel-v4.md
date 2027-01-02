# Qualified fresh120 production entry v4

The v4 entry has completed actual adoption and independent readback for the
same admitted fresh120 image across the heap34, shared35 and default24
campaigns. Both executions pass every original isolated saved checker.

| Scope | Actual result for each entry execution |
| --- | --- |
| Existing guest evidence rechecked | 93 cases and 1,240 original returns |
| Saved controls | 71 total: 68 refused changes and 3 accepted hardware A/D changes |
| Controls entering semantic observation | 67; the remaining four retain their original preflight-refusal contract |
| Isolated outer Python processes | 4 |
| Original metadata Python workers | 10 |
| New HIA compilers, native gates, subjects and guests | 0 |
| Complete entry source closure | 743 source files, sizes and modes unchanged |
| Independent pure checks | 51 passed, zero skipped |

Adoption completed in 177.990420206 seconds. Independent readback completed
in 179.381371097 seconds. The entry records the historical build/admission
368 HIA compiler invocations and eight native gates separately from its new
data-only execution. Metadata interpreter library initialization is not
aggregated; that count remains null.

## Binding and source completeness

All five original reports are mandatory: build, saved admission, heap, shared
VM and default. Each campaign must bind the exact same complete executable,
physical binding, build/admission identities and complete QEMU runtime files.
The selected ELF32 and ELF64 identities are checked separately. Every original
saved checker runs in its own isolated interpreter, preserving its existing
source authority.

Both record generation and record verification reconstruct the complete source
union from the entry sources and all component reports. Fresh mode also adds
the three original restoration reports. A saved record cannot omit the entry,
Make fragment, tests, Makefile, component or restoration sources; extra sources
and omitted modes are also rejected. Default-selection comparison preserves
JSON types and rejects false/zero substitutions.

The entry retains exact child commands, interpreter and script identities,
launch witnesses, stdout/stderr and the complete evidence tree. A readback
uses a new output directory and preserves the original record and artifacts.
It imports no repository modules into its outer interpreter.

## Commands

The standalone Make fragment does not change the repository default:

~~~sh
make -f tools/hia_production_boot_v4.mk plan-production-kernel-v4
~~~

To adopt existing complete qualification:

~~~sh
python3 -I -S -B tools/ensure_hia_production_boot_v4.py \
  --output /evidence/production-v4 \
  --adopt-build-report /evidence/fresh120/report.json \
  --adopt-admission-report /evidence/admission/report.json \
  --adopt-heap-report /evidence/heap/report.json \
  --adopt-shared-vm-report /evidence/shared/report.json \
  --adopt-default-report /evidence/default/report.json
python3 -I -S -B tools/ensure_hia_production_boot_v4.py \
  --verify-only /evidence/production-v4/report.json \
  --output /evidence/production-v4-readback
~~~

Fresh mode, without adoption arguments, defines the complete 13-profile,
separate PanonCall and QEMU restoration, fresh120 build/admission, all three
guest matrices and original saved checks. The local executions documented
here used adoption and readback; they provide no inherited fresh-mode
execution credit.

## Verified evidence

| Record | Bytes | SHA-256 |
| --- | ---: | --- |
| Adoption report | 611,578 | 0076e84b322e03324fa3e7cb5076b0ed17005e26aa4d94506fcce95db0a71a14 |
| Independent readback report | 615,014 | 8277c94639bc8ef3e671e14ec36058c87db4e93da93a77a36cd7a136daacff72 |
| Root execution report | 6,167 | 7a67a5fd4b7b1dde4f30ea7a929a84a682f1a4f85402a254955aad8e888cfbd7 |
| Complete archive | 237,693,627 | 37f4a2d7b8a3a2943d02bdaf20075f833683da7211f5655152c2474acfd608a6 |
| Archive member index | 5,008,308 | 37005654609a0286abb0a40854bccc6823989928cfe05eed93b1a252ff57ab49 |

The complete archive contains 23,326 regular files and 2,406,496,553
uncompressed bytes. It preserves all five component output trees, both new
entry executions, the complete 743-file source snapshot, the root driver and
the original candidate/review trees. Every member independently matches its
original complete bytes, size and mode. Archive creation performs no new
subject execution.

The published execution, candidate-review and archive receipts are under
[validation/production-kernel-v4-r1-20270102](../validation/production-kernel-v4-r1-20270102/).
The complete archive remains at the recorded operator-host path. Its exact
identity is recorded separately from the smaller published receipts.

## Default selection and next integration

The repository continues to select production-kernel-v3/runtime105. This v4
qualification covers exactly heap34, shared35 and default24. It retains
default_adoption_ready=false and fresh120_umask_19_qualified=false because the
separately completed [19-case umask campaign](prepared-runtime120-umask-fresh-v1.md)
is not consumed by this version.

The next entry must bind that additional complete report and original saved
checker to the same build/admission identities, then qualify its fresh path
and default-selection change explicitly. Full Linux acceptance remains HOLD.

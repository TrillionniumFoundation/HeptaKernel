# Native HIA ELF preparation: bounded qualification

The default boot now invokes a native HIA coordinator for metadata loading,
fixed-layout admission, diagnostic mapping and admitted-entry publication.
It replaces the previous assembly sequencing while preserving all 78 complete
predecessor objects. The new image contains 79 objects and declares 359 source
inputs. Full Linux acceptance remains **HOLD**.

The [checkpoint](checkpoint.json) contains the exact image and report hashes,
provider preservation, host/guest counts, stack proof and observation limits.
The [implementation contract](../../docs/native-disk-init-exec-prepare.md)
describes the three roots, publication order and ordinary native gate.

| Completed qualification | Result |
| --- | --- |
| Actual native coordinator calls | 208: 118 using real providers, 90 using controlled providers |
| Baseline PC/Q35 boots | 12, with 308 completed returns |
| Retained FIONREAD PC/Q35 boots | 8, with 212 completed returns |
| Total actual guest executions | 20 boots, 520 completed returns |
| Unchanged complete predecessor objects | 78 |
| Added native coordinator text | 4,475 bytes |
| Exact-image static stack maximum | 20,032 bytes |
| Required / configured stack reservation | 64,192 / 65,536 bytes |
| Unchanged stack refusal controls | 48 passed |

The baseline includes four successful user programs, two actual metadata-loader
refusals and two actual layout refusals, plus retained acquisition and resource
refusals. The FIONREAD regression includes 114 ioctl calls, 60 EFAULT returns,
30 refused partial plans and eight successful noncontiguous outputs. Both
campaigns use image SHA256
`0837b0cadff3a6a2f9e37b485615a3d5c3334c10255d23c70bb0da52a391afef`.

The first independent image-readback process was terminated with signal 9;
that attempt is retained and earns zero guest credit. A separate process reran
the unchanged verifier successfully before the guest campaigns. No assertion
or stack-policy requirement was relaxed. A separate reviewer reconciled the
source/native bindings and all 208 host traces; replay earns no new executions.

Current guest entry points require exactly 79 objects. The two guest campaigns
above were executed on this image; unrelated retained suites are not claimed
to have been rerun here. Earlier 78-object summaries retain their own images,
sources and execution counts. The exact 78-object predecessor verifier stays
in place inside the new composition.

This directory contains source-associated numeric/hash evidence only. Complete
raw reports, native outputs and guest observations are retained locally. The
work does not implement general execve, scheduling, SMP, dynamic linking or
complete Linux compatibility. Bootstrap, trap and transport assembly remains.

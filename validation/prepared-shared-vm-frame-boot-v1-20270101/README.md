# Prepared shared VM frame and boot transport

This retained batch contains the unchanged prepared HIA coordinator behind the
existing public VM-frame ABI, its exact source derivation, two native compiler
outputs, compiler profile, input snapshots, full source-model observations and
nonexecuted ELF transport fixtures. `summary.json` records the exact counts and
source identities. The archive has a complete per-file SHA-256/size/mode manifest
and was read back byte for byte after creation.

The prepared frame compiles twice to one identical 148,960-byte object with
16 ABI records and 20 external relocations. Source execution covers 56 independent
cases, seven retained-root calls and six intentionally incorrect source variants.
Six boot-transport tests reject 54 changed argument, call, guard or configuration
records across real ELF64/ELF32 files. Their external symbols are explicit UD2
link fixtures; these files were not executed.

The original receipt paths are retained exactly; the archive preserves the
compiler/profile, source inputs and outputs they identify. New execution is
reproduced through the explicit Make targets documented in
`docs/native-disk-init-prepared-shared-vm-boot-v1.md`. The containing native
provider graph, complete runtime stacks and guest campaign remain separate
requirements. This batch records zero native subject calls, zero privileged
executions and zero guest boots. It does not change the runtime105 default.

# Native canonical shared-inode ftruncate evidence

The exact tested source snapshot, compiler identities and commands are in
`checkpoint.json`. The native report contains 1,727 checks, six rejected native
mutants and 168 independently observed raw Linux ftruncate comparisons.

The primary guest campaign uses native syscall MSR setup and initial-user
IRET, with 34 complete HIA objects in each of eight images. It executes all
16 PC/Q35 runs, including seven independently failing controls. The positive
client executes 61 genuine syscalls; 60 calls (including 20 ftruncate calls)
match a separate raw Linux oracle. One 4097-byte ftruncate is excluded because
it exercises this profile's explicit 4096-byte backing limit.

`guest-build-report.json.gz` binds native object bytes, inputs and images.
`guest-report.json` records exact exits and CPL3 observations. Serial logs and
CPU traces are retained in `guest-logs.json` and `cpu-traces.json.gz`.
The `legacy-entry-*` files retain the same 16-case campaign using the older
initial-entry profile, which contains 32 native objects per image.

The open, positional-I/O and lseek regression reports retain 2,986 native
checks and all 70 original PC/Q35 guest executions after this owner change.
Failure controls require their prescribed failure observations; crashes and
timeouts are failures and are not counted as successful kernel workloads.

Two inodes, eight descriptors/OFDs and 4096 bytes per inode remain the admitted
profile. SYSCALL/SYSRET transport and independent observation still contain
assembly. Full Linux acceptance remains HOLD.

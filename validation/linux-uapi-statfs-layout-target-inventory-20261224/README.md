# Actual exported statfs layout target inventory
The 39 previously real target compiler profiles independently materialized
only the prior official exported statfs header dependency closure and ran
actual target preprocess/compile twice. Active public struct definitions
were taken from actual preprocessor output; size, alignment, scalar field
width/offset/signedness and spare array count were emitted as ELF constants.
No filesystems, devices, identities, actual permissions, syscall or target
program execution occurred.

- 39 profiles, 78 real target compiler runs, 111 active struct observations
  (39 statfs, 39 statfs64, 33 compat_statfs64), 4,218 field observations;
  12 distinct structural numeric vectors, 17 when target endianness included.
- Six actual missing compat_statfs64 public definitions: s390x, s39031,
  MIPS O32/N32 both endians. All six separately compiled a direct sizeof
  reference, actual nonzero exit/no object. This is absent active public type
  only, not absent kernel internal compat implementation.
- Alpha LP64 native statfs64-byte record uses unsigned32 fields; MIPS N64
  native128 vs O32/N32 native68 with five spare fields; s390x88 vs s39031
  header68; ARM EABI packed statfs64=84, compat=88 versus OABI compat84;
  PA-RISC32 signed statfs-word differs from common unsigned32.
- Exact remote #441 580cdf42 existing original C receipts for eight direct
  copied-value target subsets and one N32 user-wire-only witness are bound
  by preserved Git blob+SHA. They do not certify every active struct or new
  target. Remaining 30 original-target C behavior witnesses HOLD.

Independent replay decodes all actual ELF layout objects, verifies original
export tree and actual preprocessed type/dependency rosters, exact prior
compiler, six actual missing-type stderr/exit controls, and prior C receipt
identities. Header consumer does not imply native kernel configuration.
No new HIA exports or runtime/full rewrite claim.

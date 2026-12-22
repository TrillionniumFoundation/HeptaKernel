# Linux host count and private-stage budget reference

A new controlled directory with eight files plus its dot entries was read with 31 actual syscall 217 invocations on AI395. The observed host is Linux 7.0.0-38-generic x86-64, with CPython 3.14.4. This host result is distinct from the earlier 6.18.64 fault-footprint cohort and from the project's pinned Linux 7.3.4 baseline. The archived Linux source comparison uses the existing dirent64 lock at Linux 7.3.10; its readdir.c blob is identical to the recorded 7.3.4 blob, while fs.h has a separately recorded newer identity.

Every call has a durable ENTER/RETURN pair, original 64-bit count, actual return/errno and directory positions, all 4,096 before bytes and all 4,096 after bytes. The readable user page has inaccessible guard pages on both sides. Source, journal, complete original report, summary and authoritative job records are retained without rewriting integer values.

## Observed results

- Counts 4,097, 8,192, INT_MAX and 2^32+4,097 produce the same complete user buffer, returned ten records and directory position as count 4,096 in this small immutable directory.
- Counts 0x80000000, UINT32_MAX, 2^32 and UINT64_MAX match count zero in complete user bytes, result and position. The high 32 bits do not affect the unsigned-int syscall count.
- At EOF, all six tested counts return zero with a null pointer and unchanged user bytes.
- At the initial position, a null pointer with a valid positive large count yields EFAULT; zero and negative signed-int counts yield EINVAL before a copy. Invalid FDs yield EBADF before count and pointer handling.

The pinned source takes an unsigned-int syscall count, stores it in the signed `int` field `dir_context.count`, and checks the positive record length against that remaining value before writing. The resident HIA owner's current public contract rejects every count above its 4,096-byte output root. That contract needs a separate internal working budget at the syscall perimeter; it must not turn a valid Linux count of 4,097 into EINVAL solely because of a private staging size.

For the new bounded one-batch perimeter, preserve the full raw/saved count and derive a distinct budget: after low32 conversion, values at most INT_MAX use min(count32,4096), and larger values use zero. The latter retains the existing provider's count-insufficient and EOF behavior, including any first-live cursor progression. Bind the complete internal request to this budget through probe, ordered copying and replay. This reference supplies the small-directory comparison; it does not establish complete large-directory single-call equivalence, a new HIA execution result or default runtime acceptance.

The original process `1a29e7ef457-d253-b67c` exited zero with complete durable output and no timeout or cancellation. A pure packaging check verified all 31 journal pairs and full buffers, then read every archive member back against its original complete bytes and mode. Packaging executes no syscall 217 and contributes no HIA compiler, native subject or guest counts.

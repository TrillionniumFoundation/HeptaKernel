# Extended restartable-sequence registration

The optional rseq_v2 profile accepts x86-64 syscall 334 with a 32-byte
record aligned to 32 bytes or a 33–4096 byte record aligned to 64 bytes.
The [HIA change](../src/disk_init_rseq_v2.inc.hepta) validates the complete
user span before updating the record. The public bytes beyond the first
28 stay untouched. The task stores the registered length in the high word
of its existing signature slot. A zero high word retains the original
32-byte representation.

Pointer, length and the low 32 bits of the signature must all match the
active registration on removal. A second matching registration returns
EBUSY. A different location or size returns EINVAL and a different
signature returns EPERM. Invalid stored ranges return EIO before any
access to the record. This profile supports a single CPU, NUMA node and
task. It models registration and removal without asynchronous aborts
or time slice extensions. Larger records return EOPNOTSUPP because only
one 4096-byte user page is available.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_rseq_v2.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/rseq-v2
python3 -I -S -B tests/check_disk_init_directory_stack.py build/rseq-v2/guest.elf
~~~

The [test](../tests/test_disk_init_rseq_v2.py) uses a separate Linux
process with glibc auto-registration disabled. It requires AT_RSEQ_FEATURE_SIZE
33 and AT_RSEQ_ALIGN 64 with no slice extension flags. It pins that process
to a single available CPU, verifies the CPU, node and concurrency IDs,
then normalizes them to the guest IDs before comparing full pages.
Host checks exercise every aligned slot, misalignment, lengths ending
at the page boundary and malformed stored lengths. PC and Q35 guests
combine both record formats, including a successful registration after
a failed out-of-range request. Earlier profiles retain the original
32-byte-only regression expectations.

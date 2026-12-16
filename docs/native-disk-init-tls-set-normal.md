# Normal hardware observations of the TLS SET coordinator

`tests/test_disk_init_tls_set_normal.py` boots the complete original TLS SET
graph in the qualified QEMU PC and Q35 machines. Its five objects are the
coordinator, ordinary owner, original planner, contract-7 snapshot, and
contract-8 selector-clearing SET terminal. GNU assembly independently observes
the hardware. No privileged subject is loaded into the host.

The native TLS gate admits the exact original objects from sealed memfds; the
linker consumes those same descriptors in the admitted order. The checker binds
every original text byte, allowing only declared rel32 call relocations, every
export, and every complete metadata section. It checks the entire linked graph
against the standalone graph, both coordinator call sites and argument bytes,
and all allocated sections and load segments in the ELF64 link and ELF32
Multiboot transport. The complete graph text emitted before and after the guest
calls must match the bound image.

Before boot, the existing privileged stack analyzer follows every synchronous
direct call from the actual fixture frame through both coordinator exports and
all providers. The unchanged policy requires three times the measured bound,
including the caller's return address, plus 4,096 reserve bytes within the fixed
65,536-byte stack. Hardware exceptions and nested entry are outside this bound.

## Matrix and independent observations

Each machine runs four hardware configurations and 24 entries per configuration.
Zero and valid data-selector 16 occur in both FS and GS. Nonzero bases lie in
allocated identity-mapped arenas; active kernel and inactive user GS differ.
Around every call the fixture reads FS, inactive GS, active GS, both selectors,
RFLAGS, CS and RSP, and records all six callee-saved registers.

The matrix covers initialization; sequential and repeated SET_FS/SET_GS; zero
bases; high raw-option bits; GET and unsupported options; the upper base limit;
stale task, generation and active-GS binding; cache mismatch; PENDING and FAILED
owner dispositions; generation exhaustion; repeated initialization; and lengths
0, 1,023 and 1,025 with 1,056 accessible backing bytes. No invalid address,
protected page, deliberately faulting instruction or asynchronous event is used.

A separate integer/byte model predicts the complete 1,024-byte root, all 96
guard and spare bytes, the full return value, and hardware state. Successful SET
must advance generation once, freeze the complete material, preserve the
canonical plan, match the receipt and completion evidence, publish COMPLETE,
and promote the cache to the observed hardware state. Refusals preserve owner,
receipt and completion evidence, including a previous APPLIED receipt.

Refusal inputs are private variants of the preceding completed state. The
fixture records all returned bytes before restoring its private checkpoint for
the next refusal. This preparation supplies no runtime FAILED-owner recovery.
Successful sequences continue using the actual preceding owner and hardware.

Only a completed PASS report establishes observed counts. Saved verification
rereads producer reports, source snapshots, sealed inputs, complete images,
stack analysis, launch commands and observation streams. It starts no new guest
and makes no additional subject call.

```sh
python3 -I -S -B tests/test_disk_init_tls_set_normal.py \
  --native-report /path/to/tls-set-native/report.json \
  --qemu /path/to/qualified-qemu/run-qemu \
  --qemu-binary /path/to/qualified-qemu/qemu-system-x86_64 \
  --output build/tls-set-normal
python3 -I -S -B tests/test_disk_init_tls_set_normal.py \
  --verify build/tls-set-normal/report.json
```

The scope is synchronous single-BSP CPL0 execution with clear IF/DF and
caller-established kernel GS. Private identity words do not authenticate a
production task. Migration/NMI/debug/SMI exclusion, arbitrary selectors,
atomic multiword publication, fault or postwrite-mismatch recovery, GET copyout,
default syscall 158 and production hardware are not qualified. Direct WRMSR
instruction counts are not traced. Runtime and full Linux acceptance remain HOLD.

# Actual unified VFS guest evidence

The authoritative attempt is **r6**, status **PASS**. It uses the fixed
eight-object unified adapter from `752fcbe2`, the unchanged native packet
constructor, and the unchanged dual-export staging helper: **10 objects,
18 ABI records, 7 relocations**. The 39 original native objects and one
assembly boot/observer object are also sealed for the same static link.
Full Linux acceptance stays **HOLD**.

`report.json.gz` is the complete local harness report; `summary.json` records
the actual Make run, compact archive hashes, manifests, tool qualifications,
counts and historical outcomes. `make.log` is the captured actual Make
stdout/stderr. `compressed-json.json` binds every gzip JSON file to its complete decompressed
bytes. Each archive is fully reread and every member's exact size
and SHA-256 is verified against its separate compressed JSON manifest.

The two normal PC/Q35 guests each complete 73 high32 raw syscalls, 72
selected full160 returns, 66 unified routes, 66 native packet calls,
132 native staging calls and 264 immediate P/I/R/O records. Every guest
performs one actual successful file exec. The identical normal 3511-byte
ELF also runs on Linux and requires the complete result **4294967309**
from its first post-exec lseek before restoring cursor2.

The two returning controls run on both boards. The result control returns13
while the original owner/state/private reply still contain4294967309.
The half-copy control returns0 normally but omits exactly four user bytes
at offsets2048–2051 after a successful pread of `45 4c 46 02`. The actual
CPL3 program reaches its specified UD2 in both cases; whole-buffer,
full-result, exact-frame and guard oracles require those precise differences.

The two separate private-reply probes fault on the actual kernel-tail
address after successful exec. The evidence contains exact hardware
vector14/error5, CR2, faulting RIP, IST frame address, all six hardware
frame words including RF, all fifteen pre-fault GPRs, the complete actual
CPL3 entry witness176, the same private reply96 read from CPL0, and both
arena guards.

Each case also retains an independent 36,096-byte model receipt containing
the two added lseek operations' full9024 before/after states. These are
generated before QEMU runs by the ordinary integer/byte model in workload
order. Epoch204→205→206 and cursor2→4294967309→2 are explicit; no other
state byte changes. The later FD2 lineage stays on the same OFD. The
baseline final-state-plus-two comparison is a supplementary cross-check.

## Historical attempts retained

| Attempt | Outcome | Meaning |
| --- | --- | --- |
| r1 | Qualification refused before any guest | Old development subviews receipt did not match the final bootstrap script; switched to the already formally qualified r2 compiler directory. No gate was weakened. |
| r2 | Model assertion failed before any guest | Two successful seeks change the OFD epoch despite cursor restoration; corrected a redundant unchanged-final cross-check. |
| r3 | Model assertion failed before any guest | A redundant header assertion assumed offset16; the unchanged workload requests offset1 and reads `ELF\x02`. |
| r4 | Eight actual guests passed | Complete initial runtime proof before adding explicit independent seek binary receipts. |
| r5 | Eight actual guests passed | Complete first-batch seven-object router proof, preserved before integrating the extension. |
| r6 | Eight actual guests passed | Current extended adapter, dynamic receipt-based object counts, and actual unified ftruncate routing. |

The r1 process console was not retained as a file; its original workspace,
unchanged development bootstrap report and separately labeled subsequent
read-only hash diagnosis are retained. Later attempts retain their actual
Make logs and reports. Recompressed historical archives keep the exact
uncompressed tar members, with the previous gzip SHA recorded separately.

The harness does not claim remote CI execution, a fresh bootstrap of the
restored Core/kernel/capture/views artifacts, arbitrary faultable user
copying, removal of legacy unused objects, or full Linux support. The
qualified checked-subview bootstrap receipt is independently bound.
Original exec/exit transport remains separate. The same common snapshot
already normalizes the syscall number before the router, so this guest
checks idempotent router normalization; independent high32/negative-low32
router obligations are covered by its host profile.

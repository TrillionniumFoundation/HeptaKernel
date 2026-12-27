# Released TLS-call prerequisite source repair

The workflow repair at `fe381eceea34092335f72367667b3bd12c9ae733`
builds the ordinary kernel and disjoint prerequisites from the same frozen
source root used by the released TLS-call consumer. Previously, the disjoint
producer captured a newer top-level IRQ-switch lock that does not exist in
the released source closure. Both TLS workflows now select the matching
source root. Four routing controls exercise the actual workflow shell blocks,
including rejection of the former current-producer/frozen-consumer pairing.

## Native execution and independent readback

The retained `r3` attempt rebuilt the ordinary kernel and disjoint compilers
from fresh upstream checkouts. The `r4` attempt rebuilt and qualified TLS-call
using those validated prerequisites, then ran the unchanged released compiler
validator through the current `tlscall_released_source.py` CLI. Both commands
exited zero. No source in the released closure or release lock was modified.

| Native executable | Bytes | SHA256 |
| --- | ---: | --- |
| Kernel | 870835 | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| Disjoint | 853923 | `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` |
| TLS-call | 890814 | `47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4` |

All four TLS-call native executable generations are byte-identical. The two
bridge generations are also byte-identical. The 59-file source map retains
digest `450a2ad6c48435898468d6b1aa76ad72c1f1ce3359ca7c8f78da76c81cdba360`.
The released lock retains digest
`569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f`.
Final Git HEAD and clean-tree checks passed for the current workflow checkout,
release commit `3674c212e06ffd0466b3c8803ec6c21f128fe2be`, core commit
`f33d8da316de8fdf27b504371f1a5310997ff548`, and kernel commit
`565ee9bb13c06e6aaf748611747617379b76c4c2`.

The successful transport qualification observed 84 native caller entries,
252 arithmetic-double entries, 84 ordinary copies, 86016 compared backing
bytes, and 10752 compared guard bytes. It observed **zero actual TLS
operations, privileged terminal calls, usercopy transfers, or guest boots**.
The independent readback added zero compiler invocations and zero subject
calls. This receipt closes the prerequisite-source mismatch for the released
native producer; it does not qualify the owned TLS guest runtime or full Linux
acceptance. `full_linux_acceptance` remains `HOLD`.

## Retained unsuccessful attempts and tool identity

- `r1`: a shared clone of a cached partial repository failed on a missing
  promisor object before native compilation.
- `r2`: exact current/release checkouts, routing controls, and frozen source
  materialization passed. A cached upstream directory was not a usable Git
  worktree; the kernel bootstrap stopped before native compilation.
- `r3`: fresh pinned upstream checkouts, kernel, disjoint, and TLS executable
  rebuilds succeeded. TLS qualification then rejected GNU binutils 2.46's
  changed REP operand spelling in the unchanged frozen stack analyzer.
- `r4`: genuine Debian GNU objdump 2.44, extracted from the official Debian
  `2.44-3` packages into an isolated directory, supplied the compatible
  disassembly. The executable SHA256 is
  `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`.
  Exact package URLs, package hashes, shared-library identities, and process
  environment are retained. No disassembly rewriting or validator patching
  was used.

## Evidence

`receipt.json` is derived from the completed native reports and released
readback. `report-evidence.tar.gz` contains their original bytes, prerequisite
reports, source materialization receipt, tool bindings, and the command logs
and summaries of all four attempts. Its SHA256 is
`e8e9390e476897a8634c6290c76de8677e3bd7513a37d78d35d139664ec6e387`.

The complete retained source checkouts, native outputs, dependencies, and
failed attempts are also archived on host `ai395` at
`/home/qq/hkdc873-tls-evidence-r1/full-evidence.tar.gz`:
60839535 bytes, SHA256
`befb63c6354ad5df2b76c5351b819138436af853c9f7067fee24bf651ee17e04`.
All 8479 archive members were read back against their original file hashes,
sizes, modes, and link targets, followed by a complete unchanged-tree check.
Original receipt paths were preserved. The archive restores under `/home/qq`;
the small checked-in report bundle is not itself a relocated executable run.

The successful reports remain at
`/home/qq/hkdc873-tls-native-r4/tlscall/report.json` and
`/home/qq/hkdc873-tls-native-r4/released-validation.json`.
Fresh readback uses the recorded objdump path and library environment, the
frozen source materialization under `hkdc873-tls-native-r2`, and a new output
receipt. Existing successful and unsuccessful receipts must be retained.

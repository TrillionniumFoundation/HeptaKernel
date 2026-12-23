# Time64 source/model entry integration review

This increment adds the fixed-input developer command and its Make entry points.
It preserves the published time64 HIA, ABI, author, source interpreter and independent models.

## Exact source delta

- New command: tools/run_linux_time64_values_v1_checks.py, Git cc42253e753cd72628273e729af1c84e334ea2a7, 15,143 bytes, SHA256 e2424dcfa9de2787d91087170cba466f13b28927458f47067179ac1f90c392b9.
- New fragment: tools/linux_time64_values_v1.mk, Git 60b4fc0814c6c7420c4e846783d6cb881a1ffcc1, 985 bytes.
- Usage guide: docs/native-linux-time64-values-v1-source-checks.md, Git d6b9134ef91fc04c51fc7ef0d1e2b7e426b500ea, 6,688 bytes.
- Main Makefile: original Git 62bf14cd832f306e524a2f6d71f35139467178d4, 269,996 bytes; candidate Git f18e4e637f60885c7feb8d97c8c4e7e3855a1c87, 270,095 bytes.

The complete original Makefile is an unchanged byte prefix. Its only addition is this 99-byte suffix, including the leading newline:

~~~make

# Ordinary supplied-value time64 source and model checks.
include tools/linux_time64_values_v1.mk
~~~

The complete R2 driver, fragment and guide were independently read from their actual Git blobs. Reversing the two declared driver edits reproduced the complete unexecuted R1 driver. The Make and guide before/after texts also matched the full originals. R1 had no executions. R2 rejects nonregular staging entries and relative output paths, and quotes a Python executable path containing spaces.

## Observed fresh entry executions

| Operation | Durable job | Actual result |
| --- | --- | --- |
| Source entry | 1a2a19dabad-d253-10b08 | exit 0; 14 staged inputs; 7 tests, 2,218 HIA interpreter vectors, 9 semantic counterexamples |
| Model entry | 1a2a19db40c-d253-10b09 | exit 0; 3 staged inputs; 10 tests, 2,218 independent-model vectors |
| Entry controls | 1a2a1a0de98-d253-10b69 | exit 0; 4 CLI refusals, 3 direct filesystem checks, 2 fragment-only Make dry-runs |

The source entry report is 10,754 bytes, SHA256 6f7d61ce79800e352a553baec6897a2ff90d28e9f74bee5a497844dbe5af6ddf.
The model entry report is 5,204 bytes, SHA256 005a37d97d0817e2c8fb51c0372ba353918ca249dba2f3e46811e6869925a18a.
The controls report is 10,428 bytes, SHA256 d129b17c801004116d374f336f0d28f1c061d1c004fea2ec1bad7c3a2e31c62b.

Root independently read all three complete reports and each job's authoritative terminal status and complete outer stdout/stderr. Source entry outer streams were 212/0 bytes; model entry 211/0; controls 160/0. The original checker child streams were retained separately: source 139/865 bytes and models 599/1,201 bytes.

The actual command used Python 3.12.3 with -I -S -B, empty PATH, a private TMPDIR and a new child process session. Both positive output paths contain spaces. The two Make dry-runs separately checked checkout, Python-executable and output paths containing spaces, with each resulting path retained as one shell argument. The entire main Makefile was neither parsed nor executed by this qualification.

The four CLI controls refused existing, checkout-contained and relative outputs, plus a modified model input pin. The filesystem controls accepted regular input, refused an unexpected FIFO, and refused a symbolic staging root. The timeout branch and a socket fixture were not exercised. Source, staging, entry-point and Python executable bytes and modes were checked again after the positive runs.

## Scope

These are new executions through the entry point. They do not relabel the earlier source or model cohorts as entry executions. The source interpreter and independent model are two distinct observation boundaries; their common 2,218-case corpus is not 4,436 unique stimuli.

No HIA compiler, decoder, object gate, subject library, native subject call, guest or clock syscall is part of these targets. This increment does not claim full kernel/time integration or full Linux acceptance. Full Linux acceptance remains HOLD.

The complete original command records, detailed observations and retained failure controls are delivered in the separate source-entry evidence capsule.

## Complete capsule and final integration

The complete retained capsule is published under validation/linux-time64-values-v1-source-entry-20261222/r2. It contains 192 members, including its manifest, and 3,075,618 original payload bytes. The archive SHA256 is 9a80e8e1a5e752da6fd80d45ec20d53621126c04d4047de12eb680f8bce138a3.

The capsule preserves an earlier, unexecuted 41-byte Make include proposal. The final integration in commit 9b5a7f303f1ba4ed477b608adaaa59c5155874ad uses the 99-byte commented suffix recorded above. The capsule remains unchanged as the original producer record.

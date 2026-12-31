# Original runtime105 resources and readonly symbol observations

This capsule preserves selected bytes from failed fresh run 52919358826, attempt 1,
source commit 3f3b5eccbcb210ed7e6414c212cddbf54201c3e3. Its original runtime105 report
remains BUILT, linked native count 105, guest_executions 0, runtime_qualified=false.
The original workflow failed in provider preflight. No report is relabelled and
no runtime qualification, successful checkpoint or default-adoption claim is made.

## Original provenance and complete transport readback

The original archive was retained by failed resume run 52947351877 in artifact
18323312006. All 80 outer members and 89,586,026 payload bytes were reverified.
The outer archive is 72,853,100 bytes, SHA256
bae56a7028dc3d235b3be8a81f768f7e65bf2548b233e88823526e9dac3ca152.

The nested original archive is 71,779,236 bytes, SHA256
61899e1cc6fe9975d259bc9ca329f48493b867d0e2c57c9b0a4d3118077b9970.
Its index is 16,739,092 bytes, SHA256
0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605.
The unchanged strict reader verified all 34,448 members and 1,159,426,413 payload
bytes, including paths, kinds, byte counts, hashes, modes, complete XZ stream and
tar ending. Only 41 original files / 15,235,650 bytes were selected. The bulk
archive/index and 1.16 GB original tree are excluded from this capsule.

selected-files.json binds every selected member to its original absolute CI path,
local selected path, mode, length and SHA256. Original contents and JSON paths
remain unchanged. This is a selected copy, not original-path restoration.
derived-json contains labelled JSON-pointer extracts from the unchanged report.

The report at selected-originals/entry/runtime105/report.json is 6,907,194 bytes,
SHA256 f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47.
The same directory contains linked ELF64 guest.elf, 2,548,040 bytes, SHA256
162c7c645bbb0776ae762b3329ea921bd4f19ef11c7ca70c6b2438c77f9f7474,
and boot ELF32 guest32.elf, 2,542,432 bytes, SHA256
338bb6c136fd6f61d0d3f83ec67b7bac0a8267e1cfbf15a6a1f34dfc82a0e6d1.
Observer object, original assembly/Python observer sources, linker, proofs,
commands, disassembly and original undefined-only nm logs retain member layout.

## Actual complete symbols and retained diagnostic outcomes

readonly-nm-all retains full stdout/stderr/exit, exact argv, input/tool identities
and parsed symbols for nm -a -n --defined-only on each ELF. All 643 original
physical_binding symbol keys match ELF64. Named resource addresses also match
ELF32: system_context=anon_context=4198400; pmm_work=4239360;
runtime_state=exec_fetch_context=4194416; boot_request=4194384.
There are no independent pmm, pmm_end or pmm_work_end symbols. Resource extents
must use explicit configuration/physical views and the pinned source.

The complete nm dumps are new readonly host observations. Original CI retained
undefined-only nm logs. No original tool-identity equivalence is claimed.

The initial nm -n --defined-only view omitted symbol key "3". Its MISMATCH,
exit 1 and complete outputs remain in readonly-nm and execution-jobs. Adding the
all-symbols option -a exposes that key and passes the same unchanged comparison;
no expected symbol was dropped.

The initial outer archive container-mode assertion failed before extraction:
the local transport copy mode differs from the original CI container mode.
Its source and failure logs remain. The successful reader records container
identities separately. Every actual tar member mode is still strictly preserved.

## Execution limits and durable evidence

Archive phases deny subprocess/native-library/network operations with an audit
guard. The nm phase permits its version query and exactly two recorded readonly
symbol commands. New HIA compilers, native subject calls and guests are all 0.
No full provider, four-stack proof, build, guest or checkpoint gate is rerun,
changed or weakened. Original FAIL outcomes and unqualified reports are intact.

Frozen drivers and authoritative AI395 requests, starts, exits and complete logs
are included. The included processes carried no secret download environment.

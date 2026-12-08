# Native shared-OFD status-flags qualification

The final native host campaign passes. It executes original HIA machine code
for F_GETFL and bounded O_APPEND F_SETFL, composes it with retained native VFS
owners, and compares actual Linux syscalls. This is provider qualification;
the report records **zero guest executions**. Full Linux acceptance remains
**HOLD**, with the original complete-target ledger unchanged.

The final campaign observes 4,252 complete-state directed calls, 257 persistent
calls, 16 staged-I/O stale/replay scenarios, 173 actual Linux history calls,
3,402 additional descriptor probes, 46 guarded-memory calls and 14 distinct
compiled incorrect HIA implementations detected after normal return. The
host kernel is Linux 6.18.64; the separately pinned source baseline is 7.3.4.

`summary.json` records exact commands, exit statuses, object identities and
archive hashes. `final-report.json.gz` is the complete final report, including
Linux histories, source/tool readbacks and all control outcomes.
`complete-evidence.tar.xz` retains every original file from all three attempts:
frozen source and helper inputs, compiler products, linked libraries, histories,
guard output, reports and execution logs. Its complete per-member identity
list is `complete-evidence-manifest.json.gz`; every archived member was read
back and checked against that list.

The initial compile refusal, and the second attempt's refused unconditional-
jump control, remain FAIL. The second attempt's successful subsets are not
added to the final campaign totals. A separate exact-source compiler refusal
repeat is labeled diagnostic and receives no native-test credit. The corrected
final control changes the epoch comparison and is detected after a normal
return. No failed assertion was removed from the production behavior tests.

F_SETFL requests containing O_NONBLOCK, O_DIRECT or O_NOATIME are explicit
unrepresented-profile refusals, excluded from Linux equivalence claims.
OFD epoch exhaustion is also an internal bounded-state result. The
[provider contract](../../docs/native-vfs-status-flags-syscalls.md) describes
the ownership assumptions, shared-alias behavior, exact source binding,
reproduction command and remaining scope.

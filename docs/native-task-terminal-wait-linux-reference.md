# Ordinary HIA wait results beside fixed Linux observations

This campaign compares the unchanged ordinary terminal-event / wait-plan object with the retained PC and Q35 results of the normal Linux wait reference. It executes only the HIA owner on fully allocated host buffers. It does not start Linux, fork a process, execute a guest, or implement a default HeptaKernel wait route.

The owner remains the four-export component described in [the component contract](native-task-terminal-wait.md). Its 128-byte ledger represents one parent and one independent, single-thread child. The existing owner qualification covers its full validation and lifecycle contract. This comparison adds a concrete link to previously observed Linux results; it does not repeat that qualification's 5,678-call campaign.

## Fixed inputs and custody

The Linux source is pinned to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, release 7.3.4. The original normal observer and retained evidence come from HeptaKernel commit `7ee82a9b39053e8ec4dc35565d805028d395d4d1`, under `validation/process-wait-normal-linux-20261214/`.

| Original input | SHA-256 |
| --- | --- |
| Complete Linux report, 119,824 bytes | `5b6d9a70e6975d4404c5aaa42cd1239f420dbe6ea35a2f011478b1697b024bc3` |
| Complete evidence archive, 79,044 bytes | `9129ff4c051af649de1e3cb727aa0af47cc96925be848f40120d80dd24eab28b` |
| Archive member manifest | `234108d76cb73df71fff78223570acba575e5e382d31dfc86462a3fba44d36e6` |
| Original run artifact manifest | `6c4d1fd3f22a3360bd3fd8534b028a9ed0d5e01a90da583e4ed2404186748063` |
| Complete HIA source | `04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669` |
| Complete original ordinary object | `dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb` |
| Complete native text, 34,309 bytes | `c1fa0cb97397a9eb9b29bff65b22eeb02527214de5add02ba84ef7f5d153c35e` |
| Original shared library, 47,432 bytes | `515373e09e81e14833b7834ab174e6c1366652a982ee96ebb45f1977a4082003` |

The consumer verifies all 36 regular archive members and all 33 original run artifacts, including the complete report, each source snapshot, both raw guest records, the original host record, and the saved prerequisite Linux build report. Archive paths must be relative and unique; member lengths and hashes must match exactly. The archive is read as data in memory; its executable files are never extracted or run.

Only the exact pinned observer's pure fixture generator and decoder are reused. The consumer extracts those two function definitions from the hash-bound source, without importing the observer module or executing its main routine. It checks the complete generated input inventory and every decoded field against the original saved report.

The 15 external Linux build artifacts and the QEMU binary retain their original recorded identities through the saved build report. Their large distributions are not embedded in this small archive, remeasured here, or executed here. This comparison does not turn a recorded identity into a new Linux build or boot observation.

The ordinary object's strict builder verifier is called before and after the campaign. It rechecks the released compiler identity, the exact source closure, both identical native compilations, the native capacity-24 admission result, the sealed link inputs, all four ABI records, complete object/text, and the four original stack bounds. The dynamic loader independently binds all four export addresses to one complete library image and rereads every loaded text byte after every new owner call.

## Cases and transitions

PC and Q35 each contribute 64 original cases. The corpus combines eight full-width exit values, exact-child versus any-child selection, and four raw Linux option words whose high 32 bits vary. The historical PC and Q35 runs together contain 128 forks, 128 normal child terminations, and 384 wait4 calls. The independent host Linux 6.18.64 observations contain another 192 wait4 calls. The consumer verifies that host record for custody but excludes it from the HIA comparison.

Each pinned guest case produces exactly seven new ordinary HIA entries:

| Step | Ordinary export | Logical state/result checked |
| --- | --- | --- |
| 1 | wait plan | LIVE plus canonical WNOHANG gives NOEVENT and result 0 |
| 2 | wait consume | NOEVENT retains the full ledger, reports no status, and leaves the projected status buffer unchanged |
| 3 | normal terminal publish | A logical authenticated-event fixture publishes the original low-eight-bit exit status shifted left eight |
| 4 | wait plan | WAITABLE gives REAP, the observed child PID and wait status |
| 5 | wait consume | One event becomes CONSUMED; identity and the original event remain |
| 6 | wait plan | The already-consumed child gives planned full-u64 `-ECHILD` |
| 7 | wait consume | ECHILD retains the ledger and reports no status |

The design therefore contains **896 new entries**: 128 publication calls, 384 plan calls and 384 consume calls. The validation export is bound as part of the complete four-export object but is not invoked by this additional comparison. There are no new source-control programs, provider doubles, or production source edits.

Each fixture uses the parent and child PIDs from its original Linux record. Incarnations and the ledger epoch are explicitly authored, nonzero, full-width fixture values. They test the owner interface but are not observations of real task authentication or resource teardown. The publisher request means “the external owner has authenticated a normal terminal event.” Neither a zero status nor any other scalar proves that a CPU has stopped using the child's resources.

Requests supply only canonical options 0 or 1. The adapter records the original Linux high option bits, then supplies the ordinary contract's canonical value. Linux raw argument truncation is not implemented or qualified by this owner. Both selector forms preserve the original reference choice.

The format oracle builds the complete expected ledger, plan, reply and preserved allocation tails independently from the fixed Linux results and published byte contract. It does not call the production implementation or the earlier Python owner oracle to generate expected outputs. Plan READY represents a complete private logical plan; it does not certify atomic or live publication.

## Complete buffers and replay

The same actual ledger, plan and reply allocations are reused throughout each seven-call history. There is no host reset between their native uses. Requests are separate, fully allocated immutable roots. Every canonical extent has a 16-byte preserved allocation tail and two 64-byte guards; all three roots of every call are disjoint.

The designed campaign checks 1,792 root reuses, 428,032 terminal payload bytes, 856,064 before/after payload bytes and 344,064 bytes of guard extent. It retains complete before/after guarded bytes and an independent before-call/returned journal for every native invocation before asserting semantic equality. Byte replay reconstructs the oracle, verifies every address reuse and previous terminal state, checks all roots and guards, and adds zero native calls.

For the three wait results in each case, Python projects the observed kernel reply into a separately allocated 136-byte status image matching the Linux observer's buffer. Only a reply with status-present set writes the four little-endian status bytes. All other bytes must remain unchanged. The complete 52,224 projected bytes are compared with the retained Linux buffers. This is an explicit Python comparison adapter, **not an HIA user-copyout implementation**. The underlying native reply and its full-u64 Linux result are also compared independently of this projection, so component success 0 cannot substitute for the `-ECHILD` syscall result.

## Running and reading the result

The dedicated workflow first prepares and rereads the fixed reference with zero owner entries. It then reproduces the five existing compiler locks, builds the unchanged component, checks the pinned complete native identities, and runs only the new comparison. The fixed reference is checked out beneath the repository's existing ignored `.toolchain` directory. No ignore rule or old gate is changed.

For an already qualified local component:

~~~sh
python3 -I -S -B tests/test_task_terminal_wait_linux_reference.py \
  --native-report build/task-terminal-wait-native/report.json \
  --linux-evidence-dir .toolchain/process-wait-reference/validation/process-wait-normal-linux-20261214 \
  --output build/task-terminal-wait-linux-reference
~~~

`--prepare-only` omits `--native-report`, reads the archive and builds the pure inventory; its report is PREPARED and grants no native execution credit. The full report may say PASS only after all 896 normal calls, complete replay, loaded-text checks and source/native/reference rereads succeed. A saved report or its planned count alone is not an execution result.

The fixed standalone reservation remains 65,536 bytes with three-times transitive demand plus 4,096 bytes. Required capacities for publish, plan, validate and consume remain 27,232 / 26,272 / 28,384 / 32,752 bytes. These bounds are reread from the original complete object; no full-runtime callback-stack qualification is claimed.

All reports keep runtime qualification and default wait4 qualification false, and full Linux acceptance on HOLD. Scheduling, block/wake, physical resource release, user copyout, raw syscall normalization, PID/slot reuse, multithreading, signals, process groups, namespaces, reparenting and concurrent publication remain outside this comparison. New Linux calls, new Linux boots, privileged execution, guest execution, deliberate faults, invalid pointers, protected-memory probes and changed machine-code execution are all zero.

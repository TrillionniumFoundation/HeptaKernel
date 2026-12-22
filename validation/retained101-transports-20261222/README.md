# Retained runtime101 transport executions — 2026-12-22

Three unchanged original transport programs completed against their actual compiled HIA component objects: callback observation made 96 calls, exit publication made 227, and fault publication made 231. All 554 entries returned normally. Each original program checked its native text binding, transport state and guards. The exit and fault programs also replayed their saved observations without additional native execution.

The complete callback program enumerates 12 frame values, four initial counts and two repetitions, giving 96 executions. Its original final assertion and successful report both require 96. Two CI workflows instead required 97, which rejects this successful complete execution. This increment changes those two aggregate assertions to 96. No test program, case, native function, observer, oracle or other workflow gate changes.

The first external aggregation copied the incorrect expectation and failed after all three child programs had already passed. That original FAIL record remains unchanged in the archive. A separate readback verifies the existing successful reports and records 554 observed entries; it performs zero additional native calls. The readback and archive checks are distinct from the original executions.

The archive includes all three execution streams and outputs, actual transport libraries and subject objects, original component reports, recorded source inputs, the original aggregate failure, corrected readback, and workflow snapshots before and after the repair. Every archived member is checked by size, hash and mode. The complete runtime101 build checkpoint and compiler installation remain separate dependencies.

These executions qualify retained transport components. They add no wait4 calls, candidate102 execution, guest boot, default-runtime promotion or full Linux completion credit. The complete runtime report and subsequent candidate host and guest suites are separate gates; full Linux acceptance remains HOLD.

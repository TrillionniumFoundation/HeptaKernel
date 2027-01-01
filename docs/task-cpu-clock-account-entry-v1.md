# Portable coupled CPU accounting qualification

The explicit Make entry restores the original core and disjoint compiler
profiles from the published clock-step capsule, then builds and exercises the
complete seven-object clock/CPU/accounting transaction from current sources.
The source and numerical contract is documented in
[the transaction guide](native-task-cpu-clock-account-v1.md).

```sh
make -j1 -f tools/task_cpu_clock_account_v1.mk qualify-cpu-clock-account-v1 \
  CPU_CLOCK_ACCOUNT_OUTPUT=/absolute/new/coupled-accounting
```

The output must be new and outside the checkout. Python, Make and binutils
on x86-64 Linux are required. The default interpreter is `/usr/bin/python3`;
`CPU_CLOCK_ACCOUNT_PYTHON` can select another interpreter. The production
Make default remains unchanged.

Compiler restoration preserves the [clock-step entry's complete archive,
source and dynamic toolchain-lock checks](task-cpu-clock-step-entry-v1.md).
The coupled runner independently binds its complete 109-input closure,
observes actual repository reads and uses a fresh empty bytecode prefix.
The seven original complete objects, all twelve exports, nineteen ABI
records and seven external relocations remain mandatory.

The native campaign performs 653 calls, including original initialization
and publication support, retained two-owner histories and four separately
compiled high-word refusal controls. Make then runs the original saved
replay and all twenty-six saved-record corruption checks. Numerical model,
complete root bytes, full-u64 statuses and unchanged whole-export stack
limits come from the frozen transaction runner.

Saved replay can be invoked separately, without restoration or building:

```sh
make -f tools/task_cpu_clock_account_v1.mk replay-cpu-clock-account-v1 \
  CPU_CLOCK_ACCOUNT_OUTPUT=/absolute/completed/coupled-accounting
```

The workflow `.github/workflows/native-task-cpu-clock-account-v1.yml` uses
these exact entries. Its path triggers cover both the portable compiler
entry and every coupled source dependency, including future matching
toolchain-lock names. It retains the actual Make exit code, both streams,
restoration records, native reports and saved-check results on success or
failure. A completed hosted result is recorded separately after observation.

The first local portable campaign completed all 653 native calls, the full
saved replay and all twenty-six saved-record checks using newly restored
compiler paths. Its Make exit status was zero. The complete original command,
streams, restored profiles, build and observation records are retained in
[`validation/task-cpu-clock-account-portable-entry-v1/`](../validation/task-cpu-clock-account-portable-entry-v1/).

Hardware sample transport, protected current-task identity, actual phase
hooks and production guest qualification remain separate integration work.

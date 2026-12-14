# Actual local qualification after stack-checker isolation

Source: `a8dad10577216e929e19b9bddf244d01f81349b6`.
This is a fresh completed ordinary kernel-buffer run and decode-only signed-stack
check. It is distinct from the original 423908b qualification and from GitHub CI.

The original 912,902-byte native producer reproduced four identical generations
with SHA256 `b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`.
All 37 complete predecessor objects were preserved. The 27 ordinary subjects
executed 745 calls against complete allocated roots; seven compiler refusals
passed. The signed observer admitted three exact encodings and refused five
controls, executing no fixture instructions. All 68 source inputs were matched
to their exact Git blobs; all 630 qualification artifacts were reread.

[report.json](report.json), [artifacts.json](artifacts.json),
[source-binding.json](source-binding.json) and
[signed-normalization-report.json](signed-normalization-report.json) retain
the original outputs. The [complete archive](complete-evidence.tar.xz) is
472,316 bytes, SHA256
`a3c949d7b72ef27559669d93dee7a1452f069763797c745a2719471372de9df2`.
It contains 673 members: 672 original files totaling 15,591,938 bytes, plus its
inventory. Every member was read back and compared to the original. It includes
native compilers, object files, complete original input snapshots, normal
observations, decode-only fixtures, execution streams, the original selector
and kernel producer binaries, and Git source binding. External host executables
are identified by the reports; their complete installations are not packaged.

The [static compact closure](compact-static-closure.json) independently binds
all 53 released input files to digest
`7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`.
This static check executes no compiler or subject. Two separate local compact
preparation attempts stopped before native compilation because sparse upstream
files were absent; they do not qualify compact. After the complete independent
GitHub compact run passed, no duplicate local compact campaign was run.
GitHub run [49359961685](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961685)
is the actual new released-mode compact execution.

The canonical checker is restored byte for byte to
`bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`.
The separate typed checker retains
`9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`.
No released lock, HIA compiler source, capacity or stack policy was relaxed.
This qualification adds no guest, fault, heap-ownership, task, TLS-commit or
default syscall execution. Full Linux acceptance remains **HOLD**.

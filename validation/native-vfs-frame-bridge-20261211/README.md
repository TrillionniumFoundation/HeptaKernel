# Native frame bridge: complete default-runtime evidence

This capsule retains the actual default-runtime native build, independent host
component campaign and the complete writable-media QMP campaign. Full Linux
acceptance remains **HOLD**.

| Observation | Result |
|---|---|
| Native object graph | 32 ordinary disk/VFS/ELF objects, four boot-memory owners, five separate terminals |
| Native ordinary admission | 32 objects, 68 ABI records, 40 rel32 calls |
| Actual linked native objects | 41 |
| Remaining assembly-to-native call sites | 12 |
| Host ordinary calls | 50 |
| Host shape / typed frame refusals | 6 / 10 |
| Host complete root bytes compared | 1,183,776 |
| Actual writable-media boots | 10 |
| Positive disk programs / refusal boots | 4 / 6 |
| Actual syscalls / native frame-bridge calls / CPL3 returns | 308 / 308 / 308 |
| Assembly frame-adapter calls | 0 |

The syscall and frame-bridge counters are observed at the actual callback.
Internal native adapter and old resident-bridge invocations are bound in code
but are not separately counted runtime events. The host test records all
initial/final raw160, user4096 and context13680 bytes and checks canaries. Its
independent register/VFS model sources are snapshotted and reread.

The exact multiboot image is 1,275,812 bytes with SHA-256
`5fa2b3a3c9471faf64b0b84aff003b90f45b01a8710de74259b1e7ac7516cd0c`.
The separate readonly-media campaign uses that same image. Its evidence is
retained with the storage integration capsule; its counts are not duplicated
in the writable campaign here.

`originals.tar.xz` contains:

- `native-build/`: complete native compiler outputs, exact sources, native
  prelink inputs/outputs, linked images, relocation/load bindings and reports.
- `host/`: all 66 component observations, complete byte traces and independent
  oracle source snapshots.
- `guest-writable/`: all ten generated disk workloads, raw QMP traces, physical
  memory observations, disk images, reports and artifact manifests.
- `history/`: the initial alignment refusal, its actual assembly input and
  the preceding successful 66-syscall smoke report. The smoke is development
  evidence and adds no counts to the final campaign.

`archive.json` identifies the archive's complete bytes. `summary.json` records
the final report hashes and implementation input identities. Paths in original
reports retain the original execution locations; archive names are the
mapping above. Toolchain files are referenced through their existing qualified
hashes and locks, rather than silently replaced or rebuilt for this capsule.

The standalone runtime retains its existing single-process, resident-user-page
and synchronous ownership contract. It contains no expected-result table,
fixed syscall quota or user completion interrupt. Assembly bootstrap, fixed
ELF placement, general process state, faultable usercopy and the remaining
whole-kernel obligations are separate work.

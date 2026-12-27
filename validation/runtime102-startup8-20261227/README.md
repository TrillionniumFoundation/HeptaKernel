# Eight complete startup control cohorts on runtime102

The final producer and a separate fresh-process replay both passed on ai395.
The exact fault-controls image contains 102 native objects; its image SHA-256 is
`11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
The original 101-object component graph retains its separate identity.

| Cohort | Original refusal cases |
| --- | ---: |
| memory-admit | 32 |
| memory-start | 7 |
| exec-start | 53 |
| stack-start | 39 |
| context-start | 44 |
| pages-start | 62 |
| anon-start | 71 |
| paging-start | 62 |
| Total | 370 |

All eight derived observers retain their complete original control bodies.
Exact inverse source edits recover every original observer byte. Original
verifiers and reports are retained unchanged. Both execution phases count zero
native calls, guest boots or compiler processes, and explicitly record that
the original command-line mains were not executed unchanged.

## Complete evidence

`startup8-producer-r3.tar.xz` is the complete 823-file produced corpus:
501,835,424 uncompressed bytes, including all mutation outputs, source
snapshots, derived observers and original producer report. The compressed file
contains 2,282,296 bytes and has SHA-256
`d74607f09424655c2cb0b32518846461c37d51f393982386d29359925ba08d6e`.
Every archived member was compared to the original retained file on ai395.
After transfer, every member was independently compared with the producer's
complete artifact inventory; the executing source snapshots also matched the
publication checkout.

The original producer report is the archive member `report.json`, with SHA-256
`d6771980c79cc485071483f04e4bc6b6186e4e7a04f500a7e1b7968ad88423cc`.
The adjacent compact `report.json` describes this delivery and keeps that
original report identity explicit. It does not replace the original report.

Saved replay regenerated all 370 refusals, compared all 199 cohort files
(191 non-report mutations and eight complete observer reports), and checked
the unchanged full retained corpus before and after. Structured path rebinding
is limited to its own fresh output directory. ELF and object copies compare
byte for byte. The producer/replay and archive processes exited zero with
complete durable logs and no timeout. The individual producer and replay
stderr files are empty; the wrapper's stderr contains only two blank separators.

## Retained paths and reproduction

The final execution source is `/home/qq/hka51f-startup8-source-r2` and the final
produced output is `/home/qq/hka51f-startup8-campaign-r3`. The original qualified
runtime101/runtime102 build closure and its recorded absolute paths are still
required for complete re-execution. The archive is a lossless corpus, not a
self-contained replacement for those external build prerequisites.

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_startup_bindings.py \
  --verify-report /home/qq/hka51f-startup8-campaign-r3/report.json
```

The earlier r1 launch failed before selection because the copied older source
tree lacked the additive native-support dependency. That failure remains in
its original durable job `1a2b6f336c4-d253-3ca79`. After adding the exact existing
dependency, the r2 producer passed all 370 controls. The final r3 source adds
strict saved-result envelope and tool-identity checks plus the versioned Make
fragment to its source closure, then runs the complete producer and independent
replay again. Earlier directories remain unchanged and add no credit to the
final campaign.

See [the implementation and reproduction guide](../../docs/disk-init-fault-controls-startup-bindings.md).
Default-profile promotion, whole-runtime qualification and whole-Linux
acceptance remain separate; `full_linux_acceptance` remains `HOLD`.

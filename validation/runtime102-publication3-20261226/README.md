# Runtime102 publication bindings: completed static execution

The three original publication-binding validators completed against the exact
fault-controls runtime102 graph. A separate saved-evidence invocation reread
the complete mutation catalog and all mutated files. Both durable processes
exited successfully with complete retained output.

| Original target | Refused controls |
| --- | ---: |
| `test-disk-init-callback-observe-binding` | 44 |
| `test-disk-init-exit-publish-binding` | 53 |
| `test-disk-init-fault-publish-binding` | 37 |
| Total | 134 |

The campaign checks whole-object, transport, syscall-stack and fault-stack
bindings using the unchanged original validators. It records 629 source inputs
and 719 artifacts. Changed images remain unexecuted: this campaign adds zero
guest boots, native calls, compiler executions or original consumer-main runs.

## Exact identity and retained evidence

- Source commit: `d40408ff3ce24dfd5bb1fce926ef11acd352403d`.
- Runtime image: 2,519,212 bytes, SHA-256
  `11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
- Original report: 6,383,354 bytes, SHA-256
  `f286e33e0207de80e88d183a41218d524416d4a7796eb676eda443889b34f857`.
- Producer job: `1a2b54d8c57-d253-38262`; independent replay:
  `1a2b5575d43-d253-384b6`.
- Complete raw corpus on `ai395`:
  `/home/qq/hkdc873/publication3-r1`.
- Producer and replay logs:
  `/home/qq/hkdc873/logs/publication3-r1` and
  `/home/qq/hkdc873/logs/publication3-replay-r1`.

[execution-evidence.json](execution-evidence.json) retains original process
states, exact commands, stdout, stderr, file identities, compact observations
and both saved-readback summaries. Its source/artifact inventory hashes bind
the full inventories retained in the original report. It is a compact receipt;
the complete raw files remain at the host path above.

Replay the retained report with the frozen source checkout:

```sh
python3 -I -S -B /home/qq/hkdc873/src-r1/tests/test_host_disk_init_fault_controls_publication.py --verify-report /home/qq/hkdc873/publication3-r1/report.json
```

These results cover three static targets. Whole-runtime qualification, default
profile promotion and full Linux acceptance remain pending.

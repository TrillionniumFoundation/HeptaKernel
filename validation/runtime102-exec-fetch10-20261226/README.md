# Runtime102 executable-fetch failure10: completed execution and replay

All ten actual PC/Q35 boots passed the complete original executable-fetch
observer. Each board exercised missing init, directory init, oversized init,
empty init and an invalid read block. Oversize and invalid-block cases used
4-KiB ext2 blocks. Every case used the same unmodified runtime102 image and the
exact original filesystem mutation body.

Ten real stat calls and six real read calls stopped before user entry. The
original parser object remained unchanged. The observer compared 41,943,040
readonly disk bytes, 655,760 ELF-envelope bytes, 480 file-stat reply bytes and
2,560 private parser bytes. There were zero syscalls and completed returns,
ten ordinary user-program assemblies, and zero HIA compiler or boot-assembler
invocations. General execve and recovery retain their separate acceptance work.

## Process evidence

| Process | Durable job on ai395 | Exit | Elapsed seconds |
| --- | --- | ---: | ---: |
| Original campaign and producer replay | `1a2b53a96dd-d253-37df9` | 0 | 329.457 |
| Fresh-process saved replay | `1a2b54325ea-d253-37f9b` | 0 | 157.440 |

Both used clean source commit `d40408ff3ce24dfd5bb1fce926ef11acd352403d`.
The independent replay added no guest, native-subject or compiler executions.

`execution-evidence.json` retains the exact commands, complete small logs,
authoritative terminal states, source/tool identities, observation summaries
and original report identities. The complete raw corpus remains on ai395 at:

`/home/qq/hkdc873/exec-fetch10-r1`

The original report has 7,415,850 bytes and SHA256
`65e3192c7beb9df5d2e9908b4405a6dd6eec51c1ce0da83347a50598561f1e95`.
Its original output tree retains 2307 artifacts and 616 source identities.
The committed compact receipt is byte-exact; it does not include the full raw
corpus. All frozen baseline and referenced artifacts remain necessary for
saved verification.

```sh
python3 -I -S -B tests/test_guest_disk_init_fault_controls_exec_fetch.py \
  --verify-report /home/qq/hkdc873/exec-fetch10-r1/report.json
```

This completes `test-disk-init-exec-fetch-runtime`
through its explicit runtime102 adapter. Full consumer-matrix qualification,
default-profile promotion and full Linux acceptance remain unchanged;
whole-Linux acceptance is `HOLD`.
